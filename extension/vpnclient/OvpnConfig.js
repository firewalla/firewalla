/*    Copyright 2026 Firewalla Inc.
 *
 *    This program is free software: you can redistribute it and/or  modify
 *    it under the terms of the GNU Affero General Public License, version 3,
 *    as published by the Free Software Foundation.
 *
 *    This program is distributed in the hope that it will be useful,
 *    but WITHOUT ANY WARRANTY; without even the implied warranty of
 *    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *    GNU Affero General Public License for more details.
 *
 *    You should have received a copy of the GNU Affero General Public License
 *    along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

'use strict';

// Reads an OpenVPN config the way openvpn does (options.c: read_config_file, parse_line,
// read_inline_file), so the directive list seen here is the one openvpn would act on.

// openvpn reads lines in 256-byte chunks and parses each chunk on its own, so longer lines are refused
const MAX_LINE_BYTES = 254;
const BOM = '\uFEFF';
const SAFE_TOKEN = /^[A-Za-z0-9_.:/@+=,%-]+$/;

const INITIAL = 0, UNQUOTED = 1, DQUOTED = 2, SQUOTED = 3;

// mirrors parse_line(); a line openvpn would reject or skip is an error here
function tokenize(line) {
  const tokens = [];
  let state = INITIAL;
  let backslash = false;
  let parm = '';
  for (let i = 0; i <= line.length; i++) {
    const ch = i < line.length ? line[i] : '';  // '' is the end of line, a space to parse_line
    const space = ch === '' || ch === ' ' || ch === '\t';
    let out = '';
    if (!backslash && ch === '\\' && state !== SQUOTED) {
      backslash = true;
      continue;
    }
    if (state === INITIAL) {
      if (!space) {
        if (ch === '#' || ch === ';')
          return {tokens};
        if (!backslash && ch === '"') {
          state = DQUOTED;
        } else if (!backslash && ch === "'") {
          state = SQUOTED;
        } else {
          out = ch;
          state = UNQUOTED;
        }
      }
    } else if (state === UNQUOTED) {
      if (!backslash && space) {
        tokens.push(parm);
        parm = '';
        state = INITIAL;
      } else {
        out = ch;
      }
    } else if (state === DQUOTED) {
      if (!backslash && ch === '"') {
        tokens.push(parm);
        parm = '';
        state = INITIAL;
      } else {
        out = ch;
      }
    } else if (ch === "'") {
      tokens.push(parm);
      parm = '';
      state = INITIAL;
    } else {
      out = ch;
    }
    if (backslash && out && !(out === '\\' || out === '"' || out === ' ' || out === '\t'))
      return {error: 'bad-backslash'};
    backslash = false;
    parm += out;
  }
  if (state === DQUOTED || state === SQUOTED)
    return {error: 'unterminated-quote'};
  if (state !== INITIAL)
    return {error: 'trailing-backslash'};
  return {tokens};
}

function checkLine(raw) {
  if (Buffer.byteLength(raw, 'utf8') > MAX_LINE_BYTES)
    return 'line-too-long';
  const line = raw.endsWith('\r') ? raw.slice(0, -1) : raw;
  if (/[\x00-\x08\x0b-\x1f]/.test(line))
    return 'control-char';
  return null;
}

// openvpn skips leading isspace before matching a close tag; other isspace chars are refused by checkLine
function stripLeadingSpace(line) {
  return line.replace(/^[ \t]+/, '');
}

// returns {entries, errors}; errors are {kind, line} and never carry profile text
function parse(text, depth = 0) {
  const entries = [];
  const errors = [];
  const lines = text.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const lineNum = i + 1;
    const lineError = checkLine(lines[i]);
    if (lineError) {
      errors.push({kind: lineError, line: lineNum});
      continue;
    }
    let line = lines[i].endsWith('\r') ? lines[i].slice(0, -1) : lines[i];
    if (i === 0 && depth === 0 && line.startsWith(BOM))
      line = line.slice(BOM.length);
    const result = tokenize(line);
    if (result.error) {
      errors.push({kind: result.error, line: lineNum});
      continue;
    }
    const tokens = result.tokens;
    if (tokens.length === 0)
      continue;
    let name = tokens[0];
    if (name.length >= 3 && name.startsWith('--'))
      name = name.slice(2);

    if (tokens.length > 1 || !(name.length >= 2 && name.startsWith('<') && name.endsWith('>'))) {
      entries.push({kind: 'option', name, args: tokens.slice(1), line: lineNum});
      continue;
    }

    // inline block, as check_inline_file() opens it and read_inline_file() closes it
    const tag = name.slice(1, -1);
    const closeTag = `</${tag}>`;
    const body = [];
    let closed = false;
    let j = i + 1;
    for (; j < lines.length; j++) {
      const bodyError = checkLine(lines[j]);
      if (bodyError) {
        errors.push({kind: bodyError, line: j + 1});
        continue;
      }
      const bodyLine = lines[j].endsWith('\r') ? lines[j].slice(0, -1) : lines[j];
      const stripped = stripLeadingSpace(bodyLine);
      if (stripped.startsWith(closeTag)) {
        closed = true;
        break;
      }
      // openvpn 2.3 matches close tags at column 0 and 2.4+ after whitespace; refusing every
      // other '</' line keeps both readers on the same block boundary
      if (tag !== 'connection' && stripped.startsWith('</'))
        errors.push({kind: 'inline-close-tag', line: j + 1});
      body.push(bodyLine);
    }
    if (!closed) {
      errors.push({kind: 'unterminated-inline', line: lineNum});
      break;
    }
    if (tag === 'connection') {
      // openvpn re-reads a <connection> body as a config of its own
      const child = parse(body.join('\n'), depth + 1);
      for (const e of child.errors)
        errors.push({kind: e.kind, line: e.line + lineNum});
      entries.push({kind: 'connection', children: child.entries, line: lineNum});
    } else {
      entries.push({kind: 'inline', name: tag, body, line: lineNum});
    }
    i = j;
  }
  return {entries, errors};
}

function quote(token) {
  return SAFE_TOKEN.test(token) ? token : `"${token.replace(/[\\"]/g, '\\$&')}"`;
}

function serializeLines(entries) {
  const lines = [];
  for (const entry of entries) {
    switch (entry.kind) {
      case 'option':
        lines.push([entry.name, ...entry.args].map(quote).join(' '));
        break;
      case 'inline':
        lines.push(`<${entry.name}>`, ...entry.body, `</${entry.name}>`);
        break;
      case 'connection':
        lines.push('<connection>', ...serializeLines(entry.children), '</connection>');
        break;
    }
  }
  return lines;
}

function serialize(entries) {
  return serializeLines(entries).map(l => `${l}\n`).join('');
}

module.exports = {
  parse,
  serialize
};
