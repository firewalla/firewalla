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

const _ = require('lodash');

// Reads an OpenVPN config the way openvpn does (options.c: read_config_file, parse_line,
// read_inline_file), so the directive list seen here is the one openvpn would act on.

// openvpn reads lines in 256-byte chunks and parses each chunk on its own, so longer lines are refused
const MAX_LINE_BYTES = 254;
const BOM = '\uFEFF';
const SAFE_TOKEN = /^[A-Za-z0-9_.:/@+=,%-]+$/;

// options that run commands, load code, read other configs, change the process or write files as root
const DENIED = new Set([
  'up', 'down', 'route-up', 'route-pre-down', 'ipchange', 'tls-verify', 'auth-user-pass-verify',
  'client-connect', 'client-disconnect', 'client-crresponse', 'learn-address', 'tls-crypt-v2-verify',
  'dns-updown', 'iproute', 'script-security',
  'plugin', 'engine', 'providers', 'pkcs11-providers', 'show-pkcs11-ids',
  'config', 'cd', 'chroot', 'daemon', 'tmp-dir',
  'log', 'log-append', 'status', 'writepid', 'replay-persist', 'ifconfig-pool-persist', 'tls-export-cert',
  'genkey', 'mktun', 'rmtun', 'server', 'server-bridge', 'port-share',
]);
// setenv names openvpn acts on itself; any other setenv only reaches the hook scripts' environment
const SETENV_ALLOWED = new Set(['FORWARD_COMPATIBLE', 'PUSH_PEER_INFO', 'REMOTE_RANDOM_HOSTNAME', 'SERVER_POLL_TIMEOUT']);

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

function isUnsafe(name, args, viaSetenv = false) {
  while (name.length >= 3 && name.startsWith('--'))
    name = name.slice(2);
  if (DENIED.has(name) || name.startsWith('management'))
    return true;
  // the generator rewrites plain dev lines to the box interface; a setenv one would escape that and name the tun
  if (viaSetenv && name === 'dev')
    return true;
  switch (name) {
    case 'mode':
      return args[0] !== 'p2p';
    case 'dns':
      return args[0] === 'updown';
    case 'setenv':
      // openvpn applies `setenv opt X ...` as option X
      if (args[0] === 'opt')
        return args.length < 2 || isUnsafe(args[1], args.slice(2), true);
      return !SETENV_ALLOWED.has(args[0]);
    default:
      return false;
  }
}

// the generator only rewrites dev and dev-type option lines, so an inline one would escape it
function isUnsafeInline(name) {
  return name === 'dev' || name === 'dev-type' || isUnsafe(name, []);
}

// returns {entries, removed}, removed being the names of the dropped directives
function filterUnsafe(entries) {
  const removed = [];
  const walk = (list) => {
    const kept = [];
    for (const entry of list) {
      if (entry.kind === 'connection')
        kept.push(Object.assign({}, entry, {children: walk(entry.children)}));
      else if (entry.kind === 'inline' ? isUnsafeInline(entry.name) : isUnsafe(entry.name, entry.args))
        removed.push(entry.name);
      else
        kept.push(entry);
    }
    return kept;
  };
  return {entries: walk(entries), removed};
}

function withoutLines(entries) {
  return entries.map(e => e.kind === 'connection'
    ? {kind: e.kind, children: withoutLines(e.children)}
    : _.omit(e, 'line'));
}

// true when parsing text, as openvpn will, gives back exactly these entries
function roundTrips(entries, text) {
  const reparsed = parse(text);
  return reparsed.errors.length === 0 && _.isEqual(withoutLines(reparsed.entries), withoutLines(entries));
}

module.exports = {
  parse,
  serialize,
  filterUnsafe,
  roundTrips
};
