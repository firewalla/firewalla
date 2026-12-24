#!/usr/bin/env node
// Checks the code that decides which rule wins on the box against the Lean model in
// RulePriority.lean, next to this file.
//
//   node tools/rule-priority/check.js [vectors.json] [--list <id>]
//
// Without vectors.json it runs `lean --run RulePriority.lean` (the Lean version in lean-toolchain),
// which also re-checks the model's proofs. --list prints every case behind one id. Four checks, each
// against the code in this checkout:
//   1. chain walk: forwarded traffic is hooked into FW_FORWARD before the default accept, nothing
//      in FW_FORWARD ends the walk unconditionally before the FW_FIREWALL_HI / FW_FIREWALL /
//      FW_FIREWALL_LO bands in control/iptables_common.sh, and the bands hold only the jumps to the
//      rule chains, each between a mark reset and the accept or drop that ends the walk, in the
//      model's order
//   2. band: the real Policy.getSeq for a rule with and without seq, plain and security
//   3. placement: the real PolicyManager2.resolveRuleScope, _applyRules and Block setup*Rules, with
//      the iptables writes stubbed out, against the model's chain for every action, band and way of
//      reaching the device
//   4. alarm matching: the real PolicyManager2.match, with every allow-vs-block pair as the
//      matching rules in both input orders, for a game and an intel alarm, against whether the rule
//      the chain walk lets decide the flow mutes the alarm
// The methods are cut out of the source and run with small stand-ins for what they call, so nothing
// else in the checkout is loaded or executed, apart from net2/Constants.js, which is data. A change
// that restructures them on purpose updates this file to match.
//
// Every difference has an id. known-issues.json lists the known, tracked ones, each with the number
// of cases it accounts for and a fingerprint of those cases: they are reported but don't fail the
// check. Any other number or set of cases fails it, so a change that makes a known issue worse, or
// fixes one case of it while breaking another, is caught, and a fix updates or removes the entry.

'use strict';
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { execFileSync } = require('child_process');

const args = process.argv.slice(2);
const listId = args.includes('--list') ? args[args.indexOf('--list') + 1] : null;
const vectorsFile = args.find((a, i) => !a.startsWith('--') && args[i - 1] !== '--list');
const repo = path.resolve(__dirname, '../..');
const read = (f) => fs.readFileSync(path.join(repo, f), 'utf8');
const vectors = JSON.parse(vectorsFile
  ? fs.readFileSync(vectorsFile, 'utf8')
  : execFileSync('lean', ['--run', 'RulePriority.lean'], { cwd: __dirname, maxBuffer: 256 << 20 }));

const knownFile = 'tools/rule-priority/known-issues.json';
const knownList = JSON.parse(read(knownFile));
const known = new Map(knownList.map((k) => [k.id, k]));
if (known.size !== knownList.length) throw new Error(`${knownFile}: an id is listed twice`);
for (const [id, k] of known) {
  if (id.endsWith('/unexplained')) throw new Error(`${knownFile}: ${id} would accept any new difference`);
  if (!Number.isInteger(k.count) || k.count < 1 || !/^[0-9a-f]{12}$/.test(k.cases))
    throw new Error(`${knownFile}: ${id} needs the count and the cases fingerprint --list prints`);
}
const seen = new Map();   // id -> the cases it accounts for
const fingerprint = (cases) => crypto.createHash('sha256').update([...cases].sort().join('\n')).digest('hex').slice(0, 12);
let failed = false;
let anyNew = false;

// groups: [{ ids, cases, text, eg }]. A group is known when every id that accounts for it is listed.
function report(name, groups) {
  const isNew = (g) => !g.ids.every((id) => known.has(id));
  if (groups.some(isNew)) failed = true;
  if (groups.some((g) => isNew(g) && !g.ids.includes('alarm/unexplained'))) anyNew = true;
  console.log(`${groups.some(isNew) ? 'FAIL' : 'ok  '} ${name}`);
  for (const g of groups) {
    for (const id of g.ids) seen.set(id, [...(seen.get(id) || []), ...g.cases]);
    const tracked = [...new Set(g.ids.filter((id) => known.has(id)).map((id) => known.get(id).tracked).filter(Boolean))];
    console.log(`     ${isNew(g) ? 'NEW  ' : 'known'}  ${g.ids.join(' + ')}${tracked.length ? ` (${tracked.join(', ')})` : ''}`);
    console.log(`            ${g.text}`);
    if (g.eg) console.log(`            e.g. ${g.eg}`);
  }
}

// The source with comments and the contents of strings and template literals blanked out, offsets
// kept, so declarations and braces are only found in code.
function mask(src) {
  const out = src.split('');
  const blank = (from, to) => { for (let k = from; k < to; k++) if (out[k] !== '\n') out[k] = ' '; };
  for (let i = 0; i < src.length;) {
    const c = src[i];
    let end = i;
    if (c === '/' && src[i + 1] === '/') end = src.indexOf('\n', i) < 0 ? src.length : src.indexOf('\n', i);
    else if (c === '/' && src[i + 1] === '*') end = src.indexOf('*/', i + 2) + 2;
    else if (c === '/' && regexCanStart(out, i)) {
      // a regex literal: up to the closing slash outside a character class
      let inClass = false;
      for (end = i + 1; end < src.length && src[end] !== '\n'; end++) {
        if (src[end] === '\\') end++;
        else if (src[end] === '[') inClass = true;
        else if (src[end] === ']') inClass = false;
        else if (src[end] === '/' && !inClass) { end++; break; }
      }
    }
    // a template's ${} parts are blanked too: they are balanced, so nothing is lost for matching
    else if (c === '"' || c === "'" || c === '`') end = stringEnd(src, i);
    if (end > i) { blank(i, end); i = end; } else i++;
  }
  return out.join('');
}
// the end of the string or template literal that starts at i
function stringEnd(src, i) {
  for (let j = i + 1; j < src.length; j++) {
    if (src[j] === '\\') j++;
    else if (src[i] === '`' && src[j] === '$' && src[j + 1] === '{') j = interpolationEnd(src, j + 2);
    else if (src[j] === src[i]) return j + 1;
  }
  return src.length;
}
// the index of the brace that closes a template's ${ whose code starts at i
function interpolationEnd(src, i) {
  let depth = 0;
  for (let j = i; j < src.length; j++) {
    if (src[j] === '"' || src[j] === "'" || src[j] === '`') j = stringEnd(src, j) - 1;
    else if (src[j] === '{') depth++;
    else if (src[j] === '}' && depth-- === 0) return j;
  }
  return src.length;
}
// a slash starts a regex literal, not a division, after an operator, an opening bracket or a keyword
function regexCanStart(out, i) {
  let j = i - 1;
  while (j >= 0 && /\s/.test(out[j])) j--;
  if (j < 0 || /[(,=:[!&|?{};+\-*%<>~^]/.test(out[j])) return true;
  const word = /(\w+)$/.exec(out.slice(Math.max(0, j - 10), j + 1).join(''));
  return Boolean(word && /^(return|typeof|case|in|of|delete|void|throw|new)$/.test(word[1]));
}
const masked = new Map();
// the index of the bracket that closes the one at i, in masked source
function close(m, i, open, shut) {
  let depth = 0;
  for (let j = i; j < m.length; j++) {
    if (m[j] === open) depth++;
    else if (m[j] === shut && --depth === 0) return j;
  }
  throw new Error(`unbalanced ${open}${shut}`);
}
// a method or function declared at the start of a line in `src`: whether it is async, its parameters and body
function method(src, name) {
  if (!masked.has(src)) masked.set(src, mask(src));
  const m = masked.get(src);
  for (const d of m.matchAll(new RegExp(`^[ \\t]*(?:static\\s+)?(async\\s+)?(?:function\\s+)?${name}\\s*\\(`, 'gm'))) {
    const open = d.index + d[0].length - 1;
    const shut = close(m, open, '(', ')');
    const brace = /^\s*\{/.exec(m.slice(shut + 1));
    if (!brace) continue;   // a call, not the declaration
    const start = shut + brace[0].length;
    return { async: Boolean(d[1]), params: src.slice(open + 1, shut), body: src.slice(start + 1, close(m, start, '{', '}')) };
  }
  throw new Error(`not found: ${name}`);
}
// the method, as a function of its own over the given stand-ins
function load(src, name, stubs) {
  const { async, params, body } = method(src, name);
  return new Function(...Object.keys(stubs), `return ${async ? 'async ' : ''}function ${name}(${params}) {${body}}`)(...Object.values(stubs));
}

const _ = {
  isEmpty: (v) => v == null || (typeof v === 'object' ? Object.keys(v).length === 0 : typeof v === 'string' ? v.length === 0 : true),
  omit: (o, ...keys) => Object.fromEntries(Object.entries(o || {}).filter(([k]) => !keys.flat().includes(k))),
  uniq: (a) => [...new Set(a)],
  isArray: Array.isArray,
  has: (o, k) => o != null && Object.prototype.hasOwnProperty.call(o, k),
};
const log = { verbose() {}, info() {}, debug() {}, warn() {}, error() {} };
const Constants = require(path.join(repo, 'net2/Constants.js'));
const MAC = 'AA:BB:CC:DD:EE:FF';
// the TAG_TYPE_MAP entry of a model tag kind ("tag", "userTag", ...)
const tagType = (kind) => Object.values(Constants.TAG_TYPE_MAP).find((t) => t.ruleTagPrefix === `${kind}:`);

// Policy's own methods on a stand-in rule. `match` is stubbed: every rule matches the alarm, the
// check is about which one decides it.
const policySrc = read('alarm/Policy.js');
const pm2Src = read('alarm/PolicyManager2.js');
const prefix = (k) => policySrc.match(new RegExp(`Policy\\.${k} = "([^"]+)"`))[1];
const Policy = { TAG_PREFIX: prefix('TAG_PREFIX'), INTF_PREFIX: prefix('INTF_PREFIX') };
const proto = { match: () => true };
const loadPolicy = () => {
  for (const m of ['priorityCompare', 'isBlockAction', 'getSeq', 'isSecurityBlockPolicy', 'isAutoBlockPolicy', 'isActiveProtectRule',
    'isInboundAllowRule', 'isInboundFirewallRule'])
    proto[m] = load(policySrc, m, { _, Constants, Policy });
  Policy.parseTagStr = load(policySrc, 'parseTagStr', { _, Constants, Policy });
};
// allows on a specific destination
const ADDRESS = { ip: '192.0.2.1', domain: 'example.com', dns: 'example.com', remoteIpPort: '192.0.2.1,443' };
// the ways a rule is a security rule, as Policy.isSecurityBlockPolicy and isActiveProtectRule see it
const SECURITY = {
  intel: { alarm_type: 'ALARM_INTEL' }, notice: { alarm_type: 'ALARM_BRO_NOTICE' }, upload: { alarm_type: 'ALARM_LARGE_UPLOAD' },
  autoBlock: { method: 'auto', category: 'intel' }, activeProtect: { type: 'category', target: 'default_c' },
};
// a rule from the model, its tag with the given uid; `as` picks a stand-in the model treats the
// same: an identity for a device, app_block for block, an allow on an address for one on a category,
// another kind of security rule
const rule = (s, pid, uid, as = {}) => {
  const p = Object.assign(Object.create(proto), { pid, action: s.action === 'block' && as.appBlock ? 'app_block' : s.action, type: s.type });
  if (as.address && s.action === 'allow') Object.assign(p, { type: as.address, target: ADDRESS[as.address] });
  if (s.seq) p.seq = Constants[`RULE_SEQ_${s.seq}`];
  if (s.kind === 'security') Object.assign(p, SECURITY[as.security || 'intel']);
  if (s.applyTo === 'devices') {
    if (as.identity) p.guids = ['guid-1'];
    else p.scope = [MAC];
  } else if (s.applyTo === 'network') p.tag = [`${Policy.INTF_PREFIX}uuid-1`];
  else if (s.applyTo.startsWith('tag:')) p.tag = [`${tagType(s.applyTo.slice(4)).ruleTagPrefix}${uid}`];
  return p;
};

// 1. chain walk
function chainWalk() {
  // an iptables comment doesn't restrict a rule
  const sh = read('control/iptables_common.sh').replace(/ -m comment --comment ("[^"]*"|\S+)/g, '')
    .replace(/ --jump /g, ' -j ').replace(/^--append /gm, '-A ');
  const groups = [];
  // the filter FORWARD hook: FW_FORWARD has to come first, before the bare default accept
  const hook = sh.match(/"filter FORWARD\s+(-[AI])\s+([^"]*)"/);
  if (!hook || hook[1] !== '-A' || hook[2].trim().split(/\s+/)[0] !== 'FW_FORWARD')
    groups.push({ ids: ['chain/hook'], cases: [hook ? hook[0] : 'none'], text: `forwarded traffic doesn't reach FW_FORWARD first: ${hook ? hook[0] : 'no filter FORWARD hook'}` });
  const bands = [...sh.matchAll(/^-A FW_FORWARD -j (FW_FIREWALL(?:_HI|_LO)?)$/gm)].map((m) => m[1]);
  // a verdict on every packet in FW_FORWARD before the last band would skip the rule chains
  const forward = sh.split('\n').filter((l) => l.startsWith('-A FW_FORWARD '));
  for (const line of forward.slice(0, forward.indexOf(`-A FW_FORWARD -j ${bands[bands.length - 1]}`)))
    if (/^-A FW_FORWARD -j (ACCEPT|DROP|REJECT|RETURN|FW_\w*(ACCEPT|DROP)\w*)(\s|$)/.test(line))
      groups.push({ ids: ['chain/FW_FORWARD/verdict'], cases: [line], text: `ends the walk for every packet before the rule chains: ${line}` });
  // the verdict a chain gives every packet that none of its conditional rules takes elsewhere
  const verdictOf = (chain, depth = 0) => {
    for (const line of sh.split('\n').filter((l) => l.startsWith(`-A ${chain} `))) {
      const t = (line.match(new RegExp(`^-A ${chain} -j (\\S+)`)) || [])[1];
      if (!t || (/^[A-Z]+$/.test(t) && !['ACCEPT', 'DROP', 'REJECT', 'RETURN'].includes(t))) continue;
      if (/^[A-Z]+$/.test(t)) return t === 'REJECT' ? 'DROP' : t;
      const v = depth < 10 && verdictOf(t, depth + 1);
      if (v && v !== 'RETURN') return v;
    }
    return null;
  };
  // every verdict a packet can get in a chain, through any of its rules
  const verdictsOf = (chain, seen = new Set()) => {
    if (seen.has(chain)) return [];
    seen.add(chain);
    return sh.split('\n').filter((l) => l.startsWith(`-A ${chain} `)).flatMap((line) => {
      const t = (line.match(/ -j (\S+)/) || [])[1];
      if (['ACCEPT', 'DROP', 'REJECT'].includes(t)) return [t === 'REJECT' ? 'DROP' : t];
      return t && sh.includes(`\n-A ${t} `) ? verdictsOf(t, seen) : [];
    });
  };
  for (const [chain, want] of [['FW_ACCEPT', 'ACCEPT'], ['FW_DROP', 'DROP']]) {
    const all = [...new Set(verdictsOf(chain))].sort();
    if (verdictOf(chain) !== want || all.join() !== want)
      groups.push({ ids: [`chain/${chain}/verdict`], cases: [`${verdictOf(chain)} ${all.join('/')}`], text: `${chain} ends in ${verdictOf(chain)} and can give ${all.join(', ')}, not only ${want}` });
  }
  const walk = [];
  for (const band of bands) {
    const lines = sh.split('\n').filter((l) => l.startsWith(`-A ${band} `));
    const reset = `-A ${band} -j MARK --set-xmark 0x0/0xffff`;
    const verdict = (v) => `-A ${band} -m mark ! --mark 0x0/0xffff -j ${v}`;
    lines.forEach((line, i) => {
      const chain = (line.match(new RegExp(`^-A ${band} -j (FW_FIREWALL_\\w+)$`)) || [])[1];
      if (!chain) {
        // anything else in a band could end the walk before a rule chain is reached
        if (line !== reset && line !== verdict('FW_ACCEPT') && line !== verdict('FW_DROP'))
          groups.push({ ids: [`chain/${band}/other`], cases: [line], text: `not a rule chain, mark reset or verdict: ${line}` });
        return;
      }
      if (chain.endsWith('_ISOLATION')) return;   // isolation chains are not in the model
      walk.push(chain);
      // the chain decides the flow only if the mark is cleared before it and acted on after it
      const v = chain.includes('_ALLOW') ? 'FW_ACCEPT' : 'FW_DROP';
      if (lines[i - 1] !== reset || lines[i + 1] !== verdict(v))
        groups.push({ ids: [`chain/${chain}/verdict`], cases: [chain], text: `${chain} is not between a mark reset and -j ${v} on a marked packet` });
    });
  }
  for (let i = 0; i < Math.max(walk.length, vectors.chains.length); i++)
    if (walk[i] !== vectors.chains[i])
      groups.push({ ids: [`chain/${i + 1}`], cases: [`${i + 1}: ${walk[i]} vs ${vectors.chains[i]}`], text: `chain #${i + 1}: box ${walk[i]}, model ${vectors.chains[i]}` });
  report(`chain walk: ${walk.length} chains in ${bands.join(' -> ')}`, groups);
}

// 2. band
function band() {
  const groups = [];
  for (const b of vectors.bands)
    for (const [action, security] of b.kind === 'security' ? Object.keys(SECURITY).map((k) => ['block', k]) : [['allow'], ['block']]) {
      const got = rule({ action, applyTo: 'box', type: 'category', seq: b.seq, kind: b.kind }, 'a', '1', { security }).getSeq();
      const name = ['HI', 'REG', 'LO'].find((n) => Constants[`RULE_SEQ_${n}`] === got) || String(got);
      if (got !== Constants[`RULE_SEQ_${b.band}`])
        groups.push({ ids: [`band/${b.seq || 'none'}/${security || b.kind}/${action}`], cases: [name], text: `getSeq ${name}, model ${b.band}` });
    }
  // and enforcement uses it: _enforce hands the rule's getSeq() to the chain setup
  // (read from its source: running _enforce needs most of the box)
  const enforce = mask(method(pm2Src, '_enforce').body);
  const optionsAt = enforce.search(/\bconst commonOptions = \{/);
  const options = optionsAt < 0 ? '' : enforce.slice(optionsAt, close(enforce, enforce.indexOf('{', optionsAt), '{', '}'));
  for (const [what, ok] of [
    ['takes the band from policy.getSeq()', /\bconst seq = policy\.getSeq\(\)/.test(enforce) && !/\bseq\s*=(?!=)/.test(enforce.replace(/\bconst seq = policy\.getSeq\(\)/, ''))],
    ['passes that band and the action on to rule setup', /[{,]\s*seq\s*[,}]/.test(options) && /[{,]\s*action\s*[,}]/.test(options) && !/\bseq\s*:/.test(options)],
    ['treats app_block as block', /if\s*\(\s*action\s*===?\s*(['"])app_block\1\s*\)\s*\{?\s*action\s*=\s*(['"])block\2/.test(method(pm2Src, '_enforce').body)],
  ])
    if (!ok) groups.push({ ids: ['band/enforce'], cases: [what], text: `_enforce no longer ${what}` });
  report(`band: ${vectors.bands.length} seq and kind combinations of Policy.getSeq, and its use in _enforce`, groups);
}

// 3. placement
async function placement() {
  // the real setup*Rules; generateRules records the chain and the local set of every rule it is asked for
  let written, raw;
  // whatever else they call: names its own path, e.g. Tag.getTagDeviceSetName(1)
  const any = (name) => new Proxy(function () {}, {
    get: (t, k) => (k === 'then' ? undefined : k === Symbol.toPrimitive || k === 'toString' ? () => name : any(`${name}.${String(k)}`)),
    apply: (t, self, a) => any(`${name}(${a.map(String).join(',')})`),
    construct: (t, a) => any(`new ${name}(${a.map(String).join(',')})`),
  });
  // a Rule's builder methods change it and return it, and clone() copies it: its string is the calls made
  const builtRule = (calls) => {
    const r = new Proxy({}, {
      get: (t, k) => (k === 'then' ? undefined : k === Symbol.toPrimitive || k === 'toString' ? () => calls.join('')
        : k === 'clone' ? () => builtRule([...calls]) : (...a) => { calls.push(`.${String(k)}(${a.map(String).join(',')})`); return r; }),
    });
    return r;
  };
  const Rule = new Proxy(function () {}, {
    get: (t, k) => any('Rule')[k],
    construct: (t, a) => builtRule([`new Rule(${a.map(String).join(',')})`]),
  });
  const blockSrc = read('control/Block.js');
  const stubs = {
    log, Constants, _, Rule, platform: any('platform'), Ipset: any('Ipset'),
    iptc: new Proxy({}, { get: (t, k) => (k === 'addRuleBatch' ? async (r) => { raw.push(...r.map(String)); } : any('iptc')[k]) }),
    require: (f) => any(path.basename(f, '.js')),
    prepareOutboundOptions: async () => ({}),
    generateRules: async (o) => {
      written.push({ table: o.table, chain: String(o.chain), target: String(o.target), local: String(o.src && o.src.set) });
      return [];
    },
    manipulateFiveTupleRule: async () => {},
  };
  const Block = {};
  for (const name of ['setupTagsRules', 'setupIntfsRules', 'setupDevicesRules', 'setupGenericIdentitiesRules', 'setupGlobalRules'])
    Block[name] = load(blockSrc, name, stubs);
  Block.setupRuleGroupRules = async () => { throw new Error('rule groups are not in the model'); };
  const self = {
    getNewDeviceTagUids: () => [],
    parseTags: load(pm2Src, 'parseTags', { _, Policy }),
    _applyRules: load(pm2Src, '_applyRules', { _, Block }),
  };
  const resolveRuleScope = load(pm2Src, 'resolveRuleScope', { _, log, tagManager: { tagUidExists: async () => true } });
  // the filter chains written for a rule, as _enforce passes it on: its tags resolved, a bypass
  // chain for a block. For a tag, the device set holds its members and the network set the
  // networks that carry it
  // the filter rules written for a rule, as _enforce passes it on: its tags resolved, a bypass
  // chain for a block
  const apply = async (p, options = {}) => {
    const scope = await resolveRuleScope.call(self, p.tag, p.pid, 'enforce');
    if (!scope) return null;
    written = [];
    raw = [];
    const bypass = p.action === 'block' && !options.noBypass ? { byPassChain: `FW_${p.pid}_BYPASS` } : {};
    await self._applyRules({ pid: p.pid, type: p.type, action: p.action, seq: p.seq, scope: p.scope, guids: p.guids, ...scope, ...bypass });
    const rules = written.filter((w) => w.table === 'filter' && w.chain.startsWith('FW_FIREWALL_'));
    // what a matching rule does: sets the rule's mark, the band's test, directly or in its bypass chain
    const mark = `MARK --set-xmark Rule.stdMark(${p.pid})`;
    const marks = rules.every((w) => w.target === mark ||
      (w.target === bypass.byPassChain && [false, true].every((v6) =>
        raw.some((r) => r.includes(`.chn(${bypass.byPassChain})`) && r.includes(`.jmp(${mark})`) && r.includes('.fam(6)') === v6))));
    return { scope, rules, marks };
  };
  // the chain written for the device's own way of reaching the rule: for a tag, the device set holds
  // its members and the network set the networks that carry it
  const chains = async (p, via, options) => {
    const r = await apply(p, options);
    if (!r) return 'rule rejected';
    const local = via === 'network' ? 'Tag.getTagNetSetName(' : 'Tag.getTagDeviceSetName(';
    const got = [...new Set(r.rules.filter((w) => !r.scope.tags.length || w.local.startsWith(local)).map((w) => w.chain))];
    return `${got.length === 1 ? got[0] : `${got.length} chains ${got.join(' ')}`.trim()}${r.marks ? '' : ' (without the mark)'}`;
  };
  const allChains = async (p) => {
    const r = await apply(p);
    return r ? [...new Set(r.rules.map((w) => `${w.chain}@${w.local}`))].sort().join(' ') : 'rule rejected';
  };

  const groups = [];
  for (const c of vectors.placement) {
    const id = `${c.applyTo}/${c.type}/${c.via}/${c.action}/${c.seq}`;
    const s = { action: c.action, applyTo: c.applyTo, type: c.type, seq: c.seq, kind: 'plain' };
    const got = await chains(rule(s, 'p1', '1'), c.via);
    if (got !== c.chain) groups.push({ ids: [`placement/${id}`], cases: [got], text: `code ${got}, model ${c.chain}` });
    // an identity is placed like a device, and a block without a bypass chain like one with it
    if (c.applyTo === 'devices') {
      const identity = await chains(rule(s, 'p1', '1', { identity: true }), c.via);
      if (identity !== got)
        groups.push({ ids: ['placement/identity-as-device'], cases: [`${id}: ${identity} vs ${got}`], text: `identity ${identity}, device ${got}`, eg: id });
    }
    if (c.action === 'block') {
      const plain = await chains(rule(s, 'p1', '1'), c.via, { noBypass: true });
      if (plain !== got)
        groups.push({ ids: ['placement/block-without-bypass'], cases: [`${id}: ${plain} vs ${got}`], text: `without bypass chain ${plain}, with ${got}`, eg: id });
    }
    // a rule on a tag and an interface is placed for each of them
    if (c.applyTo.startsWith('tag:') && c.via === 'member') {
      const p = rule(s, 'p1', '1');
      const both = await allChains({ ...p, tag: [...p.tag, `${Policy.INTF_PREFIX}uuid-1`] });
      const each = [...new Set([await allChains(p), await allChains({ ...p, tag: [`${Policy.INTF_PREFIX}uuid-1`] })].join(' ').split(' '))].sort().join(' ');
      if (both !== each)
        groups.push({ ids: ['placement/tag-and-network'], cases: [`${id}: ${both} vs ${each}`], text: `tag and interface ${both}, each on its own ${each}`, eg: id });
    }
  }
  report(`placement: ${vectors.placement.length} cases of resolveRuleScope, _applyRules and Block`, groups);
}

// 4. alarm matching
// The differences alarm matching is known to have. Each comes with a rewrite of a pair that the
// walk orders the same way (RulePriority.lean proves it) but that matching with that difference no
// longer gets wrong. A wrong case is put down to every smallest set of rewrites that makes matching
// agree with the model, so it is the code under check, not the shape of the pair or the order of
// this list, that says which known differences it still has.
const KNOWN_DIFFERENCES = {
  'alarm/security-block-without-seq': {
    text: 'a security block without seq is ranked as regular, not in the HI band it is enforced in',
    applies: (c) => [c.a, c.b].some((s) => s.kind === 'security' && !s.seq),
    // each rule gets the explicit seq of the band it is enforced in (getSeq_explicit)
    rewrite: (c) => {
      const seq = (s) => ({ ...s, seq: s.seq || (s.kind === 'security' ? 'HI' : 'REG') });
      return { ...c, a: seq(c.a), b: seq(c.b) };
    },
  },
  'alarm/user-tag-box-wide': {
    text: 'a user, device-type or SSID tag rule is ranked as box-wide, not in DEV_G or NET_G',
    applies: (c) => [c.a, c.b].some((s) => /^tag:(userTag|deviceTag|ssidTag)$/.test(s.applyTo)),
    // every tag becomes a group tag (placement_tag_kind)
    rewrite: (c) => {
      const group = (s) => ({ ...s, applyTo: s.applyTo.startsWith('tag:') ? 'tag:tag' : s.applyTo });
      return { ...c, a: group(c.a), b: group(c.b) };
    },
  },
  'alarm/tag-via-network': {
    text: 'a tag rule that reaches the device only through its network is ranked as if the device carried the tag, not in NET_G',
    applies: (c) => c.viaA === 'network' || c.viaB === 'network',
    // matching can't tell how the device carries a tag: expect what a member gets
    expected: true,
    rewrite: (c) => ({ ...c, mutes: c.member.mutes, mutesIntel: c.member.mutesIntel }),
  },
};

async function alarmMatching() {
  const match = load(pm2Src, 'match', { log, Constants, _ });
  // the alarm carries every tag the device reaches (Policy.match would have matched them); its
  // device, from alarm.getDevice() as in production, carries only the ones it is a member of.
  // a's tag has uid 1, b's uid 2
  const context = (c, type) => {
    const alarm = { type, 'p.device.mac': MAC, 'p.intf.id': 'uuid-1', getDevice: async () => device };
    const policy = {};
    for (const [s, via, uid] of [[c.a, c.viaA, '1'], [c.b, c.viaB, '2']]) {
      if (!s.applyTo.startsWith('tag:')) continue;
      const t = tagType(s.applyTo.slice(4));
      alarm[t.alarmIdKey] = [...(alarm[t.alarmIdKey] || []), uid];
      if (via === 'member') policy[t.policyKey] = [...(policy[t.policyKey] || []), uid];
    }
    const device = { policy, getTags: async (type = 'group') => policy[Constants.TAG_TYPE_MAP[type].policyKey] || [] };
    return alarm;
  };
  // whether the alarm is muted with the pair as the matching rules, in each input order
  const outcome = async (c, type, as, excludePid = null) => {
    const alarm = context(c, type);
    const run = (rules) => match.call({ loadActivePoliciesAsync: async () => rules }, alarm, excludePid);
    const a = rule(c.a, 'a', '1', as), b = rule(c.b, 'b', '2', as);
    return [await run([a, b]), await run([b, a])];
  };
  const want = (c, type) => (type === 'ALARM_INTEL' ? c.mutesIntel : c.mutes);
  const agrees = async (c, type) => (await outcome(c, type)).every((muted) => muted === want(c, type));
  const causes = async (c, type) => {
    const ids = Object.keys(KNOWN_DIFFERENCES).filter((id) => KNOWN_DIFFERENCES[id].applies(c));
    const subsets = ids.reduce((all, id) => [...all, ...all.map((s) => [...s, id])], [[]]).slice(1).sort((x, y) => x.length - y.length);
    const smallest = [];
    for (const s of subsets) {
      if (smallest.some((m) => m.every((id) => s.includes(id)))) continue;
      if (await agrees(s.reduce((p, id) => KNOWN_DIFFERENCES[id].rewrite(p), c), type)) smallest.push(s);
    }
    // a rewrite that only changes the expected answer explains a case no rewrite of the code's
    // input explains on its own; otherwise it would credit a coincidence
    const inputOnly = smallest.filter((s) => s.every((id) => !KNOWN_DIFFERENCES[id].expected));
    const best = inputOnly.length ? inputOnly : smallest;
    return best.length ? { ids: [...new Set(best.flat())].sort(), either: best.length > 1 } : { ids: ['alarm/unexplained'] };
  };
  const show = (s, via) => `${s.action} ${s.applyTo}${via === 'network' ? ' (via network)' : ''} type=${s.type}${s.seq ? ' seq=' + s.seq : ''}${s.kind === 'security' ? ' (security)' : ''}`;
  const verdict = (m) => (m ? 'muted' : 'raised');

  const pairKey = (c) => JSON.stringify([c.a, c.b]);
  const member = new Map(vectors.pairs.filter((c) => c.viaA === 'member' && c.viaB === 'member').map((c) => [pairKey(c), c]));
  const groups = new Map();
  const add = (ids, c, type, caseText, extra) => {
    const k = ids.join('+');
    if (!groups.has(k)) groups.set(k, { ids, cases: [], raised: 0, either: 0, c, type, extra });
    const g = groups.get(k);
    g.cases.push(`${show(c.a, c.viaA)} vs ${show(c.b, c.viaB)}, ${type}: ${caseText}`);
    return g;
  };
  let total = 0;
  for (const c of vectors.pairs)
    for (const type of ['ALARM_GAME', 'ALARM_INTEL']) {
      const got = await outcome(c, type);
      // an identity is matched like a device, and app_block like block
      const aliases = [
        ['alarm/identity-as-device', { identity: true }, c.a.applyTo === 'devices' || c.b.applyTo === 'devices'],
        ['alarm/app-block-as-block', { appBlock: true }, c.b.kind === 'plain'],
      ];
      for (const [id, as, applies] of aliases) {
        const other = applies && await outcome(c, type, as);
        if (other && String(other) !== String(got))
          add([id], c, type, `${got.map(verdict)} vs ${other.map(verdict)}`, 'the stand-in is matched differently from the rule it stands for');
      }
      // an allow on a specific address mutes the alarm whichever rule decides: the user allowed
      // exactly that destination (or, for intel, the block is filtered out unless it is HI)
      if (c.a.type === 'category')
        for (const address of Object.keys(ADDRESS)) {
          const got2 = await outcome(c, type, { address });
          if (!got2.every(Boolean))
            add(['alarm/address-allow-mutes'], c, type, `${address}: got ${got2.map(verdict).join('/')}`, 'a matched allow on a specific destination does not mute the alarm');
        }
      // the block the alarm reports itself doesn't count: the allow is left, and raises it
      if (c.a.type === 'category') {
        const own = await outcome(c, type, {}, 'b');
        if (own.some(Boolean))
          add(['alarm/own-rule-excluded'], c, type, `got ${own.map(verdict).join('/')}`, 'the alarm\'s own block still mutes it');
      }
      if (got.every((m) => m === want(c, type))) continue;
      total++;
      const { ids, either } = await causes({ ...c, member: member.get(pairKey(c)) }, type);
      const g = add(ids, c, type, `want ${verdict(want(c, type))}, got ${got.map(verdict).join('/')}`);
      if (!want(c, type)) g.raised++;
      if (either) g.either++;
    }
  report(`alarm matching: ${vectors.pairs.length} allow-vs-block pairs x game and intel alarm, ${total} cases decided differently from the model`,
    [...groups.values()].map(({ ids, cases, raised, either, c, type, extra }) => ({
      ids, cases,
      text: extra ? `${cases.length} cases: ${extra}` :
        `${cases.length} cases, ${raised} of them muted where the alarm should be raised` +
        `${either ? `, ${either} explained by any one of these` : ''}: ` +
        ids.map((id) => (KNOWN_DIFFERENCES[id] ? KNOWN_DIFFERENCES[id].text : 'none of the known differences')).join('; '),
      eg: `${show(c.a, c.viaA)}  vs  ${show(c.b, c.viaB)}, ${type}: the ${c.enforced === 'a' ? c.a.action : c.b.action} decides`,
    })));
}

(async () => {
  loadPolicy();
  chainWalk();
  band();
  await placement();
  await alarmMatching();
  const off = [...known.values()].filter((k) => (seen.get(k.id) || []).length !== k.count || fingerprint(seen.get(k.id) || []) !== k.cases);
  if (off.length) {
    failed = true;
    console.log(`FAIL ${knownFile}: cases differ`);
    for (const k of off) {
      const cases = seen.get(k.id) || [];
      const n = cases.length;
      console.log(`     ${k.id}: ${n} now (cases ${fingerprint(cases)}), ${k.count} listed (cases ${k.cases}): ${
        n === 0 ? 'no longer seen, remove the entry'
          : fingerprint(cases) === k.cases ? `the listed count is wrong, set it to ${n}`
            : n === k.count ? 'the same number, but other cases: compare --list on this branch and on the base branch'
              : n < k.count ? `${k.count - n} fewer, update count and cases if none is new (--list shows them)`
                : `${n - k.count} more: new cases, or cases that moved here from another id (compare --list of the ids on this branch and on the base branch)`}`);
    }
  }
  if (seen.has('alarm/unexplained'))
    console.log(`\nalarm/unexplained: none of the known differences accounts for these cases. Find the cause before
anything else; this id can't be listed in ${knownFile}.`);
  if (anyNew)
    console.log(`\nA NEW difference is a change to the box's rule order that the model doesn't have, or a bug in the change.
Update RulePriority.lean when the order changed on purpose. To accept a difference as a known issue,
fixed later, add its id to ${knownFile} with the count and cases printed by --list, a note and where it
is tracked.`);
  if (listId) {
    const cases = [...(seen.get(listId) || [])].sort();
    console.log(`\n${listId}: ${cases.length} cases, fingerprint ${fingerprint(cases)}`);
    for (const c of cases) console.log(`  ${c}`);
  }
  // exitCode, not exit(): a piped --list gets all of its output
  process.exitCode = failed ? 1 : 0;
})().catch((e) => {
  console.error(`${e.stack}\nThe check could not run the code it reads. If the code was restructured on purpose, update tools/rule-priority/check.js to match.`);
  process.exitCode = 1;
});
