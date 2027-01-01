/*    Copyright 2016-2026 Firewalla Inc.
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

const fsp = require('fs').promises
const net = require('net');
const { spawn } = require('child_process');

const _ = require('lodash');
const stream = require('stream');
const moment = require('moment');
const Constants = require('../net2/Constants.js');
const { Address4, Address6 } = require('ip-address');

const { getCanonicalizedDomainname } = require('./getCanonicalizedURL.js');

const DEFAULT_LOCAL_DOMAIN_SUFFIX = "lan";
const validDomainRegex = /^[a-zA-Z0-9-_.]+$/
const validVersionRegex = /^[0-9.]+/

function extend(target) {
  var sources = [].slice.call(arguments, 1);
  sources.forEach(function (source) {
    for (var prop in source) {
      target[prop] = source[prop];
    }
  });
  return target;
}

// the character list keeps out a zone id, and anything after a NUL that net.isIP might not see
function isPlainIP(s) {
  return _.isString(s) && /^[\da-f.:]+$/i.test(s) && net.isIP(s) !== 0;
}

// what we let into dnsmasq's server=: a plain IP, optionally #port
function isDnsServer(s) {
  const m = _.isString(s) && s.match(/^([^#]+)(?:#(\d{1,5}))?$/);
  return Boolean(m) && isPlainIP(m[1]) && (!m[2] || (m[2] > 0 && m[2] <= 65535));
}

function getPreferredName(hostObject) {
  if (!hostObject) {
    return null
  }

  if (hostObject.name) {
    return hostObject.name // always use user customized name first
  }

  return getPreferredBName(hostObject);
}

// priority list of names on App (legacy) goes:
// hostname, name, bname, bonjourName, dhcpName
//
// we should be avoiding setting anything used here as 'Unknown' (for easier checking)
// except on serializing to JSON before returning to App

function getPreferredBName(hostObject) {

  if (!hostObject) {
    return null;
  }

  if (hostObject.cloudName) {
    return hostObject.cloudName
  }

  let detectName
  let modelName
  if (hostObject.detect) {
    let detect = hostObject.detect
    if (_.isString(detect)) try {
      detect = JSON.parse(detect)
    } catch(err) { }

    detectName = _.get(detect, 'cloud.name') || _.get(detect, 'bonjour.name')
    if (detectName)
      return detectName
    else
      detectName = detect.name

    modelName = detect.model
  }

  const name = hostObject.dhcpName
    || hostObject['dnsmasq.dhcp.leaseName']
    || hostObject.bonjourName
    || hostObject.sambaName
    // hostname doesn't seem to be assigned anywhere, on App, this actually has the highest priority
    || hostObject.hostname
    || hostObject.nbtName
    // below 2 mostly from user-agent now
    || detectName
    || modelName
    || hostObject.modelName // from SSDP

  if (name) return name

  if (hostObject.macVendor != null && hostObject.macVendor !== 'Unknown') {
    return hostObject.macVendor
  }

  // all of the clients we have show IP together with name, this doesn't make sense anymore
  // if (hostObject.ipv4Addr)
  //   return hostObject.ipv4Addr

  // if (hostObject.ipv6Addr) {
  //   let v6Addrs = hostObject.ipv6Addr || [];
  //   if (_.isString(v6Addrs)) {
  //     try {
  //       v6Addrs = JSON.parse(v6Addrs);
  //     } catch (err) { }
  //   }
  //   return v6Addrs[0]
  // }

  return undefined;
}

function delay(t) {
  return new Promise(function (resolve) {
    setTimeout(resolve, t);
  });
}

const keysToRedact = new Set(["password", "passwd", "passhash", "psk", "key", "psks", "secret", "private_key_pass", "privateKey", "presharedKey", "keypass", "serverKey", "serverCA", "pass", "ddnsToken", "jwtToken", "token", "bearer",
  // hostapd params and wpa_supplicant networks carry these by name, same list as firerouter's logger
  "wpa_passphrase", "wpa_psk", "sae_password", "wep_key0", "wep_key1", "wep_key2", "wep_key3",
  "auth_server_shared_secret", "acct_server_shared_secret", "private_key_passwd",
  // OpenConnect VPN client OTP seed
  "mfaSeed",
  "authKey", "identitySecret", "hostKey", "appSecret", "nonce",
  // MAC pseudonyms: a log line or an upload must not pair them with the MACs they hide
  "hmid", "p.device.hmid",
  // account and MSP operator emails, a log line has no use for them
  "email",
  // short license id, the pairing key is built from it
  "SUUID",
  // IPsec client PKCS#12 bundle, holds the client private key
  "client.p12"]);
const REDACTED = "*** redacted ***";
// log output keeps only a prefix of these ids; an id used as an object key is not masked
const keysToMaskId = new Set(["license", "UUID", "EID", "LICENSE"]);
const REDACTED_CHANGED = "*** redacted, changed ***";
// bounds the walk on huge objects; past it the argument is dropped rather than printed unredacted
const REDACT_NODE_BUDGET = 10000;
const TOO_LARGE = new Error("redact budget exceeded");

function redactCopy(obj) {
  if (Array.isArray(obj))
    return obj.slice();
  if (obj instanceof Error) {
    // keep it a real Error so inspect still prints the stack
    const err = new Error(obj.message);
    Object.defineProperty(err, "stack", { value: obj.stack, writable: true, configurable: true });
    return Object.assign(err, obj);
  }
  return Object.assign({}, obj);
}

function redactCount(state) {
  if (++state.nodes > REDACT_NODE_BUDGET)
    throw TOO_LARGE;
}

// everything under a redacted key, keeping its shape
function redactAll(v, state) {
  if (v === null || typeof v !== "object" || ArrayBuffer.isView(v) || state.inProgress.has(v))
    return REDACTED;
  redactCount(state);
  state.inProgress.add(v);
  const out = Array.isArray(v) ? v.map(e => redactAll(e, state)) : {};
  if (!Array.isArray(v))
    for (const key of Object.keys(v))
      out[key] = redactAll(v[key], state);
  state.inProgress.delete(v);
  return out;
}

// copy-on-write: only the path to a redacted key is copied, an object without secrets is returned as is
function redactWalk(obj, state) {
  if (obj === null || typeof obj !== "object" || ArrayBuffer.isView(obj))
    return obj;
  if (state.done.has(obj))
    return state.done.get(obj);
  // a cycle back into an object being walked: its original may hold secrets not yet masked
  if (state.inProgress.has(obj))
    return "[Circular]";
  redactCount(state);
  state.inProgress.add(obj);
  let copy = null;
  for (const key of Object.keys(obj)) {
    const v = obj[key];
    let nv;
    if (keysToRedact.has(key))
      nv = redactAll(v, state);
    else if (state.maskIds && keysToMaskId.has(key) && typeof v === "string")
      nv = maskId(v);
    else
      nv = redactWalk(v, state);
    if (nv !== v) {
      if (!copy)
        copy = redactCopy(obj);
      copy[key] = nv;
    }
  }
  state.inProgress.delete(obj);
  const result = copy || obj;
  state.done.set(obj, result);
  return result;
}

// masks every field named in keysToRedact at any depth, in plain objects, arrays, errors and class instances;
// maskIds also cuts the ids in keysToMaskId to a prefix, for log text only, not for data that is stored
function redactLog(obj, { maskIds = false } = {}) {
  try {
    return redactWalk(obj, { done: new Map(), inProgress: new Set(), nodes: 0, maskIds });
  } catch (err) {
    if (err === TOO_LARGE)
      return "*** too large to redact, not logged ***";
    throw err;
  }
}

// masks a before and after value together: a secret that changed is masked apart from one that did not,
// so a reader comparing the two (MSP activity) still sees which changed
const isContainer = (v) => _.isPlainObject(v) || Array.isArray(v);
const emptyLike = (v) => Array.isArray(v) ? [] : {};

function redactPairWalk(a, b, state) {
  if (!isContainer(a) && !isContainer(b))
    return [a, b];
  // an added or removed entry: paired with an empty one, so a secret in it shows as changed
  if (a === undefined)
    return [a, redactPairWalk(emptyLike(b), b, state)[1]];
  if (b === undefined)
    return [redactPairWalk(a, emptyLike(a), state)[0], b];
  // shapes differ: nothing to pair, each side masked on its own
  if (!(Array.isArray(a) && Array.isArray(b)) && !(_.isPlainObject(a) && _.isPlainObject(b)))
    return [redactWalk(a, state), redactWalk(b, state)];
  if (state.inProgress.has(a) || state.inProgress.has(b))
    return ["[Circular]", "[Circular]"];
  redactCount(state);
  state.inProgress.add(a);
  state.inProgress.add(b);
  const result = Array.isArray(a) ? redactPairArray(a, b, state) : redactPairObject(a, b, state);
  state.inProgress.delete(a);
  state.inProgress.delete(b);
  return result;
}

function redactPairArray(a, b, state) {
  const out = [[], []];
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const [x, y] = redactPairWalk(a[i], b[i], state);
    if (i < a.length) out[0].push(x);
    if (i < b.length) out[1].push(y);
  }
  return out;
}

function redactPairObject(a, b, state) {
  const ra = {}, rb = {};
  for (const key of _.union(Object.keys(a), Object.keys(b))) {
    let [x, y] = [a[key], b[key]];
    if (keysToRedact.has(key)) {
      const same = _.isEqual(x, y);
      [x, y] = [redactAll(x, state), same ? redactAll(y, state) : REDACTED_CHANGED];
    } else
      [x, y] = redactPairWalk(x, y, state);
    if (_.has(a, key)) ra[key] = x;
    if (_.has(b, key)) rb[key] = y;
  }
  return [ra, rb];
}

function redactPair(before, after) {
  const state = { done: new Map(), inProgress: new Set(), nodes: 0 };
  try {
    // nothing recorded before: no change to tell, the after value is masked as a log line is
    if (_.isNil(before))
      return [before, redactWalk(after, state)];
    return redactPairWalk(before, after, state);
  } catch (err) {
    if (err === TOO_LARGE)
      return ["*** too large to redact, not recorded ***", "*** too large to redact, not recorded ***"];
    throw err;
  }
}

// drops secret fields at any depth, for data that leaves the box rather than a log line
function omitSecrets(obj) {
  if (_.isArray(obj))
    return obj.map(omitSecrets);
  if (!_.isPlainObject(obj))
    return obj;
  const result = {};
  for (const key of Object.keys(obj)) {
    if (!keysToRedact.has(key))
      result[key] = omitSecrets(obj[key]);
  }
  return result;
}

function maskId(id) {
  return typeof id === "string" && id.length > 8 ? id.substring(0, 8) + "*****" : id;
}

// ids this process knows (license uuid, pairing invite id), masked by value in every log line it writes.
// Capped and never evicted, so the ids added first stay; ids past the cap print in full
const MASKED_IDS_LIMIT = 64;
const maskedIds = new Set();
let maskedIdsRegex = null;

function addMaskedIds(...ids) {
  let added = false;
  for (const id of ids) {
    if (typeof id !== "string" || id.length <= 8)
      continue;
    // request uris carry ids encoded
    for (const v of [id, encodeURIComponent(id)]) {
      if (maskedIds.has(v) || maskedIds.size >= MASKED_IDS_LIMIT)
        continue;
      maskedIds.add(v);
      added = true;
    }
  }
  // longest first, so an id that is a prefix of another doesn't leave the rest of the longer one
  if (added)
    maskedIdsRegex = new RegExp(Array.from(maskedIds).sort((a, b) => b.length - a.length).map(_.escapeRegExp).join("|"), "g");
}

function maskKnownIds(str) {
  if (typeof str !== "string" || !maskedIdsRegex)
    return str;
  return str.replace(maskedIdsRegex, m => maskId(m));
}

// JSON text for a log line of an object or a JSON string, secrets redacted and ids in keysToMaskId cut to a
// prefix, for payloads built in another process, whose ids this process never registered
function jsonForLog(v) {
  let obj = v;
  if (typeof v === "string") {
    try {
      obj = JSON.parse(v);
    } catch (err) {
      return maskKnownIds(v);
    }
  }
  const r = redactLog(obj, { maskIds: true });
  return typeof r === "string" ? r : JSON.stringify(r);
}

// pass in function arguments object and returns string with whitespaces
function argumentsToString(v) {
  // convert arguments object to real array
  var args = Array.prototype.slice.call(v);
  try {
    for (var k in args) {
      if (typeof args[k] === "object") {
        args[k] = redactLog(args[k], { maskIds: true });
        if (typeof args[k] === "object")
          args[k] = require('util').inspect(args[k], false, null, true);
      }
    }
  } catch (err) {}
  return maskKnownIds(args.join(" "));
}

function isSimilarHost(h1, h2) {
  if (!h1 || !h2)
    return false;
  const h1Sections = h1.toLowerCase().split('.').reverse();
  const h2Sections = h2.toLowerCase().split('.').reverse();
  // compare at most three sections from root
  const limit = Math.min(h1Sections.length - 1, h2Sections.length - 1, 2);
  for (let i = 0; i <= limit; i++) {
    if (h1Sections[i] !== h2Sections[i])
      return false;
  }
  return true;
}

function isSameOrSubDomain(a, b) {
  if (!_.isString(a) || !_.isString(b)) return false
  const dnA = a.toLowerCase().split('.').reverse().filter(Boolean)
  const dnB = b.toLowerCase().split('.').reverse().filter(Boolean)

  if (dnA.length > dnB.length) return false

  for (const i in dnA) {
    if (dnA[i] != dnB[i]) return false
  }

  return true
}

function formulateHostname(domain, stripWildcardPrefix = true) {
  if (!domain || !_.isString(domain))
    return null;
  if (domain.startsWith("*.") && stripWildcardPrefix)
    domain = domain.substring(2);
  domain = domain.substring(domain.indexOf(':') + 1);
  domain = domain.replace(/\/+/g, '/');
  domain = domain.replace(/^\//, '');
  domain = domain.substring(0, domain.indexOf('/') > 0 ? domain.indexOf('/') : domain.length);
  return domain;
}

function isDomainValid(domain) {
  if (!domain || !_.isString(domain))
    return false;
  return validDomainRegex.test(domain);
}

// what the box actually names local devices under, for every consumer of the stored suffix.
// A suffix stored by an older build was never validated: it gets the same canonicalization the
// hosts file entries get, so the block directive, the hosts file and the app agree on one name,
// and only a value that is still not usable afterwards falls back to the default
function getLocalDomainSuffix(stored) {
  if (!stored || !_.isString(stored))
    return DEFAULT_LOCAL_DOMAIN_SUFFIX;
  const suffix = getCanonicalizedDomainname(stored.replace(/\s+/g, "."));
  return isLocalDomainSuffixValid(suffix) ? suffix : DEFAULT_LOCAL_DOMAIN_SUFFIX;
}

// the local domain suffix, which is interpolated into a dnsmasq directive. On top of the
// character set, dnsmasq's own parser rejects a label longer than 63 or a name longer than
// 253, and a config it rejects stops the DNS service from starting at all
function isLocalDomainSuffixValid(suffix) {
  if (!isDomainValid(suffix) || suffix.length > 253)
    return false;
  return suffix.split(".").every(label => label.length >= 1 && label.length <= 63);
}

// names only the user may publish for a device: localhost, and fire.walla, the box's own name.
// Takes a canonicalized alias
function isReservedLocalHostname(alias) {
  return alias.split(".")[0] === "localhost" || alias === "fire.walla" || alias.endsWith(".fire.walla");
}

// a rule target or a TLS host, i.e. a domain name that may carry a leading "*." wildcard.
// the same shape dnsmasq entries and iptables --tls-host arguments are built from
function isDomainTargetValid(domain) {
  if (!domain || !_.isString(domain))
    return false;
  return isDomainValid(domain.startsWith("*.") ? domain.substring(2) : domain);
}

// a rule field that names something on the box rather than a remote address: a tag uid, a
// network, rule group or wan uuid, an identity guid, a category or a country code. these are
// interpolated into ipset and iptables chain names, and those names are joined into one command
// line that a shell runs as root, so a value is held to what such a name can hold. the colon is
// in the set because it carries the "VC:" wan prefix and the guid namespace.
// "/" is not, even though no shell treats it specially: a rule group or wan uuid also becomes a
// path component of a dnsmasq config file. base64 opens it for a guid alone, because a wireguard
// peer's uid is its base64 public key, and that uid is not used as a path
function isRuleIdValid(id, base64 = false) {
  // a number cannot carry a shell metacharacter whichever way it is stringified
  if (_.isNumber(id))
    return true;
  if (!id || !_.isString(id))
    return false;
  return (base64 ? /^[A-Za-z0-9_:.+/=-]{1,64}$/ : /^[A-Za-z0-9_:.-]{1,64}$/).test(id);
}

// the rule fields below are not names but values iptables matches on. they reach the same
// command line as the id fields isRuleIdValid covers, unquoted, so each is held to what its
// own option can hold

// a value an iptables match or target takes as an address, a port, or a range of either:
// "--ctorigdst", "--ctorigdstport", and the "SNAT --to-source" target. iptables parses several
// spellings of each - a mask, an open ended range, a source port range after the address, a
// hostname or a service name it resolves while the rule is installed - and a rule stored by an
// older build may hold any of them. So the check is on the characters and not on the shape:
// everything in this set is left for iptables itself to take or refuse, and everything outside
// it, a space included, could end the argument and start a command of its own on the line the
// rule is joined into. the first character is held to a narrower set so that the value cannot
// become an option either
function isRuleMatchValueValid(value) {
  if (_.isNumber(value))
    return Number.isFinite(value);
  if (!value || !_.isString(value) || value.length > 255)
    return false;
  return /^[A-Za-z0-9:][A-Za-z0-9.:_/+-]*$/.test(value);
}

// a protocol as "-p" takes it: a name from /etc/protocols, e.g. "tcp", "ipv6-icmp" or "ax.25",
// or a number. the names are not pinned to a list, so a protocol the box does not use today
// still works; the charset alone is what keeps the value off the command line it is joined
// into. the longest name /etc/protocols holds is 15 characters
function isRuleProtocolValid(proto) {
  if (_.isNumber(proto))
    return Number.isInteger(proto) && proto >= 0 && proto <= 255;
  if (!proto || !_.isString(proto))
    return false;
  return /^[A-Za-z0-9][A-Za-z0-9.-]{0,15}$/.test(proto);
}

// a port from 1 to 65535, or a first and a last port joined by separator, given as a number or
// as decimal text. text has no leading zero, which iptables reads as octal or as decimal
// depending on the option and its version, and may have one "+" in front. returns the one plain
// decimal spelling of the port or range, null for anything else
function normalizePortRange(value, separator = ":") {
  if (_.isNumber(value))
    value = String(value);
  if (!_.isString(value))
    return null;
  const ports = value.split(separator);
  if (ports.length > 2 || !ports.every(port => /^\+?[1-9]\d{0,4}$/.test(port) && Number(port) <= 65535))
    return null;
  const numbers = ports.map(Number);
  if (numbers.length === 2 && numbers[0] > numbers[1])
    return null;
  return _.uniq(numbers).join(separator);
}

// the DSCP classes libxt_dscp knows, matched the way it reads them, without case. a numeric
// value is not one of them: it would have to be given to "--dscp" instead
function isDscpClassValid(dscpClass) {
  if (!dscpClass || !_.isString(dscpClass))
    return false;
  return /^(?:BE|EF|CS[0-7]|AF[1-4][1-3])$/i.test(dscpClass);
}

// a category or target list member. unlike a rule target these carry "*" anywhere, not
// only as a leading label, e.g. "*webapp*.tiktok.com" and "vod-hulu-*.media.dssott.com"
function isCategoryDomainValid(domain) {
  if (!domain || !_.isString(domain) || domain.length > 253)
    return false;
  return /^[-_a-zA-Z0-9.*]+$/.test(domain);
}

// Returns true if the policy holds a control character, or an object that could hide one.
// JSON.stringify is used here as a tree walk. The replacer sees raw values, so a line break is
// still a line break, unlike in the stringify output where it has become a backslash and an n.
function objHasControlChar(policy) {
  let found = false;
  JSON.stringify(policy, function (key, value) {
    if (found) return;
    // stringify calls toJSON before the replacer, so what it returns would be scanned instead of
    // the real fields. this[key] is the value before that call
    const original = this[key];
    if (original && typeof original.toJSON === 'function') {
      found = true;
      return;
    }
    if (_.isString(value)) {
      // notes is user input for policy rules and may hold a line break
      const regex = key === "notes" && this === policy
        ? Constants.REGEX_CONTROL_CHARS_MULTILINE : Constants.REGEX_CONTROL_CHARS;
      if (regex.test(value)) found = true;
      return;
    }
    // returning undefined for a leaf drops it from the result, so stringify does not copy or
    // escape it. the result is discarded either way
    return value && typeof value === 'object' ? value : undefined;
  });
  return found;
}

function isValidCommonName(cn) {
  if (!cn || typeof cn !== 'string') return false;
  return /^[a-zA-Z0-9]{1,32}$/.test(cn);
}

function generateStrictDateTs(ts) {
  const now = ts ? new Date(ts) : new Date();
  const offset = now.getTimezoneOffset(); // in mins
  const timeWithTimezoneOffset = now - offset * 60 * 1000;
  const beginOfDate = Math.floor(timeWithTimezoneOffset / 1000 / 3600 / 24) * 3600 * 24 * 1000;
  const beginTs = beginOfDate + offset * 60 * 1000;
  const endTs = beginTs + 24 * 60 * 60 * 1000;
  return {
    beginTs, endTs
  }
}

function isHashDomain(domain) {
  if (!domain || !_.isString(domain))
    return false;
  // a sha256 digest in standard base64: 32 bytes always encode to 43 characters plus one pad
  return /^[A-Za-z0-9+/]{43}=$/.test(domain)
}

class LineSplitter extends stream.Transform {
  constructor() {
    super({ writableObjectMode: true });
    this.remaining = "";
  }

  _transform(chunk, encoding, done) {
    let data = chunk.toString();
    if (this.remaining) {
      data = this.remaining + data;
    }
    let lines = data.split("\n");
    this.remaining = lines[lines.length - 1];

    for (let i = 0; i < lines.length - 1; i++) {
      this.push(lines[i]);
    }
    done();
  }

  _flush(done) {
    if (this.remaining) {
      this.push(this.remaining);
    }

    this.remaining = "";
    done();
  }
}

function compactTime(ts) {
  return moment(ts * 1000).local().format('MMMDD HH:mm') + ' (' + ts + ')'
}

async function fileExist(path) {
  try {
    return (await fsp.stat(path)).isFile()
  } catch(err) {
    if (err.code !== 'ENOENT') throw err;
    return false;
  }
}

async function fileTouch(path) {
  try {
    const time = Date.now() / 1000
    await fsp.utimes(path, time, time)
  } catch(err) {
    if (err.code !== 'ENOENT') throw err;
    const fh = await fsp.open(path, 'a');
    await fh.close();
  }
}

async function fileRemove(path) {
  try {
    await fsp.unlink(path);
  } catch (err) {
    if (err.code !== 'ENOENT') throw err;
  }
}

async function batchKeyExists(keys, batchSize) {
  const rclient = require('./redis_manager.js').getRedisClient()
  const validChunks = []
  for (const chunk of _.chunk(keys, batchSize)) {
    const batch = rclient.batch()
    chunk.forEach(key => batch.exists(key))
    const results = await batch.execAsync()
    validChunks.push(chunk.filter((ele, i) => results[i] && !(results[i] instanceof Error)))
  }
  return _.flatten(validChunks)
}

function difference(obj1, obj2) {
  return _.uniq(_diff(obj1, obj2).concat(_diff(obj2, obj1)));
}

// networks (LAN/WAN, an interface with meta.type) added, removed or changed between two network configs,
// matched by meta.uuid, so a deleted LAN reads as removed instead of a whole interface section in the diff
function networkChanges(orig, next) {
  const networks = (config) => {
    const result = {};
    for (const intfs of _.values(_.get(config, "interface")))
      for (const [intf, conf] of Object.entries(intfs || {}))
        // a default config saved before the first App save has no uuid yet, keyed by its interface then
        if (_.get(conf, "meta.type")) result[_.get(conf, "meta.uuid") || `intf:${intf}`] = { intf, conf };
    return result;
  };
  const brief = ({ intf, conf }) => _.omitBy({ intf, type: conf.meta.type, name: conf.meta.name, uuid: conf.meta.uuid }, _.isNil);
  const before = networks(orig);
  const after = networks(next);
  // the save that gives a network its uuid does not add it
  for (const uuid of Object.keys(after)) {
    const unnamed = `intf:${after[uuid].intf}`;
    if (!before[uuid] && before[unnamed]) { before[uuid] = before[unnamed]; delete before[unnamed]; }
  }
  const added = _.difference(Object.keys(after), Object.keys(before));
  const removed = _.difference(Object.keys(before), Object.keys(after));
  // a NAT entry to a network added or removed in this save belongs to that network, not to the other end
  const addedOrRemoved = new Set(added.map(uuid => after[uuid].intf).concat(removed.map(uuid => before[uuid].intf)));
  // NAT entries are keyed by plugin and name their interfaces in in/out
  const natOf = (config, intf) => _.pickBy(_.get(config, "nat") || {}, e =>
    (_.get(e, "in") === intf && !addedOrRemoved.has(_.get(e, "out"))) || (_.get(e, "out") === intf && !addedOrRemoved.has(_.get(e, "in"))));
  // a WAN's part in the default route: failover order and backup, or its load-balance weight
  const defaultRouteOf = (config, intf) => {
    const route = _.get(config, "routing.global.default");
    if (!_.isPlainObject(route)) return null;
    const order = _.isArray(route.viaIntfs) ? route.viaIntfs : [route.viaIntf, route.viaIntf2].filter(Boolean);
    const hop = _.find(_.isArray(route.nextHops) ? route.nextHops : [], h => _.get(h, "viaIntf") === intf);
    const backup = _.castArray(_.get(route, "backup.viaIntfs") || []).includes(intf);
    if (!hop && !order.includes(intf) && !backup) return null;
    return { type: route.type, seq: order.indexOf(intf), weight: _.get(hop, "weight"), backup };
  };
  // false, "" or null where a field was missing is a change too (allowOnFirewall: false closes the port)
  const changedKeys = (a, b) => _.union(_.keys(a), _.keys(b)).filter(k => !_.isEqual(_.get(a, [k]), _.get(b, [k])));
  const changed = [];
  for (const uuid of _.intersection(Object.keys(before), Object.keys(after))) {
    const { intf: oldIntf, conf: oldConf } = before[uuid];
    const { intf, conf } = after[uuid];
    // a uuid given by this save is not an edit
    const fields = changedKeys(conf, _.get(oldConf, "meta.uuid") ? oldConf : _.set(_.cloneDeep(oldConf), "meta.uuid", uuid));
    if (!_.isEqual(natOf(orig, oldIntf), natOf(next, intf))) fields.push("nat");
    if (!_.isEqual(defaultRouteOf(orig, oldIntf), defaultRouteOf(next, intf))) fields.push("routing");
    // sections keyed by the interface (dhcp, dns, ...) belong to the network too
    for (const section of _.union(_.keys(orig), _.keys(next)).filter(k => !["interface", "nat"].includes(k)))
      if (!_.isEqual(_.get(orig, [section, oldIntf]), _.get(next, [section, intf]))) fields.push(section);
    // moved to another interface: oldIntf, not a field, as "intf" is also a bridge's port list
    if (!fields.length && oldIntf === intf) continue;
    const entry = Object.assign(brief(after[uuid]), { fields: _.uniq(fields) });
    if (oldIntf !== intf) entry.oldIntf = oldIntf;
    const oldName = _.get(oldConf, "meta.name");
    if (oldName !== entry.name && !_.isNil(oldName)) entry.oldName = oldName;
    changed.push(entry);
  }
  return _.pickBy({
    added: added.map(uuid => brief(after[uuid])),
    removed: removed.map(uuid => brief(before[uuid])),
    changed
  }, list => list.length);
}

// value with meta.uuid dropped where orig has the same interface without one
function withoutNewUuids(value, orig) {
  const copy = _.cloneDeep(value);
  for (const [family, intfs] of Object.entries(_.get(copy, "interface") || {}))
    for (const [intf, conf] of Object.entries(intfs || {}))
      if (_.has(conf, "meta.uuid") && _.has(orig, ["interface", family, intf]) && !_.has(orig, ["interface", family, intf, "meta", "uuid"]))
        delete conf.meta.uuid;
  return copy;
}

// ids of the devices, groups/users, rules and alarms an app request points to, by kind
// parsers: isMac, and tag (a rule tag string to {type, uid}) and devicePort ({mac}) as rule enforcement reads them
// what the action history keeps of an alarm a record points to, with the rule or mute it was handled by
function alarmRef(alarm) {
  return _.pick(alarm, ['type', 'timestamp', 'p.device.mac', 'p.device.name', 'p.dest.name', 'result', 'result_policy', 'result_exception']);
}

function requestRefIds(item, target, value, parsers) {
  const { isMac, tag: parseTag, devicePort: parseDevicePort } = parsers;
  const ids = { host: new Set(), tag: new Set(), policy: new Set(), alarm: new Set(), network: new Set(), category: new Set() };
  const v = _.isPlainObject(value) ? value : {};
  const prefixed = (p) => _.isString(item) && item.startsWith(p);
  const addHost = (mac) => { if (_.isString(mac) && isMac(mac)) ids.host.add(mac.toUpperCase()); };
  const addScope = (s) => {
    if (!_.isString(s)) return;
    const parsed = parseTag && parseTag(s);
    if (parsed) (parsed.type === "intf" ? ids.network : ids.tag).add(String(parsed.uid));
    else if (s.startsWith("network:")) ids.network.add(s.substring(8));
    else addHost(s);
  };
  const addId = (set, id) => { if (!_.isNil(id) && id !== "") set.add(String(id)); };
  // a rule's scope and tags, and a target that names a device or group
  const addRule = (r) => {
    if (!_.isPlainObject(r)) return;
    for (const s of _.castArray(r.tag || [])) addScope(s);
    for (const s of _.castArray(r.scope || [])) addScope(s);
    // a route rule's WAN, not a VPN client or a VPN group (VC:, VWG:)
    if (_.isString(r.wanUUID) && !r.wanUUID.includes(":")) ids.network.add(r.wanUUID);
    if (!_.isString(r.target)) return;
    if (r.type === "category") ids.category.add(r.target);
    if (r.type === "mac" || r.type === "device") addHost(r.target);
    else if (r.type === "devicePort" && parseDevicePort) addHost(_.get(parseDevicePort(r.target), "mac"));
    else if (r.type === "tag") addScope(r.target.includes(":") ? r.target : `tag:${r.target}`);
    // a device rule can name more devices (PolicyDisturbManager)
    if (r.type === "device") _.castArray(r.targets || []).forEach(addHost);
  };
  addScope(target);
  // "tag" set targets the bare uid
  if (item === "tag" && _.isString(target) && !target.startsWith("tag:")) ids.tag.add(target);
  if (prefixed("policy:")) addRule(v);
  else {
    for (const s of _.castArray(v.tag || [])) addScope(s);
    for (const s of _.castArray(v.scope || [])) addScope(s);
  }
  if (item === "policy") {
    // group/user membership is a list of bare uids
    for (const uid of _.castArray(v.tags || []).concat(_.castArray(v.userTags || [])))
      addId(ids.tag, _.isString(uid) && uid.startsWith("tag:") ? uid.substring(4) : uid);
    const toMac = _.get(v, "portforward.toMac");
    if (_.isString(toMac) && isMac(toMac)) ids.host.add(toMac.toUpperCase());
  }
  if (prefixed("tag:")) addId(ids.tag, v.uid);
  // a target list (custom category) command names it
  if (/CustomizedCategory$|IncludeDomain$|ExcludeDomain$|^updateIncludedElements$|^deleteCategory$/.test(item)) addId(ids.category, v.category);
  // host:identify takes a list of MACs
  if (prefixed("host:") || item === "setManualSpoof") _.castArray(v.mac || []).forEach(addHost);
  if (item === "host:create") addHost(_.get(v, "host.mac"));
  if (item === "staBssSteer") addHost(v.staMAC);
  // a device mute names the device by the alarm key
  if (prefixed("exception:")) {
    addHost(v["p.device.mac"]);
    // a mute for groups or users
    for (const c of Object.values(Constants.TAG_TYPE_MAP)) _.castArray(v[c.alarmIdKey] || []).forEach(uid => addId(ids.tag, uid));
  }
  if (prefixed("policy:")) {
    // a batch's new and changed rules carry their own scope
    for (const r of _.castArray(_.get(v, "actions.create") || []).concat(_.castArray(_.get(v, "actions.update") || []))) addRule(r);
    const actions = _.castArray(_.get(v, "actions.delete") || []).concat(_.castArray(_.get(v, "actions.update") || []));
    // a create copying a rule carries the old pid, the new rule does not depend on it
    for (const p of [item === "policy:create" ? null : v.pid, v.policyID, ..._.castArray(v.policyIDs || []), ...actions])
      addId(ids.policy, _.isPlainObject(p) ? p.pid : p);
  }
  if (prefixed("alarm:")) {
    for (const aid of [v.alarmID, ..._.castArray(v.alarmIDs || [])]) addId(ids.alarm, aid);
    // the device or group a rule or allow made from an alarm is set to (AlarmManager2.buildPolicyFromAlarm)
    const info = _.isPlainObject(v.info) ? v.info : {};
    addHost(info.device);
    // a rule on a device port names the device in its target
    if (info.type === "devicePort" && _.isString(info.target) && parseDevicePort) addHost(_.get(parseDevicePort(info.target), "mac"));
    // a bare uid per type for a rule, a list of prefixed ones for a mute (AlarmManager2.createException)
    for (const c of Object.values(Constants.TAG_TYPE_MAP))
      for (const t of _.castArray(info[c.ruleTagPrefix.slice(0, -1)] || [])) _.isString(t) && t.includes(":") ? addScope(t) : addId(ids.tag, t);
  }
  return _.mapValues(ids, set => [...set]);
}

// check if a value is the default value
function _isDefaultValue(v) {
  return v === undefined || v === null || v === false || v === "";
}

function _diff(obj1, obj2) {
  if (!obj1 || !_.isObject(obj1)) {
    return [];
  }
  if (!obj2 || !_.isObject(obj2)) {
    // obj2 has no properties at all; only non-default values count as differences
    return Object.keys(obj1).filter(key => !_isDefaultValue(obj1[key]));
  }
  return _.reduce(obj1, function(result, value, key) {
    const other = _.has(obj2, key) ? obj2[key] : undefined;
    // both sides are absent/default -> considered equal
    if (_isDefaultValue(value) && _isDefaultValue(other)) {
      return result;
    }
    return _.isEqual(value, other) ?
        result : result.concat(key);
  }, []);
}

function _extractVersion(ver) {
  let v = ver.match(validVersionRegex);
  if (!v) return "";
  return v[0];
}

// build number after the version: iOS "1.71-41", Android "1.71 (23)", MSP "2.13.0(116)"
function extractBuild(ver) {
  const m = ver.match(/^[0-9.]+\s*[-(]\s*(\d+)/);
  return m ? parseInt(m[1]) : null;
}

// check if ver1 < ver2, the build number decides only when the versions are equal and both carry one
function versionCompare(ver1, ver2) {
  const v1 = _extractVersion(ver1).split('.');
  const v2 = _extractVersion(ver2).split('.');

  for (let i = 0; i < v1.length && i < v2.length; i++){
    if (parseInt(v1[i]) > parseInt(v2[i])) return false;
    if (parseInt(v1[i]) < parseInt(v2[i])) return true;
  }
  if (v1.length > v2.length) return false;
  if (v1.length == v2.length) {
    const b1 = extractBuild(ver1);
    const b2 = extractBuild(ver2);
    return b1 !== null && b2 !== null && b1 < b2;
  }
  return true;
}

// wait for condition till timeout
function waitFor(condition, timeout=3000) {
  const deadline = Date.now() + timeout;
  const poll = (resolve, reject) => {
    if(condition()) resolve();
    else if (Date.now() >= deadline) reject(`exceeded timeout of ${timeout} ms`); // timeout reject
    else setTimeout( _ => poll(resolve, reject), 800);
  }
  return new Promise(poll);
}

/* wrap a promise with timeout
 * reject with error if timeout
 * example:
 *   withTimeout(exampleAsyncFunction(), 2000).then(result => {
 *     console.log(result);
 *   }).catch(err => {
 *     console.error(err);
 *   });
 */
async function withTimeout(promise, timeout) {
  return Promise.race([
    promise,
    new Promise((_, reject) =>
      setTimeout(() => reject(new Error('Operation timed out')), timeout)
    ),
  ]);
}

// run a command whose stdout/stderr is not needed and may be large enough to
// exceed child_process's maxBuffer if captured (exec/execFile always buffer
// output in memory); stdio is fully ignored so it's discarded at the OS level
function spawnQuiet(command, args) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { stdio: 'ignore' });
    child.on('error', reject);
    child.on('exit', (code, signal) => {
      if (code === 0)
        resolve();
      else
        reject(new Error(`${command} ${args.join(' ')} exited with code ${code}${signal ? `, signal ${signal}` : ''}`));
    });
  });
}

// On Node 24 a plain gc() keeps freed old-space pages pooled; only a last-resort GC returns them,
// as Node 12 does after any full GC. The `flavor` option exists from V8 12.3, and V8 before 7.9
// runs a minor GC for any argument.
const lastResortGCSupported = !versionCompare(process.versions.v8, '12.3');

// returns false when the process runs without --expose-gc
function gc() {
  if (!global.gc) return false;
  if (lastResortGCSupported)
    global.gc({ type: 'major', execution: 'sync', flavor: 'last-resort' });
  else
    global.gc();
  return true;
}

// whether ip lies in subnet, a CIDR or a bare address; false across address families or on invalid input
function isIpInSubnet(ip, subnet) {
  if (!_.isString(ip) || !_.isString(subnet)) return false;
  for (const AddressClass of [Address4, Address6]) {
    const net = new AddressClass(subnet);
    if (net.isValid()) {
      const addr = new AddressClass(ip);
      return addr.isValid() && addr.isInSubnet(net);
    }
  }
  return false;
}

module.exports = {
  alarmRef,
  extend,
  getPreferredBName,
  getPreferredName,
  delay,
  difference,
  isPlainIP,
  isDnsServer,
  networkChanges,
  withoutNewUuids,
  requestRefIds,
  versionCompare,
  argumentsToString,
  redactLog,
  redactPair,
  maskId,
  addMaskedIds,
  maskKnownIds,
  jsonForLog,
  omitSecrets,
  isSimilarHost,
  isSameOrSubDomain,
  formulateHostname,
  isDomainValid,
  isLocalDomainSuffixValid,
  getLocalDomainSuffix,
  isReservedLocalHostname,
  isDomainTargetValid,
  isCategoryDomainValid,
  isRuleIdValid,
  isRuleMatchValueValid,
  isRuleProtocolValid,
  normalizePortRange,
  isDscpClassValid,
  isIpInSubnet,
  hasControlChar: objHasControlChar,
  generateStrictDateTs,
  isHashDomain,
  LineSplitter,
  compactTime,
  fileExist,
  fileTouch,
  fileRemove,
  batchKeyExists,
  waitFor,
  withTimeout,
  spawnQuiet,
  isValidCommonName,
  gc,
};
