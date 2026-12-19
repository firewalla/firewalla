'use strict';

const MAGIC0 = 0x89;
const MAGIC1 = 0x46;
const MAGIC2 = 0x57;
const MAGIC3 = 0x46;
const VERSION = 1;
const HEADER = 64;
const JSON_MODE = 0x80;
const MAX48 = 0xffffffffffff;

const FD = ['in', 'out', 'lo'];
const PR = ['tcp', 'udp'];
const LTYPE = ['mac', 'vpn'];

const hasOwn = Object.prototype.hasOwnProperty;

function fdCode(v) {
  switch (v) {
    case 'in': return 0;
    case 'out': return 1;
    case 'lo': return 2;
    default: return -1;
  }
}

function prCode(v) {
  switch (v) {
    case 'tcp': return 0;
    case 'udp': return 1;
    default: return -1;
  }
}

function ltCode(v) {
  switch (v) {
    case 'mac': return 0;
    case 'vpn': return 1;
    default: return -1;
  }
}

function isBase(k) {
  switch (k) {
    case 'ts':
    case '_ts':
    case 'sh':
    case 'dh':
    case 'ob':
    case 'rb':
    case 'ct':
    case 'fd':
    case 'lh':
    case 'intf':
    case 'du':
    case 'pr':
    case 'ltype':
      return true;
    default:
      return false;
  }
}

/* Return canonical IPv4 as uint32, or -1. */
function parseIPv4(s) {
  if (typeof s !== 'string') return -1;

  const len = s.length;
  let pos = 0;
  let ip = 0;

  for (let part = 0; part < 4; part++) {
    if (pos >= len) return -1;

    const start = pos;
    let value = 0;
    let digits = 0;

    while (pos < len) {
      const c = s.charCodeAt(pos);
      if (c < 48 || c > 57) break;

      value = value * 10 + c - 48;
      if (value > 255 || ++digits > 3) return -1;
      pos++;
    }

    if (!digits) return -1;

    /* Reject non-canonical leading zeroes. */
    if (digits > 1 && s.charCodeAt(start) === 48) return -1;

    ip = ip * 256 + value;

    if (part < 3) {
      if (pos >= len || s.charCodeAt(pos) !== 46) return -1;
      pos++;
    }
  }

  if (pos !== len) return -1;
  return ip >>> 0;
}

function hasUnpairedSurrogate(s) {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);

    if (c >= 0xd800 && c <= 0xdbff) {
      if (++i >= s.length) return true;
      const d = s.charCodeAt(i);
      if (d < 0xdc00 || d > 0xdfff) return true;
    } else if (c >= 0xdc00 && c <= 0xdfff) {
      return true;
    }
  }

  return false;
}

function fallback(flow) {
  const json = JSON.stringify(flow);
  if (typeof json !== 'string') throw new TypeError('flow is not JSON serializable');
  return Buffer.from(json, 'utf8');
}

function encodeFlow(flow) {
  if (!flow || typeof flow !== 'object') return fallback(flow);

  const sh = parseIPv4(flow.sh);
  const dh = parseIPv4(flow.dh);

  const fd = fdCode(flow.fd);
  const pr = prCode(flow.pr);
  const lt = ltCode(flow.ltype);

  const ob = flow.ob;
  const rb = flow.rb;
  const ct = flow.ct;

  if (
    !Number.isFinite(flow.ts) ||
    !Number.isFinite(flow._ts) ||
    !Number.isFinite(flow.du) ||
    !Number.isSafeInteger(ob) || ob < 0 || ob > MAX48 ||
    !Number.isSafeInteger(rb) || rb < 0 || rb > MAX48 ||
    !Number.isSafeInteger(ct) || ct < 0 || ct > MAX48 ||
    sh < 0 ||
    dh < 0 ||
    fd < 0 ||
    pr < 0 ||
    lt < 0 ||
    (flow.lh !== flow.sh && flow.lh !== flow.dh) ||
    typeof flow.intf !== 'string' ||
    hasUnpairedSurrogate(flow.intf)
  ) {
    return fallback(flow);
  }

  const intfLen = Buffer.byteLength(flow.intf);
  if (intfLen > 255) return fallback(flow);

  let extra = null;

  for (const k in flow) {
    if (!hasOwn.call(flow, k) || isBase(k)) continue;
    if (extra === null) extra = {};
    extra[k] = flow[k];
  }

  const extraJSON = extra === null ? '' : JSON.stringify(extra);
  const extraLen = Buffer.byteLength(extraJSON);

  const b = Buffer.allocUnsafe(HEADER + intfLen + extraLen);

  b[0] = MAGIC0;
  b[1] = MAGIC1;
  b[2] = MAGIC2;
  b[3] = MAGIC3;
  b[4] = VERSION;

  b[5] =
    fd |
    (pr << 2) |
    (lt << 3) |
    ((flow.lh === flow.dh ? 1 : 0) << 4);

  b[6] = intfLen;
  b[7] = 0;

  b.writeDoubleBE(flow.ts, 8);
  b.writeDoubleBE(flow._ts, 16);
  b.writeDoubleBE(flow.du, 24);

  b.writeUIntBE(ob, 32, 6);
  b.writeUIntBE(rb, 38, 6);
  b.writeUIntBE(ct, 44, 6);

  b.writeUInt32BE(sh, 50);
  b.writeUInt32BE(dh, 54);

  b[58] = 0;
  b[59] = 0;

  b.writeUInt32BE(extraLen, 60);

  b.write(flow.intf, HEADER, intfLen, 'utf8');

  if (extraLen) {
    b.write(extraJSON, HEADER + intfLen, extraLen, 'utf8');
  }

  return b;
}

function validPacked(b) {
  return (
    Buffer.isBuffer(b) &&
    b.length >= 6 &&
    b[0] === MAGIC0 &&
    b[1] === MAGIC1 &&
    b[2] === MAGIC2 &&
    b[3] === MAGIC3 &&
    b[4] === VERSION
  );
}

function ipString(b, o) {
  return (
    b[o] + '.' +
    b[o + 1] + '.' +
    b[o + 2] + '.' +
    b[o + 3]
  );
}

class FlowView {
  constructor(b) {
    if (!validPacked(b) || b.length < HEADER || (b[5] & JSON_MODE)) {
      throw new Error('invalid packed flow');
    }
    this.b = b;
  }

  get ts() { return this.b.readDoubleBE(8); }
  get _ts() { return this.b.readDoubleBE(16); }
  get du() { return this.b.readDoubleBE(24); }

  get ob() { return this.b.readUIntBE(32, 6); }
  get rb() { return this.b.readUIntBE(38, 6); }
  get ct() { return this.b.readUIntBE(44, 6); }

  get fd() { return FD[this.b[5] & 3]; }
  get pr() { return PR[(this.b[5] >> 2) & 1]; }
  get ltype() { return LTYPE[(this.b[5] >> 3) & 1]; }

  get sh() { return ipString(this.b, 50); }
  get dh() { return ipString(this.b, 54); }

  get lh() {
    return ((this.b[5] >> 4) & 1) ? this.dh : this.sh;
  }

  get intf() {
    const end = HEADER + this.b[6];
    return this.b.toString('utf8', HEADER, end);
  }

  get extras() {
    const len = this.b.readUInt32BE(60);
    if (!len) return null;

    const start = HEADER + this.b[6];
    return JSON.parse(this.b.toString('utf8', start, start + len));
  }

  toObject() {
    return decodePacked(this.b);
  }
}

function decodePacked(b) {
  const flags = b[5];
  const intfLen = b[6];

  const sh = ipString(b, 50);
  const dh = ipString(b, 54);

  const o = {
    ts: b.readDoubleBE(8),
    _ts: b.readDoubleBE(16),
    sh,
    dh,
    ob: b.readUIntBE(32, 6),
    rb: b.readUIntBE(38, 6),
    ct: b.readUIntBE(44, 6),
    fd: FD[flags & 3],
    lh: ((flags >> 4) & 1) ? dh : sh,
    intf: b.toString('utf8', HEADER, HEADER + intfLen),
    du: b.readDoubleBE(24),
    pr: PR[(flags >> 2) & 1],
    ltype: LTYPE[(flags >> 3) & 1]
  };

  const extraLen = b.readUInt32BE(60);

  if (extraLen) {
    const start = HEADER + intfLen;
    const extra = JSON.parse(
      b.toString('utf8', start, start + extraLen)
    );

    Object.assign(o, extra);
  }

  return o;
}

function decodeFlow(b, lazy = false) {
  if (!Buffer.isBuffer(b)) throw new TypeError('Flow member must be a Buffer');
  const magic = b.length >= 4 && b[0] === MAGIC0 && b[1] === MAGIC1 &&
    b[2] === MAGIC2 && b[3] === MAGIC3;
  if (!magic) return JSON.parse(b.toString('utf8'));
  if (b.length < 6 || b[4] !== VERSION) throw new Error('Unsupported packed flow version');

  if (b[5] & JSON_MODE) {
    return JSON.parse(b.toString('utf8', 6));
  }

  if (b.length < HEADER) throw new Error('Truncated packed flow header');
  if (HEADER + b[6] + b.readUInt32BE(60) !== b.length)
    throw new Error('Invalid packed flow length');

  return lazy ? new FlowView(b) : decodePacked(b);
}

module.exports = {
  encodeFlow,
  decodeFlow,
  FlowView
};
