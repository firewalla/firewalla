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

const RangeTable = require('../../util/RangeTable.js');

// The published IP to ASN map: "ASNM", version, family, range count (u32 LE), then for each range
// three LEB128 varints: gap after the previous range, length - 1, asn. It cannot be searched as it
// is, so it is turned into a RangeTable.
const MAGIC = 'ASNM';
const VERSION = 2;
const HEADER_SIZE = 10;
const MAX_ADDRESS = 0xFFFFFFFF;

class Reader {
  constructor(raw) {
    this.raw = raw;
    this.pos = HEADER_SIZE;
  }

  // a varint that has to fit an IPv4 address or an ASN
  read32() {
    const raw = this.raw;
    let value = 0, scale = 1, b;
    do {
      if (this.pos >= raw.length) throw new Error('ASN map is truncated');
      if (scale > 0x10000000) throw new Error('ASN map has a number that is too large');
      b = raw[this.pos++];
      value += (b & 0x7f) * scale;
      scale *= 128;
    } while (b >= 0x80);
    if (value > MAX_ADDRESS) throw new Error('ASN map has a number that is too large');
    return value;
  }

  // a varint of up to 128 bits into four words, most significant first
  read128(words) {
    const raw = this.raw;
    words[0] = words[1] = words[2] = words[3] = 0;
    for (let shift = 0; ; shift += 7) {
      if (this.pos >= raw.length) throw new Error('ASN map is truncated');
      const b = raw[this.pos++], bits = b & 0x7f;
      const index = 3 - (shift >>> 5), offset = shift & 31;
      // the 7 bits can reach into the next word up when they start above bit 25
      const spill = offset > 25 ? bits >>> (32 - offset) : 0;
      if (index < 0 ? bits : (index === 0 && spill)) throw new Error('ASN map has a number that is too large');
      if (index >= 0) {
        words[index] |= bits << offset;
        if (index > 0) words[index - 1] |= spill;
      }
      if (b < 0x80) return;
    }
  }
}

// sum = a + b, returns the carry out of 128 bits
function add128(a, b, sum) {
  let carry = 0;
  for (let i = 3; i >= 0; i--) {
    const s = a[i] + b[i] + carry;
    sum[i] = s; // a Uint32Array keeps the low 32 bits
    carry = s > MAX_ADDRESS ? 1 : 0;
  }
  return carry;
}

function decodeV4(reader, count) {
  // every range adds its own start and at most one "no ASN" row for the gap before it, plus one row after the last range
  const starts = new Uint32Array(count * 2 + 1), values = new Uint32Array(count * 2 + 1);
  let rows = 0;
  const push = (start, value) => {
    if (rows > 0 && values[rows - 1] === value) return;
    starts[rows] = start;
    values[rows++] = value;
  };
  let next = 0; // the address after the previous range
  for (let k = 0; k < count; k++) {
    const start = next + reader.read32();
    const end = start + reader.read32();
    if (end > MAX_ADDRESS) throw new Error('ASN map has a range outside the address space');
    if (start !== next) push(next, 0);
    push(start, reader.read32());
    next = end + 1;
  }
  if (next <= MAX_ADDRESS) push(next, 0);

  const directory = new Uint32Array(65537), lows = new Uint16Array(rows);
  for (let i = 0; i < rows; i++) {
    lows[i] = starts[i]; // a Uint16Array keeps the low 16 bits
    directory[(starts[i] >>> 16) + 1]++;
  }
  for (let i = 1; i < directory.length; i++) directory[i] += directory[i - 1];
  return RangeTable.v4(directory, lows, values.slice(0, rows));
}

function decodeV6(reader, count) {
  const keys = new Uint32Array((count * 2 + 1) * 4), values = new Uint32Array(count * 2 + 1);
  let rows = 0;
  const push = (start, value) => {
    if (rows > 0 && values[rows - 1] === value) return;
    keys.set(start, rows * 4);
    values[rows++] = value;
  };
  const next = new Uint32Array(4), start = new Uint32Array(4), end = new Uint32Array(4), number = new Uint32Array(4);
  const one = [0, 0, 0, 1];
  let full = false; // the previous range ended at the last address
  for (let k = 0; k < count; k++) {
    reader.read128(number);
    if (full || add128(next, number, start)) throw new Error('ASN map has a range outside the address space');
    reader.read128(number);
    if (add128(start, number, end)) throw new Error('ASN map has a range outside the address space');
    if (start[0] !== next[0] || start[1] !== next[1] || start[2] !== next[2] || start[3] !== next[3]) push(next, 0);
    const asn = reader.read32();
    if (asn === RangeTable.SPLIT) throw new Error('ASN map uses a reserved ASN');
    push(start, asn);
    full = add128(end, one, next) === 1;
  }
  if (!full) push(next, 0);

  // Main level: one row for each start on a /64 boundary. A /64 with a start inside it gets the
  // SPLIT value there and its rows go to the second level, beginning with one at its first address.
  const mainKeys = new Uint32Array((rows * 2 + 1) * 2), mainValues = new Uint32Array(rows * 2 + 1);
  const secondKeys = new Uint32Array(rows * 2 * 4), secondValues = new Uint32Array(rows * 2);
  let mainRows = 0, secondRows = 0;
  const pushMain = (k0, k1, value) => {
    mainKeys[mainRows * 2] = k0;
    mainKeys[mainRows * 2 + 1] = k1;
    mainValues[mainRows++] = value;
  };
  const pushSecond = (k0, k1, k2, k3, value) => {
    const base = secondRows * 4;
    secondKeys[base] = k0;
    secondKeys[base + 1] = k1;
    secondKeys[base + 2] = k2;
    secondKeys[base + 3] = k3;
    secondValues[secondRows++] = value;
  };
  let current = 0; // the value at the end of the previous /64
  for (let i = 0; i < rows;) {
    const k0 = keys[i * 4], k1 = keys[i * 4 + 1];
    let j = i, inside = false;
    for (; j < rows && keys[j * 4] === k0 && keys[j * 4 + 1] === k1; j++)
      if (keys[j * 4 + 2] || keys[j * 4 + 3]) inside = true;
    if (!inside) {
      pushMain(k0, k1, values[i]);
    } else {
      pushMain(k0, k1, RangeTable.SPLIT);
      const startsOnBoundary = !(keys[i * 4 + 2] || keys[i * 4 + 3]);
      pushSecond(k0, k1, 0, 0, startsOnBoundary ? values[i] : current);
      for (let r = startsOnBoundary ? i + 1 : i; r < j; r++)
        pushSecond(k0, k1, keys[r * 4 + 2], keys[r * 4 + 3], values[r]);
      // the range open at the end of this /64 continues into the next one unless a row starts there
      const n1 = k1 === MAX_ADDRESS ? 0 : k1 + 1, n0 = k1 === MAX_ADDRESS ? k0 + 1 : k0;
      if (n0 <= MAX_ADDRESS && !(j < rows && keys[j * 4] === n0 && keys[j * 4 + 1] === n1))
        pushMain(n0, n1, values[j - 1]);
    }
    current = values[j - 1];
    i = j;
  }
  return RangeTable.v6(mainKeys.slice(0, mainRows * 2), mainValues.slice(0, mainRows),
    secondKeys.slice(0, secondRows * 4), secondValues.slice(0, secondRows));
}

// raw: the binary map, after base64 and gzip are removed. Throws on anything it cannot read in full.
function decode(raw) {
  if (raw.length < HEADER_SIZE || raw.toString('latin1', 0, 4) !== MAGIC) throw new Error('not an ASN map');
  if (raw[4] !== VERSION) throw new Error(`unknown ASN map version ${raw[4]}`);
  const family = raw[5];
  if (family !== 4 && family !== 6) throw new Error(`unknown ASN map family ${family}`);
  const count = raw.readUInt32LE(6);
  // a range takes at least three bytes, which bounds what a bad count can make us allocate
  if (count * 3 > raw.length - HEADER_SIZE) throw new Error('ASN map is truncated');
  const reader = new Reader(raw);
  const table = family === 4 ? decodeV4(reader, count) : decodeV6(reader, count);
  if (reader.pos !== raw.length) throw new Error('ASN map has trailing bytes');
  return table;
}

module.exports = { decode };
