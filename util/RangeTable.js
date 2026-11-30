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

// Maps an IP address to a 32-bit value through sorted range starts. A range ends where the next
// one starts, and value 0 means "no data", so every table has a row at address 0.

const MAGIC = 'FWRT';
const VERSION = 1;
const HEADER_SIZE = 48;       // magic 4, version 1, family 1, reserved 2, n 4, m 4, source hash 32
const DIRECTORY_SIZE = 65537; // one entry per top 16 bits, plus the end of the last one
// main-level value of an IPv6 /64 that is divided further: the answer is in the second level
const SPLIT = 0xFFFFFFFF;

function hexValue(c) {
  if (c >= 48 && c <= 57) return c - 48;
  if (c >= 97 && c <= 102) return c - 87;
  if (c >= 65 && c <= 70) return c - 55;
  return -1;
}

function copyArray(buf, offset, array) {
  buf.copy(Buffer.from(array.buffer, array.byteOffset, array.byteLength), 0, offset, offset + array.byteLength);
  return offset + array.byteLength;
}

class RangeTable {
  // directory[h] is the first row whose start has h as its top 16 bits; lows holds the other 16 bits
  static v4(directory, lows, values) {
    const table = new RangeTable();
    table.family = 4;
    table.directory = directory;
    table.lows = lows;
    table.values = values;
    return table;
  }

  // mainKeys: the top 64 bits of each start, two words a row. secondKeys: the whole start, four
  // words a row, for the /64s whose main value is SPLIT; each of those has a row at its first address
  static v6(mainKeys, mainValues, secondKeys, secondValues) {
    const table = new RangeTable();
    table.family = 6;
    table.mainKeys = mainKeys;
    table.mainValues = mainValues;
    table.secondKeys = secondKeys;
    table.secondValues = secondValues;
    return table;
  }

  // addr: an unsigned 32-bit number for IPv4, four unsigned 32-bit words for IPv6
  lookup(addr) {
    return this.family === 4 ? this.lookup4(addr) : this.lookup6(addr);
  }

  lookup4(ip) {
    const lows = this.lows;
    const top = ip >>> 16, low = ip & 0xffff;
    let l = this.directory[top], h = this.directory[top + 1];
    while (l < h) {
      const mid = (l + h) >>> 1;
      if (lows[mid] <= low) l = mid + 1; else h = mid;
    }
    // when nothing in this /16 starts at or before ip, the row before it is the range still open
    return l === 0 ? 0 : this.values[l - 1];
  }

  lookup6(words) {
    const keys = this.mainKeys;
    const a0 = words[0], a1 = words[1];
    let l = 0, h = this.mainValues.length;
    while (l < h) {
      const mid = (l + h) >>> 1, k0 = keys[mid * 2];
      if (k0 < a0 || (k0 === a0 && keys[mid * 2 + 1] <= a1)) l = mid + 1; else h = mid;
    }
    if (l === 0) return 0;
    const value = this.mainValues[l - 1];
    return value === SPLIT ? this.lookupSecond(words) : value;
  }

  lookupSecond(words) {
    const keys = this.secondKeys;
    let l = 0, h = this.secondValues.length;
    while (l < h) {
      const mid = (l + h) >>> 1, base = mid * 4;
      let i = 0;
      while (i < 3 && keys[base + i] === words[i]) i++;
      if (keys[base + i] <= words[i]) l = mid + 1; else h = mid;
    }
    if (l === 0) return 0;
    const base = (l - 1) * 4;
    // a row of another /64 means this /64 has no second-level rows at all
    if (keys[base] !== words[0] || keys[base + 1] !== words[1]) return 0;
    return this.secondValues[l - 1];
  }

  // The arrays are written in this machine's byte order: the file is only read back on the box that wrote it.
  // sourceHash: hex sha256 of the data the table was built from
  toBuffer(sourceHash) {
    const arrays = this.family === 4 ?
      [this.directory, this.values, this.lows] :
      [this.mainKeys, this.mainValues, this.secondKeys, this.secondValues];
    const header = Buffer.alloc(HEADER_SIZE);
    header.write(MAGIC, 0, 'latin1');
    header[4] = VERSION;
    header[5] = this.family;
    header.writeUInt32LE(this.family === 4 ? this.values.length : this.mainValues.length, 8);
    header.writeUInt32LE(this.family === 4 ? 0 : this.secondValues.length, 12);
    if (Buffer.from(sourceHash, 'hex').copy(header, 16) !== 32) throw new Error('source hash is not a sha256');
    return Buffer.concat([header].concat(arrays.map(a => Buffer.from(a.buffer, a.byteOffset, a.byteLength))));
  }

  static fromBuffer(buf) {
    if (buf.length < HEADER_SIZE || buf.toString('latin1', 0, 4) !== MAGIC) throw new Error('not a range table');
    if (buf[4] !== VERSION) throw new Error(`unknown range table version ${buf[4]}`);
    const family = buf[5];
    const n = buf.readUInt32LE(8), m = buf.readUInt32LE(12);
    let table;
    if (family === 4) {
      if (buf.length !== HEADER_SIZE + DIRECTORY_SIZE * 4 + n * 6) throw new Error('range table size mismatch');
      table = RangeTable.v4(new Uint32Array(DIRECTORY_SIZE), new Uint16Array(n), new Uint32Array(n));
      let offset = copyArray(buf, HEADER_SIZE, table.directory);
      offset = copyArray(buf, offset, table.values);
      copyArray(buf, offset, table.lows);
      // a lookup reads the rows between two neighbouring entries, so they must stay inside the table
      const directory = table.directory;
      if (directory[0] !== 0 || directory[DIRECTORY_SIZE - 1] !== n) throw new Error('range table directory is invalid');
      for (let i = 1; i < DIRECTORY_SIZE; i++)
        if (directory[i] < directory[i - 1]) throw new Error('range table directory is invalid');
    } else if (family === 6) {
      if (buf.length !== HEADER_SIZE + n * 12 + m * 20) throw new Error('range table size mismatch');
      table = RangeTable.v6(new Uint32Array(n * 2), new Uint32Array(n), new Uint32Array(m * 4), new Uint32Array(m));
      let offset = copyArray(buf, HEADER_SIZE, table.mainKeys);
      offset = copyArray(buf, offset, table.mainValues);
      offset = copyArray(buf, offset, table.secondKeys);
      copyArray(buf, offset, table.secondValues);
    } else {
      throw new Error(`unknown range table family ${family}`);
    }
    table.sourceHash = buf.toString('hex', 16, 48);
    return table;
  }

  // dotted quad to an unsigned 32-bit number, null when it is not one
  static parseIPv4(str) {
    let result = 0, octet = 0, digits = 0, dots = 0;
    for (let i = 0; i < str.length; i++) {
      const c = str.charCodeAt(i);
      if (c === 46) {
        if (digits === 0 || ++dots > 3) return null;
        result = result * 256 + octet;
        octet = 0;
        digits = 0;
      } else if (c >= 48 && c <= 57) {
        if (digits > 0 && octet === 0) return null; // a leading zero reads as octal elsewhere
        octet = octet * 10 + c - 48;
        if (octet > 255) return null;
        digits++;
      } else {
        return null;
      }
    }
    if (dots !== 3 || digits === 0) return null;
    return result * 256 + octet;
  }

  // IPv6 text to four unsigned 32-bit words, null when it is not an address. A zone ("%eth0") is ignored.
  static parseIPv6(str) {
    const zone = str.indexOf('%');
    const s = zone < 0 ? str : str.slice(0, zone);
    const n = s.length;
    const groups = [];
    let gap = -1; // number of groups before "::"
    let i = 0;
    if (n < 2) return null;
    if (s.charCodeAt(0) === 58) {
      if (s.charCodeAt(1) !== 58) return null;
      gap = 0;
      i = 2;
    }
    while (i < n) {
      let value = 0, digits = 0, j = i;
      while (j < n) {
        const h = hexValue(s.charCodeAt(j));
        if (h < 0) break;
        if (++digits > 4) return null;
        value = value * 16 + h;
        j++;
      }
      if (j < n && s.charCodeAt(j) === 46) { // the address ends in a dotted quad
        const v4 = RangeTable.parseIPv4(s.slice(i));
        if (v4 === null) return null;
        groups.push(v4 >>> 16, v4 & 0xffff);
        break;
      }
      if (digits === 0) return null;
      groups.push(value);
      i = j;
      if (i === n) break;
      if (s.charCodeAt(i) !== 58 || ++i === n) return null;
      if (s.charCodeAt(i) === 58) {
        if (gap >= 0) return null;
        gap = groups.length;
        i++;
      }
    }
    if (gap < 0 ? groups.length !== 8 : groups.length > 7) return null;
    if (gap >= 0) groups.splice(gap, 0, ...new Array(8 - groups.length).fill(0));
    return [
      (groups[0] * 65536 + groups[1]), (groups[2] * 65536 + groups[3]),
      (groups[4] * 65536 + groups[5]), (groups[6] * 65536 + groups[7])
    ];
  }
}

RangeTable.SPLIT = SPLIT;

module.exports = RangeTable;
