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
'use strict'

const chai = require('chai');
const expect = chai.expect;

const RangeTable = require('../util/RangeTable.js');
const { decode } = require('../extension/asn/AsnMapDecoder.js');

const MAX4 = 0xFFFFFFFFn;
const MAX6 = (1n << 128n) - 1n;

function varint(value) {
  const bytes = [];
  let v = BigInt(value);
  do {
    const b = Number(v & 0x7fn);
    v >>= 7n;
    bytes.push(v ? b | 0x80 : b);
  } while (v);
  return bytes;
}

function header(family, count, version = 2) {
  const h = Buffer.alloc(10);
  h.write('ASNM', 0, 'latin1');
  h[4] = version;
  h[5] = family;
  h.writeUInt32LE(count, 6);
  return h;
}

const toBig4 = ip => BigInt(RangeTable.parseIPv4(ip));
const toBig6 = ip => RangeTable.parseIPv6(ip).reduce((acc, w) => (acc << 32n) | BigInt(w), 0n);
const toWords = v => [Number(v >> 96n), Number((v >> 64n) & MAX4), Number((v >> 32n) & MAX4), Number(v & MAX4)];

// ranges: [start, end, asn] as BigInt, sorted and not overlapping
function encode(family, ranges) {
  const bytes = [];
  let prev = -1n;
  for (const [start, end, asn] of ranges) {
    bytes.push(...varint(start - prev - 1n), ...varint(end - start), ...varint(asn));
    prev = end;
  }
  return Buffer.concat([header(family, ranges.length), Buffer.from(bytes)]);
}

const map4 = ranges => decode(encode(4, ranges.map(([s, e, a]) => [toBig4(s), toBig4(e), a])));
const map6 = ranges => decode(encode(6, ranges.map(([s, e, a]) => [toBig6(s), toBig6(e), a])));
const look4 = (table, ip) => table.lookup(RangeTable.parseIPv4(ip));
const look6 = (table, ip) => table.lookup(RangeTable.parseIPv6(ip));

function reference(ranges, addr) {
  for (const [start, end, asn] of ranges) if (addr >= start && addr <= end) return asn;
  return 0;
}

// a small repeatable generator, so a failure can be reproduced
function random(seed) {
  let s = seed;
  return () => (s = (Math.imul(s, 1103515245) + 12345) >>> 0);
}

describe('AsnMapDecoder', () => {

  describe('IPv4 map', () => {
    it('should decode the bytes of a published map', () => {
      // 192.0.2.0-192.0.2.255 -> 64496, 198.51.100.0-198.51.103.255 -> 64497
      const raw = Buffer.from('41534e4d020402000000' + '808480800c' + 'ff01' + 'f0f703' + '80c2cd31' + 'ff07' + 'f1f703', 'hex');
      const table = decode(raw);
      expect(table.family).to.equal(4);
      expect(look4(table, '192.0.2.0')).to.equal(64496);
      expect(look4(table, '192.0.2.255')).to.equal(64496);
      expect(look4(table, '198.51.100.0')).to.equal(64497);
      expect(look4(table, '198.51.103.255')).to.equal(64497);
    });

    it('should answer 0 before, between and after the ranges', () => {
      const table = map4([['192.0.2.0', '192.0.2.255', 64496], ['198.51.100.0', '198.51.100.255', 64497]]);
      for (const ip of ['0.0.0.0', '192.0.1.255', '192.0.3.0', '198.51.99.255', '198.51.101.0', '255.255.255.255'])
        expect(look4(table, ip), ip).to.equal(0);
    });

    it('should decode a map with no ranges', () => {
      const table = decode(header(4, 0));
      expect(look4(table, '0.0.0.0')).to.equal(0);
      expect(look4(table, '192.0.2.1')).to.equal(0);
      expect(look4(table, '255.255.255.255')).to.equal(0);
    });

    it('should decode ranges at both ends of the address space', () => {
      const table = map4([['0.0.0.0', '0.0.0.255', 64496], ['255.255.255.0', '255.255.255.255', 64497]]);
      expect(look4(table, '0.0.0.0')).to.equal(64496);
      expect(look4(table, '0.0.0.255')).to.equal(64496);
      expect(look4(table, '0.0.1.0')).to.equal(0);
      expect(look4(table, '255.255.254.255')).to.equal(0);
      expect(look4(table, '255.255.255.0')).to.equal(64497);
      expect(look4(table, '255.255.255.255')).to.equal(64497);
    });

    it('should decode one range that covers everything', () => {
      const table = map4([['0.0.0.0', '255.255.255.255', 64496]]);
      expect(look4(table, '0.0.0.0')).to.equal(64496);
      expect(look4(table, '255.255.255.255')).to.equal(64496);
      expect(table.values.length).to.equal(1);
    });

    it('should decode ranges that touch', () => {
      const table = map4([['192.0.2.0', '192.0.2.127', 64496], ['192.0.2.128', '192.0.2.255', 64497]]);
      expect(look4(table, '192.0.2.127')).to.equal(64496);
      expect(look4(table, '192.0.2.128')).to.equal(64497);
      expect(table.values.length).to.equal(4); // start, two ranges, end: no gap row between them
    });

    it('should merge neighbours that have the same ASN', () => {
      const table = map4([['192.0.2.0', '192.0.2.127', 64496], ['192.0.2.128', '192.0.2.255', 64496]]);
      expect(look4(table, '192.0.2.200')).to.equal(64496);
      expect(table.values.length).to.equal(3);
    });

    it('should decode single addresses and ranges that cross a /16', () => {
      const table = map4([['10.0.255.255', '10.0.255.255', 64496], ['10.1.0.0', '10.1.0.0', 64497], ['10.1.255.0', '10.3.0.255', 64498]]);
      expect(look4(table, '10.0.255.254')).to.equal(0);
      expect(look4(table, '10.0.255.255')).to.equal(64496);
      expect(look4(table, '10.1.0.0')).to.equal(64497);
      expect(look4(table, '10.1.0.1')).to.equal(0);
      expect(look4(table, '10.2.77.1')).to.equal(64498);
      expect(look4(table, '10.3.0.255')).to.equal(64498);
      expect(look4(table, '10.3.1.0')).to.equal(0);
    });

    it('should keep a 32-bit ASN', () => {
      const table = map4([['192.0.2.0', '192.0.2.255', 4294967295]]);
      expect(look4(table, '192.0.2.1')).to.equal(4294967295);
    });

    it('should agree with a plain range scan on random maps', () => {
      const next = random(20261127);
      for (let round = 0; round < 20; round++) {
        const ranges = [];
        let cursor = BigInt(next() % 4096);
        while (ranges.length < 200) {
          const start = cursor + BigInt(next() % 3 === 0 ? 0 : next() % (1 << (next() % 24)));
          const end = start + BigInt(next() % (1 << (next() % 20)));
          if (end > MAX4) break;
          ranges.push([start, end, 64496 + next() % 16]);
          cursor = end + 1n;
        }
        const table = decode(encode(4, ranges));
        for (const [start, end] of ranges) {
          for (const addr of [start - 1n, start, (start + end) / 2n, end, end + 1n]) {
            if (addr < 0n || addr > MAX4) continue;
            expect(table.lookup(Number(addr)), `round ${round} address ${addr}`).to.equal(reference(ranges, addr));
          }
        }
      }
    });
  });

  describe('IPv6 map', () => {
    it('should decode the bytes of a published map', () => {
      // 2001:db8::/32 -> 64496
      const raw = Buffer.concat([header(6, 1), Buffer.from(
        '8080808080808080808080808080ee868140' + 'ffffffffffffffffffffffffff1f' + 'f0f703', 'hex')]);
      const table = decode(raw);
      expect(table.family).to.equal(6);
      expect(look6(table, '2001:db8::')).to.equal(64496);
      expect(look6(table, '2001:db8:ffff:ffff:ffff:ffff:ffff:ffff')).to.equal(64496);
      expect(look6(table, '2001:db7:ffff:ffff:ffff:ffff:ffff:ffff')).to.equal(0);
      expect(look6(table, '2001:db9::')).to.equal(0);
      expect(table.secondValues.length).to.equal(0);
    });

    it('should decode a map with no ranges', () => {
      const table = decode(header(6, 0));
      expect(look6(table, '::')).to.equal(0);
      expect(look6(table, '2001:db8::1')).to.equal(0);
    });

    it('should decode ranges at both ends of the address space', () => {
      const table = map6([['::', '0:0:0:ffff:ffff:ffff:ffff:ffff', 64496],
        ['ffff:ffff:ffff:ffff::', 'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff', 64497]]);
      expect(look6(table, '::')).to.equal(64496);
      expect(look6(table, '0:0:1::')).to.equal(0);
      expect(look6(table, 'ffff:ffff:ffff:fffe:ffff:ffff:ffff:ffff')).to.equal(0);
      expect(look6(table, 'ffff:ffff:ffff:ffff::')).to.equal(64497);
      expect(look6(table, 'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff')).to.equal(64497);
      expect(table.secondValues.length).to.equal(0);
    });

    it('should decode one range that covers everything', () => {
      const table = map6([['::', 'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff', 64496]]);
      expect(look6(table, '::')).to.equal(64496);
      expect(look6(table, 'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff')).to.equal(64496);
      expect(table.mainValues.length).to.equal(1);
    });

    it('should keep ranges on /64 boundaries in the main level only', () => {
      const table = map6([['2001:db8::', '2001:db8:0:0:ffff:ffff:ffff:ffff', 64496],
        ['2001:db8:0:1::', '2001:db8:0:ffff:ffff:ffff:ffff:ffff', 64497],
        ['2001:db8:2::', '2001:db8:2:ffff:ffff:ffff:ffff:ffff', 64496]]);
      expect(table.secondValues.length).to.equal(0);
      expect(look6(table, '2001:db8::1')).to.equal(64496);
      expect(look6(table, '2001:db8:0:1::')).to.equal(64497);
      expect(look6(table, '2001:db8:1::')).to.equal(0);
      expect(look6(table, '2001:db8:2:8000::')).to.equal(64496);
    });

    it('should carry a carry across the 32-bit words of an address', () => {
      const table = map6([['2001:db8:ffff:ffff:ffff:ffff:ffff:ffff', '2001:db9::', 64496]]);
      expect(look6(table, '2001:db8:ffff:ffff:ffff:ffff:ffff:fffe')).to.equal(0);
      expect(look6(table, '2001:db8:ffff:ffff:ffff:ffff:ffff:ffff')).to.equal(64496);
      expect(look6(table, '2001:db9::')).to.equal(64496);
      expect(look6(table, '2001:db9::1')).to.equal(0);
    });
  });

  describe('IPv6 ranges inside a /64', () => {
    it('should answer on both sides of a boundary inside a /64', () => {
      const table = map6([['2001:db8::', '2001:db8:0:1:7fff:ffff:ffff:ffff', 64496],
        ['2001:db8:0:1:8000::', '2001:db8:0:5:ffff:ffff:ffff:ffff', 64497]]);
      expect(table.secondValues.length).to.equal(2);
      expect(look6(table, '2001:db8::')).to.equal(64496);
      expect(look6(table, '2001:db8:0:1::')).to.equal(64496);   // first address of the split /64
      expect(look6(table, '2001:db8:0:1:7fff:ffff:ffff:ffff')).to.equal(64496);
      expect(look6(table, '2001:db8:0:1:8000::')).to.equal(64497);
      expect(look6(table, '2001:db8:0:1:ffff:ffff:ffff:ffff')).to.equal(64497);   // last address of it
      expect(look6(table, '2001:db8:0:2::')).to.equal(64497);   // the /64 after it has no start of its own
      expect(look6(table, '2001:db8:0:5:ffff:ffff:ffff:ffff')).to.equal(64497);
      expect(look6(table, '2001:db8:0:6::')).to.equal(0);
    });

    it('should answer 0 before a range that starts inside a /64', () => {
      const table = map6([['2001:db8:0:1::100', '2001:db8:0:1::1ff', 64496]]);
      expect(look6(table, '2001:db8::ffff:ffff:ffff:ffff')).to.equal(0);
      expect(look6(table, '2001:db8:0:1::')).to.equal(0);
      expect(look6(table, '2001:db8:0:1::ff')).to.equal(0);
      expect(look6(table, '2001:db8:0:1::100')).to.equal(64496);
      expect(look6(table, '2001:db8:0:1::1ff')).to.equal(64496);
      expect(look6(table, '2001:db8:0:1::200')).to.equal(0);
      expect(look6(table, '2001:db8:0:2::')).to.equal(0);
    });

    it('should decode a single address', () => {
      const table = map6([['2001:db8::1', '2001:db8::1', 64496]]);
      expect(look6(table, '2001:db8::')).to.equal(0);
      expect(look6(table, '2001:db8::1')).to.equal(64496);
      expect(look6(table, '2001:db8::2')).to.equal(0);
    });

    it('should decode split /64s that follow each other', () => {
      const table = map6([['2001:db8:0:1:8000::', '2001:db8:0:2:7fff:ffff:ffff:ffff', 64496],
        ['2001:db8:0:2:8000::', '2001:db8:0:3:7fff:ffff:ffff:ffff', 64497],
        ['2001:db8:0:4::', '2001:db8:0:4:ffff:ffff:ffff:ffff', 64498]]);
      expect(look6(table, '2001:db8:0:1:7fff:ffff:ffff:ffff')).to.equal(0);
      expect(look6(table, '2001:db8:0:1:8000::')).to.equal(64496);
      expect(look6(table, '2001:db8:0:2::')).to.equal(64496);
      expect(look6(table, '2001:db8:0:2:8000::')).to.equal(64497);
      expect(look6(table, '2001:db8:0:3::')).to.equal(64497);
      expect(look6(table, '2001:db8:0:3:8000::')).to.equal(0);
      expect(look6(table, '2001:db8:0:3:ffff:ffff:ffff:ffff')).to.equal(0);
      expect(look6(table, '2001:db8:0:4::')).to.equal(64498);
    });

    it('should decode a split in the last /64 of the address space', () => {
      const table = map6([['ffff:ffff:ffff:ffff:8000::', 'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff', 64496]]);
      expect(look6(table, 'ffff:ffff:ffff:ffff::')).to.equal(0);
      expect(look6(table, 'ffff:ffff:ffff:ffff:8000::')).to.equal(64496);
      expect(look6(table, 'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff')).to.equal(64496);
    });

    it('should decode a split in the first /64 of the address space', () => {
      const table = map6([['::1', '::ffff', 64496]]);
      expect(look6(table, '::')).to.equal(0);
      expect(look6(table, '::1')).to.equal(64496);
      expect(look6(table, '::1:0')).to.equal(0);
      expect(look6(table, '0:0:0:1::')).to.equal(0);
    });

    it('should move to the next /64 across the 32-bit words', () => {
      const table = map6([['2001:db8:ffff:ffff:8000::', '2001:db9::ffff', 64496]]);
      expect(look6(table, '2001:db8:ffff:ffff:8000::')).to.equal(64496);
      expect(look6(table, '2001:db9::')).to.equal(64496);
      expect(look6(table, '2001:db9::ffff')).to.equal(64496);
      expect(look6(table, '2001:db9::1:0')).to.equal(0);
      expect(look6(table, '2001:db9:0:1::')).to.equal(0);
    });

    it('should give the same answers after the table is saved and loaded', () => {
      const table = map6([['2001:db8::', '2001:db8:0:1:7fff:ffff:ffff:ffff', 64496],
        ['2001:db8:0:1:8000::', '2001:db8:0:5:ffff:ffff:ffff:ffff', 64497]]);
      const loaded = RangeTable.fromBuffer(table.toBuffer('cd'.repeat(32)));
      for (const ip of ['2001:db8::', '2001:db8:0:1::', '2001:db8:0:1:8000::', '2001:db8:0:2::', '2001:db8:0:6::'])
        expect(look6(loaded, ip), ip).to.equal(look6(table, ip));
    });

    it('should agree with a plain range scan on random maps', () => {
      const next = random(11373);
      const bits = [0, 1, 7, 16, 31, 32, 33, 48, 63, 64, 65, 80, 96, 127];
      for (let round = 0; round < 20; round++) {
        const ranges = [];
        let cursor = BigInt(next()) << 96n;
        while (ranges.length < 150) {
          // boundaries at every prefix length, so some fall inside a /64 and some on one
          const unit = 1n << BigInt(bits[next() % bits.length]);
          const start = next() % 3 === 0 ? cursor : (cursor / unit + 1n + BigInt(next() % 4)) * unit;
          const end = start + unit * BigInt(1 + next() % 5) - 1n;
          if (end > MAX6) break;
          ranges.push([start, end, 64496 + next() % 16]);
          cursor = end + 1n;
        }
        const table = decode(encode(6, ranges));
        for (const [start, end] of ranges) {
          for (const addr of [start - 1n, start, (start + end) / 2n, end, end + 1n]) {
            if (addr < 0n || addr > MAX6) continue;
            expect(table.lookup(toWords(addr)), `round ${round} address ${addr.toString(16)}`).to.equal(reference(ranges, addr));
          }
        }
      }
    });
  });

  describe('a map that cannot be read', () => {
    const one4 = encode(4, [[toBig4('192.0.2.0'), toBig4('192.0.2.255'), 64496]]);
    const one6 = encode(6, [[toBig6('2001:db8::'), toBig6('2001:db8::ff'), 64496]]);

    it('should reject a wrong header', () => {
      expect(() => decode(Buffer.alloc(0))).to.throw('not an ASN map');
      expect(() => decode(one4.subarray(0, 9))).to.throw('not an ASN map');
      expect(() => decode(Buffer.concat([Buffer.from('ASNX'), one4.subarray(4)]))).to.throw('not an ASN map');
      expect(() => decode(header(4, 0, 1))).to.throw('version');
      expect(() => decode(header(4, 0, 3))).to.throw('version');
      expect(() => decode(header(5, 0))).to.throw('family');
    });

    it('should reject a map that ends early', () => {
      for (let cut = 10; cut < one4.length; cut++)
        expect(() => decode(one4.subarray(0, cut)), `IPv4 cut at ${cut}`).to.throw('truncated');
      for (let cut = 10; cut < one6.length; cut++)
        expect(() => decode(one6.subarray(0, cut)), `IPv6 cut at ${cut}`).to.throw('truncated');
    });

    it('should reject a range count that the data cannot hold', () => {
      expect(() => decode(Buffer.concat([header(4, 2), one4.subarray(10)]))).to.throw('truncated');
      expect(() => decode(header(4, 0xFFFFFFFF))).to.throw('truncated');
      expect(() => decode(header(6, 0xFFFFFFFF))).to.throw('truncated');
    });

    it('should reject bytes after the last range', () => {
      expect(() => decode(Buffer.concat([one4, Buffer.from([0])]))).to.throw('trailing');
      expect(() => decode(Buffer.concat([one6, Buffer.from([0])]))).to.throw('trailing');
      expect(() => decode(Buffer.concat([header(4, 0), Buffer.from([0, 0, 0])]))).to.throw('trailing');
    });

    it('should reject a range outside the IPv4 address space', () => {
      const body = ranges => Buffer.concat([header(4, ranges.length), Buffer.from([].concat(...ranges.map(r => [].concat(...r.map(varint)))))]);
      expect(() => decode(body([[MAX4, 1, 64496]]))).to.throw('outside');          // ends one past the last address
      expect(() => decode(body([[0, MAX4, 64496], [0, 0, 64497]]))).to.throw('outside'); // a range after the last address
      expect(() => decode(body([[MAX4 + 1n, 0, 64496]]))).to.throw('too large');
      expect(() => decode(body([[0, 0, MAX4 + 1n]]))).to.throw('too large');           // ASN wider than 32 bits
      expect(() => decode(Buffer.concat([header(4, 1), Buffer.from([0x80, 0x80, 0x80, 0x80, 0x80, 0x00, 0, 0])]))).to.throw('too large');
    });

    it('should reject a range outside the IPv6 address space', () => {
      const body = ranges => Buffer.concat([header(6, ranges.length), Buffer.from([].concat(...ranges.map(r => [].concat(...r.map(varint)))))]);
      expect(() => decode(body([[MAX6, 1, 64496]]))).to.throw('outside');
      expect(() => decode(body([[0, MAX6, 64496], [0, 0, 64497]]))).to.throw('outside');
      expect(() => decode(body([[MAX6 + 1n, 0, 64496]]))).to.throw('too large');   // bit 128 set
      expect(() => decode(body([[1n << 140n, 0, 64496]]))).to.throw('too large');
      expect(decode(body([[MAX6, 0, 64496]])).lookup([0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF])).to.equal(64496);
    });

    it('should reject the ASN that marks a split /64', () => {
      expect(() => map6([['2001:db8::', '2001:db8::ff', 4294967295]])).to.throw('reserved');
    });
  });
});
