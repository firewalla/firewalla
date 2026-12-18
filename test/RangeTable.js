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

const HASH = 'ab'.repeat(32);

// rows: [dotted start, value], sorted
function buildV4(rows) {
  const directory = new Uint32Array(65537), lows = new Uint16Array(rows.length), values = new Uint32Array(rows.length);
  rows.forEach(([start, value], i) => {
    const ip = RangeTable.parseIPv4(start);
    lows[i] = ip & 0xffff;
    values[i] = value;
    directory[(ip >>> 16) + 1]++;
  });
  for (let i = 1; i < directory.length; i++) directory[i] += directory[i - 1];
  return RangeTable.v4(directory, lows, values);
}

// main rows: [start, value], second rows: [start, value], both sorted
function buildV6(main, second = []) {
  const mainKeys = new Uint32Array(main.length * 2), mainValues = new Uint32Array(main.length);
  main.forEach(([start, value], i) => {
    mainKeys.set(RangeTable.parseIPv6(start).slice(0, 2), i * 2);
    mainValues[i] = value;
  });
  const secondKeys = new Uint32Array(second.length * 4), secondValues = new Uint32Array(second.length);
  second.forEach(([start, value], i) => {
    secondKeys.set(RangeTable.parseIPv6(start), i * 4);
    secondValues[i] = value;
  });
  return RangeTable.v6(mainKeys, mainValues, secondKeys, secondValues);
}

const look4 = (table, ip) => table.lookup(RangeTable.parseIPv4(ip));
const look6 = (table, ip) => table.lookup(RangeTable.parseIPv6(ip));

describe('RangeTable', () => {

  describe('parseIPv4', () => {
    it('should parse dotted quads', () => {
      expect(RangeTable.parseIPv4('0.0.0.0')).to.equal(0);
      expect(RangeTable.parseIPv4('192.0.2.1')).to.equal(0xC0000201);
      expect(RangeTable.parseIPv4('255.255.255.255')).to.equal(0xFFFFFFFF);
      expect(RangeTable.parseIPv4('10.0.200.100')).to.equal(0x0A00C864);
    });

    it('should reject anything else', () => {
      const invalid = ['', '.', '1', '1.2.3', '1.2.3.', '.1.2.3', '1..2.3', '1.2.3.4.5', '1.2.3.4.', '256.1.1.1',
        '1.2.3.256', '1.2.3.1000', '01.2.3.4', '1.2.3.04', '00.0.0.0', '1.2.3.a', ' 1.2.3.4', '1.2.3.4 ',
        '1.2.3.4/24', '-1.2.3.4', '1.2.3.+4', '0x1.2.3.4', '2001:db8::1'];
      for (const ip of invalid) expect(RangeTable.parseIPv4(ip), ip).to.equal(null);
    });
  });

  describe('parseIPv6', () => {
    it('should parse every way of writing an address', () => {
      const cases = [
        ['::', [0, 0, 0, 0]],
        ['::1', [0, 0, 0, 1]],
        ['1::', [0x00010000, 0, 0, 0]],
        ['2001:db8::1', [0x20010db8, 0, 0, 1]],
        ['2001:DB8::AbCd', [0x20010db8, 0, 0, 0xabcd]],
        ['2001:db8:1:2:3:4:5:6', [0x20010db8, 0x00010002, 0x00030004, 0x00050006]],
        ['2001:db8:0:0:0:0:0:1', [0x20010db8, 0, 0, 1]],
        ['2001:db8:1:2:3:4:5::', [0x20010db8, 0x00010002, 0x00030004, 0x00050000]],
        ['::2:3:4:5:6:7:8', [0x00000002, 0x00030004, 0x00050006, 0x00070008]],
        ['ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff', [0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF]],
        ['::ffff:192.0.2.1', [0, 0, 0xffff, 0xC0000201]],
        ['64:ff9b::198.51.100.7', [0x0064ff9b, 0, 0, 0xC6336407]],
        ['2001:db8:1:2:3:4:203.0.113.9', [0x20010db8, 0x00010002, 0x00030004, 0xCB007109]],
        ['fe80::1%eth0', [0xfe800000, 0, 0, 1]],
      ];
      for (const [ip, words] of cases) expect(RangeTable.parseIPv6(ip), ip).to.deep.equal(words);
    });

    it('should reject anything else', () => {
      const invalid = ['', ':', ':::', '1', '1:', ':1', '1:2', '1:2:3:4:5:6:7', '1:2:3:4:5:6:7:8:9', '1::2::3',
        '1:::2', '::1:2:3:4:5:6:7:8', '1:2:3:4:5:6:7:8::', '12345::', '2001:db8::g', '2001:db8::1 ', ' ::1',
        '2001:db8::1/64', '1:2:3:4:5:6:7:', '::192.0.2', '::192.0.2.256', '::192.0.2.1:1', '1:2:3:4:5:6:7:192.0.2.1',
        '%eth0', '192.0.2.1'];
      for (const ip of invalid) expect(RangeTable.parseIPv6(ip), ip).to.equal(null);
    });
  });

  describe('IPv4 lookup', () => {
    const table = buildV4([
      ['0.0.0.0', 0],
      ['10.0.0.0', 64496],        // starts exactly on a /16
      ['10.0.0.128', 64497],      // boundary inside a /24
      ['10.0.255.255', 64498],    // last address of a /16
      ['10.1.0.0', 0],
      ['10.3.128.0', 64499],      // 10.2/16 has no row of its own
      ['10.7.0.0', 64500],        // still open at the end of the address space
    ]);

    it('should return the value of the range an address is in', () => {
      expect(look4(table, '10.0.0.0')).to.equal(64496);
      expect(look4(table, '10.0.0.127')).to.equal(64496);
      expect(look4(table, '10.0.0.128')).to.equal(64497);
      expect(look4(table, '10.0.255.254')).to.equal(64497);
      expect(look4(table, '10.0.255.255')).to.equal(64498);
      expect(look4(table, '10.3.128.0')).to.equal(64499);
      expect(look4(table, '10.3.255.255')).to.equal(64499);
    });

    it('should return 0 where there is no data', () => {
      expect(look4(table, '0.0.0.0')).to.equal(0);
      expect(look4(table, '9.255.255.255')).to.equal(0);
      expect(look4(table, '10.1.0.0')).to.equal(0);
      expect(look4(table, '10.3.127.255')).to.equal(0);
    });

    it('should use the last earlier row in a /16 where no range starts', () => {
      expect(look4(table, '10.2.3.4')).to.equal(0);       // the gap that began at 10.1.0.0
      expect(look4(table, '10.4.0.0')).to.equal(64499);   // the range that began at 10.3.128.0
      expect(look4(table, '10.6.255.255')).to.equal(64499);
    });

    it('should cover the address space to its last address', () => {
      expect(look4(table, '10.7.0.0')).to.equal(64500);
      expect(look4(table, '203.0.113.5')).to.equal(64500);
      expect(look4(table, '255.255.255.255')).to.equal(64500);
    });

    it('should hold values up to 32 bits', () => {
      const big = buildV4([['0.0.0.0', 0xFFFFFFFF], ['128.0.0.0', 4200000000]]);
      expect(look4(big, '1.2.3.4')).to.equal(0xFFFFFFFF);
      expect(look4(big, '200.2.3.4')).to.equal(4200000000);
    });

    it('should search a /16 that holds many rows', () => {
      const rows = [['0.0.0.0', 0]];
      for (let i = 0; i < 256; i++) rows.push([`198.18.${i}.0`, 65536 + i]);
      const dense = buildV4(rows);
      for (let i = 0; i < 256; i++) {
        expect(look4(dense, `198.18.${i}.0`)).to.equal(65536 + i);
        expect(look4(dense, `198.18.${i}.255`)).to.equal(65536 + i);
      }
      expect(look4(dense, '198.17.255.255')).to.equal(0);
      expect(look4(dense, '198.19.0.0')).to.equal(65536 + 255);
    });

    it('should answer 0 from a table with no rows', () => {
      const empty = RangeTable.v4(new Uint32Array(65537), new Uint16Array(0), new Uint32Array(0));
      expect(look4(empty, '0.0.0.0')).to.equal(0);
      expect(look4(empty, '255.255.255.255')).to.equal(0);
    });
  });

  describe('IPv6 lookup', () => {
    const table = buildV6([
      ['::', 0],
      ['2001:db8::', 64496],
      ['2001:db8:0:1::', 0],
      ['2001:db8:ffff:ffff::', 64497],  // last /64 of a /32
      ['2001:db9::', 64498],
      ['2001:dba::', 0],
    ]);

    it('should return the value of the range an address is in', () => {
      expect(look6(table, '2001:db8::')).to.equal(64496);
      expect(look6(table, '2001:db8::ffff:ffff:ffff:ffff')).to.equal(64496);
      expect(look6(table, '2001:db8:ffff:ffff::1')).to.equal(64497);
      expect(look6(table, '2001:db8:ffff:ffff:ffff:ffff:ffff:ffff')).to.equal(64497);
      expect(look6(table, '2001:db9::')).to.equal(64498);
      expect(look6(table, '2001:db9:ffff:ffff:ffff:ffff:ffff:ffff')).to.equal(64498);
    });

    it('should return 0 where there is no data', () => {
      expect(look6(table, '::')).to.equal(0);
      expect(look6(table, '2001:db7:ffff:ffff:ffff:ffff:ffff:ffff')).to.equal(0);
      expect(look6(table, '2001:db8:0:1::')).to.equal(0);
      expect(look6(table, '2001:db8:ffff:fffe:ffff:ffff:ffff:ffff')).to.equal(0);
      expect(look6(table, '2001:dba::')).to.equal(0);
      expect(look6(table, 'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff')).to.equal(0);
    });

    it('should compare the second word only when the first is equal', () => {
      const t = buildV6([['::', 0], ['2001:db8:0:5::', 64496], ['2001:db9:0:1::', 64497]]);
      expect(look6(t, '2001:db8:0:4::')).to.equal(0);
      expect(look6(t, '2001:db8:0:6::')).to.equal(64496);
      expect(look6(t, '2001:db9::')).to.equal(64496);     // larger first word, smaller second word
      expect(look6(t, '2001:db9:0:1::')).to.equal(64497);
    });

    it('should answer 0 from a table with no rows', () => {
      expect(look6(buildV6([]), '2001:db8::1')).to.equal(0);
    });
  });

  describe('IPv6 second level', () => {
    const S = RangeTable.SPLIT;
    const table = buildV6([
      ['::', 0],
      ['2001:db8::', 64496],
      ['2001:db8:0:1::', S],
      ['2001:db8:0:2::', 64499],
      ['2001:db8:0:9::', S],
      ['2001:db8:0:a::', 0],
    ], [
      ['2001:db8:0:1::', 64496],                // the range from before continues into this /64
      ['2001:db8:0:1:8000::', 64497],
      ['2001:db8:0:1:8000::1', 64498],          // a single address
      ['2001:db8:0:1:8000::2', 64499],
      ['2001:db8:0:9::', 64499],
      ['2001:db8:0:9:ffff:ffff:ffff:ffff', 0],  // changes at the last address of the /64
    ]);

    it('should answer inside a split /64 from the second level', () => {
      expect(look6(table, '2001:db8:0:1::')).to.equal(64496);
      expect(look6(table, '2001:db8:0:1:7fff:ffff:ffff:ffff')).to.equal(64496);
      expect(look6(table, '2001:db8:0:1:8000::')).to.equal(64497);
      expect(look6(table, '2001:db8:0:1:8000::1')).to.equal(64498);
      expect(look6(table, '2001:db8:0:1:8000::2')).to.equal(64499);
      expect(look6(table, '2001:db8:0:1:ffff:ffff:ffff:ffff')).to.equal(64499);
      expect(look6(table, '2001:db8:0:9::5')).to.equal(64499);
      expect(look6(table, '2001:db8:0:9:ffff:ffff:ffff:fffe')).to.equal(64499);
      expect(look6(table, '2001:db8:0:9:ffff:ffff:ffff:ffff')).to.equal(0);
    });

    it('should answer around a split /64 from the main level', () => {
      expect(look6(table, '2001:db8::ffff:ffff:ffff:ffff')).to.equal(64496);
      expect(look6(table, '2001:db8:0:2::')).to.equal(64499);
      expect(look6(table, '2001:db8:0:8:ffff:ffff:ffff:ffff')).to.equal(64499);
      expect(look6(table, '2001:db8:0:a::')).to.equal(0);
    });

    it('should not answer from the rows of another /64', () => {
      const broken = buildV6([['::', 0], ['2001:db8::', S], ['2001:db8:0:5::', S]], [['2001:db8::', 64496]]);
      expect(look6(broken, '2001:db8::1')).to.equal(64496);
      expect(look6(broken, '2001:db8:0:5::1')).to.equal(0);
      expect(look6(buildV6([['::', S]]), '::1')).to.equal(0);
    });
  });

  describe('saved table', () => {
    const v4 = buildV4([['0.0.0.0', 0], ['192.0.2.0', 64496], ['192.0.3.0', 0], ['198.51.100.0', 64497]]);
    const v6 = buildV6([['::', 0], ['2001:db8::', 64496], ['2001:db8:1::', 0]]);
    const v6Split = buildV6([['::', 0], ['2001:db8::', RangeTable.SPLIT], ['2001:db8:0:1::', 0]],
      [['2001:db8::', 64496], ['2001:db8::8000:0:0:0', 64497]]);

    it('should give the same answers after a save and a load', () => {
      const t4 = RangeTable.fromBuffer(v4.toBuffer(HASH));
      expect(t4.family).to.equal(4);
      expect(t4.sourceHash).to.equal(HASH);
      for (const ip of ['0.0.0.0', '192.0.2.0', '192.0.2.255', '192.0.3.0', '198.51.100.9', '255.255.255.255'])
        expect(look4(t4, ip), ip).to.equal(look4(v4, ip));

      const t6 = RangeTable.fromBuffer(v6.toBuffer(HASH));
      expect(t6.family).to.equal(6);
      expect(t6.sourceHash).to.equal(HASH);
      expect(t6.secondValues.length).to.equal(0);
      for (const ip of ['::', '2001:db8::1', '2001:db8:0:ffff::', '2001:db8:1::', 'ffff::'])
        expect(look6(t6, ip), ip).to.equal(look6(v6, ip));
    });

    it('should keep both IPv6 levels in one file', () => {
      const t = RangeTable.fromBuffer(v6Split.toBuffer(HASH));
      expect(t.secondValues.length).to.equal(2);
      expect(look6(t, '2001:db8::1')).to.equal(64496);
      expect(look6(t, '2001:db8::8000:0:0:1')).to.equal(64497);
      expect(look6(t, '2001:db8:0:1::')).to.equal(0);
    });

    it('should load from a buffer that does not start on a word boundary', () => {
      const saved = v4.toBuffer(HASH);
      const shifted = Buffer.concat([Buffer.alloc(3), saved]).subarray(3);
      expect(look4(RangeTable.fromBuffer(shifted), '192.0.2.77')).to.equal(64496);
    });

    it('should reject a file it cannot trust', () => {
      const saved = v4.toBuffer(HASH);
      const patch = (offset, byte) => { const b = Buffer.from(saved); b[offset] = byte; return b; };
      expect(() => RangeTable.fromBuffer(Buffer.alloc(0))).to.throw('not a range table');
      expect(() => RangeTable.fromBuffer(saved.subarray(0, 47))).to.throw('not a range table');
      expect(() => RangeTable.fromBuffer(patch(0, 0x58))).to.throw('not a range table');
      expect(() => RangeTable.fromBuffer(patch(4, 2))).to.throw('version');
      expect(() => RangeTable.fromBuffer(patch(5, 5))).to.throw('family');
      expect(() => RangeTable.fromBuffer(saved.subarray(0, saved.length - 1))).to.throw('size mismatch');
      expect(() => RangeTable.fromBuffer(Buffer.concat([saved, Buffer.alloc(1)]))).to.throw('size mismatch');
      expect(() => RangeTable.fromBuffer(patch(8, 5))).to.throw('size mismatch');   // row count
      expect(() => RangeTable.fromBuffer(v6Split.toBuffer(HASH).subarray(0, 100))).to.throw('size mismatch');
    });

    it('should reject an IPv4 directory that points outside the table', () => {
      const saved = v4.toBuffer(HASH);
      const withEntry = (index, value) => { const b = Buffer.from(saved); b.writeUInt32LE(value, 48 + index * 4); return b; };
      expect(() => RangeTable.fromBuffer(withEntry(0, 1))).to.throw('directory');
      expect(() => RangeTable.fromBuffer(withEntry(65536, 3))).to.throw('directory');
      expect(() => RangeTable.fromBuffer(withEntry(100, 9))).to.throw('directory');
    });

    it('should refuse a source hash that is not a sha256', () => {
      expect(() => v4.toBuffer('abcd')).to.throw('sha256');
    });
  });
});
