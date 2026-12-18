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

const expect = require('chai').expect;
const fs = require('fs');
const os = require('os');
const path = require('path');
const stream = require('stream');
const { promisify } = require('util');

const compact = require('../vendor_lib/geoip-lite/compact.js');

const WIDTH = { 4: 4, 6: 16 };
const MAX = { 4: 0xffffffffn, 6: (1n << 128n) - 1n };

// an address as geoip.js passes it to a lookup: a number for IPv4, four 32-bit words for IPv6
const toIP = (n, family) => family === 4 ? Number(n) : [96n, 64n, 32n, 0n].map(s => Number((n >> s) & 0xffffffffn));

// the downloaded layout: start, end, country code 2 B
function build(ranges, family) {
  const w = WIDTH[family];
  const table = Buffer.alloc(ranges.length * (2 * w + 2));
  ranges.forEach(({ start, end, code }, i) => {
    const p = i * (2 * w + 2);
    for (let k = 0; k < w; k++) {
      table[p + k] = Number((start >> BigInt((w - 1 - k) * 8)) & 0xffn);
      table[p + w + k] = Number((end >> BigInt((w - 1 - k) * 8)) & 0xffn);
    }
    table.write(code, p + 2 * w, 'latin1');
  });
  return table;
}

function rangesOf(table, family) {
  const w = WIDTH[family];
  const read = p => BigInt('0x' + table.toString('hex', p, p + w));
  const ranges = [];
  for (let p = 0; p < table.length; p += 2 * w + 2) {
    ranges.push({ start: read(p), end: read(p + w), code: table.toString('latin1', p + 2 * w, p + 2 * w + 2) });
  }
  return ranges;
}

// handed over in pieces of chunkSize, so records also start and end across chunks
async function convert(table, family, chunkSize = 1000) {
  const pieces = [];
  for (let p = 0; p < table.length; p += chunkSize) pieces.push(table.subarray(p, p + chunkSize));
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'compact-'));
  const target = path.join(dir, 'table.dat');
  try {
    await promisify(stream.pipeline)(stream.Readable.from(pieces), compact.createConverter(family, target));
    return fs.readFileSync(target);
  } finally {
    fs.rmdirSync(dir, { recursive: true });
  }
}

// the table answers as the ranges do: at the start, middle and end of each, and on both sides of every gap
function expectLookups(table, ranges, family) {
  const lookup = n => compact[`lookup${family}`](table, toIP(n, family));
  const misses = [];
  const check = (n, start, end, code) => {
    const r = lookup(n);
    const ok = code ? r && r.country === code && JSON.stringify(r.range) === JSON.stringify([toIP(start, family), toIP(end, family)])
      : r === null;
    if (!ok) misses.push(n.toString(16));
  };
  let next = 0n;
  for (const { start, end, code } of ranges) {
    if (start > next) {
      check(next, 0n, 0n, null);
      check(start - 1n, 0n, 0n, null);
    }
    check(start, start, end, code);
    check((start + end) / 2n, start, end, code);
    check(end, start, end, code);
    next = end + 1n;
  }
  if (next <= MAX[family]) {
    check(next, 0n, 0n, null);
    check(MAX[family], 0n, 0n, null);
  }
  expect(misses).to.eql([]);
}

// IPv6 ranges in 2001:db8::/32, some starting on a /64 boundary and some inside one, with a gap after every fourth
function ranges6(count) {
  const codes = ['US', 'DE', 'KR', 'BR'];
  const ranges = [];
  let start = 0x20010db8n << 96n;
  for (let i = 0; i < count; i++) {
    const end = start + (1n << 64n) + (i % 2 ? 0n : 0x5000n) - 1n;
    ranges.push({ start, end, code: codes[i % codes.length] });
    start = end + 1n + (i % 4 === 3 ? 1n << 64n : 0n);
  }
  return ranges;
}

describe('compact country table', () => {

  describe('.createConverter and lookups', () => {

    it('should answer every range of the bundled IPv4 table as the table does', async function() {
      // over a million lookups take a few seconds on a box
      this.timeout(30000);
      const source = fs.readFileSync(path.join(__dirname, '../extension/country/data/geoip-country.dat'));
      const table = compact.parse(await convert(source, 4, 65536), 4);

      expectLookups(table, rangesOf(source, 4), 4);
      expect(table.subCount).to.equal(0);
    });

    it('should answer IPv6 ranges from both levels, with gaps between them', async () => {
      const ranges = ranges6(1000);
      const table = compact.parse(await convert(build(ranges, 6), 6), 6);

      expectLookups(table, ranges, 6);
      expect(table.mainCount).to.be.above(0);
      expect(table.subCount).to.be.above(0);
    });

    it('should keep the gap after a last IPv6 range that ends inside a /64', async () => {
      const ranges = [{ start: 0x20010db8n << 96n, end: (0x20010db8n << 96n) + 0xffffn, code: 'US' }];
      const table = compact.parse(await convert(build(ranges, 6), 6), 6);

      expectLookups(table, ranges, 6);
      expect(table.subCount).to.equal(1);
    });

    for (const family of [4, 6]) {
      it(`should answer a last IPv${family} range that ends at the last address`, async () => {
        const half = MAX[family] / 2n;
        const ranges = [{ start: 1n, end: half, code: 'US' }, { start: half + 1n, end: MAX[family], code: 'DE' }];
        const table = compact.parse(await convert(build(ranges, family), family), family);

        expectLookups(table, ranges, family);
      });
    }

    const base = 0x20010db8n << 96n;
    for (const [name, ranges] of [
      ['ranges out of order', [{ start: base + 100n, end: base + 199n }, { start: base, end: base + 99n }]],
      ['overlapping ranges', [{ start: base, end: base + 100n }, { start: base + 100n, end: base + 199n }]],
      ['a range that ends before it starts', [{ start: base + 100n, end: base + 99n }]],
      ['a range after one that ends at the last address', [{ start: base, end: MAX[6] }, { start: MAX[6], end: MAX[6] }]],
      ['more than 255 country codes', Array.from({ length: 256 }, (v, i) => ({
        start: base + BigInt(i), end: base + BigInt(i), code: String.fromCharCode(65 + i % 26, 65 + Math.floor(i / 26)),
      }))],
    ]) {
      it(`should reject a table with ${name}`, async () => {
        const table = build(ranges.map(r => Object.assign({ code: 'US' }, r)), 6);
        let error = null;
        await convert(table, 6).catch(err => { error = err; });
        expect(error).to.be.an('error');
      });
    }

    for (const [name, table] of [
      ['an empty table', Buffer.alloc(0)],
      ['a table that ends inside a record', build(ranges6(3), 6).subarray(0, 34 * 3 - 1)],
    ]) {
      it(`should reject ${name}`, async () => {
        let error = null;
        await convert(table, 6).catch(err => { error = err; });
        expect(error).to.be.an('error');
      });
    }

    it('should close the file only once the write in flight ends when an earlier stage fails', async () => {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'compact-'));
      const { write, close } = fs;
      let pending = 0;
      const closes = [];
      // one byte per call and a late answer, so the source fails while a partial write is in flight
      fs.write = (fd, buffer, offset, length, position, callback) => {
        pending++;
        write(fd, buffer, offset, 1, position, (err, written) => setTimeout(() => {
          pending--;
          callback(err, written);
        }, 20));
      };
      fs.close = (fd, callback) => {
        closes.push(pending);
        return close(fd, callback);
      };
      try {
        const source = new stream.Readable({ read() {} });
        source.push(build([{ start: 10n, end: 20n, code: 'US' }], 4));
        setTimeout(() => source.destroy(new Error('bad source')), 5);
        const converter = compact.createConverter(4, path.join(dir, 'table.dat'));
        const closed = new Promise(resolve => converter.on('close', resolve));
        let error = null;
        await promisify(stream.pipeline)(source, converter).catch(err => { error = err; });
        await closed;
        // a retry of the partial write after the close would throw outside the pipeline, in the fs callback
        await new Promise(resolve => setTimeout(resolve, 100));

        expect(error && error.message).to.equal('bad source');
        expect(closes).to.deep.equal([0]);
      } finally {
        fs.write = write;
        fs.close = close;
        fs.rmdirSync(dir, { recursive: true });
      }
    });
  });

  describe('.parse', () => {

    it('should reject a table of the other family, a truncated one and one in the downloaded layout', async () => {
      const source = build(ranges6(10), 6);
      const converted = await convert(source, 6);

      expect(() => compact.parse(converted, 4)).to.throw();
      expect(() => compact.parse(converted.subarray(1), 6)).to.throw();
      expect(() => compact.parse(source, 6)).to.throw();
      expect(compact.parse(converted, 6).mainCount).to.be.above(0);
    });
  });
});
