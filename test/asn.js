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
const fs = require('fs');
const os = require('os');
const path = require('path');

const loggerManager = require('../net2/LoggerManager.js');
const RangeTable = require('../util/RangeTable.js');
const asn = require('../extension/asn/asn.js');

const HASH_A = '0a'.repeat(32);
const HASH_B = '0b'.repeat(32);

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

// the published map as cloud cache hands it over, unzipped. ranges: [start, end, asn] as text
function body(family, ranges) {
  const toBig = family === 4 ? ip => BigInt(RangeTable.parseIPv4(ip)) :
    ip => RangeTable.parseIPv6(ip).reduce((acc, w) => (acc << 32n) | BigInt(w), 0n);
  const header = Buffer.alloc(10);
  header.write('ASNM', 0, 'latin1');
  header[4] = 2;
  header[5] = family;
  header.writeUInt32LE(ranges.length, 6);
  const bytes = [];
  let prev = -1n;
  for (const [s, e, a] of ranges) {
    const start = toBig(s), end = toBig(e);
    bytes.push(...varint(start - prev - 1n), ...varint(end - start), ...varint(a));
    prev = end;
  }
  return Buffer.concat([header, Buffer.from(bytes)]);
}

const body4 = body(4, [['192.0.2.0', '192.0.2.255', 64496], ['198.51.100.0', '198.51.100.255', 64497]]);
const body6 = body(6, [['2001:db8::', '2001:db8:0:ffff:ffff:ffff:ffff:ffff', 64498],
  ['2001:db8:1::', '2001:db8:1:0:7fff:ffff:ffff:ffff', 64499]]);

describe('asn', () => {
  let savedFolder, savedLevel, folder;

  before(() => {
    savedFolder = asn.asnDataFolder;
    savedLevel = loggerManager.loggers['Asn'].effectiveLogLevel;
    loggerManager.setLogLevel('Asn', 'none');
  });

  after(() => {
    asn.asnDataFolder = savedFolder;
    asn.clearTable(4);
    asn.clearTable(6);
    loggerManager.loggers['Asn'].effectiveLogLevel = savedLevel;
  });

  beforeEach(() => {
    folder = fs.mkdtempSync(path.join(os.tmpdir(), 'asn-test-'));
    asn.asnDataFolder = path.join(folder, 'asnData'); // does not exist yet
    asn.clearTable(4);
    asn.clearTable(6);
  });

  afterEach(() => {
    for (const dir of [asn.asnDataFolder, folder]) {
      if (!fs.existsSync(dir)) continue;
      for (const file of fs.readdirSync(dir)) {
        const p = path.join(dir, file);
        if (fs.statSync(p).isFile()) fs.unlinkSync(p);
      }
    }
    if (fs.existsSync(asn.asnDataFolder)) fs.rmdirSync(asn.asnDataFolder);
    fs.rmdirSync(folder);
  });

  describe('getASN', () => {
    it('should return null while no map is loaded', () => {
      expect(asn.getASN('192.0.2.1')).to.equal(null);
      expect(asn.getASN('2001:db8::1')).to.equal(null);
      expect(asn.getASN('::ffff:192.0.2.1')).to.equal(null);
    });

    it('should return the ASN of an IPv4 and an IPv6 address', async () => {
      await asn.updateTable(4, body4, HASH_A);
      await asn.updateTable(6, body6, HASH_B);
      expect(asn.getASN('192.0.2.1')).to.equal(64496);
      expect(asn.getASN('198.51.100.255')).to.equal(64497);
      expect(asn.getASN('2001:db8::1')).to.equal(64498);
      expect(asn.getASN('2001:DB8:1::7fff:ffff:ffff:ffff')).to.equal(64499);
    });

    it('should return null for an address no AS announces', async () => {
      await asn.updateTable(4, body4, HASH_A);
      await asn.updateTable(6, body6, HASH_B);
      expect(asn.getASN('192.0.3.0')).to.equal(null);
      expect(asn.getASN('10.0.0.1')).to.equal(null);
      expect(asn.getASN('2001:db8:1:0:8000::')).to.equal(null);
      expect(asn.getASN('fe80::1%eth0')).to.equal(null);
    });

    it('should look an IPv4-mapped address up in the IPv4 map', async () => {
      await asn.updateTable(4, body4, HASH_A);
      expect(asn.getASN('::ffff:192.0.2.1')).to.equal(64496);
      expect(asn.getASN('::ffff:c000:201')).to.equal(64496);
      expect(asn.getASN('::ffff:192.0.3.1')).to.equal(null);
      await asn.updateTable(6, body6, HASH_B);
      expect(asn.getASN('::ffff:192.0.2.1')).to.equal(64496);
    });

    it('should answer for one family while the other has no map', async () => {
      await asn.updateTable(6, body6, HASH_B);
      expect(asn.getASN('2001:db8::1')).to.equal(64498);
      expect(asn.getASN('192.0.2.1')).to.equal(null);
    });

    it('should return null for anything that is not an address', async () => {
      await asn.updateTable(4, body4, HASH_A);
      await asn.updateTable(6, body6, HASH_B);
      for (const ip of [undefined, null, 0, 3221225985, {}, [], '', 'example.com', '192.0.2', '192.0.2.1/24', '192.0.2.1:443',
        '[2001:db8::1]', '2001:db8::1::', ':'])
        expect(asn.getASN(ip), String(ip)).to.equal(null);
    });
  });

  describe('updateTable', () => {
    it('should save the decoded table and remember what it was built from', async () => {
      await asn.updateTable(4, body4, HASH_A);
      expect(asn.getSourceHash(4)).to.equal(HASH_A);
      expect(asn.getSourceHash(6)).to.equal(null);
      expect(fs.readdirSync(asn.asnDataFolder)).to.deep.equal(['asn4.tbl']);
      expect(RangeTable.fromBuffer(fs.readFileSync(asn.getTablePath(4))).sourceHash).to.equal(HASH_A);
    });

    it('should replace a table with a newer map', async () => {
      await asn.updateTable(4, body4, HASH_A);
      await asn.updateTable(4, body(4, [['192.0.2.0', '192.0.2.255', 64510]]), HASH_B);
      expect(asn.getASN('192.0.2.1')).to.equal(64510);
      expect(asn.getASN('198.51.100.1')).to.equal(null);
      expect(asn.getSourceHash(4)).to.equal(HASH_B);
      expect(fs.readdirSync(asn.asnDataFolder)).to.deep.equal(['asn4.tbl']);
    });

    it('should keep the table in use when a new map cannot be read', async () => {
      await asn.updateTable(4, body4, HASH_A);
      const saved = fs.readFileSync(asn.getTablePath(4));
      const bad = [
        Buffer.alloc(0),                                      // nothing
        Buffer.from('some other data'),
        body4.subarray(0, body4.length - 2),                  // cut short
        Buffer.from('41534e4d0204010000000000', 'hex'),       // one range announced, none present
        body6,                                                // the other family
      ];
      for (const b of bad) {
        let error = null;
        await asn.updateTable(4, b, HASH_B).catch(err => { error = err; });
        expect(error, b.toString('hex', 0, 12)).to.be.an('error');
      }
      expect(asn.getASN('192.0.2.1')).to.equal(64496);
      expect(asn.getSourceHash(4)).to.equal(HASH_A);
      expect(fs.readdirSync(asn.asnDataFolder)).to.deep.equal(['asn4.tbl']);
      expect(fs.readFileSync(asn.getTablePath(4)).equals(saved)).to.equal(true);
    });
  });

  describe('loadTable', () => {
    it('should load what updateTable saved, without the published map', async () => {
      await asn.updateTable(4, body4, HASH_A);
      await asn.updateTable(6, body6, HASH_B);
      asn.clearTable(4);
      asn.clearTable(6);
      expect(asn.getASN('192.0.2.1')).to.equal(null);
      await asn.loadTable(4);
      await asn.loadTable(6);
      expect(asn.getASN('192.0.2.1')).to.equal(64496);
      expect(asn.getASN('2001:db8:1::1')).to.equal(64499);
      expect(asn.getSourceHash(4)).to.equal(HASH_A);
      expect(asn.getSourceHash(6)).to.equal(HASH_B);
    });

    it('should leave the map unloaded when there is no saved table', async () => {
      await asn.loadTable(4);
      await asn.loadTable(6);
      expect(asn.getASN('192.0.2.1')).to.equal(null);
      expect(asn.getSourceHash(4)).to.equal(null);
    });

    it('should drop the loaded map when the saved table is gone', async () => {
      await asn.updateTable(4, body4, HASH_A);
      fs.unlinkSync(asn.getTablePath(4));
      await asn.loadTable(4);
      expect(asn.getASN('192.0.2.1')).to.equal(null);
    });

    it('should leave the map unloaded when the saved table is damaged', async () => {
      await asn.updateTable(4, body4, HASH_A);
      const saved = fs.readFileSync(asn.getTablePath(4));
      asn.clearTable(4);
      for (const damaged of [Buffer.alloc(0), saved.subarray(0, saved.length - 2), Buffer.from('not a table')]) {
        fs.writeFileSync(asn.getTablePath(4), damaged);
        await asn.loadTable(4);
        expect(asn.getASN('192.0.2.1')).to.equal(null);
        expect(asn.getSourceHash(4)).to.equal(null);
      }
    });

  });

  describe('removeTable', () => {
    it('should drop the map and its saved table', async () => {
      await asn.updateTable(4, body4, HASH_A);
      await asn.updateTable(6, body6, HASH_B);
      await asn.removeTable(4);
      expect(asn.getASN('192.0.2.1')).to.equal(null);
      expect(asn.getSourceHash(4)).to.equal(null);
      expect(fs.readdirSync(asn.asnDataFolder)).to.deep.equal(['asn6.tbl']);
      expect(asn.getASN('2001:db8::1')).to.equal(64498);
    });

    it('should do nothing when there is no saved table', async () => {
      await asn.removeTable(4);
      expect(asn.getASN('192.0.2.1')).to.equal(null);
    });
  });
});
