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
const zlib = require('zlib');
const stream = require('stream');
const crypto = require('crypto');

const cc = require('../extension/cloudcache/cloudcache.js');
const sem = require('../sensor/SensorEventManager.js').getInstance();
const CountryIntelPlugin = require('../sensor/CountryIntelPlugin.js');
const compact = require('../vendor_lib/geoip-lite/compact.js');

const sha256 = data => crypto.createHash('sha256').update(data).digest('hex');
// a table as cloudcache hands it over: deflated and base64 encoded, with the hash of the inflated table
const download = table => ({
  content: zlib.deflateSync(table).toString('base64'),
  meta: { sha256sumOrigin: sha256(table) },
});

// the bundled IPv4 table is in the downloaded layout; what the converter makes of it is tested in test/compact.js
const table = fs.readFileSync(path.join(__dirname, '../extension/country/data/geoip-country.dat'));
// another valid table: the first half of the ranges
const otherTable = table.subarray(0, Math.floor(table.length / 20) * 10);
const converted = source => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'compact-'));
  const target = path.join(dir, 'table.dat');
  return require('util').promisify(stream.pipeline)(stream.Readable.from([source]), compact.createConverter(4, target))
    .then(() => fs.readFileSync(target))
    .finally(() => fs.rmdirSync(dir, { recursive: true }));
};

describe('CountryIntelPlugin', () => {
  const plugin = new CountryIntelPlugin({});
  const emitLocalEvent = sem.emitLocalEvent;
  const sendEventToFireApi = sem.sendEventToFireApi;
  let dir, item, refreshes;

  before(() => {
    sem.emitLocalEvent = event => { if (event.type === 'GEO_REFRESH') refreshes++; };
    sem.sendEventToFireApi = () => {};
  });

  after(() => {
    sem.emitLocalEvent = emitLocalEvent;
    sem.sendEventToFireApi = sendEventToFireApi;
  });

  beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'country-'));
    item = {
      hashKey: 'mmdb:ipv4',
      dataPath: `${dir}/geoip-country.compact.dat`,
      legacyPath: `${dir}/geoip-country.dat`,
      type: 'ipv4'
    };
    refreshes = 0;
  });

  afterEach(() => {
    fs.rmdirSync(dir, { recursive: true });
  });

  describe('.updateCountryData', () => {
    const { content, meta } = download(table);
    let expected;

    before(async () => {
      expected = await converted(table);
    });

    it('should write the table in the compact layout, record its hash, size and mtime, and send one GEO_REFRESH', async () => {
      await plugin.updateCountryData(item, content, meta);

      expect(fs.readFileSync(item.dataPath).equals(expected)).to.be.true;
      const stat = fs.statSync(item.dataPath, { bigint: true });
      expect(fs.readFileSync(`${item.dataPath}.sha256`, 'utf8')).to.equal(`${meta.sha256sumOrigin} ${stat.size} ${stat.mtimeNs}`);
      expect(fs.existsSync(`${item.dataPath}.tmp`)).to.be.false;
      expect(refreshes).to.equal(1);
    });

    it('should leave a table already on disk alone and send no GEO_REFRESH', async () => {
      await plugin.updateCountryData(item, content, meta);
      const mtime = fs.statSync(item.dataPath, { bigint: true }).mtimeNs;

      await plugin.updateCountryData(item, content, meta);

      expect(fs.statSync(item.dataPath, { bigint: true }).mtimeNs).to.equal(mtime);
      expect(refreshes).to.equal(1);
    });

    // a version without the hash file rewrites or removes the table and leaves the hash file behind
    for (const [name, change] of [
      ['rewritten in place', p => fs.writeFileSync(p, crypto.randomBytes(1000))],
      ['removed', p => fs.unlinkSync(p)],
    ]) {
      it(`should write the table again when it was ${name} after its hash file was recorded`, async () => {
        await plugin.updateCountryData(item, content, meta);
        change(item.dataPath);

        await plugin.updateCountryData(item, content, meta);

        expect(fs.readFileSync(item.dataPath).equals(expected)).to.be.true;
        expect(refreshes).to.equal(2);
      });
    }

    it('should keep the previous table and leave no tmp file when the download does not match its hash', async () => {
      await plugin.updateCountryData(item, content, meta);

      await plugin.updateCountryData(item, download(otherTable).content, meta);

      expect(fs.readFileSync(item.dataPath).equals(expected)).to.be.true;
      expect(fs.existsSync(`${item.dataPath}.tmp`)).to.be.false;
      expect(refreshes).to.equal(1);
    });

    it('should keep the previous table and leave no tmp file when the download cannot be converted', async () => {
      await plugin.updateCountryData(item, content, meta);
      // a range that ends before it starts
      const bad = Buffer.from(otherTable);
      bad.fill(0, 10 * 100 + 4, 10 * 100 + 8);

      await plugin.updateCountryData(item, download(bad).content, download(bad).meta);

      expect(fs.readFileSync(item.dataPath).equals(expected)).to.be.true;
      expect(fs.existsSync(`${item.dataPath}.tmp`)).to.be.false;
      expect(refreshes).to.equal(1);
    });

    it('should remove the table an older version wrote in the downloaded layout, also when its own is unchanged', async () => {
      const writeLegacy = () => {
        fs.writeFileSync(item.legacyPath, table);
        fs.writeFileSync(`${item.legacyPath}.sha256`, 'hash');
      };
      writeLegacy();
      await plugin.updateCountryData(item, content, meta);
      expect(fs.existsSync(item.legacyPath)).to.be.false;
      expect(fs.existsSync(`${item.legacyPath}.sha256`)).to.be.false;

      writeLegacy();
      await plugin.updateCountryData(item, content, meta);
      expect(fs.existsSync(item.legacyPath)).to.be.false;
      expect(fs.existsSync(`${item.legacyPath}.sha256`)).to.be.false;
      expect(refreshes).to.equal(1);
    });
  });

  describe('.globalOn', () => {
    const enableCache = cc.enableCache;
    const updateCountryData = plugin.updateCountryData;

    after(() => {
      cc.enableCache = enableCache;
      plugin.updateCountryData = updateCountryData;
    });

    it('should run overlapping updates of one table one at a time, in the order cloudcache called back', async () => {
      const callbacks = {};
      cc.enableCache = async (name, callback) => { callbacks[name] = callback; };
      const started = [];
      let active = 0, maxActive = 0;
      plugin.updateCountryData = async (updateItem, data) => {
        started.push(data);
        maxActive = Math.max(maxActive, ++active);
        await new Promise(resolve => setTimeout(resolve, 20));
        active--;
      };

      await plugin.globalOn();
      for (const data of ['a', 'b', 'c']) callbacks['mmdb:ipv6'](data, {});
      await new Promise(resolve => setTimeout(resolve, 200));

      expect(started).to.eql(['a', 'b', 'c']);
      expect(maxActive).to.equal(1);
    });
  });
});
