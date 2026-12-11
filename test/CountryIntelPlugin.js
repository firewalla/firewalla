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
const crypto = require('crypto');

const cc = require('../extension/cloudcache/cloudcache.js');
const sem = require('../sensor/SensorEventManager.js').getInstance();
const CountryIntelPlugin = require('../sensor/CountryIntelPlugin.js');

const sha256 = data => crypto.createHash('sha256').update(data).digest('hex');
// a table as cloudcache hands it over: deflated and base64 encoded, with the hash of the inflated table
const download = table => ({
  content: zlib.deflateSync(table).toString('base64'),
  meta: { sha256sumOrigin: sha256(table) },
});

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
    item = { hashKey: 'mmdb:ipv6', dataPath: `${dir}/geoip-country6.dat`, type: 'ipv6' };
    refreshes = 0;
  });

  afterEach(() => {
    fs.rmdirSync(dir, { recursive: true });
  });

  describe('.updateCountryData', () => {
    const table = crypto.randomBytes(300000);
    const { content, meta } = download(table);

    it('should write the inflated table, record its hash, size and mtime, and send one GEO_REFRESH', async () => {
      await plugin.updateCountryData(item, content, meta);

      expect(fs.readFileSync(item.dataPath).equals(table)).to.be.true;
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

        expect(fs.readFileSync(item.dataPath).equals(table)).to.be.true;
        expect(refreshes).to.equal(2);
      });
    }

    it('should keep the previous table and leave no tmp file when the download does not match its hash', async () => {
      await plugin.updateCountryData(item, content, meta);
      const other = download(crypto.randomBytes(300000));

      await plugin.updateCountryData(item, other.content, meta);

      expect(fs.readFileSync(item.dataPath).equals(table)).to.be.true;
      expect(fs.existsSync(`${item.dataPath}.tmp`)).to.be.false;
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
