/*    Copyright 2016 Firewalla LLC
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

let chai = require('chai');
let should = chai.should;
let expect = chai.expect;
let assert = chai.assert;
const fs = require('fs');
const os = require('os');
const path = require('path');

let country = require('../extension/country/country.js');

describe('Country', () => {

  describe('.getCountry', () => {

    it('should return the right countries for ip addresses', async () => {
      let mappings = {
        // "123.58.180.7": "CN",
        "13.35.186.7": "HK",
        "151.101.73.67": "US",
        "97.64.107.97": "US",
        "58.38.224.108": "CN"
      }

      await country.init();

      for(let ip in mappings) {
        expect(country.getCountry(ip)).to.equal(mappings[ip]);
      }
    })

    // the module decides by process.title when it is required, so it is required again as FireMon
    it('should return null in FireMon and not load the geoip module there', () => {
      const title = process.title;
      const paths = ['../extension/country/country.js', '../vendor_lib/geoip-lite/geoip.js'].map(p => require.resolve(p));
      const cached = paths.map(p => require.cache[p]);
      try {
        process.title = 'FireMon';
        for (const p of paths) delete require.cache[p];
        expect(require(paths[0]).getCountry('58.38.224.108')).to.be.null;
        expect(require.cache[paths[1]]).to.be.undefined;
      } finally {
        process.title = title;
        paths.forEach((p, i) => { require.cache[p] = cached[i]; });
      }
    })

  });

  describe('.loadDBFiles', () => {
    const bundled = path.join(__dirname, '../extension/country/data');
    const folder = country.countryDataFolder;
    let dir;

    before(() => {
      dir = fs.mkdtempSync(path.join(os.tmpdir(), 'country-'));
      fs.copyFileSync(`${bundled}/geoip-country.dat`, `${dir}/geoip-country.dat`);
      country.countryDataFolder = dir;
    });

    after(() => {
      country.countryDataFolder = folder;
      country.updateGeodatadir(bundled);
      country.reloadDataSync();
      fs.rmdirSync(dir, { recursive: true });
    });

    it('should switch to the folder before checking files, and load only the tables found there', async () => {
      const loaded = [];
      country.reloadDataSync = type => {
        loaded.push(type);
        Object.getPrototypeOf(country).reloadDataSync.call(country, type);
      };
      try {
        const done = country.loadDBFiles();
        // a GEO_REFRESH arriving while the files are checked has to read this folder too
        expect(country.geodatadir).to.equal(dir);
        await done;
      } finally {
        delete country.reloadDataSync;
      }
      expect(loaded).to.eql(['ipv4']);
      expect(country.getCountry('58.38.224.108')).to.equal('CN');
    })
  });

  describe('compact tables', () => {
    const stream = require('stream');
    const { promisify } = require('util');
    const compact = require('../vendor_lib/geoip-lite/compact.js');
    const { aton6 } = require('../vendor_lib/geoip-lite/utils.js');
    const bundled = path.join(__dirname, '../extension/country/data');
    const folder = country.countryDataFolder;
    const ntoa4 = n => [24, 16, 8, 0].map(s => (n >>> s) & 255).join('.');
    let dir;

    const convert = (source, target, family) => promisify(stream.pipeline)(
      stream.Readable.from([source]), compact.createConverter(family), fs.createWriteStream(target));

    before(() => {
      dir = fs.mkdtempSync(path.join(os.tmpdir(), 'country-'));
      country.countryDataFolder = dir;
    });

    after(() => {
      country.countryDataFolder = folder;
      country.updateGeodatadir(bundled);
      country.reloadDataSync();
      fs.rmdirSync(dir, { recursive: true });
    });

    it('should answer IPv4 lookups, ranges included, as the downloaded layout does', async () => {
      const source = fs.readFileSync(`${bundled}/geoip-country.dat`);
      const ips = [];
      for (let p = 0; p < source.length; p += 10 * 97) {
        const start = source.readUInt32BE(p), end = source.readUInt32BE(p + 4);
        ips.push(ntoa4(start), ntoa4(Math.floor(start / 2 + end / 2)), ntoa4(end), ntoa4(end + 1));
      }
      const expected = ips.map(ip => country.geoip.lookup(ip));
      await convert(source, `${dir}/geoip-country.compact.dat`, 4);

      await country.loadDBFiles();

      // compared one by one: a deep equal over thousands of results takes chai longer than the test timeout
      const differing = ips.filter((ip, i) => JSON.stringify(country.geoip.lookup(ip)) !== JSON.stringify(expected[i]));
      expect(differing).to.eql([]);
      expect(expected.filter(Boolean).length).to.be.above(ips.length / 2);
    });

    it('should answer IPv6 lookups from both levels of the table, with the ranges CountryUpdater turns into CIDRs', async () => {
      const ranges = [
        ['2001:db8:0:1::', '2001:db8:0:1:ffff:ffff:ffff:ffff', 'US'],
        ['2001:db8:0:2::8000', '2001:db8:0:3::ffff', 'DE'],
        ['2001:db8:0:3::1:0', '2001:db8:0:4:ffff:ffff:ffff:ffff', 'KR'],
      ];
      const source = Buffer.alloc(ranges.length * 34);
      ranges.forEach(([start, end, code], i) => {
        aton6(start).concat(aton6(end)).forEach((word, k) => source.writeUInt32BE(word, i * 34 + k * 4));
        source.write(code, i * 34 + 32, 'latin1');
      });
      await convert(source, `${dir}/geoip-country6.compact.dat`, 6);

      await country.loadDBFiles();

      for (const [start, end, code] of ranges) {
        for (const ip of [start, end]) {
          const r = country.geoip.lookup(ip);
          expect(r.country).to.equal(code);
          expect(r.range).to.eql([aton6(start), aton6(end)]);
        }
      }
      for (const ip of ['2001:db8::ffff', '2001:db8:0:2::7fff', '2001:db8:0:5::']) {
        expect(country.geoip.lookup(ip)).to.be.null;
      }
    });

    it('should prefer the compact table over one an older version left, and drop it for a folder without one', async () => {
      // 192.0.2.0/24 has no country in the downloaded table
      fs.copyFileSync(`${bundled}/geoip-country.dat`, `${dir}/geoip-country.dat`);
      const source = Buffer.alloc(10);
      source.writeUInt32BE(0xc0000200, 0);
      source.writeUInt32BE(0xc00002ff, 4);
      source.write('DE', 8, 'latin1');
      await convert(source, `${dir}/geoip-country.compact.dat`, 4);

      await country.loadDBFiles();
      expect(country.getCountry('192.0.2.1')).to.equal('DE');
      expect(country.getCountry('::ffff:192.0.2.1')).to.equal('DE');
      expect(country.getCountry('58.38.224.108')).to.be.null;

      country.updateGeodatadir(bundled);
      country.reloadDataSync('ipv4');
      expect(country.getCountry('192.0.2.1')).to.be.null;
      expect(country.getCountry('58.38.224.108')).to.equal('CN');
    });
  });

});
