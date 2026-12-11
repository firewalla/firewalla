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

});
