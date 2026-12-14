/*    Copyright 2021-2024 Firewalla Inc.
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

const log = require('../net2/logger.js')(__filename);
const Sensor = require('./Sensor.js').Sensor;
const cc = require('../extension/cloudcache/cloudcache.js');
const sem = require('./SensorEventManager.js').getInstance();
const zlib = require('zlib');
const fs = require('fs');
const fsp = require('fs').promises
const stream = require('stream');
const countryDataFolder = require('../extension/country/country.js').countryDataFolder
const pipelineAsync = require('util').promisify(stream.pipeline);
const Buffer = require('buffer').Buffer;
const crypto = require('crypto');
const compact = require('../vendor_lib/geoip-lite/compact.js');

// dataPath holds the table in the layout of compact.js, which geoip.js prefers. legacyPath is where older versions
// write the downloaded layout: they read only that file, so the compact one never misleads them
const hashData = [{
    hashKey: "mmdb:ipv4",
    dataPath: `${countryDataFolder}/geoip-country.compact.dat`,
    legacyPath: `${countryDataFolder}/geoip-country.dat`,
    type: "ipv4"
}, {
    hashKey: "mmdb:ipv6",
    dataPath: `${countryDataFolder}/geoip-country6.compact.dat`,
    legacyPath: `${countryDataFolder}/geoip-country6.dat`,
    type: "ipv6"
}]
const featureName = "country";
// hashKey -> the last queued updateCountryData of that table
const updates = {};
class CountryIntelPlugin extends Sensor {
    async run() {
        this.hookFeature(featureName);
    }
    async globalOn() {
        const geoDatChangeEvent = {
            type: 'GEO_DAT_CHANGE',
            dir: countryDataFolder,
            message: countryDataFolder,
        }
        sem.emitLocalEvent(geoDatChangeEvent);
        sem.sendEventToFireApi(geoDatChangeEvent);
        for (const item of hashData) {
            try {
                await cc.enableCache(item.hashKey, (data, meta) => {
                    // one update per table at a time: every update of a table stages it in the same tmp file
                    updates[item.hashKey] = (updates[item.hashKey] || Promise.resolve())
                        .then(() => this.updateCountryData(item, data, meta));
                });
            } catch (err) {
                log.error("Failed to process country data:", item.hashKey);
            }
        }
    }
    // update country data and use in geoip-lite
    async updateCountryData(item, content, meta) {
        // written aside and renamed over dataPath once verified: a geoip reload in any process, at any time,
        // reads either the previous file or the new one, never a partial or unverified one
        const tmpPath = `${item.dataPath}.tmp`;
        // "<sha256> <size> <mtimeNs>" of the table in dataPath, recorded once it is in place
        const shaPath = `${item.dataPath}.sha256`;
        // nothing reads the downloaded layout once the compact table is in place; an older version run in between
        // writes it again
        const removeLegacy = () => Promise.all([item.legacyPath, `${item.legacyPath}.sha256`]
            .map(p => fsp.unlink(p).catch(() => {})));
        try {
            if (!content || content.length < 10) {
                // likely invalid, return null for protection
                log.error(`Invalid country data content for ${item.hashKey}, ignored`);
                return;
            }
            // cloudcache hands its data over at every start; a table already on disk needs no rewrite and no reload
            // size and mtime tie the hash to the file written then: an older version rewrites or removes the
            // table and leaves the hash file
            const stat = await fsp.stat(item.dataPath, { bigint: true }).catch(() => null);
            if (meta.sha256sumOrigin && stat && await fsp.readFile(shaPath, 'utf8').catch(() => null)
                == `${meta.sha256sumOrigin} ${stat.size} ${stat.mtimeNs}`) {
                log.info(`Country Data ${item.hashKey} unchanged`);
                await removeLegacy();
                return;
            }
            const buf = Buffer.from(content, 'base64');
            // inflated and converted in pieces straight to the file: the IPv6 data is over 40 MB, and is never
            // held whole; the hash is of the downloaded layout, as sha256sumOrigin is
            const hash = crypto.createHash('sha256');
            await pipelineAsync(
                stream.Readable.from([buf]),
                zlib.createInflate(),
                new stream.Transform({
                    transform(chunk, encoding, callback) {
                        hash.update(chunk);
                        callback(null, chunk);
                    }
                }),
                compact.createConverter(item.type === 'ipv6' ? 6 : 4),
                fs.createWriteStream(tmpPath)
            );
            const sha256 = hash.digest('hex');
            if (meta.sha256sumOrigin) {
              if (sha256 != meta.sha256sumOrigin) {
                throw new Error(`Orignal sha256 doesn't match, written:${sha256}, expected:${meta.sha256sumOrigin}`)
              }
            }
            await fsp.unlink(shaPath).catch(() => {});
            await fsp.rename(tmpPath, item.dataPath);
            await fsp.stat(item.dataPath, { bigint: true })
                .then(written => fsp.writeFile(shaPath, `${sha256} ${written.size} ${written.mtimeNs}`))
                .catch(err => log.warn('Failed to record country data hash', err.message));
            await removeLegacy();
            log.info(`Loaded Country Data ${item.hashKey} successfully.`);
            const geoRefreshEvent = {
                type: 'GEO_REFRESH',
                dataType: item.type,
                message: item.type,
            }
            sem.emitLocalEvent(geoRefreshEvent);
            sem.sendEventToFireApi(geoRefreshEvent);
        } catch (err) {
            log.error("Failed to update country data, err:", err);
            await fsp.unlink(tmpPath).catch(err => {
              log.error('Error removing cache file', tmpPath, err)
            })
        }
    }
    async globalOff() {
        for (const item of hashData) {
            await cc.disableCache(item.hashKey);
        }
        const geoDatChangeEvent = {
            type: 'GEO_DAT_CHANGE',
            dir: null,
            message: 'repo default',
        }
        sem.emitLocalEvent(geoDatChangeEvent);
        sem.sendEventToFireApi(geoDatChangeEvent);
        const geoRefreshEvent = {
            type: 'GEO_REFRESH',
            dataType: null,
            message: 'all',
        }
        sem.emitLocalEvent(geoRefreshEvent);
        sem.sendEventToFireApi(geoRefreshEvent);

    }
}

module.exports = CountryIntelPlugin;
