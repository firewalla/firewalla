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

const log = require('../../net2/logger.js')(__filename);
const f = require('../../net2/Firewalla.js');
const fc = require('../../net2/config.js');
const sem = require('../../sensor/SensorEventManager.js').getInstance();
const fsp = require('fs').promises;
const RangeTable = require('../../util/RangeTable.js');
const { decode } = require('./AsnMapDecoder.js');

const featureName = 'asn';

// IP to ASN lookup. In FireMain ASNIntelPlugin decodes and saves the tables; FireApi (flow queries)
// loads the saved files, and reloads one when FireMain sends ASN_REFRESH. FireMain also loads them at
// start, because the plugin waits for iptables and the alarm queue is processed before that. Other
// processes have no table.
class ASN {
  constructor() {
    this.asnDataFolder = `${f.getRuntimeInfoFolder()}/asnData`;
    this.tables = { 4: null, 6: null };
    if (f.isApi()) {
      // a load can finish after the feature is turned off, so the flag is checked again after it
      sem.on('ASN_REFRESH', async (event) => {
        if (fc.isFeatureOn(featureName)) await this.loadTable(event.family);
        if (!fc.isFeatureOn(featureName)) this.clearTable(event.family);
      });
      fc.onFeature(featureName, async (feature, on) => {
        for (const family of [4, 6]) on ? await this.loadTable(family) : this.clearTable(family);
        if (!fc.isFeatureOn(featureName)) for (const family of [4, 6]) this.clearTable(family);
      });
    }
    if (f.isMain() || f.isApi())
      this.initialized = this.init();
  }

  async init() {
    try {
      await fc.getConfig(true);
      if (fc.isFeatureOn(featureName))
        for (const family of [4, 6]) await this.loadTable(family);
      if (!fc.isFeatureOn(featureName)) for (const family of [4, 6]) this.clearTable(family);
    } catch (err) {
      log.error('Failed to load ASN tables', err.message);
    }
  }

  getTablePath(family) {
    return `${this.asnDataFolder}/asn${family}.tbl`;
  }

  // the checksum of the published map the loaded table was built from
  getSourceHash(family) {
    return this.tables[family] && this.tables[family].sourceHash;
  }

  // the decoded table saved by updateTable, so a restart does not decode again. No file means no
  // table, because removeTable deletes it; an unreadable file keeps the table in use.
  async loadTable(family) {
    try {
      this.tables[family] = RangeTable.fromBuffer(await fsp.readFile(this.getTablePath(family)));
    } catch (err) {
      if (err.code === 'ENOENT') this.tables[family] = null;
      else log.error(`Failed to load ASN table ${this.getTablePath(family)}`, err.message);
    }
  }

  // data: the published map, unzipped. sha256sum: the checksum cloud cache knows it by.
  // Throws without touching the table in use when the map cannot be read.
  async updateTable(family, data, sha256sum) {
    const table = decode(data);
    if (table.family !== family) throw new Error(`ASN map is for IPv${table.family}, expected IPv${family}`);
    table.sourceHash = sha256sum;
    const path = this.getTablePath(family), tmpPath = `${path}.tmp.${process.pid}`;
    await fsp.mkdir(this.asnDataFolder, { recursive: true });
    await fsp.writeFile(tmpPath, table.toBuffer(sha256sum));
    await fsp.rename(tmpPath, path);
    this.tables[family] = table;
  }

  clearTable(family) {
    this.tables[family] = null;
  }

  async removeTable(family) {
    this.clearTable(family);
    await fsp.unlink(this.getTablePath(family)).catch(err => {
      if (err.code !== 'ENOENT') log.error(`Failed to remove ASN table ${this.getTablePath(family)}`, err.message);
    });
  }

  // the number of the AS that announces ip, null when none does or no map is loaded
  getASN(ip) {
    if (typeof ip !== 'string') return null;
    let family = 4, addr;
    if (ip.includes(':')) {
      addr = RangeTable.parseIPv6(ip);
      if (addr === null) return null;
      if (addr[0] === 0 && addr[1] === 0 && addr[2] === 0xffff) addr = addr[3]; // IPv4-mapped
      else family = 6;
    } else {
      addr = RangeTable.parseIPv4(ip);
      if (addr === null) return null;
    }
    const table = this.tables[family];
    return table && table.lookup(addr) || null;
  }
}

module.exports = new ASN();
