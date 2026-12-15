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

const log = require('../net2/logger.js')(__filename);
const Sensor = require('./Sensor.js').Sensor;
const sem = require('./SensorEventManager.js').getInstance();
const cc = require('../extension/cloudcache/cloudcache.js');
const asn = require('../extension/asn/asn.js');

const hashData = [{
  hashKey: "asnmap:ipv4",
  family: 4
}, {
  hashKey: "asnmap:ipv6",
  family: 6
}]
const featureName = "asn";

class ASNIntelPlugin extends Sensor {
  async run() {
    this.hookFeature(featureName);
  }

  async globalOn() {
    this.featureOn = true;
    for (const item of hashData) {
      await asn.loadTable(item.family);
      await cc.enableCache(item.hashKey, (data, meta) => {
        this.updateASNData(item, data, meta);
      }, { unzip: 'gzip' });
    }
  }

  async updateASNData(item, content, meta) {
    try {
      if (!content) {
        // no metadata either: the cloud does not publish the map, or cloud cache dropped it as too old
        if (!meta) {
          await asn.removeTable(item.family);
          this.sendRefresh(item.family);
        }
        return;
      }
      if (meta.sha256sum === asn.getSourceHash(item.family)) return;
      await asn.updateTable(item.family, content, meta.sha256sum);
      log.info(`Loaded ASN Data ${item.hashKey} successfully.`);
      this.sendRefresh(item.family);
    } catch (err) {
      log.error(`Failed to update ASN data ${item.hashKey}, err:`, err.message);
    }
    // an update that was still running when the feature went off must not bring the table back
    if (!this.featureOn) asn.clearTable(item.family);
  }

  // FireMon and FireApi load the saved table themselves, see extension/asn/asn.js
  sendRefresh(family) {
    const event = { type: 'ASN_REFRESH', family, message: `IPv${family}` };
    sem.sendEventToFireMon(event);
    sem.sendEventToFireApi(event);
  }

  async globalOff() {
    this.featureOn = false;
    for (const item of hashData) {
      await cc.disableCache(item.hashKey);
      asn.clearTable(item.family);
    }
  }
}

module.exports = ASNIntelPlugin;
