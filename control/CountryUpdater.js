/*    Copyright 2019-2026 Firewalla Inc.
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

const log = require("../net2/logger.js")(__filename);

const rclient = require('../util/redis_manager.js').getRedisClient()

const firewalla = require("../net2/Firewalla.js");

const Block = require('./Block.js');
const CategoryUpdaterBase = require('./CategoryUpdaterBase.js');
const country = require('../extension/country/country.js')
const ipUtil = require('../util/IPUtil.js')

const { execFile } = require('child-process-promise')
const sem = require('../sensor/SensorEventManager.js').getInstance();

let instance = null

const EXPIRE_TIME = 60 * 60 * 48 // 2 days

// a failed ipset load is retried after RETRY_MIN, then twice as long each time up to RETRY_MAX
const RETRY_MIN = 10 * 60 * 1000
const RETRY_MAX = 6 * 60 * 60 * 1000

const _ = require('lodash')

const fsp = require('fs').promises
const net = require("net");

const Ipset = require('../net2/Ipset.js')

const DISK_CACHE_FOLDER = firewalla.getTempFolder() + '/country'

// CountryUpdater is responsible for updating dynamic ip/subnet
// presistent subnet set update is triggered in CategoryUpdateSensor
class CountryUpdater extends CategoryUpdaterBase {

  constructor() {
    if (instance == null) {
      super()
      this.inited = false;
      instance = this

      this.resetActiveCountries()
      execFile("mkdir", ["-p", DISK_CACHE_FOLDER]);
    }

    return instance
  }

  getCategory(code) {
    return `country:${code.toUpperCase()}`;
  }

  getCountry(category) {
    return category.substring(8);
  }

  getDynamicKey(category, ip6 = false) {
    return `dynamicCategory:${category}:ip${ip6?6:4}:net`
  }

  getDynamicIPv4Key(category) {
    return `dynamicCategory:${category}:ip4:net`
  }

  getDynamicIPv6Key(category) {
    return `dynamicCategory:${category}:ip6:net`
  }

  getActiveCountries() {
    return Object.keys(this.activeCountries);
  }

  // included/excluded ip/subnet should be implemented as exception rules

  async activateCountry(code) {
    if (this.activeCountries[code]) return

    const category = this.getCategory(code)

    this.activeCountries[code] = 1
    this.activeCategories[category] = 'hash:net'
    // use a larger hash size for country ipset since some country ipset may be large and cause performance issue
    await Block.setupCategoryEnv(category, 'hash:net', 32768, false, true);

    sem.emitEvent({
      type: 'Policy:CountryActivated',
      toProcess: 'FireMain',
      message: 'Country activated: ' + code,
      country: code
    })
  }

  async deactivateCountry(code) {
    log.info(`Deactivating country ${code} ...`)
    const category = this.getCategory(code)

    await Ipset.destroy(this.getIPSetName(category))
    await Ipset.destroy(this.getIPSetNameForIPV6(category))

    this.clearRetry(category)
    delete this.activeCountries[code]
    await this.deactivateCategory(category)
  }

  resetActiveCountries() {
    for (const category in this.retries) this.clearRetry(category)
    this.retries = {}
    this.activeCountries = {}
    this.activeCategories = {}
  }

  clearRetry(category) {
    if (!this.retries[category]) return
    clearTimeout(this.retries[category].timer)
    delete this.retries[category]
  }

  scheduleRetry(category) {
    const delay = this.retries[category] ? Math.min(this.retries[category].delay * 2, RETRY_MAX) : RETRY_MIN
    this.clearRetry(category)
    const timer = setTimeout(() => {
      this.recycleIPSet(category).catch(err => log.error(`Failed to recycle ipset for ${category}`, err.message))
    }, delay)
    this.retries[category] = { delay, timer }
    return delay
  }

  async refreshCategoryRecord(category) {
    const getKey46 = [this.getDynamicIPv4Key, this.getDynamicIPv6Key]

    for (const getKey of getKey46) {
      const key = getKey(category)
      const date = Math.floor(new Date() / 1000) - EXPIRE_TIME

      await rclient.zremrangebyscoreAsync(key, '-inf', date)
    }
  }

  async addDynamicEntries(category, options) {
    // v4 space are all static data now, v6 are added dynamically for memory concern
    for (let ip6 of [/*false,*/ true]) try {
      const key = this.getDynamicKey(category, ip6)

      const ipsetName = this.getIPSetName(category, false, ip6, options.useTemp)
      const entries = await rclient.zrangeAsync(key, 0, -1)
      await Ipset.restore(entries.map(entry => `add ${ipsetName} ${entry}`))
    } catch(err) {
      log.error(`Failed adding v${ip6?6:4} dynamic entries to ${category}`, err)
      throw err
    }
  }

  async updateIpset(category, ip6 = false, options) {
    const ipsetName = this.getIPSetName(category, false, ip6, options.useTemp)

    const country = this.getCountry(category);
    const file = DISK_CACHE_FOLDER + `/${country}.ip${ip6?6:4}`;

    if (options.useTemp && !ip6) try {
      const countFile = file + '.count'
      const entriesCount = Number(await fsp.readFile(countFile))
      const setMeta = await Ipset.read(ipsetName, true)
      const maxelem = Number(_.get(setMeta, 'header.maxelem'))
      if (Number.isNaN(maxelem) || entriesCount > maxelem) {
        await this.rebuildIpset(category, ip6, Object.assign({count: entriesCount}, options))
      }
    } catch(err) {
      log.error('Failed to rebuild temp ipset', err)
    }

    try {
      const fileContent = await fsp.readFile(file, 'utf8');
      const addresses = fileContent.split('\n').filter(Boolean);
      const ops = [`flush ${ipsetName}`].concat(addresses.map(addr => `add ${ipsetName} ${addr}`));
      await Ipset.restore(ops);
    } catch(err) {
      log.error(`Failed to update ipset by category ${category} with ipv${ip6?6:4} addresses`, err.message)
      throw err
    }
  }

  async addAddresses(country, ip6 = false, addresses) {
    if (!country || !this.isActivated(this.getCategory(country))
      || !Array.isArray(addresses) || addresses.length === 0) {
      return
    }

    const file = DISK_CACHE_FOLDER + `/${country}.ip${ip6?6:4}`;
    await fsp.writeFile(file, addresses.join('\n') + '\n');
    const countFile = file + '.count'
    await fsp.writeFile(countFile, String(addresses.length));
  }

  async updatePersistentIPSets(category, ip6 = false, options) {
    if (this.isActivated(category))
      await this.updateIpset(category, ip6, options);
  }

  async checkActivationStatus(category) {
    const v4Active = await Ipset.isReferenced(this.getIPSetName(category))
    const v6Active = await Ipset.isReferenced(this.getIPSetNameForIPV6(category))

    return v4Active || v6Active
  }

  async recycleIPSet(category, deactivate = true) {
    if (deactivate) {
      // remove inactive ipset as it might occupies a lot mem
      const active = await this.checkActivationStatus(category);

      if (!active) {
        await this.deactivateCountry(this.getCountry(category));
        log.info(`Deactivated ${category} due to unreferenced ipsets`)
        return
      }
    }

    await this.createTempIpsets(category, true);

    try {
      // only update v4 persistent set, v6 space is too big for this approach
      await this.updatePersistentIPSets(category, false, {useTemp: true});

      await this.addDynamicEntries(category, {useTemp: true});
    } catch(err) {
      // a temp set that is not fully loaded must not replace the live one
      await Ipset.destroy(this.getTempIPSetName(category))
      await Ipset.destroy(this.getTempIPSetNameForIPV6(category))
      const delay = this.scheduleRetry(category)
      log.error(`Failed to load ipset for ${category}, previous list kept, retry in ${delay / 60000} min`)
      return
    }

    await this.swapIpset(category, true);

    this.clearRetry(category)
    this.attemptedCategories[category] = true;
    log.info(`Successfully recycled ipset for category ${category}`)
  }

  // Incrementally update IPv6 country ipset from observed traffic.
  // IPv4 is bulk-loaded from disk cache in recycleIPSet; v6 address space is too
  // large for that approach, so individual IPs/CIDRs are added as they appear.
  async updateIP(ip, code, add = true) {
    if (!ip || ip == 'undefined') {
      return
    }
    const fam = net.isIP(ip)
    if (fam !== 6)
      return

    let CIDRs = [ ip ]
    const geoip = country.geoip.lookup(ip)
    if (geoip && (!code || geoip.country == code)) {
      code = geoip.country
      CIDRs = ipUtil.numberToCIDRs(geoip.range[0], geoip.range[1], fam)
    }
    if (!code) return
    log.debug('updateIP', ip, code, CIDRs)

    const category = this.getCategory(code)

    if(!this.isActivated(category)) {
      return
    }

    const ipset = this.getIPSetNameForIPV6(category)
    const key = this.getDynamicIPv6Key(category)

    if (add) {
      const now = Math.floor(Date.now() / 1000)
      await rclient.zaddAsync(key, _.flatMap(CIDRs, v => [now, v]))

      // add ipset right away to enforce policies
      // as v6 spaces is already standardized to CIDR
      CIDRs.forEach(entry => Ipset.add(ipset, entry, {}, true))
    } else {
      await rclient.zremAsync(key, CIDRs)
      CIDRs.forEach(entry => Ipset.del(ipset, entry, true))
    }
  }
}

module.exports = CountryUpdater
