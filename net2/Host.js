/*    Copyright 2016-2026 Firewalla Inc.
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
const log = require('./logger.js')(__filename);

const rclient = require('../util/redis_manager.js').getRedisClient()
const MessageBus = require('./MessageBus.js');
const messageBus = new MessageBus('info')
const sem = require('../sensor/SensorEventManager.js').getInstance();
const fwapc = require('./fwapc.js');

const spoofer = require('./Spoofer.js');
const sysManager = require('./SysManager.js');
const Mode = require('./Mode.js')

const util = require('util')
const fc = require('./config.js');
const f = require('./Firewalla.js');

const { getPreferredName, getPreferredBName } = require('../util/util.js')

const bone = require("../lib/Bone.js");
const flowUtil = require('../net2/FlowUtil.js');

const linux = require('../util/linux.js');

const HostTool = require('../net2/HostTool.js')
const hostTool = new HostTool()

const VPNClient = require('../extension/vpnclient/VPNClient.js');
const VirtWanGroup = require('./VirtWanGroup.js');

const getCanonicalizedDomainname = require('../util/getCanonicalizedURL').getCanonicalizedDomainname;
const { getLocalDomainSuffix, isReservedLocalHostname } = require('../util/util.js');

const TagManager = require('./TagManager.js');
const Tag = require('./Tag.js');

const fs = require('fs');
const Promise = require('bluebird');
Promise.promisifyAll(fs);

const Dnsmasq = require('../extension/dnsmasq/dnsmasq.js');
const dnsmasq = new Dnsmasq();
const _ = require('lodash');
const {Address4, Address6} = require('ip-address');
const LRU = require('lru-cache');
const Ipset = require('./Ipset.js');

const {Rule} = require('./Iptables.js');
const iptc = require('../control/IptablesControl.js');

const Monitorable = require('./Monitorable');
const Constants = require('./Constants.js');

const AsyncLock = require('../vendor_lib/async-lock');
const lock = new AsyncLock();

const iptool = require('ip');

const platformLoader = require('../platform/PlatformLoader.js');
const platform = platformLoader.getPlatform();
const TimeUsageTool = require('../flow/TimeUsageTool.js');

const blockControl = require('../control/BlockControl.js');

// mac => time of the last ensureCreateEnforcementEnv call
const envCreatedMap = {};
// sets of a removed device used more recently than this may still get an iptables rule
const ENV_IDLE = 10 * 60 * 1000;
const REGEX_DEVICE_SET = /^c_([0-9A-F:]{17})_(set|mac_set|ip4|ip6)$/;
let orphanSweepCursor = null;
let orphanSweepRunning = false;

// retry delay after a failed device identify, doubled per consecutive failure
const IDENTIFY_RETRY_BASE = 5 * 60;
const IDENTIFY_RETRY_MAX = 24 * 3600;

// how long an address seen on another network stays in the device hosts file, well below
// hostExpirationSecs so a device that moved does not keep its old address for hours
const HOSTS_FILE_OTHER_NET_IP_TTL_MS = 45 * 60 * 1000;
const HOSTS_FILE_MAX_NETWORKS = 32;

class Host extends Monitorable {
  constructor(obj, noEnvCreation = false) {
    if (!Monitorable.instances[obj.mac]) {
      super(obj)
      if (this.o.ipv4) {
        this.o.ipv4Addr = this.o.ipv4;
      }

      this.ipCache = new LRU({max: 50, maxAge: 150 * 1000}); // IP timeout in lru cache is 150 seconds
      this._mark = false;
      if (this.o.ipv6Addr) {
        this.ipv6Addr = this.o.ipv6Addr
      }

      // Waiting for IPTABLES_READY event is not necessary here
      // Host object should only be created after initial setup of iptables to avoid racing condition
      if (f.isMain() && !noEnvCreation) (async () => {
        this.spoofing = false;
        await this.initAutoGroup();

        await Host.ensureCreateEnforcementEnv(this.o.mac)

        messageBus.subscribeOnce(this.constructor.getUpdateCh(), this.getGUID(), this.onUpdate.bind(this))

        // derive bname/localDomain/userLocalDomain, a host created from scratch has none of them
        // yet. The publish is picked up by the subscription above, which schedules the hosts file
        await this.update(this.o, false, true)

        await this.applyPolicy()
      })().catch(err => {
        log.error(`Error initializing Host ${this.o.mac}`, err);
      })

      Monitorable.instances[obj.mac] = this;
      log.info('Created new Host', obj.mac)
    }
    return Monitorable.instances[obj.mac];
  }

  getUniqueId() {
    return this.o.mac
  }

  async update(obj, partial = false, save = false) {
    await lock.acquire(`UPDATE_${this.getGUID()}`, async () => {
      const updatedKeys = await super.update(obj, partial)

      if (this.o.ipv4 && this.o.ipv4Addr != this.o.ipv4 ) {
        this.o.ipv4Addr = this.o.ipv4;
        updatedKeys.push('ipv4Addr')
      }

      const bname = getPreferredBName(this.o)
      if (bname && bname != this.o.bname) {
        this.o.bname = bname
        updatedKeys.push('bname')
      }

      const name = this.o.name || bname;
      if (name) {
        const localDomain = getCanonicalizedDomainname(name.replace(/\s+/g, "."))
        if (localDomain != this.o.localDomain) {
          log.verbose('localDomain updated', name, localDomain)
          this.o.localDomain = localDomain
          updatedKeys.push('localDomain')
        }
      }
      if (this.o.customizeDomainName) {
        const userLocalDomain = getCanonicalizedDomainname(this.o.customizeDomainName.replace(/\s+/g, "."));
        if (userLocalDomain != this.o.userLocalDomain) {
          this.o.userLocalDomain = userLocalDomain
          updatedKeys.push('userLocalDomain')
        }
      }

      for (const f of Host.metaFieldsJson) {
        if (this.o[f]) this[f] = this.o[f]
      }

      // TODO: compare before saving and publishing to redis
      if (save) {
        this._rememberNetworkIPv4();
        await this.save(updatedKeys)
        // only what this update wrote: the rest of this.o can be a stale copy (FireApi builds its
        // Host from a cache) and subscribers overwrite their own state with whatever they get
        messageBus.publish(Host.getUpdateCh(), this.getGUID(), _.pick(this.o, updatedKeys))
      }

      return updatedKeys
    }).catch((err) => {
      log.error(`Failed to update Host ${this.o.mac}`, err.message, obj);
    });
  }

  static getIpSetName(mac, af = 4) {
    return `c_${mac}_ip${af}`;
  }

  static getMacSetName(mac) {
    return `c_${mac}_mac_set`;
  }

  static getDeviceSetName(mac) {
    return `c_${mac}_set`;
  }

  static async ensureCreateEnforcementEnv(mac) {
    if (envCreatedMap[mac]) {
      envCreatedMap[mac] = Date.now();
      return;
    }
    // shared with destroyOrphanEnvs, so the sets are recreated after a sweep, not destroyed under it
    await lock.acquire(`ENV_${mac}`, async () => {
      if (envCreatedMap[mac]) return;
      // host set doesn't have many elements, leave hashsize to 128
      await Ipset.create(Host.getIpSetName(mac, 4), 'hash:ip', false, { maxelem: 10, timeout: 900 });
      await Ipset.create(Host.getIpSetName(mac, 6), 'hash:ip', true, { maxelem: 30, timeout: 900 });
      await Ipset.create(Host.getMacSetName(mac), 'hash:mac', false, { maxelem: 1 });
      await Ipset.add(Host.getMacSetName(mac), mac);
      await Ipset.create(Host.getDeviceSetName(mac), 'list:set');
      await Ipset.add(Host.getDeviceSetName(mac), Host.getMacSetName(mac));
      await Ipset.add(Host.getDeviceSetName(mac), Host.getIpSetName(mac, 4));
      await Ipset.add(Host.getDeviceSetName(mac), Host.getIpSetName(mac, 6));
      envCreatedMap[mac] = Date.now();
    });
  }

  // destroys the sets of removed devices that are idle and unreferenced, up to limit devices per
  // run. A rule torn down with the device recreates its sets, so they usually go a run later
  static async destroyOrphanEnvs(limit = 200) {
    if (orphanSweepRunning) return;
    orphanSweepRunning = true;
    try {
      const setsByMac = {};
      for (const set of await Ipset.read(null, true)) {
        const match = set.name && set.name.match(REGEX_DEVICE_SET);
        if (match)
          (setsByMac[match[1]] = setsByMac[match[1]] || new Set()).add(set.name);
      }
      const macs = Object.keys(setsByMac).sort();
      // start after the last device of the previous run, so the ones skipped every run can't starve the rest
      let start = orphanSweepCursor ? macs.findIndex(mac => mac > orphanSweepCursor) : 0;
      if (start < 0) start = 0;
      let count = 0;
      for (const mac of macs.slice(start).concat(macs.slice(0, start))) {
        if (count >= limit) break;
        await lock.acquire(`ENV_${mac}`, async () => {
          if (await hostTool.macExists(mac)) return;
          // checked in the same tick as the delete below, so a later ensure call takes the lock
          if (Monitorable.instances[mac]) return;
          count++;
          orphanSweepCursor = mac;
          if (Date.now() - (envCreatedMap[mac] || 0) < ENV_IDLE) return;
          delete envCreatedMap[mac];

          for (const name of [Host.getDeviceSetName(mac), Host.getMacSetName(mac), Host.getIpSetName(mac, 4), Host.getIpSetName(mac, 6)]) {
            if (!setsByMac[mac].has(name)) continue;
            if (Monitorable.instances[mac] || await Ipset.isReferenced(name)) {
              log.verbose('Keeping referenced ipset of removed device', name);
              return;
            }
            log.info('Destroying ipset of removed device', name);
            await Ipset.destroy(name);
          }
        });
      }
    } finally {
      orphanSweepRunning = false;
    }
  }

  async destroyEnv() {
    // sets this process never created were destroyed when it started
    if (!envCreatedMap[this.o.mac])
      return;
    log.info('Flushing ipset for', this.o.mac)
    await Ipset.flush(Host.getIpSetName(this.o.mac, 4))
    await Ipset.flush(Host.getIpSetName(this.o.mac, 6))
    await Ipset.flush(Host.getMacSetName(this.o.mac))
    await Ipset.flush(Host.getDeviceSetName(this.o.mac))
  }

  /* example of ipv6Host
  1) "mac"
  2) "B8:53:AC:5F:99:51"
  3) "firstFoundTimestamp"
  4) "1511599097.786"
  5) "lastActiveTimestamp"
  6) "1511846844.798"

  */

  async saveSinglePolicy(name, policy) {
    await super.saveSinglePolicy(name, policy)

    if (name == 'ipAllocation') {
      let add = false
      if (policy.dhcpIgnore) add = true
      if (platform.isFireRouterManaged()) {
        if (policy.allocations && Object.keys(policy.allocations).some(
          uuid => policy.allocations[uuid].type === "static" && sysManager.getInterfaceViaUUID(uuid)
        ))
          add = true;
      } else {
        if (policy.type === "static")
          add = true;
      }
      if (add)
        await rclient.saddAsync(Constants.REDIS_KEY_HOST_DHCPCONF, this.getGUID());
      else
        await rclient.sremAsync(Constants.REDIS_KEY_HOST_DHCPCONF, this.getGUID());
    }
  }

  async setPolicyAsync(name, policy, syncToMsp = false) {
    if (!this.policy) await this.loadPolicyAsync();
    if (name == 'dnsmasq') {
      if (policy.alternativeIp && policy.type === "static") {
        const mySubnet = sysManager.mySubnet();
        if (!iptool.cidrSubnet(mySubnet).contains(policy.alternativeIp)) {
          throw new Error(`Alternative IP address should be in ${mySubnet}`)
        }
      }
      if (policy.secondaryIp && policy.type === "static") {
        const mySubnet2 = sysManager.mySubnet2();
        if (!iptool.cidrSubnet(mySubnet2).contains(policy.secondaryIp)) {
          throw new Error(`Secondary IP address should be in ${mySubnet2}`)
        }
      }
    }

    return super.setPolicyAsync(name, policy, syncToMsp)
  }

  // options: { dvlanId: dvlanId, wpax: wpax }
  async setAutoGroupAsync(tag, ssid, options = {}) {
    log.debug(`Setting auto group for ${this.o.mac}`, tag, ssid, options);
    await hostTool.setWirelessAutoGroup(this.o.mac, String(tag), ssid, options);
    this.o.autoGroup = {
      tag: tag,
      ssid: ssid,
      ts: Date.now(),
      ...options,
    };
    return await this.save(["autoGroup"]);
  }

  async resetAutoGroupAsync() {
    log.debug(`Resetting auto group for ${this.o.mac}`);
    await hostTool.resetWirelessAutoGroup(this.o.mac);
    // delete rather than null, save() would store null as the string "null"
    delete this.o.autoGroup;
    await hostTool.deleteKeysInMAC(this.o.mac, ["autoGroup"]);
  }

  async initAutoGroup() {
    if (this.o.autoGroup)
      return;
    const parsed = await hostTool.getWirelessAutoGroup(this.o.mac);
    if (!parsed || !parsed.tag || (!parsed.ssid && parsed.auth !== "mab"))
      return;
    this.o.autoGroup = parsed;
    await this.save(["autoGroup"]);
  }

  // deleting a group doesn't touch autoGroup, which would otherwise lock the device to it
  async _isAutoGroupTagGone(autoGroup) {
    return !await TagManager.tagUidExists(autoGroup.tag) ||
      !!autoGroup.userTag && !await TagManager.tagUidExists(autoGroup.userTag);
  }

  // FireApi's host object can be a minute old: reset only if the stored lock is still this one,
  // otherwise load the stored one. Returns true if reset
  async _getStoredAutoGroup() {
    try {
      return JSON.parse(await rclient.hgetAsync(hostTool.getMacKey(this.o.mac), "autoGroup"));
    } catch (err) {
      return null;
    }
  }

  async _resetAutoGroupIfStored(autoGroup) {
    const stored = await this._getStoredAutoGroup();
    if (_.isObject(stored) && (String(stored.tag) !== String(autoGroup.tag) ||
      (stored.userTag || "") !== (autoGroup.userTag || "") || stored.ts !== autoGroup.ts)) {
      this.o.autoGroup = stored;
      return false;
    }
    await this.resetAutoGroupAsync();
    return true;
  }

  // needs no station status, so it also runs when fwapc can't be reached
  async resetAutoGroupIfTagGone() {
    const autoGroup = this.o.autoGroup;
    if (!_.isObject(autoGroup) || !autoGroup.tag || !await this._isAutoGroupTagGone(autoGroup))
      return false;
    return this._resetAutoGroupIfStored(autoGroup);
  }

  // 0. reset if its group no longer exists
  // 1. if not connected (no staStatus), keep autoGroup until expire (30 days for mab without a PPSK key, 10 minutes otherwise)
  // 2. if a dot1x group, reset only when the station is no longer 802.1x authenticated
  // 3. otherwise (ppsk/default/mab), reset if connected on a different ssid, mab may have no ssid
  async getHostAutoGroup(staStatus, recheck = true) {
    const autoGroup = this.o.autoGroup;
    if (!autoGroup)
      return null;
    // a newer stored lock is checked once more
    const reset = async () => {
      if (await this._resetAutoGroupIfStored(autoGroup))
        return null;
      return recheck ? this.getHostAutoGroup(staStatus, false) : this.o.autoGroup;
    };
    if (!_.isObject(autoGroup) || !autoGroup.tag || (!autoGroup.ssid && autoGroup.auth !== "mab"))
      return reset();

    if (await this._isAutoGroupTagGone(autoGroup))
      return reset();

    if (!staStatus) {
      // ts advances on join, Access-Accept and while fwapc sees the station, so an old ts
      // means the device left Firewalla Wi-Fi/RADIUS; rejoining sets it again.
      // mab keeps 30 days: an Access-Accept without a tag undoes the group only while autoGroup marks it as mab's.
      // A PPSK key (keyid) is Wi-Fi only, so its lock expires like other wifi groups
      const maxAge = autoGroup.auth === "mab" && !autoGroup.keyid ? 2592000 : 600;
      if (!autoGroup.ts || autoGroup.ts < Date.now() - maxAge * 1000)
        return reset();
      return autoGroup;
    }

    // dot1x group is keyed on enterprise authentication, not the broadcast ssid
    // string. The RADIUS auth event may report ssid as the Called-Station-Id
    // (e.g. "AA-BB-CC-DD-EE-FF:MyWifi"), which won't match fwapc's plain ssid
    // name, so validate by the station still being 802.1x authenticated instead.
    if (autoGroup.auth === "dot1x") {
      if (!staStatus.dot1xUserName)
        return reset();
      return autoGroup;
    }

    // connected but on a different ssid, reset autoGroup
    // an OWE transition station's RADIUS group is on the hidden ssid it authenticated on
    if (autoGroup.ssid && staStatus.ssid && ![staStatus.ssid, staStatus.innerSsid].includes(autoGroup.ssid))
      return reset();

    return autoGroup;
  }

  // FireApi's copy can be stale, so only the stored lock's ts is advanced, keeping fields FireMain added since
  async touchAutoGroup(autoGroup) {
    const stored = await this._getStoredAutoGroup();
    if (!autoGroup || !_.isObject(stored) || String(stored.tag) !== String(autoGroup.tag))
      return;
    stored.ts = Date.now();
    this.o.autoGroup = stored;
    await this.save(["autoGroup"]);
  }

  keepalive() {
    if (this.o.ipv4Addr) // this may trigger arp request to the device, the reply from the device will be captured in ARPSensor
      linux.ping4(this.o.ipv4Addr)
    for (let i in this.ipv6Addr) {
      log.debug("keep alive ", this.o.mac,this.ipv6Addr[i]);
      setTimeout(() => {
        linux.ping6(this.ipv6Addr[i]);
      }, (i + 1) * 2000);
    }
    let delay = 10 * 1000;
    if (this.ipv6Addr)
      delay += this.ipv6Addr.length * 2000;
    setTimeout(()=>{
      this.cleanV6();
    }, delay);
  }

  async cleanV6() {
    try {
      if (this.ipv6Addr == null) {
        return;
      }

      let ts = (new Date())/1000;
      let lastActive = 0;
      let _ipv6Hosts = {};

      for (let i in this.ipv6Addr) {
        let ip6 = this.ipv6Addr[i];
        let ip6Host = await rclient.hgetallAsync("host:ip6:"+ip6);
        log.debug("Host:CleanV6:looking up v6",ip6,ip6Host)
        if (ip6Host != null && ip6Host.mac === this.o.mac ) {
          _ipv6Hosts[ip6] = ip6Host;
          if (ip6Host.lastActiveTimestamp > lastActive) {
            lastActive = ip6Host.lastActiveTimestamp;
          }
        }
      }

      this.ipv6Addr = [];
      for (let ip6 in _ipv6Hosts) {
        let ip6Host = _ipv6Hosts[ip6];
        if (ip6Host.lastActiveTimestamp < lastActive - 60*30 || ip6Host.lastActiveTimestamp < ts-60*40) {
          if (f.isMain())
            log.info("Host:"+this.o.mac+", "+lastActive+" Remove Old Address "+ip6,JSON.stringify(ip6Host));
        } else {
          this.ipv6Addr.push(ip6);
        }
      }

      /* do not update last active time based on ipv6 host entry
      if (this.o.lastActiveTimestamp < lastActive) {
        this.o.lastActiveTimestamp = lastActive;
      }
      */

      log.debug("Host:CleanV6:", this.o.mac, JSON.stringify(this.ipv6Addr));
    } catch(err) {
      log.error("Got error when cleanV6", err)
    }
  }

  async predictHostNameUsingUserAgent() {
    if (this.hasBeenGivenName()) return []

    const detect = this.o.detect
    const toSave = []
    if (detect) {
      const nameElements = [detect.brand, detect.model].filter(Boolean)
      if (nameElements.length) {
        this.o.pname = "(?) " + nameElements.join(' ')
        toSave.push("pname")
        log.debug(">>>>>>>>>>>> ", this.o.mac, this.o.pname)
      }
    }

    return toSave
  }

  hasBeenGivenName() {
    return Host.isGivenName(this.o);
  }

  // takes a host object, in memory or the raw host:mac hash
  static isGivenName(hostObj) {
    if (!hostObj.name) {
      return false;
    }
    if (hostObj.name == hostObj.ipv4Addr || hostObj.name.indexOf("(?)") != -1 || hostObj.name == "undefined" || hostObj.name == "null") {
      return false;
    }
    return true;
  }

  getMetaKey() {
    return "host:mac:" + this.o.mac
  }

  static metaFieldsJson = [ 'ipv6Addr', 'dtype', 'activities', 'detect', 'openports', 'screenTime', 'wlanVendor', 'autoGroup' ]
  static metaFieldsNumber = [ 'firstFoundTimestamp', 'lastActiveTimestamp', 'bnameCheckTime', 'spoofingTime', '_identifyExpiration' ]
  static metaFieldsActiveTS = ['lastActiveTimestamp', 'firstFoundTimestamp']

  redisfy() {
    const obj = super.redisfy()

    // TODO: use this.o.ipv6Addr everywhere
    if (this.ipv6Addr) {
      obj.ipv6Addr = JSON.stringify(this.ipv6Addr);
    }
    return obj
  }

  async saveWithCompare(fields) {
    const LAST_ACTIVE_SKIP_WINDOW_MS = 120

    let obj = this.redisfy();
    if (fields) {
      obj = _.pick(obj, fields)
    }

    const keys = Object.keys(obj)
    if (!keys.length) {
      return false
    }

    let obj2 = await hostTool.getMACEntry(this.o.mac) || {};

    let changed = {}
    for (const key of keys) {
      if (obj[key] != obj2[key]) {
        changed[key] = obj[key]
      }
    }

    const changedKeys = Object.keys(changed)
    if (!changedKeys.length) {
      return false
    }

    const onlyLastActive = changedKeys.length === 1 && changedKeys[0] === 'lastActiveTimestamp'
    const onlyLastActiveAndFrom = changedKeys.length === 2 &&
      changedKeys.includes('lastActiveTimestamp') && changedKeys.includes('lastFrom')
    // Only skip heartbeat-style updates when Redis already had lastActiveTimestamp (avoid skipping first persist)
    if ((onlyLastActive || onlyLastActiveAndFrom) && obj2.lastActiveTimestamp != null) {
      const lastTs = Number(obj2.lastActiveTimestamp)
      if (Number.isFinite(lastTs) && (Date.now()/1000 - lastTs) <= LAST_ACTIVE_SKIP_WINDOW_MS) {
        //keep the last active timestamp in the object be the same as the one in the redis
        this.o.lastActiveTimestamp = obj2.lastActiveTimestamp;
        return false
      }
    }

    log.debug('Saving', this.getMetaKey(), changed)
    await hostTool.updateKeysInMAC(this.o.mac, changed)
    return true
  }

  async save(fields) {
    const saved = await this.saveWithCompare(fields)
    if (!saved) {
      return
    }
    if (!fields
      || Array.isArray(fields) && _.intersection(fields, Host.metaFieldsActiveTS)
      || Host.metaFieldsActiveTS.includes(fields) // if string as single key
    ) {
      const ts = this.o.lastActiveTimestamp || this.o.firstFoundTimestamp
      if (ts) {
        await rclient.pipelineAndLog([
          [ 'zadd', Constants.REDIS_KEY_HOST_ACTIVE, ts, this.getGUID() ],
          [ 'expire', this.getMetaKey(), fc.getConfig().timing['host.redis.mackey.expire'] ],
        ])
      }
    }
  }

  getAllIPs() {
    let list = [];
    list.push(this.o.ipv4Addr);
    if (this.ipv6Addr && this.ipv6Addr.length > 0) {
      for (let j in this['ipv6Addr']) {
        list.push(this['ipv6Addr'][j]);
      }
    }
    return list;
  }

  getVPNClientRules(profileId, af = 4) {
    if (!profileId) return [];
    const mac = this.getUniqueId();
    const routeIpset = Monitorable.getVPNClientRouteIpsetName(profileId);
    return [
      new Rule("mangle").chn("FW_RT_DEVICE_5")
        .mdl("set", `--match-set ${Host.getDeviceSetName(mac)} src`)
        .jmp(`SET --map-set ${routeIpset} dst,dst --map-mark`)
        .comment(`policy:mac:${mac}`)
    ];
  }

  getVPNClientTagEntry() {
    return `mac-address-tag=%${this.getUniqueId()}$${this.getVPNClientTag()}`;
  }

  async _dnsmasq(policy) {
    try {
      const dnsCaching = policy.dnsCaching;
      if (dnsCaching === true) {
        await Ipset.del(Ipset.CONSTANTS.IPSET_NO_DNS_BOOST_MAC, this.o.mac);
      } else {
        await Ipset.add(Ipset.CONSTANTS.IPSET_NO_DNS_BOOST_MAC, this.o.mac);
      }
    } catch (err) {
      log.error("Failed to set dnsmasq policy on " + this.o.mac, err);
    }
  }

  async ipAllocation(policy) {
    // those fields should not be used anymore
    await hostTool.deleteKeysInMAC(this.o.mac, ["intfIp", "staticAltIp", "staticSecIp", "dhcpIgnore"]);
    dnsmasq.onDHCPReservationChanged(this)
  }

  isMonitoring() {
    // this.spoofing should be changed immediately when spoof state is changed
    return this.spoofing;
  }

  async qos(policy) {
    let state = true;
    switch (typeof policy) {
      case "boolean":
        state = policy;
        break;
      case "object":
        state = policy.state;
    }
    if (state === true) {
      await Ipset.del(Ipset.CONSTANTS.IPSET_QOS_OFF_MAC, this.o.mac);
      await Ipset.del(Ipset.CONSTANTS.IPSET_QOS_OFF, Host.getIpSetName(this.o.mac, 4));
      await Ipset.del(Ipset.CONSTANTS.IPSET_QOS_OFF, Host.getIpSetName(this.o.mac, 6));
    } else {
      await Ipset.add(Ipset.CONSTANTS.IPSET_QOS_OFF_MAC, this.o.mac);
      await Ipset.add(Ipset.CONSTANTS.IPSET_QOS_OFF, Host.getIpSetName(this.o.mac, 4));
      await Ipset.add(Ipset.CONSTANTS.IPSET_QOS_OFF, Host.getIpSetName(this.o.mac, 6));
    }
  }

  async acl(state) {
    if (state === true) {
      await Ipset.del(Ipset.CONSTANTS.IPSET_ACL_OFF_MAC, this.o.mac);
      await Ipset.del(Ipset.CONSTANTS.IPSET_ACL_OFF, Host.getIpSetName(this.o.mac, 4));
      await Ipset.del(Ipset.CONSTANTS.IPSET_ACL_OFF, Host.getIpSetName(this.o.mac, 6));
    } else {
      await Ipset.add(Ipset.CONSTANTS.IPSET_ACL_OFF_MAC, this.o.mac);
      await Ipset.add(Ipset.CONSTANTS.IPSET_ACL_OFF, Host.getIpSetName(this.o.mac, 4));
      await Ipset.add(Ipset.CONSTANTS.IPSET_ACL_OFF, Host.getIpSetName(this.o.mac, 6));
    }
    // refresh connmark to ensure the acl takes effect immediately on established connections
    blockControl.scheduleRefreshConnmark();
  }

  async spoof(state) {
    log.debug("Spoofing ", this.o.ipv4Addr, this.ipv6Addr, this.o.mac, state, this.spoofing);
    if (this.spoofing != state) {
      log.info(`Host:Spoof: ${this.o.name}, ${this.o.mac},`
        + ` current spoof state: ${this.spoofing}, new spoof state: ${state}`)
    }
    // set spoofing data in redis and trigger dnsmasq reload hosts
    if (state === true) {
      await hostTool.updateSpoofingDataInMAC(this.o.mac, {
        spoofing: true,
        spoofingTime: new Date() / 1000
      })
        .catch(err => log.error("Unable to set spoofing in redis", err))
        .then(() => dnsmasq.onSpoofChanged(this));
      this.spoofing = state;
    } else {
      await hostTool.updateSpoofingDataInMAC(this.o.mac, {
        spoofing: false,
        unspoofingTime: new Date() / 1000
      })
        .catch(err => log.error("Unable to set spoofing in redis", err))
        .then(() => dnsmasq.onSpoofChanged(this));
      this.spoofing = false;
    }

    if (!await Mode.isSpoofModeOn()) return

    if (this.o.ipv4Addr == null) {
      log.info("Host:Spoof:NoIP", this.o);
      return;
    }

    const iface = _.isString(this.o.ipv4Addr) && sysManager.getInterfaceViaIP(this.o.ipv4Addr);
    if (!iface || !iface.name) {
      log.info(`Network interface name is not defined for ${this.o.ipv4Addr}`);
      return;
    }
    if (iface.type !== "wan" || !sysManager.myGateway(iface.name)) {
      // a relative tight condition to check if it is a WAN interface
      log.debug(`${iface.name} is not a WAN interface, no need to spoof ${this.o.ipv4Addr} ${this.o.mac}`);
      return;
    }
    const gateway = sysManager.myGateway(iface.name);
    const gateway6 = sysManager.myGateway6(iface.name);

    if (this.o.ipv4Addr === gateway || this.o.mac == null || sysManager.isMyIP(this.o.ipv4Addr)) {
      return;
    }

    if (this.o.mac == "00:00:00:00:00:00" || this.o.mac.indexOf("00:00:00:00:00:00")>-1) {
      return;
    }
    if (this.o.mac == "FF:FF:FF:FF:FF:FF" || this.o.mac.indexOf("FF:FF:FF:FF:FF:FF")>-1) {
      return;
    }
    if(state === true) {
      hostTool.getMacByIPWithCache(gateway).then((gatewayMac) => {
        if (gatewayMac && gatewayMac === this.o.mac) {
          // ignore devices that has same mac address as gateway
          log.info(this.o.ipv4Addr + " has same mac address as gateway. Skip spoofing...");
          return;
        }
        spoofer.newSpoof(this.o.ipv4Addr, iface.name)
          .then(() => {
            log.debug("Started spoofing", this.o.ipv4Addr, this.o.mac, this.o.name);
          }).catch((err) => {
            log.error("Failed to spoof", this.o.ipv4Addr, this.o.mac, this.o.name, err);
          })
      })
    } else {
      spoofer.newUnspoof(this.o.ipv4Addr, iface.name)
        .then(() => {
          log.debug("Stopped spoofing", this.o.ipv4Addr, this.o.mac, this.o.name);
        }).catch((err) => {
          log.error("Failed to unspoof", this.o.ipv4Addr, this.o.mac, this.o.name, err);
        })
    }

    /* put a safety on the spoof */
    log.debug("Spoof For IPv6",this.o.mac, JSON.stringify(this.ipv6Addr),JSON.stringify(this.o.ipv6Addr));
    if (this.ipv6Addr && this.ipv6Addr.length>0) {
      for (let i in this.ipv6Addr) {
        if (this.ipv6Addr[i] == gateway6) {
          continue;
        }
        if (sysManager.isMyIP6(this.ipv6Addr[i])) {
          continue;
        }
        if (state == true) {
          spoofer.newSpoof6(this.ipv6Addr[i], iface.name).then(()=>{
            log.debug("Started v6 spoofing", this.ipv6Addr[i]);
          }).catch((err)=>{
            log.error("Failed to spoof", this.ipv6Addr, err);
          })
          if (i>20) {
            log.error("Failed to Spoof, over ",i, " of ", this.ipv6Addr);
            break;
          }
        } else {
          spoofer.newUnspoof6(this.ipv6Addr[i], iface.name).then(()=>{
            log.debug("Stopped v6 spoofing", this.ipv6Addr[i]);
          }).catch((err)=>{
            log.error("Failed to [v6] unspoof", this.ipv6Addr, err);
          })
        }
      }
    }
  }

  async shield(policy) {
  }

  // this device just lost the IPv4 to another one, drop its stale record in the hosts file
  // instead of waiting for the next Scan:Done. Also clear the in-memory copies, otherwise
  // it will be persisted again on the next update and unlinked on destroy
  releaseIPv4(ip) {
    if (this.o.ipv4Addr === ip)
      delete this.o.ipv4Addr;
    if (this.o.ipv4 === ip)
      delete this.o.ipv4;
    if (this._netIPv4) {
      this._netIPv4.forEach((slotIP, uuid) => {
        if (slotIP === ip)
          this._netIPv4.del(uuid);
      });
    }
    this.scheduleUpdateHostData();
  }

  onUpdate(channel, mac, id, host) {
    this.update(host, true)

    // Most policies are iptables based, change device related ipset should be good enough, to update
    // policies that leverage mechanism other than iptables, should register handler within its own domain
    this.scheduleUpdateHostData();
  }

  async destroy() {
    log.info('Deleting Host', this.o.mac)
    // read while the instance still blocks the orphan sweep, which may clear it once the instance is gone
    const envCreated = envCreatedMap[this.o.mac]
    await super.destroy()

    messageBus.unsubscribe(this.constructor.getUpdateCh(), this.getGUID())

    if (f.isMain()) {
      // this effectively stops all iptables rules against this device
      // PolicyManager2 should be dealing with iptables entries alone
      this.destroyEnv();

      // skip the reset if ownership can't be read, rather than spoof an address another device took
      await this.dropUnownedIPs().then(() => this.resetPolicies())
        .catch(err => { log.error('Error reseting policy', err) });
      // qos has no default to reset to, and the QoS-off sets would keep the device's sets referenced.
      // Its sets can only be members if this process created them, maybe in the reset above
      await Ipset.del(Ipset.CONSTANTS.IPSET_QOS_OFF_MAC, this.o.mac);
      if (envCreated || envCreatedMap[this.o.mac]) {
        await Ipset.del(Ipset.CONSTANTS.IPSET_QOS_OFF, Host.getIpSetName(this.o.mac, 4));
        await Ipset.del(Ipset.CONSTANTS.IPSET_QOS_OFF, Host.getIpSetName(this.o.mac, 6));
      }

      if (this.invalidateHostsFileTask)
        clearTimeout(this.invalidateHostsFileTask);
      // otherwise a pending task will re-add ipset entries and re-create the hosts file below
      if (this.updateHostDataTask)
        clearTimeout(this.updateHostDataTask);
      await this._removeHostsFile();

      // delete redis host keys
      if (this.o.ipv4Addr) {
        await hostTool.deleteIPEntryIfOwner(this.o.ipv4Addr, this.o.mac)
      }
      if (Array.isArray(this.ipv6Addr)) {
        for (const ip6 of this.ipv6Addr)
          await hostTool.deleteIPEntryIfOwner(ip6, this.o.mac)
      }
      // policies were reset above, a rediscovered device must not restore the old group's lock,
      // so the cache goes before the host record
      await hostTool.resetWirelessAutoGroup(this.o.mac);
      await hostTool.deleteMac(this.o.mac)
      await rclient.unlinkAsync(`neighbor:${this.getGUID()}`);
      await rclient.unlinkAsync(`host:user_agent2:${this.getGUID()}`);
    }

    this.ipCache.reset();
    delete envCreatedMap[this.o.mac];
    await fwapc.deleteDeviceAcl(this.o.mac);
    delete Monitorable.instances[this.o.mac]
  }

  // DHCP may have leased a stored address to another device, whose monitor policy must win
  async dropUnownedIPs() {
    if (this.o.ipv4Addr && await hostTool.getIPOwner(this.o.ipv4Addr) !== this.o.mac)
      this.o.ipv4Addr = null
    if (Array.isArray(this.ipv6Addr)) {
      const owned = []
      for (const ip6 of this.ipv6Addr)
        if (await hostTool.getIPOwner(ip6) === this.o.mac) owned.push(ip6)
      this.ipv6Addr = owned
    }
  }

  scheduleUpdateHostData() {
    if (this.updateHostDataTask)
      clearTimeout(this.updateHostDataTask);
    this.updateHostDataTask = setTimeout(async () => {
      try {
        // update tracking ipset
        const ipv4Addr = this.o.ipv4Addr;
        const tags = [];
        for (const type of Object.keys(Constants.TAG_TYPE_MAP)) {
          const typeTags = await this.getTags(type) || [];
          Array.prototype.push.apply(tags, typeTags);
        }
        const ipv6Addr = this.o.ipv6Addr;
        // flatten device IP addresses into tag's ipset
        // in practice, this ipset will be added to another tag's list:set if the device group belongs to a user group
        const ops = [];
        if (ipv4Addr) {
          const recentlyAdded = this.ipCache.peek(ipv4Addr);
          if (!recentlyAdded) {
            ops.push(`add ${Host.getIpSetName(this.o.mac, 4)} ${ipv4Addr}`);
            for (const tag of tags)
              ops.push(`add ${Tag.getTagDeviceIPSetName(tag, 4)} ${ipv4Addr}`);
            this.ipCache.set(ipv4Addr, 1);
          }
        }
        if (Array.isArray(ipv6Addr)) {
          for (const addr of ipv6Addr) {
            const recentlyAdded = this.ipCache.peek(addr);
            if (!recentlyAdded) {
              ops.push(`add ${Host.getIpSetName(this.o.mac, 6)} ${addr}`);
              for (const tag of tags)
                ops.push(`add ${Tag.getTagDeviceIPSetName(tag, 6)} ${addr}`);
              this.ipCache.set(addr, 1);
            }
          }
        }
        if (ops.length)
          await Ipset.restore(ops, true);

        // hosts file is derived from the same host object as the ipsets above.
        // own catch + placed before identifyDevice() so neither can skip the other
        await this.updateHostsFileIfChanged().catch((err) => {
          log.error(`Failed to update hosts file of ${this.o.mac}`, err.message);
        });

        await this.identifyDevice(false)
      } catch (err) {
        log.error('Error update host data', err)
      }
    }, 3000);
  }

  // normalized key of the IPv6 addresses that actually affect the hosts file,
  // i.e. valid and not link-local, see the entry generation in updateHostsFile()
  static hostsFileV6Key(v6) {
    if (_.isString(v6)) {
      try { v6 = JSON.parse(v6) } catch (err) { return "" }
    }
    if (!_.isArray(v6))
      return "";
    return v6.filter((ip) => {
      try {
        const addr6 = new Address6(ip);
        // isValid() only exists in ip-address 6.x, newer versions throw in the constructor instead
        if (_.isFunction(addr6.isValid) && !addr6.isValid())
          return false;
        return !addr6.isLinkLocal();
      } catch (err) {
        return false;
      }
    }).sort().join(",");
  }

  // refresh the hosts file only if one of the fields it is rendered from changed,
  // this merely saves a couple of redis reads, updateHostsFile() dedups the write itself
  async updateHostsFileIfChanged() {
    if (!fc.isFeatureOn('local_domain'))
      return;
    const key = [
      this._hostsFileIPv4s().join(","),
      Host.hostsFileV6Key(this.ipv6Addr),
      this.o.localDomain,
      this.o.userLocalDomain,
      Host.isGivenName(this.o)
    ].join("|");
    if (this._hostsFileKey === key)
      return;
    await this.updateHostsFile();
    // only record on success so a failed write is retried on the next update
    this._hostsFileKey = key;
  }

  // last IPv4 seen on each network, in memory only, so the hosts file does not flip with the
  // stored address. Only saved updates count, the pub/sub echo (save is false) can be a stale copy
  _rememberNetworkIPv4() {
    const ip = this.o.ipv4Addr;
    const iface = ip && sysManager.getInterfaceViaIP(ip);
    if (!iface)
      return;
    if (!this._netIPv4)
      this._netIPv4 = new LRU({max: HOSTS_FILE_MAX_NETWORKS, maxAge: HOSTS_FILE_OTHER_NET_IP_TTL_MS});
    this._netIPv4.set(iface.uuid, ip);
  }

  // the one list the change key and the text are both built from. The stored address wins on its
  // own network, and the list is sorted so the order of observation changes neither
  _hostsFileIPv4s() {
    const stored = this.o.ipv4Addr;
    const ips = stored ? [stored] : [];
    if (this._netIPv4) {
      const storedIface = stored && sysManager.getInterfaceViaIP(stored);
      // not keys() or values(): lru-cache 4 returns expired entries from those
      this._netIPv4.forEach((ip, uuid) => {
        if (!storedIface || uuid !== storedIface.uuid)
          ips.push(ip);
      });
    }
    return _.uniq(ips).sort();
  }

  // one line per name and address, each address under the search domains of its own network
  static hostsFileEntries(addrs, aliases, ipv6Addr, suffix) {
    const localDomains = sysManager.getInterfaces().flatMap((intf) => intf.localDomains || []);
    const entries = [];
    for (const { ip, iface } of addrs) {
      const suffixes = _.uniq((iface.searchDomains || []).concat([suffix]).concat(localDomains).map(s => getCanonicalizedDomainname(s.replace(/\s+/g, "."))));
      for (const domain of suffixes) {
        for (const alias of aliases) {
          const fqdn = `${alias}.${domain}`;
          if (new Address4(ip).isValid())
            entries.push(`${ip} ${fqdn}`);
          // No entry at all for a family the device has no address in. :: would be an address
          // RFC 4291 says must never be assigned to a node, and a client that picks it connects
          // to itself. The NODATA answer this leaves behind comes from the dnsmasq build that
          // treats a name defined in a hosts file as authoritative for every family
          // (dnsmasq_internal#137); an older build forwards the query upstream instead.
          if (_.isArray(ipv6Addr)) {
            for (const addr of ipv6Addr) {
              const addr6 = new Address6(addr);
              if (addr6.isValid() && !addr6.isLinkLocal())
                entries.push(`${addr} ${fqdn}`);
            }
          }
        }
      }
    }
    // the IPv6 lines repeat for every address that shares a name
    return _.uniq(entries);
  }

  // the names a device is published under, from its host:mac hash. A reserved name is only
  // published when the user set it, never when the device claimed it for itself
  static hostsFileAliases(macEntry) {
    const canonicalize = (s) => getCanonicalizedDomainname(s.replace(/\s+/g, "."));
    let localDomain = macEntry.localDomain || "";
    const userLocalDomain = macEntry.userLocalDomain || "";
    if (localDomain && isReservedLocalHostname(canonicalize(localDomain)) && !Host.isGivenName(macEntry))
      localDomain = "";
    return [userLocalDomain, localDomain].filter((d) => d.length !== 0).map(canonicalize).filter((v, i, a) => {
      return a.indexOf(v) === i;
    });
  }

  async updateHostsFile() {
    // serialize per device, _lastHostfileEntries is read and written across awaits below
    await lock.acquire(`HOSTSFILE_${this.o.mac}`, async () => {
      const macEntry = await hostTool.getMACEntry(this.o.mac);
      // update hosts file in dnsmasq
      const hostsFile = Host.getHostsFilePath(this.o.mac);
      const lastActiveTimestamp = Number((macEntry && macEntry.lastActiveTimestamp) || 0);
      if (!macEntry || Date.now() / 1000 - lastActiveTimestamp > 86400 * 3) {
        // remove hosts file if it is not active in the last 3 days or it is already removed from host:mac:*
        if (this._lastHostfileEntries !== null)
          await this._removeHostsFile(true);
        return;
      }
      const suffix = getLocalDomainSuffix(await rclient.getAsync(Constants.REDIS_KEY_LOCAL_DOMAIN_SUFFIX));
      // an address outside the monitored networks has no search domains to be named under
      const addrs = this._hostsFileIPv4s()
        .map((ip) => ({ ip, iface: sysManager.getInterfaceViaIP(ip) }))
        .filter((addr) => addr.iface);
      if (addrs.length === 0) {
        if (this._lastHostfileEntries !== null)
          await this._removeHostsFile(true);
        return;
      }
      let ipv6Addr = null;
      try {
        ipv6Addr = macEntry && macEntry.ipv6Addr && JSON.parse(macEntry.ipv6Addr);
      } catch (err) {}
      const entries = Host.hostsFileEntries(addrs, Host.hostsFileAliases(macEntry), ipv6Addr, suffix);
      if (entries.length !== 0) {
        if (this._lastHostfileEntries !== entries.sort().join("\n")) {
          await dnsmasq.writeConfig(hostsFile, entries).catch((err) => {
            log.error(`Failed to write hosts file ${hostsFile}`, err.message);
          });
          dnsmasq.scheduleReloadDNSService();
          this._lastHostfileEntries = entries.sort().join("\n");
        }
      } else {
        if (this._lastHostfileEntries !== null)
          await this._removeHostsFile(true);
      }
      this.scheduleInvalidateHostsFile();
    });
  }

  scheduleInvalidateHostsFile() {
    if (this.invalidateHostsFileTask)
      clearTimeout(this.invalidateHostsFileTask);
    const ipAllocation = this.policy && this.policy.ipAllocation;
    // do not invalidate hosts file if device has DHCP reservation
    if (platform.isFireRouterManaged()) {
      if (_.isObject(ipAllocation) && _.has(ipAllocation, "allocations") && Object.keys(ipAllocation.allocations).some(uuid => ipAllocation.allocations[uuid].type === "static" && sysManager.getInterfaceViaUUID(uuid)))
        return;
    } else {
      if (_.isObject(ipAllocation) && _.get(ipAllocation, "type") === "static")
        return;
    }
    this.invalidateHostsFileTask = setTimeout(() => {
      const hostsFile = Host.getHostsFilePath(this.o.mac);
      log.info(`Host ${this.o.mac} remains inactive for three days, removing hosts file ${hostsFile} ...`);
      this._removeHostsFile();
    }, 86400 * 3 * 1000);
  }

  // `force` reloads and resets even when the unlink fails, for callers that have written the file
  // themselves; the others only do it once a file was really removed
  async _removeHostsFile(force = false) {
    const removed = await fs.unlinkAsync(Host.getHostsFilePath(this.o.mac)).then(() => true, () => false);
    if (removed || force) {
      dnsmasq.scheduleReloadDNSService();
      this._lastHostfileEntries = null;
    }
  }

  static getHostsFilePath(mac) {
    return `${f.getRuntimeInfoFolder()}/hosts/${mac}`;
  }

  async resetPolicies() {
    // don't use setPolicy() here as event listener has been unsubscribed
    const defaultPolicy = this.constructor.defaultPolicy()
    const policy = {};
    await this.loadPolicyAsync();
    // override keys in this.policy with default value
    for (const key of Object.keys(this.policy)) {
      if (defaultPolicy.hasOwnProperty(key))
        policy[key] = defaultPolicy[key];
      else
        policy[key] = this.policy[key];
    }
    // a key still applied and gone from redis (removed before the debounced apply ran) is reset too
    for (const key of Object.keys(this.oper || {})) {
      if (!this.policy.hasOwnProperty(key) && defaultPolicy.hasOwnProperty(key))
        policy[key] = defaultPolicy[key];
    }
    const policyManager = require('./PolicyManager.js');
    await policyManager.execute(this, this.o.ipv4Addr, policy);

    messageBus.publish("FeaturePolicy", "Extension:PortForwarding", null, {
      "applyToAll": "*",
      "wanUUID": "*",
      "extIP": "*",
      "toPort": "*",
      "protocol": "*",
      "toMac": this.o.mac,
      "_type": "*",
      "state": false,
      "dport": "*"
    })

    await rclient.unlinkAsync('policy:mac:' + this.o.mac);

    await dnsmasq.removeHostsFile(this)
  }

  // type:
  //  { 'human': 0-100
  async calculateDType() {
    const uaCount = await rclient.zcountAsync("host:user_agent2:" + this.o.mac, 0, -1);

    const human = uaCount / 100.0;
    this.o.dtype = {
      'human': human
    }
    await this.save('dtype')
    return this.o.dtype
  }

  async packageTopNeighbors(count, local = false) {
    const nkey = this.getNeighborKey(local);
    const neighbors = await rclient.hgetallAsync(nkey);

    if (!neighbors) return null;

    let neighborArray = [];
    for (let i in neighbors) {
      try {
        let obj = JSON.parse(neighbors[i]);
        if (local)
          obj.dmac = i;
        else
          obj.ip = i;
        neighborArray.push(obj);
      } catch (e) {
        log.warn('parse neighbor data error', neighbors[i], nkey);
      }
    }
    neighborArray.sort(function (a, b) {
      return Number(b.count) - Number(a.count);
    });
    return neighborArray.slice(0, count);
  }

  //'17.249.9.246': '{"neighbor":"17.249.9.246","cts":1481259330.564,"ts":1482050353.467,"count":348,"rb":1816075,"ob":1307870,"du":10285.943863000004,"name":"api-glb-sjc.smoot.apple.com"}


  hashTopDomains(topDomains) {
    // stricter than neighbors: cleartext only in system debug, not on beta/alpha
    const debug = sysManager.isSystemDebugOn();
    const hashList = (list) => list.reduce((acc, {domain, count}) => {
      const hashes = flowUtil.hashDomain(domain);
      if (!hashes) return acc;
      const entry = {_domain: hashes[0], _domainFull: hashes[1], count};
      if (debug) entry.domain = domain;
      acc.push(entry);
      return acc;
    }, []);
    return {
      last24Hours: hashList(topDomains.last24Hours),
      last24HoursMidnight: hashList(topDomains.last24HoursMidnight)
    };
  }

  hashNeighbors(neighbors, pseudonymize) {
    let _neighbors = JSON.parse(JSON.stringify(neighbors));
    let debug =  sysManager.isSystemDebugOn() || !f.isProduction();
    for (let i in _neighbors) {
      let neighbor = _neighbors[i];
      if (neighbor.ip) neighbor._neighbor = flowUtil.hashIp(neighbor.ip);
      if (neighbor.name) {
        const hashes = flowUtil.hashDomain(neighbor.name)
        neighbor._name = hashes ? hashes[0] : null
        if (hashes)
          neighbor._nameFull = hashes[1]
      }
      if (neighbor.dmac)
        neighbor._dmac = pseudonymize(neighbor.dmac);
      if (debug == false) {
        delete neighbor.neighbor;
        delete neighbor.name;
        delete neighbor.ip;
        delete neighbor.dmac;
      }
    }

    return _neighbors;
  }

  async identifyDevice(force, classifyDetails = false) {
    const activeTS = this.o.lastActiveTimestamp || this.o.firstFoundTimestamp
    if (activeTS && activeTS < Date.now()/1000 - 60 * 60 * 24 * 7) {
      log.verbose('HOST:IDENTIFY, inactive for long, skip')
      return
    }
    if (!force && this.o._identifyExpiration != null && this.o._identifyExpiration > Date.now() / 1000) {
      log.silly("HOST:IDENTIFY too early", this.o.mac, this.o._identifyExpiration);
      return;
    }
    // every host update lands here, so without this a slow or failing cloud gets a new request,
    // and FireMain holds another pending payload, per update until one finally succeeds
    if (!force) {
      if (this._identifyInFlight || this._identifyRetryTs > Date.now() / 1000) {
        log.silly("HOST:IDENTIFY in flight or backing off", this.o.mac, this._identifyRetryTs);
        return;
      }
      this._identifyInFlight = true;
    }
    try {
      const data = await this._requestIdentify(classifyDetails);
      if (!force) {
        if (data) {
          this._identifyFailures = 0;
        } else {
          this._identifyFailures = (this._identifyFailures || 0) + 1;
          const delay = Math.min(IDENTIFY_RETRY_BASE * 2 ** (this._identifyFailures - 1), IDENTIFY_RETRY_MAX);
          // jitter spreads hosts, and boxes, apart once the cloud recovers
          this._identifyRetryTs = Date.now() / 1000 + delay * (0.5 + Math.random() / 2);
        }
      }
      return data;
    } finally {
      if (!force)
        this._identifyInFlight = false;
    }
  }

  async _requestIdentify(classifyDetails) {
    log.verbose("HOST:IDENTIFY",this.o.mac);
    // need to have if condition, not sending too much info if the device is ...
    // this may be used initially _identifyExpiration

    await this.calculateDType();

    const pseudonymizer = await flowUtil.getMacPseudonymizerOrNull();
    // never fall back to the reversible sha256, the caller backs off and retries
    if (!pseudonymizer) return null;

    let obj = {
      human: this.o.dtype,
      vendor: this.o.macVendor,
      ou: this.o.mac.slice(0,13),
      uuid: pseudonymizer.pseudonymize(this.o.mac),
      _ipv4: flowUtil.hashIp(this.o.ipv4),
      firstFoundTimestamp: this.o.firstFoundTimestamp,
      lastActiveTimestamp: this.o.lastActiveTimestamp,
      bonjourName: this.o.bonjourName,
      dhcpName: this.o.dhcpName,
      ssdpName: this.o.ssdpName,
      bname: this.o.bname,
      pname: this.o.pname,
      name : this.o.name,
      monitored: this.policy['monitor'],
      vpnClient: this.policy['vpnClient'],
      detect: this.o.detect,
    };

    // Do not pass vendor info to cloud if vendor is unknown, this can force cloud to validate vendor oui info again.
    if(this.o.macVendor === 'Unknown') {
      delete obj.vendor;
    }

    try {
      obj.flowInCount = await rclient.zcountAsync("flow:conn:in:" + this.o.mac, "-inf", "+inf");
      obj.flowOutCount = await rclient.zcountAsync("flow:conn:out:" + this.o.mac, "-inf", "+inf");

      let neighbors = await this.packageTopNeighbors(60)
      if (neighbors) {
        obj.neighbors = this.hashNeighbors(neighbors, pseudonymizer.pseudonymize);
      }
      let neighborsLocal = await this.packageTopNeighbors(60, true);
      if (neighborsLocal) {
        obj.neighborsLocal = this.hashNeighbors(neighborsLocal, pseudonymizer.pseudonymize);
      }
      // old data clean sensor should have cleaned most of obsolated entries
      const results = await rclient.zrangeAsync(`host:user_agent2:${this.o.mac}`, 0, -1)
      if (results.length) obj.agents = results.map(str => JSON.parse(str).ua)

      // assign policy values just before request to give it enough time to load policy from constructor
      obj.monitored = this.policy.monitor
      obj.vpnClient = this.policy.vpnClient
      obj.internetActivityStats = await this.fetch24HoursInternetActivityStats();

      const data = await bone.deviceAsync(classifyDetails ? 'classify_details' : "identify", obj).catch(err => {
        // http error, no need to log host data
        log.error('Error identify host', obj.ipv4, obj.name || obj.bname, err)
      })
      if (data && !classifyDetails) {
        log.debug("HOST:IDENTIFY:RESULT", this.name(), data);

        if (data._identifyExpiration) {
          this.o._identifyExpiration = data._identifyExpiration
          delete data._identifyExpiration
        } else {
          this.o._identifyExpiration = Date.now()/1000 + 3600*24*3
        }

        if (data._vendor && (!this.o.macVendor || this.o.macVendor === 'Unknown')) {
          this.o.macVendor = data._vendor;
        }

        if (!this.o.detect) this.o.detect = {}
        this.o.detect.cloud = data
        await this.save('_identifyExpiration')
        sem.emitEvent({
          type: 'DetectUpdate',
          from: 'cloud',
          toProcess: 'FireMain',
          mac: this.o.mac,
          detect: data,
          suppressEventLogging: true,
        })
      }

      return data
    } catch (e) {
      log.error("HOST:IDENTIFY:ERROR", obj, e);
      return null
    }
  }

  name() {
    return this.getReadableName()
  }

  getReadableName() {
    return getPreferredName(this.o) || super.getReadableName()
  }

  toShortString() {
    let name = this.name();
    if (name == null) {
      name = "unknown";
    }
    let ip = this.o.ipv4Addr;

    let now = Date.now() / 1000;
    return ip + "\t" + name + " (" + Math.ceil((now - this.o.lastActiveTimestamp || 0) / 60) + "m)" + " " + this.o.mac;
  }

  getNameCandidates() {
    let names = []

    if(this.o.cloudName) {
      names.push(this.o.cloudName);
    }

    if(this.o.dhcpName) {
      names.push(this.o.dhcpName)
    }

    if(this.o.nmapName) {
      names.push(this.o.nmapName)
    }

    if(this.o.bonjourName) {
      names.push(this.o.bonjourName)
    }

    if(this.o.ssdpName) {
      names.push(this.o.ssdpName)
    }

    if(this.o.bname) {
      names.push(this.o.bname)
    }

    return names.filter((value, index, self) => self.indexOf(value) === index)
  }

  toJson() {
    let json = {
      dtype: this.o.dtype,
      ip: this.o.ipv4Addr,
      ipv6: this.ipv6Addr,
      mac: this.o.mac,
      devId: this.o.devId,
      lastActive: this.o.lastActiveTimestamp,
      firstFound: this.o.firstFoundTimestamp,
      macVendor: this.o.macVendor || 'Unknown',
      recentActivity: this.o.recentActivity,
      manualSpoof: this.o.manualSpoof,
      dhcpName: this.o.dhcpName,
      bonjourName: this.o.bonjourName,
      nmapName: this.o.nmapName,
      ssdpName: this.o.ssdpName,
      userLocalDomain: this.o.userLocalDomain,
      localDomain: this.o.localDomain,
      intf: this.o.intf ? this.o.intf : 'Unknown',
      stpPort: this.o.stpPort,
    }

    const pickAssignment = [
      'activities', 'name', 'modelName', 'manufacturer', 'openports', 'screenTime', 'pinned', 'detect'
    ]
    // undefined fields won't be serialized in HTTP response, don't bother checking
    for (const f of pickAssignment) {
      json[f] = this.o[f]
    }

    if (this.o.autoGroup)
      json.autoGroup = this.o.autoGroup;

    const preferredBName = getPreferredBName(this.o)

    if (preferredBName) {
      json.bname = preferredBName
    }

    json.names = this.getNameCandidates()

    if (this.hostname) {
      json._hostname = this.hostname
    }
    if (this.policy) {
      const policy = Object.assign({}, this.policy); // a copy of this.policy
      for (const type of Object.keys(Constants.TAG_TYPE_MAP)) {
        const config = Constants.TAG_TYPE_MAP[type];
        const policyKey = config.policyKey;
        const tags = policy[policyKey];
        policy[policyKey] = [];
        json[policyKey] = policy[policyKey];
        if (_.isArray(tags)) {
          for (const uid of tags) {
            const tag = TagManager.getTagByUid(uid);
            if (tag)
              policy[policyKey].push(uid);
          }
        }
      }
      json.policy = policy;
    }
    if (this.flowsummary) {
      json.flowsummary = this.flowsummary;
    }
    if (this.hasOwnProperty("stale"))
      json.stale = this.stale;

    json.wifiSD = this.wifiSD

    if (this.o.wlanVendor) {
      try {
        json.wlanVendor = JSON.parse(this.o.wlanVendor);
      } catch (e) {
        json.wlanVendor = [this.o.wlanVendor];
      }
    }

    return json;
  }

  _getPolicyKey() {
    return `policy:mac:${this.getUniqueId()}`;
  }

  policyToString() {
    if (this.policy == null || Object.keys(this.policy).length == 0) {
      return "No policy defined";
    } else {
      let msg = "";
      for (let k in this.policy) {
        msg += k + " : " + this.policy[k] + "\n";
      }
      return msg;
    }
  }

  async getVpnClientProfileId() {
    if (!this.policy)
      await this.loadPolicyAsync();
    if (this.policy.vpnClient) {
      if (this.policy.vpnClient.state === true && this.policy.vpnClient.profileId)
        return this.policy.vpnClient.profileId;
    }
    return null;
  }

  async tags(tags, type = Constants.TAG_TYPE_GROUP) {
    const policyKey = _.get(Constants.TAG_TYPE_MAP, [type, "policyKey"]);
    if (!policyKey) {
      log.error(`Unknown tag type ${type}, ignore tags`, tags);
      return;
    }
    tags = (tags || []).map(String);
    this[`_${policyKey}`] = this[`_${policyKey}`] || [];
    if (!this.o || !this.o.mac) {
      log.error(`Mac address is not defined`);
      return;
    }
    const macEntry = await hostTool.getMACEntry(this.o.mac);
    const ipv4Addr = macEntry && macEntry.ipv4Addr;
    const ipv6Addrs = macEntry && macEntry.ipv6Addr && JSON.parse(macEntry.ipv6Addr);
    // remove old tags that are not in updated tags
    const removedTags = this[`_${policyKey}`].filter(uid => !tags.includes(uid));
    for (let removedTag of removedTags) {
      const tagExists = await TagManager.tagUidExists(removedTag, type);
      if (tagExists) {
        await Tag.ensureCreateEnforcementEnv(removedTag);
        await Ipset.del(Tag.getTagDeviceMacSetName(removedTag), this.o.mac);
        if (ipv4Addr)
          await Ipset.del(Tag.getTagDeviceIPSetName(removedTag, 4), ipv4Addr);
        if (_.isArray(ipv6Addrs)) {
          for (const ipv6Addr of ipv6Addrs)
            await Ipset.del(Tag.getTagDeviceIPSetName(removedTag, 6), ipv6Addr);
        }
        await Tag.removeDeviceMember(removedTag, [Host.getIpSetName(this.o.mac, 4), Host.getIpSetName(this.o.mac, 6)]);
        await fs.unlinkAsync(`${f.getUserConfigFolder()}/dnsmasq/tag_${removedTag}_${this.o.mac.toUpperCase()}.conf`).catch((err) => {});
      } else {
        log.warn(`Tag ${removedTag} not found`);
      }
      Tag.scheduleFwapcSetGroupMACs(removedTag, type);
    }
    // filter updated tags in case some tag is already deleted from system
    const updatedTags = [];
    for (let uid of tags) {
      const tagExists = await TagManager.tagUidExists(uid, type);
      if (tagExists) {
        await Tag.ensureCreateEnforcementEnv(uid);
        await Ipset.add(Tag.getTagDeviceMacSetName(uid), this.o.mac);
        if (ipv4Addr)
          await Ipset.add(Tag.getTagDeviceIPSetName(uid, 4), ipv4Addr);
        if (_.isArray(ipv6Addrs)) {
          for (const ipv6Addr of ipv6Addrs)
            await Ipset.add(Tag.getTagDeviceIPSetName(uid, 6), ipv6Addr);
        }
        await Tag.addDeviceMember(uid, [Host.getIpSetName(this.o.mac, 4), Host.getIpSetName(this.o.mac, 6)]);
        const dnsmasqEntry = `mac-address-group=%${this.o.mac.toUpperCase()}@${uid}`;
        await dnsmasq.writeConfig(`${f.getUserConfigFolder()}/dnsmasq/tag_${uid}_${this.o.mac.toUpperCase()}.conf`, dnsmasqEntry).catch((err) => {
          log.error(`Failed to write dnsmasq tag ${uid} on mac ${this.o.mac}`, err);
        })
        updatedTags.push(uid);
        Tag.scheduleFwapcSetGroupMACs(uid, type);
      } else {
        log.warn(`Tag ${uid} not found`);
      }
    }
    dnsmasq.scheduleRestartDNSService();
    dnsmasq.onDHCPReservationChanged(this)
    this[`_${policyKey}`] = updatedTags;
    await this.setPolicyAsync(policyKey, this[`_${policyKey}`]); // keep tags in policy data up-to-date
  }

  getNicUUID() {
    return this.o.intf
  }

  getStpPort() {
    return _.get(this.o, 'stpPort', null);
  }

  setLastSeenOnWifi(ts) {
    this._lastSeenOnWifi = ts;
  }

  getLastSeenOnWifi() {
    return this._lastSeenOnWifi || null;
  }

  isWirelessDevice(ttlMs = 2 * 60 * 1000) {
    return !!this._lastSeenOnWifi && (Date.now() - this._lastSeenOnWifi) < ttlMs;
  }

  async _get24HoursInternetActivity() {
    const app = ["internet"];
    const mac = this.o.mac || this.getUniqueId();
    if (!mac) {
      return null;
    }

    // Calculate time range: past 24 hours
    const now = Math.floor(Date.now() / 1000);
    const startTimestamp = now - 24 * 3600; // 24 hours ago
    const endTimestamp = now; // current time

    const stats = await TimeUsageTool.getAppTimeUsageStats(
      mac,
      null,   // containerUid is null because we are querying for a single device
      app,
      startTimestamp,
      endTimestamp,
      "hour",
      true,  // uidIsDevice
      true, // includeSlots
      false  // includeIntervals
    );

    if (!stats || !stats.appTimeUsage || !stats.appTimeUsage.internet || !stats.appTimeUsage.internet.slots) {
      return {
        last24HoursTotal: 0,
        last24HoursMidnight: 0
      };
    }

    const slots = stats.appTimeUsage.internet.slots;
    const last24HoursStart = now - 24 * 3600;

    let last24HoursTotal = 0;
    let last24HoursMidnightTotal = 0;

    // Iterate through all slots
    for (const [slotTimestampStr, slotData] of Object.entries(slots)) {
      const slotTimestamp = parseInt(slotTimestampStr, 10);
      const totalMins = slotData.totalMins || 0;

      // Check if slot is within last 24 hours
      if (slotTimestamp >= last24HoursStart && slotTimestamp < now) {
        last24HoursTotal += totalMins;

        // Check if slot is in midnight hours (1:00-5:00)
        const slotDate = new Date(slotTimestamp * 1000);
        const hour = slotDate.getHours();
        if (hour >= 1 && hour < 5) {
          last24HoursMidnightTotal += totalMins;
        }
      }
    }
    return {
      last24HoursTotal: last24HoursTotal,
      last24HoursMidnight: last24HoursMidnightTotal
    };
  }

  async _get24HoursTopDomains(appName) {

    const app = appName || "internet";
    const mac = this.o.mac || this.getUniqueId();
    if (!mac) {
      return {
        last24Hours: [],
        last24HoursMidnight: []
      };
    }

    const now = Math.floor(Date.now() / 1000);
    
    // Calculate all hour timestamps in the past 24 hours
    const hourTimestampsSet = new Set();
    const currentHour = new Date(now * 1000);
    currentHour.setMinutes(0, 0, 0);
    currentHour.setSeconds(0, 0, 0);
    currentHour.setMilliseconds(0);
    const currentHourTs = Math.floor(currentHour.getTime() / 1000);
    
    for (let hourTs = currentHourTs - 23 * 3600; hourTs <= currentHourTs; hourTs += 3600) {
      if (hourTs < now) {
        hourTimestampsSet.add(hourTs);
      }
    }

    // Calculate midnight hour timestamps (1:00-5:00, excluding 5:00) in the past 24 hours
    const midnightHourTimestampsSet = new Set();
    for (let hourTs = currentHourTs - 23 * 3600; hourTs <= currentHourTs; hourTs += 3600) {
      const date = new Date(hourTs * 1000);
      const hour = date.getHours();
      // 1:00-4:00 (excluding 5:00)
      if (hour >= 1 && hour < 5 && hourTs < now) {
        midnightHourTimestampsSet.add(hourTs);
      }
    }

    // Aggregate domain counts from all hour keys
    const last24HoursMap = new Map();
    const midnightMap = new Map();

    // Fetch data for last 24 hours
    for (const hourTs of hourTimestampsSet) {
      const key = `flow_domain:${app}:${mac}:${hourTs}`;
      try {
        const domainScores = await rclient.zrangeAsync(key, 0, -1, 'withscores');
        for (let i = 0; i < domainScores.length; i += 2) {
          const domain = domainScores[i];
          const count = parseFloat(domainScores[i + 1]) || 0;
          if (domain && count > 0) {
            const current = last24HoursMap.get(domain) || 0;
            last24HoursMap.set(domain, current + count);
          }
        }
      } catch (err) {
        // Key might not exist, skip silently
      }
    }

    // Fetch data for midnight hours
    for (const hourTs of midnightHourTimestampsSet) {
      const key = `flow_domain:${app}:${mac}:${hourTs}`;
      try {
        const domainScores = await rclient.zrangeAsync(key, 0, -1, 'withscores');
        for (let i = 0; i < domainScores.length; i += 2) {
          const domain = domainScores[i];
          const count = parseFloat(domainScores[i + 1]) || 0;
          if (domain && count > 0) {
            const current = midnightMap.get(domain) || 0;
            midnightMap.set(domain, current + count);
          }
        }
      } catch (err) {
        // Key might not exist, skip silently
      }
    }

    // Convert maps to arrays, sort by count (descending), and take top 10
    const last24Hours = Array.from(last24HoursMap.entries())
      .map(([domain, count]) => ({ domain, count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 10);

    const last24HoursMidnight = Array.from(midnightMap.entries())
      .map(([domain, count]) => ({ domain, count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 10);

    return {
      "last24Hours": last24Hours,
      "last24HoursMidnight": last24HoursMidnight
    };
  }

  async fetch24HoursInternetActivityStats() {
    const activity = await this._get24HoursInternetActivity();
    const topDomains = await this._get24HoursTopDomains();
    return {
      "activityMinutes": activity,
      "topDomains": this.hashTopDomains(topDomains)
    };
  }

}

module.exports = Host
