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
const net = require('net')
const rclient = require('../util/redis_manager.js').getRedisClient()
const Message = require('../net2/Message.js');
const sem = require('../sensor/SensorEventManager.js').getInstance();
const sysManager = require('./SysManager.js');
const l2 = require('../util/Layer2.js');
const IntelTool = require('../net2/IntelTool');
const intelTool = new IntelTool();
const Hashes = require('../util/Hashes.js');
const Constants = require('./Constants.js');
const fc = require('./config.js');

let instance = null;

const maxV6Addr = 8;

const asyncNative = require('../util/asyncNative.js');

const {getPreferredBName,getPreferredName,delay} = require('../util/util.js')
const firewalla = require('./Firewalla.js');

const LRU = require('lru-cache')
const _ = require('lodash');

class HostTool {
  constructor() {
    if(!instance) {
      instance = this;

      this.ipMacMapping = new LRU({max: 500, maxAge: 600 * 1000});
      this.macEntryCache = new LRU({max: 500, maxAge: 3600 * 1000});
      sem.on(Message.MSG_MAPPING_IP_MAC_DELETED, (event) => {
        const { ip, mac } = event
        if (ip && mac) {
          if (this.ipMacMapping.peek(ip) == mac)
            this.ipMacMapping.del(ip)
        }
      })

      sem.on(Message.MSG_HOST_MAC_ENTRY_CACHE_INVALIDATE, (event) => {
        const mac = event && event.mac
        if (mac) {
          this.macEntryCache.del(mac)
        }
      })
    }
    return instance;
  }

  invalidateMacEntryCache(mac) {
    if (!mac) return
    sem.sendEventToAll({
      type: Message.MSG_HOST_MAC_ENTRY_CACHE_INVALIDATE,
      mac,
      suppressEventLogging: true
    })
  }

  async macExists(mac) {
    const result = await rclient.existsAsync("host:mac:" + mac)
    return result == 1
  }

  async ipv4Exists(ip) {
    const result = await rclient.existsAsync("host:ip4:" + ip)
    return result == 1
  }

  getIPv4Entry(ip) {
    if(!ip)
      return Promise.reject("invalid ip addr");

    const key = this.getHostKey(ip)
    return rclient.hgetallAsync(key);
  }

  pruneExpiredMacEntryCache() {
    this.macEntryCache.prune()
  }

  async getMACEntry(mac) {
    if(!mac)
      return Promise.reject("invalid mac address");

    const cached = this.macEntryCache.peek(mac);
    if (cached) {
      return { ...cached };
    }

    const data = await rclient.hgetallAsync(this.getMacKey(mac));
    if (data && Object.keys(data).length > 0) {
      this.macEntryCache.set(mac, data);
      return { ...data};
    }
    return null;
  }

  getHostname(hostEntry) {
    if(hostEntry.name)
      return hostEntry.name;

    if(hostEntry.bname && hostEntry.bname !== "_")
      return hostEntry.bname;

    if(hostEntry.sambaName && hostEntry.sambaName !== "_")
      return hostEntry.sambaName;

    return hostEntry.ipv4;
  }

  async updateDHCPInfo(mac, type, info) {
    let key = "dhcp:" + mac + ":" + type;
    await rclient.hmsetAsync(key, info);
    await rclient.expireAsync(key, 86400);
  }

  updateBackupName(mac, name) {
    log.info("Updating backup name", name, "for mac:", mac);
    let key = "host:mac:" + mac;
    return rclient.hsetAsync(key, "bname", name).then((result) => {
      this.invalidateMacEntryCache(mac);
      return result;
    })
  }

  async updateIPv4Host(host) {
    let uid = host.ipv4Addr;
    let key = this.getHostKey(uid);

    let hostCopy = JSON.parse(JSON.stringify(host))

    if(hostCopy.ipv6Addr) {
      delete hostCopy.ipv6Addr
    }

    const oldHostMac = await rclient.hgetAsync(key, 'mac')
    // new host taking over this ip, remove previous entry
    if (oldHostMac != host.mac) {
      await rclient.unlinkAsync(key)
    }

    this.cleanupData(hostCopy);
    await rclient.hmsetAsync(key, hostCopy)
    await rclient.expireatAsync(key, Math.floor(Date.now() / 1000) + fc.getConfig().timing['host.redis.ip4key.expire'])
  }

  async updateMACKey(host, skipUpdatingExpireTime) {

    let hostCopy = JSON.parse(JSON.stringify(host))

    if(hostCopy.mac && hostCopy.mac === "00:00:00:00:00:00") {
      log.error("Invalid MAC Address (00:00:00:00:00:00)", new Error().stack);
      //return Promise.reject(new Error("Invalid MAC Address (00:00:00:00:00:00)"));
      return // ignore 00:00:00:00:00:00
    }

    if(hostCopy.ipv6Addr && hostCopy.ipv6Addr.constructor.name === "Array") {
      hostCopy.ipv6Addr = JSON.stringify(hostCopy.ipv6Addr);
    }

    this.cleanupData(hostCopy);

    let key = this.getMacKey(hostCopy.mac);
    await rclient.hmsetAsync(key, hostCopy)
    this.invalidateMacEntryCache(hostCopy.mac);
    const ts = hostCopy.lastActiveTimestamp || hostCopy.firstFoundTimestamp
    if (ts) await rclient.zaddAsync(Constants.REDIS_KEY_HOST_ACTIVE, ts, hostCopy.mac)

    if(skipUpdatingExpireTime) {
      return;
    } else {
      return rclient.expireatAsync(key, Math.floor(Date.now() / 1000) + fc.getConfig().timing['host.redis.mackey.expire'])
    }
  }

  async getKeysInMAC(mac, keys) {
    const key = this.getMacKey(mac);
    const data = await rclient.hgetallAsync(key) || {};
    return _.pick(data, keys);
  }

  updateKeysInMAC(mac, hash) {
    let key = this.getMacKey(mac);
    return rclient.hmsetAsync(key, hash).then((result) => {
      this.invalidateMacEntryCache(mac);
      return result;
    });
  }

  updateSpoofingDataInMAC(mac, hash) {
    const booleanFieldEqual = (cachedVal, hashVal) => {
      if (cachedVal === hashVal)
        return true;
      const isTrue = (v) => v === true || v === 'true';
      const isFalse = (v) => v === false || v === 'false';
      return (isTrue(cachedVal) && isTrue(hashVal)) || (isFalse(cachedVal) && isFalse(hashVal));
    };

    const cached = this.macEntryCache.peek(mac);
    if (cached && hash && hash.spoofing !== undefined && booleanFieldEqual(cached.spoofing, hash.spoofing))
      return Promise.resolve();
    return this.updateKeysInMAC(mac, hash);
  }

  deleteKeysInMAC(mac, keys) {
    const key = this.getMacKey(mac);
    return rclient.hdelAsync(key, keys).then((result) => {
      this.invalidateMacEntryCache(mac);
      return result;
    });
  }

  async incrFieldInMAC(mac, field, increment = 1) {
    if (!mac || !field || !this.isMacAddress(mac))
      return null;
    const macKey = this.getMacKey(mac);
    const keyExists = await rclient.existsAsync(macKey);
    if (keyExists != 1)
      return null;
    return rclient.hincrbyAsync(macKey, field, increment).then((result) => {
      this.invalidateMacEntryCache(mac);
      return result;
    });
  }

  getHostKey(ipv4) {
    return "host:ip4:" + ipv4;
  }

  cleanupData(data) {
    Object.keys(data).forEach((key) => {
      if(data[key] == undefined) {
        delete data[key];
      }
    })
  }

  deleteHost(ip) {
    if (net.isIPv4(ip)) {
      return rclient.unlinkAsync(this.getHostKey(ip));
    } else {
      return rclient.unlinkAsync(this.getIPv6HostKey(ip));
    }
  }

  // the stored address of a device can be stale once DHCP has leased it to another device,
  // so only the owner's mapping is removed, atomically against a concurrent takeover
  deleteIPEntryIfOwner(ip, mac) {
    return rclient.evalAsync(
      'if redis.call("hget", KEYS[1], "mac") == ARGV[1] then return redis.call("unlink", KEYS[1]) end return 0',
      1, this.getIPEntryKey(ip), mac
    )
  }

  getIPOwner(ip) {
    return rclient.hgetAsync(this.getIPEntryKey(ip), 'mac')
  }

  getIPEntryKey(ip) {
    return net.isIPv4(ip) ? this.getHostKey(ip) : this.getIPv6HostKey(ip)
  }

  getMacKey(mac) {
    return "host:mac:" + mac;
  }

  async deleteMac(mac) {
    await rclient.unlinkAsync(this.getMacKey(mac));
    this.invalidateMacEntryCache(mac);
    await rclient.zremAsync(Constants.REDIS_KEY_HOST_ACTIVE, mac)
    return
  }

  mergeHosts(oldhost, newhost) {
    let changeset = {};
    for (let i in oldhost) {
      if (newhost[i] != null) {
        if (oldhost[i] != newhost[i]) {
          changeset[i] = newhost[i];
        }
      }
    }
    for (let i in newhost) {
      if (oldhost[i] == null) {
        changeset[i] = newhost[i];
      }
    }
    return changeset;
  }

  async getIPsByMac(mac) {
    let ips = [];
    let macObject = await this.getMACEntry(mac);
    if(!macObject) {
      return ips
    }

    if(macObject.ipv4Addr) {
      ips.push(macObject.ipv4Addr);
    }

    if(macObject.ipv6Addr) {
      let json = macObject.ipv6Addr;
      let ipv6s = JSON.parse(json);
      ips.push.apply(ips, ipv6s);
    }

    return ips;
  }

  // not reading host:ip here as it's used DeviceHook for IP change check
  async getMacByIP(ip) {
    const fam = net.isIP(ip)
    if (!fam) return null

    try {
      // shortcut for Firewalla's self IP
      const myMac = fam == 4 ? sysManager.myMACViaIP4(ip) : sysManager.myMACViaIP6(ip);
      if (myMac) return myMac;

      if (fam == 4) {
        return l2.getMACAsync(ip)
      } else if (fam == 6) {
        let mac = await rclient.hgetAsync(this.getIPv6HostKey(ip), 'mac');
        // probe only an address on a monitored LAN; a link-local one needs an interface, which is not known here
        if (mac || sysManager.isLinkLocal(ip, 6) || !sysManager.inMySubnet6(ip)) {
          return mac;
        } else {
          mac = await l2.getMAC6Async(ip)
          if (mac && sysManager.isMyMac(mac))
            // should not get neighbor advertisement of Firewalla itself, this is mainly caused by IPv6 spoof
            return null;
          else
            return mac
        }
      }
    } catch(err) {
      log.warn("Not able to find mac address for host:", ip, err);
      return null
    }
  }

  setIPMacCache(ip, mac) {
    this.ipMacMapping.set(ip, mac);
  }

  async getMacByIPWithCache(ip) {
    const cached = this.ipMacMapping.peek(ip)
    if (cached) {
      return cached
    } else {
      const mac = await this.getMacByIP(ip);
      if (mac) {
        this.ipMacMapping.set(ip, mac);
        return mac;
      } else {
        return null;
      }
    }
  }

  async getMacEntryByIP(ip) {
    const mac = await this.getMacByIP(ip)
    return this.getMACEntry(mac)
  }

  // resolves only through host:ip4/host:ip6 records, with no ARP or neighbor probe, so an address
  // outside the box's subnets (e.g. one left over from an old prefix) maps to the device it was seen on
  async getMacEntryByIPRecord(ip) {
    const fam = net.isIP(ip)
    if (!fam) return null
    const entry = fam == 4 ? await this.getIPv4Entry(ip) : await this.getIPv6Entry(ip)
    if (!entry || !entry.mac) return null
    return this.getMACEntry(entry.mac)
  }

  // an address in the box's subnets, or one a known device was last seen on (e.g. left over from an old prefix)
  async isLocalOrKnownIP(ip) {
    return sysManager.isLocalIP(ip) || !!await this.getMacEntryByIPRecord(ip)
  }

  async getAllMACs() {
    const keys = await rclient.scanResults("host:mac:*");
    return keys.map(key => key.substring(9)).filter(Boolean);
  }

  async getMACsByTime(ts) {
    const MACs = await rclient.zrevrangebyscoreAsync(Constants.REDIS_KEY_HOST_ACTIVE, '+inf', ts);
    return MACs.filter(Boolean);
  }

  async getAllMACEntries() {
    // every writer of a host:mac record also indexes it, so this avoids a scan of the whole keyspace
    let macKeys = await this.getMACsByTime(0);
    let entries = [];
    for (const mac of macKeys) {
      let entry = await this.getMACEntry(mac);
      entry && entries.push(entry);
    }
    return entries;
  }

  async getAllIPs() {
    let allIPs = [];

    let macKeys = await this.getAllMACs();

    for (const mac of macKeys) {
      let ips = await this.getIPsByMac(mac);
      if (ips) {
        allIPs.push({ips: ips, mac: mac})
      }
    }

    return allIPs;
  }

  updateRecentActivity(mac, activity) {
    if(!activity || !mac) {
      // do nothing if activity or mac is null
      return Promise.resolve()
    }

    if (!this.isMacAddress(mac))
      return;

    let key = this.getMacKey(mac)
    let string = JSON.stringify(activity)
    return rclient.hsetAsync(key, "recentActivity", string).then((result) => {
      this.invalidateMacEntryCache(mac);
      return result;
    })
  }

  async removeDupIPv4FromMacEntry(mac, ip, newMac) {
    let macEntry = await this.getMACEntry(mac);
    if (!macEntry) {
      log.error('removeDupIPv4FromMacEntry:', mac, 'not found')
      return Promise.resolve();
    }
    log.info('removeDupIPv4FromMacEntry:', ip, 'old:', mac, 'new:', newMac)
    log.verbose(macEntry)

    let trans = rclient.multi()

    if (macEntry.ipv4 == ip) trans.hdel(this.getMacKey(mac), "ipv4");
    if (macEntry.ipv4Addr == ip) trans.hdel(this.getMacKey(mac), "ipv4Addr");

    await trans.execAsync();
    this.invalidateMacEntryCache(mac);
  }

  ////////////// IPV6 /////////////////////

  getIPv6Entry(ip) {
    if(!ip)
      return Promise.reject("invalid ip addr");

    let key = this.getIPv6HostKey(ip)
    return rclient.hgetallAsync(key);
  }

  getIPv6HostKey(ip) {
    return "host:ip6:" + ip;
  }

  async ipv6Exists(ip) {
    const key = this.getIPv6HostKey(ip)
    const result = await rclient.existsAsync(key)
    return result == 1
  }

  async updateIPv6Host(host, ipv6Addr, skipTimeUpdate) {
    skipTimeUpdate = skipTimeUpdate || false;

    if (!Array.isArray(ipv6Addr)) return

    for (const addr of ipv6Addr) {
      const key = this.getIPv6HostKey(addr)

      const existingData = await rclient.hgetallAsync(key)
      let data = null

      if (existingData && existingData.mac === host.mac) {
        // just update last timestamp for existing device
        if (!skipTimeUpdate) {
          data = {
            lastActiveTimestamp: Date.now() / 1000
          }
        }
      } else {
        await rclient.unlinkAsync(key)
        data = {
          mac: host.mac
        };
        if (!skipTimeUpdate) {
          data.firstFoundTimestamp = Date.now() / 1000;
          data.lastActiveTimestamp = Date.now() / 1000;
        }
      }

      if (data) {
        await rclient.hmsetAsync(key, data)
        await rclient.expireatAsync(key, Math.floor(Date.now() / 1000) + fc.getConfig().timing['host.redis.ip6key.expire'])
      }
    }
  }

  ////////////////// END OF IPV6 ////////////////

  /*
   * ipv6 differs from ipv4, which it will randomly generate IP addresses, and use them
   * in very short term.  It is pretty hard to detect how long these will be used, so
   * we just hard code max number of ipv6 address
   *
   * we will use 8 for now
   */

  async ipv6Insert(ipv6array, v6addr, unspoof) {
    let removed = ipv6array.splice(maxV6Addr, 1000);
    log.info("V6 Overflow Check: ", ipv6array, v6addr);
    if (v6addr) {
      let oldindex = ipv6array.indexOf(v6addr);
      if (oldindex != -1) {
        ipv6array.splice(oldindex, 1);
      }
      ipv6array.unshift(v6addr);
    }
    log.info("V6 Overflow Check Removed:", removed);

    if (unspoof && removed && removed.length > 0) {
      await asyncNative.eachLimit(removed, 10, async (ip6) => {
        await rclient.sremAsync("monitored_hosts6", ip6)
        log.info("V6 Overflow Removed for real", ip6);
      })
      return removed;
    } else {
      return null
    }
  }

  async linkMacWithIPv6(v6addr, mac, intf) {
    await require('child-process-promise').exec(`ping6 -c3 -W1 -I ${intf} ` + v6addr, { timeout: 5000 }).catch((err) => {});
    log.info("Discovery:AddV6Host:", v6addr, mac);
    mac = mac.toUpperCase();
    let v6key = this.getIPv6HostKey(v6addr);
    log.debug("============== Discovery:v6Neighbor:Scan", v6key, mac);
    let ip6Host = await rclient.hgetallAsync(v6key)
    log.debug("-------- Discover:v6Neighbor:Scan:Find", mac, v6addr, ip6Host);
    if (ip6Host != null) {
      ip6Host.mac = mac;
      ip6Host.lastActiveTimestamp = Date.now() / 1000;
    } else {
      ip6Host = {};
      ip6Host.mac = mac;
      ip6Host.lastActiveTimestamp = Date.now() / 1000;
      ip6Host.firstFoundTimestamp = ip6Host.lastActiveTimestamp;
    }
    let result = await rclient.hmsetAsync(v6key, ip6Host)
    log.debug("++++++ Discover:v6Neighbor:Scan:find", result);
    let mackey = "host:mac:" + mac;
    await rclient.expireatAsync(v6key, Math.floor(Date.now() / 1000) + fc.getConfig().timing['host.redis.ip6key.expire']);
    let macHost = await rclient.hgetallAsync(mackey)
    log.info("============== Discovery:v6Neighbor:Scan:mac", v6key, mac, mackey, macHost);
    if (macHost != null) {
      let ipv6array = [];
      if (macHost.ipv6Addr) {
        ipv6array = JSON.parse(macHost.ipv6Addr);
      }

      await this.ipv6Insert(ipv6array, v6addr, true)
      macHost.mac = mac.toUpperCase();
      macHost.ipv6Addr = JSON.stringify(ipv6array);
      macHost.lastActiveTimestamp = Date.now() / 1000;
      log.info("HostTool:Writing macHost:", mackey, macHost);
      await rclient.hmsetAsync(mackey, macHost)
      await rclient.zaddAsync(Constants.REDIS_KEY_HOST_ACTIVE, macHost.lastActiveTimestamp, macHost.mac)
      //v6 at times will discver neighbors that not there ...
      //so we don't update last active here
      //macHost.lastActiveTimestamp = Date.now() / 1000;
    } else {
      macHost = {};
      macHost.mac = mac.toUpperCase();
      macHost.ipv6Addr = JSON.stringify([v6addr]);
      macHost.lastActiveTimestamp = Date.now() / 1000;
      macHost.firstFoundTimestamp = macHost.lastActiveTimestamp;
      log.info("HostTool:Writing macHost:", mackey, macHost);
      await rclient.hmsetAsync(mackey, macHost)
      await rclient.zaddAsync(Constants.REDIS_KEY_HOST_ACTIVE, macHost.lastActiveTimestamp, macHost.mac)
    }

    this.invalidateMacEntryCache(mac);
  }

  async getIPv6AddressesByMAC(mac) {
    let key = this.getMacKey(mac)
    let v6String = await rclient.hgetAsync(key, "ipv6Addr")
    if(!v6String) {
      return []
    }

    try {
      let v6Addrs = JSON.parse(v6String)
      return v6Addrs
    } catch(err) {
      log.error(`Failed to parse v6 addrs: ${v6String}`)
      return []
    }
  }

  loadDevicePolicyByMAC(mac) {
    let key = "policy:mac:" + mac;
    return rclient.hgetallAsync(key);
  }

  isMacAddress(mac) {
    const macAddressPattern = /^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$/
    return macAddressPattern.test(mac)
  }

  isPrivateMacAddress(mac) {
    if (!this.isMacAddress(mac))
      return false;
    const firstByte = Number(`0x${mac.substring(0, 2)}`);
    return (firstByte & 0x3) == 2;
  }

  async getName(ip) {
    if (sysManager.isMyIP(ip, false) || sysManager.isMyIP6(ip, false)) {
      const boxName = (await firewalla.getBoxName()) || "Firewalla";
      return boxName;
    }
    if(sysManager.isLocalIP(ip)) {
      const IdentityManager = require('./IdentityManager.js');
      const identity = IdentityManager.getIdentityByIP(ip);
      if (identity) {
        return identity.getReadableName();
      } else {
        const macEntry = await this.getMacEntryByIP(ip)
        return getPreferredBName(macEntry)
      }
    } else {
      const intelEntry = await intelTool.getIntel(ip)
      return intelEntry && intelEntry.host
    }
  }

  async findMacByMacHash(hash) {
    const allMacs = await this.getAllMACs();
    for(const mac of allMacs) {
      const hashObject = Hashes.getHashObject(mac);
      if(hashObject && hashObject.hash === hash) {
        return mac;
      }
    }

    return null;
  }

  filterOldDevices(hostList) {
    const validHosts = hostList.filter(host => host.o.mac != null)
    const activeHosts = {}
    for (const index in validHosts) {
      const host = validHosts[index]
      const ip = host.o.ipv4Addr
      if(!ip) {
        continue
      }

      if(!activeHosts[ip]) {
        activeHosts[ip] = host
      } else {
        const existingHost = activeHosts[ip]

        // new one is newer
        if(parseFloat(existingHost.lastActiveTimestamp || 0) < parseFloat(host.o.lastActiveTimestamp || 0)) {
          activeHosts[ip] = host
        }
      }
    }

    return Object.values(activeHosts).filter((host, index, array) => array.indexOf(host) == index)
  }

  // during firemain start and new device discovery, there's a small window that host object is
  // not created in memory thus no tag info.
  async getTags(monitorable, intfUUID) {
    if (!monitorable) return {}

    const transitiveTags = await monitorable.getTransitiveTags()

    const result = {}
    for (const type of Object.keys(Constants.TAG_TYPE_MAP)){
      const flowKey = Constants.TAG_TYPE_MAP[type].flowKey;
      const tags = [];
      if (_.has(transitiveTags, type)) {
        tags.push(...Object.keys(transitiveTags[type]));
        if (intfUUID && intfUUID !== '') {
          const networkProfile = require('./NetworkProfileManager.js').getNetworkProfile(intfUUID);
          if (networkProfile)
            tags.push(... await networkProfile.getTags(type));
        }
      }
      result[flowKey] = _.uniq(tags);
      // remove empty tag key to save memory, this cuts 4%+ from flow:conn
      if (!result[flowKey].length) delete result[flowKey]
    }

    return result
  }

  // system, device and network monitor state, a missing monitorable or network is not checked
  isMonitoring(monitorable, intfUUID) {
    const HostManager = require('./HostManager.js');
    if (!new HostManager().isMonitoring())
      return false;
    if (monitorable && !monitorable.isMonitoring())
      return false;
    const networkProfile = intfUUID && require('./NetworkProfileManager.js').getNetworkProfile(intfUUID);
    if (networkProfile && !networkProfile.isMonitoring())
      return false;
    return true;
  }

  // isMonitoring, plus no group of the device or of its network has monitor off.
  // tags is the getTags() result, when the caller already has it
  async isRecordingOn(monitorable, intfUUID, tags) {
    if (!this.isMonitoring(monitorable, intfUUID))
      return false;
    if (!tags)
      tags = await this.getTags(monitorable, intfUUID);
    const uids = _.flatten(Object.values(tags));
    // getTags only adds network tags of the types the device has, so read the network's own
    const networkProfile = intfUUID && require('./NetworkProfileManager.js').getNetworkProfile(intfUUID);
    if (networkProfile) {
      const networkTags = await networkProfile.getTransitiveTags();
      for (const type in networkTags)
        uids.push(...Object.keys(networkTags[type]));
    }
    const TagManager = require('./TagManager.js');
    return !uids.some(uid => {
      const tag = TagManager.getTagByUid(uid);
      return tag && !tag.isMonitoring();
    });
  }

  // identity by GUID, else host by MAC; an interface key (if:<uuid>) has no monitorable
  getMonitorableFast(uid) {
    const identity = require('./IdentityManager.js').getIdentityByGUID(uid);
    if (identity || uid.startsWith(Constants.NS_INTERFACE + ':'))
      return identity;
    const HostManager = require('./HostManager.js');
    return new HostManager().getHostFastByMAC(uid);
  }

  async setWlanVendorToCache(mac, wlanVendors) {
    const key = `wlanVendor:${mac.toUpperCase()}`;
    let value = wlanVendors;
    if (!_.isString(value)) {
      value = JSON.stringify(wlanVendors);
    }
    await rclient.setAsync(key, value);
  }

  /**
   * get wlan vendor from cache and refresh expire time
   * @param {string} mac 
   * @returns [vendor_string, ...] or null if not found
   */
  async getWlanVendorFromCache(mac) {
    const key = `wlanVendor:${mac.toUpperCase()}`;
    const value = await rclient.getAsync(key);
    if (value) {
      try {
        const wlanVendors = JSON.parse(value);
        return wlanVendors;
      } catch (err) {
        log.error(`Failed to parse wlan vendor for ${mac}`, err.message);
        return null;
      }
    } else {
      return null;
    }
  }

  // the cached auto group object, null if none or unparsable
  async getWirelessAutoGroup(mac) {
    if (_.isEmpty(mac))
      return null;
    const key = `${Constants.REDIS_KEY_WIRELESS_AUTO_GROUP}${mac}`;
    const cached = await rclient.getAsync(key);
    if (!cached)
      return null;
    try {
      const parsed = JSON.parse(cached);
      return _.isObject(parsed) ? parsed : null;
    } catch (err) {
      log.warn(`Invalid wireless auto group cache for ${mac}`, err.message);
      return null;
    }
  }

  async setWirelessAutoGroup(mac, tagUid, ssid, options = {}) {
    if (_.isEmpty(mac))
      return;
    const key = `${Constants.REDIS_KEY_WIRELESS_AUTO_GROUP}${mac}`;
    let val = JSON.stringify({tag: tagUid, ssid: ssid, ts: Date.now(), ...options})
    await rclient.setAsync(key, val);
    await rclient.expireAsync(key, 2592000); // expire in 30 days
  }

  async resetWirelessAutoGroup(mac) {
    if (_.isEmpty(mac))
      return;
    const key = `${Constants.REDIS_KEY_WIRELESS_AUTO_GROUP}${mac}`;
    await rclient.delAsync(key);
  }

  async setWirelessDeviceTagCandidate(mac, tagUid) {
    if (_.isEmpty(mac))
      return;
    const key = `${Constants.REDIS_KEY_WIRELESS_TAG_CANDIDATE}${mac}`;
    await rclient.setAsync(key, tagUid);
    await rclient.expireAsync(key, 3600);
  }

  async getWirelessDeviceTagCandidate(mac) {
    const key = `${Constants.REDIS_KEY_WIRELESS_TAG_CANDIDATE}${mac}`;
    return rclient.getAsync(key);
  }

  async deleteWirelessDeviceTagCandidate(mac) {
    const key = `${Constants.REDIS_KEY_WIRELESS_TAG_CANDIDATE}${mac}`;
    await rclient.delAsync(key);
  }

  // the group or user a new device joins by its SSID, personal key or RADIUS credential. Such a device
  // gets no New Device alarm and is not quarantined (help article New Device Quarantine). candidate is
  // the raw cached value, "null" for an SSID without a group
  async getAssignedGroups(hostObj) {
    const TagManager = require('./TagManager.js');
    const radius = require('../sensor/SensorLoader.js').getSensor('FreeRadiusSensor');
    if (radius)
      await radius.applyNewDeviceTag(hostObj.o.mac);
    if (!_.isEmpty(await TagManager.getPolicyTags(Constants.POLICY_KEY_SSID_PSK)))
      // fwapc updates a new station's SSID status every 2 s in its first 10 minutes
      await delay(10000);
    const tags = await hostObj.getTags();
    const userTags = await hostObj.getTags(Constants.TAG_TYPE_USER);
    const candidate = await this.getWirelessDeviceTagCandidate(hostObj.o.mac);
    const assigned = !_.isEmpty(tags) || !_.isEmpty(userTags) || !_.isEmpty(candidate) && candidate !== "null";
    return { tags, userTags, candidate, assigned };
  }
}

module.exports = HostTool;
