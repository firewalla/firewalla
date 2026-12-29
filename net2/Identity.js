/*    Copyright 2021-2026 Firewalla Inc.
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

const rclient = require('../util/redis_manager.js').getRedisClient();
const sysManager = require('./SysManager.js');
const f = require('./Firewalla.js');
const { exec, execFile } = require('child-process-promise');
const { Rule } = require('./Iptables.js');
const DNSMASQ = require('../extension/dnsmasq/dnsmasq.js');
const dnsmasq = new DNSMASQ();
const Ipset = require('./Ipset.js');
const Monitorable = require('./Monitorable');
const TagManager = require('./TagManager.js');

const _ = require('lodash');
const fs = require('fs');
const { Address4, Address6 } = require('ip-address');
const Tag = require('./Tag.js');
const Constants = require('./Constants.js');

const envCreatedMap = {};

class Identity extends Monitorable {
  constructor(o) {
    super(o)
    const instanceKey = this.getGUID()
    if (!Monitorable.instances[instanceKey]) {
      if (f.isMain()) {
        this.monitoring = false;
      }
      Monitorable.instances[instanceKey] = this;
      log.info('Created new Identity:', this.getGUID())
    }
    return Monitorable.instances[instanceKey];
  }

  static metaFieldsJson = [ 'activities' ]


  static isAddressInRedis() {
    // set this to false if address will not change dynamically, this can save CPU usage on redis
    return true;
  }

  getMetaKey() {
    return "identity:" + this.getGUID()
  }

  _getPolicyKey() {
    return `policy:${this.constructor.getNamespace()}:${this.getUniqueId()}`;
  }

  static getEnforcementIPsetName(uid, af = 4) {
    return `c_${this.getNamespace()}_${uid.substring(0, 12)}_set` + (af === 4 ? "" : "6");
  }

  static getEnforcementDnsmasqGroupId(uid) {
    return `${this.getNamespace()}_${uid}`;
  }

  static getRedisSetName(uid) {
    return `${this.getNamespace()}:addresses:${uid}`
  }

  getDnsmasqConfigDirectory() {
    return `${f.getUserConfigFolder()}/dnsmasq`
  }

  static getDnsmasqConfigFilenamePrefix(uid) {
    return `${this.getNamespace()}_${uid}`;
  }

  getDnsmasqConfigFilenamePrefix() {
    return this.constructor.getDnsmasqConfigFilenamePrefix(this.getUniqueId());
  }

  static async ensureCreateEnforcementEnv(uid) {
    const instanceKey = `${this.getNamespace()}:${uid}`
    if (envCreatedMap[instanceKey])
      return;
    // create related ipsets
    await Ipset.create(this.getEnforcementIPsetName(uid), 'hash:net', false);
    await Ipset.create(this.getEnforcementIPsetName(uid, 6), 'hash:net', true);
    envCreatedMap[instanceKey] = 1;
  }

  async createEnv() {
    const uid = this.getUniqueId();
    await this.constructor.ensureCreateEnforcementEnv(uid);
    if (this.constructor.isAddressInRedis()) {
      const content = `redis-src-address-group=%${this.constructor.getRedisSetName(uid)}@${this.constructor.getEnforcementDnsmasqGroupId(uid)}`;
      await dnsmasq.writeConfig(`${this.getDnsmasqConfigDirectory()}/${this.constructor.getDnsmasqConfigFilenamePrefix(uid)}.conf`, content).catch((err) => {
        log.error(`Failed to create dnsmasq config for identity ${uid}`, err.message);
      });
      dnsmasq.scheduleRestartDNSService();
    }
  }

  async removeIPsFromTagIPSets() {
    return this.withTagMembershipLock(() => this._removeIPsFromTagIPSets());
  }

  async _removeIPsFromTagIPSets() {
    if (!_.isArray(this._ips) || this._ips.length === 0)
      return;
    // the tags joined, not the ones the policy lists: see getAppliedTags
    const tags = this.getAllAppliedTags();
    for (const ip of this._ips) {
      const family = new Address4(ip).isValid() ? 4 : (new Address6(ip).isValid() ? 6 : null);
      if (!family)
        continue;
      for (const uid of tags)
        await Ipset.del(Tag.getTagDeviceIPSetName(uid, family), ip).catch((err) => {
          log.warn(`Failed to remove ${ip} from tag ${uid} device ip set of identity ${this.getUniqueId()}`, err.message);
        });
    }
  }

  async destroyEnv() {
    await this.removeIPsFromTagIPSets().catch((err) => {
      log.error(`Failed to remove IPs of identity ${this.getUniqueId()} from tag device ip sets`, err.message);
    });
    await Ipset.flush(this.constructor.getEnforcementIPsetName(this.getUniqueId()));
    await Ipset.flush(this.constructor.getEnforcementIPsetName(this.getUniqueId(), 6));
    // delete related dnsmasq config files
    const uid = this.getUniqueId();
    await execFile("sudo", ["rm", "-f", `${this.getDnsmasqConfigDirectory()}/${this.constructor.getDnsmasqConfigFilenamePrefix(uid)}.conf`]).catch((err) => { });
    await exec(`sudo rm -f ${this.getDnsmasqConfigDirectory()}/${this.constructor.getDnsmasqConfigFilenamePrefix(uid)}_*.conf`).catch((err) => { });
    dnsmasq.scheduleRestartDNSService();
    const redisKey = this.constructor.getRedisSetName(this.getUniqueId());
    await rclient.unlinkAsync(redisKey);
    delete this._ips;
  }

  async updateIPs(ips) {
    return this.withTagMembershipLock(() => this._updateIPs(ips));
  }

  async _updateIPs(ips) {
    const redisKey = this.constructor.getRedisSetName(this.getUniqueId());
    if (this._ips && _.isEqual(ips.sort(), this._ips.sort())) {
      log.debug(`IP addresses of identity ${this.getUniqueId()} is not changed`, ips);
      return;
    }
    log.info(`IP addresses of identity ${this.getUniqueId()} is changed`, this._ips, ips);
    // the tags joined, not the ones the policy lists: see getAppliedTags
    const tags = this.getAllAppliedTags();
    if (_.isArray(this._ips)) {
      for (const ip of this._ips) {
        // remove old ips from tag ipset
        if (new Address4(ip).isValid()) {
          for (const uid of tags)
            await Ipset.del(Tag.getTagDeviceIPSetName(uid, 4), ip);
        } else {
          if (new Address6(ip).isValid()) {
            for (const uid of tags)
              await Ipset.del(Tag.getTagDeviceIPSetName(uid, 6), ip);
          }
        }
      }
    }
    const setName4 = this.constructor.getEnforcementIPsetName(this.getUniqueId());
    const setName6 = this.constructor.getEnforcementIPsetName(this.getUniqueId(), 6);
    await Ipset.flush(setName4);
    await Ipset.flush(setName6);
    const ops = [];
    for (const ip of ips) {
      if (new Address4(ip).isValid()) {
        ops.push(`add ${setName4} ${ip}`);
        // add to tag device ip set with `timeout 0` so the entry never expires; unlike hosts,
        // identities are not periodically re-applied, so a default-TTL entry would lapse and the
        // identity would silently drop out of any parent (e.g. user) tag that nests this ip set
        for (const uid of tags)
          ops.push(`add ${Tag.getTagDeviceIPSetName(uid, 4)} ${ip} timeout 0`);
      } else if (new Address6(ip).isValid()) {
        ops.push(`add ${setName6} ${ip}`);
        for (const uid of tags)
          ops.push(`add ${Tag.getTagDeviceIPSetName(uid, 6)} ${ip} timeout 0`);
      }
    }
    if (ops.length)
      await Ipset.restore(ops, true);

    // update IP addresses in redis set
    // TODO: only supports IPv4 address here
    if (this.constructor.isAddressInRedis()) {
      const currentIPs = await rclient.smembersAsync(redisKey);
      const removedIPs = currentIPs.filter(ip => !ips.includes(ip)) || [];
      const newIPs = ips.filter(ip => !currentIPs.includes(ip)).map(ip => (ip.endsWith('/32') || ip.endsWith('/128')) ? ip.split('/')[0] : ip); // TODO: support cidr match in dnsmasq
      if (removedIPs.length > 0)
        await rclient.sremAsync(redisKey, removedIPs);
      if (newIPs.length > 0)
        await rclient.saddAsync(redisKey, newIPs);
    } else {
      const content = ips.map((ip) => `src-address-group=%${ip.endsWith('/32') || ip.endsWith('/128') ? ip.split('/')[0] : ip}@${this.constructor.getEnforcementDnsmasqGroupId(this.getUniqueId())}`).join('\n');
      await dnsmasq.writeConfig(`${this.getDnsmasqConfigDirectory()}/${this.constructor.getDnsmasqConfigFilenamePrefix(this.getUniqueId())}.conf`, content).catch((err) => {
        log.error(`Failed to update dnsmasq config for identity ${this.getUniqueId()}`, err.message);
      });
      dnsmasq.scheduleRestartDNSService();
    }
    this._ips = ips;
  }

  static isEnabled() {
    return true;
  }

  getUniqueId() { throw new Error('Not Implemented!') }

  getGUID() {
    return `${this.constructor.getNamespace()}:${this.getUniqueId()}`;
  }

  static getKeyOfUIDInAlarm() { }

  // return a string, length of which should not exceed 8
  static getNamespace() { throw new Error('Not Implemented!') }

  static getClassName() { return 'Identity' }

  static getKeyOfInitData() { throw new Error('Not Implemented!') }

  static async getInitData() {
    const json = {};
    const identities = await this.getIdentities();
    await Promise.all(Object.keys(identities).map(async uid => {
      await identities[uid].loadPolicyAsync();
      json[uid] = identities[uid].toJson();
    }));
    return json;
  }

  // return an object, key is uid, value is an Idendity object
  static async getIdentities() {
    return {};
  }

  // return an object, key is IP address, value is uid
  static async getIPUniqueIdMappings() {
    return {};
  }

  // return an object, key is IP address, value is IP:port of the endpoint. This is usually applicable on tunnelled identity
  static async getIPEndpointMappings() {
    return {};
  }

  // getIdentities will be invoked if any of these events is triggered
  static getRefreshIdentitiesHookEvents() {
    return [];
  }

  // getIPUniqueIdMappings will be invoked if any of these events is triggered
  static getRefreshIPMappingsHookEvents() {
    return [];
  }

  getReadableName() {
    return this.getUniqueId();
  }

  getLocalizedNotificationKeySuffix() {
    return "";
  }

  getDeviceNameInNotificationContent(alarm) {
    return alarm["p.device.name"];
  }

  getNicName() {

  }

  getNicUUID() {
    const nic = this.getNicName();
    if (nic) {
      const intf = sysManager.getInterface(nic);
      return intf && intf.uuid;
    }
    return null;
  }

  async _tagMembership() {
    return { ips: this.getIPs() };
  }

  async _leaveTag(uid, { ips }) {
    for (const ip of ips) {
      if (new Address4(ip).isValid()) {
        await Ipset.del(Tag.getTagDeviceIPSetName(uid, 4), ip);
      } else {
        if (new Address6(ip).isValid()) {
          await Ipset.del(Tag.getTagDeviceIPSetName(uid, 6), ip);
        }
      }
    }
    await Tag.removeDeviceMember(uid, [this.constructor.getEnforcementIPsetName(this.getUniqueId()), this.constructor.getEnforcementIPsetName(this.getUniqueId(), 6)]);
    await fs.promises.unlink(`${this.getDnsmasqConfigDirectory()}/tag_${uid}_${this.constructor.getDnsmasqConfigFilenamePrefix(this.getUniqueId())}.conf`).catch((err) => {});
  }

  async _joinTag(uid, { ips }) {
    for (const ip of ips) {
      if (new Address4(ip).isValid()) {
        await Ipset.add(Tag.getTagDeviceIPSetName(uid, 4), ip, { timeout: 0 });
      } else {
        if (new Address6(ip).isValid()) {
          await Ipset.add(Tag.getTagDeviceIPSetName(uid, 6), ip, { timeout: 0 });
        }
      }
    }
    await Tag.addDeviceMember(uid, [this.constructor.getEnforcementIPsetName(this.getUniqueId()), this.constructor.getEnforcementIPsetName(this.getUniqueId(), 6)]);
    const dnsmasqEntry = `group-group=@${this.constructor.getEnforcementDnsmasqGroupId(this.getUniqueId())}@${uid}`;
    await dnsmasq.writeConfig(`${this.getDnsmasqConfigDirectory()}/tag_${uid}_${this.constructor.getDnsmasqConfigFilenamePrefix(this.getUniqueId())}.conf`, dnsmasqEntry).catch((err) => {
      log.error(`Failed to write dnsmasq tag ${uid} on ${this.getGUID()}`, err);
    });
  }

  async spoof(state) {
    this.monitoring = state;
  }

  isMonitoring() {
    return this.monitoring;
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
    const identityIpsetName = this.constructor.getEnforcementIPsetName(this.getUniqueId());
    const identityIpsetName6 = this.constructor.getEnforcementIPsetName(this.getUniqueId(), 6);
    if (state === true) {
      await Ipset.del(Ipset.CONSTANTS.IPSET_QOS_OFF, identityIpsetName);
      await Ipset.del(Ipset.CONSTANTS.IPSET_QOS_OFF, identityIpsetName6);
    } else {
      await Ipset.add(Ipset.CONSTANTS.IPSET_QOS_OFF, identityIpsetName);
      await Ipset.add(Ipset.CONSTANTS.IPSET_QOS_OFF, identityIpsetName6);
    }
  }

  async acl(state) {
    const identityIpsetName = this.constructor.getEnforcementIPsetName(this.getUniqueId());
    const identityIpsetName6 = this.constructor.getEnforcementIPsetName(this.getUniqueId(), 6);
    if (state === true) {
      await Ipset.del(Ipset.CONSTANTS.IPSET_ACL_OFF, identityIpsetName);
      await Ipset.del(Ipset.CONSTANTS.IPSET_ACL_OFF, identityIpsetName6);
    } else {
      await Ipset.add(Ipset.CONSTANTS.IPSET_ACL_OFF, identityIpsetName);
      await Ipset.add(Ipset.CONSTANTS.IPSET_ACL_OFF, identityIpsetName6);
    }
  }

  getVPNClientRules(profileId, af = 4) {
    if (!profileId) return [];
    const routeIpset = Monitorable.getVPNClientRouteIpsetName(profileId);
    return [
      new Rule("mangle").chn("FW_RT_TAG_DEVICE_5")
        .mdl("set", `--match-set ${this.constructor.getEnforcementIPsetName(this.getUniqueId(), af)} src`)
        .jmp(`SET --map-set ${routeIpset} dst,dst --map-mark`)
        .comment(this._getPolicyKey())
    ];
  }

  getVPNClientTagEntry() {
    return `group-tag=@${this.constructor.getEnforcementDnsmasqGroupId(this.getUniqueId())}$vc_${this.getUniqueId()}`;
  }

  async _dnsmasq(policy) {
    const dnsCaching = policy.dnsCaching;
    const identityIpsetName = this.constructor.getEnforcementIPsetName(this.getUniqueId());
    const identityIpsetName6 = this.constructor.getEnforcementIPsetName(this.getUniqueId(), 6);
    if (dnsCaching === true) {
      await Ipset.del(Ipset.CONSTANTS.IPSET_NO_DNS_BOOST, identityIpsetName);
      await Ipset.del(Ipset.CONSTANTS.IPSET_NO_DNS_BOOST, identityIpsetName6);
    } else {
      await Ipset.add(Ipset.CONSTANTS.IPSET_NO_DNS_BOOST, identityIpsetName);
      await Ipset.add(Ipset.CONSTANTS.IPSET_NO_DNS_BOOST, identityIpsetName6);
    }
  }

  getIPs() {
    if (this._ips) {
      return this._ips;
    } else {
      return [];
    }
  }

  // getIPs() returns [] both for an identity with no IP and for one whose IPs are not loaded yet
  isIPLoaded() {
    return _.isArray(this._ips);
  }
}

module.exports = Identity;
