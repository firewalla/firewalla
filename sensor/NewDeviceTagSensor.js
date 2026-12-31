/*    Copyright 2020-2023 Firewalla Inc.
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

const log = require('../net2/logger.js')(__filename, 'info');
const { Sensor } = require('./Sensor.js');
const sem = require('../sensor/SensorEventManager.js').getInstance();
const MessageBus = require('../net2/MessageBus.js');
const Message = require('../net2/Message.js');
const fc = require('../net2/config.js');

const HostManager = require('../net2/HostManager.js');
const hostManager = new HostManager();
const sysManager = require('../net2/SysManager.js')
const networkProfileManager = require('../net2/NetworkProfileManager.js')
const NetworkProfile = require('../net2/NetworkProfile.js');
const Host = require('../net2/Host.js');
const Alarm = require('../alarm/Alarm.js');
const AM2 = require('../alarm/AlarmManager2.js');
const am2 = new AM2();
const PM2 = require('../alarm/PolicyManager2.js');
const pm2 = new PM2();
const { getPreferredBName } = require('../util/util.js')
const _ = require('lodash');
const Constants = require('../net2/Constants.js');
const TagManager = require('../net2/TagManager.js');
const HostTool = require('../net2/HostTool.js');
const hostTool = new HostTool();
const era = require('../event/EventRequestApi.js');
const Ipset = require('../net2/Ipset.js');
const extensionManager = require('./ExtensionManager.js');
const blockControl = require('../control/BlockControl.js');
const AsyncLock = require('../vendor_lib/async-lock');
const rclient = require('../util/redis_manager.js').getRedisClient();

const FEATURE_KEY = 'new_device_tag' // new_device_tag indicates whether new device quarantine is enabled
const ALARM_FEATURE_KEY = 'new_device' // new_device indicates whether new device alarm is enabled

const NETWORK_SET = Ipset.CONSTANTS.IPSET_NEW_DEV_NETWORK;
const EXEMPT_MAC_SET = Ipset.CONSTANTS.IPSET_NEW_DEV_EXEMPT_MAC;
const EXEMPT_SET = Ipset.CONSTANTS.IPSET_NEW_DEV_EXEMPT;
const UNDECIDED_KEY = Constants.REDIS_KEY_NEW_DEVICE_TAG_UNDECIDED;
const LOCK_CONFIG = 'config';
const DELETED_TTL = 3600 * 1000;

function copyPolicy(policy) {
  try {
    if (!policy) return {}
    return JSON.parse(JSON.stringify(policy))
  } catch(err) {
    log.error('Failed to parse policy', policy, err)
    return {}
  }
}

// an exempt device is exempt by MAC as source, and by its per-host IP sets as destination. The entries
// of those sets time out after 900 s without a sighting, which leaves two cases on the destination side:
// - an address another device takes over stays exempt until the entry times out. Accepted: it only
//   lets connections in, the new device's own traffic stays blocked
// - Known issue: connections towards an exempt device not sighted for 900 s are blocked until its
//   next sighting. Group rules match the same way
function exemptOps(op, mac) {
  return [
    `${op} ${EXEMPT_MAC_SET} ${mac}`,
    `${op} ${EXEMPT_SET} ${Host.getIpSetName(mac, 4)}`,
    `${op} ${EXEMPT_SET} ${Host.getIpSetName(mac, 6)}`,
  ];
}

// an entry of this.undecided with no group: the device is off-network
function isOffNetwork(entry) {
  return typeof entry === 'string' && !entry.split(',')[1];
}

// The kernel blocks a device on a quarantine-on network until this sensor has checked it: the
// quarantine group's iptables rules are rendered once more for devices that are neither in the group
// nor in the exempt sets (Block.setupTagsRules). The group's DNS (dnsmasq) rules apply only once the
// device is in the group. This sensor owns the exempt sets: every device whose check has finished,
// quarantined or not, except one that is off-network (see this.undecided).
//
// Known issue: the check starts only when the box discovers the device, so the block lasts until
// then: at once for a device that asks for a lease, up to the next scan (minutes) for one with a
// fixed address or one deleted while it stays connected.
//
// this.undecided holds the devices their user has not decided about: not released from quarantine, and
// given no group or user. Such a device is either quarantined or off-network: it arrived on a
// quarantine-off network, by moving there out of the group or by being first seen there. Both states
// store the network, and only a move changes them: an off-network device is not exempt and is checked
// at its first sighting on another network that is quarantine-on, while quarantine turned on for the
// stored network makes it exempt without quarantine, whenever that is noticed. A device with no entry
// is not touched again
class NewDeviceTagSensor extends Sensor {

  constructor(config) {
    super(config)

    // use dedicated instance as messageBus can't deal with multiple subscribers well
    this.messageBus = new MessageBus('info', 'newDeviceTag')
    this.queue = []
    this.enqueueEvent = this.enqueueEvent.bind(this)
    this.lock = new AsyncLock();
    this.checking = new Map(); // mac -> the check not finished yet, compared by identity
    this.exempt = new Set(); // MACs the early block skips; the kernel exempt sets hold the same devices
    // mac -> '<network>,<group>' the check quarantined the device on and into, '<network>,' with the
    // quarantine-off network it arrived on while it is off-network; kept in redis too
    this.undecided = new Map();
    this.queuedOps = []; // lines for the exempt sets that no write has taken yet
    this.queuedMacs = new Set(); // the devices those lines name
    this.writing = null; // the running write of the exempt sets
    this.recentlyDeleted = new Map(); // mac -> time of Device:Delete
    this.applied = null; // last applied { tagUids, networks }; this.config is the sensor config
    this.started = false;
  }

  async checkAndExecutePolicy(mac, host, check) {
    // a device that was off-network is not new to the box
    const move = this.undecided.has(mac);
    // the value this.undecided gets for the device; undefined when the outcome is final
    let entry;
    try {
      const hostObj = await hostManager.getHostAsync(mac)
      if (!hostObj) {
        log.error('Host not found in HostManager', host)
        return
      }

      if (sysManager.isMyMac(mac)) {
        log.info('Skipping firewalla mac', host)
        return
      }

      log.info('Checking new device', host)

      // a new Host creates its ipsets in the background, and tags() links them into the group
      // without creating them: a link to a missing set fails with only a log line
      await Host.ensureCreateEnforcementEnv(mac)

      await hostManager.loadPolicyAsync()
      const systemPolicy = copyPolicy(hostManager.policy.newDeviceTag)
      systemPolicy.key = 'policy:system'
      log.debug(systemPolicy)

      const intf = sysManager.getInterfaceViaUUID(hostObj.o.intf)
      let networkPolicy = {}
      if (!intf) {
        log.warn('Device without interface', mac)
      } else {
        if (hostObj.o.ipv4Addr && hostObj.o.ipv4Addr == intf.gateway ||
          hostObj.ipv6Addr && hostObj.ipv6Addr.includes(intf.gateway6)
        ) {
          log.info('Skipping gateway mac', host)
          return
        }

        const networkProfile = networkProfileManager.getNetworkProfile(intf.uuid)
        networkPolicy = copyPolicy(networkProfile.policy.newDeviceTag)
        networkPolicy.key = networkProfile._getPolicyKey()
      }

      let policy = networkPolicy.state && networkPolicy || systemPolicy.state && systemPolicy || null
      // new device quarantine is on as long as either level is on, attribute it to system level first
      const policyLvl = systemPolicy.state ? 'system' : 'intf'

      log.debug(networkPolicy)

      const isFWAP = this.isFirewallaAP(hostObj);
      let isQuarantine = 0
      // joins a group or user by its SSID, personal key or RADIUS credential: no alarm, no quarantine
      let assigned = false

      if (!isFWAP && !policy && intf) {
        // first seen on a quarantine-off network: off-network, checked again on a quarantine-on one
        entry = this.offNetworkEntry(intf.uuid);
        if (this.checking.get(mac) === check)
          await this.setUndecided(mac, entry);
      }

      if (!isFWAP) {
        const { tags, userTags, candidate: tagCandidate, assigned: joined } = await hostTool.getAssignedGroups(hostObj);
        assigned = joined;
        // the group or user is the user's decision, as one given while off-network
        if (assigned)
          entry = undefined;
        if (policy) {
          if (!_.isEmpty(tags) || !_.isEmpty(userTags)) {
            log.warn(`Device ${mac} is already added to another group or user, new device tag will not be enforced`, tags, userTags);
            policy = null;
            // a group assigned before the check ran may still be waiting for its policy apply
            if (this.hasQuarantineGroup(tags))
              await this.applyGroup(hostObj, tags);
          } else {
            if (!_.isEmpty(tagCandidate)) {
              if (tagCandidate !== "null") {
                log.warn(`Device ${mac} should be added to group ${tagCandidate}, new device tag will not be enforced`);
                policy = null;
                await hostObj.setPolicyAsync('tags', [tagCandidate]);
                if (this.hasQuarantineGroup([tagCandidate]))
                  await this.applyGroup(hostObj, [tagCandidate]);
              }
              // delete cached tag uid candidate from redis immediately after it is used, in case the device is deleted and discovered as a new device again, new candidate will be regenerated
              await hostTool.deleteWirelessDeviceTagCandidate(mac);
            }
          }
          // check again and see if the new device needs to be put into quarantine group
          if (policy) {
            // deleted, rediscovered, or exempted by the network turning on while this waited
            if (this.checking.get(mac) !== check)
              return;
            // tags() puts the device into the group's sets now and persists the policy; the policy
            // apply would do the same 3 s later, after markExempt has exempted the device
            await this.applyGroup(hostObj, [policy.tag])
            log.info(`Added new device ${host.ipv4Addr} - ${host.mac} to group ${policy.tag} per ${policy.key}`)
            const tagExists = await TagManager.tagUidExists(policy.tag);
            if (tagExists) {
              isQuarantine = 1
              // a move is told by the network, so a device without one is not followed
              if (intf)
                entry = `${intf.uuid},${policy.tag}`;
              // fire an action event on new_device_quarantine with device info
              const tag = TagManager.getTagByUid(policy.tag);
              await era.addActionEvent("new_device_quarantine", 1, {
                "mac": host.mac,
                "deviceName": getPreferredBName(host) || "Unknown",
                "ip": host.ipv4Addr || host.ipv6Addr && host.ipv6Addr[0] || "",
                "intf": host.intf || "",
                "tag": String(policy.tag),
                "tagName": tag && tag.getTagName() || "",
                "policyLvl": policyLvl
              });
            }
          }
        }
      }
      // a device the box already reported gets another alarm only when it is quarantined now
      if (fc.isFeatureOn(ALARM_FEATURE_KEY) && !assigned && (!move || isQuarantine)) {
        const name = getPreferredBName(host) || "Unknown"
        const alarm = new Alarm.NewDeviceAlarm(new Date() / 1000,
          name,
          {
            "p.device.id": name,
            "p.device.name": name,
            "p.device.ip": host.ipv4Addr || host.ipv6Addr && host.ipv6Addr[0] || "",
            "p.device.mac": host.mac,
            "p.device.vendor": host.macVendor,
            "p.intf.id": host.intf ? host.intf : "",
            "p.quarantine": isQuarantine
          });
        if (!isFWAP && policy && [policy.tag].map(String))
          alarm["p.tag.ids"] = [policy.tag].map(String);
        if (move)
          alarm["p.quarantine.move"] = "1";
        am2.enqueueAlarm(alarm);
      }
    } catch(err) {
      log.error("Error adding new device", err)
    } finally {
      if (isOffNetwork(entry)) {
        if (this.checking.get(mac) === check)
          this.checking.delete(mac);
      } else {
        // whatever the outcome, the device is exempt. an error here leaves it as it is today,
        // not quarantined, rather than blocked until the next FireMain start
        await this.markExempt(mac, check, entry).catch((err) => {
          log.error(`Failed to exempt ${mac}`, err.message);
        });
      }
    }
  }

  // the redis hash outlives a FireMain restart; the reconcile reads it back
  // at a start a network can look quarantine-off until its policy has been applied. A network
  // stored then would later seem to be turned on, so the entry names none and the next sighting decides
  offNetworkEntry(uuid) {
    return this.networkApplied(uuid) ? `${uuid},` : ',';
  }

  networkApplied(uuid) {
    const networkProfile = networkProfileManager.getNetworkProfile(uuid);
    return !!networkProfile && networkProfile.init === true;
  }

  async setUndecided(mac, entry) {
    this.undecided.set(mac, entry);
    await rclient.hsetAsync(UNDECIDED_KEY, mac, entry);
  }

  // the redis entry is removed whether or not this.undecided knows the device: after a start with
  // the feature off it is empty while the hash still holds the previous run's devices
  async clearUndecided(mac) {
    this.undecided.delete(mac);
    await rclient.hdelAsync(UNDECIDED_KEY, mac);
  }

  enqueueEvent(event) {
    this.queue.push(event)
  }

  isFirewallaAP(hostObj) {
    const mac = _.get(hostObj, ["o", "mac"], "").toUpperCase();

    if (mac.startsWith(Constants.FW_AP_MAC_PREFIX) || mac.startsWith(Constants.FW_AP_CEILING_MAC_PREFIX))
      return true;

    return false;
  }

  newCheck(mac) {
    const check = { running: false };
    this.checking.set(mac, check);
    return check;
  }

  // through PolicyManager, as the policy apply does: it also refreshes connmark, so existing connections see the
  // group's rules, and tells OSI. tags() records the list as applied, the later policy apply skips it
  async applyGroup(hostObj, tags) {
    const policyManager = require('../net2/PolicyManager.js');
    await policyManager.tags(hostObj, { [Constants.TAG_TYPE_GROUP]: tags });
  }

  hasQuarantineGroup(tags) {
    const tagUids = hostManager.getNewDeviceTagConfig().tagUids;
    return tags.some(uid => tagUids.has(String(uid)));
  }

  // one writer at a time on the non-deferred path, so when the call returns the kernel has the changes
  // in the order this.exempt was updated. Callers that arrive during a write share the next restore,
  // so a burst of Device:Delete becomes a few restores
  writeExempt(macs, ops) {
    for (const mac of macs)
      this.queuedMacs.add(mac);
    Array.prototype.push.apply(this.queuedOps, ops);
    if (!this.writing)
      this.writing = this.drainExempt();
    return this.writing;
  }

  // the per-host sets are created before the restore that names them: an add or del naming a set
  // that does not exist fails the whole restore
  async drainExempt() {
    try {
      while (this.queuedOps.length) {
        const macs = this.queuedMacs, ops = this.queuedOps;
        this.queuedMacs = new Set();
        this.queuedOps = [];
        for (const mac of macs)
          await Host.ensureCreateEnforcementEnv(mac);
        await Ipset.restore(ops);
      }
    } finally {
      // in the same step as the last look at the queue, so no caller can join a writer that is done
      this.writing = null;
    }
  }

  // the exempt set holds the same per-host IP sets the quarantine group matches on the destination
  // side, so a quarantined device is a member before it is exempt as long as the check awaits
  // tags() first, which it does
  // entry: where the check quarantined the device; without one the device leaves this.undecided
  async markExempt(mac, check, entry) {
    if (check !== undefined) {
      if (this.checking.get(mac) !== check)
        return; // deleted or rediscovered while the check ran, that outcome does not count
      this.checking.delete(mac);
    }
    this.exempt.add(mac);
    if (entry)
      await this.setUndecided(mac, entry);
    else
      await this.clearUndecided(mac);
    await this.writeExempt([mac], exemptOps('add', mac));
  }

  onHostUpdated(channel, mac, id, o) {
    mac = mac && mac.toUpperCase();
    if (!mac)
      return;
    // a record for a MAC this sensor does not know: a deleted device whose host:mac another writer
    // recreated, so DeviceHook sends no NewDeviceFound and no Device:Create for it. It is handled as
    // a create with no check in this.checking, or it would stay blocked for good. With the feature off
    // that only consumes the delete marker. A device not active lately takes the same path at its
    // first sighting after a start: the reconcile exempts only the hosts in memory
    if (!this.checking.has(mac) && !this.exempt.has(mac) && !isOffNetwork(this.undecided.get(mac))) {
      this.onDeviceCreate(channel, "Host:Updated", mac, o).catch((err) => {
        log.error(`Failed to check ${mac}`, err.message);
      });
      return;
    }
    if (!this.undecided.has(mac) || !o || !o.intf || !fc.isFeatureOn(FEATURE_KEY))
      return;
    this.onSighting(mac, o.intf).catch((err) => {
      log.error(`Failed to process sighting of ${mac} on ${o.intf}`, err.message);
    });
  }

  // every record write carries the network, changed or not. Each rule is idempotent, so the sighting
  // of an undecided device is evaluated each time
  async onSighting(mac, intf) {
    const entry = this.undecided.get(mac);
    const hostObj = hostManager.getHostFastByMAC(mac);
    if (!hostObj)
      return;
    const config = hostManager.getNewDeviceTagConfig();
    const tags = await hostObj.getTags();
    const userTags = await hostObj.getTags(Constants.TAG_TYPE_USER);
    // exempted, deleted or checked while the policy of a host just created was loaded
    if (this.undecided.get(mac) !== entry)
      return;
    const [network, group] = entry.split(',');
    if (!group) {
      // its check is running: that reads the groups and users itself, and a group seen here can be
      // the one the check has just set, before it stored the quarantined entry
      const check = this.checking.get(mac);
      if (check && check.running)
        return;
      // a group or a user given while it is off-network is the user's decision too. A check not
      // started yet must not run after it
      if (!_.isEmpty(tags) || !_.isEmpty(userTags)) {
        this.checking.delete(mac);
        return this.markExempt(mac);
      }
      if (!config.networks[intf])
        return network === intf ? undefined : this.setUndecided(mac, this.offNetworkEntry(intf));
      // only a move counts, as for a quarantined device: on the network it arrived on, quarantine
      // was turned on under it, which exempts it
      if (network === intf) {
        this.checking.delete(mac);
        return this.markExempt(mac);
      }
      return this.runCheck(mac, hostObj.o, check || this.newCheck(mac));
    }
    // anything but the one group the check gave it: released, or given another group or a user. The
    // user has decided, and that is final
    if (tags.length !== 1 || tags[0] !== group || !_.isEmpty(userTags))
      return this.markExempt(mac);
    // only a move counts: the quarantine setting of the network the device is on changes nothing for it
    if (network === intf)
      return;
    if (config.networks[intf])
      return this.setUndecided(mac, `${intf},${group}`);
    log.info(`Device ${mac} moved to quarantine-off network ${intf}, leaving quarantine group`);
    await this.applyGroup(hostObj, []);
    await this.setUndecided(mac, this.offNetworkEntry(intf));
    this.exempt.delete(mac);
    await this.writeExempt([mac], exemptOps('del', mac));
    blockControl.scheduleRefreshConnmark();
  }

  // every host in memory is exempt, except the ones whose check is still running and the off-network ones. in the
  // init phase the restore becomes an atomic swap, so stale members of the previous run drop out
  async reconcile() {
    // read before the wait for the hosts, so an event during that wait changes what is in memory
    const undecided = await rclient.hgetallAsync(UNDECIDED_KEY) || {};
    for (const mac of Object.keys(undecided)) {
      // one deleted since the read started, or whose check ended final, has no entry any more
      if (!this.undecided.has(mac) && !this.exempt.has(mac) && !this.deletedRecently(mac))
        this.undecided.set(mac, undecided[mac]);
    }
    // the hosts FireMain keeps in memory, not every record: a device not active lately gets no ipsets
    // here, and onHostUpdated exempts it at its next sighting
    const hosts = await hostManager.getHostsAsync();
    // this.exempt is kept, not rebuilt: a check that completed while the hosts were being loaded
    // is in it and not in the snapshot, and a delete removes from it as it happens
    for (const host of hosts) {
      const mac = host.o.mac;
      // a record of a recently deleted MAC is stale or still being deleted; if the device came back
      // and was checked since, this.exempt already has it
      if (!hostTool.isMacAddress(mac) || this.deletedRecently(mac) || this.checking.has(mac))
        continue;
      // an off-network device is not exempt; its next sighting on a quarantine-on network starts its check
      if (isOffNetwork(this.undecided.get(mac)))
        continue;
      this.exempt.add(mac);
    }
    const ops = [`create ${EXEMPT_MAC_SET} hash:mac`, `create ${EXEMPT_SET} list:set`];
    for (const mac of this.exempt)
      Array.prototype.push.apply(ops, exemptOps('add', mac));
    await this.writeExempt(this.exempt, ops);
    log.info(`Reconciled ${this.exempt.size} exempt devices`);
  }

  async onDeviceCreate(channel, type, mac, host) {
    mac = mac && mac.toUpperCase();
    if (!mac)
      return;
    if (this.checking.has(mac))
      return this.runCheck(mac, host, this.checking.get(mac));
    // a create after a delete is the device coming back (or a discovery create that outlived the
    // delete); either way its record is current again, so the reconcile may trust it from now on
    const deleted = this.deletedRecently(mac);
    this.recentlyDeleted.delete(mac);
    if (!fc.isFeatureOn(FEATURE_KEY) || this.exempt.has(mac) || isOffNetwork(this.undecided.get(mac)))
      return; // a repeated create of a device already exempt, or off-network, changes nothing
    // no NewDeviceFound for this MAC: the device coming back takes a fresh check, anything else
    // is a host restored through the host:create API, never evaluated for quarantine
    if (deleted)
      return this.runCheck(mac, host, this.newCheck(mac));
    // redis, not this.undecided: a Host created at start publishes its record before the reconcile
    // has read the hash
    const entry = await rclient.hgetAsync(UNDECIDED_KEY, mac);
    if (isOffNetwork(entry)) {
      this.undecided.set(mac, entry);
      return;
    }
    await this.markExempt(mac, undefined, entry);
  }

  // the markers are only pruned on the next delete, so the age is checked here
  deletedRecently(mac) {
    const ts = this.recentlyDeleted.get(mac);
    return ts !== undefined && Date.now() - ts < DELETED_TTL;
  }

  // DeviceHook can publish Device:Create more than once for one discovery; the check in this.checking runs once
  async runCheck(mac, host, check) {
    if (check.running)
      return;
    check.running = true;
    await this.checkAndExecutePolicy(mac, host, check);
  }

  async onDeviceDelete(channel, type, mac) {
    mac = mac && mac.toUpperCase();
    if (!mac)
      return;
    this.checking.delete(mac);
    const now = Date.now();
    this.recentlyDeleted.set(mac, now);
    for (const [m, ts] of this.recentlyDeleted) {
      if (now - ts > DELETED_TTL)
        this.recentlyDeleted.delete(m);
    }
    // the kernel entries are deleted whether or not this.exempt knows the device: after a start with
    // the feature off it is empty while the previous run's entries are still in the sets
    this.exempt.delete(mac);
    await this.clearUndecided(mac);
    await this.writeExempt([mac], exemptOps('del', mac));
    blockControl.scheduleRefreshConnmark();
  }

  // the extension hook for the newDeviceTag policy of the system and of each network
  async applyPolicy(host, ip, policy) {
    await this.applyConfig();
  }

  // the quarantine-on networks go into the network set, and when the quarantine groups change their
  // rules are rendered again, with or without the copies for devices that are not exempt
  // the system and the network policy hooks run under different locks and can overlap, so the
  // read, diff and write of one transition are serialized here
  applyConfig() {
    return this.lock.acquire(LOCK_CONFIG, () => this.applyConfigLocked());
  }

  async applyConfigLocked() {
    if (!this.started)
      return;
    const config = hostManager.getNewDeviceTagConfig();
    const previous = this.applied || { tagUids: new Set(), networks: {} };
    const sameUids = _.isEqual([...config.tagUids].sort(), [...previous.tagUids].sort());
    const sameNetworks = _.isEqual(Object.keys(config.networks).sort(), Object.keys(previous.networks).sort());
    if (sameUids && sameNetworks)
      return;
    this.applied = config;
    log.info(`Quarantine groups ${[...config.tagUids]}, networks ${Object.keys(config.networks)}`);
    await this.exemptOffNetwork(Object.keys(config.networks).filter(uuid => !(uuid in previous.networks)));
    for (const uuid of Object.keys(previous.networks)) {
      if (!(uuid in config.networks))
        await this.setNetwork(uuid, false);
    }
    let added = false;
    for (const uuid of Object.keys(config.networks)) {
      if (!(uuid in previous.networks)) {
        await this.setNetwork(uuid, true);
        added = true;
      }
    }
    // connections a device that is not exempt on a newly covered network already has ride the fast path
    if (added)
      blockControl.scheduleRefreshConnmark();
    if (sameUids)
      return;
    const changed = [...config.tagUids, ...previous.tagUids].filter(uid => config.tagUids.has(uid) !== previous.tagUids.has(uid));
    await this.renderRules(changed);
  }

  // renders the rules of these groups again, with or without the copies for devices that are not exempt
  async renderRules(uids) {
    // before the policy queue exists the start enforcement has not run yet, and it renders every rule
    // from the current config
    if (!pm2.queue)
      return;
    const changed = new Set(uids.map(String));
    const prefix = Constants.TAG_TYPE_MAP[Constants.TAG_TYPE_GROUP].ruleTagPrefix;
    const rules = await pm2.loadActivePoliciesAsync();
    // Known issue: a re-enforce removes the whole rule and adds it again, one rule after the other,
    // so each rule is off for a few seconds for the group's members and for devices that are not exempt, as
    // after a rule edit. Adding or removing only the copies, in one batch, would close that
    for (const rule of rules) {
      if (!_.isArray(rule.tag) || !rule.tag.some(t => changed.has(String(t).replace(prefix, ""))))
        continue;
      await pm2.enforceOnQueue({ action: 'reenforce', policy: rule, oldPolicy: rule }).catch((err) => {
        log.error(`Failed to re-enforce policy ${rule.pid}`, err.message);
      });
    }
  }

  // these networks are quarantine-on now. An off-network device stored one of them while it was
  // quarantine-off, so it was turned on under the device, at whatever time: that counts as its check,
  // exempt without quarantine and final. The sets must hold it before the network is in NETWORK_SET
  async exemptOffNetwork(uuids) {
    const macs = [];
    for (const [mac, entry] of this.undecided) {
      const [network, group] = entry.split(',');
      if (group || !network || !uuids.includes(network))
        continue;
      this.checking.delete(mac);
      this.undecided.delete(mac);
      this.exempt.add(mac);
      macs.push(mac);
    }
    for (const mac of macs) {
      await this.markExempt(mac).catch((err) => {
        log.error(`Failed to exempt ${mac}`, err.message);
      });
    }
  }

  async setNetwork(uuid, on) {
    const op = on ? Ipset.add : Ipset.del;
    // at a cold boot the profile's sets may not be created yet, and an add naming a missing set fails
    if (on)
      await NetworkProfile.ensureCreateEnforcementEnv(uuid);
    await op(NETWORK_SET, NetworkProfile.getNetIpsetName(uuid));
    await op(NETWORK_SET, NetworkProfile.getNetIpsetName(uuid, 6));
    await op(NETWORK_SET, NetworkProfile.getNetLinklocalIpsetName(uuid));
  }

  async globalOn() {
    await this.reconcile();
    this.started = true;
    this.applied = null;
    await this.applyConfig();
  }

  async globalOff() {
    // the config helper is empty while the feature is off, so this removes the networks and the copies
    await this.applyConfig();
    this.started = false;
  }

  // expires within 10 minutes of a rollback, so fwapc goes back to creating host:mac for an older box
  async setAssignedCap() {
    await rclient.setAsync(Constants.REDIS_KEY_NEW_DEVICE_ASSIGNED_CAP, "1", "EX", 600);
  }

  run() {
    const setCap = () => this.setAssignedCap().catch((err) => {
      log.error("Failed to set the new device assigned capability", err.message);
    });
    setCap();
    setInterval(setCap, 300 * 1000);

    // ensure new devices found before IPTABLES_READY will be checked as well
    sem.on('NewDeviceFound', this.enqueueEvent)

    extensionManager.registerExtension('newDeviceTag', this, { applyPolicy: this.applyPolicy });

    // the migration of the devices quarantined before the upgrade can finish after the reconcile
    // has read the hash
    sem.on('NewDeviceTag:UndecidedAdded', (event) => {
      for (const mac of Object.keys(event.entries)) {
        if (!this.undecided.has(mac))
          this.undecided.set(mac, event.entries[mac]);
      }
    })

    sem.once('IPTABLES_READY', () => {
      sem.removeListener('NewDeviceFound', this.enqueueEvent)
      sem.on('NewDeviceFound', (event) => {
        if (!fc.isFeatureOn(FEATURE_KEY)) return
        this.newCheck(event.host.mac.toUpperCase())
      })
      for (const event of this.queue) {
        if (fc.isFeatureOn(FEATURE_KEY))
          this.newCheck(event.host.mac.toUpperCase())
      }
      this.queue = []

      // Device:Create is the time that host info is written to redis; a check in this.checking for the MAC
      // says whether a NewDeviceFound preceded it
      this.messageBus.subscribe("DiscoveryEvent", "Device:Create", null, this.onDeviceCreate.bind(this))
      this.messageBus.subscribe("DiscoveryEvent", "Device:Delete", null, this.onDeviceDelete.bind(this))
      this.messageBus.subscribe(Host.getUpdateCh(), "", this.onHostUpdated.bind(this))
      // a network created while the system switch is on has no newDeviceTag policy of its own, so the
      // extension hook never fires for it; this event follows its enforcement sets being created
      sem.on(Message.MSG_OSI_NETWORK_PROFILE_INITIALIZED, () => {
        this.applyConfig().catch((err) => {
          log.error("Failed to apply quarantine config", err.message);
        });
      })

      this.hookFeature(FEATURE_KEY)
    })
  }

}

module.exports = NewDeviceTagSensor;
