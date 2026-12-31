/*    Copyright 2016-2021 Firewalla Inc.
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

const _ = require('lodash');
const { delay } = require('../util/util.js');
const { Address4 } = require('ip-address');
const { execFile } = require('child-process-promise');
const log = require('../net2/logger.js')(__filename);
const sem = require('../sensor/SensorEventManager.js').getInstance();
const Sensor = require('./Sensor.js').Sensor;
const Message = require('../net2/Message.js');
const extensionManager = require('./ExtensionManager.js')

const Constants = require('../net2/Constants.js');
const HostManager = require('../net2/HostManager.js');
const hostManager = new HostManager();
const HostTool = require('../net2/HostTool.js');
const Monitorable = require('../net2/Monitorable.js');
const hostTool = new HostTool();

const tagManager = require('../net2/TagManager');
const networkProfileManager = require('../net2/NetworkProfileManager.js');
const identityManager = require('../net2/IdentityManager.js');
const virtWanGroupManager = require('../net2/VirtWanGroupManager.js');
const Ipset = require('../net2/Ipset.js');

const AsyncLock = require('../vendor_lib/async-lock');
const lock = new AsyncLock();
const LOCK_INIT_STATE = "LOCK_INIT_STATE";
const LOCK_UPDATE_POOL = "LOCK_UPDATE_POOL";

const rclient = require('../util/redis_manager.js').getRedisClient();

const OSI_KEY = "osi:active";
const OSI_RULES_KEY = "osi:rules:active";
// updateOSIPool() rebuilds the pool into these and swaps them in with RENAME once the whole rebuild
// has succeeded, so a crash or an exception mid-rebuild never leaves a truncated pool behind
const OSI_KEY_TMP = "osi:active:tmp";
const OSI_RULES_KEY_TMP = "osi:rules:active:tmp";
const OSI_ADMIN_STOP_KEY = "osi:admin:stop";
const OSI_ADMIN_TIMEOUT = "osi:admin:timeout";

// peers with static IPs only, an OpenVPN client may come back with another IP after a reboot
const OSI_PEER_NAMESPACES = [Constants.NS_WG_PEER, Constants.NS_AMNEZIAWG_PEER];

const platform = require('../platform/PlatformLoader.js').getPlatform();

const PolicyManager2 = require('../alarm/PolicyManager2.js')
const pm2 = new PolicyManager2()

const LRU = require('lru-cache');
const tagCache = new LRU({ maxAge: 1000 * 60 }); // 1 min

class OSIPlugin extends Sensor {
  apiRun() {

    // register get/set handlers for fireapi
    extensionManager.onGet("osiStop", async (msg) => {
      return { state: await this.isAdminStop() }
    })

    extensionManager.onSet("osiStop", async (msg, data) => {
      try { await extensionManager._precedeRecord(msg.id, { origin: { state: await this.isAdminStop() } }) } catch (err) { };
      if (data.state === true) {
        await this.adminStopOn();
      } else {
        await this.adminStopOff();
      }
    })

    // register get/set handlers for fireapi
    extensionManager.onGet("osiTimeout", async (msg) => {
      return { timeout: await rclient.getAsync(OSI_ADMIN_TIMEOUT) };
    })

    extensionManager.onSet("osiTimeout", async (msg, data) => {
      const timeout = data.timeout == null ? 600 : data.timeout; // 10 mins
      // the value ends up in ipset restore input, ipset timeout range is 0-2147483, 0 means never expire
      if (!/^[1-9]\d{0,6}$/.test(String(timeout)) || Number(timeout) > 2147483)
        throw new Error("Invalid osi timeout");
      await rclient.setAsync(OSI_ADMIN_TIMEOUT, Number(timeout));
    })

  }

  run() {
    if (!platform.supportOSI()) {
      return;
    }

    log.info("Setting up OSI ...");

    const autoStopTime = this.config.autoStop || 30 * 60 * 1000;

    setTimeout(() => {
      this.stop().catch((err) => { });
    }, autoStopTime);

    this.vpnClientDone = false;
    this.rulesDone = false;
    this.inboundRulesDone = false;
    this.networkInitialized = false;
    this.enforcementApplied = false;
    this.queuesDrained = false;
    this.heldTargetsReady = false;

    this.knob1Lifted = false;
    this.knob2Lifted = false;

    this.appliedTags = {};
    this.tagsTrackingForMac = {};
    this.tagsTrackingForSubnet = {};
    this.heldMembers = {};

    sem.once(Message.MSG_OSI_NETWORK_PROFILE_INITIALIZED, async () => {
      // once this message is received, c_lan_set and monitored_net_set is fully populated, VPN client, PBR and intranet/internet rules can work properly
      await lock.acquire(LOCK_INIT_STATE, async () => {
        this.networkInitialized = true;
        await this.checkInitState();
      }).catch((err) => {
        log.error(`Failed to process ${Message.MSG_OSI_NETWORK_PROFILE_INITIALIZED}`, err.message);
      });
    });

    sem.once(Message.MSG_OSI_INBOUND_BLOCK_RULES_DONE, async () => {
      // once this message is received, all inbound block rules are enforced
      await lock.acquire(LOCK_INIT_STATE, async () => {
        this.inboundRulesDone = true;
        await this.checkInitState();
      }).catch((err) => {
        log.error(`Failed to process ${Message.MSG_OSI_NETWORK_PROFILE_INITIALIZED}`, err.message);
      });
    });

    sem.once(Message.MSG_OSI_GLOBAL_VPN_CLIENT_POLICY_DONE, async () => {
      // once this message is received, all VPN clients are started, kill switch on them can take effect properly
      await lock.acquire(LOCK_INIT_STATE, async () => {
        this.vpnClientDone = true;
        await this.checkInitState();
      }).catch((err) => {
        log.error(`Failed to process ${Message.MSG_OSI_GLOBAL_VPN_CLIENT_POLICY_DONE}`, err.message);
      });
    });

    sem.once(Message.MSG_OSI_RULES_DONE, async () => {
      // once this message is received, all internet/intranet/route rules are enforced
      await lock.acquire(LOCK_INIT_STATE, async () => {
        this.rulesDone = true;
        await this.checkInitState();
      }).catch((err) => {
        log.error(`Failed to process ${Message.MSG_OSI_RULES_DONE}`, err.message);
      });
    });

    sem.once('Policy:AllInitialized', async () => {
      // the messages above are sent when enforcement was submitted; ipset and iptables work
      // queued during startup is only applied when BlockControl.finishInitialization runs,
      // which is the line this event follows
      await lock.acquire(LOCK_INIT_STATE, async () => {
        this.enforcementApplied = true;
        await this.checkInitState();
      }).catch((err) => {
        log.error("Failed to process Policy:AllInitialized", err.message);
      });
    });

    sem.on('Control:StateChanged', async (event) => {
      // the event above only covers the first batch of rules. A target may be reported as verified while its
      // rule waits for a later one, the autonomous phase means that nothing is queued any more
      if (event.phase !== 'autonomous' || this.queuesDrained)
        return;
      this.queuesDrained = true;
      await this.waitForHeldTargets();
      await lock.acquire(LOCK_INIT_STATE, async () => {
        this.heldTargetsReady = true;
        await this.checkInitState();
      }).catch((err) => {
        log.error("Failed to process Control:StateChanged", err.message);
      });
    });

    sem.on(Message.MSG_OSI_TARGET_TAGS_APPLIED, async (event) => {
      switch (event.targetType) {
        case "Host": {
          const tags = (event.tags || []).map(String);
          if (_.isEmpty(tags)) {
            return;
          }

          log.info(`Tags ${tags.join(",")} applied to host ${event.uid}`);

          for (const tag of tags) {
            if (this.appliedTags[tag]) {
              log.info("Tag already applied, adding to osi_verified_mac_set", event.uid, tag);
              execFile("sudo", ["ipset", "add", "-!", "osi_verified_mac_set", event.uid]).catch((err) => { });
              return;
            }
          }

          // the group tag has not been applied yet, add to cache
          log.info("Adding host to tag tracking cache", event.uid, tags);
          for (const tag of tags) {
            this.tagsTrackingForMac[tag] = this.tagsTrackingForMac[tag] || [];
            this.tagsTrackingForMac[tag].push(event.uid);
          }

          break;
        }
        case "Tag": {
          // no tag of tag yet
          break;
        }
        case "NetworkProfile": {
          // no tag of network profile yet
          break;
        }
        case "AWGPeer": 
        case "WGPeer": {
          const tags = (event.tags || []).map(String);
          if (_.isEmpty(tags)) {
            return;
          }

          log.info(`Tags ${tags.join(",")} applied to peer ${event.uid}`);

          // tag and uid come from the policy request, never pass them through a shell
          const activeItems = await rclient.smembersAsync(OSI_KEY).catch((err) => {
            log.error("Failed to read OSI active set", err.message);
            return [];
          });
          const peerEntries = activeItems.map(item => this.parsePeerEntry(item)).filter(entry => entry && entry.uid === event.uid);
          const getPeerTagSubnets = (tag) => peerEntries.filter(entry => entry.tagId === tag).map(entry => entry.subnet);

          for (const tag of tags) {
            if (this.appliedTags[tag]) {
              log.info("Tag already applied, adding to osi_verified_subnet_set", event.uid, tag);
              for (const subnet of getPeerTagSubnets(tag)) {
                execFile("sudo", ["ipset", "add", "-!", "osi_verified_subnet_set", subnet]).catch((err) => { });
              }
              return;
            }
          }

          // the group tag has not been applied yet, add to cache
          for (const tag of tags) {
            const subnets = getPeerTagSubnets(tag);
            if (subnets.length) {
              this.tagsTrackingForSubnet[tag] = this.tagsTrackingForSubnet[tag] || [];
              for (const subnet of subnets) {
                log.info("Adding peer to tag tracking cache", event.uid, tag, subnet);
                this.tagsTrackingForSubnet[tag].push(subnet);
              }
            }
          }

          break;
        }
        default: {
          log.error("Unknown target type in MSG_OSI_TAGS_APPLIED event", event);
        }
      }
    })

    sem.on(Message.MSG_OSI_VERIFIED, async (event) => {
      try {
        switch (event.targetType) {
          case "Host": {
            log.info(`Marked mac ${event.uid} as verified`);
            const exists = await rclient.sismemberAsync(OSI_KEY, `mac,${event.uid}`);
            if (exists) {
              execFile("sudo", ["ipset", "add", "-!", "osi_verified_mac_set", event.uid]).catch((err) => { });
            }
            break;
          }
          case "Tag": {
            const tagId = event.uid;
            this.appliedTags[tagId] = true; // marked this tag as applied, so when macs/subnets are added to this tag, it can be marked as verified immediately
            log.info(`Marked tag ${tagId} as verified.`);

            // If the `tag` of these macs/subnets have been applied, then just add them to verified macs/subnets
            const macs = this.tagsTrackingForMac[tagId] || [];
            for (const mac of macs) {
              log.info(`Marked tag ${tagId} mac ${mac} as verified`);
              execFile("sudo", ["ipset", "add", "-!", "osi_verified_mac_set", mac]).catch((err) => { });
            }
            delete this.tagsTrackingForMac[tagId]; // no longer needed

            const subnets = this.tagsTrackingForSubnet[tagId] || [];
            for (const subnet of subnets) {
              log.info(`Marked tag ${tagId} subnet ${subnet} as verified`);
              execFile("sudo", ["ipset", "add", "-!", "osi_verified_subnet_set", subnet]).catch((err) => { });
            }
            delete this.tagsTrackingForSubnet[tagId]; // no longer needed

            break;
          }
          case "NetworkProfile": {
            const activeItems = await rclient.smembersAsync(OSI_KEY);
            for (const item of activeItems) {
              if (item.startsWith(`network,${event.uid},`)) {
                const subnet = item.replace(`network,${event.uid},`, "");
                log.info(`Marked network ${event.uid} subnet ${subnet} as verified`);
                execFile("sudo", ["ipset", "add", "-!", "osi_verified_subnet_set", subnet]).catch((err) => { });
              }
              if (item.startsWith(`network6,${event.uid},`)) {
                const subnet = item.replace(`network6,${event.uid},`, "");
                log.info(`Marked network ${event.uid} subnet ${subnet} as verified`);
                execFile("sudo", ["ipset", "add", "-!", "osi_verified_subnet6_set", subnet]).catch((err) => { });
              }
            }
            break;
          }
          case "AWGPeer": 
          case "WGPeer": {
            const activeItems = await rclient.smembersAsync(OSI_KEY);
            for (const item of activeItems) {
              const entry = this.parsePeerEntry(item);
              if (entry && !entry.tagId && entry.uid === event.uid) {
                const ip = entry.subnet;
                log.info(`Marked WireGuard ${event.uid} ip ${ip} as verified`);
                execFile("sudo", ["ipset", "add", "-!", "osi_verified_subnet_set", ip]).catch((err) => { });
                // execFile("sudo", ["ipset", "add", "-!", "osi_verified_subnet6_set", ip]).catch((err) => { });
              }
            }
            break;
          }
          default: {
            log.error("Unknown target type in MSG_OSI_VERIFIED event", event);
          }
        }
      } catch (err) {
        log.error("Got error on handling MSG_OSI_VERIFIED event", err);
      }
    });
  }

  // the rules of a peer match its ipset, which IdentityManager fills on its own schedule, and the rules of a group
  // match the set its members join when their own policy is applied. Both may come after the queues are drained,
  // until then the rules are in the kernel but don't match the target
  async waitForHeldTargets() {
    // process.uptime() and not Date.now(): the clock may be set during the startup
    const start = process.uptime();
    const memberWait = this.config.memberWait || 30; // seconds
    let logged = false;
    const isReady = async () => {
      try {
        // nothing to hold for once OSI is stopped, also when it is stopped during the wait
        if (await this.shouldStop())
          return true;
        if (!await this.areHeldPeersReady())
          return false;
        const missing = await this.getMembersNotJoined();
        // bounded, one device that fails to initialize must not keep every held target offline
        if (missing.length && process.uptime() - start >= memberWait) {
          log.warn(`${missing.length} group members have not joined their group in ${memberWait}s, not waiting for them`);
          return true;
        }
        return !missing.length;
      } catch (err) {
        if (!logged)
          log.error("Failed to check the held targets", err.message);
        return false;
      }
    };
    while (!await isReady()) {
      if (!logged)
        log.info("Rule queues are drained, waiting for the held peers and group members");
      logged = true;
      await delay(500);
    }
    if (logged)
      log.info(`Done waiting for the held peers and group members in ${(process.uptime() - start).toFixed(1)}s`);
  }

  // the members of groups with a held rule that are not in the set of the group yet. One that left the group since
  // the pool was built is done once its policy is applied. getTags() can't tell, it is empty until the policy is loaded
  async getMembersNotJoined() {
    const entries = (await rclient.smembersAsync(OSI_RULES_KEY)).map(item => this.parseMemberEntry(item)).filter(Boolean);
    return entries.filter(({ target, tagId }) => target && !target.init && !target.getAllAppliedTags().includes(tagId));
  }

  async areHeldPeersReady() {
    const uids = new Set();
    for (const item of [...await rclient.smembersAsync(OSI_KEY), ...await rclient.smembersAsync(OSI_RULES_KEY)]) {
      const entry = this.parsePeerEntry(item);
      if (entry)
        uids.add(entry.uid);
    }
    for (const uid of uids) {
      const identities = this.getIdentitiesByUid(uid);
      // not found is a deleted peer, unless the peers are not loaded yet
      if (!identities.length && !identityManager.isInitialized())
        return false;
      for (const identity of identities)
        if (!identity.isIPLoaded() || !await this.areAddressesInKernel(identity))
          return false;
    }
    return true;
  }

  // an address counts as loaded once it is handed to the ipset process, which may not have applied it yet
  async areAddressesInKernel(identity) {
    const setName = identity.constructor.getEnforcementIPsetName(identity.getUniqueId());
    for (const subnet of this.getIdentitySubnets(identity)) {
      const isMember = await execFile("sudo", ["ipset", "test", setName, subnet]).then(() => true, () => false);
      if (!isMember)
        return false;
    }
    return true;
  }

  async checkInitState() {
    if (!this.networkInitialized)
      return;
    // releasing a brake while the matching rules are still queued would hand the pool
    // unfiltered traffic, so nothing is lifted before enforcement reaches the kernel
    if (!this.enforcementApplied)
      return;
    if (this.inboundRulesDone) {
      log.info("Flushing osi_wan_inbound_set & osi_wan_inbound_set6");
      await execFile("sudo", ["ipset", "flush", "-!", "osi_wan_inbound_set"]).catch((err) => { });
      await execFile("sudo", ["ipset", "flush", "-!", "osi_wan_inbound_set6"]).catch((err) => { });
    }
    // inbound block rules are all in the first batch, the rules of the held targets may not be
    if (!this.heldTargetsReady)
      return;
    if (this.vpnClientDone) {
      if (!this.knob1Lifted) {
        log.info("Flushing osi_match_all_knob & osi_match_all_knob6");
        await execFile("sudo", ["ipset", "flush", "-!", "osi_match_all_knob"]).catch((err) => { });
        await execFile("sudo", ["ipset", "flush", "-!", "osi_match_all_knob6"]).catch((err) => { });
        this.knob1Lifted = true;
      }
      if (this.rulesDone) {
        if (!this.knob2Lifted) {
          this.releaseBrake().catch((err) => { });
          this.knob2Lifted = true;
        }
      }
    }
  }

  // release brake when rules and VPN client policies are applied
  async releaseBrake() {
    // rules (especially pbr rules) depends on vpn client policy, so only unblock when both vpn client & pbr are both applied in code
    log.info("Flushing osi_rules_match_all_knob & osi_rules_match_all_knob6");
    await execFile("sudo", ["ipset", "flush", "-!", "osi_rules_match_all_knob"]).catch((err) => { });
    await execFile("sudo", ["ipset", "flush", "-!", "osi_rules_match_all_knob6"]).catch((err) => { });

    sem.on(Message.MSG_OSI_UPDATE_NOW, (event) => {
      if (this.updateTask)
        clearTimeout(this.updateTask);
      this.updateTask = setTimeout(async () => {
        await this.updateOSIPool();
      }, 15 * 1000);
    });

    // before the first update, which replaces the entries the ipsets were loaded from
    await this.trackHeldMembers().catch((err) => {
      log.error("Failed to read the held group members", err.message);
    });

    // DO NOT UPDATE OSI Pool too soon, only after knob off is triggered
    this.updateOSIPool();

    const updateInterval = this.config.updateInterval || 5 * 60 * 1000;
    log.info("OSI update interval is", updateInterval, "ms");

    setInterval(() => {
      this.updateOSIPool();
    }, updateInterval);
  }

  // a target held only as a member of groups assigned to a VPN client. If it has left them since the pool was built,
  // nothing marks it as verified and it would stay offline until its ipset entry expires
  async trackHeldMembers() {
    const itemsByElement = _.groupBy(await rclient.smembersAsync(OSI_KEY), item => item.split(',').pop());
    this.heldMembers = _.pickBy(itemsByElement, items => items.every(item => this.parseMemberEntry(item)));
  }

  async releaseLeftMembers() {
    // the groups they are in now may be assigned to a VPN client too, wait for the rules of all groups
    if (!Object.values(tagManager.tags).every(tag => tag.init))
      return;
    for (const element of Object.keys(this.heldMembers)) {
      const entries = this.heldMembers[element].map(item => this.parseMemberEntry(item));
      // not loaded or its policy is not applied yet, checked again on the next update
      if (!entries.every(({ target }) => target && target.init))
        continue;
      delete this.heldMembers[element];
      // still a member, marked as verified along with its group
      if (entries.some(({ target, tagId }) => target.getAllAppliedTags().includes(tagId)))
        continue;
      const { setName } = entries[0];
      log.info(`${element} has left the groups it was held for, removing it from ${setName}`);
      await Ipset.del(setName, element);
    }
  }

  // disable this feature at all, no more osi
  async cleanup() {
    // await rclient.delAsync(OSI_KEY);
    // await rclient.delAsync(OSI_RULES_KEY);
    await execFile("sudo", ["ipset", "flush", "-!", "osi_mac_set"]).catch((err) => { });
    await execFile("sudo", ["ipset", "flush", "-!", "osi_subnet_set"]).catch((err) => { });
    await execFile("sudo", ["ipset", "flush", "-!", "osi_subnet6_set"]).catch((err) => { });
    await execFile("sudo", ["ipset", "flush", "-!", "osi_rules_mac_set"]).catch((err) => { });
    await execFile("sudo", ["ipset", "flush", "-!", "osi_rules_subnet_set"]).catch((err) => { });
    await execFile("sudo", ["ipset", "flush", "-!", "osi_rules_subnet6_set"]).catch((err) => { });
  }

  hasValidProfileId(x) {
    return x.policy &&
      x.policy.vpnClient &&
      x.policy.vpnClient.state &&
      Monitorable.isVPNClientProfileIdValid(x.policy.vpnClient.profileId);
  }

  async stop() {
    log.info("Stopping OSI...");
    this._stop = true;
    await this.cleanup();
    log.info("Stopped OSI");
  }

  async adminStopOn() {
    await rclient.setAsync(OSI_ADMIN_STOP_KEY, "1");
  }

  async adminStopOff() {
    await rclient.delAsync(OSI_ADMIN_STOP_KEY);
  }

  async isAdminStop() {
    // do not use feature knob to reduce dependancies
    const stopSign = await rclient.typeAsync(OSI_ADMIN_STOP_KEY);
    if (stopSign !== "none") {
      return true;
    }

    return false;
  }

  async shouldStop() {
    if (this._stop) {
      return true;
    }

    return this.isAdminStop();
  }

  async processNetwork(network, key) {
    // network,4556474a-e7be-43af-bcf1-c61fe9731a47,192.168.20.0/24
    for (const v4 of network.o.ipv4Subnets) {
      await rclient.saddAsync(key, `network,${network.getUniqueId()},${v4}`);
    }
    for (const v6 of network.o.ipv6Subnets) {
      await rclient.saddAsync(key, `network6,${network.getUniqueId()},${v6}`);
    }
  }

  // identity only supports ipv4 at this moment. A single address that the ipv4 hash:net set can't take,
  // ipv6 or /0, makes ipset restore drop the whole batch at boot
  getIdentitySubnets(identity) {
    return identity.getIPs().filter(ip => {
      const addr = new Address4(ip);
      return addr.isValid() && addr.subnetMask > 0;
    });
  }

  // the peer entries written by processIdentity() and processTagId(), null for any other entry
  parsePeerEntry(item) {
    const fields = item.split(',');
    if (fields[0] === "identity")
      return { uid: fields[1], subnet: fields[2] };
    if (fields[0] === "identityTag")
      return { tagId: fields[1], uid: fields[2], subnet: fields[3] };
    return null;
  }

  // the group entries written by processTagId() with the device or peer they name, null for any other entry.
  // no target if it is not loaded, i.e. deleted or inactive for long
  parseMemberEntry(item) {
    const [type, tagId, mac] = item.split(',');
    if (type === "tag")
      return { tagId, target: hostManager.getHostFastByMAC(mac), setName: "osi_mac_set" };
    const peer = this.parsePeerEntry(item);
    if (peer && peer.tagId)
      return { tagId, target: this.getIdentitiesByUid(peer.uid)[0], setName: "osi_subnet_set" };
    return null;
  }

  getIdentitiesByUid(uid) {
    return Object.values(identityManager.getAllIdentities()).map(ids => ids[uid]).filter(Boolean);
  }

  async processIdentity(identity, key) {
    // identity,I1kq9nSVIMnIwZmtNV17TQshU5+O4JkrrKKy/fl9I00=,10.11.12.13/32
    for (const ip of this.getIdentitySubnets(identity)) {
      await rclient.saddAsync(key, `identity,${identity.getUniqueId()},${ip}`);
    }
  }

  async processTagId(tagId, key) {
    const cacheKey = `${tagId},${key}`;
    const hit = tagCache.get(cacheKey);
    if (hit) {
      return; // just process once per session
    }

    for (const host of hostManager.getHostsFast()) {
      const tags = [];
      for (const type of Object.keys(Constants.TAG_TYPE_MAP)) {
        const uids = await host.getTags(type) || [];
        tags.push(...uids);
      }
      if (tags.includes(tagId)) {
        // tag,1,20:6D:31:00:00:01
        await rclient.saddAsync(key, `tag,${tagId},${host.o.mac}`);
      }
    }

    for (const identities of Object.values(identityManager.getAllIdentities())) {
      for (const identity of Object.values(identities)) {
        const tags = [];
        for (const type of Object.keys(Constants.TAG_TYPE_MAP)) {
          const uids = await identity.getTags(type) || [];
          tags.push(...uids);
        }
        if (tags.includes(tagId)) {
          for (const ip of this.getIdentitySubnets(identity)) {
            // identityTag,1,I1kq9nSVIMnIwZmtNV17TQshU5+O4JkrrKKy/fl9I00=,10.11.12.13/32
            await rclient.saddAsync(key, `identityTag,${tagId},${identity.getUniqueId()},${ip}`);
          }
        }
      }
    }

    tagCache.set(cacheKey, 1);
  }

  async processRule(policy, key) {
    // legacy device level internet access rule uses target to specify MAC address
    if (!_.isEmpty(policy.scope) || (policy.type === "mac" && policy.target &&hostTool.isMacAddress(policy.target))) {
      const macs = (policy.type === "mac" && policy.target && hostTool.isMacAddress(policy.target)) ? [policy.target] : policy.scope;
      await rclient.saddAsync(key, macs.map((x) => `mac,${x}`));
    } else if (!_.isEmpty(policy.tag)) {
      for (const tag of policy.tag) {
        // tag
        if (tag.startsWith("tag:")) {
          const tagId = tag.replace("tag:", "");
          await this.processTagId(tagId, key);
          // network
        } else if (tag.startsWith("intf:")) {
          const networkId = tag.replace("intf:", "");
          for (const network of Object.values(networkProfileManager.networkProfiles)) {
            if (network.getUniqueId() === networkId) {
              await this.processNetwork(network, key);
            }
          }
        }
      }
      // identity
    } else if (!_.isEmpty(policy.guids)) {
      for (const guid of policy.guids) {
        const identity = identityManager.getIdentityByGUID(guid);
        // the peer may have been deleted while its rule is still there
        if (identity && OSI_PEER_NAMESPACES.includes(identity.constructor.getNamespace())) {
          await this.processIdentity(identity, key);
        }
      }
    } else { // all devices, add all networks in
      for (const network of Object.values(networkProfileManager.networkProfiles)) {
        if (network.isMonitoring()) {
          await this.processNetwork(network, key);
        }
      }
    }
  }

  // RENAME is atomic, but it errors when the source key does not exist. That is the legitimate
  // "nothing qualifies for OSI" case, and there the live key has to be cleared instead.
  async swapInPool(tmpKey, key) {
    if (await rclient.existsAsync(tmpKey))
      await rclient.renameAsync(tmpKey, key);
    else
      await rclient.unlinkAsync(key);
  }

  // Both the periodic timer and the MSG_OSI_UPDATE_NOW debounce in releaseBrake() call this, and a
  // rebuild is a long chain of awaits over shared temp keys and a shared tagCache. Two overlapping
  // runs would unlink each other's temp keys mid-flight, which can publish a truncated pool, skip a
  // tag the other already cached, or leave a live key deleted when the swap finds its temp key
  // gone. Serialize them so "a single update session" actually means one.
  async updateOSIPool() {
    return lock.acquire(LOCK_UPDATE_POOL, async () => {
      await this._updateOSIPool();
      await this.releaseLeftMembers();
    });
  }

  async _updateOSIPool() {

    if (await this.isAdminStop()) {
      log.info("OSI is admin stopped");
      await this.cleanup();
      return;
    }

    const begin = Date.now() / 1;

    try {
      const policy = hostManager.getPolicyFast();

      // strict (kill switch) clients, for the vpnClient policy paths below. A device/group/network
      // assigned to a VPN client only gets a kill switch under strictVPN: VPNClient._prepareRoutes()
      // pre-populates the device route ipset before the link is up only in that case.
      const profileIds = policy.vpnClient ? await hostManager.getAllActiveStrictVPNClients(policy.vpnClient) : [];
      // enabled clients, for the route rule path below, which does not follow strictVPN
      const activeProfileIds = policy.vpnClient ? hostManager.getAllActiveVPNClients(policy.vpnClient) : [];

      const rules = await pm2.getHighImpactfulRules();

      // Build into the temp keys and swap them in at the end. The live pool is what the next boot's
      // prepare_osi reads to arm the OSI ipsets before any rule is enforced, so rebuilding it in
      // place would leave devices unprotected for a whole boot if the box went down, or a step here
      // threw, halfway through.
      await rclient.unlinkAsync([OSI_RULES_KEY_TMP, OSI_KEY_TMP]);

      const VWG_PREFIX_LEN = Constants.ACL_VIRT_WAN_GROUP_PREFIX.length;
      for (const rule of rules) {
        // getHighImpactfulRules() only returns route rules that passed isRouteRuleToVPN(), so these
        // all have routeType=hard, and a hard PBR rule always blocks when the tunnel is down: both
        // the PBR hard ipset and the unreachable default route in the VPN routing table are
        // populated independently of strictVPN (VPNClient._prepareRoutes, VirtWanGroup.refreshRT).
        // So kill-switch coverage here does NOT follow strictVPN. Skip only a rule whose VPN is not
        // enabled at all -- nothing marks its traffic then, so there is no kill switch to bridge and
        // OSI would just block traffic that is going to flow anyway.
        if (rule.action === 'route') {
          if (rule.wanUUID.startsWith(Constants.ACL_VIRT_WAN_GROUP_PREFIX)) {
            const vwgProfileIds = virtWanGroupManager.getAllEnabledVPNClients(rule.wanUUID.substring(VWG_PREFIX_LEN));
            if (_.isEmpty(vwgProfileIds)) {
              continue;
            }
          } else if (rule.wanUUID.startsWith(Constants.ACL_VPN_CLIENT_WAN_PREFIX)) {
            const profileId = rule.wanUUID.replace(Constants.ACL_VPN_CLIENT_WAN_PREFIX, "");
            if (!activeProfileIds.includes(profileId)) {
              continue;
            }
          }
        }

        await this.processRule(rule, OSI_RULES_KEY_TMP);
      }

      // GROUP
      const tagJson = await tagManager.toJson();
      for (const tag of Object.values(tagJson)) {
        if (this.hasValidProfileId(tag)) {
          const hostProfileId = tag.policy.vpnClient.profileId;
          if (hostProfileId.startsWith(Constants.ACL_VIRT_WAN_GROUP_PREFIX)) {
            const vwgProfileIds = await virtWanGroupManager.getAllEnabledStrictVPNClients(hostProfileId.substring(VWG_PREFIX_LEN));
            if (vwgProfileIds && vwgProfileIds.length > 0) {
              await this.processTagId(tag.uid, OSI_KEY_TMP);
            }
          } else {
            if (profileIds.includes(hostProfileId)) {
              await this.processTagId(tag.uid, OSI_KEY_TMP);
            }
          }
        }
      }

      // HOST
      for (const host of hostManager.getHostsFast()) {
        if (this.hasValidProfileId(host)) {
          const hostProfileId = host.policy.vpnClient.profileId;
          if (hostProfileId.startsWith(Constants.ACL_VIRT_WAN_GROUP_PREFIX)) {
            const vwgProfileIds = await virtWanGroupManager.getAllEnabledStrictVPNClients(hostProfileId.substring(VWG_PREFIX_LEN));
            if (vwgProfileIds && vwgProfileIds.length > 0) {
              await rclient.saddAsync(OSI_KEY_TMP, `mac,${host.o.mac}`);
            }
          } else {
            if (profileIds.includes(hostProfileId)) {
              // mac,20:6D:31:00:00:01
              await rclient.saddAsync(OSI_KEY_TMP, `mac,${host.o.mac}`);
            }
          }
        }
      }

      // NETWORK
      for (const network of Object.values(networkProfileManager.networkProfiles)) {
        if (this.hasValidProfileId(network)) {
          const networkVPNProfileId = network.policy.vpnClient.profileId;
          if (networkVPNProfileId.startsWith(Constants.ACL_VIRT_WAN_GROUP_PREFIX)) {
            const vwgProfileIds = await virtWanGroupManager.getAllEnabledStrictVPNClients(networkVPNProfileId.substring(VWG_PREFIX_LEN));
            if (vwgProfileIds && vwgProfileIds.length > 0) {
              await this.processNetwork(network, OSI_KEY_TMP);
            }
          } else {
            if (profileIds.includes(networkVPNProfileId)) {
              await this.processNetwork(network, OSI_KEY_TMP);
            }
          }
        }
      }

      // Identity: WireGuard, VPN
      for (const identities of Object.values(identityManager.getAllIdentities())) {
        for (const identity of Object.values(identities)) {
          if (this.hasValidProfileId(identity)) {
            const profileId = identity.policy.vpnClient.profileId;
            if (profileId.startsWith(Constants.ACL_VIRT_WAN_GROUP_PREFIX)) {
              const vwgProfileIds = await virtWanGroupManager.getAllEnabledStrictVPNClients(profileId.substring(VWG_PREFIX_LEN));
              if (vwgProfileIds && vwgProfileIds.length > 0) {
                await this.processIdentity(identity, OSI_KEY_TMP);
              }
            } else {
              if (profileIds.includes(profileId)) {
                await this.processIdentity(identity, OSI_KEY_TMP);
              }
            }
          }
        }
      }

      // only reached when every step above succeeded, so the live pool is replaced in one shot
      await this.swapInPool(OSI_KEY_TMP, OSI_KEY);
      await this.swapInPool(OSI_RULES_KEY_TMP, OSI_RULES_KEY);
    } catch (err) {
      log.error("Got error when updating OSI pool, keeping the previous pool", err);
      await rclient.unlinkAsync([OSI_RULES_KEY_TMP, OSI_KEY_TMP]).catch((err) => { });
    }

    tagCache.reset(); // clear cache, so that cache is only valid within a single update session

    const end = Date.now() / 1;
    log.info(`OSI pool updated in ${end - begin} ms`);
  }

}

module.exports = OSIPlugin;
