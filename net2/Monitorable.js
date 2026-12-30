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
const f = require('./Firewalla.js');
const sysManager = require('./SysManager.js');
const MessageBus = require('./MessageBus.js');
const messageBus = new MessageBus('info')
const AsyncLock = require('../vendor_lib/async-lock');
const lock = new AsyncLock();

const util = require('util')
const _ = require('lodash');
const ActionOpData = require('../lib/ActionOpData.js');
const Constants = require('./Constants.js');
const uuid = require('uuid');
const POLICY_KEYS_SYNC_TO_MSP = ["tags", "userTags"];
const fc = require('./config.js');
const iptc = require('../control/IptablesControl.js');
const routing = require('../extension/routing/routing.js');
const VPNClient = require('../extension/vpnclient/VPNClient.js');
const VirtWanGroup = require('./VirtWanGroup.js');
const Dnsmasq = require('../extension/dnsmasq/dnsmasq.js');
const dnsmasq = new Dnsmasq();
const { fileRemove } = require('../util/util.js');

const POLICY_KEYS_DEBUG_LOG = {dap: 1}

// TODO: extract common methods like _dnsmasq() from Host, Identity, NetworkProfile, Tag
class Monitorable {

  static metaFieldsJson = []
  static metaFieldsNumber = []

  static instances = {};  // this instances cache can ensure that Host object for each mac will be created only once.
                          // it is necessary because each object will subscribe Host:PolicyChanged message.
                          // this can guarantee the event handler function is run on the correct and unique object.

  static getInstance(guid) { return this.instances[guid] }

  // TODO: mitigate confusion between this.x and this.o.x across devided classes
  static parse(obj) {
    for (const key in obj) {
      if (this.metaFieldsJson.includes(key)) {
        try {
          // sometimes a field got encoded multiple times, this is a safe guard for that situation
          while (_.isString(obj[key])) {
            const o = JSON.parse(obj[key]);
            if (o === obj[key])
              break;
            obj[key] = o;
          }
        } catch (err) {
          log.error('Parsing', key, obj[key])
        }
      } else if (this.metaFieldsNumber.includes(key)) {
        obj[key] = Number(obj[key])
      } else if (obj[key] === "null")
        obj[key] = null;
      else if (obj[key] === '"null"')
        obj[key] = 'null'
      else if (obj[key] === 'undefined')
        continue
      else if (obj[key] === '"undefined"')
        obj[key] = 'undefined'
    }
    return obj
  }

  // check if all Monitorables are initialized
  static startInitLogger() {
    const allInitialized = Object.values(this.instances).every(instance => instance && instance.init === true);

    if (!allInitialized) {
      setTimeout(() => this.startInitLogger(), 1000);
    } else {
      const secs = (Date.now() / 1000 - sysManager.startTS).toFixed(2);
      log.info(`====== All Monitorables initialized in ${secs} seconds ======`);
    }
  }

  constructor(o) {
    this.o = o
    this.policy = {};
    this.init = false

    if (!this.getUniqueId()) {
      log.warn('cannot new monitorable (no uniqId)', this.o);
      throw new Error('No UID provided')
    }

    // keep in mind that all Monitorables share the same pub/sub client
    messageBus.subscribeOnce(this.constructor.getPolicyChangeCh(), this.getGUID(), this.onPolicyChange.bind(this))

    this.loadPolicyAsync()
  }

  async destroy() {
    messageBus.unsubscribe(this.constructor.getPolicyChangeCh(), this.getGUID())
    if (this.applyPolicyTask)
      clearTimeout(this.applyPolicyTask);
    delete this.constructor.instances[this.getGUID()]
  }

  static getPolicyChangeCh() {
    return this.getClassName() + ':PolicyChanged'
  }

  async onPolicyChange(channel, id, name, obj) {
    this.policy[name] = obj[name]
    if (POLICY_KEYS_DEBUG_LOG[name]) {
      log.debug(channel, id, obj);
    } else {
      log.info(channel, id, obj);
    }
    if (f.isMain()) {
      await sysManager.waitTillIptablesReady()
      this.scheduleApplyPolicy()
    }
    // sync policy change to msp for specific keys, e.g., group/user related changes
    if (f.isApi() && POLICY_KEYS_SYNC_TO_MSP.includes(name) && obj.syncToMsp) {
      const sl = require('../sensor/APISensorLoader.js');
      const gs = sl.getSensor('GuardianSensor');
      const value = {};
      value[name] = obj[name];
      const msg = {
        mtype: "set",
        id: uuid.v4(),
        data: {
          value,
          item: "policy"
        },
        type: "jsonmsg",
        target: id,
        syncToMsp: true,
        ts: Date.now() / 1000
      };
      if (gs && fc.isFeatureOn(Constants.FEATURE_MSP_SYNC_OPS)) {
        await gs.enqueueOpToMsp(msg).catch((err) => {
          log.error("Failed to enqueue op to msp", ActionOpData.errText(err));
        });
      }
    }
  }

  static getUpdateCh() {
    return this.getClassName() + ':Updated'
  }

  async onUpdate() {}

  static getDeleteCh() {
    return this.getClassName() + ':Delete'
  }

  async onDelete() {}

  async update(raw, partial = false) {
    Object.keys(raw).forEach(key => {
      if (raw[key] === undefined)
        delete raw[key];
    })

    if (partial)
      Object.assign(this.o, raw)
    else
      this.o = raw;

    return Object.keys(raw)
  }

  toJson() {
    const policy = Object.assign({}, this.policy); // a copy of this.policy
    for (const type of Object.keys(Constants.TAG_TYPE_MAP)) {
      const config = Constants.TAG_TYPE_MAP[type];
      const policyKey = config.policyKey;
      const tags = policy[policyKey];
      const validTags = [];
      if (_.isArray(tags)) {
        const TagManager = require('./TagManager.js');
        for (const uid of tags) {
          const tag = TagManager.getTagByUid(uid);
          if (tag)
            validTags.push(uid);
        }
      }
      if (validTags.length) policy[policyKey] = validTags
    }
    return JSON.parse(JSON.stringify(Object.assign({}, this.o, {policy})))
  }

  getUniqueId() { throw new Error('Not Implemented') }

  getGUID() { return this.getUniqueId() }

  getMetaKey() { throw new Error('Not Implemented') }

  getNeighborKey(local = false) {
    return (local ? "neigh:local:" : "neighbor:") + this.getGUID();
  }

  static getClassName() { return this.name }

  getReadableName() {
    return this.getGUID()
  }

  redisfy() {
    const obj = JSON.parse(JSON.stringify(this.o))
    for (const f in obj) {
      // some fields in this.o may be set as string and converted to object/array later
      // in constructor() or update(), need to double-check in case this function is
      // called after the field is set and before it is converted to object/array
      if (this.constructor.metaFieldsJson.includes(f) && !_.isString(this.o[f])
        || obj[f] === null || obj[f] === 'null'
        || obj[f] === undefined || obj[f] == 'undefined'
      )
        obj[f] = JSON.stringify(obj[f])
    }
    return obj
  }

  async save(fields) {
    let obj = this.redisfy();

    if (fields) {
      // it works if fields represents a single key as string
      obj = _.pick(obj, fields)
    }

    log.debug('Saving', this.getMetaKey(), obj)
    if (Object.keys(obj).length)
      await rclient.hmsetAsync(this.getMetaKey(), obj)
  }

  _getPolicyKey() { throw new Error('Not Implemented') }

  async saveSinglePolicy(name, policy) {
    this.policy[name] = policy
    const key = this._getPolicyKey()
    if (policy === undefined)
      await rclient.hdelAsync(key, name)
    else
      await rclient.hmsetAsync(key, name, JSON.stringify(policy))
  }

  setPolicy(name, data, callback = ()=>{}) {
    return util.callbackify(this.setPolicyAsync).bind(this)(name, data, callback)
  }

  async setPolicyAsync(name, data, syncToMsp = false) {
    // policy should be in sync once object is initialized
    if (!this.policy) await this.loadPolicyAsync();

    if (JSON.stringify(this.policy[name]) == JSON.stringify(data)) {
      log.debug(`${this.constructor.name}:setPolicy:Nochange`, this.getGUID(), name, data);
      return;
    }
    await this.saveSinglePolicy(name, data)

    const obj = {};
    obj[name] = data;
    if (syncToMsp)
      obj.syncToMsp = true;

    messageBus.publish(this.constructor.getPolicyChangeCh(), this.getGUID(), name, obj)
    return obj
  }

  // the value that undoes a key applied before and removed from the policy since, undefined when none does.
  // applied is the value applied last
  static removedPolicy(key, applied) {
    return this.defaultPolicy()[key];
  }

  // the value to apply for a key the policy holds, given the value applied last: value itself unless applying
  // it alone would leave part of the last one in effect
  static reconciledPolicy(key, value, applied) {
    return value;
  }

  static defaultPolicy() {
    return {
      tags: [],
      userTags: [],
      deviceTags: [],
      vpnClient: { state: false },
      acl: true,
      dnsmasq: { dnsCaching: true },
      device_service_scan: false,
      weak_password_scan: { state: false },
      adblock: false,
      safeSearch: { state: false },
      family: false,
      unbound: { state: false },
      doh: { state: false },
      isolation: { external: false, internal: false },
      extraTimeLimit: { mode: 'off', autoApproveLimit: 0 },
      monitor: true,
      qos: { state: true }, // qos false leaves the target out of QoS, HostManager overrides it
      ssidTags: [],
      qosTimer: {}, // {} clears a pending timer
      aclTimer: {},
      network_monitor: { state: false }, // a missing state means on
      newDeviceTag: { state: false },
    }
  }

  // this is not covering all policies, add/extend as necessary
  async resetPolicy(name) {
    await this.loadPolicyAsync();
    const defaultPolicy = this.constructor.defaultPolicy()

    if (name) {
      if (name in defaultPolicy)
        await this.setPolicyAsync(name, defaultPolicy[name])
    } else {
      for (name in defaultPolicy)
        await this.setPolicyAsync(name, defaultPolicy[name])
    }
  }

  // tagsByType: { [tag type]: [uid] }, a type left out keeps what is applied for it. joins the listed tags and
  // leaves the ones no longer listed by any type: the membership sets are keyed by uid alone, so a uid moved
  // between types (a group retyped as a user) stays joined. the target class supplies how it joins and leaves a
  // tag (_tagMembership, _joinTag, _leaveTag), and what follows a type or the whole update
  // tag membership and the addresses in a tag's ipsets change under one lock per target: an address move that
  // read the joined tags before a leave would otherwise add the new address to the tag the leave just left
  async withTagMembershipLock(fn) {
    return lock.acquire(`TAG_MEMBERSHIP_${this.getGUID()}`, fn);
  }

  async tags(tagsByType) {
    return this.withTagMembershipLock(() => this._applyTags(tagsByType));
  }

  async _applyTags(tagsByType) {
    const TagManager = require('./TagManager.js');
    const Tag = require('./Tag.js');
    const keyOf = type => _.get(Constants.TAG_TYPE_MAP, [type, "policyKey"]);
    // an unknown type or a value that is not a list is left out, the other types still apply
    const given = Object.keys(tagsByType || {}).filter(type => {
      if (!keyOf(type))
        log.error(`Unknown tag type ${type}, ignore tags`, tagsByType[type]);
      else if (tagsByType[type] && !_.isArray(tagsByType[type])) // a falsy value clears the type, as it always did
        log.error(`Invalid ${keyOf(type)} of ${this.getGUID()}, ignore it`, tagsByType[type]);
      else
        return true;
      return false;
    });
    if (given.length === 0)
      return;
    const applied = {};
    const desired = {};
    for (const type of Object.keys(Constants.TAG_TYPE_MAP)) {
      applied[type] = (this[`_${keyOf(type)}`] || []).map(String);
      desired[type] = given.includes(type) ? (tagsByType[type] || []).map(String) : applied[type];
    }
    const ctx = await this._tagMembership();
    if (!ctx)
      return;
    const held = new Set(_.flatten(Object.values(desired)));
    // each type on its own, here and below, so a failure in one leaves the others applied, as when each was a
    // call of its own
    for (const type of given) try {
      // remove old tags that are not in updated tags
      for (const removedTag of applied[type].filter(uid => !desired[type].includes(uid))) {
        if (held.has(removedTag)) {
          log.info(`Tag ${removedTag} is no longer a ${type} of ${this.getGUID()}, it stays joined as another type`);
        } else if (await TagManager.tagUidExists(removedTag, type)) {
          await Tag.ensureCreateEnforcementEnv(removedTag);
          await this._leaveTag(removedTag, ctx);
        } else {
          log.warn(`Tag ${removedTag} not found`);
        }
        this._tagMembershipChanged(removedTag, type);
      }
    } catch (err) {
      log.error(`Failed to leave the ${keyOf(type)} no longer listed by ${this.getGUID()}`, err);
    }
    for (const type of given) try {
      // filter updated tags in case some tag is already deleted from system
      const updatedTags = [];
      for (const uid of desired[type]) {
        if (await TagManager.tagUidExists(uid, type)) {
          await Tag.ensureCreateEnforcementEnv(uid);
          await this._joinTag(uid, ctx);
          updatedTags.push(uid);
          this._tagMembershipChanged(uid, type);
        } else {
          log.warn(`Tag ${uid} not found`);
        }
      }
      await this._tagsOfTypeApplied(keyOf(type), updatedTags);
      this[`_${keyOf(type)}`] = updatedTags;
      // recorded here as given, as execute() records it, so a call from outside execute (NewDeviceTagSensor) is
      // in oper too and a later removal or clear of the key is not skipped as already applied
      this.oper = this.oper || {};
      this.oper[keyOf(type)] = tagsByType[type];
      await this.setPolicyAsync(keyOf(type), updatedTags); // keep tags in policy data up-to-date
    } catch (err) {
      log.error(`Failed to apply ${keyOf(type)} of ${this.getGUID()}`, err);
    }
    this._tagsApplied();
  }

  // what joining and leaving a tag needs, null if this target cannot be a member now
  async _tagMembership() { return null; }
  async _joinTag(uid, ctx) {}
  async _leaveTag(uid, ctx) {}
  _tagMembershipChanged(uid, type) {}
  async _tagsOfTypeApplied(policyKey, uids) {}
  _tagsApplied() {
    dnsmasq.scheduleRestartDNSService();
  }

  async loadPolicyAsync() {
    const key = this._getPolicyKey();
    const policyData = await rclient.hgetallAsync(key);
    if (policyData) {
      for (let k in policyData) try {
        policyData[k] = JSON.parse(policyData[k]);
      } catch (err) {
        log.error(`Failed to parse policy ${this.getGUID()} ${k}`)
      }
    }
    this.policy = policyData || {}
    return this.policy;
  }

  async getPolicyAsync(policyName) {
    const policyData = await rclient.hgetAsync(this._getPolicyKey(), policyName);
    try {
      this.policy[policyName] = JSON.parse(policyData);
    } catch (err) {
      log.error(`failed to parse policy ${this.getGUID()} ${policyName}`);
    }
    return this.policy[policyName];
  }

  async hasPolicyAsync(policyName) {
    return await rclient.hexistsAsync(this._getPolicyKey(), policyName) == "1";
  }

  loadPolicy(callback) {
    return util.callbackify(this.loadPolicyAsync).bind(this)(callback || function(){})
  }

  // set a minimal interval for policy enforcement
  scheduleApplyPolicy() {
    if (this.applyPolicyTask)
      clearTimeout(this.applyPolicyTask);
    this.applyPolicyTask = setTimeout(() => {
      this.applyPolicy();
    }, 3000);
  }

  async applyPolicy() {
    await lock.acquire(`LOCK_APPLY_POLICY_${this.getGUID()}`, async () => {
      if (sysManager.isMyMac(this.getUniqueId())) {
        log.warn(`Skip applying policy on self MAC address`, this.getUniqueId());
        this.init = true
        return;
      }
      for (const intf of sysManager.getWanInterfaces()) {
        const gwMAC = await sysManager.myGatewayMac(intf.name);
        if (gwMAC && gwMAC === this.getUniqueId()) {
          log.warn(`Skip applying policy on WAN gateway MAC address`, this.getUniqueId());
          this.init = true
          return;
        }
      }
      log.verbose(`Applying policy for ${this.constructor.getClassName()} ${this.getUniqueId()}`)
      // policies should be in sync with messageBus, still read here to make sure everything is in sync
      await this.loadPolicyAsync();
      const policy = JSON.parse(JSON.stringify(this.policy));
      const pm = require('./PolicyManager.js');
      await pm.execute(this, this.getUniqueId(), policy, { full: true });
      this.init = true
    }).catch((err) => {
      log.error('Failed to apply policy', this.getGUID(), this.policy, err);
    });
  }

  // policy.profile:
  // nothing needs to be done here.
  // policy gets reloaded each time FlowMonitor.run() is called

  async ipAllocation(policy) { }

  async _dnsmasq(policy) { }

  // ---- vpnClient policy ----
  // Subclasses provide the small variable parts via the hooks below.
  // If a subclass doesn't implement `getVPNClientRules`, the shared
  // `vpnClient()` method is a no-op for that subclass.

  // Return an array of Iptables Rule objects for the given address family
  // (af = 4 or 6). Most subclasses can ignore `af` — only those whose match
  // ipset name varies by family (e.g. NetworkProfile's `c_net_<uuid>_set` vs
  // `..._set6`) need to thread it through. Subclasses do NOT call `.fam(...)`
  // themselves; `_buildVPNClientRules` calls this once per family and stamps
  // `.fam(6)` on the v6 rules, then synthesizes "clear" variants by replacing
  // the jump target with `MARK --set-xmark 0x0000/${routing.MASK_VC}`.
  getVPNClientRules(profileId, af = 4) { return [] }

  _buildVPNClientRules(profileId) {
    const v4Rules = this.getVPNClientRules(profileId, 4);
    const v6Rules = this.getVPNClientRules(profileId, 6).map(r => r.fam(6));
    const rules = [...v4Rules, ...v6Rules];
    const rulesClear = rules.map(r => r.clone().jmp(`MARK --set-xmark 0x0000/${routing.MASK_VC}`));
    return { rules, rulesClear };
  }


  static getDnsmasqConfigDirectory() {
    return dnsmasq.getConfigDirectory()
  }

  getDnsmasqConfigFilenamePrefix() {
    return `${this.constructor.getClassName().toLowerCase()}_${this.getUniqueId()}`;
  }

  getVPNClientTagPath() {
    return `${this.constructor.getDnsmasqConfigDirectory()}/${this.getDnsmasqConfigFilenamePrefix()}_vc.conf`;
  }

  getVPNClientTagTagPath(profileId) {
    const dir = profileId.startsWith("VWG:")
      ? VirtWanGroup.getDNSRouteConfDir(profileId.substring(4), "hard")
      : VPNClient.getDNSRouteConfDir(profileId, "hard");
    return `${dir}/${this.getDnsmasqConfigFilenamePrefix()}_vc.conf`;
  }

  // local dnsmasq entry that binds this entity to its `vc` tag
  // e.g. `mac-address-tag=%<mac>$vc_<mac>` or `group-tag=@<uid>$vc_tag_<uid>`
  getVPNClientTagEntry() { throw new Error('Not Implemented') }

  // the dnsmasq tag referenced by the local entry above (e.g. `vc_<mac>`)
  getVPNClientTag() {
    return `vc_${this.getUniqueId()}`;
  }

  static getVPNClientRouteIpsetName(profileId) {
    return profileId.startsWith("VWG:")
      ? VirtWanGroup.getRouteIpsetName(profileId.substring(4))
      : VPNClient.getRouteIpsetName(profileId);
  }

  // the profileId in a vpnClient policy is either a VPN profile id or "VWG:<uuid>"
  static isVPNClientProfileIdValid(profileId) {
    if (!_.isString(profileId))
      return false;
    if (profileId.startsWith(Constants.ACL_VIRT_WAN_GROUP_PREFIX))
      return VirtWanGroup.isUUIDValid(profileId.substring(Constants.ACL_VIRT_WAN_GROUP_PREFIX.length));
    return VPNClient.isProfileIdValid(profileId);
  }

  async vpnClient(policy) {
    // opt-out: subclass didn't wire the hooks
    if (this.getVPNClientRules === Monitorable.prototype.getVPNClientRules)
      return;
    try {
      const state = policy.state;
      let profileId = policy.profileId;
      // a bad value may have been stored by an older version, treat it as unset
      if (profileId && !Monitorable.isVPNClientProfileIdValid(profileId)) {
        log.error(`Invalid VPN profile id on ${this.constructor.getClassName()} ${this.getGUID()}, ignore it`);
        profileId = null;
      }

      if (this._profileId && profileId !== this._profileId) {
        log.info(`Current VPN profile id is different from the previous profile id ${this._profileId}, remove old rule on ${this.constructor.getClassName()} ${this.getGUID()}`);
        const { rules, rulesClear } = this._buildVPNClientRules(this._profileId);
        await iptc.addRuleBatch(rules, '-D');
        await iptc.addRuleBatch(rulesClear, '-D');
        await fileRemove(this.getVPNClientTagPath()).catch(() => { });
        await fileRemove(this.getVPNClientTagTagPath(this._profileId)).catch(() => { });
        dnsmasq.scheduleRestartDNSService();
      }

      this._profileId = profileId;
      if (!profileId) {
        log.verbose(`Profile id is not set on ${this.getGUID()}`);
        return;
      }

      if (profileId.startsWith("VWG:"))
        await VirtWanGroup.ensureCreateEnforcementEnv(profileId.substring(4));
      else
        await VPNClient.ensureCreateEnforcementEnv(profileId);
      await this.constructor.ensureCreateEnforcementEnv(this.getUniqueId());

      const { rules, rulesClear } = this._buildVPNClientRules(profileId);
      const tagPath = this.getVPNClientTagPath();
      const tagEntry = this.getVPNClientTagEntry();
      const vcConfPath = this.getVPNClientTagTagPath(profileId);
      const vcTag = this.getVPNClientTag();

      if (state === true) {
        await iptc.addRuleBatch(rules, '-A');
        // remove rule that was set by state == null
        await iptc.addRuleBatch(rulesClear, '-D');
        const markTag = profileId.startsWith("VWG:")
          ? VirtWanGroup.getDnsMarkTag(profileId.substring(4))
          : VPNClient.getDnsMarkTag(profileId);

        // two config files: one in local dnsmasq dir, one in VPN-client hard-route dir (gated by conf-dir in VPNClient.js so it disappears when the client is disconnected)
        await dnsmasq.writeConfig(tagPath, tagEntry).catch(() => {});
        await dnsmasq.writeConfig(vcConfPath, `tag-tag=$${vcTag}$${markTag}$!${Constants.DNS_DEFAULT_WAN_TAG}`).catch(() => {});
        dnsmasq.scheduleRestartDNSService();
      } else if (state === null) {
        // null means off: remove rule that was set by state == true, then override target and clear VPN client bits in fwmark
        await iptc.addRuleBatch(rules, '-D');
        await iptc.addRuleBatch(rulesClear, '-A');
        await dnsmasq.writeConfig(tagPath, tagEntry).catch(() => {});
        await dnsmasq.writeConfig(vcConfPath, `tag-tag=$${vcTag}$${Constants.DNS_DEFAULT_WAN_TAG}`).catch(() => {});
        dnsmasq.scheduleRestartDNSService();
      } else if (state === false) {
        // false means N/A
        await iptc.addRuleBatch(rules, '-D');
        await iptc.addRuleBatch(rulesClear, '-D');
        await fileRemove(tagPath).catch(() => {});
        await fileRemove(vcConfPath).catch(() => {});
        dnsmasq.scheduleRestartDNSService();
      }
    } catch (err) {
      log.error(`Failed to set VPN client access on ${this.constructor.getClassName()} ${this.getGUID()}`, err.message);
    }
  }

  async aclTimer(policy = {}) {
    if (this._aclTimer)
      clearTimeout(this._aclTimer);
    if (policy.hasOwnProperty("state") && !isNaN(policy.time) && policy.time) {
      const nextState = policy.state;
      if (Number(policy.time) > Date.now() / 1000) {
        this._aclTimer = setTimeout(() => {
          log.info(`Set acl on ${this.getGUID()} to ${nextState} in acl timer`);
          this.setPolicy("acl", nextState);
          this.setPolicy("aclTimer", {});
        }, policy.time * 1000 - Date.now());
      } else {
        // old timer is already expired when the function is invoked, maybe caused by system reboot
        if (!this.policy || !this.policy.acl || this.policy.acl != nextState) {
          log.info(`Set acl on ${this.getGUID()} to ${nextState} immediately in acl timer`);
          this.setPolicy("acl", nextState);
        }
        this.setPolicy("aclTimer", {});
      }
    }
  }

  async qosTimer(policy = {}) {
    if (this._qosTimer)
      clearTimeout(this._qosTimer);
    if (policy.hasOwnProperty("state") && !isNaN(policy.time) && policy.time) {
      const nextState = policy.state;
      if (Number(policy.time) > Date.now() / 1000) {
        this._qosTimer = setTimeout(() => {
          const newPolicy = this.constructor.name === "HostManager" ? Object.assign({}, this.policy && this.policy.qos, {state: nextState}) : nextState;
          log.info(`Set qos on ${this.getGUID()} to ${nextState} in qos timer`);
          this.setPolicy("qos", newPolicy);
          this.setPolicy("qosTimer", {});
        }, policy.time * 1000 - Date.now());
      } else {
        // old timer is already expired when the function is invoked, maybe caused by system reboot
        if (this.constructor.name === "HostManager") {
          if (!this.policy || !this.policy.qos || this.policy.qos.state != nextState) {
            log.info(`Set qos on ${this.getGUID()} to ${nextState} immediately in qos timer`);
            const newPolicy = Object.assign({}, this.policy && this.policy.qos, {state: nextState});
            this.setPolicy("qos", newPolicy);
          }
        } else {
          if (!this.policy || !this.policy.qos || this.policy.qos != nextState) {
            log.info(`Set qos on ${this.getGUID()} to ${nextState} immediately in qos timer`);
            this.setPolicy("qos", nextState);
          }
        }
        this.setPolicy("qosTimer", {});
      }
    }
  }

  // the tags of a type this target has joined, as tags() last applied them. the policy may already list others
  // that a debounced apply has yet to join or leave: code outside that apply which moves the target's addresses
  // between tag ipsets follows what is joined, so the leave or join that follows finds the addresses it expects
  getAppliedTags(type = Constants.TAG_TYPE_GROUP) {
    const policyKey = _.get(Constants.TAG_TYPE_MAP, [type, "policyKey"]);
    return policyKey && _.isArray(this[`_${policyKey}`]) ? this[`_${policyKey}`].map(String) : [];
  }

  // the tags of every type this target has joined, see getAppliedTags
  getAllAppliedTags() {
    return _.uniq(Object.keys(Constants.TAG_TYPE_MAP).flatMap(type => this.getAppliedTags(type)));
  }

  async getTags(type = Constants.TAG_TYPE_GROUP) {
    if (!this.policy) await this.loadPolicyAsync()

    const policyKey = _.get(Constants.TAG_TYPE_MAP, [type, "policyKey"]);
    return policyKey && this.policy[policyKey] && this.policy[policyKey].map(String) || [];
  }

  async _extractAllTags(tagUid, tagType, result) {
    // already visited, also stops a cycle of parent groups from recursing forever
    if (_.has(result, [tagType, tagUid]))
      return;
    const TagManager = require('./TagManager.js');
    const tag = TagManager.getTagByUid(tagUid);
    if (!tag)
      return;
    if (!_.has(result, tagType))
      result[tagType] = {};
    result[tagType][tagUid] = 1;
    if (tag) {
      for (const type of Object.keys(Constants.TAG_TYPE_MAP)) {
        const tags = await tag.getTags(type);
        if (_.isArray(tags)) {
          for (const uid of tags) {
            await this._extractAllTags(uid, type, result);
          }
        }
      }
    }
  }

  async getTransitiveTags() {
    const transitiveTags = {};
    for (const type of Object.keys(Constants.TAG_TYPE_MAP)) {
      const tags = await this.getTags(type);
      for (const uid of tags)
        await this._extractAllTags(uid, type, transitiveTags);
    }
    return transitiveTags;
  }

  getPolicyFast(policyKey) {
    return _.get(this.policy, policyKey);
  }
}

module.exports = Monitorable;
