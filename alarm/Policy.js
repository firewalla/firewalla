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

'use strict'

const log = require('../net2/logger.js')(__filename);

const util = require('util');
const minimatch = require("minimatch");
const cronParser = require('cron-parser');
const HostTool = require('../net2/HostTool.js')
const hostTool = new HostTool()
const IdentityManager = require('../net2/IdentityManager.js');
const sysManager = require('../net2/SysManager.js');
const Alarm = require('./Alarm.js')

const _ = require('lodash');
const flat = require('flat');
const Constants = require('../net2/Constants.js');
const { hasControlChar, isRuleIdValid, isRuleMatchValueValid, isRuleProtocolValid,
  isDscpClassValid, isIpInSubnet, isDnsServer } = require('../util/util.js');
const POLICY_MIN_EXPIRE_TIME = 60 // if policy is going to expire in 60 seconds, don't bother to enforce it.

function arraysEqual(a, b) {
  if (a === b) return true;
  if (a == null || b == null) return false;
  if (!a && !_.isNil(a) || !b && !_.isNil(b)) return false // exclude false, NaN
  if (_.isEmpty(a) && _.isEmpty(b)) return true;  // [], undefined
  if (!Array.isArray(a) || !Array.isArray(b)) return false

  return _.isEqual(a.sort(), b.sort())
}

class Policy {
  constructor(raw) {
    if (!raw) throw new Error("Empty policy payload");
    if (!raw.type && !raw['i.type']) throw new Error("Invalid policy payload");
    if (raw.type == 'internet') throw new Error(`Invalid policy type ${raw.type}`);

    Object.assign(this, raw);

    this.parseRedisfyArray(raw);
    this.parseRedisfyObj(raw);
    for (const key of Policy.NUM_VALUE_KEYS) {
      if (raw[key]) this[key] = Number(raw[key])
    }

    if (this.scope) {
      // convert guids in "scope" field to "guids" field
      const guids = this.scope.filter(v => IdentityManager.isGUID(v));
      this.scope = this.scope.filter(v => hostTool.isMacAddress(v));
      this.guids = _.uniq((this.guids || []).concat(guids));
    }
    if (!_.isArray(this.scope) || _.isEmpty(this.scope))
      delete this.scope;
    if (!_.isArray(this.guids) || _.isEmpty(this.guids))
      delete this.guids;
    if (!_.isArray(this.tag) || _.isEmpty(this.tag))
      delete this.tag;

    if (!_.isArray(this.affectedPids) || _.isEmpty(this.affectedPids))
      delete this.affectedPids;

    this.upnp = false;
    if (raw.upnp)
      this.upnp = JSON.parse(raw.upnp);

    if (!_.isEmpty(raw.ipttl))
      this.ipttl = Number(raw.ipttl);

    this.dnsmasq_only = false;
    if (raw.dnsmasq_only)
      this.dnsmasq_only = !!JSON.parse(raw.dnsmasq_only);

    // ipOnly defaults to true in enforcement, only rules that explicitly opt out carry it.
    // keep it undefined when absent so old rules are not treated as changed
    if (raw.ipOnly === undefined || raw.ipOnly === "") {
      delete this.ipOnly;
    } else {
      try {
        this.ipOnly = !!JSON.parse(raw.ipOnly);
      } catch (e) {
        log.error("Failed to parse policy ipOnly:", raw.ipOnly, e);
        delete this.ipOnly;
      }
    }

    this.trust = false;
    if (raw.trust)
      this.trust = JSON.parse(raw.trust);

    if (raw.useBf)
      this.useBf = JSON.parse(raw.useBf);

    if (!raw.direction)
      this.direction = "bidirection";

    if (!raw.action)
      this.action = "block";

    if (raw.expire === "") {
      delete this.expire;
    } else if (raw.expire && _.isString(raw.expire)) {
      try {
        this.expire = parseInt(raw.expire)
      } catch (e) {
        log.error("Failed to parse policy expire time:", raw.expire, e);
        delete this.expire;
      }
    }

    if (raw.cronTime === "") {
      delete this.cronTime;
    }

    if (raw.expireTs === "") {
      delete this.expireTs;
    }

    if (raw.resolver === "") {
      delete this.resolver;
    }

    // backward compatibilities
    if (this['i.type']) {
      this.type = this['i.type'];
      delete this['i.type'];
    }
    if (this['i.target']) {
      this.target = this['i.target'];
      delete this['i.target'];
    }

    // rule fields are written into dnsmasq config files that root parses, into the ipset restore
    // stream and onto iptables command lines, all of which are line oriented, so a control
    // character in any field can start a directive or a command of its own. notes is free text and
    // may hold a line break. this runs after the array and object fields are parsed so that nested
    // values are checked too
    if (hasControlChar(this))
      throw new Error(`Invalid control character in policy id: ${this.pid}`);

    const invalidField = Policy.invalidIdField(this) || Policy.invalidMatchField(this);
    if (invalidField)
      throw new Error(`Invalid ${invalidField} in policy id: ${this.pid}`);

    if (this.target && this.type) {
      switch (this.type) {
        case "mac":
          this.target = this.target.toUpperCase(); // always upper case for mac address
          break;
        case "dns":
        case "domain":
          this.target = this.target.toLowerCase(); // always lower case for domain block
          break;
        default:
        // do nothing;
      }
    }

    this.timestamp = this.timestamp || new Date() / 1000;
  }

  // legacy mac rules from the app carry the device in target, "TAG" there is a placeholder
  getDeviceScope() {
    return hostTool.isMacAddress(this.target) ? [this.target] : this.scope;
  }

  // the purpose whose own iptables chains and dnsmasq directory the rule is enforced in, so that the purpose's
  // feature switches it (Constants.SWITCHED_RULE_PURPOSES). only device allow and block rules have them, any other
  // rule of the purpose is enforced as if it had none
  getSwitchedPurpose() {
    if (!Constants.SWITCHED_RULE_PURPOSES.includes(this.purpose))
      return undefined;
    const onDevices = !(_.isEmpty(this.getDeviceScope()) && _.isEmpty(this.guids)) && _.isEmpty(this.tag) && !this.parentRgId;
    if (onDevices && ["allow", "block", "app_block"].includes(this.action || "block"))
      return this.purpose;
    log.warn(`Policy ${this.pid} of purpose ${this.purpose} is enforced outside the ${this.purpose} chains, its feature does not switch it`);
    return undefined;
  }

  // a resolve rule for devices only: no group, network or rule group, and not all devices
  isDeviceScopedResolveRule() {
    return this.action === "resolve" && !(_.isEmpty(this.getDeviceScope()) && _.isEmpty(this.guids)) &&
      _.isEmpty(this.tag) && !this.parentRgId && !this.localPort && !this.remotePort && this.direction !== "inbound";
  }

  // the upstream of all of a device's queries
  isDeviceResolveRule() {
    return (this.type === "mac" || this.type === "internet") && this.isDeviceScopedResolveRule();
  }

  // "#" and non-IP resolvers stay at regular priority: a high "server=/domain/#" is an allow that beats blocks
  isDeviceScopedUpstreamRule() {
    return this.isDeviceScopedResolveRule() && isDnsServer(this.resolver);
  }

  isDeviceUpstreamRule() {
    return this.isDeviceResolveRule() && isDnsServer(this.resolver);
  }

  isSchedulingPolicy() {
    return this.expire || this.expireTs || this.cronTime;
  }

  static fieldEqual(val1, val2, name) {
    if (name == 'seq')
      return (val1 || Constants.RULE_SEQ_REG) == (val2 || Constants.RULE_SEQ_REG)
    if (name == 'domainExactMatch')
      return ["1", "true"].includes(String(val1)) == ["1", "true"].includes(String(val2))
    if (val1 === val2) return true;
    // undefined and "" should be consider as equal for compatible purpose
    // "" will be undefined when get it from redis
    if (val1 === undefined && val2 === "") return true;
    if (val2 === undefined && val1 === "") return true;
    if (_.isObject(val1) && _.isObject(val2))
      return _.isEqual(val1, val2);
    return false;
  }

  isEqual(policy) {
    if (!policy) {
      return false
    }
    if (!(policy instanceof Policy))
      policy = new Policy(policy) // leverage the constructor for compatibilities conversion

    const compareFields = ["type", "target", "expire", "expireTs", "cronTime", "remotePort",
      "localPort", "protocol", "direction", "action", "upnp", "dnsmasq_only", "trust", "trafficDirection",
      "transferredBytes", "transferredPackets", "avgPacketBytes", "parentRgId", "targetRgId",
      "ipttl", "wanUUID", "owanUUID", "seq", "routeType", "resolver", "ipOnly", "origDst", "origDport",
      "snatIP", "flowIsolation", "dscpClass", "appTimeUsage", "useBf", "affectedPids", "domainExactMatch",
      // the rule saved for an IDS engine block is never the same as one the user made
      "zssidsBlock"];

    for (const field of compareFields) {
      if (!Policy.fieldEqual(this[field], policy[field], field)) {
        return false;
      }
    }

    // a rule with expireTs starts at idleTs, so windows with different starts are different rules.
    // without expireTs idleTs is only a pause and is not compared
    if (this.expireTs || policy.expireTs) {
      const start = (ts) => ts === undefined || ts === null || ts === '' ? 0 : Number(ts);
      if (start(this.idleTs) !== start(policy.idleTs))
        return false;
    }

    if (
      // ignore scope if type is mac
      (this.type == 'mac' && hostTool.isMacAddress(this.target) || arraysEqual(this.scope, policy.scope)) &&
      arraysEqual(this.tag, policy.tag) &&
      arraysEqual(this.targets, policy.targets) && 
      arraysEqual(this.guids, policy.guids)
    ) {
      return true
    }

    return false
  }

  getSeq() {
    return this.seq
      || (this.isSecurityBlockPolicy() || this.isActiveProtectRule()) && Constants.RULE_SEQ_HI
      || (this.isInboundAllowRule() || this.isInboundFirewallRule()) && Constants.RULE_SEQ_LO
      || Constants.RULE_SEQ_REG
  }

  priorityCompare(policy) {
    if ((this.seq || Constants.RULE_SEQ_REG) != (policy.seq || Constants.RULE_SEQ_REG)) {
      return (this.seq || Constants.RULE_SEQ_REG) - (policy.seq || Constants.RULE_SEQ_REG)
    }

    // specificity level, smaller is more specific: device=1, group=2, network=3, all=4
    const DEVICE_LEVEL = 1, TAG_LEVEL = 2, NETWORK_LEVEL = 3, ALL_LEVEL = 4;

    // specificity of the "apply to" dimension (scope / guids / tag)
    const scopeLevel = (policy) => {
      if (!_.isEmpty(policy.scope) || !_.isEmpty(policy.guids)) return DEVICE_LEVEL
      if (!_.isEmpty(policy.tag)) {
        if (policy.tag.some(t => t.startsWith(Policy.TAG_PREFIX))) return TAG_LEVEL
        if (policy.tag.some(t => t.startsWith(Policy.INTF_PREFIX))) return NETWORK_LEVEL
      }
      return ALL_LEVEL
    }

    // specificity of the "target" dimension; only local network types add specificity,
    // others fall through to ALL_LEVEL so the scope dimension decides
    const targetLevel = (policy) => {
      switch (policy.type) {
        case "device": return DEVICE_LEVEL
        case "tag": return TAG_LEVEL
        case "network": return NETWORK_LEVEL
        default: return ALL_LEVEL
      }
    }

    // follow the more specific (smaller) one of either scope or target
    const levelThis = Math.min(scopeLevel(this), targetLevel(this))
    const levelThat = Math.min(scopeLevel(policy), targetLevel(policy))
    if (levelThis != levelThat)
      return levelThis - levelThat

    if (this.action == policy.action) return 0
    if (this.action == 'allow' && policy.isBlockAction()) return -1
    if (this.isBlockAction() && policy.action == 'allow') return 1

    return NaN
  }

  getIdleInfo() {
    if (this.idleTs) {
      const idleTs = Number(this.idleTs);
      const now = new Date() / 1000;
      const idleTsFromNow = idleTs - now;
      const idleExpireSoon = idleTs < (now + POLICY_MIN_EXPIRE_TIME);
      return {
        idleTsFromNow, idleExpireSoon
      }
    } else {
      return null;
    }
  }

  // absolute epoch (in seconds) at which the rule stops taking effect, NaN if it never expires.
  // expireTs is absolute and is not re-based when the rule is activated, which is what a rule with a
  // future start time needs. expire stays relative to activatedTime for backward compatibility
  getWhenExpired() {
    if (this.expireTs)
      return parseFloat(this.expireTs)
    const expire = this.expire || NaN
    const activatedTime = this.activatedTime || this.timestamp
    return parseFloat(activatedTime) + parseFloat(expire)
  }

  isExpired() {
    return this.getWhenExpired() < new Date() / 1000
  }

  willExpireSoon() {
    return this.getWhenExpired() < new Date() / 1000 + POLICY_MIN_EXPIRE_TIME
  }

  getExpireDiffFromNow() {
    return this.getWhenExpired() - new Date() / 1000
  }

  isAutoBlockPolicy() {
    return this.method == 'auto' && this.category == 'intel';
  }

  // saved for a connection zssids blocked on its own; enforced like any rule, and removing it also lifts the entry zssids added
  isZssidsBlock() {
    return this.zssidsBlock == "1";
  }

  isBlockAction() {
    return ['block', 'app_block'].includes(this.action)
  }

  isSecurityBlockPolicy() {
    if (this.action !== 'block') {
      return false;
    }

    const alarm_type = this.alarm_type;

    const isSecurityPolicy = alarm_type && (["ALARM_INTEL", "ALARM_BRO_NOTICE", "ALARM_LARGE_UPLOAD"].includes(alarm_type));
    return isSecurityPolicy || this.isAutoBlockPolicy();
  }

  // x is the rule being checked
  isRouteRuleToVPN() {
    return this.action === "route" &&
      this.routeType === "hard" &&
      this.wanUUID;
  }

  isBlockingInternetRule() {
    return this.action == "block" &&
      this.type === "mac" &&
      ["outbound", "bidirection"].includes(this.direction);
  }

  isBlockingIntranetRule() {
    return this.action == "block" &&
      this.type === "intranet" &&
      ["outbound", "bidirection"].includes(this.direction);
  }

  isInboundInternetBlockRule() {
    return this.action == "block" &&
      this.direction === "inbound" &&
      this.type == "mac";
  }

  isInboundInternetAllowRule() {
    return this.action == "allow" &&
      this.direction === "inbound" &&
      this.type == "mac";
  }

  isInboundIntranetBlockRule() {
    return this.action == "block" &&
      this.direction === "inbound" &&
      this.type == "intranet";
  }

  isInboundIntranetAllowRule() {
    return this.action == "allow" &&
      this.direction === "inbound" &&
      this.type == "intranet";
  }

  isOutboundAllowRule() {
    return this.action == "allow" &&
      ["outbound", "bidirection"].includes(this.direction) &&
      ["mac", "intranet"].includes(this.type);
  }

  isActiveProtectRule() {
    return this.target == "default_c" && this.type === "category" && this.action == "block";
  }

  isInboundAllowRule() {
    return this && this.direction === "inbound"
      && this.action === "allow"
      // exclude local rules
      && this.type !== "intranet" && this.type !== "network" && this.type !== "tag" && this.type !== "device";
  }

  isInboundFirewallRule() {
    return this && this.direction === "inbound"
      && this.action === "block"
      && (_.isEmpty(this.target) || this.target === 'TAG') // TAG was used as a placeholder for internet block
      && _.isEmpty(this.scope)
      && _.isEmpty(this.tag)
      && _.isEmpty(this.guids)
      && (this.type === 'mac' || this.type === 'internet')
  }

  isDisabled() {
    return this.disabled && this.disabled == '1'
  }
  inSchedule(alarmTimestamp) {
    const sysManager = require('../net2/SysManager.js');
    const cronTime = this.cronTime;
    const duration = parseFloat(this.duration); // in seconds
    const interval = cronParser.parseExpression(cronTime, { tz: sysManager.getTimezone() });
    const lastDate = interval.prev().getTime() / 1000;
    log.debug(`lastDate: ${lastDate}, duration: ${duration}, alarmTimestamp:${alarmTimestamp}`);

    if (alarmTimestamp > lastDate && alarmTimestamp < lastDate + duration) {
      return true
    } else {
      return false
    }
  }

  // an inbound rule only covers alarms raised for inbound flows. strict: an outbound rule only covers outbound ones
  matchesDirection(alarm, strict = false) {
    // default to outbound alarm
    const outbound = (alarm["p.local_is_client"] || "1") === "1";
    if (this.direction === "inbound") return !outbound;
    return !strict || this.direction !== "outbound" || outbound;
  }

  // an allow that enforcement applies to the alarm's flow wherever it lands: no condition the alarm
  // can't confirm, and no specific target (those mute the alarm anyway)
  coversAlarmFlow(alarm) {
    return this.action === 'allow' && !Policy.ALARM_MUTING_ALLOW_TYPES.includes(this.type) &&
      // an alarm without a direction defaults to outbound, which is not evidence enough here
      this.matchesDirection(alarm, true) && (this.direction !== 'outbound' || alarm['p.local_is_client'] === '1' ||
        alarm['p.local_is_client'] === undefined && Policy.LOCAL_CLIENT_ALARM_TYPES.includes(alarm.type)) &&
      // an internet rule leaves out the local networks, which the alarm can't show reliably
      !['mac', 'internet'].includes(this.type) &&
      (!this.localPort || alarm['p.device.port']) && (!this.remotePort || alarm['p.dest.port']) && (!this.protocol || alarm['p.protocol']) &&
      !this.upnp && !Number.isInteger(this.ipttl) && !this.dnsmasq_only && !this.wanUUID && !this.owanUUID &&
      !this.origDst && !this.origDport && !this.dscpClass
  }

  // enforcement places this rule on the alarm's own device (DEV), or somewhere this can't tell.
  // matched: the rule matched the alarm, so any scope or guids it has is the alarm's device
  isBeforeTagsOf(alarm, matched = false) {
    const mac = String(alarm['p.device.mac']).toUpperCase()
    const guid = alarm['p.device.guid']
    const target = String(this.target).toUpperCase()
    return _.isArray(this.scope) && (matched ? !_.isEmpty(this.scope) : this.scope.some(m => String(m).toUpperCase() === mac)) ||
      _.isArray(this.guids) && (matched ? !_.isEmpty(this.guids) : Boolean(guid) && this.guids.includes(guid)) ||
      // rules whose target names the device, which _enforce turns into its scope
      ['mac', 'internet'].includes(this.type) && hostTool.isMacAddress(this.target) && target === mac ||
      this.type === 'devicePort' && (matched || target.startsWith(mac + ':')) ||
      this.type === 'device' && (_.isEmpty(this.scope) || target === mac) ||
      Boolean(this.parentRgId)
  }

  // the entries of this.tag that cover the alarm's device: its network, or a tag the alarm carries
  matchedTags(alarm) {
    return this.tag.filter(t =>
      _.has(alarm, 'p.intf.id') && t === Policy.INTF_PREFIX + alarm['p.intf.id'] ||
      Object.values(Constants.TAG_TYPE_MAP).some(config =>
        _.isArray(alarm[config.alarmIdKey]) && alarm[config.alarmIdKey].some(tid => t === `${config.ruleTagPrefix}${tid}`)
      )
    )
  }

  match(alarm) {
    log.debug(`Comparing policy:${this.pid} and alarm:${alarm.aid} ...`)

    if (this.isDisabled()) {
      log.debug(`mismatch, policy disabled`)
      return false
    }

    if (!alarm.needPolicyMatch()) {
      log.debug(`mismatch, invalid alarm type ${alarm.constructor.name}`)
      return false;
    }

    if (this.isExpired()) {
      log.debug(`mismatch, policy expired`)
      return false // always return unmatched if policy is already expired
    }
    if (this.cronTime && this.duration && !this.inSchedule(alarm.alarmTimestamp)) {
      log.debug(`mismatch, policy not on schedule`)
      return false;
    }

    if (this.appTimeUsage && !this.isTimeUsageExceeded()) {
      log.debug(`mismatch, time usage not exceeded, rule ${this.pid} is not in effect`)
      return false;
    }

    if (!this.matchesDirection(alarm)) {
      log.debug(`direction mismatch`)
      return false;
    }

    if (
      this.scope &&
      _.isArray(this.scope) &&
      !_.isEmpty(this.scope) &&
      !this.scope.some(mac => alarm['p.device.mac'] === mac)
    ) {
      log.debug(`mac doesn't match`)
      return false; // scope not match
    }

    if (
      this.guids &&
      _.isArray(this.guids) &&
      !_.isEmpty(this.guids) &&
      this.guids.filter(guid => {
        const identity = IdentityManager.getIdentityByGUID(guid);
        if (identity) {
          const key = identity.constructor.getKeyOfUIDInAlarm();
          if (alarm[key] && alarm[key] === identity.getUniqueId())
            return true;
        }
        return false;
      }).length === 0
    ) {
      log.debug(`identity doesn't match`)
      return false; // vpn profile not match
    }

    if (_.isArray(this.tag) && !_.isEmpty(this.tag) && _.isEmpty(this.matchedTags(alarm))) {
      log.debug(`interface/tag doesn't match`)
      return false; // tag not match
    }

    // a rule on a port or protocol covers only an alarm known to be on it; most Zeek notices carry neither
    if (this.localPort && !(alarm['p.device.port'] && this.portInRange(this.localPort, alarm['p.device.port']))) {
      log.debug(`local port doesn't match`)
      return false;
    }

    if (this.remotePort && !(alarm['p.dest.port'] && this.portInRange(this.remotePort, alarm['p.dest.port']))) {
      log.debug(`remote port doesn't match`)
      return false;
    }

    if (this.protocol && (!alarm['p.protocol'] ||
      String(this.protocol).toLowerCase() !== String(alarm['p.protocol']).toLowerCase())
    ) {
      log.debug(`protocol doesn't match`)
      return false;
    }

    if (alarm instanceof Alarm.BroNoticeAlarm &&
      alarm['p.noticeType'] == 'SSH::Password_Guessing' &&
      sysManager.isMyIP(alarm['p.dest.ip'])
    ) {
      log.debug('mismatch, special case for SSH guessing')
      return false
    }

    // for each policy type; keep Policy.ALARM_MATCH_TYPES in step with these cases
    switch (this.type) {
      case "ip":
        if (alarm['p.dest.ip']) {
          return this.target === alarm['p.dest.ip']
        } else {
          return false
        }
      case "net":
        if (alarm['p.dest.ip']) {
          return isIpInSubnet(alarm['p.dest.ip'], this.target)
        } else {
          return false
        }

      case "dns":
      case "domain":
        if (alarm['p.dest.name']) {
          return this.matchDomain(alarm['p.dest.name'])
        } else {
          return false
        }

      case "mac":
        if (hostTool.isMacAddress(this.target)) {
          if (alarm['p.device.mac']) {
            return alarm['p.device.mac'] === this.target
          } else {
            return false
          }
        } else {
          // type:mac target: TAG 
          // block internet on group/network
          // already matched tag/intf above, return true directly here
          if (alarm['p.device.mac'] && !sysManager.isMyMac(alarm['p.device.mac'])) // rules do not take effect on the box itself. This check can prevent alarms that do not have p.device.mac from being suppressed, e.g., SSH password guess on WAN
            return true
          else
            return false
        }

      case "category":
        if (alarm['p.dest.category'] && !this.matchAppId) {
          return alarm['p.dest.category'] === this.target;
        } else {
          if (this.matchAppId && (alarm['p.dest.app.id'] || alarm['p.dest.app'])) {
            return alarm['p.dest.app.id'] === this.matchAppId || alarm['p.dest.app'].toLowerCase() === this.matchAppId;
          } else
            return false;
        }

      case "devicePort":
        if (!alarm['p.device.mac']) return false;

        if (alarm["p.device.port"] &&
          alarm["p.protocol"]
        ) {
          let alarmTarget = util.format("%s:%s:%s",
            alarm["p.device.mac"],
            alarm["p.device.port"],
            alarm["p.protocol"]
          )
          return alarmTarget === this.target;
        }

        if (alarm["p.upnp.private.port"] &&
          alarm["p.upnp.protocol"]
        ) {
          let alarmTarget = util.format("%s:%s:%s",
            alarm["p.device.mac"],
            alarm["p.upnp.private.port"],
            alarm["p.upnp.protocol"]
          )
          return alarmTarget === this.target;
        }

        return false;
      case "remotePort":
        if (alarm['p.dest.port']) {
          return this.portInRange(this.target, alarm['p.dest.port'])
        } else {
          return false;
        }
      case 'country':
        if (alarm['p.dest.country']) {
          return alarm['p.dest.country'] == this.target;
        } else {
          return false;
        }
      default:
        return false
    }
  }

  isTimeUsageExceeded() {
    const quota = _.get(this.appTimeUsage, 'quota', 0);
    const extraQuota = _.get(this.appTimeUsage, 'extraQuota');
    const extraQuotaUntilTs = _.get(this.appTimeUsage, 'extraQuotaUntilTs');
    const effectiveQuota = (extraQuota != null && extraQuotaUntilTs != null && (Date.now() / 1000) < extraQuotaUntilTs)
      ? (Number(quota) || 0) + (Number(extraQuota) || 0) : (Number(quota) || 0);
    const used = this.appTimeUsed || 0;
    return used >= effectiveQuota;
  }

  matchDomain(domain) {
    if (!domain || !this.target) return false
    // a *. target covers subdomains only, exact match or not, the same as every enforcement path
    // treats it: DomainBlock keeps the pattern lookup and drops the suffix itself, the tls host and
    // the dnsmasq entry are used as they are
    if (this.target.startsWith("*."))
      return minimatch(domain, this.target)
    // read the flag exactly as enforcement does, so a rule can never be enforced one way and
    // matched the other. that would mute alarms for traffic it does not block
    if (this.domainExactMatch)
      return domain === this.target
    return minimatch(domain, `*.${this.target}`) || domain === this.target
  }

  redisfyObj(p) {
    for (const key of Policy.OBJ_VALUE_KEYS) {
      if (!_.isEmpty(p[key]))
        p[key] = JSON.stringify(p[key]);
      else
        delete p[key];
    }
  }

  parseRedisfyObj(raw) {
    for (const key of Policy.OBJ_VALUE_KEYS) {
      if (raw[key]) {
        if (_.isString(raw[key])) {
          try {
            this[key] = JSON.parse(raw[key]);
          } catch (e) {
            log.error(`Failed to parse policy ${key} string:`, raw[key], e);
          }
        } else if (_.isObject(raw[key])) {
          this[key] = Object.assign({}, raw[key]);
        } else {
          log.error(`Unsupported ${key}`, raw[key]);
        }

        if (!_.isObject(this[key]) || _.isEmpty(this[key]))
          delete this[key];
      }
    }
  }

  redisfyArray(p) {
    for (const key of Policy.ARRAR_VALUE_KEYS) {
      if (p[key]) {
        if (p[key].length > 0)
          p[key] = JSON.stringify(p[key]);
        else
          delete p[key];
      }
    }
  }

  parseRedisfyArray(raw) {
    for (const key of Policy.ARRAR_VALUE_KEYS) {
      if (raw[key]) {
        if (_.isString(raw[key])) {
          try {
            this[key] = JSON.parse(raw[key])
          } catch (e) {
            log.error(`Failed to parse policy ${key} string:`, raw[key], e)
          }
        } else if (_.isArray(raw[key])) {
          this[key] = Array.from(raw[key]); // clone array to avoide side effects
        } else {
          log.error(`Unsupported ${key}`, raw[key])
        }

        if (!_.isArray(this[key]) || _.isEmpty(this[key]))
          delete this[key];
      }
    }
  }

  // return a new object ready for redis writing
  redisfy() {
    let p = JSON.parse(JSON.stringify(this))

    // convert array and object to string so that redis can store it as value
    this.redisfyArray(p);
    this.redisfyObj(p);

    if (p.expire === "") {
      delete p.expire;
    }

    if (p.cronTime === "") {
      delete p.cronTime;
    }

    if (p.expireTs === "") {
      delete p.expireTs;
    }


    return flat.flatten(p);
  }

  portInRange(portRange, port) {
    // portRange 555 || 555-666
    // port '600' || '[52492,61734]'
    portRange = (portRange || '').split('-');
    if (portRange.length == 1) portRange.push(portRange[0]); // [555,555]
    if (_.isString(port)) {
      try {
        port = JSON.parse(port);
      } catch (e) {
        port = (port || 0) * 1;
      }
    }
    if (_.isArray(port)) {
      let allInRange = true;
      for (const p of port) {
        allInRange = allInRange && portRange[0] * 1 <= p && p <= portRange[1] * 1;
        if (!allInRange) return false;
      }
      return allInRange;
    } else {
      return portRange[0] * 1 <= port && port <= portRange[1] * 1;
    }
  }

  needPolicyDisturb() {
    if(this.action === "disturb")
      return true;

    const disturbQuota = this.appTimeUsage && this.appTimeUsage.disturbQuota;
    if((this.action !== "app_block" || disturbQuota == null))
      return false;

    this.disturbTimeUsed = this.disturbTimeUsed || 0;
    return Number(disturbQuota) > Number(this.disturbTimeUsed);
  }

  // what a rule points at: target, plus targets when the App sends a list of them
  static getTargets(policy) {
    return _.uniq(_.compact(_.concat(policy.targets, policy.target)));
  }

  static getMathcedTarget(policy) {
    let target = "";
    if (policy.scope) {
      target = policy.scope[0];
    }
    if (policy.guids) {
      target = policy.guids[0];
    }

    if (policy.tag && _.isArray(policy.tag) && !_.isEmpty(policy.tag)) {
      if (policy.tag[0].startsWith(Policy.TAG_PREFIX)) {
        target = policy.tag[0];
      }

      if (policy.tag[0].startsWith(Policy.INTF_PREFIX)) {
        target = "network:" + policy.tag[0].substring(Policy.INTF_PREFIX.length);
      }
    }
    return target;
  }

  // The fields that name something on the box: they end up in an ipset or iptables chain name,
  // which is built into a command line that a shell runs as root, so only a value such a name can
  // hold is accepted. Returns the first field that fails, or null. scope is not here, the
  // constructor keeps only entries that are a MAC; a domain or an address target is checked
  // where it is used.
  static invalidIdField(policy) {
    const bad = (value, base64) => !_.isNil(value) && value !== "" && !isRuleIdValid(value, base64);
    const anyBad = (list, base64) => _.isArray(list) && list.some(v => bad(v, base64));

    if (Policy.ID_TARGET_TYPES.includes(policy.type)) {
      if (bad(policy.target)) return "target";
      // only category and country rules carry targets, and they hold the same thing as target
      if (anyBad(policy.targets)) return "targets";
    }
    // a device target is either a MAC or an identity guid, and getIdentityClassByGUID recognizes
    // the namespace alone, so the uid behind it reaches getEnforcementIPsetName unchecked. the
    // base64 set for the same reason guids use it. a disturb rule makes each entry of targets
    // the target of a rule of its own, so both are checked
    if (policy.type === "device") {
      if (bad(policy.target, true)) return "target";
      if (anyBad(policy.targets, true)) return "targets";
    }
    // qosSubKey is only ever generated on the box, but the App's payload is copied onto the rule
    // as it arrives, so one sent from outside would be stored and used like a generated one
    for (const field of ["wanUUID", "owanUUID", "targetRgId", "parentRgId", "qosSubKey"]) {
      if (bad(policy[field])) return field;
    }
    // an entry whose prefix parseTagStr does not know is dropped by parseTags and never reaches
    // a set name, so it is left alone here
    if (_.isArray(policy.tag) && policy.tag.some(t => {
      const parsed = _.isString(t) && Policy.parseTagStr(t);
      return parsed && !isRuleIdValid(parsed.uid);
    }))
      return "tag";
    // IdentityManager.isGUID only recognizes the namespace, it does not look at the uid, and a
    // guid given directly rather than through scope is not filtered at all
    if (anyBad(policy.guids, true)) return "guids";
    // PolicyDisturbManager merges disturbMethod into the parameters it overlays on the rules it
    // builds for each target, and it builds them from Policy.prototype rather than through this
    // constructor. A key of any other name would quietly replace a field checked here, so only
    // the disturbance controls are allowed through
    if (!_.isNil(policy.disturbMethod) && policy.disturbMethod !== ""
      && (!_.isObject(policy.disturbMethod)
        || Object.keys(policy.disturbMethod).some(k => !Policy.DISTURB_METHOD_KEYS.includes(k))))
      return "disturbMethod";
    return null;
  }

  // Returns the name of the first rule field that holds something its iptables option cannot,
  // or null. These are not names of things on the box, so invalidIdField leaves them alone, but
  // manipulateFiveTupleRule and the SNAT target put them on the same command line, unquoted, and
  // Iptables.Rule.exec runs that line through bash
  static invalidMatchField(policy) {
    const bad = (value, valid) => !_.isNil(value) && value !== "" && !valid(value);

    if (bad(policy.protocol, isRuleProtocolValid)) return "protocol";
    if (bad(policy.dscpClass, isDscpClassValid)) return "dscpClass";
    // --ctorigdst, --ctorigdstport and SNAT --to-source
    for (const field of ["origDst", "origDport", "snatIP"]) {
      if (bad(policy[field], isRuleMatchValueValid)) return field;
    }
    return null;
  }

  // Splits a rule tag string into its type and uid. type is "intf" or a Constants.TAG_TYPE_MAP key.
  // Returns null for an unknown prefix.
  static parseTagStr(tagStr) {
    if (tagStr.startsWith(Policy.INTF_PREFIX))
      return { type: "intf", uid: tagStr.substring(Policy.INTF_PREFIX.length) };

    for (const type of Object.keys(Constants.TAG_TYPE_MAP)) {
      const prefix = Constants.TAG_TYPE_MAP[type].ruleTagPrefix;
      if (tagStr.startsWith(prefix))
        return { type, uid: tagStr.substring(prefix.length) };
    }
    return null;
  }

}

// rule types whose target names an object on the box instead of a remote address or domain.
// a devicePort target is "<mac>:<port>:<protocol>", and enforcement takes the part before the
// port as the device, after the constructor has filtered scope
Policy.ID_TARGET_TYPES = ["tag", "network", "category", "country", "devicePort"];

// an allow on one of these specific targets still mutes a matching alarm: the user allowed exactly
// that destination
Policy.ALARM_MUTING_ALLOW_TYPES = ["ip", "remoteIpPort", "domain", "dns"];

// the rule types match() compares with an alarm; a rule of any other type never matches one
Policy.ALARM_MATCH_TYPES = ["ip", "net", "dns", "domain", "mac", "category", "devicePort", "remotePort", "country"];

// FlowMonitor builds these alarms only from flows the local device started (checkAlarmThreshold),
// without saying so in p.local_is_client
Policy.LOCAL_CLIENT_ALARM_TYPES = ["ALARM_GAME", "ALARM_VIDEO", "ALARM_PORN", "ALARM_VPN"];

// what a rule may override in the disturbance parameters, i.e. what PolicyDisturbManager's own
// defaults hold. anything else would be overriding a rule field instead
Policy.DISTURB_METHOD_KEYS = ["rateLimit", "dropPacketRate", "increaseLatency"];

Policy.ARRAR_VALUE_KEYS = ["scope", "tag", "guids", "applyRules", "targets", "affectedPids"];
Policy.OBJ_VALUE_KEYS = ["appTimeUsage", "disturbMethod", "lastHitFlow"];
Policy.NUM_VALUE_KEYS = [
  'seq', 'appTimeUsed', 'priority', 'transferredBytes', 'transferredPackets', 'avgPacketBytes', "disturbTimeUsed",
  'expireTs'
]
Policy.INTF_PREFIX = "intf:";
Policy.TAG_PREFIX = "tag:";

module.exports = Policy
