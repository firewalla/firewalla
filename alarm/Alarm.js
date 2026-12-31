/*    Copyright 2016-2024 Firewalla Inc.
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
const log = require('../net2/logger.js')(__filename, 'info');
const util = require('util');

const i18n = require('../util/i18n.js');
const fc = require('../net2/config.js');
const moment = require('moment-timezone/moment-timezone.js');
moment.tz.load(require('../vendor_lib/moment-tz-data.json'));
const sysManager = require('../net2/SysManager.js');
const IdentityManager = require('../net2/IdentityManager.js');
const validator = require('validator');
const Constants = require('../net2/Constants.js');
const { execFile } = require('child-process-promise');
const f = require('../net2/Firewalla.js');
const HostTool = require('../net2/HostTool.js')
const hostTool = new HostTool()

// Alarm structure
//   type (alarm type, each type has corresponding alarm template, one2one mapping)
//   timestamp (when event occcured)
//   device (each alarm should have a related device)
//   message (a summarized information about what happened, need support localization)
//   payloads (key-value pairs, used to populate message/investigation)
//      payload properties are prefixed in 3 different categories
//      p:  primary     required to rander alarm list
//      e:  extended    required to rander alarm detail
//      r:  ?           required in neither scenarios above
//   state: init, pending, ready, active, ignore (to delete)
//          undefined as ready for backforward compatibility

function suffixAutoBlock(alarm, category) {
  if (alarm.result === "block" &&
    alarm.result_method === "auto") {
    return `${category}_AUTOBLOCK`;
  }

  return category;
}

function suffixDirection(alarm, category) {
  if ("p.local_is_client" in alarm) {
    if (alarm["p.local_is_client"] === "1") {
      return `${category}_OUTBOUND`;
    } else {
      return `${category}_INBOUND`;
    }
  }

  return category;
}

function getCountryName(code) {
  if (code) {
    let locale = i18n.getLocale()
    try {
      const countryCodeFile = `${__dirname}/../extension/countryCodes/${locale}.json`
      const map = require(countryCodeFile)
      return map[code];
    } catch (error) {
      log.error("Failed to parse country code file:", error)
    }
  }

  return null;
}


function GetOpenPortAlarmCompareValue(alarm) {
  if (alarm.type == 'ALARM_OPENPORT') {
    return alarm['p.device.ip'] + alarm['p.open.protocol'] + alarm['p.open.port'];
  } else if (alarm.type == 'ALARM_UPNP') {
    return alarm['p.device.ip'] + alarm['p.upnp.protocol'] + alarm['p.upnp.private.port'];
  }

  return alarm.type
}

class Alarm {
  constructor(type, timestamp, device, info) {
    this.aid = 0;
    this.type = type;
    this.device = device;
    this.alarmTimestamp = new Date() / 1000;
    this.timestamp = timestamp;
    this.state = Constants.ST_INIT;

    if (info) {
      Object.assign(this, info);
    }
    //    this.validate(type);
  }

  apply(config) {
    Object.assign(this, config);
  }

  isAppSupported() {
    return false;
  }

  getAppName() {
    return this["p.dest.app"];
  }

  isUserSuffixSupportedInNotification() {
    return true;
  }

  getUserName() {
    if (_.isArray(this["p.utag.names"]) && !_.isEmpty(this["p.utag.names"]))
      return this["p.utag.names"][0].name;
    return null;
  }

  getNotifKeyPrefix() {
    return this.type;
  }

  // the action event logged to event:log when the alarm activates, null for none
  toActionEvent() {
    return null;
  }

  shouldGenerateEvent() {
    return false;
  }

  shouldGenerateAlarm() {
    return true;
  }

  shouldNotify() {
    return this.shouldGenerateAlarm();
  }

  // stored and listed as an event instead of an alarm
  isEventOnly() {
    return this.shouldGenerateEvent() && !this.shouldGenerateAlarm();
  }

  getIdentitySuffix() {
    if (this["p.device.guid"]) {
      const identity = IdentityManager.getIdentityByGUID(this["p.device.guid"]);
      const suffix = identity && identity.getLocalizedNotificationKeySuffix();
      if (suffix)
        return suffix
    }
    return null;
  }

  // the identity (VPN) names the device its own way in a push
  getDeviceNameInNotification() {
    if (this["p.device.guid"]) {
      const identity = IdentityManager.getIdentityByGUID(this["p.device.guid"]);
      if (identity)
        return identity.getDeviceNameInNotificationContent(this);
    }
    return this["p.device.name"];
  }

  needPolicyMatch() {
    return false;
  }
  needCloudArbitration() {
    return true;
  }
  isSecurityAlarm() {
    return false;
  }

  getManagementType() {
    return "";
  }

  getNotifType() {
    return "NOTIF_TITLE_" + this.type;
  }

  getNotificationCategory() {
    return "NOTIF_" + this.getI18NCategory();
  }

  getI18NCategory() {
    return this.type;
  }

  getInfoCategory() {
    return "INFO_" + this.getI18NCategory();
  }

  localizedMessage() {
    return i18n.__(this.getInfoCategory(), this);
  }

  localizedNotification() {
    return i18n.__(this.getNotificationCategory(), this);
  }


  localizedNotificationTitleKey() {
    return `notif.title.${this.type}`;
  }

  localizedNotificationTitleArray() {
    return [];
  }

  localizedNotificationContentKey() {
    let key = `notif.content.${this.getNotifKeyPrefix()}`;
    const username = this.getUserName();
    if (username && this.isUserSuffixSupportedInNotification())
      key = `${key}.user`;
    if (this.isAppSupported()) {
      const appName = this.getAppName();
      if (appName)
        key = `${key}.app`;
    }
    const suffix = this.getIdentitySuffix();
    if (suffix)
      key = `${key}${suffix}`;
    return key;
  }

  localizedNotificationContentArray() {
    return [];
  }

  // {title, body} pushed as plain text, null for loc keys
  plainNotification() {
    return null;
  }

  // not decoded as JSON on load
  isRawStringKey(key) {
    return false;
  }

  cloudAction() {
    const decision = this["p.cloud.decision"];
    switch (decision) {
      case "block": {
        if (!this["p.action.block"]) {
          return decision;
        } else {
          return null;
        }
      }
      case "ignore": {
        return decision;
      }
      case "alarm": {
        return null;
      }
      default:
        return decision;
    }
  }

  localizedInfo() {
    // if(this.timestamp)
    //   //this.localizedRelativeTime = moment(parseFloat(this.timestamp) * 1000).fromNow();
    //   this.localizedRelativeTime = "%@"; // will be fullfilled @ ios side

    return this.localizedMessage() + (this.timestamp ? " %@" : "");
  }

  toString() {
    return util.inspect(this);
  }

  // toJsonObject() {
  //   let obj = {};
  //   for(var p in this) {
  //     obj[p] = this[p];
  //   }
  //   return obj;
  // }

  requiredKeys() {
    return ["p.device.name", "p.device.id", "p.device.mac"];
  }

  // check schema, minimal required key/value pairs in payloads
  validate(type) {

    this.requiredKeys().forEach((v) => {
      if (!this[v]) {
        log.error("Invalid payload for " + this.type + ", missing " + v);
        throw new Error("Invalid alarm object");
      }
    });

    return true;
  }

  keysToCompareForDedup() {
    return [];
  }

  isDup(alarm) {
    let alarm2 = this;
    let keysToCompare = this.keysToCompareForDedup();

    if (alarm.type !== alarm2.type)
      return false;

    for (var i in keysToCompare) {
      let k = keysToCompare[i];
      // using == to compromise numbers comparison
      if (alarm[k] && alarm2[k] && typeof alarm[k] != typeof alarm2[k]) {
        const idsA = _.isString(alarm[k]) ? JSON.parse(alarm[k]) : alarm[k];
        const idsB = _.isString(alarm2[k]) ? JSON.parse(alarm2[k]) : alarm2[k];
        if (!_.isEqual(idsA, idsB)) {
          return false;
        }
      } else if (alarm[k] && alarm2[k] && _.isEqual(alarm[k], alarm2[k]) ||
        (!_.has(alarm, k) || alarm[k] === undefined) && (!_.has(alarm2, k) || alarm2[k] === undefined)) {

      } else {
        return false;
      }
    }

    return true;
  }

  getExpirationTime() {
    return fc.getTimingConfig("alarm.cooldown") || 15 * 60; // 15 minutes
  }

  isOutbound() {
    if ("p.local_is_client" in this) {
      if (this["p.local_is_client"] === "1") {
        return true;
      } else {
        return false;
      }
    } else {
      return false;
    }
  }

  isInbound() {
    if ("p.local_is_client" in this) {
      if (this["p.local_is_client"] === "1") {
        return false;
      } else {
        return true;
      }
    } else {
      return false;
    }
  }

  isAutoBlock() {
    return this.result === "block" &&
      this.result_method === "auto";
  }

  redisfy() {
    const obj = Object.assign({}, this)

    for (const f in obj) {
      // this deletes '', null, undefined
      if (!obj[f] && obj[f] !== false && obj[f] !== 0) delete obj[f]

      if (obj[f] instanceof Object) obj[f] = JSON.stringify(obj[f])
    }

    return obj
  }

  async onGenerated() {
    // no shell: the aid stays a value whatever it holds
    await execFile('run-parts', [`${f.getUserConfigFolder()}/post_alarm_generated.d/`], { env: Object.assign({}, process.env, { ALARM_ID: String(this.aid) }) });
  }

  async getDevice() {
    if (this['p.device.guid']) {
      const IdentityManager = require('../net2/IdentityManager.js');
      return IdentityManager.getIdentityByGUID(this['p.device.guid']);
    } else if (this['p.device.mac']) {
      const HostManager = require('../net2/HostManager.js')
      const hm = new HostManager()
      const host = await hm.getHostAsync(this["p.device.mac"], true)
      if (host)
        await host.loadPolicyAsync();
      return host
    } else
      return null
  }

  getNotifPolicyKey() {
    return this.type;
  }

  getExceptionAlarmType() {
    return this.type;
  }
}


class NewDeviceAlarm extends Alarm {
  constructor(timestamp, device, info) {
    super("ALARM_NEW_DEVICE", timestamp, device, info);
  }

  isUserSuffixSupportedInNotification() {
    return false;
  }

  keysToCompareForDedup() {
    return ["p.device.mac"];
  }

  // a quarantine alarm is not a repeat of the discovery alarm, and a device put back into quarantine
  // after a move is reported every time. p.quarantine is a number when new and a string out of redis
  isDup(alarm) {
    if (this["p.quarantine.move"] == "1")
      return false;
    return super.isDup(alarm) && (alarm["p.quarantine"] == "1") == (this["p.quarantine"] == "1");
  }

  localizedNotificationContentKey() {
    //default key: newalarm.message.ALARM_NEW_DEVICE
    //in case added to the Quarantine Group: newalarm.message.ALARM_NEW_DEVICE.block
    //in case the device is using Private Address: newalarm.message.ALARM_NEW_DEVICE.private
    //in case the device is using Private address and added into the Quarantine Group: newalarm.message.ALARM_NEW_DEVICE.block.private
    let key = super.localizedNotificationContentKey();
    const isPrivateMac = this["p.device.mac"] && hostTool.isPrivateMacAddress(this["p.device.mac"]);

    // it should be a number, but converted to a string after retrieved from redis
    if (this["p.quarantine"] == "1") {
      key += ".block";
      if (isPrivateMac) {
        key += ".private"
      }
    } else if(isPrivateMac) {
      key += ".private";
    }
    return key
  }

  localizedNotificationContentArray() {
    return [this["p.device.name"], this["p.device.ip"], this["p.intf.desc"] || "" ];
  }
}

class DeviceBackOnlineAlarm extends Alarm {
  constructor(timestamp, device, info) {
    super("ALARM_DEVICE_BACK_ONLINE", timestamp, device, info);
  }

  keysToCompareForDedup() {
    return ["p.device.mac"];
  }

  getNotifKeyPrefix() {
    return `${super.getNotifKeyPrefix()}.v2`;
  }

  localizedNotificationContentArray() {
    const result = [this["p.device.name"], this["p.device.ip"], moment(this.timestamp * 1000).tz(sysManager.getTimezone()).format('LT')];
    const username = this.getUserName();
    if (username)
      result.push(username);
    return result;
  }
}

class DeviceOfflineAlarm extends Alarm {
  constructor(timestamp, device, info) {
    super("ALARM_DEVICE_OFFLINE", timestamp, device, info);
    if (info && info["p.device.lastSeen"]) {
      this['p.device.lastSeenTimezone'] = moment(info["p.device.lastSeen"] * 1000).tz(sysManager.getTimezone()).format('LT')
    }
  }

  keysToCompareForDedup() {
    return ["p.device.mac"];
  }

  localizedNotificationContentArray() {
    const result = [this["p.device.name"], this["p.device.ip"], this["p.device.lastSeenTimezone"]];
    const username = this.getUserName();
    if (username)
      result.push(username);
    return result;
  }
}

class SpoofingDeviceAlarm extends Alarm {
  constructor(timestamp, device, info) {
    super("ALARM_SPOOFING_DEVICE", timestamp, device, info);
  }

  keysToCompareForDedup() {
    return ["p.device.mac", "p.device.name", "p.device.ip", "p.intf.id", Constants.TAG_TYPE_MAP.user.alarmIdKey];
  }

  localizedNotificationContentArray() {
    return [this["p.device.name"], this["p.device.ip"]];
  }
  isSecurityAlarm(){
    return true;
  }
}

// cooldown set by the sender
class SenderCooldownAlarm extends Alarm {
  getExpirationTime() {
    return this["p.cooldown"] || 900;
  }
}

class CustomizedAlarm extends SenderCooldownAlarm {
  constructor(timestamp, device, info) {
    super("ALARM_CUSTOMIZED", timestamp, device, info);
  }

  keysToCompareForDedup() {
    return ["p.local.uid", "p.remote.uid", "p.pid"];
  }

  requiredKeys() {
    return ["p.device.ip", "p.dest.ip", "p.pid", "p.local.uid", "p.remote.uid"];
  }

  localizedNotificationContentArray() {
    if (this["p.notif.message"])
      return [this["p.notif.message"]];
    
    if (this["p.local_is_client"] == "1") {
      const message = `${this["p.device.name"] || this["p.device.ip"]} accessed ${this["p.dest.name"] || this["p.dest.ip"]}`;
      return [message];
    } else {
      const message = `${this["p.dest.name"] || this["p.dest.ip"]} accessed ${this["p.device.name"] || this["p.device.ip"]}`;
      return [message];
    }
  }
}

class CustomizedSecurityAlarm extends SenderCooldownAlarm {
  constructor(timestamp, device, info) {
    super("ALARM_CUSTOMIZED_SECURITY", timestamp, device, info);
    if (this['p.event.ts']) {
      this["p.event.timestampTimezone"] = moment(this['p.event.ts'] * 1000).tz(sysManager.getTimezone()).format("LT")
    }
    this["p.showMap"] = false;
  }

  keysToCompareForDedup() {
    return ["p.description"];
  }

  requiredKeys() {
    return ["p.device.ip", "p.dest.name", "p.description"];
  }

  isSecurityAlarm() {
    if (this["p.msp.type"] || this["p.noticeType"]) return true; // created by msp
    return false;
  }

  localizedNotificationContentKey() {
    let key = `notif.content.${this.getNotifKeyPrefix()}`;
    const username = this.getUserName();
    if (username)
      key = `${key}.user`;
    const suffix = this.getIdentitySuffix();
    if (suffix)
      key = `${key}${suffix}`;
    return key;
  }

  localizedNotificationContentArray() {
    const result = [ this["p.device.name"],  this["p.dest.name"], this["p.event.timestampTimezone"]];
    const username = this.getUserName();
    if (username)
      result.push(username);
    return result;
  }
}

// title and message come from MSP
class CustomizedMspAlarm extends SenderCooldownAlarm {
  constructor(timestamp, device, info) {
    super("ALARM_CUSTOMIZED_MSP", timestamp, device, info);
    this["p.showMap"] = false;
  }

  // MSP already decided on it
  needCloudArbitration() {
    return false;
  }

  // the sender decides what is the same event, whatever the device
  keysToCompareForDedup() {
    return ["p.msp.ext.type", "p.msp.ext.id"];
  }

  requiredKeys() {
    return ["p.notif.title", "p.notif.message", "p.msp.ext.type", "p.msp.ext.id"];
  }

  // MSP text stays as is
  isRawStringKey(key) {
    return key === "message" || key.startsWith("p.notif.") || key.startsWith("p.msp.ext.");
  }

  plainNotification() {
    return { title: this["p.notif.title"], body: this["p.notif.message"] };
  }

  // the msp fields a push carries: strings of at most 64 characters, in key order, while the keys and values add up to
  // at most 512 bytes; the alarm keeps them all
  mspExtForPush() {
    const out = {};
    let bytes = 0;
    for (const key of Object.keys(this).filter(k => k.startsWith("p.msp.ext.")).sort()) {
      const value = this[key];
      if (!_.isString(value) || value.length > 64) continue;
      const size = Buffer.byteLength(key) + Buffer.byteLength(value);
      if (bytes + size > 512) continue;
      bytes += size;
      out[key] = value;
    }
    return out;
  }
}

class SuricataNoticeAlarm extends SenderCooldownAlarm {
  constructor(timestamp, device, info) {
    super("ALARM_SURICATA_NOTICE", timestamp, device, info);
    if (this['p.event.ts']) {
      this["p.event.timestampTimezone"] = moment(this['p.event.ts'] * 1000).tz(sysManager.getTimezone()).format("LT")
    }
    this["p.showMap"] = false;
  }

  needPolicyMatch() {
    return true;
  }

  keysToCompareForDedup() {
    return ["p.message"];
  }

  requiredKeys() {
    return ["p.device.ip", "p.dest.name", "p.message", "p.suricata.extra.classtype", "p.suricata.extra.classtypeDesc", "p.suricata.extra.cause"];
  }

  // suricata notice alarm will be muted by ALARM_INTEL exception
  isSecurityAlarm() {
    return true;
  }
  
  getNotifKeyPrefix() {
    let prefix = super.getNotifKeyPrefix();

    if (this.isInbound()) {
      prefix += ".INBOUND";
    } else if (this.isOutbound()) {
      prefix += ".OUTBOUND";
    }

    if (this.isAutoBlock()) {
      prefix += ".AUTOBLOCK";
    }
    return prefix;
  }

  localizedNotificationContentArray() {
    const deviceName = this.getDeviceNameInNotification();
    const result = [ deviceName,  this["p.dest.name"], this["p.suricata.extra.classtypeDesc"], this["p.event.timestampTimezone"]];
    const username = this.getUserName();
    if (username)
      result.push(username);
    return result;
  }

  localizedMessage() {
    return this["p.message"]; // p.message is rendered by mustache in SuricataDetect
  }

  // mute from suricata notice alarm will create an exception for ALARM_INTEL
  getExceptionAlarmType() {
    return "ALARM_INTEL";
  }

  // suppress notification of intel alarm should also apply to suricata notice alarm
  getNotifPolicyKey() {
    return "ALARM_INTEL";
  }
}

// an abnormal connection finding of zssids (aca.log) that a rule of AcaLogPlugin turned into an alarm
class AcaAlarm extends Alarm {
  constructor(timestamp, device, info) {
    super("ALARM_ACA", timestamp, device, info);
    this["p.showMap"] = false;
  }

  // the evidence can list LAN addresses, which must not go to the cloud
  needCloudArbitration() {
    return false;
  }

  // a blocked flow raises no alarm, but a scan has no destination and a device-wide internet block misses its LAN targets
  needPolicyMatch() {
    if (this["p.aca.skipPolicyMatch"]) {
      return false;
    }
    if (this["p.dest.ip"] || this["p.dest.name"]) {
      return true;
    }
    return false;
  }

  // muted and notified together with the other security alarms, like the IDS alarms
  isSecurityAlarm() {
    return true;
  }

  getNotifPolicyKey() {
    return "ALARM_INTEL";
  }

  keysToCompareForDedup() {
    return ["p.aca.dedup"];
  }

  requiredKeys() {
    return ["p.device.ip", "p.aca.type", "p.aca.message", "p.aca.dedup"];
  }

  // the rule's own cooldown runs in AcaLogPlugin, this only stops repeats within the hour
  getExpirationTime() {
    return 3600;
  }

  // a new country has its own sentence with the country's name, other findings show dap or zssids' message
  getI18NCategory() {
    if (this["p.aca.type"] !== "new_country") {
      return super.getI18NCategory();
    }

    let evidence = this["p.aca.evidence"];
    if (_.isString(evidence)) {
      evidence = JSON.parse(evidence);
    }
    this["p.aca.countryLocalized"] = getCountryName(evidence.country) || evidence.country;
    if (evidence.blocked) {
      return `${this.type}_NEW_COUNTRY_BLOCKED`;
    }
    return `${this.type}_NEW_COUNTRY`;
  }

  localizedNotificationContentArray() {
    return [this.getDeviceNameInNotification(), this["p.aca.message"]];
  }
}

class VPNClientConnectionAlarm extends Alarm {
  constructor(timestamp, device, info) {
    super("ALARM_VPN_CLIENT_CONNECTION", timestamp, device, info);
  }

  keysToCompareForDedup() {
    return ["p.dest.ip", "p.vpnType", "p.device.mac"]; // p.deivce.mac is the guid of the VPN client
  }

  requiredKeys() {
    return ["p.dest.ip"];
  }

  getExpirationTime() {
    // for vpn client connection activities, only generate one alarm every 4 hours.
    return fc.getTimingConfig("alarm.vpn_client_connection.cooldown") || 60 * 60 * 4;
  }

  localizedNotificationContentArray() {
    const result = [this["p.dest.ip"], this["p.device.name"] === Constants.DEFAULT_VPN_PROFILE_CN ? "" : this["p.device.name"]];
    const username = this.getUserName();
    if (username)
      result.push(username);
    return result;
  }
}

const VPN_PROTOCOL_SUFFIX_MAPPING = {
  "openvpn": "ovpn",
  "wireguard": "wgvpn",
  "amneziawg": "awgvpn"
};

function setVpnAlarmFields(alarm, info) {
  if (info && info["p.vpn.subtype"]) {
    let subtype = (['s2s', 'cs', 'openvpn'].indexOf(info["p.vpn.subtype"]) !== -1) ? info["p.vpn.subtype"] : 'openvpn';
    alarm['p.vpn.subtypename'] = i18n.__(`VPN_SUBTYPE_${subtype}`);
  }
  if (alarm.timestamp) {
    alarm["p.timestampTimezone"] = moment(alarm.timestamp * 1000).tz(sysManager.getTimezone()).format("LT")
  }
}

const isTrue = (value) => value === true || value === 'true';

// event label -> usage field under p.vpn.* or p.vwg.*, the fields come from HostManager.getVpnUsage
const VPN_USAGE_LABELS = { devices: 'devicecount', hardRoutes: 'hardRoutes', softRoutes: 'softRoutes', doh: 'dohApplied', unbound: 'unboundApplied' };

function vpnUsageFields(prefix, usage) {
  const fields = {};
  for (const field of Object.values(VPN_USAGE_LABELS))
    fields[`p.${prefix}.${field}`] = usage[field];
  return fields;
}

// a usage field missing on an alarm from an older version is left out, not reported as 0
function vpnActionEvent(alarm, actionType, prefix, idLabels) {
  const labels = Object.assign({ aid: String(alarm.aid) }, idLabels);
  for (const [label, field] of Object.entries(VPN_USAGE_LABELS)) {
    const value = alarm[`p.${prefix}.${field}`];
    if (!_.isNil(value))
      labels[label] = Number(value);
  }
  // same loose check as the alarm's own kill switch content
  const strictVPN = alarm[`p.${prefix}.strictvpn`];
  labels.strictVPN = (strictVPN == true || strictVPN == 'true') ? 1 : 0;
  return { action_type: actionType, action_value: 1, labels };
}

class VPNRestoreAlarm extends Alarm {
  constructor(timestamp, device, info) {
    super("ALARM_VPN_RESTORE", timestamp, device, info);
    setVpnAlarmFields(this, info);
  }

  // an MSP-synced alarm is not checked against the knob before it gets here
  shouldGenerateEvent() {
    return fc.isFeatureOn(Constants.FEATURE_VPN_RESTORE);
  }

  toActionEvent() {
    return vpnActionEvent(this, 'alarm_vpn_restore', 'vpn', { vpn: this['p.vpn.profileid'], name: this['p.vpn.displayname'] });
  }

  keysToCompareForDedup() {
    return ["p.vpn.profileid"];
  }

  requiredKeys() {
    return ["p.vpn.profileid"];
  }

  getExpirationTime() {
    return fc.getTimingConfig("alarm.vpn_connect.cooldown") || 60 * 5;
  }

  localizedNotificationTitleKey() {
    let key = super.localizedNotificationTitleKey();

    if (fc.isFeatureOn('alarm_vpnclient_internet_pause')
      && (this['p.vpn.overrideDefaultRoute'] === true || this['p.vpn.overrideDefaultRoute'] == 'true')
    ) {
      key += '.RESUME';
    }


    return key;
  }

  localizedNotificationContentKey() {
    let key = super.localizedNotificationContentKey();

    const protocol = this["p.vpn.protocol"];
    let suffix = null;
    if (protocol) {
      if (VPN_PROTOCOL_SUFFIX_MAPPING[protocol]) {
        key += ".vpn"
        suffix = VPN_PROTOCOL_SUFFIX_MAPPING[protocol];
      } else {
        key += ".vpn";
        suffix = protocol;
      }
    }
    key += "." + (this["p.vpn.subtype"] || "cs");

    if (fc.isFeatureOn('alarm_vpnclient_internet_pause')
      && (this['p.vpn.overrideDefaultRoute'] === true || this['p.vpn.overrideDefaultRoute'] == 'true')
    ) {
      key += '.RESUME';
    }

    if (suffix)
      key += "." + suffix;

    return key;
  }

  localizedNotificationContentArray() {
    return [this["p.vpn.displayname"], this["p.timestampTimezone"], this["p.vpn.devicecount"]];
  }
}

class VPNDisconnectAlarm extends Alarm {
  constructor(timestamp, device, info) {
    super("ALARM_VPN_DISCONNECT", timestamp, device, info);
    setVpnAlarmFields(this, info);
  }

  shouldGenerateEvent() {
    return fc.isFeatureOn(Constants.FEATURE_VPN_DISCONNECT);
  }

  toActionEvent() {
    return vpnActionEvent(this, 'alarm_vpn_disconnect', 'vpn', { vpn: this['p.vpn.profileid'], name: this['p.vpn.displayname'] });
  }

  getI18NCategory() {
    let category = super.getI18NCategory();
    return category;
  }

  getNotifType() {
    let notify_type = super.getNotifType();
    return notify_type;
  }

  keysToCompareForDedup() {
    return ["p.vpn.profileid"];
  }

  requiredKeys() {
    return ["p.vpn.profileid"];
  }

  getExpirationTime() {
    return fc.getTimingConfig("alarm.vpn_connect.cooldown") || 60 * 5;
  }

  localizedNotificationContentKey() {
    let key = super.localizedNotificationContentKey();

    const protocol = this["p.vpn.protocol"];
    let suffix = null;
    if (protocol) {
      if (VPN_PROTOCOL_SUFFIX_MAPPING[protocol]) {
        key += ".vpn"
        suffix = VPN_PROTOCOL_SUFFIX_MAPPING[protocol];
      } else {
        key += ".vpn";
        suffix = protocol;
      }
    }
    key += "." + (this["p.vpn.subtype"] || "cs");

    if (fc.isFeatureOn('alarm_vpnclient_internet_pause')
      && (this['p.vpn.overrideDefaultRoute'] === true || this['p.vpn.overrideDefaultRoute'] == 'true')
    ) {
      if (this['p.vpn.strictvpn'] === true || this['p.vpn.strictvpn'] == 'true') {
        key += '.PAUSE';
      } else {
        key += '.FALLBACK';
      }
    }

    if (suffix)
      key += "." + suffix;

    return key;
  }

  localizedNotificationTitleKey() {
    let key = super.localizedNotificationTitleKey();

    if (fc.isFeatureOn('alarm_vpnclient_internet_pause')
      && (this['p.vpn.overrideDefaultRoute'] === true || this['p.vpn.overrideDefaultRoute'] == 'true')
    ) {
      if (this['p.vpn.strictvpn'] === true || this['p.vpn.strictvpn'] == 'true') {
        key += '.PAUSE';
      } else {
        key += '.FALLBACK';
      }
    }

    return key;
  }

  localizedNotificationContentArray() {
    return [this["p.vpn.displayname"], this["p.timestampTimezone"], this["p.vpn.devicecount"]];
  }
}

class VulnerabilityAlarm extends Alarm {
  constructor(timestamp, device, vulnerabilityID, info) {
    super("ALARM_VULNERABILITY", timestamp, device, info);
    this["p.vid"] = vulnerabilityID;
  }

  needPolicyMatch(){
    return true;
  }
  isSecurityAlarm(){
    return true;
  }

  getI18NCategory() {
    return util.format("%s_%s", this.type, this["p.vid"]);
  }

  localizedNotificationContentKey() {
    return `notif.content.${this.type}.${this["p.vid"]}`;
  }

  localizedNotificationContentArray() {
    return [this["p.device.name"], this["p.device.ip"]];
  }

  isDup(alarm) {
    if (!super.isDup(alarm))
      return false;

    if (alarm["p.vid"] === this["p.vid"]) {
      return true;
    }

    return false;
  }
}

const NOTICE_TYPES_WITH_TITLE = new Set([
  'SSL::Invalid_Server_Cert',
  'SSH::Password_Guessing',
  'Scan::Port_Scan',
  'Heartbleed::SSL_Heartbeat_Attack',
  'Heartbleed::SSL_Heartbeat_Attack_Success',
]);

// redis stores every field as a string, jsonToAlarm turns these back into numbers
const numberKeys = new Set([
  'p.dest.asn',
  'p.vpn.hardRoutes', 'p.vpn.softRoutes', 'p.vpn.dohApplied', 'p.vpn.unboundApplied',
  'p.vwg.hardRoutes', 'p.vwg.softRoutes', 'p.vwg.dohApplied', 'p.vwg.unboundApplied',
]);

class BroNoticeAlarm extends Alarm {
  constructor(timestamp, device, notice, message, info) {
    super("ALARM_BRO_NOTICE", timestamp, device, info);
    this["p.noticeType"] = notice;
    this["p.message"] = message;
  }

  isDup(alarm) {
    let alarm2 = this;
    if (alarm['p.noticeType'] != alarm2['p.noticeType']) {
      return false;
    }
    const failedIssuer = _.get(alarm2, ['p.dest.ssl.validation_failed_cert', 'issuer']);
    // one alarm per device per failing CA, whichever server it was hit through; dest ip when either CA is unknown
    if (alarm2['p.noticeType'] == 'SSL::Invalid_Server_Cert' && failedIssuer && _.get(alarm, ['p.dest.ssl.validation_failed_cert', 'issuer'])) {
      // a DN object, parsed back from its JSON string when an earlier alarm is loaded
      return alarm['p.device.ip'] == alarm2['p.device.ip'] && _.isEqual(alarm['p.dest.ssl.validation_failed_cert'].issuer, failedIssuer);
    }
    if (alarm['p.dest.ip'] != alarm2['p.dest.ip'] || alarm['p.device.ip'] != alarm2['p.device.ip']) {
      return false;
    }
    return true;
  }
  getExpirationTime() {
    if (this['p.noticeType'] == 'SSL::Invalid_Server_Cert')
      return fc.getTimingConfig("alarm.invalidServerCert.cooldown") || 86400
    return fc.getTimingConfig("alarm.sshPwdGuess.cooldown") || 60 * 60
  }

  shouldGenerateEvent() {
    return this['p.noticeType'] == 'SSL::Invalid_Server_Cert';
  }

  shouldGenerateAlarm() {
    return !this.shouldGenerateEvent();
  }

  toActionEvent() {
    if (!this.shouldGenerateEvent())
      return null;
    const labels = {
      aid: this.aid,
      device: this['p.device.mac'],
      deviceName: this.getDeviceNameInNotification(),
      dest: this['p.dest.name'],
      error: this['p.dest.ssl.validation_status'],
    };
    const user = this.getUserName();
    if (user)
      labels.user = user;
    return { action_type: 'alarm_invalid_cert', action_value: 1, labels };
  }

  needPolicyMatch(){
    return true;
  }
  isSecurityAlarm(){
    return true;
  }

  keysToCompareForDedup() {
    return ["p.message", "p.device.name"];
  }

  requiredKeys() {
    return [];
  }

  localizedMessage() {
    return this["p.message"]; // use bro content as basic localized message, usually app side should use it's own messaging template
  }

  getI18NCategory() {
    let category = this.type;

    category = `${category}_${this["p.noticeType"]}`;

    category = suffixAutoBlock(this, category)

    // fallback if localization for this special bro type does not exist
    if (`NOTIF_${category}` === i18n.__(`NOTIF_${category}`)) {
      category = this.type;
    }

    return category;
  }

  localizedNotificationTitleKey() {
    if (NOTICE_TYPES_WITH_TITLE.has(this["p.noticeType"]))
      return `notif.title.${this.getNoticeKeyBase()}`;
    return super.localizedNotificationTitleKey();
  }

  getNoticeKeyBase() {
    return `${super.getNotifKeyPrefix()}.${this["p.noticeType"]}`;
  }

  getNotifKeyPrefix() {
    if (this["p.noticeType"]) {
      let prefix = this.getNoticeKeyBase();
      if (this["p.noticeType"] === "TeamCymruMalwareHashRegistry::Match")
        prefix += ".v2";
      if (this["p.local_is_client"] != undefined) {
        if (this["p.local_is_client"] != "1") {
          prefix += ".inbound";
        } else {
          prefix += ".outbound";
        }
      }
      if (this["p.noticeType"] == "Scan::Port_Scan") {
        if (this["p.dest.name"] != this["p.dest.ip"]) {
          prefix += ".internal";
        }
      }
      return prefix;
    } else {
      return super.getNotifKeyPrefix();
    }
  }

  localizedNotificationContentArray() {
    const deviceName = this.getDeviceNameInNotification();
    const result = [deviceName, this["p.device.ip"], this["p.dest.name"]];
    const username = this.getUserName();
    result.push(username);
    if (this["p.noticeType"] === "TeamCymruMalwareHashRegistry::Match")
      result.push(this["p.file.type"] || "");
    return result;
  }
}

class IntelReportAlarm extends Alarm {
  constructor(timestamp, device, info) {
    super("ALARM_INTEL_REPORT", timestamp, device, info);
  }

  needPolicyMatch(){
    return true;
  }

  getI18NCategory() {
    return "ALARM_INTEL_REPORT";

    if (Number(this["p.attempts"]) === 1) {
      return "ALARM_INTEL_REPORT";
    } else {
      return "ALARM_INTEL_REPORT_N";
    }
  }

  requiredKeys() {
    return [];
  }
}

class IntelAlarm extends Alarm {
  constructor(timestamp, device, severity, info) {
    super("ALARM_INTEL", timestamp, device, info);
    this["p.severity"] = severity;
    this["p.dest.readableName"] = this.getReadableDestination();
  }
  needPolicyMatch(){
    return true;
  }
  isSecurityAlarm(){
    return true;
  }

  getI18NCategory() {
    this["p.dest.readableName"] = this.getReadableDestination()

    let category = "ALARM_INTEL";

    if ("p.dest.url" in this) {
      category = "ALARM_URL_INTEL";
    }

    if (this["p.source"] === 'firewalla_intel' && this["p.security.primaryReason"])
      category = 'FW_INTEL_' + category;

    category = suffixDirection(this, category);
    category = suffixAutoBlock(this, category)

    return category;
  }

  getReadableDestination() {
    const name = this["p.dest.name"];
    const port = this["p.dest.port"];
    const url = this["p.dest.url"];

    if (url) {
      return url;
    } else if (name && port) {
      if (port == 80) {
        return `http://${name}`
      } else if (port == 443) {
        return `https://${name}`
      } else {
        return `${name}:${port}`
      }
    } else {
      if (name) {
        return name
      } else {
        return this["p.dest.ip"]
      }
    }
  }

  keysToCompareForDedup() {
    const keys = ["p.device.mac", "p.dest.name", "p.dest.port", "p.intf.id", Constants.TAG_TYPE_MAP.user.alarmIdKey];
    const url = this["p.dest.url"];
    if (url) keys.push("p.dest.url")

    return keys
  }

  getNotifKeyPrefix() {
    let prefix = super.getNotifKeyPrefix();

    if (this.isInbound()) {
      prefix += ".INBOUND";
    } else if (this.isOutbound()) {
      prefix += ".OUTBOUND";
    }

    if (this.isAutoBlock()) {
      prefix += ".AUTOBLOCK";
    }
    return prefix;
  }

  localizedNotificationContentArray() {
    // device name
    // dest name
    // dest category
    // device port
    // device url
    const deviceName = this.getDeviceNameInNotification();

    const result = [deviceName,
    this.getReadableDestination(),
    this["p.security.primaryReason"] || "malicious",
    this["p.device.port"],
    this["p.device.url"]];
    const username = this.getUserName();
    if (username)
      result.push(username);
    return result;
  }
}

class OutboundAlarm extends Alarm {

  constructor(type, timestamp, device, destinationID, info) {
    super(type, timestamp, device, info);
    // p.dest.id looks like a total redundent field, p.dest.name should be able to repleace it
    // none of the clients seems to be actually using it either, 11-05-20
    this['p.dest.name'] = destinationID;
    this["p.dest.id"] = destinationID;
    if (this.timestamp) {
      this["p.timestampTimezone"] = moment(this.timestamp * 1000).tz(sysManager.getTimezone()).format("LT")
    }
  }

  needPolicyMatch(){
    return true;
  }

  requiredKeys() {
    return super.requiredKeys().concat(['p.dest.name']);
  }

  getDestinationHostname() {
    return this["p.dest.hostname"];
  }

  setDestinationHostname(hostname) {
    this["p.dest.hostname"] = hostname;
  }

  getDestinationName() {
    return this["p.dest.name"];
  }

  setDestinationName(name) {
    this["p.dest.name"] = name;
  }

  setDestinationIPAddress(ip) {
    this["p.dest.ip"] = ip;
  }

  getDestinationIPAddress() {
    return this["p.dest.ip"];
  }

  getDomainSuffixKey() {
    if (this["p.dest.name.suffix"]) return "p.dest.name.suffix";
    if (this["p.dest.domain"]) return "p.dest.domain";
    return "p.dest.name";
  }

  keysToCompareForDedup() {
    return ["p.device.mac", this.isAppSupported() && this.getAppName() ? "p.dest.app" : this.getDomainSuffixKey(),
            "p.intf.id", Constants.TAG_TYPE_MAP.user.alarmIdKey];
  }
}

class AbnormalBandwidthUsageAlarm extends Alarm {
  constructor(timestamp, device, info) {
    super("ALARM_ABNORMAL_BANDWIDTH_USAGE", timestamp, device, info);
  }
  localizedNotificationContentArray() {
    const result = [
      this["p.device.name"],
      this["p.totalUsage.humansize"],
      this["p.duration"],
      this["p.percentage"]
    ];
    const username = this.getUserName();
    if (username)
      result.push(username);
    return result;
  }
}

class OverDataPlanUsageAlarm extends Alarm {
  constructor(timestamp, device, info) {
    super("ALARM_OVER_DATA_PLAN_USAGE", timestamp, device, info);
  }
  isDup(alarm) {
    let alarm2 = this;
    if (alarm.type !== alarm2.type) {
      return false;
    }
    if (alarm['p.monthly.endts'] != alarm2['p.monthly.endts'] || alarm['p.alarm.level'] != alarm2['p.alarm.level'] || alarm['p.wan.uuid'] != alarm2['p.wan.uuid'] || alarm['p.planUsage'] != alarm2['p.planUsage']) {
      return false;
    }
    return true;
  }
  getExpirationTime() {
    return fc.getTimingConfig("alarm.data_plan_alarm.cooldown") || 60 * 60 * 24 * 30
  }
  requiredKeys() {
    return [];
  }

  localizedNotificationContentKey() {
    return `notif.content.ALARM_OVER_DATA_PLAN_USAGE${this["p.wan.name"] ? ".multi.wan" : ""}`;
  }

  localizedNotificationContentArray() {
    const result = [this["p.percentage"],
      this["p.totalUsage.humansize"],
      this["p.planUsage.humansize"]
    ];
    if (this["p.wan.name"]) {
      result.push(this["p.wan.name"]);
    }
    return result;
  }
}

class AbnormalUploadAlarm extends OutboundAlarm {
  constructor(timestamp, device, destID, info) {
    super("ALARM_LARGE_UPLOAD", timestamp, device, destID, info);
  }

  getI18NCategory() {
    let category = "ALARM_LARGE_UPLOAD";

    category = suffixDirection(this, category);

    return category
  }

  getNotificationCategory() {
    let category = super.getNotificationCategory()

    if (this["p.dest.name"] === this["p.dest.ip"]) {
      const countryName = getCountryName(this["p.dest.country"])
      if (countryName) {
        this["p.dest.countryLocalized"] = countryName
        category = category + "_COUNTRY"
      }
    }

    return category
  }

  getExpirationTime() {
    // for upload activity, only generate one alarm every 4 hours.
    return fc.getTimingConfig("alarm.large_upload.cooldown") || 60 * 60 * 4
  }

  getNotifKeyPrefix() {
    if (this["p.local_is_client"] === "0")
      return `${super.getNotifKeyPrefix()}.inbound`;
    else
      return super.getNotifKeyPrefix();
  }

  localizedNotificationContentArray() {
    const deviceName = this.getDeviceNameInNotification();
    const result = [
      deviceName,
      this["p.transfer.outbound.humansize"],
      this["p.dest.name"],
      this["p.timestampTimezone"],
      getCountryName(this["p.dest.country"]),
    ];
    const username = this.getUserName();
    if (username)
      result.push(username);
    return result;
  }

}

class LargeUploadAlarm extends OutboundAlarm {
  constructor(timestamp, device, destID, info) {
    super("ALARM_LARGE_UPLOAD_2", timestamp, device, destID, info);
  }

  getI18NCategory() {
    let category = "ALARM_LARGE_UPLOAD_2";

    category = suffixDirection(this, category);

    return category
  }

  getNotificationCategory() {
    let category = super.getNotificationCategory()

    if (this["p.dest.name"] === this["p.dest.ip"]) {
      const countryName = getCountryName(this["p.dest.country"])
      if (countryName) {
        this["p.dest.countryLocalized"] = countryName
        category = category + "_COUNTRY"
      }
    }

    return category
  }


  getExpirationTime() {
    // for upload activity, only generate one alarm every 4 hours.
    return fc.getTimingConfig("alarm.large_upload.cooldown") || 60 * 60 * 4
  }

  getNotifKeyPrefix() {
    if (this["p.local_is_client"] === "0")
      return `${super.getNotifKeyPrefix()}.inbound`;
    else
      return super.getNotifKeyPrefix();
  }

  localizedNotificationContentArray() {
    const deviceName = this.getDeviceNameInNotification();
    const result = [
      deviceName,
      this["p.transfer.outbound.humansize"],
      this["p.dest.name"],
      this["p.timestampTimezone"],
      getCountryName(this["p.dest.country"]),
    ];
    const username = this.getUserName();
    if (username)
      result.push(username);
    return result;
  }

}

class VideoAlarm extends OutboundAlarm {
  constructor(timestamp, device, videoID, info) {
    super("ALARM_VIDEO", timestamp, device, videoID, info);
    this["p.showMap"] = false;
  }

  localizedNotificationContentArray() {
    const deviceName = this.getDeviceNameInNotification();
    const result = [deviceName];
    const dest = this.getAppName() || this["p.dest.name"];
    result.push(dest);
    const username = this.getUserName();
    if (username)
      result.push(username);
    return result;
  }

  isAppSupported() {
    return true;
  }
}

class GameAlarm extends OutboundAlarm {
  constructor(timestamp, device, gameID, info) {
    super("ALARM_GAME", timestamp, device, gameID, info);
    this["p.showMap"] = false;
  }

  localizedNotificationContentArray() {
    const deviceName = this.getDeviceNameInNotification();
    const result = [deviceName];
    const dest = this.getAppName() || this["p.dest.name"];
    result.push(dest);
    const username = this.getUserName();
    if (username)
      result.push(username);
    return result;
  }

  isAppSupported() {
    return true;
  }
}

class PornAlarm extends OutboundAlarm {
  constructor(timestamp, device, pornID, info) {
    super("ALARM_PORN", timestamp, device, pornID, info);
    this["p.showMap"] = false;
  }

  localizedNotificationContentArray() {
    const deviceName = this.getDeviceNameInNotification();
    const result = [deviceName];
    // although there is no application for porn, but still follow the same logic
    const dest = this.getAppName() || this["p.dest.name"];
    result.push(dest);
    const username = this.getUserName();
    if (username)
      result.push(username);
    return result;
  }
}

class VpnAlarm extends OutboundAlarm {
  constructor(timestamp, device, vpnID, info) {
    super("ALARM_VPN", timestamp, device, vpnID, info);
    this["p.showMap"] = false;
  }

  localizedNotificationContentArray() {
    const deviceName = this.getDeviceNameInNotification();
    return [deviceName, this["p.dest.name"]];
  }
}

class SubnetAlarm extends Alarm {
  constructor(timestamp, device, info) {
    super("ALARM_SUBNET", timestamp, device, info);
    this["p.showMap"] = false;
  }

  keysToCompareForDedup() {
    return ["p.device.mac", "p.device.ip", "p.subnet.length"];
  }

  getExpirationTime() {
    return fc.getTimingConfig("alarm.subnet.cooldown") || 30 * 24 * 60 * 60;
  }
}

class WeakPasswordAlarm extends Alarm {
  constructor(timestamp, device, info) {
    super('ALARM_WEAK_PASSWORD', timestamp, device, info);
    this['p.showMap'] = false;
  }

  keysToCompareForDedup() {
    return ['p.device.ip', 'p.open.protocol', 'p.open.port', 'p.weakpasswords'];
  }

  requiredKeys() {
    return this.keysToCompareForDedup();
  }

  getExpirationTime() {
    return fc.getTimingConfig('alarm.weak_password.cooldown') || super.getExpirationTime();
  }

  localizedNotificationContentArray() {
    return [this["p.device.name"], this["p.open.protocol"], this["p.open.port"], this["p.open.servicename"], this["p.weakpasswords"]];
  }
}

class OpenPortAlarm extends Alarm {
  constructor(timestamp, device, info) {
    super('ALARM_OPENPORT', timestamp, device, info);
    this['p.showMap'] = false;
  }

  needPolicyMatch(){
    return true;
  }

  keysToCompareForDedup() {
    return ['p.device.ip', 'p.open.protocol', 'p.open.port'];
  }

  requiredKeys() {
    return this.keysToCompareForDedup()
  }

  getExpirationTime() {
    return fc.getTimingConfig('alarm.upnp.cooldown') || super.getExpirationTime();
  }

  localizedNotificationContentArray() {
    return [this["p.device.name"], this["p.open.protocol"], this["p.open.port"], this["p.open.servicename"]];
  }

  isDup(alarm) {
    if (alarm.type === this.type) {
      return super.isDup(alarm);
    }

    if (['ALARM_OPENPORT', 'ALARM_UPNP'].includes(alarm.type)) {
      let compareValue = GetOpenPortAlarmCompareValue(alarm);
      let compareValue2 = GetOpenPortAlarmCompareValue(this);
      return (compareValue == compareValue2);
    }

    return false;
  }
}

class UpnpAlarm extends Alarm {
  constructor(timestamp, device, info) {
    super('ALARM_UPNP', timestamp, device, info);
    this['p.showMap'] = false;
  }

  needPolicyMatch() { return true }

  keysToCompareForDedup() {
    return [
      'p.device.mac',
      'p.upnp.protocol',
      //'p.upnp.public.host', check header of UPNPSensor for details
      //'p.upnp.public.port',
      'p.upnp.private.host',
      'p.upnp.private.port'
    ];
  }

  requiredKeys() {
    return this.keysToCompareForDedup()
  }

  getExpirationTime() {
    return fc.getTimingConfig('alarm.upnp.cooldown') || super.getExpirationTime();
  }

  getNotifKeyPrefix() {
    if (this["p.upnp.expire"] == null)
      return `${super.getNotifKeyPrefix()}.v2.permanently`;
    return `${super.getNotifKeyPrefix()}.v2`;
  }

  localizedNotificationContentArray() {
    const result = [this["p.upnp.protocol"],
      this["p.upnp.private.port"],
      this["p.device.name"],
      this["p.upnp.ttl"],
      this["p.upnp.description"]
    ];
    const username = this.getUserName();
    if (username)
      result.push(username);
    return result;
  }

  isDup(alarm) {
    if (alarm.type === this.type) {
      return super.isDup(alarm);
    }

    if (['ALARM_OPENPORT', 'ALARM_UPNP'].includes(alarm.type)) {
      let compareValue = GetOpenPortAlarmCompareValue(alarm);
      let compareValue2 = GetOpenPortAlarmCompareValue(this);
      return (compareValue == compareValue2);
    }

    return false;
  }
}
class DualWanAlarm extends Alarm {
  constructor(timestamp, device, info) {
    super('ALARM_DUAL_WAN', timestamp, device, info);
    this['p.showMap'] = false;
  }

  keysToCompareForDedup() {
    return [
    ];
  }

  requiredKeys() {
    return this.keysToCompareForDedup()
  }

  getExpirationTime() {
    return fc.getTimingConfig('alarm.dual_wan.cooldown') || super.getExpirationTime();
  }

  // a list here, a JSON string when read back from redis
  getActiveWans() {
    const wan = this["p.active.wans"];
    return _.isString(wan) && validator.isJSON(wan) ? JSON.parse(wan) : wan;
  }

  localizedNotificationContentArray() {
    const wan = this.getActiveWans();

    return [
      this["p.iface.name"],
      _.join(wan, ",")
    ];
  }

  localizedNotificationContentKey() {
    let key = super.localizedNotificationContentKey();

    const wan = this.getActiveWans();

    if (this["p.wan.type"] == "single") {
      if (this["p.ready"] == "false") {
        key += ".lost.all";
      } else {
        key += ".remain.switch";
      }
      return key;
    }

    if (wan && wan.length == 0) {
      key += ".lost.all";
      return key;
    }

    if (this["p.ready"] == "false") {
      if (this["p.wan.switched"] == "true") {
        key += ".lost";
      } else {
        key += ".lost.remain";
      }
    } else {
      // counts can match while a nextHop is down (active backup); firerouter flags every nextHop return as switched, so an unswitched return is a standby backup
      if (wan && this["p.wan.backup.active"] !== "true" && this["p.wan.switched"] == "true" && (!this["p.wan.total"] && wan.length > 1 || this["p.wan.total"] && wan.length === Number(this["p.wan.total"]))) {
        key += ".restore.all";
      } else {
        if (this["p.wan.switched"] == "true") {
          key += ".remain.switch";
        } else {
          key += ".remain";
        }
      }
    }

    return key;
  }

  isDup() {
    return false;
  }
}

// Internet always routes through Virtual WAN Group (overrideDefaultRoute implicitly true)
class VWGConnAlarm extends DualWanAlarm {
  constructor(timestamp, device, info) {
    super(timestamp, device, info);
    this.type = "ALARM_VWG_CONN";
    this['p.showMap'] = false;
    setVpnAlarmFields(this, info);
  }

  shouldGenerateEvent() {
    return fc.isFeatureOn(isTrue(this["p.ready"]) ? Constants.FEATURE_VPN_RESTORE : Constants.FEATURE_VPN_DISCONNECT);
  }

  // the action type does not tell the direction, ready does
  toActionEvent() {
    const idLabels = {
      vwg: this['p.vwg.uuid'],
      name: this['p.vwg.name'],
      vpn: this['p.vpn.profileid'],
      ready: isTrue(this['p.ready']) ? 1 : 0,
      switched: isTrue(this['p.wan.switched']) ? 1 : 0,
    };
    // left out, not 0, when the alarm has no wan list
    const wans = this.getActiveWans();
    if (Array.isArray(wans))
      idLabels.activeWans = wans.length;
    return vpnActionEvent(this, 'alarm_vwg_conn', 'vwg', idLabels);
  }

  getExpirationTime() {
    return fc.getTimingConfig('alarm.vwg_conn.cooldown') || super.getExpirationTime();
  }

  getI18NCategory() {
    let category = super.getI18NCategory();
    if (this["p.vwg.strictvpn"] == true || this["p.vwg.strictvpn"] == "true") {
      category = category + "_KILLSWITCH";
    }
    return category;
  }

  localizedNotificationTitleKey() {
    let key = super.localizedNotificationTitleKey() + (this["p.ready"] == "true" ? "_RESTORE" : "_DISCONNECT");

    if (this["p.vwg.strictvpn"] == false || this["p.vwg.strictvpn"] == "false") {
      key += ".FALLBACK";
    }

    return key;
  }

  getNotifType() {
    let notify_type = super.getNotifType();
    if (this["p.vwg.strictvpn"] == true || this["p.vwg.strictvpn"] == "true") {
      notify_type = notify_type + "_KILLSWITCH";
    }
    return notify_type;
  }

  localizedNotificationContentKey() {
    let key = super.localizedNotificationContentKey();

    const protocol = this["p.vpn.protocol"];
    let suffix = null;
    if (protocol && VPN_PROTOCOL_SUFFIX_MAPPING[protocol]) {
      key += ".vpn"
      suffix = VPN_PROTOCOL_SUFFIX_MAPPING[protocol];
    }
    key += "." + this["p.vpn.subtype"];

    const wan = this.getActiveWans();
    if (wan.length == 0 && (this["p.vwg.strictvpn"] == false || this["p.vwg.strictvpn"] == "false")) {
      key += ".FALLBACK";
    }
    if (suffix)
      key += "." + suffix;

    return key;
  }

  localizedNotificationContentArray() {
    const result = super.localizedNotificationContentArray();
    result.push(...[this["p.timestampTimezone"], this["p.vwg.devicecount"]], this["p.vwg.name"]);
    return result;
  }

  getNotifPolicyKey() {
    // use the same key as vpn client disconnect/restore alarm to control whether notification should be sent
    if (this["p.ready"] == "true") {
      return "ALARM_VPN_RESTORE";
    } else {
      return "ALARM_VPN_DISCONNECT";
    }
  }
}

class ScreenTimeAlarm extends Alarm {
  constructor(timestamp, device, info) {
    super('ALARM_SCREEN_TIME', timestamp, device, info);
    this['p.showMap'] = false;
  }
  keysToCompareForDedup() {
    return ['p.scope','p.threshold','p.timeframe.begin','p.pid','p.type','p.target'];
  }
  requiredKeys(){
    return this.keysToCompareForDedup()
  }
  getExpirationTime() {
    return fc.getTimingConfig('alarm.alarm_screen_time.cooldown') || super.getExpirationTime();
  }
  localizedNotificationContentArray() {
    return [this["p.scope.names"],
    this["p.target"]];
  }
}

class FwApcAlarm extends Alarm {
  constructor(timestamp, device, info) {
    super('ALARM_FW_APC', timestamp, device, info);
    if (this['p.connection.begin'] && this['p.connection.end']) {
      this["p.connection.durationTime"] = moment.duration((this['p.connection.end'] - this['p.connection.begin']) * 1000).humanize({m:80});
    }
    this['p.showMap'] = false;
  }

  keysToCompareForDedup() {
    return ['p.description', 'p.subtype'];
  }

  requiredKeys(){
    return this.keysToCompareForDedup()
  }

  getExpirationTime() {
    return this['p.cooldown'] || 3600;
  }

  localizedNotificationContentArray() {
    return [ this["p.device.name"], this["p.connection.durationTime"]];
  }
}

// informational, the category rule has already blocked the flow. Never set p.action.block or
// p.cloud.decision here: shouldAutoBlock turns either into a global dns block rule that allowing the alarm cannot undo
class CategoryAlarm extends Alarm {
  constructor(timestamp, device, info) {
    super('ALARM_CATEGORY', timestamp, device, info);
  }

  // the category, such as nrd, tells the blocks apart in the push strings
  getNotifKeyPrefix() {
    const prefix = super.getNotifKeyPrefix();
    return this['p.dest.category'] ? `${prefix}.${this['p.dest.category']}` : prefix;
  }

  localizedNotificationTitleKey() {
    const key = super.localizedNotificationTitleKey();
    return this['p.dest.category'] ? `${key}.${this['p.dest.category']}` : key;
  }

  // nothing for the cloud to decide, and arbitration would upload the domain with the device ip and mac
  needCloudArbitration() {
    return false;
  }

  // Send Alarm Only and the ALARM_INTEL exception are the switches of the security alarms
  getNotifPolicyKey() {
    return 'ALARM_INTEL';
  }

  isSecurityAlarm() {
    return true;
  }

  keysToCompareForDedup() {
    return ['p.device.mac', 'p.dest.name', 'p.dest.category'];
  }

  requiredKeys() {
    return this.keysToCompareForDedup();
  }

  getExpirationTime() {
    return this['p.cooldown'] || super.getExpirationTime();
  }

  localizedNotificationContentArray() {
    const result = [this.getDeviceNameInNotification(), this["p.dest.name"]];
    const username = this.getUserName();
    if (username)
      result.push(username);
    return result;
  }
}

class NetworkMonitorRTTAlarm extends Alarm {
  constructor(timestamp, device, info) {
    super("ALARM_NETWORK_MONITOR_RTT", timestamp, device, info);
  }

  keysToCompareForDedup() {
    return ['p.monitorType','p.target'];
  }

  requiredKeys(){
    return this.keysToCompareForDedup()
  }

  localizedNotificationContentArray() {
    return [this["p.monitorType"],
    this["p.target"],
    this["p.rtt"],
    this["p.rttLimit"]
    ];
  }
}

class NetworkMonitorLossrateAlarm extends Alarm {
  constructor(timestamp, device, info) {
    super("ALARM_NETWORK_MONITOR_LOSSRATE", timestamp, device, info);
  }

  keysToCompareForDedup() {
    return ['p.monitorType','p.target'];
  }

  requiredKeys(){
    return this.keysToCompareForDedup()
  }

  localizedNotificationContentArray() {
    return [this["p.monitorType"],
    this["p.target"],
    this["p.lossrateLimit"],
    this["p.lossrate"]
    ];
  }
}

// ALARM_ABC_12 -> abc_12
function alarmType2alias(type) {
  return type.slice(6).toLowerCase();
}

// abc_12 -> ALARM_ABC_12
function alias2alarmType(alias) {
  return 'ALARM_' + alias.toUpperCase();
}

function isSecurityAlarm(alarmType) {
  return ['ALARM_SPOOFING_DEVICE', 'ALARM_VULNERABILITY', 'ALARM_BRO_NOTICE', 'ALARM_INTEL', 'ALARM_CUSTOMIZED_SECURITY'].includes(alarmType);
}

const classMapping = {
  ALARM_PORN: PornAlarm.prototype,
  ALARM_VIDEO: VideoAlarm.prototype,
  ALARM_GAME: GameAlarm.prototype,
  ALARM_VPN: VpnAlarm.prototype,
  ALARM_LARGE_UPLOAD: AbnormalUploadAlarm.prototype,
  ALARM_LARGE_UPLOAD_2: LargeUploadAlarm.prototype,
  ALARM_ABNORMAL_BANDWIDTH_USAGE: AbnormalBandwidthUsageAlarm.prototype,
  ALARM_OVER_DATA_PLAN_USAGE: OverDataPlanUsageAlarm.prototype,
  ALARM_NEW_DEVICE: NewDeviceAlarm.prototype,
  ALARM_DEVICE_BACK_ONLINE: DeviceBackOnlineAlarm.prototype,
  ALARM_DEVICE_OFFLINE: DeviceOfflineAlarm.prototype,
  ALARM_SPOOFING_DEVICE: SpoofingDeviceAlarm.prototype,
  ALARM_VPN_CLIENT_CONNECTION: VPNClientConnectionAlarm.prototype,
  ALARM_VPN_RESTORE: VPNRestoreAlarm.prototype,
  ALARM_VPN_DISCONNECT: VPNDisconnectAlarm.prototype,
  ALARM_BRO_NOTICE: BroNoticeAlarm.prototype,
  ALARM_INTEL: IntelAlarm.prototype,
  ALARM_VULNERABILITY: VulnerabilityAlarm.prototype,
  ALARM_INTEL_REPORT: IntelReportAlarm.prototype,
  ALARM_SUBNET: SubnetAlarm.prototype,
  ALARM_WEAK_PASSWORD: WeakPasswordAlarm.prototype,
  ALARM_OPENPORT: OpenPortAlarm.prototype,
  ALARM_UPNP: UpnpAlarm.prototype,
  ALARM_DUAL_WAN: DualWanAlarm.prototype,
  ALARM_VWG_CONN: VWGConnAlarm.prototype,
  ALARM_SCREEN_TIME: ScreenTimeAlarm.prototype,
  ALARM_FW_APC: FwApcAlarm.prototype,
  ALARM_CATEGORY: CategoryAlarm.prototype,
  ALARM_NETWORK_MONITOR_RTT: NetworkMonitorRTTAlarm.prototype,
  ALARM_NETWORK_MONITOR_LOSSRATE: NetworkMonitorLossrateAlarm.prototype,
  ALARM_SURICATA_NOTICE: SuricataNoticeAlarm.prototype,
  ALARM_ACA: AcaAlarm.prototype,
  ALARM_CUSTOMIZED: CustomizedAlarm.prototype,
  ALARM_CUSTOMIZED_SECURITY: CustomizedSecurityAlarm.prototype,
  ALARM_CUSTOMIZED_MSP: CustomizedMspAlarm.prototype
}

module.exports = {
  Alarm,
  FwApcAlarm,
  CategoryAlarm,
  OutboundAlarm,
  VideoAlarm,
  GameAlarm,
  PornAlarm,
  VpnAlarm,
  AbnormalUploadAlarm,
  LargeUploadAlarm,
  AbnormalBandwidthUsageAlarm,
  OverDataPlanUsageAlarm,
  NewDeviceAlarm,
  DeviceBackOnlineAlarm,
  DeviceOfflineAlarm,
  SpoofingDeviceAlarm,
  CustomizedAlarm,
  CustomizedSecurityAlarm,
  CustomizedMspAlarm,
  VPNClientConnectionAlarm,
  VPNRestoreAlarm,
  VPNDisconnectAlarm,
  BroNoticeAlarm,
  SuricataNoticeAlarm,
  AcaAlarm,
  IntelAlarm,
  VulnerabilityAlarm,
  IntelReportAlarm,
  SubnetAlarm,
  WeakPasswordAlarm,
  OpenPortAlarm,
  UpnpAlarm,
  DualWanAlarm,
  VWGConnAlarm,
  ScreenTimeAlarm,
  NetworkMonitorRTTAlarm,
  NetworkMonitorLossrateAlarm,
  alarmType2alias, alias2alarmType, isSecurityAlarm,
  numberKeys,
  vpnUsageFields,
  mapping: classMapping
}
