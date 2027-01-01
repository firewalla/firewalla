#!/usr/bin/env node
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

const net = require('net')
const _ = require('lodash');
const validator = require('validator');

const log = require('../net2/logger.js')(__filename);

const asyncNative = require('../util/asyncNative.js');

const ControllerBot = require('../lib/ControllerBot.js');
const ActionOp = require('../lib/ActionOp.js');
const ActionOpData = require('../lib/ActionOpData.js');

const sem = require('../sensor/SensorEventManager.js').getInstance();

const fc = require('../net2/config.js')
const pairedMaxHistoryEntry = fc.getConfig().pairedDeviceMaxHistory || 100;
// event types whose notification is on until the app explicitly turns it off, same as alarms
const DEFAULT_ON_EVENT_TYPES = ["phone_paired", "weak_password_scan_start", "weak_password_scan_complete"];
// These are sent as "get" but change something (or let a new phone pair),
// so they need a signature like "set" and "cmd" do. Add any new one here.
const GETS_THAT_NEED_SIGNATURE = ["vpnreset", "shadowsocksResetConfig", "generateRSAPublicKey", "pairingPayload"];
const URL = require("url");
const bone = require("../lib/Bone");

const SysInfo = require('../extension/sysinfo/SysInfo.js');

const EptCloudExtension = require('../extension/ept/eptcloud.js');

const HostManager = require('../net2/HostManager.js');
const Host = require('../net2/Host.js')
const Monitorable = require('../net2/Monitorable.js');
const sysManager = require('../net2/SysManager.js');
const networkTool = require('../net2/NetworkTool.js')();
const moment = require('moment-timezone/moment-timezone.js');
moment.tz.load(require('../vendor_lib/moment-tz-data.json'));
const VpnManager = require("../vpn/VpnManager.js");
const IntelManager = require('../net2/IntelManager.js');
const intelManager = new IntelManager();
const upgradeManager = require('../net2/UpgradeManager.js');
const modeManager = require('../net2/ModeManager.js');
const mode = require('../net2/Mode.js')

const CategoryUpdater = require('../control/CategoryUpdater.js')
const categoryUpdater = new CategoryUpdater()

const DeviceMgmtTool = require('../util/DeviceMgmtTool');

const SysTool = require('../net2/SysTool.js')
const sysTool = new SysTool()

const Constants = require('../net2/Constants.js');

const flowUtil = require('../net2/FlowUtil');

const iptool = require('ip');
const ipUtil = require('../util/IPUtil.js');
const traceroute = require('../vendor/traceroute/traceroute.js');

const rclient = require('../util/redis_manager.js').getRedisClient();
const sclient = require('../util/redis_manager.js').getSubscriptionClient();
const pclient = require('../util/redis_manager.js').getPublishClient();

const { exec: execAsync, execFile, spawn } = require('child-process-promise');
const { exec, execSync } = require('child_process');

const AM2 = require('../alarm/AlarmManager2.js');
const am2 = new AM2();

const EM = require('../alarm/ExceptionManager.js');
const em = new EM();

const Policy = require('../alarm/Policy.js');
const PM2 = require('../alarm/PolicyManager2.js');
const pm2 = new PM2();

const SSH = require('../extension/ssh/ssh.js');
const ssh = new SSH();

const builder = require('botbuilder');
const uuid = require('uuid');

const NM = require('../ui/NotifyManager.js');
const nm = new NM();

const FRPManager = require('../extension/frp/FRPManager.js')
const fm = new FRPManager()
const frp = fm.getSupportFRP();

const speedtest = require('../extension/speedtest/speedtest.js')

const fireWeb = require('../mgmt/FireWeb.js');
const clientMgmt = require('../mgmt/ClientMgmt.js');

const f = require('../net2/Firewalla.js');

const flowTool = require('../net2/FlowTool');

const i18n = require('../util/i18n');

const NetBotTool = require('../net2/NetBotTool');
const netBotTool = new NetBotTool();

const HostTool = require('../net2/HostTool');
const hostTool = new HostTool();

const IntelTool = require('../net2/IntelTool.js')
const intelTool = new IntelTool()

const vipManager = require('../net2/VipManager');

const DNSTool = require('../net2/DNSTool.js');
const dnsTool = new DNSTool();

const appTool = require('../net2/AppTool')();

const sm = require('../net2/SpooferManager.js')

const extMgr = require('../sensor/ExtensionManager.js')

const policyManager = require('../net2/PolicyManager.js');

const tokenManager = require('../api/middlewares/TokenManager').getInstance();

const migration = require('../migration/migration.js');

const FireRouter = require('../net2/FireRouter.js');
const fwapc = require('../net2/fwapc.js');

const VPNClient = require('../extension/vpnclient/VPNClient.js');
const platform = require('../platform/PlatformLoader.js').getPlatform();
const conncheck = require('../diagnostic/conncheck.js');
const { delay, difference, networkChanges, withoutNewUuids, versionCompare, isValidCommonName, isCategoryDomainValid, isLocalDomainSuffixValid, gc, getPreferredName, alarmRef } = require('../util/util.js');
const { policyDifference, storedForm, ruleUpdateDifference, portForwardChange } = require('../lib/PolicyDiff.js');
const { localDayStart } = require('../util/TimeSlot.js');
const FRPSUCCESSCODE = 0;
// copied from the alarm or traffic a rule was made from (AlarmManager2.buildPolicyFromAlarm, SuricataDetect) or its hits, not what the rule
// matches: kept out of the history a rule update records
const ALARM_DERIVED_RULE_FIELDS = ['lastHitFlow', 'target_ip', 'target_name', 'flowDescription', 'zssidsDeviceIPs'];
const DNSMASQ = require('../extension/dnsmasq/dnsmasq.js');
const dnsmasq = new DNSMASQ();
const RateLimiterRedis = require('../vendor_lib/rate-limiter-flexible/RateLimiterRedis.js');
const RateLimiterRes = require('../vendor_lib/rate-limiter-flexible/RateLimiterRes');
const cpuProfile = require('../net2/CpuProfile.js');
const ea = require('../event/EventApi.js');
const pairedAppEventTool = require('../net2/PairedAppEventTool.js');
const { Rule } = require('../net2/Iptables.js');
const iptc = require('../control/IptablesControl.js');
const sl = require('../sensor/APISensorLoader.js');
const deviceCleanup = require('../net2/DeviceCleanup.js');

const Message = require('../net2/Message')

const {logApiStats, getApiStats, API_STATS_KEY_EXCLUDE_LIST} = require('./stats.js');
const util = require('util')
const crypto = require('crypto')
const LRU = require('lru-cache')
// cmds never synced to MSP: what they carry is no app operation, or a secret
const noMspSyncCmds = new Set(["captivePortal:login", "adTestFreeRadius", "adJoinFreeRadius", "adLeaveFreeRadius", "adTestUserFreeRadius"]);

const restartUPnPTask = {};

// one sendlog per box: every controller instance shares the same temp files
let sendLogRunning = false;
const SENDLOG_STORAGE_TIMEOUT_SEC = 60;
const SENDLOG_TIMEOUT_SEC = 300;
const WIFI_SWITCH_ERR_IDS = ["WRONG_KEY", "AUTH_FAILED"];

// the ethernet ports a port command was asked to act on, or a 400. Shared by resetPort and
// resetPortStats so that what a port is called, and which of them can be reset, cannot drift
// apart between the two commands. firecommit#11022
function resettableEthernetPorts(value) {
  if (!_.isArray(_.get(value, "ports")) || _.isEmpty(value.ports))
    throw { code: 400, msg: "'ports' should be a non-empty array" };
  const ports = _.uniq(value.ports);
  const legal = platform.getEthernetNicNames();
  const illegal = ports.filter(p => !legal.includes(p));
  if (!_.isEmpty(illegal))
    throw { code: 400, msg: `not resettable ethernet ports: ${illegal.join(', ')}, valid ports are ${legal.join(', ')}` };
  return ports;
}

class netBot extends ControllerBot {

  _enqueueInitRequest(req) {
    return new Promise((resolve, reject) => {
      this.initQueue.push(Object.assign({}, req, { resolve, reject }));
      this._drainInitQueue();
    });
  }

  _enqueueResetRequest() {
    this.initQueue.unshift({ reset: true });
    this._drainInitQueue();
  }

  async _drainInitQueue() {
    if (this.initQueueDraining) return;
    this.initQueueDraining = true;
    while (this.initQueue.length > 0) {
      const entry = this.initQueue.shift();
      if (entry.reset) {
        this.initResultCache.reset();
        continue;
      }
      const { options, data, gid, resolve, reject } = entry;
      const { appInfo } = options;

      try {
        // Cache key covers everything that affects the shared (non-caller-specific) result:
        // data payload, derived options, and config version.
        // appInfo (caller identity), embeddedOps, rkey, cloudConnected, and device are
        // intentionally excluded because they are caller-specific or volatile runtime state.
        const { embeddedOps: _embeddedOps, ...cacheableData } = data;
        const { appInfo: _appInfo, ...cacheableOptions } = options;
        const cacheKey = crypto.createHash('md5')
          .update(JSON.stringify({ data: cacheableData, options: cacheableOptions, v: this.initConfigVersion }))
          .digest('hex');

        let sharedJson = this.initResultCache.get(cacheKey);
        if (sharedJson === undefined) {
          const json = {};
          await sysManager.updateAsync();

          // fwapcOps and dapOps are optional; individual .catch(() => null) already absorbs failures.
          // init is a read path, so only GET reaches the daemons
          const runOps = (ops, getDaemon) => (Array.isArray(ops) ? ops : []).map(async (op) => {
            if (!op || typeof op !== 'object') return;
            const daemon = getDaemon();
            if (!daemon) return;
            const { key, method, path, body } = op;
            // a non-string method is refused without coercion, so it cannot throw
            if (method && (typeof method !== 'string' || method.toUpperCase() !== "GET")) {
              const str = (v) => typeof v === 'string' ? v : typeof v;
              log.warn("init: rejected non-GET daemon op", str(key), str(method), str(path));
              return;
            }
            const result = await daemon.apiCall("GET", path, body).catch(() => null);
            if (result && result.code == 200)
              json[key] = result.body;
          });
          const optionalTasks = [
            ...runOps(data.fwapcOps, () => fwapc),
            ...runOps(data.dapOps, () => sl.getSensor('DapSensor')),
          ];
          await Promise.all(optionalTasks).catch((err) => {
            log.error("Failed to run optional tasks in init", err.message);
            log.debug(err.stack);
          });

          const hostResult = await this.hostManager.toJson2(options);
          Object.assign(json, hostResult);

          // Do not cache if any required init section failed; the partial result is still
          // returned to the caller so app init degrades gracefully rather than returning 500.
          if (!json._partialInit) {
            sharedJson = json;
            this.initResultCache.set(cacheKey, sharedJson);
          } else {
            delete json._partialInit;
            sharedJson = json;
          }
        } else {
          log.info("Init request served from cache");
        }

        // Shallow copy so per-request fields do not mutate the cached object.
        const json = Object.assign({}, sharedJson);

        // embeddedOps are processed per-request because getHandler uses gid.
        // Keys already present in sharedJson are reserved for core init fields and
        // cannot be overwritten by caller-supplied embeddedOps.
        const coreKeys = new Set(Object.keys(sharedJson));
        const embeddedOps = Array.isArray(data.embeddedOps) ? data.embeddedOps : [];
        await Promise.all(embeddedOps.map(async (op) => {
          try {
            if (!op || typeof op !== 'object') return;
            const { item, value, key, target } = op;
            if (!item) return;
            const outputKey = key || item;
            if (coreKeys.has(outputKey)) {
              log.warn(`embeddedOps key "${outputKey}" conflicts with a core init field; skipping`);
              return;
            }
            const getMsg = {
              mtype: "get",
              target: target,
              data: { item, value: value || {}, apiVer: data.apiVer }
            };
            json[outputKey] = await this.getHandler(gid, getMsg, appInfo);
          } catch (err) {
            log.warn(`Failed to execute embeddedOps item ${op.item}:`, err.message);
          }
        }));

        // per request, outside the init cache, so a schedule set in between is not served stale
        const otaSensor = sl.getSensor('OtaSensor');
        if (otaSensor) {
          try {
            json.otaRebootSchedule = await otaSensor.getSchedule();
          } catch (err) {
            log.warn("Failed to read OTA reboot schedule for init:", err.message);
          }
        }

        // rkey and volatile runtime fields are always set per-request.
        if (this.eptcloud) {
          json.rkey = this.eptcloud.getMaskedRKey(gid);
          json.cloudConnected = !this.eptcloud.disconnectCloud;
        }
        json.device = this.getDeviceName();

        resolve(json);
      } catch (err) {
        reject(err);
      }
    }
    this.initQueueDraining = false;
  }

  /*
   *   {
   *      state: BOOL;  overall notification
   *      ALARM_XXX: standard alarm definition
   *      ALARM_BEHAVIOR: may be mapped to other alarms
   *   }
   */
  async _notify(ip, value) {
    await this.hostManager.setPolicyAsync("notify", value)
    log.info("Notification Set", value, " CurrentPolicy:", JSON.stringify(this.hostManager.policy.notify));
    nm.loadConfig();
  }

  /*
   * By default, event-based notifications are disabled and have to be turned on per event type,
   * except the types in DEFAULT_ON_EVENT_TYPES, which are on unless the app explicitly turns them
   * off. The global switch always wins, an unset one is still taken as off.
   */
  _checkEventNotifyPolicy(policy, event_type) {
    if (!policy || !policy["notify"]) {
      log.info("host notification policy not set, skip notification");
      return false;
    }

    if (!policy["notify"]["state"]) {
      log.info("host notification disabled");
      return false;
    }

    const state = policy["notify"][event_type];
    if (state === undefined || state === null) {
      if (!DEFAULT_ON_EVENT_TYPES.includes(event_type)) {
        log.info("host event notification not set for event type", event_type);
        return false;
      }
      return true;
    }

    if (!state) {
      log.info("host event notification disable for event type", event_type);
      return false;
    }

    return true;
  }

  async _notifyNewEvent(event) {
    const event_type = event.event_type == "state" ? event.state_type: event.action_type;
    const event_value = event.event_type == "state" ? event.state_value: event.action_value;

    if (event_type == "phone_paired" && event.labels && event.labels.eid) {
      // sync to MSP
      const sl = require('../sensor/APISensorLoader.js');
      const gs = sl.getSensor('GuardianSensor');
      if (gs && fc.isFeatureOn(Constants.FEATURE_MSP_SYNC_OPS)) {
        const op = {
          mtype: "cmd",
          data: {
            value: { eid: event.labels.eid },
            item: "group:eid:add" //meaning app paired
          },
          type: "jsonmsg",
          ts: Date.now() / 1000
        };
        await gs.enqueueOpToMsp(op).catch((err) => {
          log.error("Failed to enqueue op to msp", ActionOpData.errText(err));
        });
      }
    }

    if (!this._checkEventNotifyPolicy(this.hostManager.policy, event_type)) {
      return;
    }

    let notifEvent = await this.getNotifEvent(event_type, event_value, event.labels, event.ts);
    if (!notifEvent || !notifEvent.msg) {
      log.info(`event ${event_type} not supported for notification`);
      return;
    }
    return {
      type: 'FW_NOTIFICATION',
      message: notifEvent.msg,
      titleKey: 'NOTIF_EVENT_TITLE',
      bodyKey: 'NOTIF_EVENT_BODY',
      // an event type may keep its own notification key namespace, fall back to the generic one
      titleLocalKey: notifEvent.titleLocalKey || `NEW_EVENT_TITLE_${event_type}`,
      bodyLocalKey: notifEvent.bodyLocalKey || `NEW_EVENT_BODY_${event_type}`,
      bodyLocalArgs: !_.isEmpty(notifEvent.localArgs) ? notifEvent.localArgs
        : [notifEvent.args.eid, notifEvent.args.deviceName || "", notifEvent.args.ts || 0 ],
      // no bodyLocalMsg, body_loc_msg is not supported by Android notification
      payload: notifEvent.args,
      category: notifEvent.category,
    }
  }

  // time of the day of a timestamp in seconds, in the timezone of the box, defaults to now
  _localizedTimeOfDay(ts = Date.now() / 1000) {
    return this._localizedTime(ts * 1000);
  }

  // localized short time of a timestamp in milliseconds, e.g. 3:00 AM, same format as the one used
  // by alarms, e.g. ALARM_VPN_RESTORE. Returns "" if the timestamp is unknown
  _localizedTime(ts) {
    if (!ts) return "";
    const timezone = sysManager.getTimezone();
    return (timezone ? moment(ts).tz(timezone) : moment(ts)).format("LT");
  }

  // titleLocalKey/bodyLocalKey/category are optional, only set by event types keeping their own keys
  async getNotifEvent(event_type, event_value, event_labels, ts) {
    let payload = {msg: '', args: {}, localArgs: []};
    if (!event_labels) return payload;
    switch (event_type) {
      case "phone_paired": {
        const eid = event_labels.eid;
        // dName comes from the appInfo of the paired app, deviceName is the label of legacy events
        const dName = event_labels.dName || event_labels.deviceName || "";
        const name = event_labels.name || ""; // account of the paired app
        const ts = event_labels.ts || 0;
        if (!eid) break;
        payload.msg = `A new phone ${dName ? "("+dName+") " : ""}is paired with your Firewalla box.`;
        payload.args.eid = eid;
        payload.args.dName = dName;
        payload.args.deviceName = dName; // legacy key, kept for apps that do not read dName yet
        payload.args.name = name;
        payload.args.ts = ts;
        // loc-args/body_loc_args carry the localized time of the box instead of the raw timestamp
        payload.localArgs = [eid, dName, this._localizedTime(ts), name];
        payload.category = Constants.NOTIF_CATEGORY_PHONE_PAIRED;
        break;
      }
      case "captive_portal_login": {
        if (!event_labels.mac) break;
        // the push is cleartext to the cloud, so nothing about the guest: the app finds the event by ts
        const ssid = event_labels.ssid || event_labels.ssidId || "";
        const tag = event_labels.tag && this.tagManager.getTagByUid(event_labels.tag);
        const group = tag ? tag.getTagName() : "";
        payload.msg = i18n.__(group ? "NOTIF_CAPTIVE_PORTAL_LOGIN_GROUP_BODY" : "NOTIF_CAPTIVE_PORTAL_LOGIN_BODY", { ssid, group });
        payload.args = { ssid, ssidId: event_labels.ssidId, tag: event_labels.tag || "", group, expiresAt: event_labels.expiresAt || 0, ts: ts || 0 };
        // without a group the app needs its own body, not an empty group argument
        if (group) {
          payload.bodyLocalKey = "NEW_EVENT_BODY_captive_portal_login_group";
          payload.localArgs = [ssid, group];
        } else {
          payload.localArgs = [ssid];
        }
        payload.category = Constants.NOTIF_CATEGORY_CAPTIVE_PORTAL_LOGIN;
        break;
      }
      case "weak_password_scan_start": {
        const numOfHosts = event_labels.numOfHosts || 0;
        const time = this._localizedTimeOfDay(); // notification is composed right as the event fires
        payload.msg = `System vulnerability scan started at ${time} on ${numOfHosts} device(s).`;
        payload.args.deviceCount = numOfHosts;
        payload.args.time = time;
        payload.localArgs = [numOfHosts, time];
        payload.titleLocalKey = 'WEAK_PASSWORD_SCAN_START';
        payload.bodyLocalKey = 'WEAK_PASSWORD_SCAN_START';
        payload.category = Constants.NOTIF_CATEGORY_WEAK_PASSWORD_SCAN;
        break;
      }
      case "weak_password_scan_complete": {
        const count = event_labels.numOfWeakPasswords || 0;
        const time = this._localizedTimeOfDay(); // notification is composed right as the event fires
        payload.msg = count === 0
          ? `System vulnerability scan completed at ${time}. No vulnerabilities were found.`
          : `Firewalla found ${count} vulnerabilities on your devices at ${time}.`;
        payload.args.weakPasswordCount = count;
        payload.args.time = time;
        payload.localArgs = [count, time];
        payload.titleLocalKey = 'WEAK_PASSWORD_SCAN_COMPLETE';
        // NOTE: the triple-S typo below is the key already shipped in the app, do NOT "fix" it
        payload.bodyLocalKey = `WEAK_PASSSWORD_SCAN_COMPLETE_${count === 0 ? "NOT_" : count > 1 ? "MULTI_" : "SINGLE_"}FOUND`;
        payload.category = Constants.NOTIF_CATEGORY_WEAK_PASSWORD_SCAN;
        break;
      }
      default:
    }
    return payload
  }

  async _sendLog() {
    if (sendLogRunning)
      throw { code: 409, msg: "sendlog already in progress" }
    sendLogRunning = true
    let url, path
    try {
      url = await asyncNative.timeout(
        util.promisify(this.eptcloud.getStorage).bind(this.eptcloud)(this.primarygid, 18000000, 0),
        SENDLOG_STORAGE_TIMEOUT_SEC
      )
      if (url == null || url.url == null)
        throw "Unable to get storage"
      path = URL.parse(url.url).pathname;
    } catch (err) {
      sendLogRunning = false
      throw err
    }
    const password = require('../extension/common/key.js').randomPassword(10)
    const filename = this.primarygid + ".tar.gz.gpg";
    const script = `${f.getFirewallaHome()}/scripts/encrypt-upload-s3.sh`;
    // reply before the upload: building the bundle outlasts the API request timeout.
    // timeout stops the job's process group; a nested timeout in techsupport may outlive it by 110s
    const job = execFile('timeout', ['-k', '30', String(SENDLOG_TIMEOUT_SEC), script, filename],
      { env: Object.assign({}, process.env, { SENDLOG_PASSWORD: password, SENDLOG_URL: url.url }) })
    job
      .then(() => {
        log.info("sendLog: uploaded", path)
      })
      .catch(err => {
        // not err.message: it carries the command line with the password and presigned url
        const stderrTail = String(err.stderr || '').split('\n').filter(l => l.trim()).slice(-5).join('\n')
        log.error("sendLog: encrypt-upload failed, code", err.code, "signal", job.childProcess.signalCode, stderrTail)
      })
      .finally(() => {
        sendLogRunning = false
      })
    return { password: password, filename: path }
  }

  async _portforward(target, msg) {
    log.info("_portforward", msg);
    // reject an invalid schedule here, the message bus gives no feedback to the app
    const PortForward = require('../extension/portforward/portforward.js');
    const err = PortForward.validateSchedule(msg);
    if (err)
      throw { code: 400, msg: err };
    this.messageBus.publish("FeaturePolicy", "Extension:PortForwarding", null, msg);
  }

  async _precedeNetworkConfig(msgid, orig, value) {
    try {
      const data = {};
      if (value !== undefined && _.isObject(orig) && _.isObject(value)) {
        // keys whose values differ between orig and value (union of both directions), leaving out the
        // uuids the App gives networks saved without one, so a first save is not a whole interface change
        const diffKeys = difference(withoutNewUuids(value, orig), orig);
        // record both the original and new value for each changed key
        data.origin = _.pick(orig, diffKeys);
        data.diff = _.pick(value, diffKeys);
      } else {
        data.origin = orig;
      }
      await extMgr._precedeRecord(msgid, data);
      return data;
    } catch (err) {
      log.debug("Failed to record preceding network config for", msgid, err.message);
    }
  }

  // networks added, removed or changed, from the config as saved: firerouter gives a new network its uuid.
  // savedNcid names the saved config in history:networkConfig, the request's ncid is the one it was based on
  async _noteNetworkChanges(msgid, preceded, orig, saved) {
    try {
      const networks = networkChanges(orig, saved);
      const note = _.pickBy({ networks, savedNcid: _.get(saved, "ncid") }, v => !_.isEmpty(v));
      if (preceded && !_.isEmpty(note)) await extMgr._precedeRecord(msgid, Object.assign({}, preceded, note));
    } catch (err) {
      log.debug("Failed to record network changes for", msgid, err.message);
    }
  }

  // recordedOrigin replaces the changed fields as the recorded origin, the diff is still taken from orig.
  // policy: a set policy request's { defaults, merged, decided }, see PolicyDiff policyDifference()
  async _precedeRecord(msgid, orig, value, recordedOrigin, policy) {
    try {
      const data = {};
      if (value !== undefined && _.isObject(orig) && _.isObject(value)) {
        data.origin = _.pick(orig, Object.keys(value));
        data.diff = policy ? policyDifference(value, orig, policy.defaults, policy) : difference(value, data.origin);
        if (recordedOrigin) data.origin = recordedOrigin;
      } else {
        data.origin = orig;
      }
      await extMgr._precedeRecord(msgid, data);
    } catch (err) {
      log.debug("Failed to record preceding state for", msgid, err.message);
    }
  }

  async _precedeRuleUpdate(msgid, origin, diff) {
    try {
      await extMgr._precedeRecord(msgid, { origin, diff });
    } catch (err) {
      log.debug("Failed to record preceding rule for", msgid, err.message);
    }
  }

  setupRateLimit() {
    // Enhancement: need rate limit on the box api
    const rateLimitOptions = platform.getRatelimitConfig();
    return {
      app: new RateLimiterRedis({
        redis: rclient,
        keyPrefix: "ratelimit:app",
        points: rateLimitOptions.appMax || 60,
        duration: rateLimitOptions.duration || 60//per second
      }),
      web: new RateLimiterRedis({
        redis: rclient,
        keyPrefix: "ratelimit:web",
        points: rateLimitOptions.webMax || 200,
        duration: rateLimitOptions.duration || 60//per second
      }),
      streaming: new RateLimiterRedis({
        redis: rclient,
        keyPrefix: "ratelimit:streaming",
        points: rateLimitOptions.streamingMax || 180,
        duration: rateLimitOptions.duration || 60//per second
      })
    };
  }

  constructor(config, fullConfig, eptcloud, groups, gid, debug, offlineMode) {
    super(config, fullConfig, eptcloud, groups, gid, debug, offlineMode);
    this.bot = new builder.TextBot();
    //      this.dialog = new builder.LuisDialog(config.dialog.api);
    this.dialog = new builder.CommandDialog();
    this.bot.add('/', this.dialog);
    this.compress = true;

    this.eptCloudExtension = new EptCloudExtension(eptcloud, gid);
    this.eptCloudExtension.run(); // auto update group info from cloud

    this.sensorConfig = config.controller.sensor;

    this.rateLimiter = this.setupRateLimit();

    //flow.summaryhours
    sysManager.update()

    setInterval(() => {
      try {
        gc();
      } catch (e) {
      }
    }, 1000 * 60);

    this.hostManager = new HostManager();
    this.hostManager.loadPolicy((err, data) => { });  //load policy

    this.initConfigVersion = 0;
    this.initResultCache = new LRU({ max: 20, maxAge: 15 * 1000 });
    this.initQueue = [];
    this.initQueueDraining = false;

    this.networkProfileManager = require('../net2/NetworkProfileManager.js');
    this.tagManager = require('../net2/TagManager.js');
    this.identityManager = require('../net2/IdentityManager.js');
    this.virtWanGroupManager = require('../net2/VirtWanGroupManager.js');

    let c = require('../net2/MessageBus.js');
    this.messageBus = new c('debug');

    sem.on('Event:NewEvent', async (event) => {
      let notifEvent = await this._notifyNewEvent(event.event);
      if (notifEvent) {
        sem.sendEventToFireApi(notifEvent);
      }
    });

    sem.on('Alarm:NewAlarm', async (event) => {
      let alarm, notifMsg;
      try {
        alarm = await am2.getAlarm(event.alarmID)
        notifMsg = alarm.localizedNotification();
      }
      catch (err) {
        log.error("Failed to fetch alarm", event, err)
        return
      }

      if (!notifMsg) return;

      log.info("Sending notification:", alarm);
      if (this.hostManager.policy && this.hostManager.policy["notify"]) {
        if (this.hostManager.policy['notify']['state'] == false) {
          log.info("ALARM_NOTIFY_GLOBALL_BLOCKED", alarm);
          return;
        }
        if (alarm.type) {
          let alarmType = alarm.getNotifPolicyKey();
          if (alarmType === "ALARM_LARGE_UPLOAD") {
            alarmType = "ALARM_BEHAVIOR";
          }
          if (this.hostManager.policy["notify"][alarmType] === false ||
            this.hostManager.policy["notify"][alarmType] === 0
          ) {
            log.info("ALARM_NOTIFY_BLOCKED", alarm);
            return;
          }
        }
      }

      log.info("ALARM_NOTIFY_PASSED");

      notifMsg = {
        title: i18n.__(alarm.getNotifType()),
        body: notifMsg
      }

      const alarmData = {};
      const appUsedKeys = ["type", "timestamp", "p.device.name", "p.device.ip", "p.device.id", "p.dest.country", "p.device.lastSeen",
        "p.transfer.outbound.size", "p.transfer.inbound.size", // abnormal/large upload
        "p.noticeType", "p.dest.name", "p.dest.ip", "p.device.real.ip", "p.vpnType", "p.device.mac", "p.tag.names", "p.utag.names", "p.dest.app", "p.dest.app.id",
        "p.group", "p.dest.isLocal", "p.transfer.duration", "p.security.primaryReason", "p.local_is_client", "result_method", "result", "p.intf.desc",
        "p.active.wans", "p.iface.name", "p.wan.type", "p.ready", "p.wan.switched", // dual wan alarm
        "p.upnp.ttl", "p.upnp.description", "p.upnp.protocol", "p.upnp.public.port", "p.upnp.private.port", // upnp open port
        "p.file.type", "p.subnet.length", "p.dest.url",
        "p.begin.ts", "p.end.ts", "p.totalUsage", "p.percentage", "p.planUsage", // bandwidth usage
        "p.vpn.overrideDefaultRoute", "p.vpn.strictvpn", "p.vpn.subtype", "p.vpn.displayname", "p.vpn.devicecount", "p.vpn.protocol", // VPN disconnect/restore alarm
        "p.vwg.name", "p.vwg.uuid", "p.vwg.strictvpn", "p.vwg.devicecount", // VPN group connectivity change alarm
        "p.wan.name", // data usage alarm
        "p.notif.title", "p.notif.message", // customized and msp alarms
      ];
      Object.assign(alarmData, _.pick(alarm, appUsedKeys));
      Object.assign(alarmData, _.pickBy(alarm, (value, key) => key.startsWith("p.suricata.extra."))); // suricata notice alarm
      if (_.isFunction(alarm.mspExtForPush)) Object.assign(alarmData, alarm.mspExtForPush()); // msp alarm: its short fields only

      let data = {
        gid: this.primarygid,
        notifType: "ALARM",
        alarm: alarmData,
        mutableContent: 1
      };

      if (alarm.aid) {
        data.aid = alarm.aid;
        data.alarmID = alarm.aid;
      }

      if (alarm.result_method === "auto" && alarm.result === "block") {
        data.category = "com.firewalla.category.autoblockalarm";
      } else {
        if (alarm.getManagementType() === "") {
          // default category
          data.category = "com.firewalla.category.alarm";
        } else {
          data.category = "com.firewalla.category.alarm." + alarm.getManagementType();
        }
      }

      if (data.gid) {
        data["thread-id"] = data.gid;
      }

      // check if device name should be included, sometimes it is helpful if multiple devices are bound to one app
      if (alarm["p.monkey"] && alarm["p.monkey"] == 1) {
        notifMsg.title = `[Monkey] ${notifMsg.title}`;
      }

      const pa = alarm.cloudAction();
      if (pa && f.isDevelopmentVersion()) {
        notifMsg.body = `${notifMsg.body} - Cloud Action ${pa}`;
      }

      if (alarm) {
        const includeNameInNotification = await rclient.hgetAsync("sys:config", "includeNameInNotification");
        let boxNamePrefix = "";
        if (includeNameInNotification === "1") {
          boxNamePrefix = `[${this.getDeviceName()}] `;
          data.boxName = this.getDeviceName();
        }

        const plain = alarm.plainNotification();
        if (plain) {
          // shown as is; tx2 adds the box name
          notifMsg.title = plain.title;
          notifMsg.body = plain.body;
        } else {
          const newArray = alarm.localizedNotificationTitleArray().slice(0);
          newArray.push(boxNamePrefix);

          notifMsg["title-loc-key"] = alarm.localizedNotificationTitleKey();
          notifMsg["title-loc-args"] = newArray;
          notifMsg["loc-key"] = alarm.localizedNotificationContentKey();
          notifMsg["loc-args"] = alarm.localizedNotificationContentArray();
          notifMsg["title_loc_key"] = alarm.localizedNotificationTitleKey().replace(/[.:-]/g, '_');
          notifMsg["title_loc_args"] = newArray;
          notifMsg["body_loc_key"] = alarm.localizedNotificationContentKey().replace(/[.:-]/g, '_');
          notifMsg["body_loc_args"] = alarm.localizedNotificationContentArray();

          delete notifMsg.title;
          delete notifMsg.body;
        }
      }

      this.tx2(this.primarygid, "test", notifMsg, data);

    });

    sem.on("FW_NOTIFICATION", async (event) => {
      const titleKey = event.titleKey;
      const bodyKey = event.bodyKey;
      const payload = event.payload;
      const category = event.category;

      if (!titleKey || !bodyKey || !payload) {
        return;
      }

      const notifyMsg = {
      };

      if (event.titleLocalKey) {
        notifyMsg["title-loc-key"] = `notif.title.${event.titleLocalKey}`;
        notifyMsg["title_loc_key"] = notifyMsg["title-loc-key"].replace(/[.:-]/g, '_');

        let titleArgs = [];

        if (event.titleLocalArgs) {
          titleArgs = event.titleLocalArgs.slice(0);
        }

        const includeNameInNotification = await rclient.hgetAsync("sys:config", "includeNameInNotification");
        if (includeNameInNotification === "1") {
          titleArgs.push(`[${this.getDeviceName()}] `);
        } else {
          titleArgs.push("");
        }
        notifyMsg["title-loc-args"] = titleArgs;
        notifyMsg["title_loc_args"] = titleArgs;
      }

      if (event.bodyLocalKey) {
        notifyMsg["loc-key"] = `notif.content.${event.bodyLocalKey}`;
        notifyMsg["body_loc_key"] = notifyMsg["loc-key"].replace(/[.:-]/g, '_');

        if (event.bodyLocalArgs) {
          notifyMsg["loc-args"] = event.bodyLocalArgs;
          notifyMsg["body_loc_args"] = event.bodyLocalArgs;
        }
      }

      if (event.bodyLocalMsg) {
        notifyMsg["body_loc_msg"] = event.bodyLocalMsg;
      }

      const data = {
        gid: this.primarygid,
      };
      if (category)
        data.category = category;

      if (payload) {
        Object.assign(data, payload);
      }

      this.tx2(this.primarygid, "", notifyMsg, data);
    });

    setTimeout(async () => {
      let branchChanged = await sysManager.isBranchJustChanged();
      let upgradeInfo = await upgradeManager.getUpgradeInfo();
      log.debug('isBranchJustChanged:', branchChanged, ', upgradeInfo:', upgradeInfo);

      if (upgradeInfo.upgraded) {
        if (fc.isMajorVersion()) {
          sem.sendEventToFireApi({
            type: 'FW_NOTIFICATION',
            titleKey: 'NOTIF_UPGRADE_COMPLETE_TITLE',
            bodyKey: 'NOTIF_UPGRADE_COMPLETE',
            titleLocalKey: 'SOFTWARE_UPGRADE',
            bodyLocalKey: `SOFTWARE_UPGRADE`,
            bodyLocalArgs: [fc.getSimpleVersion()],
            payload: {
              version: fc.getSimpleVersion()
            }
          });
        }

        try {
          log.info("add action event on firewalla_upgrade");
          const eventRequest = {
            "ts": Date.now(),
            "event_type": "action",
            "action_type": "firewalla_upgrade",
            "action_value": 1,
            "labels": { "version": fc.getSimpleVersion() }
          }
          // NOTE: this writes event:log directly and thus bypasses EventRequestHandler.sendEvent,
          // so it does NOT fan out Message.MSG_EVENT_GENERATED. That is fine here - netbot runs in
          // FireApi, where the consumers of that message don't exist.
          await ea.addEvent(eventRequest, eventRequest.ts);
        } catch (err) {
          log.error("failed to add action event on firewalla_upgrade:", err);
        }

        upgradeManager.updateVersionTag();
      }
      else {
        if (sysManager.systemRebootedByUser(true)) {
          if (nm.canNotify() == true) {
            sem.sendEventToFireApi({
              type: 'FW_NOTIFICATION',
              titleKey: 'NOTIF_REBOOT_COMPLETE_TITLE',
              bodyKey: 'NOTIF_REBOOT_COMPLETE',
              titleLocalKey: 'REBOOT',
              bodyLocalKey: 'REBOOT',
              payload: {}
            });
          }
        } else if (sysManager.systemRebootedDueToIssue(true) == false) {
          if (nm.canNotify() == true) {
            sem.sendEventToFireApi({
              type: 'FW_NOTIFICATION',
              titleKey: 'NOTIF_AWAKES',
              bodyKey: 'NOTIF_AWAKES_BODY',
              titleLocalKey: 'AWAKEN',
              bodyLocalKey: 'AWAKEN',
              payload: {}
            });
          }
        }
      }

      this.setupDialog();
    }, 20 * 1000);

    sclient.on("message", (channel, msg) => {
      log.silly("Msg", channel, msg);
      switch (channel) {
        case "System:Upgrade:Hard":
          if (msg) {
            let notifyMsg = {
              title: "Upgrade Needed",
              body: "Firewalla new version " + msg + " is avaliable, please open firewalla app then tap on settings->upgrade.",
            }
            let data = {
              gid: this.primarygid,
            };
            this.tx2(this.primarygid, "", notifyMsg, data);
          }
          break;
        case "DNS:Down":
          if (msg) {
            const notifyMsg = {
              title: "DNS status check failed!",
              body: `DNS status check has failed ${msg} consecutive times.`
            }
            const data = {
              gid: this.primarygid,
            };
            this.tx2(this.primarygid, "", notifyMsg, data)
          }
          break;
        case "APP:NOTIFY":
          try {
            const jsonMessage = JSON.parse(msg);

            if (jsonMessage && jsonMessage.title && jsonMessage.body) {
              const { title, body } = jsonMessage
              const notifyMsg = { title, body }
              const data = {
                gid: this.primarygid,
              };
              this.tx2(this.primarygid, "", notifyMsg, data)
            }
          } catch (err) {
            log.error("Failed to parse app notify message:", msg, err);
          }
          break;
      }
    });
    sclient.subscribe("System:Upgrade:Hard");
    sclient.subscribe("SS:DOWN");
    sclient.subscribe("SS:FAILOVER");
    sclient.subscribe("SS:START:FAILED");
    sclient.subscribe("APP:NOTIFY");
  }

  boneMsgHandler(msg) {
    log.debug("Bone Message", JSON.stringify(msg));
    if (msg.type == "MSG" && msg.title) {
      let notifyMsg = {
        title: msg.title,
        body: msg.body
      }
      let data = {
        gid: this.primarygid,
        data: msg.data
      };
      this.tx2(this.primarygid, "", notifyMsg, data);
    } else if (msg.type == "CONTROL") {
      if (msg.control && msg.control === "reboot") {
        log.error("FIREWALLA REMOTE REBOOT");
        exec('sync & /home/pi/firewalla/scripts/fire-reboot-normal', (err, out, code) => {
        });
      } else if (msg.control && msg.control === "upgrade") {
        log.error("FIREWALLA REMOTE UPGRADE ");
        exec('sync & /home/pi/firewalla/scripts/upgrade', (err, out, code) => {
        });
      } else if (msg.control && msg.control === "clean_intel") {
        log.error("FIREWALLA CLEAN INTEL ");
        exec("redis-cli keys 'intel:ip:*' | xargs -n 100 redis-cli del", (err, out, code) => {
        });
      } else if (msg.control && msg.control === "ping") {
        log.error("FIREWALLA CLOUD PING ");
      } else if (msg.control && msg.control === "v6on") {
        exec('sync & touch /home/pi/.firewalla/config/enablev6', (err, out, code) => {
        });
      } else if (msg.control && msg.control === "v6off") {
        exec('sync & rm /home/pi/.firewalla/config/enablev6', (err, out, code) => {
        });
      } else if (msg.control && msg.control === "script") {
        // command cannot leave scripts/, execFile keeps it away from a shell.
        let script, args;
        if (msg.args) {
          script = String(msg.command || '').trim();
          args = _.isArray(msg.args) ? msg.args.map(String) : null;
        } else {
          args = String(msg.command || '').trim().split(/\s+/);
          script = args.shift();
        }
        if (!script || !args || !Constants.REGEX_FILENAME.test(script)) {
          log.debug("FIREWALLA CLOUD SCRIPT rejected", msg.command, msg.args);
        } else {
          log.debug("FIREWALLA CLOUD SCRIPT", script, args);
          execFile(`${f.getFirewallaHome()}/scripts/${script}`, args)
            .catch((err) => log.debug("FIREWALLA CLOUD SCRIPT failed", script, err.message));
        }
      } else if (msg.control && msg.control === "raw") {
        log.error("FIREWALLA CLOUD RAW ");
        // RAW commands will never / ever be ran on production
        if (sysManager.isSystemDebugOn() || !f.isProduction()) {
          if (msg.command) {
            log.error("FIREWALLA CLOUD RAW EXEC", msg.command);
            exec('sync & ' + msg.command, (err, out, code) => {
            });
          }
        }
      } else if (msg.control === 'cloud') {
        log.error("Firewalla Cloud");
        // cloud commands will never / ever be ran on production
        if (sysManager.isSystemDebugOn() || !f.isProduction()) {
          if (msg.command) {
            const cloudManager = require('../extension/cloud/CloudManager.js');
            cloudManager.run(msg.command, msg.info).catch((err) => {
              log.error("Got error when handling cloud action, err:", err);
            });
          }
        }
      }
    }
  }

  async setHandler(gid, msg /*rawmsg.message.obj*/, cloudOptions) {
    // mtype: set
    // target = "ip address" 0.0.0.0 is self
    // data.item = policy
    // data.value = {'block':1},
    //
    //       log.info("Set: ",gid,msg);

    if (extMgr.hasSet(msg.data.item)) {
      const result = await extMgr.set(msg.data.item, msg, msg.data.value)
      return result
    }

    let value = msg.data.value;
    switch (msg.data.item) {
      case "policy": {
        // further policy enforcer should be implemented in Host.js or PolicyManager.js
        const processorMap = {
          "notify": this._notify,
          "portforward": this._portforward,
        }
        const target = msg.target

        let monitorable
        if (target === "0.0.0.0") {
          monitorable = this.hostManager
        } else if (target.startsWith("network:")) {
          const uuid = target.substring(8);
          monitorable = this.networkProfileManager.getNetworkProfile(uuid);
        } else if (target.startsWith("tag:")) {
          const tagUid = target.substring(4);
          monitorable = this.tagManager.getTagByUid(tagUid);
        } else if (this.identityManager.isGUID(target)) {
          monitorable = this.identityManager.getIdentityByGUID(target);
        } else if (hostTool.isMacAddress(target)) {
          monitorable = await this.hostManager.getHostAsync(target)
        }
        if (!monitorable) throw new Error(`Unknow target ${target}`)

        // system level policy has a different format and only takes existing profiles
        if (target !== "0.0.0.0") {
          const vpnProfileId = _.get(value, ["vpnClient", "profileId"]);
          // a missing, null or empty profileId means no VPN is selected
          const isVPNSelected = !_.isNil(vpnProfileId) && vpnProfileId !== "";
          if (isVPNSelected && !Monitorable.isVPNClientProfileIdValid(vpnProfileId))
            throw { code: 400, msg: "invalid profileId" };
        }

        // tag id lists as the loop below stores them, so the diff compares like with like
        value = storedForm(value);
        // also refreshes the cached policy the setters compare against (Monitorable setPolicyAsync())
        const orig = await monitorable.loadPolicyAsync();
        // the rest only records the request: a failure here loses the record, never the change
        let pfChange = null;
        try {
          let recorded = orig;
          // _notify() writes the system's notify whatever the target: diff and record against that one
          if (_.has(value, "notify") && monitorable !== this.hostManager) {
            const systemPolicy = await this.hostManager.loadPolicyAsync();
            recorded = _.has(systemPolicy, "notify") ? Object.assign({}, orig, { notify: systemPolicy.notify }) : _.omit(orig, "notify");
          }
          // a port forward request looks the same added or edited: the forwarder's own match tells
          if (_.isPlainObject(value.portforward)) {
            const PortForward = require('../extension/portforward/portforward.js');
            const config = await rclient.getAsync('extension.portforward.config').then(JSON.parse).catch(() => null);
            const maps = _.isArray(_.get(config, "maps")) ? config.maps : [];
            pfChange = portForwardChange(value.portforward, maps, pf => PortForward.prototype.find.call({ config: { maps } }, pf));
          }
          // origin is recorded as stored; a key never stored is no change when the request sends its default.
          // The system setter merges some keys into the stored object (HostManager setPolicyAsync()); the forwards
          // live in extension.portforward.config, not in the policy
          await this._precedeRecord(msg.id, recorded, value, undefined, {
            defaults: monitorable.constructor.defaultPolicy(),
            merged: monitorable === this.hostManager ? HostManager.mergedPolicyKeys() : [],
            decided: pfChange ? { portforward: pfChange.changed } : {},
          });
        } catch (err) {
          log.debug("Failed to record preceding policy for", msg.id, err.message);
        }
        if (target === "0.0.0.0" && pfChange)
          this.noteRequestChange(msg, pfChange.change);

        let skipBgSave = false;
        const valueKeys = Object.keys(value);
        if (valueKeys.length === 1 && valueKeys[0] === 'dap') {
          // Updating DAP policy does not require redis bgsave
          skipBgSave = true;
        }
        for (const o of valueKeys) {
          if (processorMap[o]) {
            await processorMap[o].bind(this)(target, value[o])
            continue
          }

          let policyData = value[o]

          log.verbose(o, target, policyData)

          // following policies only supported at system level, one written on another target before this
          // check worked can still be changed or turned off
          if (['vpn', 'shadowsocks', 'enhancedSpoof', 'vulScan', 'externalAccess', 'ssh', 'notify', 'upstreamDns'].includes(o)) {
            if (target != '0.0.0.0' && !_.has(monitorable.policy, o)) continue
          }

          // tag id lists come as strings, storedForm() above
          await monitorable.setPolicyAsync(o, policyData);
        }

        if (!skipBgSave) {
          this._scheduleRedisBackgroundSave();
        }
        // can't get result of port forward, return original value for compatibility reasons
        const result = value.portforward ? value : monitorable.policy
        return result
      }
      case "host": {
        let data = msg.data;
        log.info("Setting Host", ActionOpData.forLog(msg));

        const { name } = data.value
        if (!name) {
          throw new Error("host name required for setting name")
        }

        const host = await this.hostManager.getHostAsync(msg.target)

        if (!host) {
          throw new Error("invalid host")
        }

        if (name == host.o.name) {
          return { name }
        }
        log.info("Changing name", host.o.name);
        // the name the App showed: a discovered one, or the address when there is none
        await this._precedeRecord(msg.id, { name: host.getReadableName() }, { name });

        await host.update({ name }, true, true)
        sem.emitEvent({
          type: "LocalDomainUpdate",
          message: `Update device:${host.getGUID()} localDomain`,
          macArr: [host.getGUID()],
          toProcess: 'FireMain'
        });
        return { name, localDomain: host.o.localDomain }
      }
      case "tag": {
        let data = msg.data;
        log.info("Setting tag", ActionOpData.forLog(msg));

        if (!data.value.name) {
          throw new Error("tag name required for setting name")
        }

        const name = value.name;
        const tag = this.tagManager.getTagByUid(msg.target);

        if (!tag) {
          throw new Error("invalid tag")
        }

        await this._precedeRecord(msg.id, { name: tag.o.name }, { name });
        const result = await this.tagManager.updateTag(msg.target, name, value.obj);
        log.info(`Updating tag ${msg.target}`, name, value.obj);
        if (!result) {
          throw new Error(`Failed to update tag ${msg.target}`)
        } else {
          return data.value
        }
      }
      case "hostDomain": {
        const { data, target: macAddress } = msg
        const { customizeDomainName, suffix, noForward } = data.value;

        if (macAddress == '0.0.0.0') {
          if (suffix) {
            // the suffix ends up in a dnsmasq directive, so it is a domain name and nothing else
            if (!isLocalDomainSuffixValid(suffix))
              throw new Error("Invalid local domain suffix");
            await rclient.setAsync(Constants.REDIS_KEY_LOCAL_DOMAIN_SUFFIX, suffix);
          }
          if (_.isBoolean(noForward)) {
            await rclient.setAsync(Constants.REDIS_KEY_LOCAL_DOMAIN_NO_FORWARD, noForward);
          }
          sem.emitEvent({
            type: "LocalDomainUpdate",
            message: `Update localDomain suffix`,
            macArr: [macAddress],
            toProcess: 'FireMain'
          });
          return { suffix, noForward }
        } else if (hostTool.isMacAddress(macAddress)) {
          const host = await this.hostManager.getHostAsync(macAddress)

          if (!host) {
            throw new Error("invalid host")
          }

          if (customizeDomainName != host.o.customizeDomainName) {
            await host.update({ customizeDomainName }, true, true)
            sem.emitEvent({
              type: "LocalDomainUpdate",
              message: `Update device:${macAddress} userLocalDomain`,
              macArr: [macAddress],
              toProcess: 'FireMain'
            });
          }
          return { customizeDomainName, userLocalDomain: host.o.userLocalDomain }
        } else {
          throw new Error("Invalid mac address")
        }
      }
      case "timezone":
        if (!value.timezone)
          throw new Error("Invalid timezone")
        await sysManager.setTimezone(value.timezone);
        return
      case "includeNameInNotification": {
        let flag = "0";

        if (value.includeNameInNotification) {
          flag = "1"
        }

        await rclient.hsetAsync("sys:config", "includeNameInNotification", flag)
        return
      }
      case "forceNotificationLocalization": {
        let flag = "0";

        if (value.forceNotificationLocalization) {
          flag = "1"
        }

        await rclient.hsetAsync("sys:config", "forceNotificationLocalization", flag)
        return
      }
      case "mode": {
        if (value.mode) {
          let curMode = await mode.getSetupMode()
          if (value.mode === curMode) {
            return
          }

          switch (value.mode) {
            case "spoof":
            case "autoSpoof":
              await modeManager.setAutoSpoofAndPublish()
              break;
            case "dhcpSpoof":
              await modeManager.setDHCPSpoofAndPublish()
              break;
            case "manualSpoof":
              await modeManager.setManualSpoofAndPublish()
              break;
            case "dhcp":
              await modeManager.setDHCPAndPublish()
              break;
            case "router":
              await modeManager.setRouterAndPublish()
              break;
            case "none":
              await modeManager.setNoneAndPublish()
              break;
            default:
              throw new Error("Unsupport mode: " + value.mode);
          }

          // force sysManager.update after set mode, this is to prevent device assigned in 218.*
          // can't be discovered by fireapi if sysManager.update is not called (Thanks to Annie)
          sysManager.update();

          this._scheduleRedisBackgroundSave();

          return
        } else
          throw new Error('Invalid mode');
      }
      case "userConfig": {
        const partialConfig = value || {};
        await fc.updateUserConfig(partialConfig);
        return
      }
      case "minAppVersion": {
        // value is the whole setting, e.g. {ios: "1.71-41", android: "1.71 (23)", msp: "2.13.0(116)"}; a platform left out has no minimum
        // only an explicit {} clears it, so a malformed value cannot remove the protection
        if (!_.isPlainObject(value))
          throw { code: 400, msg: "Invalid minAppVersion setting" };
        const versions = _.pickBy(value, v => v);
        for (const platform of Object.keys(versions)) {
          if (!["ios", "android", "msp"].includes(platform))
            throw { code: 400, msg: `Unsupported platform ${platform}` };
          if (!_.isString(versions[platform]) || !/^\d+(\.\d+)*(-\d+| ?\(\d+\))?$/.test(versions[platform]))
            throw { code: 400, msg: `Invalid version ${versions[platform]} for ${platform}` };
        }
        const multi = rclient.multi();
        multi.unlink(Constants.REDIS_KEY_APP_MIN_VERSION);
        if (!_.isEmpty(versions))
          multi.hmset(Constants.REDIS_KEY_APP_MIN_VERSION, versions);
        await multi.execAsync();
        return this.getMinAppVersions();
      }
      case "dataPlan": {
        const { total, date, wanConfs } = value;
        await rclient.setAsync(Constants.REDIS_KEY_DATA_PLAN_SETTINGS, JSON.stringify({ total, date, wanConfs }));
        sem.emitEvent({
          type: "DataPlan:Updated",
          date: date,
          toProcess: "FireMain"
        });
        return
      }
      case "networkConfig": {
        // record preceding config so the change can be traced
        const origConfig = await FireRouter.getConfig();
        const preceded = await this._precedeNetworkConfig(msg.id, origConfig, value.config);
        const saved = await FireRouter.setConfig(value.config);
        // successfully set config, save config to history
        const latestConfig = await FireRouter.getConfig();
        // another save may have landed in between, the summary is only for this one
        if (!_.get(saved, "ncid") || _.get(saved, "ncid") === latestConfig.ncid)
          await this._noteNetworkChanges(msg.id, preceded, origConfig, latestConfig);
        await FireRouter.saveConfigHistory(latestConfig);
        this._scheduleRedisBackgroundSave();
        if (latestConfig.ncid) return {ncid: latestConfig.ncid};
        return
      }
      case "eptGroupName": {
        const { name } = value;
        const result = await this.eptcloud.rename(this.primarygid, name);
        if (result) {
          this.updatePrimaryDeviceName(name);
          return
        } else {
          throw new Error("rename failed")
        }
      }
      case "eptMemberEmail": {
        const { eid, email } = value;
        if (!eid || !email)
          throw { code: 400, msg: "both eid and email are required" };
        await rclient.hsetAsync(Constants.REDIS_KEY_EPT_MEMBER_EMAILS, eid, email);
        return
      }
      case "intelAdvice": {
        const { target, ip, intel } = value
        intel.localIntel = await intelTool.getIntel(ip)
        await bone.intelAdvice({
          target: target,
          key: ip,
          value: intel,
        });
        return
      }
      case "feedback": {
        if (value.key == 'device.detect') {
          sem.sendEventToFireMain({
            type: 'DetectUpdate',
            from: 'feedback',
            mac: value.target,
            detect: value.value,
            suppressEventLogging: true,
          })
        } else
          await bone.intelAdvice(value);
        return
      }
      case "cpuProfile": {
        const { applyProfileName, profiles } = value;
        if (profiles && profiles.length > 0) {
          await cpuProfile.addProfiles(profiles);
        }
        if (applyProfileName) {
          await cpuProfile.applyProfile(applyProfileName);
        }
        return
      }
      case "autoUpgrade":
        return upgradeManager.setAutoUpgradeState(value)
      default:
        throw new Error("Unsupported set action: " + msg.data.item)
    }
  }

  async processAppInfo(appInfo) {
    // if(appInfo.language) {
    //   if(sysManager.language !== appInfo.language) {
    //     await sysManager.setLanguageAsync(appInfo.language)
    //   }
    // }

    if (appInfo.deviceName && appInfo.eid) {
      const keyName = "sys:ept:memberNames"
      try {
        const device = await rclient.hgetAsync(keyName, appInfo.eid)
        if (!device) {
          const len = await rclient.hlenAsync("sys:ept:members:history");
          if (len < pairedMaxHistoryEntry) {
            const historyStr = await rclient.hgetAsync("sys:ept:members:history", appInfo.eid);
            let historyMsg;
            if (historyStr) historyMsg = JSON.parse(historyStr)["msg"]
            if (!historyMsg) historyMsg = "";
            const result = {};
            result["deviceName"] = appInfo.deviceName;
            const date = Math.floor(Date.now() / 1000)
            result["msg"] = `${historyMsg}paired at ${date},`;
            await rclient.hsetAsync("sys:ept:members:history", appInfo.eid, JSON.stringify(result));
          }
        }
      } catch (err) {
        log.info("error when record paired device history info", err)
      }
      await rclient.hsetAsync(keyName, appInfo.eid, appInfo.deviceName)

      // fire the phone_paired event of a freshly paired app, this is the first time its device name
      // is known. Nothing happens if there is no pending record, i.e. the app is not newly paired
      await pairedAppEventTool.claimPending(appInfo.eid, appInfo.deviceName).catch((err) => {
        log.error("Failed to fire phone_paired event of", appInfo.eid, err.message)
      })

      const keyName2 = "sys:ept:member:lastvisit"
      await rclient.hsetAsync(keyName2, appInfo.eid, Math.floor(Date.now() / 1000))
    }

  }

  async checkLogQueryArgs(msg) {
    const options = Object.assign({}, msg.data);
    delete options.item
    delete options.type
    delete options.apiVer
    if (options.atype) {
      options.type = options.atype
      delete options.atype
    }

    if (msg.data.type == 'tag') {
      options.tag = msg.target;
    } else if (msg.data.type == 'intf') {
      options.intf = msg.target;
    } else if (msg.target != '0.0.0.0') {
      options.mac = msg.target
    }
    if (_.has(options, "local"))
      options.local = Boolean(options.local);

    return options
  }

  async getHandler(gid, msg, appInfo, cloudOptions) {
    if (!msg.data) {
      throw new Error("Malformed request");
    }

    // mtype: get
    // target = ip address
    // data.item = [app, alarms, host]
    if (extMgr.hasGet(msg.data.item)) {
      const result = await extMgr.get(msg.data.item, msg, msg.data.value)
      return result
    }

    const value = msg.data.value;
    const apiVer = msg.data.apiVer;

    switch (msg.data.item) {
      case "host":
      case "tag":
      case "intf":
        if (!msg.target) {
          throw new Error('Invalid target')
        }
        msg.data.begin = msg.data.begin || msg.data.start;
        delete msg.data.start
        return this.flowHandler(msg, msg.data.item)
      case "flows": {
        // options:
        //  count: number of entries returned, default 100
        //  ts: timestamp used to query alarms, default to now
        //  asc: return results in ascending order, default to false
        //  begin/end: time range used to query, will be ommitted when ts is set
        //  type: 'tag' || 'intf' || 'host' (undefined)
        //  atype: 'ip' || 'dns'
        //  direction: 'in' || 'out' || 'lo'
        //  ... all other possible fields ...
        //
        //  note that if a field filter is given, all entries without that field are filtered

        const options = await this.checkLogQueryArgs(msg)

        if (options.start && !options.begin) {
          options.begin = options.start;
          delete options.start
        }

        // prior to audit:local:drop splited from audit:drop
        if (!apiVer || apiVer <= 2) {
          options.regular = options.local != true
          if (options.ntpFlow !== undefined) options.ntp = options.ntpFlow
          if (options.dnsFlow !== undefined) options.dns = options.dnsFlow

          if (!options.audit) { // default to not getting blocked flows
            options.audit = false
            options.localAudit = false
          } else { // audit == true
            // default localAudit to true only if audit is true but false for App supports localFlow
            if (options.localFlow === undefined)
              options.localAudit = true
            else
              options.localAudit = false
          }

          // simple filters used by App
          if (options.local) {
            options.regular = false
            options.ntp = false
            options.dns = false
            options.audit = false
          }
          for (const key of ['category', 'type'])
            if (options[key]) {
              if (!options.include || !options.include.length) {
                options.include = [ {[key]: options[key]} ]
              } else {
                options.include.forEach(filters => filters[key] = options[key])
              }
            }
        }

        const flows = await flowTool.prepareRecentFlows(options)
        if (!apiVer || apiVer == 1) flows.forEach(f => {
          if (f.ltype == 'flow') delete f.type
        })
        return {
          count: flows.length,
          flows,
          nextTs: flows.length ? flows[flows.length - 1].ts : null
        }
      }
      case "auditLogs": { // arguments are the same as get flows
        const options = await this.checkLogQueryArgs(msg)

        // prior to audit:local:drop splited from audit:drop
        if (!apiVer || apiVer <= 2) {
          if (options.audit != false) options.audit = true
          options.localAudit = options.audit

          for (const key of ['category', 'type'])
            if (options[key]) {
              if (!options.include || !options.include.length) {
                options.include = [ {[key]: options[key]} ]
              } else {
                options.include.forEach(filters => filters[key] = options[key])
              }
            }
        }

        delete options.regular
        delete options.local

        const logs = await flowTool.prepareRecentFlows(options)
        return {
          count: logs.length,
          logs,
          nextTs: logs.length ? logs[logs.length - 1].ts : null
        }
      }
      case "blockStatsAggr": {
        //  value.begin/value.end: time range in seconds used to query block stats time slots,
        //  begin included, end excluded, end defaults to now if not given
        const value = msg.data.value || {};
        const { begin } = value;
        const end = value.end == null ? Math.floor(Date.now() / 1000) : value.end;
        if (begin == null || isNaN(begin) || isNaN(end)) {
          throw new Error('Invalid begin/end');
        }
        const blockStats = await this.hostManager.getBlockStatsInRange(Number(begin), Number(end));
        return { blockStats };
      }
      case "categoryAggrCounter": {
        //  value.key: an aggrCounter key in the block stats config, returns its stats per dimension value
        const value = msg.data.value || {};
        if (!_.isString(value.key) || !value.key) {
          throw new Error('Invalid key');
        }
        const dimensions = await this.hostManager.getCategoryAggrCounterDimensions(value.key);
        return { key: value.key, dimensions };
      }
      case "dailyInboundBlockStats": {
        //  value.ts: any time in the local day to return, within the last 7 days
        const value = msg.data.value || {};
        if (value.ts == null || isNaN(value.ts)) {
          throw new Error('Invalid ts');
        }
        const dayStart = localDayStart(Number(value.ts), sysManager.getTimezone());
        const json = {};
        await Promise.all([
          netBotTool.prepareTopFlows(json, 'ipB', 'out', {dayStart, limit: 400}),
          netBotTool.prepareTopFlows(json, 'ifB', 'out', {dayStart, limit: 400}),
        ]);
        return { ts: dayStart, flows: json.flows };
      }
      case "neighbors":
      case "neighborsLocal": {
        if (!msg.target) {
          throw new Error('Invalid target')
        }
        const redisKey = (msg.data.item === "neighborsLocal" ? `neigh:local:` : `neighbor:`) + msg.target;
        const neighbors = await rclient.hgetallAsync(redisKey);
        for (const ip in neighbors) try {
          neighbors[ip] = JSON.parse(neighbors[ip])
        } catch(err) {
          delete neighbors[ip]
          continue
        }
        return neighbors
      }
      case "appTimeUsage": {
        const options = await this.checkLogQueryArgs(msg);
        const result = {};
        await netBotTool.prepareAppTimeUsage(result, options);
        return result;
      }
      case "mypubkey": {
        return { key: this.eptcloud && this.eptcloud.mypubkey() }
      }
      case "vpn":
      case "vpnreset": {
        let regenerate = false
        if (msg.data.item === "vpnreset") {
          regenerate = true;
        }
        const data = await this.hostManager.loadPolicyAsync()
        const vpnConfig = data.vpn || {};
        let externalPort = "1194";
        if (vpnConfig && vpnConfig.externalPort)
          externalPort = vpnConfig.externalPort;
        const protocol = vpnConfig && vpnConfig.protocol;
        const ddnsConfig = data.ddns || {};
        const ddnsEnabled = ddnsConfig.hasOwnProperty("state") ? ddnsConfig.state : true;
        if (msg.data.item === "vpnreset" || !await VpnManager.getSettings("fishboneVPN1")) // do not reconfigure if fishboneVPN1 already exists in get vpn API
          await VpnManager.configureClient("fishboneVPN1", null)

        const { ovpnfile, password, timestamp } = await VpnManager.getOvpnFile("fishboneVPN1", null, regenerate, externalPort, protocol, ddnsEnabled)
        const datamodel = {
          ovpnfile: ovpnfile,
          password: password,
          portmapped: data.vpnPortmapped || false,
          timestamp: timestamp
        };
        const doublenat = await rclient.getAsync("ext.doublenat")
        if (doublenat !== null) {
          datamodel.doublenat = doublenat;
        }
        msg.data.item = "device"
        return datamodel
      }
      case "shadowsocks":
      case "shadowsocksResetConfig": {
        let shadowsocks = require('../extension/shadowsocks/shadowsocks.js');
        let ss = new shadowsocks('info');

        if (msg.data.item === "shadowsocksResetConfig") {
          ss.refreshConfig();
        }

        let config = ss.readConfig();
        return { config: config }
      }
      case "generateRSAPublicKey": {
        const identity = value.identity;
        const regenerate = value.regenerate;
        const prevKey = await ssh.getRSAPublicKey(identity);
        if (prevKey === null || regenerate) {
          await ssh.generateRSAKeyPair(identity);
          const pubKey = await ssh.getRSAPublicKey(identity);
          return { publicKey: pubKey }
        } else
          return { publicKey: prevKey }
      }
      case "sshPrivateKey": {
        const data = await ssh.getPrivateKey()
        return { key: data }
      }
      case "sshRecentPassword":
        return ssh.loadPassword()
      case "sysInfo":
        return SysInfo.getSysInfo()
      case "features":
        // effective feature flags, after merging default/user/cloud/msp/dynamic configs
        return fc.getFeatures()
      case "logFiles":
        return SysInfo.getRecentLogs()
      case "language":
        return { language: sysManager.language }
      case "timezone":
        return { timezone: sysManager.timezone }
      case "alarms": {
        const alarms = await am2.loadActiveAlarmsAsync(value)
        return { alarms: alarms, count: alarms.length }
      }
      case "alarmIDs":
        return am2.loadAlarmIDs();
      case "fetchNewAlarms": {
        const sinceTS = value.sinceTS;
        const timeout = value.timeout || 60;
        const alarms = await am2.fetchNewAlarms(sinceTS, { timeout });
        return { alarms: alarms, count: alarms.length }
      }
      case "alarm":
        return am2.getAlarm(value.alarmID)
      case "alarmDetail": {
        const alarmID = value.alarmID;
        if (alarmID) {
          const basic = await am2.getAlarm(alarmID);
          const detail = (await am2.getAlarmDetail(alarmID)) || {};
          return Object.assign({}, basic, detail)
        } else {
          throw new Error("Missing alarm ID")
        }
      }
      case "selfCheck": {
        const sc = require("../diagnostic/selfcheck.js");
        return sc.check();
      }
      case "blockCheck": {
        const ipOrDomain = value.ipOrDomain;
        const rc = require("../diagnostic/rulecheck.js");
        return rc.checkIpOrDomain(ipOrDomain);
      }
      case "portCheck": {
        const pc = require("../diagnostic/portcheck.js");
        return pc.checkPort(value.port);
      }
      case "transferTrend": {
        const deviceMac = value.deviceMac;
        const destIP = value.destIP;
        if (destIP && deviceMac) {
          return flowTool.getTransferTrend(deviceMac, destIP);
        } else {
          throw new Error("Missing device MAC or destination IP")
        }
      }
      case "pendingAlarms": {
        const offset = value && value.offset;
        const limit = value && value.limit;
        const beginTs = value && value.beginTs;
        const pendingAlarms = await am2.loadPendingAlarms({
          offset: offset,
          limit: limit,
          beginTs: beginTs
        })
        return {
          alarms: pendingAlarms,
          count: pendingAlarms.length
        }
      }
      case "archivedAlarms": {
        const offset = value && value.offset;
        const limit = value && value.limit;
        const beginTs = value && value.beginTs;

        const archivedAlarms = await am2.loadArchivedAlarms({
          offset: offset,
          limit: limit,
          beginTs: beginTs
        })
        return {
          alarms: archivedAlarms,
          count: archivedAlarms.length
        }
      }
      case "policy": {
        const pid = value.pid
        const policy = await pm2.getPolicyForApp(pid)
        if (!policy) {
          throw { code: 404, msg: "Policy not found", data: value}
        }
        return policy
      }
      case "exceptions": {
        const exceptions = await em.loadExceptionsAsync()
        return { exceptions: exceptions, count: exceptions.length }
      }
      case "frpConfig": {
        let _config = frp.getConfig()
        if (_config.started) {
          const obj = await ssh.loadPassword()
          _config.password = obj && obj.password;
        }
        return _config
      }
      case "upstreamDns": {

        const response = await policyManager.getUpstreamDns();
        log.info("upstream dns response", response);
        return response
      }
      case "linkedDomains": {
        const target = value.target;
        const isDomainPattern = value.isDomainPattern || false;
        if (!target) {
          throw { code: 400, msg: "'target' should be specified." }
        } else {
          const domains = await dnsTool.getLinkedDomains(target, isDomainPattern);
          return { domains: domains }
        }
      }
      case "liveCategoryDomains": {
        const category = value.category
        const domains = await categoryUpdater.getDomainsWithExpireTime(category)
        return { domains: domains }
      }
      case "liveCategoryDomainsWithoutExcluded": {
        const category = value.category
        const domains = await categoryUpdater.getDomainsWithExpireTime(category)
        const excludedDomains = await categoryUpdater.getExcludedDomains(category)
        const defaultDomains = await categoryUpdater.getDefaultDomains(category)
        const includedDomains = await categoryUpdater.getIncludedDomains(category)

        const finalDomains = domains.filter(d => !defaultDomains.includes(d.domain)).concat(defaultDomains.map((d) => {
          return { domain: d, expire: 0 };
        })).filter(d => !excludedDomains.includes(d.domain));

        let compareFuction = (x, y) => {
          if (!x || !y) {
            return 0;
          }

          let a = x.domain
          let b = y.domain

          if (!a || !b) {
            return 0;
          }

          if (a.startsWith("*.")) {
            a = a.substring(2)
          }
          if (b.startsWith("*.")) {
            b = b.substring(2)
          }

          if (a.toLowerCase() > b.toLowerCase()) {
            return 1
          } else if (a.toLowerCase() < b.toLowerCase()) {
            return -1
          } else {
            return 0
          }
        };

        let sortedFinalDomains = finalDomains.sort(compareFuction)

        const patternDomains = sortedFinalDomains.filter((de) => {
          return de.domain.startsWith("*.")
        }).map((de) => de.domain.substring(2))

        // dedup battle.net if battle.net and *.battle.net co-exist
        const outputDomains = sortedFinalDomains.filter((de) => {
          const domain = de.domain
          if (excludedDomains.includes(domain)) return false;
          if (!domain.startsWith("*.") && patternDomains.includes(domain)) {
            return false;
          } else {
            return true;
          }
        })

        return { domains: outputDomains, includes: includedDomains }
      }
      case "includedDomains": {
        const category = value.category
        const domains = await categoryUpdater.getIncludedDomains(category)
        return { domains }
      }
      case "excludedDomains": {
        const category = value.category
        const domains = await categoryUpdater.getExcludedDomains(category)
        return { domains }
      }
      case "includedElements": {
        const category = value.category;
        const elements = await categoryUpdater.getIncludedElements(category);
        return { elements }
      }
      case "customizedCategories": {
        const categories = await categoryUpdater.getCustomizedCategories();
        return { categories }
      }
      case "whois": {
        const target = value.target;
        let whois = await intelManager.whois(target);
        return { target, whois }
      }
      case "ipinfo": {
        const ip = value.ip;
        const ipinfo = await intelManager.ipinfo(ip);
        return { ip, ipinfo }
      }
      case "proToken":
        return { token: tokenManager.getToken(gid) }
      case "policies": {
        const number = await pm2.countActivePolicyNumber();
        const options = Object.assign({}, value);
        options.number = value && value.limit;
        const list = await pm2.loadActivePoliciesForApp(options);
        let alarmIDs = list.map((p) => p.aid);
        const alarms = await am2.idsToAlarmsAsync(alarmIDs);

        for (let i = 0; i < list.length; i++) {
          if (list[i] && alarms[i]) {
            list[i].alarmMessage = alarms[i].localizedInfo();
            list[i].alarmTimestamp = alarms[i].timestamp;
          }
        }
        return { policies: list, number: number }
      }
      case "hosts": {
        const json = {};
        const includeVPNDevices = (value && value.includeVPNDevices) || false;
        await this.hostManager.hostsInfoForInit(json, Object.assign({}, value, {includeScanResults:true}));
        if (includeVPNDevices)
          await this.hostManager.identitiesForInit(json)
        return json
      }
      case "networkProfiles": {
        const json = {};
        await this.hostManager.networkProfilesForInit(json);
        return json;
      }
      case "tags": {
        const types = (value && _.isArray(value.types)) ? value.types : [Constants.TAG_TYPE_GROUP, Constants.TAG_TYPE_USER];
        const allTags = await this.tagManager.toJson();
        const tags = {};
        for (const uid in allTags) {
          const type = allTags[uid].type || Constants.TAG_TYPE_GROUP;
          if (types.includes(type))
            tags[uid] = allTags[uid];
        }
        return { tags };
      }
      case "vpnProfile":
      case "ovpnProfile": {
        const vpnClient = await netBotTool.getVPNClient({ 
          type: (value && value.type) || "openvpn",
          profileId: value.profileId,
          mustExist: true
        });
        return vpnClient.getAttributes(true);
      }
      case "vpnProfiles":
      case "ovpnProfiles": {
        const types = (value && value.types) || ["openvpn"];
        if (!Array.isArray(types)) {
          throw { code: 400, msg: "'types' should be an array." }
        }
        let profiles = [];
        for (let type of types) try {
          const c = VPNClient.getClass(type);
          const profileIds = await c.listProfileIds();
          Array.prototype.push.apply(profiles, await Promise.all(profileIds.map(profileId => new c({ profileId }).getAttributes())));
        } catch(err) {
          log.error(err);
          continue;
        }
        return { profiles }
      }
      case "country:supported": {
        const list = await rclient.smembersAsync('country:list')
        return { supported: list }
      }
      case "publicIp":
        return new Promise((resolve, reject) => {
          traceroute.trace(value.checkHost || "8.8.8.8", (err, hops, destination) => {
            if (err) {
              reject(err)
            } else {
              let secondStepIp = hops[1] ? hops[1].ip : "";
              let isPublic = ipUtil.isPublic(secondStepIp);
              resolve({ hops: hops, secondStepIp: secondStepIp, isPublic: isPublic, destination: destination })
            }
          })
        })
      case "networkStatus": {
        const ping = await rclient.hgetallAsync("network:status:ping");
        const dig = await rclient.getAsync("network:status:dig");
        const speedtestResult = (await speedtest()) || {};
        const { download, upload, server } = speedtestResult;
        return {
          ping: ping,
          dig: JSON.parse(dig),
          gigabit: Number(await platform.getNetworkSpeed()) >= 1000,
          speedtest: {
            download: download,
            upload: upload,
            server: server
          }
        }
      }
      case "monthlyDataUsage": {
        let target = msg.target;
        if (!target || target == '0.0.0.0') {
          target = null;
        } else {
          target = target.toUpperCase();
        }
        const { download, upload, totalDownload, totalUpload,
          monthlyBeginTs, monthlyEndTs } = await this.hostManager.monthlyDataStats(target);
        return {
          download: download,
          upload: upload,
          totalDownload: totalDownload,
          totalUpload: totalUpload,
          monthlyBeginTs: monthlyBeginTs,
          monthlyEndTs: monthlyEndTs
        }
      }
      case "monthlyDataUsageOnWans": {
        const dataPlan = await this.hostManager.getDataUsagePlan();
        const globalDate = dataPlan && dataPlan.date || 1;
        const wanConfs = dataPlan && dataPlan.wanConfs || {};
        const wanIntfs = sysManager.getWanInterfaces();
        const result = {};
        for (const wanIntf of wanIntfs) {
          const date = wanConfs[wanIntf.uuid] && wanConfs[wanIntf.uuid].date || globalDate;
          result[wanIntf.uuid] = _.pick(await this.hostManager.monthlyDataStats(`wan:${wanIntf.uuid}`, date), ["download", "upload", "totalDownload", "totalUpload", "monthlyBeginTs", "monthlyEndTs"]);
        }
        return result
      }
      case "dataPlan": {
        const dataPlan = await this.hostManager.getDataUsagePlan();
        const enable = fc.isFeatureOn('data_plan');
        return { dataPlan: dataPlan || {}, enable: enable }
      }
      case "network:filenames": {
        const filenames = await FireRouter.getFilenames();
        return { filenames: filenames }
      }
      case "networkConfig": {
        return FireRouter.getConfig();
      }
      case "assetsConfig": {
        const networkConfig = await FireRouter.getConfig();
        return networkConfig && networkConfig.apc;
      }
      case "networkConfigHistory": {
        const count = value.count || 10;
        const history = await FireRouter.loadRecentConfigFromHistory(count);
        return { history: history }
      }
      case "networkConfigImpact":
        return FireRouter.checkConfig(value.config);
      case "networkState": {
        const live = value.live || false;
        const allInterfaces = await FireRouter.getInterfaceAll(live);
        if (live) {
          // merge live wan connectivity results into interfaces data
          const wanConnectivity = await FireRouter.getWanConnectivity(live);
          if (wanConnectivity && wanConnectivity.wans) {
            for (const wan of Object.keys(wanConnectivity.wans)) {
              if (allInterfaces[wan])
                allInterfaces[wan].state.wanTestResult = wanConnectivity.wans[wan];
            }
          }
        }
        return allInterfaces;
      }
      case "availableWlans":
        return FireRouter.getAvailableWlans()
      case "wlanChannels":
        return FireRouter.getWlanChannels()
      case "wanConnectivity":
        return FireRouter.getWanConnectivity(value.live);
      case "wanInterfaces":
        return FireRouter.getSystemWANInterfaces();
      case "eptGroup": {
        const result = await this.eptcloud.groupFind(this.primarygid);
        if (!result) throw new Error('Group not found!')

        // write members to sys:ept:members
        await this.eptCloudExtension.recordAllRegisteredClients(this.primarygid)
        const resp = { groupName: result.group.name }
        // read from sys:ept:members
        await this.hostManager.encipherMembersForInit(resp)
        return resp
      }
      case "branchUpdateTime": {
        // DO NOT USE: returns branch update time for Red all the time
        const branches = (value && value.branches) || ['beta_6_0', 'release_6_0', 'release_7_0'];
        const result = {};
        for (const branch of branches) {
          result[branch] = await sysManager.getBranchUpdateTime(branch);
        }
        return result
      }
      case "apiStats": {
        const topEid = value && value.topEidNum || 5;
        const topApi = value && value.topApiNum || 3;
        const recent = value && value.recent || 3600;
        return await getApiStats(recent, topEid, topApi);
      }
      case "mspConfig":
        return fc.getMspConfig();
      case "userConfig":
        return fc.getUserConfig();
      case "minAppVersion":
        return this.getMinAppVersions();
      case "dhcpLease": {
        const intf = value.intf;
        if (!intf)
          throw { code: 400, msg: "'intf' should be specified" }
        const af = value.af || 4;

        try {
          const { code, body } = await FireRouter.getDHCPLease(intf, af);
          if (body.errors && !_.isEmpty(body.errors)) {
            throw { code, msg: body.errors[0] }
          } else {
            if (!body.info)
              throw { code: 500, msg: `Failed to get ${af == 4 ? "DHCP" : "DHCPv6"} lease on ${intf}` }
            else
              return body.info
          }
        } catch (err) {
          log.error(`Error occured while getting dhcpLease`, err.message);
          throw { code: 500, msg: `Failed to get ${af == 4 ? "DHCP" : "DHCPv6"} lease on ${intf}` }
        }
      }
      case "upgradeInfo": {
        const result = {
          firewalla: await upgradeManager.getHashAndVersion(),
        }
        const autoUpgrade = await upgradeManager.getAutoUpgradeState()
        result.firewalla.autoUpgrade = autoUpgrade.firewalla

        if (platform.isFireRouterManaged()) {
          result.firerouter = await upgradeManager.getRouterHash()
          result.firerouter.autoUpgrade = autoUpgrade.firerouter
        }
        return result
      }
      default:
        throw new Error("Unsupported get action: " + msg.data.item);
    }
  }

  async validateFlowAppIntel(json) {
    return;

    // await bone.flowgraphAsync(...)
    let flows = json.flows

    let hashCache = {}

    let appFlows = flows.appDetails

    if (Object.keys(appFlows).length > 0) {
      flowUtil.hashIntelFlows(appFlows, hashCache)

      let data;
      try {
        data = await bone.flowgraphAsync('summarizeApp', appFlows)
      } catch (err) {
        log.error("Error when summarizing flowgraph for app", err);
      }

      if (data) {
        flows.appDetails = flowUtil.unhashIntelFlows(data, hashCache)
      }
    }
  }

  async validateFlowCategoryIntel(json) {
    return;

    // await bone.flowgraphAsync(...)
    let flows = json.flows

    let hashCache = {}

    let categoryFlows = flows.categoryDetails

    if (Object.keys(categoryFlows).length > 0) {
      flowUtil.hashIntelFlows(categoryFlows, hashCache)

      let data;
      try {
        data = await bone.flowgraphAsync('summarizeActivity', categoryFlows)
      } catch (err) {
        log.error("Error when summarizing flowgraph for activity", err);
      }

      if (data) {
        flows.categoryDetails = flowUtil.unhashIntelFlows(data, hashCache)
      }
    }
  }

  async flowHandler(msg, type) {
    let { target } = msg
    log.verbose("Getting info on", type, target);

    if (!msg.data) throw new Error('Invalid request')

    const apiVer = msg.data.apiVer
    let begin = msg.data.begin || msg.data.start
    let end = msg.data.end || begin + 3600 * 24;

    // A backward compatibility fix for query host network stats for 'NOW'
    // extend it to a full hour if not enough
    if ((end - begin) < 3600 && msg.data.hourblock === 0) {
      end = begin + 3600;
    }

    let options = {}
    if (begin && end) {
      options.begin = begin
      options.end = end

      log.debug(type, "FlowHandler", new Date(begin * 1000).toLocaleTimeString(), '-', new Date(end * 1000).toLocaleTimeString());
    }
    options.limit = msg.data.limit

    // 0 => now, 1 => single hour stats, other => overall stats (last 24 hours)
    if (msg.data.hourblock != "1" && msg.data.hourblock != "0") {
      options.queryall = true
    }

    // await this.hostManager.getHostsAsync();
    let jsonobj = {}
    switch (type) {
      case 'tag': {
        const tag = this.tagManager.getTagByUid(target);
        if (!tag) throw new Error("Invalid Tag ID");
        options.tag = target;
        jsonobj = tag.toJson();

        options.macs = await this.hostManager.getTagMacs(target);
        target = `${type}:${target}`
        break
      }
      case 'intf': {
        const intf = this.networkProfileManager.getNetworkProfile(target);
        if (!intf) throw new Error("Invalid Network ID")
        options.intf = target;
        if (intf.o && (intf.o.intf === "tun_fwvpn" || intf.o.intf.startsWith("wg") || intf.o.intf.startsWith("awg"))) {
          // add additional macs into options for VPN server network
          const allIdentities = this.identityManager.getIdentitiesByNicName(intf.o.intf);
          const macs = [];
          for (const ns of Object.keys(allIdentities)) {
            const identities = allIdentities[ns];
            for (const uid of Object.keys(identities)) {
              if (identities[uid])
                macs.push(this.identityManager.getGUID(identities[uid]));
            }
          }
          options.macs = macs;
        } else {
          options.macs = this.hostManager.getIntfMacs(options.intf);
        }
        target = `${type}:${target}`
        jsonobj = intf.toJson();
        break
      }
      case 'host': {
        if (target == '0.0.0.0') {
          const macs = this.hostManager.getActiveMACs();
          // add additional macs into options for identities
          const guids = this.identityManager.getAllIdentitiesGUID();
          options.macs = macs.concat(guids)
          break;
        }

        if (this.identityManager.isGUID(target)) {
          const identity = this.identityManager.getIdentityByGUID(target);
          if (!identity) {
            const error = new Error(`Identity GUID ${target} not found`);
            error.code = 404;
            throw error;
          }
          options.mac = this.identityManager.getGUID(identity);
          jsonobj = identity.toJson();
        } else if (target.startsWith(`${Constants.NS_INTERFACE}:`)) {
          const uuid = target.substring(Constants.NS_INTERFACE.length + 1)
          const intf = this.networkProfileManager.getNetworkProfile(uuid);
          if (!intf) throw new Error("Invalid Network ID")
          options.mac = target
          jsonobj = intf.toJson();
          break
        } else {
          const host = await this.hostManager.getHostAsync(target);
          if (!host || !host.o.mac) {
            let error = new Error("Invalid Host");
            error.code = 404;
            throw error;
          }
          options.mac = host.o.mac;
          jsonobj = host.toJson();
          if (platform.isFireRouterManaged())
            await this.hostManager.validateAutoGroup(jsonobj);
        }
        break
      }
      default:
        throw new Error('Invalid target type: ' + type)
    }

    // options.mac has already been validated above (getHostAsync / identity /
    // network profile), so mark it as validated. This lets downstream expendMacs
    // trust it and skip the in-memory hostsdb lookup (getHostFastByMAC), which may
    // transiently miss an inactive device right after a getHosts() rebuild and
    // throw "Invalid mac value".
    if (options.mac) options.macValidated = true;

    let { regular, audit, dns, ntp, local, localAudit, nonLocal } = msg.data
    let legacyLocalBlock = false

    if (!apiVer || apiVer < 3) {
      regular = nonLocal !== false ? true : false
      dns = regular
      audit = audit !== false ? true : false
      ntp = audit
      localAudit = audit
      legacyLocalBlock = audit
    }

    const promises = []
    const tsMetrics = []
    const hostMetrics = []

    // only checks for capability but not feature switch, as feature might be turned off
    if (regular) {
      promises.push(
        netBotTool.prepareTopUploadFlows(jsonobj, options),
        netBotTool.prepareTopDownloadFlows(jsonobj, options),

        netBotTool.prepareDetailedFlowsFromCache(jsonobj, 'app', options),
        netBotTool.prepareDetailedFlowsFromCache(jsonobj, 'category', options),
      )
      tsMetrics.push('upload', 'download', 'conn')
      hostMetrics.push('upload', 'download', 'conn')
    }
    if (dns && platform.isDNSFlowSupported()) {
      tsMetrics.push('dns')
      hostMetrics.push('dns')
    }
    if (audit && platform.isAuditLogSupported()) {
      promises.push(
        netBotTool.prepareTopFlows(jsonobj, 'dnsB', null, Object.assign({}, options, {limit: 400})),
        netBotTool.prepareTopFlows(jsonobj, 'ipB', "in", Object.assign({}, options, {limit: 400})),
        netBotTool.prepareTopFlows(jsonobj, 'ipB', "out", Object.assign({}, options, {limit: 400})),
        netBotTool.prepareTopFlows(jsonobj, 'ifB', "out", Object.assign({}, options, {limit: 400})),
      )
      tsMetrics.push('ipB', 'dnsB', 'ipD')
      hostMetrics.push('ipB', 'dnsB', 'ipD')
    }
    if (ntp && platform.isAuditLogSupported()) {
      tsMetrics.push('ntp')
      hostMetrics.push('ntp')
    }
    if (local) {
      promises.push(
        netBotTool.prepareTopFlows(jsonobj, 'local', 'upload', options),
        netBotTool.prepareTopFlows(jsonobj, 'local', 'download', options),
        netBotTool.prepareTopFlows(jsonobj, 'local', 'in', options),
        netBotTool.prepareTopFlows(jsonobj, 'local', 'out', options),
      )
      if (type != 'host' || target == '0.0.0.0')
        tsMetrics.push('intra:lo', 'conn:lo:intra')
      if (type != 'host' || target != '0.0.0.0')
        tsMetrics.push('upload:lo', 'download:lo', 'conn:lo:in', 'conn:lo:out')
      hostMetrics.push('upload:lo', 'download:lo', 'conn:lo:in', 'conn:lo:out')
    }
    if (localAudit && platform.isAuditLogSupported()) {
      promises.push(
        netBotTool.prepareTopFlows(jsonobj, 'local:ipB', "in", Object.assign({}, options, {limit: 400})),
        netBotTool.prepareTopFlows(jsonobj, 'local:ipB', "out", Object.assign({}, options, {limit: 400})),
      )
      if (type != 'host' || target == '0.0.0.0')
        tsMetrics.push('ipB:lo:intra')
      if (type != 'host' || target != '0.0.0.0')
        tsMetrics.push('ipB:lo:in', 'ipB:lo:out')
      hostMetrics.push('ipB:lo:in', 'ipB:lo:out')
    }
    promises.push(
      this.hostManager.last60MinStatsForInit(jsonobj, target, tsMetrics, { legacyLocalBlock }),
      this.hostManager.last30daysStatsForInit(jsonobj, target, tsMetrics, { legacyLocalBlock }),
      this.hostManager.newLast24StatsForInit(jsonobj, target, tsMetrics, { legacyLocalBlock }),
      this.hostManager.last12MonthsStatsForInit(jsonobj, target, tsMetrics, { legacyLocalBlock }),
    )

    jsonobj.hosts = {}
    const hits = msg.data.hourblock == 24 ? 24 : Math.ceil((Date.now()/1000 - options.begin) / 3600)
    promises.push(asyncNative.eachLimit(options.macs, 20, async (t) => {
      const stats = await this.hostManager.getStats({ granularities: Constants.TS_GRAN_1HOUR, hits }, t, hostMetrics)
      const host = {}
      for (const m of hostMetrics) {
        host[m] = msg.data.hourblock == 24
          ? _.get(stats, 'total' + m[0].toUpperCase() + m.slice(1), 0)
          : _.get(stats[m] && stats[m].find(s => s[0] == options.begin), 1, 0)
      }
      if (legacyLocalBlock) {
        for (const m of ['ipB:lo:intra', 'ipB:lo:in', 'ipB:lo:out']) {
          host.ipB += host[m] || 0
          delete host[m]
        }
      }
      jsonobj.hosts[t] = host
    }))

    if (!msg.data.apiVer || msg.data.apiVer == 1) {
      if (audit) {
        options.audit = true
        options.localAudit = true
      }
      promises.push(flowTool.prepareRecentFlows(_.omit(options, ['queryall']))
        .then( results => { jsonobj.flows = Object.assign(jsonobj.flows || {}, { recent: results }); })
      )
    }

    await Promise.all(promises)

    if (!msg.data.apiVer || msg.data.apiVer == 1) {
      jsonobj.flows.recent.forEach(f => {
        if (f.ltype == 'flow') delete f.type
      })

      if (!jsonobj.flows['appDetails']) { // fallback to old way
        await netBotTool.prepareDetailedFlows(jsonobj, 'app', options)
        await this.validateFlowAppIntel(jsonobj)
      }
      if (!jsonobj.flows['categoryDetails']) { // fallback to old model
        await netBotTool.prepareDetailedFlows(jsonobj, 'category', options)
        await this.validateFlowCategoryIntel(jsonobj)
      }
    }

    return jsonobj;
  }

  /*
   Received jsondata { mtype: 'cmd',
   id: '6C998946-ECC6-4535-90C5-E9525D4BB5B6',
   data: { item: 'reboot' },
   type: 'jsonmsg',
   target: '0.0.0.0' }
   */

  // Main Entry Point
  async cmdHandler(gid, msg) {

    // no need log 
    // it will output via: Received jsondata from app

    if (extMgr.hasCmd(msg.data.item)) {
      return extMgr.cmd(msg.data.item, msg, msg.data.value);
    }

    if (msg.data.item === "dhcpCheck") {
      const dhcp = require("../extension/dhcp/dhcp.js");
      await mode.reloadSetupMode();
      const routerIP = sysManager.myDefaultGateway();
      let DHCPDiscover = false;
      if (routerIP) {
        DHCPDiscover = await dhcp.dhcpServerStatus(routerIP);
      }
      return {
        DHCPMode: await mode.isDHCPModeOn(),
        DHCPDiscover: DHCPDiscover
      }
    }
    if (msg.data.item === "reset") {
      log.info("System Reset");
      platform.ledStartResetting();
      log.info("Resetting device...");
      const result = await DeviceMgmtTool.resetDevice(msg.data.value);
      if (result) {
        log.info("Sending reset response back to app before group is deleted...");

        // start async routine so response got send to app immediately
        (async () => {
          log.info("Deleting Group...");
          // only delete group if reset device is really successful
          await DeviceMgmtTool.deleteGroup(this.eptcloud, this.primarygid);
          log.info("Group deleted");
        })().catch(err => {
          log.error("Got error when deleting group, err:", err.message);
        })

        return
      } else {
        throw new Error("reset failed")
      }
    } else if (msg.data.item === "sendlog") {
      log.info("sendLog");
      return this._sendLog();
    } else if (msg.data.item === "resetSSHKey") {
      await util.promisify(ssh.resetRSAPassword)()
      return;
    }

    let value = msg.data.value;
    switch (msg.data.item) {
      case "upgrade":
        // value.force ignores no_auto_upgrade flag
        upgradeManager.checkAndUpgrade(value.force)
        return
      case "shutdown":
        sysTool.shutdownServices()
        return
      case "shutdown:cancel":
        await sysTool.cancelShutdown()
        return
      case "reboot": {
        const otaSensor = sl.getSensor('OtaSensor');
        const refusal = otaSensor && await otaSensor.rebootRefusal()
        if (refusal)
          throw new Error(refusal)
        sysTool.rebootSystem()
        return
      }
      case "resetpolicy":
        sysTool.resetPolicy()
        return
      case "stopService":
        await sysTool.stopServices();
        return
      case "startService":
        // no need to await, otherwise fireapi will also be restarted
        sysTool.restartServices();
        sysTool.restartFireKickService();
        return
      case "restartFirereset":
        await execFile("sudo", ["systemctl", "restart", "firereset"]);
        return
      case "restartFirestatus":
        await execFile("sudo", ["systemctl", "restart", "firestatus"]);
        return
      case "restartBluetoothRTKService":
        await execFile("sudo", ["systemctl", "restart", "rtk_hciuart"]);
        return
      case "cleanIntel":
        await sysTool.cleanIntel();
        return
      case "rekey":
        await this.eptcloud.reKeyForAll(gid);
        return
      case "syncLegacyKeyToNewKey":
        await this.eptcloud.syncLegacyKeyToNewKey(gid);
        return
      case "checkIn":
        return new Promise((resolve, reject) => {
          sem.sendEventToFireMain({
            type: "PublicIP:Check",
            message: ""
          });
          sem.once("PublicIP:Check:Complete", (e) => {
            log.info("public ip check is complete, check-in cloud now ...");
            sem.sendEventToFireMain({
              type: 'CloudReCheckin',
              message: "",
            });
            sem.once("CloudReCheckinComplete", async (event) => {
              let { ddns, publicIp, publicIp6s } = await rclient.hgetallAsync('sys:network:info')
              try {
                ddns = JSON.parse(ddns);
                publicIp = JSON.parse(publicIp);
                publicIp6s = JSON.parse(publicIp6s);
              } catch (err) {
                log.error("Failed to parse strings:", ddns, publicIp, publicIp6s);
              }
              resolve({ ddns, publicIp, publicIp6s })
            });
          });
        })
      case "ddnsUpdate": {
        let ddns = value.ddns;
        const ddnsToken = value.ddnsToken;
        const fromEid = value.fromEid;
        if (!ddns || !ddnsToken || !fromEid)
          throw { code: 400, msg: "'ddns', 'ddnsToken', and 'fromEid' should be specified"}
        else {
          // save the ddns, token and eid into redis and trigger a check-in
          await rclient.hmsetAsync(Constants.REDIS_KEY_DDNS_UPDATE, {ddns, ddnsToken, fromEid});
          sem.sendEventToFireMain({
            type: 'CloudReCheckin',
            message: "",
          });
          return new Promise((resolve, reject) => {
            sem.once("CloudReCheckinComplete", async (event) => {
              let { ddns, ddnsToken, publicIp } = await rclient.hgetallAsync('sys:network:info')
              try {
                ddns = JSON.parse(ddns);
                publicIp = JSON.parse(publicIp);
              } catch (err) {
                log.error("Failed to parse strings:", ddns, publicIp);
              }
              resolve({ ddns, ddnsToken, publicIp });
            });
          })
        }
      }
      case "debugOn":
        await sysManager.debugOn()
        return
      case "debugOff":
        await sysManager.debugOff()
        return
      case "resetSSHPassword":
        return ssh.resetRandomPassword()
      // the App marks the start and end of a long flow, the action history groups the rows in between (firecommit#3550)
      case "activity:begin":
      case "activity:end":
        return {};
      case "ping": {
        let uptime = process.uptime();
        let now = new Date();
        return {
          uptime: uptime,
          timestamp: now
        }
      }
      case "tag:create": {
        if (!value || !value.name)
          throw { code: 400, msg: "'name' is not specified." }
        else {
          const {name, obj, affiliated} = value;
          const tag = await this.tagManager.createTag(name, obj, _.get(affiliated, "name"), _.get(affiliated, "obj"));
          const result = tag.toJson();
          if (tag.afTag) {
            result.affiliatedTag = tag.afTag.toJson()
          }
          return result;
        }
      }
      case "tag:remove": {
        if (!value || (!value.uid && !value.name))
          throw { code: 400, msg: "'uid' is not specified" }
        else {
          const {uid, name, forceDetach} = value;
          const tag = uid ? this.tagManager.getTagByUid(uid) : this.tagManager.getTagByName(name);
          if (!tag)
            return;
          for (const type of Object.keys(Constants.TAG_TYPE_MAP)) {
            const superTags = await tag.getTags(type);
            if (!forceDetach && superTags.some(superTagUid => {
              const superTag = this.tagManager.getTagByUid(superTagUid);
              if (superTag && superTag.toJson().affiliatedTag == tag.toJson().uid)
                return true;
              return false;
            })) {
              throw { code: 400, msg: `tag is affiliated to another tag and forceDetach is not specified` };
            }
          }
          // the group or user as it was, for the history's refs
          await this._precedeRecord(msg.id, Object.assign({ uid: tag.getUniqueId() }, this.tagManager.getTagRef(tag.getUniqueId())));
          await this.tagManager.removeTag(uid, name);
          return
        }
      }
      case "alarm:block": {
        const result = await am2.blockFromAlarmAsync(value.alarmID, value)
        const { policy, blockedAlarms, alreadyExists } = result

        // only return other matched alarms matchAll is set, originally for backward compatibility
        // matchAll is not used for blocking check
        if (value.matchAll) {
          return {
            policy: policy,
            otherAlarms: blockedAlarms,
            ...am2.ruleSaveFlags(alreadyExists)
          }
        } else
          return policy
      }
      case "alarm:addRule":
        return am2.addRuleFromAlarm(value.alarmID, value)
      case "alarm:allow": {
        const { exception, allowedAlarms, alreadyExists } = await am2.allowFromAlarm(value.alarmID, value)
        if (value && value.matchAll) { // only return other matched alarms if this option is on, for better backward compatibility
          return {
            exception: exception,
            otherAlarms: allowedAlarms,
            alreadyExists: alreadyExists
          }
        } else
          return exception
      }
      case "alarm:unblock":
        await am2.unblockFromAlarmAsync(value.alarmID, value)
        return
      case "alarm:unallow":
        await am2.unallowFromAlarmAsync(value.alarmID, value)
        return
      case "alarm:unblock_and_allow":
        await am2.unblockFromAlarmAsync(value.alarmID, value)
        await am2.allowFromAlarm(value.alarmID, value)
        return
      case "alarm:ignore": {
        const ignoreIds = await am2.ignoreAlarm(value.alarmID, value || {})
        return { ignoreIds: ignoreIds }
      }
      case "alarm:ignoreAll":
        await am2.ignoreAllAlarmAsync();
        return
      case "alarm:report":
        await am2.reportBug(value.alarmID, value.feedback)
        return
      case "alarm:delete": {
        const alarmIDs = value.alarmIDs;
        // the alarms as they were, for the history's refs
        const deleting = _.compact(_.isArray(alarmIDs) ? alarmIDs : [value.alarmID]).map(String);
        const before = deleting.length ? await am2.idsToAlarmsAsync(deleting, false, false).catch(() => []) : [];
        const refs = _.compact(before).map(a => Object.assign({ aid: a.aid }, alarmRef(a)));
        // one alarm as an object, a list as a list, like policy:delete
        await this._precedeRecord(msg.id, _.isArray(alarmIDs) ? refs : refs[0]);
        if (alarmIDs && _.isArray(alarmIDs)) {
          for (const alarmID of alarmIDs) {
            alarmID && await am2.removeAlarmAsync(alarmID);
          }
        } else {
          await am2.removeAlarmAsync(value.alarmID);
        }
        return
      }
      case "alarm:deleteActiveAll":
        await am2.deleteActiveAllAsync();
        return
      case "alarm:deleteArchivedAll":
        await am2.deleteArchivedAllAsync();
        return
      case "alarm:archiveByException": {
        const exceptionID = value.exceptionID;
        const result = await am2.archiveAlarmByExceptionAsync(exceptionID);
        return result
      }
      case "policy:create": {
        const policyRaw = new Policy(value)

        const { policy, alreadyExists } = await pm2.checkAndSaveAsync(policyRaw)
        if (alreadyExists == "duplicated") {
          throw { code: 409, msg: "Policy already exists", data: policy}
        } else if (alreadyExists == "duplicated_and_updated") {
          const p = JSON.parse(JSON.stringify(policy))
          p.updated = true // a kind hacky, but works
          // merged into the existing rule, not a new one
          this.noteRequestChange(msg, "updated");
          sem.emitEvent({
            type: "Policy:Updated",
            pid: policy.pid,
            toProcess: "FireMain"
          });
          return p
        } else {
          this.noteRequestChange(msg, "created");
          this._scheduleRedisBackgroundSave();
          return policy
        }
      }
      case "policy:toggle": {
        const policy = value
        const pid = policy.pid
        const oldPolicy = await pm2.getPolicy(pid)
        if (!oldPolicy) {
          throw { code: 404, msg: "Policy not found", data: policy}
        }
        // Set the disabled field to reverse of current value
        const disabled = _.get(oldPolicy, 'disabled', '0') == '0' ? '1' : '0';
        value.disabled = disabled
        // Fall through to policy:update
      }
      case "policy:update": {
        const policy = value

        const pid = policy.pid
        const oldPolicy = await pm2.getPolicy(pid)
        const policyObj = new Policy(Object.assign({}, oldPolicy, policy));
        const samePolicies = await pm2.getSamePolicies(policyObj);
        if (_.isArray(samePolicies) && samePolicies.filter(p => p.pid != pid).length > 0) {
          throw { code: 409, msg: "policy already exists", data: samePolicies[0] }
        } else {
          // the whole rule, so the record still names it after the rule is deleted (#11892),
          // without the raw flow of its last hit. Nothing is stored yet: an update that fails changed no field
          const origin = oldPolicy && _.omit(oldPolicy, ALARM_DERIVED_RULE_FIELDS);
          await this._precedeRuleUpdate(msg.id, origin, []);
          policy.updatedTime = Date.now() / 1000;
          await pm2.updatePolicyAsync(policy)
          const newPolicy = await pm2.getPolicy(pid)
          // the fields the update changed, read back as the box stores them: the App sends numbers for what
          // redis keeps as strings, and the whole rule with the fields the box sets itself
          if (newPolicy) await this._precedeRuleUpdate(msg.id, origin, ruleUpdateDifference(policy, oldPolicy, newPolicy));
          pm2.tryPolicyEnforcement(newPolicy, 'reenforce', oldPolicy)
          sem.emitEvent({
            type: "Policy:Updated",
            pid: pid,
            toProcess: "FireMain"
          });
          this._scheduleRedisBackgroundSave();
          return await pm2.formatPolicyLastHitFlowForApp(newPolicy)
        }
      }
      case "policy:delete": {
        const policyIDs = value.policyIDs;
        if (policyIDs && _.isArray(policyIDs)) {
          let results = {};
          let orig = [];
          for (const policyID of policyIDs) {
            let policy = await pm2.getPolicy(policyID);
            if (policy) {
              orig.push(policy);
              await pm2.disableAndDeletePolicy(policyID)
              policy.deleted = true;
              results[policyID] = policy;
            } else {
              results[policyID] = "invalid policy";
            }
          }
          await this._precedeRecord(msg.id, orig);
          this._scheduleRedisBackgroundSave();
          return results
        } else {
          let policy = await pm2.getPolicy(value.policyID)
          await this._precedeRecord(msg.id, policy);
          if (policy) {
            await pm2.disableAndDeletePolicy(value.policyID)
            policy.deleted = true // policy is marked ask deleted
            this._scheduleRedisBackgroundSave();
            return policy
          } else {
            throw new Error("invalid policy: ", value);
          }
        }
      }
      case "policy:batch": {
        /*
            actions: {create: [policy instance], delete: [policy instance], update:[policyID]}
            */
        const actions = value.actions;
        if (actions) {
          // the rules it updates or deletes as they were, as policy:delete records them
          const pids = _.uniq(_.castArray(actions.update || []).map(p => _.isPlainObject(p) ? p.pid : p)
            .concat(_.castArray(actions.delete || [])).filter(pid => !_.isNil(pid)).map(String));
          if (pids.length) await this._precedeRecord(msg.id, _.compact(await Promise.all(pids.map(pid => pm2.getPolicy(pid).catch(() => null)))));
          const result = await pm2.batchPolicy(actions)
          this._scheduleRedisBackgroundSave();
          return result
        } else {
          throw new Error("invalid actions");
        }
      }
      case "policy:enable": {
        const policyID = value.policyID
        if (policyID) {
          let policy = await pm2.getPolicy(value.policyID)
          if (policy) {
            await pm2.enablePolicy(policy)
            return await pm2.formatPolicyLastHitFlowForApp(policy)
          } else {
            throw new Error("invalid policy");
          }
        } else {
          throw new Error("invalid policy ID");
        }
      }
      case "policy:disable": {
        const policyID = value.policyID
        if (policyID) {
          let policy = await pm2.getPolicy(value.policyID)
          if (policy) {
            await pm2.disablePolicy(policy)
            return await pm2.formatPolicyLastHitFlowForApp(policy)
          } else {
            throw new Error("invalid policy");
          }
        } else {
          throw new Error("invalid policy ID")
        }
      }
      case "policy:reset": {
        log.info('Reseting all policies', value)
        const policyState = await rclient.getAsync(Constants.REDIS_KEY_POLICY_STATE)
        if (policyState != 'done') throw new Error(`Invalid policy state, ${policyState}`)

        // setting firerouter config takes a few seconds, run it in parallel with the whole routine
        await Promise.all([
          value.route && FireRouter.removeStaticRoutes(), // false is not a promise so && is safe here
          (async () => {
            // monitorable policies
            const nativeFamilyMode = _.get(this.hostManager.policy, 'app.family.mode') == 'native'

            const hosts = await this.hostManager.getHostsAsync({includeInactiveHosts: true})
            const identities = _.flatMapDeep(this.identityManager.getAllIdentities(), Object.values)
            const networks = Object.values(this.networkProfileManager.networkProfiles)
            const tags = Object.values(this.tagManager.tags)
            const allMonitorables = _.concat(hosts, identities, tags, networks, this.hostManager).filter(Boolean)

            const dns = new Set();
            const monitoringInterfaces = sysManager.getMonitoringInterfaces();
            for (const i of monitoringInterfaces) {
              (i.dns || []).concat(i.resolver || []).forEach(ip => dns.add(ip))
            }

            for (const m of allMonitorables) {
              for (const pKey of ['family', 'doh', 'dnsmasq', 'unbound']) try {
                const policy = m.policy[pKey]
                if (policy !== undefined) switch(pKey) {
                  case 'family':
                    if (nativeFamilyMode) {
                      if (value.audit)
                        await m.resetPolicy(pKey)
                    } else {
                      if (value.dns)
                        await m.resetPolicy(pKey)
                    }
                    break
                  case 'dnsmasq':
                    // not reseting DNS booster for local DNS server
                    if (m instanceof Host && dns.has(m.o.ipv4) || (m.o.ipv6Addr || []).some(ip6 => dns.has(ip6)))
                      continue // pKey loop
                    break
                  default:
                    if (value.dns)
                      await m.resetPolicy(pKey)
                }
              } catch(err) {
                log.error(`Error reseting ${pKey} for ${m.getGUID()}`, m.policy[pKey], err)
              }
            }

            if (value.audit) {
              // native family protect, all related policies managed by App
              if (nativeFamilyMode) {
                // dup the policy so compare in setPolicyAsync() returns false
                const newPolicy = JSON.parse(JSON.stringify(this.hostManager.policy.app))
                delete newPolicy.family
                await this.hostManager.setPolicyAsync('app', newPolicy)
                await extMgr.cmd('familyReset')
              }
            }
            if (value.dns) {
              if (!nativeFamilyMode) {
                if (_.get(this.hostManager.policy, 'app.family')) {
                  const newPolicy = JSON.parse(JSON.stringify(this.hostManager.policy.app))
                  delete newPolicy.family
                  await this.hostManager.setPolicyAsync('app', newPolicy)
                }
                await extMgr.cmd('familyReset')
              }
              await extMgr.cmd('dohReset')
              await extMgr.cmd('unboundReset')
            }


            // policy rules related
            const grouped = await pm2.getPoliciesByAction()

            if (value.audit) {
              // _.concat always returns an array
              const pAllowBlock = _.concat(grouped.allow, grouped.block).filter(Boolean)
              // save feature related allows, and adding back later
              const pFeature = _.groupBy(pAllowBlock, p =>
                p.purpose && (['port_forwarding', 'dmz'].includes(p.purpose) || p.purpose.startsWith('vpn_'))
                || false
              )
              const pAudit = pFeature[false] || []
              log.info('Reseting audit policies', pAudit.length)

              // MSP policies will be reset and later added back by MSP

              // clear data in FireMain (CategoryUpdater, CountryUpdater, and DomainUpdater)
              // won't split out customizedCategories for qos here, clear everything and
              // re-enforce qos/route rules later for a simple approach
              sem.sendEventToFireMain({
                type: "Category:Flush",
              });
              sem.sendEventToFireMain({
                type: "Domain:Flush",
              });
              await dnsmasq.flushPolicyFilters(pAudit.map(p => p.pid))
              await pm2.deletePoliciesData(pAudit)
              await execFile("sudo", [`${f.getFirewallaHome()}/control/reset_iptables_audit.sh`])

              // always recreate inbound firewall and active protect
              if (await mode.isRouterModeOn()) {
                await pm2.createInboundFirewallRule()
              }
              await pm2.createActiveProtectRule();
              (pFeature[true] || []).forEach(p => pm2.tryPolicyEnforcement(p))
            }

            const pQos = grouped.qos || []
            if (value.qos) {
              this.hostManager.resetPolicy('qos')
              log.info('Reseting qos policies', pQos.length)
              await dnsmasq.flushPolicyFilters(pQos.map(p => p.pid))
              await pm2.deletePoliciesData(pQos)
              await execFile("sudo", [`${f.getFirewallaHome()}/control/reset_iptables_qos.sh`])

            } else if (value.audit) {
              log.info('Reenforcing qos policies', pQos.length)
              pQos.forEach(p => pm2.tryPolicyEnforcement(p))
            }

            const pRoute = grouped.route || []
            if (value.route) {
              log.info('Reseting route policies', pRoute.length)
              await dnsmasq.flushPolicyFilters(pRoute.map(p => p.pid))
              await pm2.deletePoliciesData(pRoute)
              await execFile("sudo", [`${f.getFirewallaHome()}/control/reset_iptables_route.sh`])

            } else if (value.audit) {
              log.info('Reenforcing route policies', pRoute.length)
              pRoute.forEach(p => pm2.tryPolicyEnforcement(p))
            }

            if (value.dns) {
              const pDNS = _.concat(grouped.address, grouped.resolve).filter(Boolean)
              log.info('Reseting dns policies', pDNS.length)
              await dnsmasq.flushPolicyFilters(pDNS.map(p => p.pid))
              await pm2.deletePoliciesData(pDNS)
            }
          })()
        ])

        return
      }
      case "policy:resetStats": {
        await pm2.resetStats(value.policyIDs)
        return
      }
      case "policy:search": {
        const resultCheck = await pm2.checkSearchTarget(value.target);
        if (resultCheck.err != null) {
          return resultCheck.err
        }

        let data = await pm2.searchPolicy(resultCheck.waitSearch, resultCheck.isDomain, value.target);
        data.exceptions = await em.searchException(value.target);
        if (resultCheck.isDomain) {
          data.dnsmasqs = await dnsmasq.searchDnsmasq(value.target);
        }
        return data
      }
      case "acl:check": {
        const matchedRule = await pm2.checkACL(value.localMac, value.localPort, value.remoteType, value.remoteVal, value.remotePort, value.protocol, value.direction || "outbound");
        return { matchedRule: matchedRule }
      }
      case "route:check": {
        const matchedRoute = await pm2.checkRoute(value.localMac, value.localPort, value.remoteType, value.remoteVal, value.remotePort, value.protocol, value.direction || "outbound");
        return { matchedRoute: matchedRoute }
      }
      case "wifi:switch": {
        if (!value.ssid || !value.intf) {
          throw { code: 400, msg: "both 'ssid' and 'intf' should be specified" }
        } else {
          const resp = await FireRouter.switchWifi(value.intf, value.ssid, value.params);
          if (resp && _.isArray(resp.errors) && resp.errors.length > 0) {
            const err = { code: 400, msg: `Failed to switch wifi on ${value.intf} to ${value.ssid}`, errors: resp.errors };
            // firerouter puts wpa_supplicant's reason first when the credentials are rejected
            if (WIFI_SWITCH_ERR_IDS.includes(resp.errors[0]))
              err.errID = resp.errors[0];
            throw err;
          } else {
            return
          }
        }
      }
      case "network:txt_file:save": {
        if (!value.filename || !value.content) {
          throw { code: 400, msg: "both 'filename' and 'content' should be specified" }
        } else {
          await FireRouter.saveTextFile(value.filename, value.content);
          return
        }
      }
      case "network:txt_file:load": {
        if (!value.filename) {
          throw { code: 400, msg: "'filename' should be specified" }
        } else {
          const content = await FireRouter.loadTextFile(value.filename);
          return { content: content }
        }
      }
      case "network:file:remove": {
        if (!value.filename) {
          throw { code: 400, msg: "'filename' should be specified" }
        } else {
          await FireRouter.removeFile(value.filename);
          return
        }
      }
      case "intel:finger": {
        const target = value.target;
        if (target) {
          let result;
          try {
            result = await bone.intelFinger(target);
          } catch (err) {
            log.error("Error when intel finger", err);
          }
          if (result && result.whois) {
            return result
          } else {
            throw new Error(`failed to fetch intel for target: ${target}`);
          }
        } else {
          throw new Error(`invalid target: ${target}`);
        }
      }
      case 'customIntel:list':
        return intelTool.listCustomIntel(value.type)
      case 'customIntel:update': {
        const { target, type, del } = value
        const add = !del

        const intel = add ? value.intel : await intelTool.getCustomIntel(type, target)
        if (!intel) throw new Error('Intel not found')

        log.debug(add ? 'add' : 'remove', intel)

        await intelTool.updateCustomIntel(type, target, value.intel, add)

        return
      }
      case "exception:create": {
        const result = await em.createException(value)
        sem.sendEventToOthers({
          type: "ExceptionChange",
          message: ""
        });
        return result
      }
      case "exception:update": {
        const result = await em.updateException(value)
        sem.sendEventToOthers({
          type: "ExceptionChange",
          message: ""
        });
        return result
      }
      case "exception:delete":
        // the mute as it was, its device and group for the history's refs
        await this._precedeRecord(msg.id, await em.getException(value.exceptionID).catch(() => null));
        await em.deleteException(value.exceptionID)
        sem.sendEventToOthers({
          type: "ExceptionChange",
          message: ""
        });
        return
      case "reset":
        return
      case "startSupport": {
        const timeout = (value && value.timeout) || null;
        let { config, errMsg } = await frp.remoteSupportStart(timeout);
        if (config.startCode == FRPSUCCESSCODE) {
          const obj = await ssh.resetRandomPassword();
          config.password = obj && obj.password;
          config.passwordTs = obj && obj.timestamp;
          return config
        } else {
          throw errMsg.join(";")
        }
      }
      case "stopSupport":
        await frp.stop()
        await ssh.resetRandomPassword();
        return
      case "setManualSpoof": {
        let mac = value.mac
        let manualSpoof = value.manualSpoof ? "1" : "0"

        if (!mac) {
          throw new Error("invalid request")
        }

        await hostTool.updateMACKey({
          mac: mac,
          manualSpoof: manualSpoof
        })

        if (await mode.isManualSpoofModeOn()) {
          await sm.loadManualSpoof(mac)
        }

        return
      }
      case "manualSpoofUpdate":
        await modeManager.publishManualSpoofUpdate()
        return
      case "isSpoofRunning": {
        let timeout = value.timeout

        let running = false

        if (timeout) {
          let begin = Date.now() / 1000;

          while (Date.now() / 1000 < begin + timeout) {
            const secondsLeft = Math.floor((begin + timeout) - Date.now() / 1000);
            log.info(`Checking if spoofing daemon is active... ${secondsLeft} seconds left`)
            running = await sm.isSpoofRunning()
            if (running) {
              break
            }
            await delay(1000)
          }

        } else {
          running = await sm.isSpoofRunning()
        }

        return { running }
      }
      case "spoofMe": {
        let ip = value.ip
        let name = value.name

        if (net.isIPv4(ip)) {
          sem.emitEvent({
            type: "DeviceUpdate",
            message: `Manual submit a new device via API ${ip} ${name}`,
            host: {
              ipv4: ip,
              ipv4Addr: ip,
              bname: name,
              from: "spoofMe"
            },
            toProcess: 'FireMain'
          })

          return
        } else {
          throw new Error("Invalid IP Address")
        }

      }
      case "validateSpoof": {
        let ip = value.ip
        let timeout = value.timeout || 60 // by default, wait for 60 seconds

        // add current ip to spoof list
        await sm.directSpoof(ip)

        let begin = Date.now() / 1000;

        let result = false

        while (Date.now() / 1000 < begin + timeout) {
          log.info(`Checking if IP ${ip} is being spoofed, ${-1 * (Date.now() / 1000 - (begin + timeout))} seconds left`)
          result = await sm.isSpoof(ip)
          if (result) {
            break
          }
          await delay(1000)
        }

        return {
          result: result
        }
      }
      case "bootingComplete":
        await f.setBootingComplete()
        this._scheduleRedisBackgroundSave();
        return
      case "resetBootingComplete":
        await f.resetBootingComplete()
        return
      case "resetPort": {
        const ports = resettableEthernetPorts(value);
        log.info("Resetting link on ethernet ports", ports);
        return await networkTool.resetEthernetPorts(ports);
      }
      case "resetPortStats": {
        const ports = resettableEthernetPorts(value);
        log.info("Resetting counters on ethernet ports", ports);
        return await this.hostManager.resetNicCounters(ports);
      }
      case "joinBeta":
        await this.switchBranch("beta")
        return
      case "leaveBeta":
        await this.switchBranch("prod")
        return
      case "switchBranch":
        await this.switchBranch(value.target)
        return
      case "switchFirmwareBranch":
        await FireRouter.switchBranch(value.target);
        return
      case "enableBinding":
        await sysTool.restartFireKickService()
        return
      case "disableBinding":
        await sysTool.stopFireKickService()
        return
      case "isBindingActive": {
        const active = await sysTool.isFireKickRunning();
        return { active }
      }
      case "enableFeature": {
        const featureName = value.featureName;
        if (featureName) {
          await this._precedeRecord(msg.id, fc.isFeatureOn(featureName));
          await fc.enableDynamicFeature(featureName)
        }
        return
      }
      case "disableFeature": {
        const featureName = value.featureName;
        if (featureName) {
          await this._precedeRecord(msg.id, fc.isFeatureOn(featureName));
          await fc.disableDynamicFeature(featureName)
        }
        return
      }
      case "clearFeatureDynamicFlag": {
        const featureName = value.featureName;
        if (featureName) {
          await this._precedeRecord(msg.id, fc.isFeatureOn(featureName));
          await fc.clearDynamicFeature(featureName)
        }
        return
      }
      case "releaseMonkey": {
        sem.emitEvent({
          type: "ReleaseMonkey",
          message: "Release a monkey to test system",
          toProcess: 'FireMain',
          monkeyType: value && value.monkeyType
        })
        return
      }
      case "reloadCategoryFromBone": {
        const category = value.category
        sem.emitEvent({
          type: "Categorty:ReloadFromBone", // force re-activate category
          category: category,
          toProcess: "FireMain"
        })
        return
      }
      case "deleteCategory": {
        const category = value.category;
        if (category) {
          sem.emitEvent({
            type: "Category:Delete",
            category: category,
            toProcess: "FireMain"
          })
          return
        } else {
          throw { code: 400, msg: `Invalid category: ${category}` }
        }
      }
      case "addIncludeDomain": {
        const category = value.category
        let domain = value.domain
        if (!isCategoryDomainValid(domain)) {
          throw { code: 400, msg: "Invalid domain." }
        }

        domain = domain.toLowerCase();
        await categoryUpdater.addIncludedDomain(category, domain)
        const event = {
          type: "UPDATE_CATEGORY_DOMAIN",
          domain: domain,
          action: "addIncludeDomain",
          category,
          message: 'addIncludeDomain: ' + category,
        }
        sem.sendEventToOthers(event);
        await bone.intelAdvice({
          target: domain,
          key: 'noip',
          value: { category, notes: 'add inclusion' },
        });
        return
      }
      case "removeIncludeDomain": {
        const category = value.category
        const domain = value.domain
        if (!isCategoryDomainValid(domain)) {
          throw { code: 400, msg: "Invalid domain." }
        }
        await categoryUpdater.removeIncludedDomain(category, domain)
        const event = {
          type: "UPDATE_CATEGORY_DOMAIN",
          domain: domain,
          action: "removeIncludeDomain",
          category,
          message: 'removeIncludeDomain: ' + category,
        };
        sem.sendEventToOthers(event);
        await bone.intelAdvice({
          target: domain,
          key: 'noip',
          value: { category: 'not_' + category, notes: 'remove inclusion' },
        });
        return
      }
      case "addExcludeDomain": {
        const category = value.category
        let domain = value.domain
        if (!isCategoryDomainValid(domain)) {
          throw { code: 400, msg: "Invalid domain." }
        }
        domain = domain.toLowerCase();
        await categoryUpdater.addExcludedDomain(category, domain)
        const event = {
          type: "UPDATE_CATEGORY_DOMAIN",
          domain: domain,
          action: "addExcludeDomain",
          category,
          message: 'addExcludeDomain: ' + category,
        };
        sem.sendEventToOthers(event);
        await bone.intelAdvice({
          target: domain,
          key: 'noip',
          value: { category: 'not_' + category, notes: 'add exclusion' },
        });
        return
      }
      case "removeExcludeDomain": {
        const category = value.category
        const domain = value.domain
        if (!isCategoryDomainValid(domain)) {
          throw { code: 400, msg: "Invalid domain." }
        }
        await categoryUpdater.removeExcludedDomain(category, domain)
        const event = {
          type: "UPDATE_CATEGORY_DOMAIN",
          domain: domain,
          action: "removeExcludeDomain",
          category,
          message: 'removeExcludeDomain: ' + category,
        };
        sem.sendEventToOthers(event);
        await bone.intelAdvice({
          target: domain,
          key: 'noip',
          value: { category, notes: 'remove exclusion' },
        });
        return
      }
      case "updateIncludedElements": {
        const category = value.category;
        const elements = value.elements;
        // elements end up in a dnsmasq config file parsed by root, a valid element (domain, address,
        // port or regex) is printable ASCII without whitespace. anything but an array is refused
        if (!_.isArray(elements) || elements.some(e => !_.isString(e) || e.length === 0 || e.length > 1024 || !/^[\x21-\x7e]+$/.test(e))) {
          throw { code: 400, msg: "Invalid elements." }
        }
        await categoryUpdater.updateIncludedElements(category, elements);
        const event = {
          type: "UPDATE_CATEGORY_DOMAIN",
          category,
          message: 'updateIncludedElements: ' + category,
        };
        sem.sendEventToOthers(event);
        return
      }
      case "createOrUpdateCustomizedCategory": {
        const category = value.category;
        const obj = value.obj;
        // category becomes a dnsmasq config file name and an ipset name, a new one is a generated uuid
        if (category && (!_.isString(category) || category.length > 64 || !/^[A-Za-z0-9_-]+$/.test(category))) {
          throw { code: 400, msg: "Invalid category." }
        }
        const c = await categoryUpdater.createOrUpdateCustomizedCategory(category, obj);
        return c
      }
      case "removeCustomizedCategory": {
        const category = value.category;
        // category becomes a dnsmasq config file name and an ipset name
        if (!_.isString(category) || category.length > 64 || !/^[A-Za-z0-9_-]+$/.test(category)) {
          throw { code: 400, msg: "Invalid category." }
        }
        // the target list as it was, its name for the history
        await this._precedeRecord(msg.id, await rclient.hgetallAsync(categoryUpdater._getCustomizedCategoryKey(category)).catch(() => null));
        await categoryUpdater.removeCustomizedCategory(category);
        return
      }
      case "createOrUpdateRuleGroup": {
        const uuid = value.uuid;
        const obj = value.obj;
        const rg = await pm2.createOrUpdateRuleGroup(uuid, obj);
        return rg
      }
      case "removeRuleGroup": {
        const uuid = value.uuid;
        await this._precedeRecord(msg.id, await rclient.hgetallAsync(pm2._getRuleGroupRedisKey(uuid)).catch(() => null));
        await pm2.deleteRuleGroupRelatedPolicies(uuid);
        await pm2.removeRuleGroup(uuid);
        return
      }
      case "createOrUpdateVirtWanGroup": {
        if (_.isEmpty(value.name) || _.isEmpty(value.wans) || _.isEmpty(value.type)) {
          throw {code: 400, msg: "'name', 'wans' and 'type' should be specified"}
        }
        await this.virtWanGroupManager.createOrUpdateVirtWanGroup(value);
        return
      }
      case "removeVirtWanGroup": {
        if (_.isEmpty(value.uuid)) {
          throw {code: 400, msg: "'uuid' should be specified"}
        }
        await pm2.deleteVirtWanGroupRelatedPolicies(value.uuid);
        await this.virtWanGroupManager.removeVirtWanGroup(value.uuid);
        return
      }
      case "boneMessage": {
        if (value.control === "script" || value.control === "raw" || value.control === "cloud") {
          throw { code: 403, msg: `'${value.control}' control is not allowed via app API` };
        }
        this.boneMsgHandler(value);
        return
      }
      case "generateProToken": {
        tokenManager.generateToken(gid);
        return
      }
      case "revokeProToken": {
        tokenManager.revokeToken(gid);
        return
      }
      case "vpnProfile:grant": {
        const cn = value.cn;
        const regenerate = value.regenerate || false;
        if (!cn) {
          throw { code: 400, msg: "'cn' is not specified." }
        }
        if (!isValidCommonName(cn)) {
          throw { code: 400, msg: "'cn' should only contain alphanumeric letters and no longer than 32 characters." }
        }
        const settings = value.settings || {};
        const allowCustomizedProfiles = platform.getAllowCustomizedProfiles() || 1;
        const allSettings = await VpnManager.getAllSettings();
        if (Object.keys(allSettings).filter((name) => {
          return name !== "fishboneVPN1" && name !== cn;
        }).length >= allowCustomizedProfiles) {
          // Only one customized VPN profile is supported currently besides default VPN profile fishboneVPN1
          throw { code: 401, msg: `Only ${allowCustomizedProfiles} customized VPN profile${allowCustomizedProfiles > 1 ? 's are' : ' is'} supported.` }
        } else {
          const systemPolicy = await this.hostManager.loadPolicyAsync();
          const vpnConfig = systemPolicy.vpn || {};
          let externalPort = "1194";
          if (vpnConfig && vpnConfig.externalPort)
            externalPort = vpnConfig.externalPort;
          const protocol = vpnConfig && vpnConfig.protocol;
          const ddnsConfig = systemPolicy.ddns || {};
          const ddnsEnabled = ddnsConfig.hasOwnProperty("state") ? ddnsConfig.state : true;
          await VpnManager.configureClient(cn, settings)
          const { ovpnfile, password, timestamp } = await VpnManager.getOvpnFile(cn, null, regenerate, externalPort, protocol, ddnsEnabled)
          return { ovpnfile, password, settings, timestamp }
        }
      }
      case "vpnProfile:delete": {
        const cn = value.cn;
        if (!cn) {
          throw { code: 400, msg: "'cn' is not specified." }
        }
        if (!isValidCommonName(cn)) {
          throw { code: 400, msg: "'cn' should only contain alphanumeric letters and no longer than 32 characters." }
        }
        await VpnManager.revokeOvpnFile(cn);
        return
      }
      case "vpnProfile:get": {
        const cn = value.cn;
        if (!cn) {
          throw { code: 400, msg: "'cn' is not specified." }
        }
        if (!isValidCommonName(cn)) {
          throw { code: 400, msg: "'cn' should only contain alphanumeric letters and no longer than 32 characters." }
        }
        const settings = await VpnManager.getSettings(cn);
        if (!settings) {
          throw { code: 404, msg: `VPN profile of ${cn} does not exist.` }
        }
        const systemPolicy = await this.hostManager.loadPolicyAsync();
        const vpnConfig = systemPolicy.vpn || {};
        let externalPort = "1194";
        if (vpnConfig && vpnConfig.externalPort)
          externalPort = vpnConfig.externalPort;
        const protocol = vpnConfig && vpnConfig.protocol;
        const ddnsConfig = systemPolicy.ddns || {};
        const ddnsEnabled = ddnsConfig.hasOwnProperty("state") ? ddnsConfig.state : true;
        const { ovpnfile, password, timestamp } = await VpnManager.getOvpnFile(cn, null, false, externalPort, protocol, ddnsEnabled)
        return { ovpnfile, password, settings, timestamp }
      }
      case "vpnProfile:list": {
        const allSettings = await VpnManager.getAllSettings();
        const statistics = await new VpnManager().getStatistics();
        const vpnProfiles = [];
        for (let cn in allSettings) {
          // special handling for common name starting with fishboneVPN1
          const timestamp = await VpnManager.getVpnConfigureTimestamp(cn);
          vpnProfiles.push({ cn: cn, settings: allSettings[cn], connections: statistics && statistics.clients && Array.isArray(statistics.clients) && statistics.clients.filter(c => (cn === "fishboneVPN1" && c.cn.startsWith(cn)) || c.cn === cn) || [], timestamp: timestamp });
        }
        return vpnProfiles
      }
      case "vpnConnection:kill": {
        if (!value.addr) {
          throw { code: 400, msg: "'addr' is not specified." }
        }
        const addrPort = value.addr.split(":");
        if (addrPort.length != 2) {
          throw { code: 400, msg: "'addr' should consist of '<ip address>:<port>" }
        }
        const addr = addrPort[0];
        const port = addrPort[1];
        if (!net.isIPv4(addr) || Number.isNaN(port) || !Number.isInteger(Number(port)) || Number(port) < 0 || Number(port) > 65535) {
          throw { code: 400, msg: "IP address should be IPv4 format and port should be in [0, 65535]" }
        }
        await new VpnManager().killClient(value.addr);
        return
      }
      case "startVpnClient": {
        const type = value.type;
        const profileId = value.profileId;
        const vpnClient = await netBotTool.getVPNClient({ type, profileId });
        await vpnClient.setup()
        const { result, errMsg } = await vpnClient.start().catch(err => {
          log.error(`Failed to start ${type} vpn client for ${profileId}`, err);
          throw { code: 400, msg: _.isObject(err) ? err.message : err }
        })
        if (!result) {
          await vpnClient.stop();
          // HTTP 408 stands for request timeout
          throw { code: 408, msg: !_.isEmpty(errMsg) ? errMsg : `Failed to connect to ${vpnClient.getDisplayName()}, please check the profile settings and try again.` }
        } else {
          return
        }
      }
      case "stopVpnClient": {
        const type = value.type;
        const profileId = value.profileId;
        const vpnClient = await netBotTool.getVPNClient({ type, profileId });
        // error in setup should not interrupt stop vpn client
        await vpnClient.setup().catch((err) => {
          log.error(`Failed to setup ${type} vpn client for ${profileId}`, err);
        });
        const stats = await vpnClient.getStatistics();
        await vpnClient.stop();
        return { stats: stats }
      }
      case "saveVpnProfile":
      case "saveOvpnProfile": {
        const profileId = value.profileId;
        const settings = value.settings || {};
        // the domain is queried by the client's DNS test, which runs it in a root shell line
        if (settings.dnsTestDomain && !(_.isString(settings.dnsTestDomain) && validator.isFQDN(settings.dnsTestDomain)))
          throw { code: 400, msg: "'dnsTestDomain' should be a domain name" };
        if (settings.connectivityTest !== undefined && !_.isBoolean(settings.connectivityTest))
          throw { code: 400, msg: "'connectivityTest' should be a boolean" };
        if (settings.pingTestLossRate !== undefined && VPNClient.normalizePingLossRate(settings.pingTestLossRate) !== settings.pingTestLossRate)
          throw { code: 400, msg: "'pingTestLossRate' should be a number between 0 and 99" };
        const vpnClient = await netBotTool.getVPNClient({ type: value.type || "openvpn", profileId });
        const existed = await vpnClient.constructor.profileExists(profileId).catch(() => null);
        if (!_.isNil(existed)) this.noteRequestChange(msg, existed ? "updated" : "created");
        await vpnClient.checkAndSaveProfile(value);
        if (settings)
          await vpnClient.saveSettings(settings);
        await vpnClient.setup();
        const attributes = await vpnClient.getAttributes(true);
        return attributes
      }
      case "deleteVpnProfile":
      case "deleteOvpnProfile": {
        const type = value.type || "openvpn";
        const profileId = value.profileId;
        const vpnClient = await netBotTool.getVPNClient({ type, profileId });
        const status = await vpnClient.status();
        if (status) {
          throw { code: 400, msg: `${type} VPN client ${profileId} is still running` }
        } else {
          // the profile's name for the history, not its settings
          const settings = await vpnClient.loadSettings().catch(() => null);
          await this._precedeRecord(msg.id, _.omitBy({ type, profileId, displayName: _.get(settings, "displayName"), serverBoxName: _.get(settings, "serverBoxName") }, _.isNil));
          await pm2.deleteVpnClientRelatedPolicies(profileId);
          await vpnClient.destroy();
          this._portforward(null, {
            "applyToAll": "*",
            "protocol": "*",
            "wanUUID": `${Constants.ACL_VPN_CLIENT_WAN_PREFIX}${profileId}`,
            "extIP": "*",
            "dport": "*",
            "toMac": "*",
            "toGuid": "*",
            "toPort": "*",
            "state": false
          });
        }
        return
      }
      case "dismissVersionUpdate": {
        await sysManager.clearVersionUpdate();
        return
      }
      case "saveRSAPublicKey": {
        const content = value.pubKey;
        const identity = value.identity;
        await ssh.saveRSAPublicKey(content, identity);
        return
      }
      case "migration:export": {
        const partition = value.partition;
        const encryptionIdentity = value.encryptionIdentity;
        await migration.exportDataPartition(partition, encryptionIdentity);
        return
      }
      case "migration:import": {
        const partition = value.partition;
        const encryptionIdentity = value.encryptionIdentity;
        await migration.importDataPartition(partition, encryptionIdentity);
        return
      }
      case "migration:transfer": {
        const host = value.host;
        const partition = value.partition;
        const transferIdentity = value.transferIdentity;
        await migration.transferDataPartition(host, partition, transferIdentity);
        return
      }
      case "migration:transferHiddenFolder": {
        const host = value.host;
        const transferIdentity = value.transferIdentity;
        await migration.transferHiddenFolder(host, transferIdentity);
        return
      }
      case "enableWebToken": {
        const tokenInfo = await fireWeb.enableWebToken(this.eptcloud);
        if (!tokenInfo.publicKey || !tokenInfo.privateKey) {
          throw "publickKey and privateKey are required"
        }
        return tokenInfo
      }
      case "addPeers": {
        const peers = value.peers;
        if (_.isEmpty(peers)) {
          throw { code: 400, msg: `"peers" should not be empty` }
        } else {
          const results = [];
          const gid = await rclient.hgetAsync("sys:ept", "gid");
          await asyncNative.eachLimit(peers, 5, async (peer) => {
            const {type, name, dName, eid} = peer;
            if (!eid)
              return;
            const success = await this.eptcloud.eptInviteGroup(gid, eid).then(() => true).catch((err) => {
              log.error(`Failed to invite ${eid} to group ${gid}`, err.message);
              return false;
            });
            const result = {eid, success};
            results.push(result);
            if (!success)
              return;
            await this.processAppInfo({eid: eid, deviceName: dName || name || eid});
            switch (type) {
              case "user":
                await clientMgmt.registerUser({eid});
                break;
              case "web":
                await clientMgmt.registerWeb({eid});
                break;
              default:
                log.error(`Unrecognized type for eid ${eid}: ${type}`);
            }
            await rclient.sremAsync(Constants.REDIS_KEY_EID_REVOKE_SET, eid);
          });
          await this.eptCloudExtension.updateGroupInfo(gid);
          return {results}
        }
      }
      case "removeUPnP": {
        if (!platform.isFireRouterManaged()) {
          throw { code: 405, msg: "Remove UPnP is not supported on this platform" }
        } else {
          const type = value.type;
          switch (type) {
            case "single": {
              const { externalPort, internalIP, internalPort, protocol } = value;
              if (!externalPort || !internalIP || !internalPort || !protocol) {
                throw { code: 400, msg: "Missing required parameters: externalPort, internalIP, internalPort, protocol" }
              } else {
                await this._removeSingleUPnP(protocol, externalPort, internalIP, internalPort);
              }
              return
            }
            case "network": {
              const uuid = value.uuid;
              const intf = sysManager.getInterfaceViaUUID(uuid);
              if (!intf) {
                throw { code: 404, msg: `Network with uuid ${uuid} is not found` }
              } else {
                await this._removeUPnPByNetwork(intf.name);
              }
              return
            }
            case "all": {
              await this._removeAllUPnP();
              return
            }
            default:
              throw { code: 400, msg: `Unknown operation type ${type}` }
          }
        }
      }
      case "host:create": {
        const host = value.host;
        if (!host || !host.mac) {
          throw { code: 400, msg: "'host' or 'host.mac' is not specified" }
        }
        // the MAC becomes a redis key, ipset names and ipset members
        if (!hostTool.isMacAddress(host.mac)) {
          throw { code: 400, msg: `Invalid MAC address ${host.mac}` }
        }
        // other attributes are not required, e.g., ip address, interface, stp port, they will be re-discovered later
        const savingKeysMap = {
          mac: "mac",
          macVendor: "macVendor",
          cloudName: "cloudName",
          dhcpName: "dhcpName",
          'dnsmasq.dhcp.leaseName': "dnsmasq.dhcp.leaseName",
          bonjourName: "bonjourName",
          nbtName: "nbtName",
          nmapName: "nmapName",
          sambaName: "sambaName",
          ssdpName: "ssdpName",
          userLocalDomain: "userLocalDomain",
          localDomain: "localDomain",
          name: "name",
          modelName: "modelName",
          manufacturer: "manufacturer",
          bname: "bname",
          lastActive: "lastActiveTimestamp",
          firstFound: "firstFoundTimestamp",
          detect: 'detect',
        };
        const hostObj = {};
        const keyList = Object.keys(savingKeysMap)
        for (const key of Object.keys(host)) {
          if (keyList.includes(key)) {
            hostObj[savingKeysMap[key]] = host[key];
          }
        }
        log.debug('hostObj', hostObj);
        if (!hostObj.firstFoundTimestamp)
          // set firstFound time as a activeTS for migration, so non-existing device could expire normal
          hostObj.firstFoundTimestamp = Date.now() / 1000;
        this.messageBus.publish("DiscoveryEvent", "Device:Create", hostObj.mac, hostObj);
        return
      }
      case "host:pin": {
        const mac = value.mac.toUpperCase();
        const macExists = await hostTool.macExists(mac);
        if (macExists) {
          // pinned hosts will always be included in init data
          await hostTool.updateKeysInMAC(mac, {pinned: 1});
          await rclient.saddAsync(Constants.REDIS_KEY_HOST_PINNED, mac);
        } else {
          throw { code: 404, msg: "device not found" }
        }
        return
      }
      case "host:unpin": {
        const mac = value.mac.toUpperCase();
        const macExists = await hostTool.macExists(mac);
        if (macExists) {
          await hostTool.deleteKeysInMAC(mac, ["pinned"]);
          await rclient.sremAsync(Constants.REDIS_KEY_HOST_PINNED, mac);
        } else {
          throw { code: 404, msg: "device not found" }
        }
        return
      }
      case "host:delete": {
        const hostMac = value.mac.toUpperCase();
        log.info('host:delete', hostMac);
        const macExists = await hostTool.macExists(hostMac);
        if (macExists) {
          // the device as it was, its name for the history
          const entry = await hostTool.getMACEntry(hostMac).catch(() => null);
          if (entry) await this._precedeRecord(msg.id, _.omitBy({ mac: hostMac, name: getPreferredName(entry), ipv4Addr: entry.ipv4Addr, macVendor: entry.macVendor }, _.isNil));
          await deviceCleanup.resetDap([hostMac]);

          deviceCleanup.deleteHostsRelatedData([hostMac]).catch((err) => {
            log.error(`Failed to delete information of host ${hostMac}`, err);
          });
          // Since HostManager.getHosts() is resource heavy, it is not invoked here. It will be invoked once every 5 minutes.
          this.messageBus.publish("DiscoveryEvent", "Device:Delete", hostMac, {});

        } else {
          throw { code: 404, msg: "device not found" }
        }
        return
      }
      case "host:identify": {
        const { mac } = value;
        let hosts = this.hostManager.getHostsFast()

        if (mac) {
          if (Array.isArray(mac)) {
            hosts = hosts.filter(h => mac.includes(h.getGUID()))
            if (hosts.length != mac.length) {
              throw new Error('Some devices not found')
            }
          } else {
            hosts = [ hosts.find(h => h.getGUID() == mac) ]
            if (!hosts.length) {
              throw new Error('Device not found')
            }
          }
        }

        await asyncNative.eachLimit(hosts, 30, async host => {
          await host.identifyDevice(true)
        })

        hosts = (await this.hostManager.hostsToJson(hosts))
          .filter(j => hosts.some(h => h.getGUID() == j.mac))

        if (!mac || Array.isArray(mac)) {
          return hosts
        } else {
          return hosts[0]
        }
      }
      case "host:classifyDetails": {
        const { mac } = value;
        if (!mac) throw new Error('MAC address is required')

        const host = await this.hostManager.getHostAsync(mac)
        if (!host) throw new Error('Invalid host')

        const result = await host.identifyDevice(true, true)
        return result
      }
      case "host:detect": {
        const { mac } = value;
        if (!mac) throw new Error('MAC address is required')

        const host = await this.hostManager.getHostAsync(mac)
        if (!host) throw new Error('Invalid host')

        sem.emitEvent({
          type: 'FW_DETECT_REQUEST',
          message: 'host:detect requested for ' + mac,
          mac,
          toProcess: 'FireMon',
          from: 'host:detect'
        });
        return
      }
      case "host:syncAppTimeUsageToTags": {
        const {mac, begin, end} = value;
        await netBotTool.syncHostAppTimeUsageToTags(mac, {begin, end});
        return;
      }
      // only IPv4 is supported now.
      case "vipProfile:create": {
        const uid = await vipManager.create(value)
        value.uid = uid
        return value
      }
      case "vipProfile:delete": {
        const uid = value.uid
        let configs = await vipManager.load();
        if (!configs.has(uid)) {
          throw { code: 400, msg: "Vip identity not exists." }
        }
        await vipManager.delete(uid);
        return
      }
      case "networkInterface:update": {
        // secondary interface settings includes those in config files and dhcp address pool range
        const network = msg.data.value.network;
        const intf = msg.data.value.interface;
        const dhcpRange = msg.data.value.dhcpRange;
        const dnsServers = msg.data.value.dnsServers || []; // default value is empty
        const dhcpLeaseTime = msg.data.value.dhcpLeaseTime;
        if (!network || !intf || !intf.ipAddress || !intf.subnetMask) {
          throw { code: 400, msg: "network, interface.ipAddress/subnetMask should be specified." }
        }
        if (dhcpRange && (!dhcpRange.begin || !dhcpRange.end)) {
          throw { code: 400, msg: "dhcpRange.start/end should be set at the same time." }
        }
        const currentConfig = await fc.getConfig(true);
        switch (network) {
          case "secondary": {
            const currentSecondaryInterface = currentConfig.secondaryInterface;
            const updatedConfig = { intf: currentConfig.monitoringInterface2 };
            const ipAddress = intf.ipAddress;
            const subnetMask = intf.subnetMask;
            const ipSubnet = iptool.subnet(ipAddress, subnetMask);
            updatedConfig.ip = ipAddress + "/" + ipSubnet.subnetMaskLength; // ip format is <ip_address>/<subnet_mask_length>
            const mergedSecondaryInterface = Object.assign({}, currentSecondaryInterface, updatedConfig); // if ip2 is not defined, it will be inherited from previous settings
            // redundant entries for backward compatitibility
            mergedSecondaryInterface.ipOnly = ipAddress;
            mergedSecondaryInterface.ipsubnet = ipSubnet.networkAddress + "/" + ipSubnet.subnetMaskLength;
            mergedSecondaryInterface.ipnet = ipAddress.substring(0, ipAddress.lastIndexOf("."));
            mergedSecondaryInterface.ipmask = subnetMask;
            if (mergedSecondaryInterface.ip2) {
              const ipSubnet2 = iptool.cidrSubnet(mergedSecondaryInterface.ip2);
              mergedSecondaryInterface.ip2Only = mergedSecondaryInterface.ip2.substring(0, mergedSecondaryInterface.ip2.lastIndexOf('/')); // e.g., 192.168.168.1
              mergedSecondaryInterface.ipsubnet2 = ipSubnet2.networkAddress + "/" + ipSubnet2.subnetMaskLength; // e.g., 192.168.168.0/24
              mergedSecondaryInterface.ipnet2 = mergedSecondaryInterface.ip2.substring(0, mergedSecondaryInterface.ip2.lastIndexOf(".")); // e.g., 192.168.168
              mergedSecondaryInterface.ipmask2 = ipSubnet2.subnetMask; // e.g., 255.255.255.0
            }
            let mergedUserConfig = { secondaryInterface: mergedSecondaryInterface };
            if (dhcpRange && dhcpLeaseTime) {
              mergedUserConfig.dhcpLeaseTime = Object.assign({}, currentConfig.dhcpLeaseTime, { secondary: dhcpLeaseTime });
            }
            await fc.updateUserConfig(mergedUserConfig);
            const dnsmasqPolicy = { secondaryDnsServers: dnsServers };
            if (dhcpRange)
              dnsmasqPolicy.secondaryDhcpRange = dhcpRange;
            await this.hostManager.setPolicyAsync("dnsmasq", dnsmasqPolicy);
            setTimeout(() => {
              modeManager.publishNetworkInterfaceUpdate();
            }, 5000); // update interface in 5 seconds, otherwise FireApi response may not reach client
            return
          }
          case "alternative": {
            const currentAlternativeInterface = currentConfig.alternativeInterface || { ip: sysManager.mySubnet(), gateway: sysManager.myDefaultGateway() }; // default value is current ip/subnet/gateway on monitoring interface
            const updatedAltConfig = { gateway: intf.gateway };
            const altIpAddress = intf.ipAddress;
            const altSubnetMask = intf.subnetMask;
            const altIpSubnet = iptool.subnet(altIpAddress, altSubnetMask);
            const mySubnet = sysManager.mySubnet();
            const currIpSubnet = iptool.cidrSubnet(mySubnet);
            const altIp = iptool.subnet(altIpAddress, altSubnetMask);
            if (!currIpSubnet.contains(altIp.networkAddress)
              || currIpSubnet.subnetMaskLength !== altIp.subnetMaskLength
              || !currIpSubnet.contains(intf.gateway)) {
              log.info("Change ip or gateway is not in current subnet, ignore")
              throw new Error("Invalid IP address or gateway");
            }
            updatedAltConfig.ip = altIpAddress + "/" + altIpSubnet.subnetMaskLength; // ip format is <ip_address>/<subnet_mask_length>
            const mergedAlternativeInterface = Object.assign({}, currentAlternativeInterface, updatedAltConfig);
            let mergedUserConfig = { alternativeInterface: mergedAlternativeInterface };
            if (dhcpRange && dhcpLeaseTime) {
              mergedUserConfig.dhcpLeaseTime = Object.assign({}, currentConfig.dhcpLeaseTime, { alternative: dhcpLeaseTime });
            }
            await fc.updateUserConfig(mergedUserConfig);
            const dnsmasqPolicy = { alternativeDnsServers: dnsServers };
            if (dhcpRange)
              dnsmasqPolicy.alternativeDhcpRange = dhcpRange;
            await this.hostManager.setPolicyAsync("dnsmasq", dnsmasqPolicy);
            setTimeout(() => {
              modeManager.publishNetworkInterfaceUpdate();
            }, 5000); // update interface in 5 seconds, otherwise FireApi response may not reach client
            return
          }
          default:
            log.error("Unknown network type in networkInterface:update, " + network);
            throw { code: 400, msg: "Unknown network type: " + network }
        }
      }
      case "networkInterface:reset": {
        // reset alternative interface to dhcp mode. It merely delete the user static address config is user config file. Need to restart box to take effect.
        const network = msg.data.value.network;
        switch (network) {
          case "alternative": {
            await fc.removeUserConfig("alternativeInterface");
            break;
          }
        }
        // publish directly to update the "assignment" field in sys:network:info {itf} to expose current state to front end
        modeManager.publishNetworkInterfaceUpdate();
        return
      }
      case "networkInterface:revert": {
        //remove user customized configuration
        await fc.removeUserNetworkConfig();
        //load policy
        const systemPolicy = await this.hostManager.loadPolicyAsync();
        const dnsmasqConfig = systemPolicy.dnsmasq || {};
        log.info("dnsmasq", dnsmasqConfig);
        //delete related customized key
        delete dnsmasqConfig.alternativeDnsServers;
        delete dnsmasqConfig.alternativeDhcpRange;
        delete dnsmasqConfig.secondaryDnsServers;
        delete dnsmasqConfig.secondaryDhcpRange;
        delete dnsmasqConfig.wifiDnsServers;
        delete dnsmasqConfig.wifiDhcpRange;
        await this.hostManager.setPolicyAsync("dnsmasq", dnsmasqConfig);
        setTimeout(() => {
          let modeManager = require('../net2/ModeManager.js');
          modeManager.publishNetworkInterfaceUpdate();
        }, 5000); // update interface in 5 seconds, otherwise FireApi response may not reach client
        return
      }
      case "networkInterface:get": {
        const network = msg.data.value.network;
        if (!network) {
          throw { code: 400, msg: "network should be specified." }
        } else {
          const config = await fc.getConfig(true);
          let dhcpRange = await dnsTool.getDefaultDhcpRange(network);
          switch (network) {
            case "secondary": {
              // convert ip/subnet to ip address and subnet mask
              const secondaryInterface = config.secondaryInterface;
              const secondaryIpSubnet = iptool.cidrSubnet(secondaryInterface.ip);
              const data = await this.hostManager.loadPolicyAsync()
              let secondaryDnsServers = sysManager.myDefaultDns();
              if (data.dnsmasq) {
                const dnsmasq = data.dnsmasq
                if (dnsmasq.secondaryDnsServers && dnsmasq.secondaryDnsServers.length !== 0) {
                  secondaryDnsServers = dnsmasq.secondaryDnsServers;
                }
                if (dnsmasq.secondaryDhcpRange) {
                  dhcpRange = dnsmasq.secondaryDhcpRange;
                }
              }
              return {
                interface: {
                  ipAddress: secondaryInterface.ip.split('/')[0],
                  subnetMask: secondaryIpSubnet.subnetMask
                },
                dhcpRange: dhcpRange,
                dhcpLeaseTime: (config.dhcpLeaseTime && config.dhcpLeaseTime.secondary) || (config.dhcp && config.dhcp.leaseTime),
                dnsServers: secondaryDnsServers
              }
            }
            case "alternative": {
              // convert ip/subnet to ip address and subnet mask
              const alternativeInterface = config.alternativeInterface || { ip: sysManager.mySubnet(), gateway: sysManager.myDefaultGateway() }; // default value is current ip/subnet/gateway on monitoring interface
              const alternativeIpSubnet = iptool.cidrSubnet(alternativeInterface.ip);
              const data = await this.hostManager.loadPolicyAsync()
              let alternativeDnsServers = sysManager.myDefaultDns();
              if (data.dnsmasq) {
                const dnsmasq = data.dnsmasq;
                if (dnsmasq.alternativeDnsServers && dnsmasq.alternativeDnsServers.length != 0) {
                  alternativeDnsServers = dnsmasq.alternativeDnsServers;
                }
                if (dnsmasq.alternativeDhcpRange) {
                  dhcpRange = dnsmasq.alternativeDhcpRange;
                }
              }
              return {
                interface: {
                  ipAddress: alternativeInterface.ip.split('/')[0],
                  subnetMask: alternativeIpSubnet.subnetMask,
                  gateway: alternativeInterface.gateway
                },
                dhcpRange: dhcpRange,
                dhcpLeaseTime: (config.dhcpLeaseTime && config.dhcpLeaseTime.alternative) || (config.dhcp && config.dhcp.leaseTime),
                dnsServers: alternativeDnsServers
              }
            }
            default:
              log.error("Unknwon network type in networkInterface:update, " + network);
              throw { code: 400, msg: "Unknown network type: " + network }
          }
        }
      }
      case "getConnTestDest":
        return conncheck.getDestToCheck();
      case "startConnTest": {
        if (!value.src || !value.src.ip) {
          throw { code: 400, msg: "src.ip should be specified" }
        }
        if (!value.dst || !value.dst.ip || !value.dst.port) {
          throw { code: 400, msg: "dst.ip and dst.port should be specified" }
        }
        const pid = await conncheck.startConnCheck(value.src, value.dst, value.duration);
        return { pid: pid }
      }
      case "getConnTestResult": {
        if (!value.pid) {
          throw { code: 400, msg: "pid should be specified" }
        }
        const result = await conncheck.getConnCheckResult(value.pid);
        if (!result) {
          throw { code: 404, msg: "Test result of specified pid is not found" }
        }
        return result
      }
      case "apt-get": {
        if (!value.action || !_.isString(value.action)) throw new Error('Missing parameter "action"')

        const VALID_ACTIONS = ['install', 'remove', 'purge', 'autoremove', 'upgrade', 'dist-upgrade', 'full-upgrade'];
        // apt-get.sh passes the action string to apt-get unquoted, so only an action plus package
        // names is accepted here. option-looking tokens stay out on purpose: apt options such as
        // -o DPkg::Pre-Invoke run arbitrary commands
        const VALID_PKG_NAME = /^[a-zA-Z0-9][a-zA-Z0-9.+:~-]*$/;
        const tokens = value.action.trim().split(/\s+/);
        if (!VALID_ACTIONS.includes(tokens[0])) throw new Error(`Unsupported apt-get action: ${tokens[0]}`)
        for (const token of tokens.slice(1))
          if (!VALID_PKG_NAME.test(token)) throw new Error(`Invalid package name: ${token}`)

        // -pre/-pst are no longer accepted, they took a command to run as root
        const args = [];
        if (value.noUpdate) args.push('-nu');
        if (value.noReboot) args.push('-nr');
        if (value.forceReboot) args.push('-fr');
        args.push(...tokens);

        log.info('Running apt-get', args)
        await execFile(`${f.getFirewallaHome()}/scripts/apt-get.sh`, args)
        return
      }
      case "ble:control":
        await pclient.publishAsync(Message.MSG_FIRERESET_BLE_CONTROL_CHANNEL, value.state ? 1 : 0)
        return
      case "renewDHCPLease": {
        const intf = value.intf;
        const af = value.af || 4;
        if (!intf)
          throw { code: 400, msg: "'intf' should be specified"}
        else {
          const {code, body} = await FireRouter.renewDHCPLease(intf, af);
          if (body.errors && !_.isEmpty(body.errors)) {
            throw { code, msg: body.errors[0] }
          } else {
            if (!body.info)
              throw { code: 500, msg: `Failed to renew ${af == 4 ? "DHCP" : "DHCPv6"} lease on ${intf}` }
            else
              return body.info
          }
        }
      }
      case "staBssSteer": {
        const {staMAC, targetAP, targetSSID, targetBand} = value;
        if (!staMAC || !targetAP)
          throw { code: 400, msg: `staMAC and targetAP should be specified` };
        const {code, body} = await FireRouter.staBssSteer(staMAC, targetAP, targetSSID, targetBand);
        if (body.errors && !_.isEmpty(body.errors))
          throw { code, msg: body.errors[0] }
        else
          return;
      }
      default:
        // unsupported action
        throw new Error("Unsupported cmd action: " + msg.data.item)
    }
  }

  async switchBranch(target) {
    if (this.switchingBranch) {
      throw new Error("Can not switch branch at the same time");
    }
    this.switchingBranch = true;
    let targetBranch = null
    let prodBranch = await f.getProdBranch()

    switch (target) {
      case "dev":
        targetBranch = "master";
        break;
      case "alpha":
        targetBranch = "beta_7_0";
        break;
      case "salpha":
        targetBranch = "beta_8_0";
        break;
      case "beta":
        targetBranch = prodBranch.replace("release_", "beta_")
        break;
      case "prod":
        targetBranch = prodBranch
        break;
      default:
        throw new Error("Can not switch to branch: " + target);
    }
    log.info("Going to switch to branch", targetBranch);
    try {
      await execFile(`${f.getFirewallaHome()}/scripts/switch_branch.sh`, [targetBranch])
      if (platform.isFireRouterManaged()) {
        // firerouter switch branch will trigger fireboot and restart firewalla services
        await FireRouter.switchBranch(target);
      } else {
        sysTool.upgradeToLatest()
      }
    } catch (e) { } finally {
      this.switchingBranch = false;
    }
  }

  async simpleTxData(msg, data = {}, err, cloudOptions) {
    return this.txData(
      /* gid     */ this.primarygid,
      /* msg     */ msg.data.item,
      /* obj     */ this.getDefaultResponseDataModel(msg, data, err),
      /* type    */ "jsondata",
      /* beepmsg */ "",
      /* whisper */ null,
      /* callback*/ cloudOptions,
      /* rawmsg  */ msg
    );
  }

  getDefaultResponseDataModel(msg, data, err) {
    let code = 200;
    let message = "";
    let errID = "";
    if (err) {
      if (_.isEmpty(data) && !_.isEmpty(err.data))
        data = err.data;
      code = 500;
      if (err && err.code) {
        code = err.code;
      }
      message = err + "";
      if (err && err.msg) {
        message = err.msg;
      }
      if (err && err.errID)
        errID = err.errID;
    }

    let datamodel = {
      type: 'jsonmsg',
      mtype: msg.mtype,
      id: uuid.v4(),
      expires: Math.floor(Date.now() / 1000) + 60 * 5,
      replyid: msg.id,
      rkeyts: this.eptcloud && this.eptcloud.getRKeyTimestamp(this.primarygid),
      code: code,
      data: data,
      message: message
    };
    if (errID)
      datamodel.error = errID;
    return datamodel;
  }

  // minimum app version per platform; the legacy sys:version:app:min still applies to ios and android
  async getMinAppVersions() {
    const result = await rclient.hgetallAsync(Constants.REDIS_KEY_APP_MIN_VERSION) || {};
    const legacy = await rclient.getAsync("sys:version:app:min");
    if (legacy) {
      for (const platform of ["ios", "android"])
        if (!result[platform]) result[platform] = legacy;
    }
    return result;
  }

  // whether a request changes something, reads stay open to apps that don't sign
  isChange({ mtype, data }) {
    const { item, value, embeddedOps } = data || {};
    switch (mtype) {
      case "init": return _.some(embeddedOps, op => this.isChange({ mtype: "get", data: op }));
      case "get": return GETS_THAT_NEED_SIGNATURE.includes(String(item)); // extensions are looked up by it as a string
      case "cmd":
        if (item === "batchAction") return _.some(value, op => this.isChange(op));
        return item !== "ping" && !this.ignoreRecordTracelog(data);
      default: return true;
    }
  }

  // The error to refuse a command with, or null. Only messages that came in encrypted have
  // a signature, callers on the box itself don't.
  async checkSignature(rawmsg) {
    const { signature } = rawmsg;
    if (!signature || signature.checked) return null;
    if (signature.eid) return this.eptcloud.refuseOldOrRepeated(signature);
    if (signature.err) return signature.err;

    const eid = _.get(rawmsg, 'message.appInfo.eid');
    const signedBefore = Boolean(eid && await rclient.sismemberAsync(Constants.REDIS_KEY_EPT_MEMBERS_SIGNED, eid));
    await rclient.hincrbyAsync(Constants.REDIS_KEY_EPT_UNSIGNED_COUNT, signedBefore ? "signedBefore" : "neverSigned", 1);

    // 1: refuse those of members that have signed before, 2: refuse all.
    // only the cloud sets this, so not from the merged config
    const mode = _.get(await fc.getCloudConfig(), 'signedCommandMode', 0);
    if (mode >= 2 || mode == 1 && signedBefore)
      return { code: 403, errID: "ERR_SIGNATURE_REQUIRED", msg: "Please update the Firewalla app to continue." };
    return null;
  }

  async msgHandlerAsync(gid, rawmsg, from = 'app') {
    // msgHandlerAsync is direct callback mode
    // will return value directly, not send to cloud
    let ignoreRate = false;
    if (rawmsg && rawmsg.message && rawmsg.message.obj && rawmsg.message.obj.data) {
      ignoreRate = rawmsg.message.obj.data.ignoreRate;
      delete rawmsg.message.obj.data.ignoreRate;
    }
    // metadata only, a batchAction response echoes each subrequest past redactLog's depth
    const logResponse = (response) => log.silly('msgHandler returned', response && response.mtype, response && response.replyid, response && response.code)
    if (ignoreRate) {
      // log.info('ignore rate limit');
      const response = await this.msgHandler(gid, rawmsg)
      logResponse(response)
      return response
    } else {
      try {
        await this.rateLimiter[from].consume('msg_handler')
        const response = await this.msgHandler(gid, rawmsg)
        logResponse(response)
        return response
      } catch (err) {
        log.error(err)
        if (err instanceof RateLimiterRes) {
          throw {
            status: 429,
            // headers are not really used in response, and we return 200 in general
            // headers: {
            //   "Retry-After": err.msBeforeNext / 1000,
            //   "X-RateLimit-Limit": this.rateLimiter[from].points,
            //   "X-RateLimit-Reset": new Date(Date.now() + err.msBeforeNext)
            // }
          }
        } else
        throw err
      }
    }
  }

  async msgHandler(gid, rawmsg, cloudOptions) {
    // metadata only, a payload nested past redactLog's depth (e.g. batchAction) would be logged unredacted
    const obj = _.get(rawmsg, 'message.obj');
    log.debug(gid, rawmsg.mtype, obj && obj.mtype, obj && obj.data && obj.data.item, obj && obj.id, obj && obj.target, cloudOptions)

    if(rawmsg.err === "decrypt_error") {
      return this.simpleTxData(rawmsg, null, { code: 412, msg: "decryption error" }, cloudOptions);
    }

    if (rawmsg.mtype === "msg" && rawmsg.message.type === 'jsondata') {
      let msg = rawmsg.message.obj;
      // first thing, so every reply below (refusals included), the handler, the MSP queue and the trace log
      // see it; each batch child comes through here too
      if (msg && msg.data) msg.data = ActionOp.normalize(msg.data);
      try {
        const appInfo = _.get(rawmsg, ['message', 'appInfo'])
        const { eid, version } = appInfo
        const aplt = appInfo && appInfo.platform && appInfo.platform.toLowerCase()

        if (eid) {
          const revoked = await rclient.sismemberAsync(Constants.REDIS_KEY_EID_REVOKE_SET, eid);
          if (revoked) {
            return this.simpleTxData(msg, null, { code: 401, msg: "Unauthorized eid" }, cloudOptions);
          }
        }
        const item = _.get(rawmsg, 'message.obj.data.item')
        const mtype = _.get(rawmsg, 'message.obj.mtype');
        if (item !== 'ping' && (mtype === "get" || mtype === "init") && rawmsg.message && !rawmsg.message.suppressLog) { // other mtype, i.e., set, cmd, is included in trace log
          log.info("Received jsondata from app",
            item == 'batchAction'
              ? _.get(rawmsg, 'message.obj.data.value', []).map(c => `mtype: ${c.mtype} item: ${c.data && c.data.item} target: ${c.target}, msgid: ${c.id}`)
              : `mtype: ${mtype} item: ${item} target: ${msg.target}, msgid: ${msg.id}`
          );
          log.verbose(ActionOpData.forLog(rawmsg.message))
        }

        // record api stats asynchronously
        const apikey = `${mtype}:${item || ""}:${msg.target || ""}`;
        if (f.isDevelopmentVersion() && eid && eid != "undefined" && !API_STATS_KEY_EXCLUDE_LIST.includes(apikey)) {
          logApiStats(eid, apikey, Date.now());
        }

        msg.appInfo = appInfo;
        if (rawmsg.message.obj.type === "jsonmsg") {
          const isChange = this.isChange(msg);
          if (isChange) {
            const refused = await this.checkSignature(rawmsg);
            if (refused) {
              log.warn('refused', mtype, item, 'from eid', eid, refused.errID);
              // the cloud can deliver a message twice, and this must not overtake the answer to the first
              if (cloudOptions && refused.errID === "ERR_REQUEST_REPEATED") return;
              // not proven to be from this member, so keep it out of the member's action history
              msg.appInfo = _.omit(appInfo, 'eid');
              return this.simpleTxData(msg, null, refused, cloudOptions);
            }
          }

          let wltargets = await rclient.smembersAsync("sys:eid:whitelist:item") || [];

          // check app version, block requests if too old
          // minAppVersion stays settable, so a minimum set too high can be lowered again
          let minAppVer = aplt && (await this.getMinAppVersions())[aplt];
          if (minAppVer && rawmsg.message.from != "iRocoX" && msg.data.item != "ping" && msg.data.item != "minAppVersion") {
            if (["set","cmd"].includes(rawmsg.message.obj.mtype) && !wltargets.includes(msg.data.item) && (!version || versionCompare(version, minAppVer))) {
              log.warn('deny access from eid', eid, "with", version, rawmsg.message.obj.mtype, msg.data.item);
              return this.simpleTxData(msg, null, { code: 403, msg: `Access Denied. ${aplt} ${minAppVer} or later is required to change this box. Please update the App.` }, cloudOptions);
            }
          }

          // check blacklist, deny set/cmd from readonly eids, e.g. msp readonly access
          // the platform is what the sender says, so it doesn't count once the eid is verified
          const verified = Boolean(rawmsg.signature && rawmsg.signature.eid);
          const forbid = (await rclient.typeAsync(Constants.REDIS_KEY_EID_BLACKLIST)) == "set" &&
            await rclient.sismemberAsync(Constants.REDIS_KEY_EID_BLACKLIST, eid || "") && (verified || aplt != "web" && aplt != "msp");
          if (eid && (["set","cmd"].includes(mtype) || verified && isChange) && !wltargets.includes(msg.data.item) && forbid){
            log.warn('deny access from eid', eid, msg.data.item);
            return this.simpleTxData(msg, null, { code: 403, msg: "Access Denied. Contact Administrator." }, cloudOptions);
          }

          if (appInfo) {
            this.processAppInfo(appInfo)
          }

          // the legacy tag:remove names the group, its uid is read before the group is gone for the history's objectId
          const removing = _.get(msg, "data.value");
          if (eid && msg.id && item === "tag:remove" && _.isPlainObject(removing) && !removing.uid && removing.name) {
            const tag = this.tagManager.getTagByName(removing.name);
            if (tag) this.noteRequestRefs(msg, { tag: { [tag.getUniqueId()]: {} } });
          }

          switch(rawmsg.message.obj.mtype) {
            case "init": {
              log.info("Process Init load event");

              const begin = Date.now();
              const data = _.get(rawmsg, ['message', 'obj', 'data'], {});

              const options = {
                forceReload: true,
                includePinnedHosts: true,
                includePrivateMac: true,
                includeInactiveHosts: false,
                includeAppTimeSlots: true,
                includeAppTimeIntervals: true,
                appInfo,
              };

              if (data.includeInactiveHosts)
                options.includeInactiveHosts = true;
              if (data.hasOwnProperty("includePrivateMac"))
                options.includePrivateMac = data.includePrivateMac;
              if (data.hasOwnProperty("includeAppTimeSlots"))
                options.includeAppTimeSlots = data.includeAppTimeSlots;
              if (data.hasOwnProperty("includeAppTimeIntervals"))
                options.includeAppTimeIntervals = data.includeAppTimeIntervals;
              if (data.timeUsageApps)
                options.timeUsageApps = data.timeUsageApps;
              options.blockStatsAggrFilter = data.blockStatsAggrFilter;
              // { include: [<state_type>] } or { exclude: [<state_type>] } for the latest state events
              if (data.stateEventTypeFilter)
                options.stateEventTypeFilter = data.stateEventTypeFilter;

              if (!data.apiVer || data.apiVer <= 2) {
                options.legacyLocalBlock = true;
              } else {
                const metrics = [];
                if (data.stats) {
                  if (data.stats.regular) metrics.push('upload', 'download', 'conn');
                  if (data.stats.dns && platform.isDNSFlowSupported()) metrics.push('dns');
                  if (data.stats.audit && platform.isAuditLogSupported()) metrics.push('ipB', 'dnsB');
                  if (data.stats.ntp) metrics.push('ntp');
                  if (data.stats.local) metrics.push('intra:lo', 'conn:lo:intra');
                  if (data.stats.localAudit) metrics.push('ipB:lo:intra');
                }
                options.tsMetrics = metrics;
              }

              let initResult;
              try {
                initResult = await this._enqueueInitRequest({ options, data, gid });
              } catch (err) {
                log.error("Error calling hostManager.toJson():", err);
                return this.simpleTxData(msg, null, { code: 500, msg: "got error when calling hostManager.toJson: " + err }, cloudOptions);
              }

              const end = Date.now();
              log.info("Took " + (end - begin) + "ms to load init data");

              if (initResult == null) {
                log.error("json is null when calling init");
                return this.simpleTxData(msg, null, { code: 500, msg: "json is null when calling init" }, cloudOptions);
              }

              // skip acl for old app for backward compatibility — applied per-caller on a
              // shallow copy to avoid mutating the shared cached result
              if (appInfo && appInfo.version && ["1.35", "1.36"].includes(appInfo.version)) {
                const patched = Object.assign({}, initResult);
                if (patched.policy) {
                  patched.policy = Object.assign({}, patched.policy);
                  delete patched.policy.acl;
                }
                if (patched.hosts) {
                  patched.hosts = patched.hosts.map(host => {
                    if (host && host.policy && host.policy.acl != null) {
                      host = Object.assign({}, host, { policy: Object.assign({}, host.policy) });
                      delete host.policy.acl;
                    }
                    return host;
                  });
                }
                return this.simpleTxData(msg, patched, null, cloudOptions);
              }

              return this.simpleTxData(msg, initResult, null, cloudOptions);
            }
            case "set": {
              // mtype: set
              // target = "ip address" 0.0.0.0 is self
              // data.item = policy
              // data.value = {'block':1},
              //
              log.debug("Process set event for item", msg.data.item, "target", msg.target, "reset init cache");
              const result = await this.setHandler(gid, msg);
              this.initConfigVersion++;
              this._enqueueResetRequest();
              // by default sync to msp for set and cmd operations
              let syncToMspDefaultVal = aplt != "web" && aplt != "msp";
              const syncToMsp = _.has(msg, 'syncToMsp') ? msg.syncToMsp : syncToMspDefaultVal;
              if (syncToMsp) {
                const gs = sl.getSensor('GuardianSensor');
                if (gs && fc.isFeatureOn(Constants.FEATURE_MSP_SYNC_OPS)) {
                  const op = Object.assign({response: result}, msg);
                  await gs.enqueueOpToMsp(op).catch((err) => {
                    log.error("Failed to enqueue op to msp", ActionOpData.errText(err));
                  });
                }
              }
              return this.simpleTxData(msg, result, null, cloudOptions);
            }
            case "get": {
              this.noteRecordedGet(msg);
              const result = await this.getHandler(gid, msg, appInfo);
              return this.simpleTxData(msg, result, null, cloudOptions);
            }
            case "cmd": {
              let txResponse;
              if (msg.data.item == 'fwapc') {
                const value = msg.data.value;

                if (!value.path) {
                  throw new Error("invalid input");
                }

                const result = await fwapc.apiCall(value.method || "GET", value.path, value.body);
                if (result.code == 200) {
                  txResponse = this.simpleTxData(msg, result.body, null, cloudOptions);
                } else {
                  const errmsg = result.body && typeof result.body === 'object' ? JSON.stringify(result.body) : result.body ||  result.code;
                  txResponse = this.simpleTxData(msg, null, {code: result.code, data: result.body, msg: result.msg || errmsg}, cloudOptions);
                }

              } else if (msg.data.item == 'batchAction') {
                const result = await this.batchHandler(gid, rawmsg);
                txResponse = this.simpleTxData(msg, result, null, cloudOptions);
              } else {
                const result = await this.cmdHandler(gid, msg);
                // by default sync to msp for set and cmd operations
                let syncToMspDefaultVal = aplt != "web" && aplt != "msp";
                if (msg.data.item == "ping")
                  syncToMspDefaultVal = false;
                // a guest login the captive portal page server reports on the box is no app operation,
                // and carries the guest's MAC and IP; the AD commands carry a password: never synced, whatever the caller asks
                // activity markers reach MSP through the action history, with the fields it keeps
                const syncToMsp = !noMspSyncCmds.has(msg.data.item) && !_.startsWith(msg.data.item, "activity:") && (_.has(msg, 'syncToMsp') ? msg.syncToMsp : syncToMspDefaultVal);
                if (syncToMsp) {
                  const gs = sl.getSensor('GuardianSensor');
                  if (gs && fc.isFeatureOn(Constants.FEATURE_MSP_SYNC_OPS)) {
                    const op = Object.assign({response: result}, msg);
                    await gs.enqueueOpToMsp(op).catch((err) => {
                      log.error("Failed to enqueue op to msp", ActionOpData.errText(err));
                    });
                  }
                }
                txResponse = this.simpleTxData(msg, result, null, cloudOptions);
              }
              if (msg.data.item != "ping") { // ignore ping for resetting cache
                log.debug("Process cmd event for item", msg.data.item, "target", msg.target, "reset init cache");
                this.initConfigVersion++;
                this._enqueueResetRequest();
              }
              return txResponse;
            }
            default: {
              const err = { code: 400, msg: "Unsupported operation " + rawmsg.message.obj.mtype }
              return this.simpleTxData(msg, {}, err, cloudOptions)
            }
          }
        }
      } catch(err) {
        log.error('Error process message', ActionOpData.errText(err))
        return this.simpleTxData(msg, {}, err, cloudOptions);
      }
    } else {
      // no app signs these, so a signature doesn't help them
      if (await this.checkSignature(Object.assign({}, rawmsg, { signature: rawmsg.signature && {} }))) {
        log.warn('refused text message');
        return;
      }
      const msg = await util.promisify(this.bot.processMessage).bind(this.bot)({
        text: rawmsg.message.msg,
        from: {
          address: rawmsg.message.from,
          channelId: gid
        }
      }).catch(()=>{})
      if (msg && msg.text) {
        return this.tx(gid, msg.text, "message");
      }
    }

  }

  /*
  value:[
    strict single api message obj  {
      "mtype": "cmd",
      "data": {
        "value": {
          "featureName": "adblock"
        },
        "item": "enableFeature"
      },
      "type": "jsonmsg",
      "target": "0.0.0.0"
    }
  ]

  */
  async batchHandler(gid, rawmsg) {
    const batchActionObjArr = rawmsg.message.obj.data.value;
    const exitOnError = rawmsg.message.obj.data.exitOnError || false;
    const id = rawmsg.message.obj.id;
    const copyRawmsg = JSON.parse(JSON.stringify(rawmsg));
    if (copyRawmsg.signature) copyRawmsg.signature.checked = true; // for the whole batch
    const results = [];
    for (const obj of batchActionObjArr) {
      obj.type = "jsonmsg"
      obj.data.ignoreRate = true;
      if(id) {
        obj.id = id;
      }
      copyRawmsg.message.obj = obj;
      let result, error;
      try {
        result = await this.msgHandlerAsync(gid, copyRawmsg);
      } catch (err) {
        error = err;
        log.info(`batch handler error`, ActionOpData.forLog(obj), ActionOpData.errText(err));
      }
      results.push({
        msg: obj,
        result: result,
        error: error
      })
      if (exitOnError && (error || (_.has(result, "code") && result.code >= 400)))
        break;
    }
    return results
  }

  helpString() {
    return "Bot version " + sysManager.version() + "\n\nCli interface is no longer useful, please type 'system reset' after update to new encipher app on iOS\n";
  }

  setupDialog() {
    this.dialog.matches('^system reset', (session) => {
      this.tx(this.primarygid, "performing reset of everything", "system resetting");
      let task = exec('/home/pi/firewalla/scripts/system-reset-all', (err, out, code) => {
        this.tx(this.primarygid, "Done, will reboot now and the system will reincarnated, this group is no longer useful, you can delete it.", "system resetting");
        exec('sync & /home/pi/firewalla/scripts/fire-reboot-normal', (err, out, code) => {
        });
      });

    });
  }

  scheduleRestartFirerouterUPnP(intfName) {
    if (restartUPnPTask[intfName])
      clearTimeout(restartUPnPTask[intfName]);
    restartUPnPTask[intfName] = setTimeout(() => {
      execFile("sudo", ["systemctl", "restart", `firerouter_upnpd@${intfName}`]).catch((err) => { });
    }, 3000);
  }

  async _removeSingleUPnP(protocol, externalPort, internalIP, internalPort) {
    // Validate inputs to prevent command injection
    if (!['tcp', 'udp'].includes(String(protocol).toLowerCase())) {
      log.error(`_removeSingleUPnP: invalid protocol: ${protocol}`);
      return;
    }
    const extPort = Number(externalPort);
    const intPort = Number(internalPort);
    if (!Number.isInteger(extPort) || extPort < 1 || extPort > 65535 ||
        !Number.isInteger(intPort) || intPort < 1 || intPort > 65535) {
      log.error(`_removeSingleUPnP: invalid port(s): ${externalPort}, ${internalPort}`);
      return;
    }
    if (!iptool.isV4Format(String(internalIP))) {
      log.error(`_removeSingleUPnP: invalid internalIP: ${internalIP}`);
      return;
    }
    const proto = protocol.toUpperCase();
    const intf = sysManager.getInterfaceViaIP(internalIP);
    if (!intf)
      return;
    const intfName = intf.name;
    const chain = `UPNP_${intfName}`;
    const leaseFile = `/var/run/upnp.${intfName}.leases`;
    const lockFile = `/tmp/upnp.${intfName}.lock`;
    const entries = JSON.parse(await rclient.hgetAsync("sys:scan:nat", "upnp") || "[]");
    const newEntries = entries.filter(e => !(e.public.port == extPort && e.private.host == internalIP && e.private.port == intPort && e.protocol.toLowerCase() == protocol.toLowerCase()));
    // remove iptables redirect rule
    await iptc.addRule(new Rule('nat').chn(chain).pro(proto).dport(extPort).dnat(`${internalIP}:${intPort}`).opr('-D'));
    // clean up upnp cache in redis
    await rclient.hsetAsync("sys:scan:nat", "upnp", JSON.stringify(newEntries));
    // remove entry from lease file — use execFile to avoid outer shell interpolation;
    // inputs are validated above so the sed pattern contains only [A-Z0-9.:] characters
    const sedPattern = `/^${proto}:${extPort}:${internalIP}:${intPort}:.*/d`;
    await execFile('flock', [lockFile, 'sudo', 'sed', '-i', sedPattern, leaseFile]).catch((err) => {
      log.error(`Failed to remove upnp lease, external port ${extPort}, internal ${internalIP}:${intPort}, protocol ${proto}`, err.message);
    });
    this.scheduleRestartFirerouterUPnP(intfName);
  }

  async _removeUPnPByNetwork(intfName) {
    const chain = `UPNP_${intfName}`;
    const leaseFile = `/var/run/upnp.${intfName}.leases`;
    const lockFile = `/tmp/upnp.${intfName}.lock`;
    const entries = JSON.parse(await rclient.hgetAsync("sys:scan:nat", "upnp") || "[]");
    const newEntries = entries.filter(e => {
      const intf = sysManager.getInterfaceViaIP(e.private.host);
      return intf && intf.name !== intfName;
    });
    // flush iptables UPnP chain
    await iptc.addRule(new Rule('nat').chn(chain).opr('-F'));
    // clean up upnp cache in redis
    await rclient.hsetAsync("sys:scan:nat", "upnp", JSON.stringify(newEntries));
    // remove lease file
    await execAsync(`flock ${lockFile} -c "sudo rm -f ${leaseFile}"`).catch((err) => { });
    this.scheduleRestartFirerouterUPnP(intfName);
  }

  async _removeAllUPnP() {
    const networks = sysManager.getMonitoringInterfaces();
    for (const network of networks) {
      await this._removeUPnPByNetwork(network.name);
    }
  }

  _scheduleRedisBackgroundSave() {
    if (this.bgsaveTask)
      clearTimeout(this.bgsaveTask);

    this.bgsaveTask = setTimeout(async () => {
      try {
        await platform.ledSaving().catch(() => undefined);
        const ts = Math.floor(Date.now() / 1000);
        await rclient.bgsaveAsync();
        const maxCount = 15;
        let count = 0;
        while (count < maxCount) {
          count++;
          await delay(1000);
          const syncTS = await rclient.lastsaveAsync();
          if (syncTS >= ts) {
            break;
          }
        }
        await execFile("sync", []);
      } catch (err) {
        log.error("Redis background save returns error", err.message);
      }
      await platform.ledDoneSaving().catch(() => undefined);
    }, 5000);
  }
}

process.on('unhandledRejection', (reason, p) => {
  const msg = 'Unhandled Rejection: ' + reason;
  log.error('###### Unhandled Rejection:', reason);
  if (msg.includes("Redis connection"))
    return;
  bone.logAsync("error", {
    type: 'FIREWALLA.UI.unhandledRejection',
    msg: msg,
    stack: reason.stack,
    err: reason
  }).catch(err => {
    log.error("Failed to log unhandled rejection", err.message);
  });
});

process.on('uncaughtException', (err) => {
  log.info("+-+-+-", err.message, err.stack);
  bone.logAsync("error", {
    type: 'FIREWALLA.UI.exception',
    msg: err.message,
    stack: err.stack,
    err: err
  }).catch(err => {
    log.error("Failed to log unhandled exception", err.message);
  });
  setTimeout(() => {
    try {
      execSync("touch /home/pi/.firewalla/managed_reboot")
    } catch (e) {
    }
    process.exit(1);
  }, 1000 * 20); // just ensure fire api lives long enough to upgrade itself if available
});

setInterval(() => {
  let memoryUsage = Math.floor(process.memoryUsage().rss / 1000000);
  try {
    if (gc()) {
      log.info("GC executed ", memoryUsage, " RSS is now:", Math.floor(process.memoryUsage().rss / 1000000), "MB");
    }
  } catch (e) {
  }
}, 1000 * 60 * 5);

module.exports = netBot;
