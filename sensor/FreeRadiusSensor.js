/*    Copyright 2016-2023 Firewalla Inc.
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
let freeradius = require("../extension/freeradius/freeradius.js");
const fc = require('../net2/config.js')
const f = require('../net2/Firewalla.js');
const fsp = require('fs').promises;
const { execFile } = require('child-process-promise');
const log = require('../net2/logger.js')(__filename);
const AsyncLock = require('../vendor_lib/async-lock');
const lock = new AsyncLock();
const rclient = require('../util/redis_manager.js').getRedisClient();
const sclient = require('../util/redis_manager.js').getSubscriptionClient();
const Sensor = require('./Sensor.js').Sensor;
const sem = require('./SensorEventManager.js').getInstance();
const platformLoader = require('../platform/PlatformLoader.js');

const HostTool = require("../net2/HostTool.js");
const hostTool = new HostTool();
const HostManager = require("../net2/HostManager.js");
const hostManager = new HostManager();
const tagManager = require('../net2/TagManager.js');
const fwapc = require('../net2/fwapc.js');

const extensionManager = require('./ExtensionManager.js');
const Constants = require('../net2/Constants.js');
const featureName = 'freeradius_server';
const policyKeyName = 'freeradius_server';
const LOCK_APPLY_FREERADIUS_SERVER_POLICY = "LOCK_APPLY_FREERADIUS_SERVER_POLICY";
const LOCK_DEVICE_TAG_PREFIX = "LOCK_FREERADIUS_DEVICE_TAG_";
const sleep = (ms) => new Promise(resolve => setTimeout(resolve, ms));
// radius auth failures for debug are recorded once per mac and reason in a window
const RADIUS_EVENT_WINDOW = 15 * 1000;
const RADIUS_EVENT_SEEN_MAX = 100;

// fwrc_* are the trusted local overrides from ~/.fwrc (freeradius.loadOptionsAsync), never taken from the policy
function policyOptions(options) {
  return _.omitBy(options || {}, (_value, key) => key.startsWith("fwrc_"));
}
const radiusEventSeen = new Map(); // key -> ts of last record, oldest first

class FreeRadiusSensor extends Sensor {
  constructor(config) {
    super(config);

    if (f.isMain()) {
      sem.on("StartFreeRadiusServer", async (event) => {
        if (!this.featureOn) return;
        await lock.acquire(LOCK_APPLY_FREERADIUS_SERVER_POLICY, async () => {
          await this.startFreeRadiusServer();
        }).catch((err) => {
          log.error(`failed to get lock to start freeradius server`, err.message);
        });
      });

      sem.on("StopFreeRadiusServer", async (event) => {
        // if (!this.featureOn) return;
        await lock.acquire(LOCK_APPLY_FREERADIUS_SERVER_POLICY, async () => {
          await this.stopFreeRadiusServer();
        }).catch((err) => {
          log.error(`failed to get lock to stop freeradius server`, err.message);
        });
      });

      sem.on("ResetFreeRadiusServer", async (event) => {
        await lock.acquire(LOCK_APPLY_FREERADIUS_SERVER_POLICY, async () => {
          await this.resetFreeRadiusServer();
        }).catch((err) => {
          log.error(`failed to get lock to reset freeradius server`, err.message);
        });
      });
    }
  }

  async apiRun() {
    extensionManager.onCmd("startFreeRadius", async (msg, data) => {
      sem.sendEventToFireMain({
        type: "StartFreeRadiusServer",
      });
    });

    extensionManager.onCmd("stopFreeRadius", async (msg, data) => {
      sem.sendEventToFireMain({
        type: "StopFreeRadiusServer",
      });
    });

    extensionManager.onCmd("resetFreeRadius", async (msg, data) => {
      sem.sendEventToFireMain({
        type: "ResetFreeRadiusServer",
      });
    });

    extensionManager.onCmd("uploadFreeRadius", async (msg, data) => {
      if (!data.path || !data.content) {
        return {
          success: false,
          error: "path or content is invalid",
        };
      }
      const result = await freeradius.saveFile(data.path, data.content);
      if (result.ok) {
        return {
          success: true,
        };
      }
      return {
        success: false,
        error: `Failed to save file ${data.path}: ${result.error}`,
      };
    });

    extensionManager.onCmd("processFreeRadius", async (msg, data) => {
      if (!data.script || !data.cmd) {
        return {
          success: false,
          error: "script or cmd is invalid",
        };
      }
      const options = await this.loadOptionsAsync();
      const result = await freeradius.processCommand(data.script, data.cmd, options);
      log.info(`Processed ${data.script} with command ${data.cmd}, result: ${result}`);
      return {
        success: true,
        result: result,
      };
    });

    extensionManager.onGet("getFreeRadiusStatus", async (msg, data) => {
      await freeradius._statusServer();
      await freeradius._watchStatus();
      const policy = await this.loadPolicyAsync();
      return {
        featureOn: fc.isFeatureOn(featureName),
        status: { pid: freeradius.pid, running: freeradius.running },
        policy: (JSON.parse(freeradius.mask(JSON.stringify(policy)))),
      };
    });

    extensionManager.onGet("getFreeRadiusCerts", async (msg, data) => {
      const result = await freeradius.getCerts().then(r => r || { ok: false, error: "Failed to get certs" }).catch((e) => { return { ok: false, error: e.message } });
      const resp = {
        success: result.ok ? true : false,
        certs: result.certs,
        customCerts: result.customCerts,
      };
      if (result.error) { resp.error = result.error; }
      return resp;
    });

    extensionManager.onCmd("saveFreeRadiusCerts", async (msg, data) => {
      const result = await freeradius.saveCerts(data).then(r => r || { ok: false, error: "Failed to save certs" }).catch((e) => { return { ok: false, error: e.message } });
      const resp = {
        success: result.ok ? true : false,
      };
      if (result.error) { resp.error = result.error; }
      return resp;
    });
  }

  async run() {
    this.processing = false;
    this.featureOn = fc.isFeatureOn(featureName);
    this._policy = await this.loadPolicyAsync();
    this._options = await this.loadOptionsAsync();

    const boardName = platformLoader.getBoardName();
    log.debug(`board name: ${boardName}`);
    await rclient.setAsync(`board_name`, boardName).catch((err) => {
      log.error(`Failed to set board name`, err.message);
    });

    // sync ssid sta mapping once every 20 seconds to ensure consistency in case sta update message is missing somehow
    setInterval(async () => {
      if (!this.featureOn) return;
      this.refreshDeviceTags().catch((err) => {
        log.error(`Failed to refresh radius device tags`, err.message);
      });
    }, 120000); // every 2 minutes

    // need to check feature status
    setInterval(async () => {
      this.featureOn = fc.isFeatureOn(featureName);

      // if feature is not on, need to cleanup
      if (!this.processing && !this.featureOn && await freeradius.isListening()) {
        log.info("feature is not on, need to cleanup freeradius server");
        await this._globalOff();
      }

      if (!this.processing && this.featureOn && !await freeradius.isListening()) {
        log.info("feature is on, but freeradius server is not listening, need to start server");
        await this._globalOn();
      }
    }, 600000); // every 600s

    extensionManager.registerExtension(featureName, this, {
      applyPolicy: this.applyPolicy
    })
    this.hookFeature(featureName);

    sclient.on("message", async (channel, message) => {
      switch (channel) {
        case 'radius_auth_event': {
          await this.processAuthEvent(message);
          break;
        }
        case 'radius_auth_failure': {
          this.processAuthFailure(message);
          break;
        }
      }
    });
    sclient.subscribe("radius_auth_event");
    sclient.subscribe("radius_auth_failure");
  }

  async refreshDeviceTags(options = {}) {
    log.debug("refresh device tags");
    if (!this.featureOn) return
    await this.refreshMabDeviceTags().catch((err) => {
      log.error(`Failed to refresh mab device tags`, err.message);
    });
    const staStatus = await fwapc.getAllSTAStatus(true).catch((err) => {
      log.error(`Failed to get STA status from fwapc`, err.message);
      return null;
    });
    if (!_.isObject(staStatus))
      return;
    for (const [mac, staInfo] of Object.entries(staStatus)) {
      if (staInfo.dot1xUserName) {
        const options = { wpax: staInfo.wpax, auth: "dot1x" };
        if (staInfo.dvlanVlanId != null)
          options.dvlanId = String(staInfo.dvlanVlanId);
        await this.setDeviceTag(mac, staInfo.dot1xUserName, staInfo.ssid, options);
      }
    }
  }

  // MAB auth is sent once, retry candidates of devices unknown at auth time
  async refreshMabDeviceTags() {
    const keys = await rclient.scanResults(`${Constants.REDIS_KEY_WIRELESS_TAG_CANDIDATE}*`);
    for (const key of keys) {
      const mac = key.substring(Constants.REDIS_KEY_WIRELESS_TAG_CANDIDATE.length);
      await this._withDeviceTagLock(mac, async () => {
        // a newer auth event may have removed or replaced the candidate while waiting for the lock
        if (!await hostTool.getWirelessDeviceTagCandidate(mac))
          return;
        const parsed = await this._loadAutoGroup(mac);
        if (!parsed || (parsed.auth !== "mab" && parsed.src !== "ad") || !parsed.tag)
          return;
        if (!await hostManager.getHostAsync(mac))
          return;
        const { tag, ssid, ts, ...options } = parsed;
        log.info(`retry set mab device tag ${mac} to ${tag}`);
        await this._setDeviceTagByUid(mac, tag, ssid, options);
      });
    }
  }

  // serialize tag assignment and removal of one device
  async _withDeviceTagLock(mac, fn) {
    return await lock.acquire(`${LOCK_DEVICE_TAG_PREFIX}${mac}`, fn);
  }

  // auto group of host, or the cached one of a device not seen yet
  async _loadAutoGroup(mac, monitorable = null) {
    if (monitorable && monitorable.o.autoGroup)
      return monitorable.o.autoGroup;
    return hostTool.getWirelessAutoGroup(mac);
  }

  async setDeviceTag(mac, username, ssid, options = {}) {
    await this._withDeviceTagLock(mac, async () => {
      const userTag = tagManager.getTagByRadiusUser(username);
      if (!userTag) {
        // an AD user has no local entry, its group came with the Access-Accept
        const autoGroup = await this._loadAutoGroup(mac, await hostManager.getHostAsync(mac));
        if (_.get(autoGroup, "src") === "ad" && (!autoGroup.ssid || autoGroup.ssid === ssid))
          return;
      }
      await this._applyDeviceTag(mac, userTag, ssid, options, `radius user`);
    });
  }

  // MAB: Filter-Id is the tag uid
  async setDeviceTagByUid(mac, tagUid, ssid, options = {}) {
    await this._withDeviceTagLock(mac, () => this._setDeviceTagByUid(mac, tagUid, ssid, options));
  }

  async _setDeviceTagByUid(mac, tagUid, ssid, options = {}) {
    const userTag = tagManager.getTagByUid(String(tagUid));
    return this._applyDeviceTag(mac, userTag, ssid, options, `tag uid ${tagUid}`);
  }

  // RADIUS record of mac on ssid as fwapc writes it for freeradius: an allow or captive record
  // carries the Filter-Id, an onboarded one points to its PPSK key
  async _getRadiusRecord(mac, ssid) {
    const ssidHex = Buffer.from(ssid).toString("hex");
    const record = await rclient.hgetallAsync(`radius:mac:${mac}:${ssidHex}`);
    if (!record || record.deny === "1")
      return null;
    const tag = record.filter_id ||
      record.keyid && await rclient.hgetAsync(`radius:ppsk:${ssidHex}:${record.keyid}`, "filter_id");
    return { tag, keyid: record.keyid };
  }

  // a station on a MAC auth ssid without a PPSK wifi vlan: MAB puts a PPSK key on the key network's vlan,
  // not the key's wifi vlan, so its group is RADIUS's. Otherwise fallback assigns it, under the same
  // device lock so an Access-Accept can't interleave. Returns true if a RADIUS group was applied
  async applyStationGroup(mac, ssid, dvlanId, fallback) {
    if (!this.featureOn || !ssid) {
      await fallback();
      return false;
    }
    return this._withDeviceTagLock(mac, async () => {
      if (await this._applyStationGroup(mac, ssid, dvlanId))
        return true;
      await fallback();
      return false;
    });
  }

  async _applyStationGroup(mac, ssid, dvlanId) {
    const autoGroup = await this._loadAutoGroup(mac, await hostManager.getHostAsync(mac));
    const mabLock = _.isObject(autoGroup) && autoGroup.tag && autoGroup.auth === "mab" &&
      (!autoGroup.ssid || autoGroup.ssid === ssid) ? autoGroup : null;
    const record = await this._getRadiusRecord(mac, ssid);
    const fromRedis = mabLock && mabLock.src === "redis";
    let useLock = false;
    if (mabLock && mabLock.src && !fromRedis)
      useLock = true; // a file entry freeradius accepted
    else if (record && (record.keyid || !mabLock || fromRedis))
      useLock = false; // fwapc keeps the record on the key in use, also on 2.4G where no Access-Accept comes
    else if (mabLock && (!fromRedis || mabLock.keyid))
      useLock = true; // written before src was recorded, or a PPSK key whose record expired while still connected
    let tagUid = null;
    let options = { auth: "mab", src: "redis" };
    if (useLock) {
      const { tag, userTag, ts, ssid: _ssid, ...rest } = mabLock;
      tagUid = userTag || tag;
      options = rest;
    } else if (record) {
      tagUid = record.tag;
      if (record.keyid)
        options.keyid = record.keyid;
    }
    if (dvlanId)
      options.dvlanId = String(dvlanId);
    if (tagUid && await this._setDeviceTagByUid(mac, tagUid, ssid, options))
      return true;
    // a lock RADIUS no longer backs is undone like a tagless Access-Accept,
    // by the lock read above since a failed assignment has already cleared the stored one
    if (mabLock)
      await this._removeMabAutoGroup(mac, mabLock);
    return false;
  }

  // true if the group is applied, or pending discovery
  async _applyDeviceTag(mac, userTag, ssid, options, desc) {
    const monitorable = await hostManager.getHostAsync(mac);
    if (!userTag) {
      log.info(`skip set device tag ${mac} with ${desc}, user tag not found`);
      if (monitorable) {
        await monitorable.resetAutoGroupAsync();
      }
      return false;
    }

    let tagId = userTag.getUniqueId();
    if (userTag.getTagType() == Constants.TAG_TYPE_USER) {
      tagId = userTag.afTag && userTag.afTag.getUniqueId();
      // the device group outlives its user group, so autoGroup keeps the user group to check too
      options = Object.assign({}, options, { userTag: userTag.getUniqueId() });
    }

    if (!tagId) {
      log.info(`skip set device tag ${mac} with ${desc}, tag ${tagId} of ${userTag.getTagType()} ${userTag.getUniqueId()} not found`);
      if (monitorable) {
        await monitorable.resetAutoGroupAsync();
      }
      return false;
    }

    if (!monitorable) {
      log.info(`New device ${mac} set candidate tag to ${tagId}`);
      await hostTool.setWirelessDeviceTagCandidate(mac, String(tagId));
      await hostTool.setWirelessAutoGroup(mac, String(tagId), ssid, options);
      return true;
    }

    // cleanup candidate tag
    await hostTool.deleteWirelessDeviceTagCandidate(mac);

    // check if wifi auto group is enabled on this device
    const wifiAutoGroup = monitorable.getPolicyFast(Constants.POLICY_KEY_WIFI_AUTO_GROUP);
    if (_.get(wifiAutoGroup, "state") === false) {
      log.debug(`${Constants.POLICY_KEY_WIFI_AUTO_GROUP} is not enabled on device ${mac}`);
      if (monitorable)
        await monitorable.resetAutoGroupAsync();
      return false;
    }

    const origPolicy = await monitorable.loadPolicyAsync();
    const policyKey = _.get(Constants.TAG_TYPE_MAP, [Constants.TAG_TYPE_GROUP, "policyKey"]);

    await monitorable.setAutoGroupAsync(tagId, ssid, options);

    if (_.isEqual(origPolicy[policyKey], [tagId])) {
      log.debug(`${mac} already has tag ${tagId} (${desc})`);
      return true;
    }

    log.info(`set policy of ${mac} ${policyKey}:[${tagId}]`);
    await monitorable.setPolicyAsync(policyKey, [tagId], true);
    return true;
  }

  // mac no longer in any group's mab list or AD group, only undo a group that mab or AD itself assigned
  async removeMabAutoGroup(mac) {
    await this._withDeviceTagLock(mac, () => this._removeMabAutoGroup(mac));
  }

  async _removeMabAutoGroup(mac, autoGroup = null) {
    await hostTool.deleteWirelessDeviceTagCandidate(mac);
    const monitorable = await hostManager.getHostAsync(mac);
    if (!autoGroup)
      autoGroup = await this._loadAutoGroup(mac, monitorable);
    if (!autoGroup || (autoGroup.auth !== "mab" && autoGroup.src !== "ad"))
      return;
    if (!monitorable) {
      await hostTool.resetWirelessAutoGroup(mac);
      return;
    }
    await monitorable.resetAutoGroupAsync();

    // auto group disabled on this device, keep its group like the assignment path does
    const wifiAutoGroup = monitorable.getPolicyFast(Constants.POLICY_KEY_WIFI_AUTO_GROUP);
    if (_.get(wifiAutoGroup, "state") === false) {
      log.debug(`${Constants.POLICY_KEY_WIFI_AUTO_GROUP} is not enabled on device ${mac}, keep its group`);
      return;
    }

    const policyKey = _.get(Constants.TAG_TYPE_MAP, [Constants.TAG_TYPE_GROUP, "policyKey"]);
    const origPolicy = await monitorable.loadPolicyAsync();
    if (!_.isEqual((origPolicy[policyKey] || []).map(String), [String(autoGroup.tag)]))
      return;
    log.info(`remove policy of ${mac} ${policyKey}:[${autoGroup.tag}]`);
    await monitorable.setPolicyAsync(policyKey, [], true);
  }

  _normalizeMac(mac) {
    if (!_.isString(mac))
      return null;
    const hex = mac.replace(/[^0-9a-fA-F]/g, '').toUpperCase();
    if (hex.length != 12)
      return null;
    return hex.match(/.{2}/g).join(':');
  }

  // auth_method mab, or user_name is the mac
  _isMabEvent(msg, mac) {
    if (msg.auth_method)
      return msg.auth_method === "mab";
    return this._normalizeMac(msg.user_name) === mac;
  }

  // values of radius_auth_failure are escaped by freeradius %{escape:}, unsafe bytes as =XX
  _unescapeRadius(value) {
    if (!_.isString(value))
      return value;
    return value.replace(/(?:=[0-9A-F]{2})+/g, m => Buffer.from(m.replace(/=/g, ""), "hex").toString("utf8"));
  }

  // kept for support reference, OldDataCleanSensor trims it by radius_event config
  async _saveRadiusEvent(event) {
    await rclient.zaddAsync(Constants.REDIS_KEY_RADIUS_EVENTS, event.ts, JSON.stringify(event));
  }

  // false when the same key was recorded in the window
  _isNewRadiusEvent(key, now = Date.now()) {
    for (const [k, ts] of radiusEventSeen) {
      if (now - ts < RADIUS_EVENT_WINDOW && radiusEventSeen.size <= RADIUS_EVENT_SEEN_MAX)
        break;
      radiusEventSeen.delete(k);
    }
    if (radiusEventSeen.has(key))
      return false;
    radiusEventSeen.set(key, now);
    return true;
  }

  _recordAuthSuccess(msg, mac, ssid, auth) {
    const vlan = msg.vlan || msg.vlan_id || "";
    const tag = msg.tag || msg.filter_id || "";
    const event = { type: "auth_success", ts: Number(msg.ts) || Math.floor(Date.now() / 1000), mac, auth, user: msg.user_name, ssid, nas: msg.nas_ip, vlan, tag };
    this._saveRadiusEvent(event).catch((err) => {
      log.warn("failed to save radius auth success event", err.message);
    });
  }

  // debug only: log rejected auth requests
  processAuthFailure(message) {
    message = message.trim();
    if (!message.startsWith("{"))
      message = "{" + message + "}";
    try {
      const msg = _.mapValues(JSON.parse(message), v => this._unescapeRadius(v));
      const mac = this._normalizeMac(msg.mac) || msg.mac;
      const authMethod = msg.auth_method || (this._normalizeMac(msg.user_name) === mac ? "mab" : "");
      const reason = msg.root_reason || msg.reason;
      if (!this._isNewRadiusEvent(`${mac}|${reason}`))
        return;
      log.warn(`radius auth failure, mac ${mac}, auth ${authMethod}, ssid ${msg.ssid}, nas ${msg.nas_ip}, reason ${reason}`);
      const event = { type: "auth_failure", ts: Number(msg.ts) || Math.floor(Date.now() / 1000), mac, auth: authMethod, user: msg.user_name, ssid: msg.ssid, nas: msg.nas_ip, reason };
      this._saveRadiusEvent(event).catch((err) => {
        log.warn("failed to save radius auth failure event", err.message);
      });
    } catch (err) {
      log.error("parse radius_auth_failure message error", err.message, freeradius.maskLog(message));
    }
  }

  // supports both post-auth publish and json authlog fields
  async processAuthEvent(message) {
    message = message.trim();
    if (!message.startsWith("{"))
      message = "{" + message + "}"
    log.info("radius auth event", freeradius.maskLog(message));
    try {
      const msg = JSON.parse(message);
      if (msg) {
        // freeradius 1.1.7 sends a value with ' " \ % or a control char escaped (=XX), and flags it;
        // an unflagged value is kept as it is, also literal =XX text
        for (const key of ["ssid", "user_name"])
          if (msg[`${key}_escaped`] === true)
            msg[key] = this._unescapeRadius(msg[key]);
        const mac = this._normalizeMac(msg.mac || msg.calling_station_id);
        if (!mac) {
          log.warn("skip radius auth event, invalid mac", freeradius.maskLog(message));
          return;
        }
        const ssid = msg.ssid || msg.called_station_ssid;
        const isMab = this._isMabEvent(msg, mac);
        if (msg.result && msg.result === "Access-Accept")
          this._recordAuthSuccess(msg, mac, ssid, isMab ? "mab" : "dot1x");
        if (isMab) {
          if (msg.result && msg.result !== "Access-Accept")
            return;
          const tagUid = msg.tag || msg.filter_id;
          const options = { auth: "mab" };
          const vlan = msg.vlan || msg.vlan_id;
          if (vlan)
            options.dvlanId = String(vlan);
          // a PPSK key's group expires off Wi-Fi like other wifi groups
          if (msg.keyid)
            options.keyid = String(msg.keyid);
          // "redis" (fwapc's record) or a file entry, a record's group goes once fwapc drops the record
          if (msg.src)
            options.src = String(msg.src);
          if (!tagUid) {
            log.info(`no tag in mab auth event, remove mab auto group of ${mac}`);
            await this.removeMabAutoGroup(mac);
            return;
          }
          await this.setDeviceTagByUid(mac, tagUid, ssid, options);
          return;
        }
        // AD users: the event tag is the tag uid of the mapped AD group (the reply has no Filter-Id)
        if (msg.src === "ad") {
          if (msg.result && msg.result !== "Access-Accept")
            return;
          const options = { auth: "dot1x", src: "ad" };
          if (msg.vlan || msg.vlan_id)
            options.dvlanId = String(msg.vlan || msg.vlan_id);
          const tagUid = msg.tag;
          if (tagUid)
            await this.setDeviceTagByUid(mac, tagUid, ssid, options);
          else // accepted with no mapped group: drop an earlier AD group
            await this.removeMabAutoGroup(mac);
          return;
        }
        await this.setDeviceTag(mac, msg.user_name, ssid, { auth: "dot1x" });
      }
    } catch (err) {
      log.error("parse radius_auth_event message error", err.message, freeradius.maskLog(message));
      return;
    }
  }

  // policy: {radius:{clients:[{ipaddr:"", name:"", secret:""}]}}
  async _getHostPolicy() {
    const data = await rclient.hgetAsync(hostManager._getPolicyKey(), policyKeyName);
    if (data) {
      try {
        return JSON.parse(data);
      } catch (err) {
        log.warn(`fail to load policy, invalid json ${freeradius.maskLog(JSON.stringify(data))}`);
        return {};
      };
    }
  }

  // policy: {radius:{users:[{username:"", passwd:"", tag:""}]}}
  async _getTagPolicy() {
    const policy = {}
    const tags = await tagManager.getPolicyTags(policyKeyName);
    for (const tag of tags) {
      const p = await tag.getPolicyAsync(policyKeyName);
      policy[tag.getTagUid()] = p;
    }
    return policy;
  }

  async loadOptionsAsync() {
    try {
      const policyOpts = policyOptions(this._policy && this._policy["0.0.0.0"] && this._policy["0.0.0.0"].options);
      const options = Object.assign({}, await freeradius.loadOptionsAsync(), policyOpts);
      if (!policyOpts.image_tag) {
        delete options.image_tag;
      }
      return options;
    } catch (err) {
      log.error("failed to load options", err.message);
      return {};
    }
  }

  async loadPolicyAsync() {
    const hostPolicy = await this._getHostPolicy();
    const tagPolicy = await this._getTagPolicy();
    return { "0.0.0.0": hostPolicy, ...tagPolicy };
  }

  // global on
  async globalOn() {
    log.debug("global on", featureName);
    this.featureOn = true;
    freeradius.globalOn();
    // avoid a race condition between applyPolicy and globalOn
    await lock.acquire(LOCK_APPLY_FREERADIUS_SERVER_POLICY, async () => {
      await this._globalOn();
    }).catch((err) => {
      log.error(`failed to get lock to apply ${featureName} policy in globalOn`, err.message);
    });
  }

  async _globalOn() {
    try {
      this.processing = true;
      await this.__globalOn();
    } catch (err) {
      log.error(`failed to set feature ${featureName} on`, err.message);
    } finally {
      this.processing = false;
    }
  }

  async __globalOn() {
    await this.addCronJobs();
    this._policy = await this.loadPolicyAsync();
    this._options = await this.loadOptionsAsync();
    log.debug("freeradius policy", freeradius.maskLog(JSON.stringify(this._policy)));
    log.debug("freeradius options", freeradius.maskLog(JSON.stringify(this._options)));
    await freeradius.prepare(this._options); // prepare in background
    await freeradius.recoverImageMismatch(this._options); // restart if container branch not matching image tag
    if (_.get(this._policy, ["0.0.0.0", "radius", "ad", "enabled"])) await this._warnAdUnsupported();
    // check if need to start server
    if (this.policyReady() && await freeradius.ready() && !await freeradius.isListening()) {
      await freeradius.startServer(this._options);
    }
  }

  async addCronJobs() {
    log.info("Adding freeradius image update cron jobs");
    await fsp.unlink(`${f.getUserConfigFolder()}/freeradius_crontab`).catch((err) => { });
    await fsp.symlink(`${f.getFirewallaHome()}/etc/crontab.freeradius`, `${f.getUserConfigFolder()}/freeradius_crontab`).catch((err) => { });
    await execFile(`${f.getFirewallaHome()}/scripts/update_crontab.sh`, []).catch((err) => {
      log.error(`Failed to invoke update_crontab.sh in addCronJobs`, err.message);
    });
  }

  async removeCronJobs() {
    log.info("Removing freeradius image update cron jobs");
    await fsp.unlink(`${f.getUserConfigFolder()}/freeradius_crontab`).catch((err) => { });
    await execFile(`${f.getFirewallaHome()}/scripts/update_crontab.sh`, []).catch((err) => {
      log.error(`Failed to invoke update_crontab.sh in removeCronJobs`, err.message);
    });
  }

  policyReady() {
    const policy = this._policy["0.0.0.0"];
    const enabled = policy && _.isObject(policy) && Object.keys(policy).length > 0;
    return enabled || Object.keys(this._policy).length > 1;
  }

  // global off
  async globalOff() {
    log.debug("global off", featureName);
    this.featureOn = false;
    freeradius.globalOff();

    // avoid a race condition between applyPolicy and globalOff
    await lock.acquire(LOCK_APPLY_FREERADIUS_SERVER_POLICY, async () => {
      await this._globalOff();
    }).catch((err) => {
      log.error(`failed to get lock to apply ${featureName} policy in globalOff`, err.message);
    });
  }

  async _globalOff() {
    try {
      this.processing = true;
      await this.__globalOff();
    } catch (err) {
      log.error(`failed to set feature ${featureName} off`, err.message);
    } finally {
      this.processing = false;
    }
  }

  async __globalOff() {
    await this.removeCronJobs();
    await freeradius.cleanUp();
    await freeradius.stopServer(this._options || {});  // stop container
  }

  async startFreeRadiusServer() {
    try {
      this.processing = true;
      this._options = await this.loadOptionsAsync();
      await freeradius.startServer(this._options);
    } catch (err) {
      log.error("failed to start freeradius server", err.message);
    } finally {
      this.processing = false;
    }
  }

  async stopFreeRadiusServer() {
    try {
      this.processing = true;
      this._options = await this.loadOptionsAsync();
      await freeradius.stopServer(this._options);
    } catch (err) {
      log.error("failed to stop freeradius server", err.message);
    } finally {
      this.processing = false;
    }
  }

  async resetFreeRadiusServer() {
    try {
      this.processing = true;
      this._options = await this.loadOptionsAsync();
      await freeradius.resetServer(this._options);
    } catch (err) {
      log.error("failed to reset freeradius server", err.message);
    } finally {
      this.processing = false;
    }
  }

  async generateOptions(options = {}) {
    try {
      await freeradius.generateOptions(options);
    } catch (err) {
      log.error("failed to generate options", err.message);
    }
  }

  // apply global policy changes, policy={radius:{}, options:{}}
  async _apply(policy, target = "0.0.0.0", force = false) {
    try {
      if (!this.featureOn) {
        log.error(`feature ${featureName} is disabled`);
        return;
      }

      if (!policy) {
        return { err: 'policy must be specified' };
      }
      const _policy = JSON.stringify(policy);

      if (!this._policy) {
        log.error(`freeradius policy not initialized`);
        return { err: `freeradius policy not initialized` };
      }

      // compare to previous policy applied
      if (this._policy[target] && _.isEqual(this._policy[target], policy) && await freeradius.isListening() && !force) {
        log.info(`policy ${policyKeyName} is not changed.`);
        return;
      }

      const { radius } = policy;
      const options = Object.assign({}, await this.loadOptionsAsync(), policyOptions(policy.options));
      if (target === "0.0.0.0" && !(policy.options && policy.options.image_tag)) {
        delete options.image_tag;
      }

      // 1. apply to radius-server
      log.info("start to apply freeradius policy", freeradius.maskLog(JSON.stringify(radius)), options);
      // generate options
      await this.generateOptions(options);
      log.debug("configured options", options);
      const success = await freeradius.reconfigServer(target, options);

      // 2. if radius-server fails, reset to previous policy
      if (!success || !await freeradius.isListening() && this._policy[target]) {
        // if the image couldn't be pulled (disk issue / backoff), skip revert
        if (!await freeradius.isImageReady(options)) {
          log.warn("freeradius image not ready (pull failed or backed off), skip reconfigure without reverting policy.");
          return;
        }
        return { err: 'failed to reconfigure freeradius server.' };
      }

      // 3. save current policy
      this._policy[target] = JSON.parse(_policy);
      this._options = options;
      if (radius && radius.ad && radius.ad.enabled) await this._warnAdUnsupported();
    } catch (err) {
      log.error("failed to apply policy", err.message);
    }
  }

  // AD logins need image 1.1.8 or later, an older image ignores radius.ad
  async _warnAdUnsupported() {
    const info = await freeradius.getImageInfo().catch(() => null);
    const v = info ? String(info.version || "").split(".").map(Number) : [];
    if (v.length !== 3 || v.some(isNaN)) return;
    if (v[0] < 1 || (v[0] === 1 && (v[1] < 1 || (v[1] === 1 && v[2] < 8)))) {
      log.warn(`freeradius image ${info.version} does not support AD logins, needs 1.1.8 or later`);
    }
  }

  // policy: {options:{},radius:{clients:[{"name":"","ipaddr":"","require_msg_auth":"yes|no|auto"}], users:[{username:""}]}}
  async applyPolicy(host, ip, policy) {
    if (!this.featureOn) {
      log.info("skip to apply policy freeradius, feature freeradius is disabled", host.constructor.name, ip, freeradius.maskLog(JSON.stringify(policy)));
      return;
    }
    if (!policy) {
      log.info("skip to apply empty policy freeradius", host.constructor.name, ip);
      return;
    }
    log.info("start to apply policy freeradius", host.constructor.name, ip, freeradius.maskLog(JSON.stringify(policy)));
    try {
      await this._applyPolicy(policy, ip);
    } catch (err) {
      log.error("failed to apply policy", err.message);
    }
  }

  async checkPolicy() {
    const policy = await this.loadPolicyAsync();
    try {
      JSON.stringify(policy);
    } catch (e) {
      log.warn("freeradius policy is not JSON-serializable", e.message);
      return false;
    }
    return true;
  }

  async revertPolicy(target = "0.0.0.0") {
    if (!this.featureOn) return;

    // check if current policy is valid, skip revert policy
    if (await this.checkPolicy()) {
      log.warn("current policy is valid, will not revert policy");
      return;
    }

    if (target == "0.0.0.0") {
      // revert to system-level policy
      if (this._policy[target]) {
        await rclient.hsetAsync('policy:system', policyKeyName, JSON.stringify(this._policy[target] || "{}"));
      } else {
        await rclient.hdelAsync(`policy:tag:${target}`, policyKeyName);
      }
    } else {
      // revert to target-level policy
      if (this._policy[target]) {
        await rclient.hsetAsync(`policy:tag:${target}`, policyKeyName, JSON.stringify(this._policy[target]));
      }
      else {
        await rclient.hdelAsync(`policy:tag:${target}`, policyKeyName);
      }
    }
    await this.generateOptions(this._options);
  }

  async _applyPolicy(policy, target = "0.0.0.0") {
    await lock.acquire(LOCK_APPLY_FREERADIUS_SERVER_POLICY, async () => {
      await this.__applyPolicy(policy, target);
    }).catch((err) => {
      log.error(`failed to get lock to apply ${featureName} policy`, err.message);
    });
  }


  async __applyPolicy(policy, target = "0.0.0.0") {
    try {
      if (!this.featureOn) {
        log.error(`feature ${featureName} is disabled`);
        return;
      }

      this.processing = true;
      let result = await this._apply(policy, target);
      if (result && result.err) {
        // if apply error, reset to previous saved policy
        log.error('fail to apply policy,', result.err);
        log.error("try to recover previous config", target, freeradius.maskLog(JSON.stringify(this._policy[target] || "")));
        await this.revertPolicy(target);
        const systemPolicy = this._policy["0.0.0.0"] || await this._getHostPolicy();
        log.warn("reapply system-level policy", freeradius.maskLog(JSON.stringify(systemPolicy || "")));
        result = await this._apply(systemPolicy, "0.0.0.0", true); // reapply system-level policy
        if (result && result.err) {
          log.error('fail to revert policy,', result.err);
          return;
        }
        return;
      }

      const status = await freeradius.getStatus(this._options);
      log.info("freeradius policy applied, freeradius server status", freeradius.maskLog(JSON.stringify(status)));
    } catch (err) {
      log.error("failed to apply policy", err.message);
    } finally {
      this.processing = false;
    }
  }
}

module.exports = FreeRadiusSensor;

