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
const util = require('../util/util.js');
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
const fr = require('../net2/FireRouter.js');
const CaptivePortalPlugin = require('./CaptivePortalPlugin.js');

const extensionManager = require('./ExtensionManager.js');
const Constants = require('../net2/Constants.js');
const featureName = 'freeradius_server';
const policyKeyName = 'freeradius_server';
const LOCK_APPLY_FREERADIUS_SERVER_POLICY = "LOCK_APPLY_FREERADIUS_SERVER_POLICY";
const LOCK_DEVICE_TAG_PREFIX = "LOCK_FREERADIUS_DEVICE_TAG_";
const LOCK_AD = "LOCK_FREERADIUS_AD";
const AD_DOMAIN_RE = /^[A-Za-z0-9.-]{1,253}$/;
// a DC given by name; never starts with "-", it ends up in command arguments only as the resolved address
const AD_DC_NAME_RE = /^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$/;
// sAMAccountName or DOMAIN\name; a Wi-Fi sign-in may also be a UPN, name@domain
const AD_USER_RE = /^[^\s\\/@]{1,256}$|^[A-Za-z0-9_.-]{1,15}\\[^\s\\/@]{1,256}$/;
const AD_LOGIN_RE = /^[^\s\\/@]{1,256}@[A-Za-z0-9.-]{1,253}$/;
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

    // Active Directory: one operation at a time; passwords only go to the container on stdin
    extensionManager.onCmd("adTestFreeRadius", async (msg, data) => {
      return lock.acquire(LOCK_AD, () => this._adTest(data)).catch((e) => ({ success: false, error: e.message }));
    });

    extensionManager.onCmd("adJoinFreeRadius", async (msg, data) => {
      return lock.acquire(LOCK_AD, () => this._adJoin(data)).catch((e) => ({ success: false, error: e.message }));
    });

    extensionManager.onCmd("adLeaveFreeRadius", async (msg, data) => {
      return lock.acquire(LOCK_AD, () => this._adLeave(data)).catch((e) => ({ success: false, error: e.message }));
    });

    // status plus the saved group rows and their rev, which adSaveGroupsFreeRadius needs
    extensionManager.onGet("getFreeRadiusAdStatus", async (msg, data) => {
      const r = await freeradius.adCommand(["ad-status"], "", await this.loadOptionsAsync(), 30000);
      if (!r.ok) return { success: false, error: r.error };
      const ad = _.get(await this._getHostPolicy(), ["radius", "ad"]) || {};
      return { success: true, ...r.data, groups: ad.groups || [], rev: this._adGroupsRev(ad) };
    });

    extensionManager.onGet("getFreeRadiusAdDirectory", async (msg, data) => {
      const r = await freeradius.adCommand(["ad-directory"], "", await this.loadOptionsAsync(), 150000);
      return r.ok ? { success: true, ...r.data } : { success: false, error: r.error };
    });

    extensionManager.onCmd("adTestUserFreeRadius", async (msg, data) => {
      return this._adTestUser(data).catch((e) => ({ success: false, error: e.message }));
    });

    extensionManager.onCmd("adImportGroupsFreeRadius", async (msg, data) => {
      return lock.acquire(LOCK_AD, () => this._adImportGroups(data)).catch((e) => ({ success: false, error: e.message }));
    });

    extensionManager.onCmd("adSaveGroupsFreeRadius", async (msg, data) => {
      return lock.acquire(LOCK_AD, () => this._adSaveGroups(data)).catch((e) => ({ success: false, error: e.message }));
    });

    extensionManager.onCmd("adRemoveGroupFreeRadius", async (msg, data) => {
      return lock.acquire(LOCK_AD, () => this._adRemoveGroup(data)).catch((e) => ({ success: false, error: e.message }));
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

  _adCheckInput(data, needDc, upn = false) {
    const d = data || {};
    // the DC by address or by a name the box resolves; dc2 is an optional second DC
    const isDc = (v) => typeof v === "string" && (require('net').isIP(v) || AD_DC_NAME_RE.test(v));
    if (needDc && (!AD_DOMAIN_RE.test(d.domain || "") || !isDc(d.dc)
      || d.dc2 != null && d.dc2 !== "" && (!isDc(d.dc2) || d.dc2.toLowerCase() === d.dc.toLowerCase())))
      return "domain or dc is invalid";
    // a control character makes node or net fail with the value in its error, which gets logged
    if (d.username != null && (typeof d.username !== "string" || /[\x00-\x1f\x7f]/.test(d.username)
      || !(AD_USER_RE.test(d.username) || upn && AD_LOGIN_RE.test(d.username))))
      return "username is invalid";
    if (d.password != null && (typeof d.password !== "string" || /[\x00-\x1f\x7f]/.test(d.password)))
      return "password is invalid";
    return null;
  }

  // a DC name becomes its IPv4 address through the box's own DNS, or a forward rule of its domain; the container only takes addresses
  async _adResolveDc(dc) {
    if (require('net').isIP(dc)) return dc;
    const lookup = require('../net2/DomainForward.js').lookup4(dc).catch(() => null);
    return Promise.race([lookup, new Promise((resolve) => setTimeout(() => resolve(null), 5000))]);
  }

  // one DC; the container takes the domain or its short name and reports the full one in foundDomain
  async _adTestDc(domain, dcInput, credentials) {
    const dc = await this._adResolveDc(dcInput);
    if (!dc)
      return { success: true, ok: false, domain, dc: dcInput, netbios: "", dcName: "", foundDomain: "", skewSec: null,
        checks: { dc: "not_resolved", clock: "skipped", admin: "skipped" } };
    const r = await freeradius.adCommand(["ad-test", domain, dc], credentials, await this.loadOptionsAsync(), 60000);
    return r.ok ? { success: true, ...r.data } : { success: false, error: r.error };
  }

  // the second DC must answer for the same domain with a good clock; the admin is checked on the first only
  async _adTest(data) {
    const error = this._adCheckInput(data, true);
    if (error) return { success: false, error };
    const t = await this._adTestDc(data.domain, data.dc, data.username && data.password ? this._adCredentials(data) : "");
    if (!t.success || !data.dc2) return t;
    const s = await this._adTestDc(t.foundDomain || data.domain, data.dc2, "");
    if (!s.success) return s;
    t.secondary = _.pick(s, ["dc", "dcName", "foundDomain", "skewSec", "checks"]);
    t.ok = t.ok && s.checks.dc === "ok" && s.checks.clock === "ok";
    return t;
  }

  // test first, then save radius.ad (keeping its group mapping) and join with the admin account
  async _adJoin(data) {
    const error = this._adCheckInput(data, true) || (!data.username || !data.password ? "username and password are required" : null);
    if (error) return { success: false, error };
    const test = await this._adTest(data);
    if (!test.success || !test.ok) return { success: false, error: test.error || "test failed", test };
    const policy = await this._getHostPolicy() || {};
    const old = _.get(policy, ["radius", "ad"]);
    // the full name also when the short one was typed
    const domain = (test.foundDomain || data.domain).toLowerCase();
    // the rows map groups of one domain: another domain starts with none
    const keep = { groups: old && old.domain === domain ? old.groups || [] : [] };
    // the address the test reached, also when the DC was given by name
    const dc = test.dc;
    const dcs = test.secondary ? [dc, test.secondary.dc] : [dc];
    _.set(policy, ["radius", "ad"], { ...(old || {}), enabled: true, domain, workgroup: test.netbios, dcs, ...keep });
    await hostManager.setPolicyAsync(policyKeyName, policy);
    const r = await freeradius.adCommand(["ad-join"], this._adCredentials(data), await this.loadOptionsAsync(), 120000);
    log.info(`AD join ${domain} via ${dc}: ${r.ok ? "ok" : r.error}`);
    if (r.ok) return { success: true, test };
    // a failed join leaves the box as it was
    if (old) _.set(policy, ["radius", "ad"], old);
    else _.unset(policy, ["radius", "ad"]);
    await hostManager.setPolicyAsync(policyKeyName, policy);
    return { success: false, error: r.error, test };
  }

  // leave with the admin account so the computer account is removed from AD, then drop radius.ad and its groups
  async _adLeave(data) {
    const error = this._adCheckInput(data, false) || (!data || !data.username || !data.password ? "username and password are required" : null);
    if (error) return { success: false, error };
    const policy = await this._getHostPolicy() || {};
    if (!_.get(policy, ["radius", "ad"])) return { success: false, error: "not joined to a domain" };
    const r = await freeradius.adCommand(["ad-leave"], this._adCredentials(data), await this.loadOptionsAsync(), 120000);
    log.info(`AD leave ${_.get(policy, ["radius", "ad", "domain"])}: ${r.ok ? "ok" : r.error}`);
    if (!r.ok) return { success: false, error: r.error };
    const domain = policy.radius.ad.domain;
    delete policy.radius.ad;
    await hostManager.setPolicyAsync(policyKeyName, policy);
    let deleted = 0;
    for (const tag of this._adGroupTags(domain)) {
      await tagManager.removeTag(tag.getUniqueId());
      deleted++;
    }
    return { success: true, deleted };
  }

  // a change of the domain or rows since the app read them makes a save stale
  _adGroupsRev(ad) {
    const v = ad ? [ad.domain, ad.groups || []] : [];
    return require('crypto').createHash('sha1').update(JSON.stringify(v)).digest('hex').slice(0, 12);
  }

  // the container CLI reads "<user>\n<password>\n": both stay off command lines
  _adCredentials(data) {
    return `${data.username}\n${data.password}\n`;
  }

  async _adJoinedPolicy() {
    const policy = await this._getHostPolicy() || {};
    const ad = _.get(policy, ["radius", "ad"]);
    if (!ad || !ad.enabled) throw new Error("not joined to a domain");
    return { policy, ad };
  }

  // device groups made by an import from this domain: an AD group is many people, so a Group, not a User
  _adGroupTags(domain) {
    return Object.values(tagManager.tags || {}).filter((t) => t.getTagType() === Constants.TAG_TYPE_GROUP
      && t.o.adDomain && t.o.adDomain === domain);
  }

  // LAN networks by firerouter uuid; captive when the network or an SSID on it has a captive portal
  async _adNetworks() {
    const [frConfig, apConfig] = await Promise.all([fr.getConfig(true), fwapc.getConfig().catch(() => ({}))]);
    const captiveProfiles = new Set(Object.entries(_.get(apConfig, "profile", {})).filter(([, p]) => p && p.captivePortal).map(([id]) => id));
    const captiveIntfs = new Set();
    const wifiNetworks = [].concat(_.get(apConfig, ["assets_template", "ap_default", "wifiNetworks"], []),
      ...Object.values(_.get(apConfig, "assets", {})).map((a) => (a && a.wifiNetworks) || []));
    for (const n of wifiNetworks)
      if (n && n.intf && [].concat(n.ssidProfiles || []).some((p) => captiveProfiles.has(_.isObject(p) ? p.id : p)))
        captiveIntfs.add(n.intf);
    const networks = new Map();
    // VPN servers (wg_ap included) are no network for a Wi-Fi user, same classes the container skips
    for (const [cls, intfs] of Object.entries(_.get(frConfig, "interface", {})))
      for (const [name, c] of Object.entries(["wireguard", "openvpn", "amneziawg"].includes(cls) ? {} : intfs || {}))
        if (c && c.enabled !== false && _.get(c, "meta.type") === "lan" && _.get(c, "meta.uuid"))
          networks.set(c.meta.uuid, { name, captive: captiveIntfs.has(name) });
    for (const [uuid, n] of networks)
      if (!n.captive && await CaptivePortalPlugin.networkPolicy(uuid)) n.captive = true;
    return networks;
  }

  // one Firewalla group per AD group, named "<group> (<domain>)" when the plain name is taken
  async _adImportGroups(data) {
    const names = _.get(data, "groups");
    if (!_.isArray(names) || !names.length || names.some((n) => typeof n !== "string" || !n))
      return { success: false, error: "groups is invalid" };
    const { policy, ad } = await this._adJoinedPolicy();
    const dir = await freeradius.adCommand(["ad-directory"], "", await this.loadOptionsAsync(), 150000);
    if (!dir.ok) return { success: false, error: dir.error };
    const known = new Map((dir.data.groups || []).map((g) => [g.name.toLowerCase(), g]));
    ad.groups = ad.groups || [];
    const done = [], skipped = [];
    for (const name of names) {
      const g = known.get(name.toLowerCase());
      if (!g) { skipped.push({ adGroup: name, reason: "not_in_directory" }); continue; }
      if (ad.groups.some((r) => String(r.adGroup).toLowerCase() === g.name.toLowerCase())) { skipped.push({ adGroup: g.name, reason: "already_imported" }); continue; }
      // a Group of this domain that lost its row (a save that dropped it) is used again, with its policies
      let tag = this._adGroupTags(ad.domain).find((t) => String(t.o.adGroup).toLowerCase() === g.name.toLowerCase());
      if (!tag) {
        const label = g.label || g.name;
        let groupName = label;
        // createTag would overwrite a group of the same name
        if (tagManager.getTagByName(groupName, Constants.TAG_TYPE_GROUP)) groupName = `${label} (${ad.domain})`;
        if (tagManager.getTagByName(groupName, Constants.TAG_TYPE_GROUP)) { skipped.push({ adGroup: g.name, reason: "name_taken" }); continue; }
        tag = await tagManager.createTag(groupName, { type: Constants.TAG_TYPE_GROUP, adDomain: ad.domain, adGroup: g.name, adGroupSid: g.sid || "" });
        if (!tag) { skipped.push({ adGroup: g.name, reason: "create_failed" }); continue; }
      }
      ad.groups.push({ adGroup: g.name, sid: g.sid || "", tag: String(tag.getUniqueId()) });
      done.push({ adGroup: g.name, name: tag.getTagName(), tag: String(tag.getUniqueId()) });
    }
    if (done.length) await hostManager.setPolicyAsync(policyKeyName, policy);
    log.info(`AD import ${ad.domain}: ${done.length} imported, ${skipped.length} skipped`);
    return { success: true, done, skipped, rev: this._adGroupsRev(ad) };
  }

  // rows in match order; a network must be a LAN of this box without a captive portal, none means the SSID's own
  async _adSaveGroups(data) {
    const rows = _.get(data, "groups");
    if (!_.isArray(rows) || rows.some((g) => !_.isObject(g) || typeof g.adGroup !== "string" || !g.adGroup || !g.tag))
      return { success: false, error: "groups is invalid" };
    const { policy, ad } = await this._adJoinedPolicy();
    if (data.rev !== this._adGroupsRev(ad)) return { success: false, error: "stale", rev: this._adGroupsRev(ad) };
    const networks = await this._adNetworks();
    for (const g of rows) {
      if (!g.network) continue;
      const n = networks.get(String(g.network));
      if (!n) return { success: false, error: `network of ${g.adGroup} is not on this box` };
      if (n.captive) return { success: false, error: `network of ${g.adGroup} has a captive portal` };
    }
    ad.groups = rows.filter((g) => {
      const tag = tagManager.getTagByUid(String(g.tag));
      return tag && tag.getTagType() === Constants.TAG_TYPE_GROUP;
    }).map((g) => _.omitBy({ adGroup: g.adGroup, sid: g.sid ? String(g.sid) : undefined, tag: String(g.tag),
      group: g.group ? String(g.group) : undefined, network: g.network ? String(g.network) : undefined }, _.isUndefined));
    await hostManager.setPolicyAsync(policyKeyName, policy);
    return { success: true, rev: this._adGroupsRev(ad) };
  }

  // drop a row and the group its import made
  async _adRemoveGroup(data) {
    const uid = data && data.tag != null ? String(data.tag) : "";
    if (!uid) return { success: false, error: "tag is required" };
    const { policy, ad } = await this._adJoinedPolicy();
    const rows = ad.groups || [];
    ad.groups = rows.filter((r) => String(r.tag) !== uid);
    await hostManager.setPolicyAsync(policyKeyName, policy);
    const tag = tagManager.getTagByUid(uid);
    let deleted = false;
    // only a group this domain imported and still maps, so a stale request can't delete another one
    if (rows.length > ad.groups.length && tag && tag.getTagType() === Constants.TAG_TYPE_GROUP
      && tag.o.adDomain === ad.domain) {
      await tagManager.removeTag(uid);
      deleted = true;
    }
    return { success: true, deleted, rev: this._adGroupsRev(ad) };
  }

  // what an AD Wi-Fi sign-in would get; the user's password only goes to the container on stdin
  async _adTestUser(data) {
    const error = this._adCheckInput(data, false, true) || (!data || !data.username || !data.password ? "username and password are required" : null);
    if (error) return { success: false, error };
    const r = await freeradius.adCommand(["ad-test-user"], this._adCredentials(data), await this.loadOptionsAsync(), 60000);
    if (!r.ok) return { success: false, error: r.error };
    const tag = r.data.tag ? tagManager.getTagByUid(r.data.tag) : null;
    return { success: true, ...r.data, groupName: tag ? tag.getTagName() : "" };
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
    // a sign-in after this snapshot is newer than what it says
    const snapshotTs = Date.now();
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
        await this.setDeviceTag(mac, staInfo.dot1xUserName, staInfo.ssid, options, snapshotTs);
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

  // snapshotTs: when a refresh read the station list; a group assigned after it is kept
  async setDeviceTag(mac, username, ssid, options = {}, snapshotTs = null) {
    await this._withDeviceTagLock(mac, async () => {
      const userTag = tagManager.getTagByRadiusUser(username);
      if (!userTag || snapshotTs) {
        const autoGroup = await this._loadAutoGroup(mac, await hostManager.getHostAsync(mac));
        if (snapshotTs && Number(_.get(autoGroup, "ts")) > snapshotTs)
          return;
        // an AD group came with the Access-Accept: only a new sign-in replaces it, never a refresh,
        // whose station data can still carry the previous user name or SSID
        if (_.get(autoGroup, "src") === "ad" && (snapshotTs || !autoGroup.ssid || autoGroup.ssid === ssid))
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
    const version = info && /^[0-9]+\.[0-9]+\.[0-9]+/.test(String(info.version)) ? String(info.version) : null;
    if (version && util.versionCompare(version, "1.1.8")) {
      log.warn(`freeradius image ${version} does not support AD logins, needs 1.1.8 or later`);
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

