#!/usr/bin/env node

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

// TODO Need to check argument, a null appid work ... shouldn't
'use strict';

const log = require('../net2/logger.js')(__filename);
const Trace = require('../util/audit.js');
const rclient = require('../util/redis_manager.js').getRedisClient()
const pclient = require('../util/redis_manager.js').getPublishClient();
const sem = require('../sensor/SensorEventManager.js').getInstance();
const f = require('../net2/Firewalla.js');
const Message = require('../net2/Message.js');
const Constants = require('../net2/Constants.js');
const _ = require('lodash');
const { difference, redactLog } = require('../util/util.js');

let forceTrace = false;

const SKIP_TRACE_LOG_PATH = [
  /^\/?(?:v1\/)?station_history\/[^/]+\/stats$/,
  /^\/?(?:v1\/)?station_history\/[^/]+\/radio$/,
  /^\/?(?:v1\/)?station_history\/[^/]+\/preferred_prop$/,
  /^\/?(?:v1\/)?config\/validate$/,
  /^\/?(?:v1\/)?convert_integrated_ap_config$/,
  /^\/?(?:v1\/)?control\/ping\/[^/]+$/,
];

// id of the object a command acted on, recorded in its own field so readers need no per-command parsing (#11834)
// an id the box assigns is read from the response d: the request v has none, or a copied rule's
// matchAll wraps the saved object as {policy} / {exception}
const fromValue = (key, path) => (d, v) => ({ [key]: _.get(v, path) });
const alarmRule = (d, v) => ({ pid: _.get(_.get(v, "matchAll") ? _.get(d, "policy") : d, "pid"), aid: _.get(v, "alarmID") });
const OBJECT_ID = {
  "policy:create": d => ({ pid: _.get(d, "pid") }),
  "policy:update": fromValue("pid", "pid"),
  "policy:toggle": fromValue("pid", "pid"),
  "policy:enable": fromValue("pid", "policyID"),
  "policy:disable": fromValue("pid", "policyID"),
  // a list answers per rule, a rule it did not find is not an object
  "policy:delete": (d, v) => ({ pid: _.get(v, "policyIDs") ? _.keys(_.pickBy(d, _.isObject)) : _.get(v, "policyID") }),
  "policy:resetStats": fromValue("pid", "policyIDs"),
  // rules created, updated and deleted, a rejected one is answered with a string
  "policy:batch": d => ({ pid: _.uniq(_.flatMap(["create", "update", "delete"],
    op => _.map(_.filter(_.get(d, op), _.isObject), "pid")).filter(pid => !_.isNil(pid))) }),
  "alarm:block": alarmRule,
  "alarm:addRule": (d, v) => ({ pid: _.get(d, "policy.pid"), aid: _.get(v, "alarmID") }),
  "alarm:allow": (d, v) => ({ eid: _.get(_.get(v, "matchAll") ? _.get(d, "exception") : d, "eid"), aid: _.get(v, "alarmID") }),
  "alarm:unblock": fromValue("aid", "alarmID"),
  "alarm:unallow": fromValue("aid", "alarmID"),
  "alarm:unblock_and_allow": fromValue("aid", "alarmID"),
  // with matchAll, every alarm it ignored
  "alarm:ignore": (d, v) => ({ aid: _.get(v, "matchAll") ? _.get(d, "ignoreIds") : _.get(v, "alarmID") }),
  "alarm:report": fromValue("aid", "alarmID"),
  "alarm:delete": (d, v) => ({ aid: _.get(v, "alarmIDs") || _.get(v, "alarmID") }),
  "alarm:archiveByException": (d, v) => ({ eid: _.get(v, "exceptionID"), aid: _.isArray(d) ? _.compact(_.map(d, "aid")) : undefined }),
  "exception:create": d => ({ eid: _.get(d, "eid") }),
  "exception:update": fromValue("eid", "eid"),
  "exception:delete": fromValue("eid", "exceptionID"),
  // only when the box resolved `affiliated`, an updated user's affiliatedTag can be the bare uid it saved
  "tag:create": (d, v) => {
    const af = _.get(d, "affiliatedTag");
    return { uid: _.get(d, "uid"), affiliatedUid: _.get(v, "affiliated") ? (_.isObject(af) ? af.uid : af) : undefined };
  },
  "tag:remove": fromValue("uid", "uid"),
  "createOrUpdateRuleGroup": d => ({ uuid: _.get(d, "uuid") }),
  "removeRuleGroup": fromValue("uuid", "uuid"),
  "createOrUpdateCustomizedCategory": (d, v) => ({ category: _.get(d, "category") || _.get(v, "category") }),
  "removeCustomizedCategory": fromValue("category", "category"),
  "deleteCategory": fromValue("category", "category"),
  "reloadCategoryFromBone": fromValue("category", "category"),
  "addIncludeDomain": fromValue("category", "category"),
  "removeIncludeDomain": fromValue("category", "category"),
  "addExcludeDomain": fromValue("category", "category"),
  "removeExcludeDomain": fromValue("category", "category"),
  "updateIncludedElements": fromValue("category", "category"),
  // the box writes a new group's uuid into the request
  "createOrUpdateVirtWanGroup": fromValue("uuid", "uuid"),
  "removeVirtWanGroup": fromValue("uuid", "uuid"),
  "vipProfile:create": d => ({ uid: _.get(d, "uid") }),
  "vipProfile:delete": fromValue("uid", "uid"),
  // as the box saves it: create keeps the MAC as sent, pin, unpin and delete upper-case it
  "host:create": fromValue("mac", "host.mac"),
  "host:pin": (d, v) => ({ mac: _.toUpper(_.get(v, "mac")) }),
  "host:unpin": (d, v) => ({ mac: _.toUpper(_.get(v, "mac")) }),
  "host:delete": (d, v) => ({ mac: _.toUpper(_.get(v, "mac")) }),
  // one MAC or a list
  "host:identify": fromValue("mac", "mac"),
  "host:detect": fromValue("mac", "mac"),
  "host:classifyDetails": fromValue("mac", "mac"),
  // a MAC or an identity GUID
  "host:syncAppTimeUsageToTags": fromValue("mac", "mac"),
  "setManualSpoof": fromValue("mac", "mac"),
  "staBssSteer": fromValue("mac", "staMAC"),
};

rclient.get("sys:trace:force", (err, reply) => {
  if(reply) {
    log.info("Force Trace is on");
    forceTrace = true;
  }
});


module.exports = class {
    // config is the controller json file + the controller section of fullConfig
    constructor(config, fullConfig, eptcloud, groups, gid, debug, offlineMode = false) {
        this.type = config.controller.type;
        this.id = eptcloud.eid + "." + config.controller.id;
        this.name = config.controller.name;

        this.fullConfig = fullConfig
        this.config = config;
        this.groups = groups;
        this.gid = gid;
        this.eptcloud = eptcloud;
        this.eid = eptcloud.eid;
        this.primarygid = gid;
        this.groupsdb = {};
        this.intercommDevices = {};
        this.defaultDevice = null;
        this.capabilitydb = {};

        this._txQueue = [];
        this._txQueueTxing = false;

        this.compress = true; // if this is on, if last msg send is same ... don't send

        this.offlineMode = offlineMode

        if (offlineMode) {
            log.info("Skipping eptcloud feature in offline mode");
            return; // skip eptcloud stuff when in offline Mode
        }

        this.initEptCloud()
    }

    initEptCloud() {
      log.info("Initializeing Controller", this.name, this.type, this.id);

      log.info("Groups Counter : ", this.groups.length, this.gid);
      for (const group of this.groups) {
        log.debug("Processing Groups : ", group);
        if (group.me == null) {
          continue;
        }
        log.info("Group ID: ", group.gid, " Known as: ", group.me.displayName);
        this.groupsdb[group.gid] = group;
        if (this.fullConfig.listen == "all" || group.gid == this.gid) {
          log.info("Listening to group ", group.gid, group.name, "members count", group.symmetricKeys.length);
          if (group.symmetricKeys.length > 2) {
            this.tx(group.gid, "Please use @" + group.me.displayName + " to talk to me");
          }
          this.eptcloud.pullMsgFromGroup(group.gid, 4, (e, r) => {
            if (e) {
              log.error('Error getting message from group', e)
              return
            }

            // metadata only, payloads nested past redactLog's depth would be logged unredacted
            log.debug(" - ----- Received :", r.length, " msgs", Array.isArray(r) && r.map(ri => ri && ri.mtype));
            let myname = group.me.displayName;
            if (!Array.isArray(r)) return
            for (const ri of r) try {
              let message = ri.message;
              if (message && "msg" in message && message.msg.constructor.name === 'String') {
                let lmsg = message.msg.toLowerCase();
                if (lmsg.indexOf('@' + myname) == -1 && group.symmetricKeys.length > 2) {
                  // anicent code, don't know logic here
                  log.error("Skipped");
                  continue;
                }
                let options = {}
                if (ri.mtype === "msg" && message.type === 'jsondata' && "compressMode" in message) {
                  options = {
                    compressMode: ri.message.compressMode
                  }
                }
                this.msgHandler(group.gid, ri, options);
              } else {
                log.error("Invalid error message:", ri);
              }
            } catch (err) {
              log.error("Got error when parsing messages, err:", err);
            }
          }, (e, msg) => {
            try {
              if (this.boneMsgHandler) {
                this.boneMsgHandler(msg);
              }
            } catch (err) {
              log.error("Got error when handling bone message, err:", err);
            }
          });
        }
      }
    }

    getDeviceName() {
        for (const group of this.groups) {
            if (group.gid === this.primarygid) {
                return group.name;
            }
        }

        return "Unknown"; // should not reach this line, every device should belong to a group
    }

  updatePrimaryDeviceName(name) {
        for (const group of this.groups) {
            if (group.gid === this.primarygid) {
              group.name = name;
              break;
            }
        }
  }

    async msgHandler(gid, msg, options) { }

    // this is advertise locally or may be remotely like steaming addres ...
    addCapability(gid, eid, type, object, publish) {
        this.capabilitydb[type] = object;
        if (publish) {
            this.publish(gid, eid);
        }
    }

    async txData(gid, msg, obj, type, beepmsg, whisper, cloudOptions, rawmsg) {
        this.recordTracelog(rawmsg,obj);

        // local requests
        if (!cloudOptions) return obj;

        if (cloudOptions && cloudOptions.compressMode) {
            obj.compressMode = true;
        }

        var name = this.groupsdb[gid].me.displayName;

        return new Promise((resolve, reject) => {
            this.eptcloud.sendDataToGroup(gid, msg, obj, type, name, beepmsg, whisper, (e) => {
                if (e) {
                    log.error("Error Sending data", e, msg);
                    reject(e);
                } else {
                    log.info(`Success Sending via cloud, mtype: ${obj.mtype}, item: ${msg}, replyid: ${obj.replyid}`)
                    // metadata only, a response (e.g. a batch echoing its subrequests) can carry secrets past redactLog's depth
                    log.debug(msg, obj.mtype, obj.replyid, obj.code);
                    resolve(obj);
                }
            });
        });
    }

    ignoreRecordTracelog(data) {
      if (data && (data.item === "fwapc" || data.item === "dap") && data.value) {
        const method = (data.value.method || "GET").toUpperCase();
        if (method === "GET") {
          // no need to record fwapc/dap GET/NoMethod
          return true;
        }

        // read-only style POSTs (queries/validation/ping) that do not change config
        const path = data.value.path ? String(data.value.path).split("?")[0] : "";
        if (method === "POST" && SKIP_TRACE_LOG_PATH.some((re) => re.test(path))) {
          return true;
        }
      }

      return false;
    }

    // msp pushes the whole msp.data payload (~660 lines) on every background sync, so record
    // which fields changed instead of the payload. Returns the action to trace, or null when the
    // payload is identical to `prev`, the pre-set value GuardianSensor saves via
    // _precedeRecord. (#9465)
    buildMspDataTraceAction(data, prev, msgid) {
      if (_.isEmpty(prev)) {
        // first set up, or the precede record is gone, nothing to diff against
        log.warn("msp.data has no previous value, record the full payload", msgid);
        return data;
      }
      const next = _.get(data, 'value.list') || {};
      // isEqual decides whether to record, difference() only names the fields: it counts
      // false/''/null as absent and would hide a real change
      if (_.isEqual(next, prev)) {
        log.info("msp.data trace log skipped, payload unchanged", msgid);
        return null;
      }
      const changed = difference(next, prev);
      log.info("msp.data changed fields", msgid, changed);

      return Object.assign({}, data, {
        // keep the other value fields, `alias` picks which guardian session was set
        value: Object.assign(_.omit(data.value, 'list'), {
          changed,
          notes: `full payload in redis ${Constants.REDIS_KEY_MSP_DATA}`
        })
      });
    }

    async recordTracelog(rawmsg, obj) {
      try {
        const appInfo = rawmsg.appInfo;
        const mtype = rawmsg.mtype;
        let data = rawmsg.data;
        if (mtype == "init" || mtype == "get") return; // no need record init/get

        if (data && data.item === "batchAction") {
          // no need to record batch action at all
          // because each set/cmd action within the batch
          // will be logged separately
          return;
        }

        if (this.ignoreRecordTracelog(data)) {
          return;
        }

        if (data && data.item === "networkConfig" && mtype == "set") {
          if (data.value && typeof data.value === 'object' && data.value.config && typeof data.value.config === 'object') {
            // only keep ncid in data.value.config, otherwise it will be too verbose, details can be found in network config history in redis
            data.value.config = {
              ncid: data.value.config.ncid,
              notes: "other config details can be found in network config history in redis"
            };
          }
        }

        if (data && data.item === "update_resources" && mtype == "cmd") {
          // do not record base64 in trace log
          if (data.value && data.value.resources && Array.isArray(data.value.resources)) {
            data.value.resources = data.value.resources.map(resource => {
              let base64 = null;
              // mask base64 in trace log
              if (resource.base64) {
                base64 = "***";
              }
              return {
                resId: resource.resId,
                base64: base64,
              };
            });
          }
        }

        const filterItems = ["ping", 'liveStats', 'alarm:mspsync'];
        const item = data && data.item;
        if (!appInfo.eid) return;
        if (filterItems.indexOf(item) != -1) return;
        if (appInfo.platform == "web" && item == "flows") return;

        // read the precede record before Trace() so msp.data can be diffed against it,
        // the RecordAction branch below reuses the same read
        let preceded;
        if (['set', 'cmd'].includes(mtype) && rawmsg.id) {
          try { preceded = JSON.parse(await rclient.getAsync(Constants.REDIS_KEY_HISTORY_MSG_PREFIX + rawmsg.id))} catch (err) {};
        }

        // certs carry a PEM private key and its passphrase, redact every cert field in trace log and action:history
        if (item === "saveFreeRadiusCerts" && mtype == "cmd") {
          data = Object.assign({}, data, { value: _.mapValues(data.value, v => _.isPlainObject(v) ? _.mapValues(v, () => "*** redacted ***") : v) });
        }
        // an uploaded freeradius file can be a private key or a users file
        if (item === "uploadFreeRadius" && mtype == "cmd" && _.isPlainObject(data.value) && data.value.content) {
          data = Object.assign({}, data, { value: Object.assign({}, data.value, { content: "*** redacted ***" }) });
        }
        // a VPN profile's file text (.ovpn, wireguard conf, ipsec files) carries its keys: redact the whole text,
        // not single blocks, and the config credentials, in trace log and action:history (which MSP pulls)
        if ((item === "saveVpnProfile" || item === "saveOvpnProfile") && mtype == "cmd" && _.isPlainObject(data.value)) {
          // fields named as secrets are masked by Trace and ActionPlugin, the file text is not
          const value = Object.assign({}, data.value);
          if (value.content) value.content = "*** redacted ***";
          if (_.isArray(value.files))
            value.files = value.files.map(f => _.isPlainObject(f) && f.content ? Object.assign({}, f, { content: "*** redacted ***" }) : f);
          data = Object.assign({}, data, { value });
        }
        // trace-log-only summary, `tracelog.action` below stays full so action:history is untouched.
        // a failed set keeps the full payload, it is worth recording what was attempted
        let traceAction = data;
        if (item === "msp.data" && mtype == "set" && obj.code == 200) {
          traceAction = this.buildMspDataTraceAction(data, preceded && preceded.origin, rawmsg.id);
        }

        let tracelog = {
          action: data,
          appInfo: {
            deviceName: appInfo.deviceName,
            eid: appInfo.eid,
            appID: appInfo.appID,
            platform: appInfo.platform,
            version: appInfo.version
          },
          success: obj.code == 200,
        }
        if (appInfo.operator) tracelog.appInfo.operator = appInfo.operator;
        if (!tracelog.success) tracelog.error = obj.message
        if (tracelog.success && _.has(OBJECT_ID, item)) {
          const objectId = _.pickBy(OBJECT_ID[item](obj.data, data && data.value), id => _.isArray(id) ? id.length : !_.isNil(id) && id !== "");
          // in action, next to the request: MSP stores action whole and drops the record's other fields
          if (!_.isEmpty(objectId)) {
            tracelog.action = Object.assign({}, data, { objectId });
            if (traceAction === data) traceAction = tracelog.action;
          }
        }
        if (traceAction) Trace(mtype, item, rawmsg.target, Object.assign({}, tracelog, { action: traceAction }))
        if (['set', 'cmd'].includes(mtype) && rawmsg.id) {
          // check origin data (policy/rule)
          const origin = preceded;
          if (origin) {
            tracelog = Object.assign(tracelog, origin);
          }

          const a = Object.assign({ id: rawmsg.id },tracelog);
          sem.emitEvent({
            type: "RecordAction",
            message: `Record action ${rawmsg.id}`,
            target: rawmsg.target,
            action: a
          });
          rclient.delAsync(Constants.REDIS_KEY_HISTORY_MSG_PREFIX + rawmsg.id);

          // publish redis event for debugging
          if (f.isDevelopmentVersion() || forceTrace) {
            pclient.publish(Message.MSG_TRACE, JSON.stringify(redactLog(a)));
          }
        }
      } catch (e) {
        log.error("RecordTracelog error", e, rawmsg, obj);
      }
    }

    txHtml(gid, m, beepmsg) {
        var name = this.groupsdb[gid].me.displayName;
        this.eptcloud.sendHtmlToGroup(gid, m, beepmsg, name, (e, r) => {
            log.info("sending html", e, r);
        });
    }

    txQ(gid, m, beepmsg) {
        let msg = JSON.stringify({
            gid: gid,
            m: m,
            beepmsg: beepmsg
        });
        if (this._txQueue.indexOf(msg) > -1 && this.compress == true) {
            return;
        }
        this._txQueue.push(msg);
        this._txQ();
    }
    txQ2(gid, m, beepmsg, beepdata) {
        let msg = JSON.stringify({
            gid: gid,
            m: m,
            beepmsg: beepmsg,
            beepdata: beepdata,
        });
        if (this._txQueue.indexOf(msg) > -1 && this.compress == true) {
            return;
        }
        this._txQueue.push(msg);
        this._txQ();
    }

    _txQ() {
        if (this._txQueueTxing == true) {
            return;
        }
        this._txQueueTxing = true;
        let p = this._txQueue.splice(0, 1)[0];
        if (p) {
            p = JSON.parse(p);
        }
        if (this.compress == true && this.lastmsg != null && p != null) {
            if (p.m == this.lastmsg.m && p.gid == this.lastmsg.gid) {
                this._txQueueTxing = false;
                this._txQ();
                setTimeout(() => {
                    this.lastmsg = null
                }, 3000);
                return;
            }
        }
        if (p != null) {
            var name = this.groupsdb[p.gid].me.displayName;
            setTimeout(() => {
                this.eptcloud.sendTextToGroup2(p.gid, p.m, p.beepmsg, p.beepdata, name, (e, r) => {
                    this._txQueueTxing = false;
                    this.lastmsg = p;
                    this._txQ();
                });
            }, 100);
        } else {
            this._txQueueTxing = false;
        }
    }

    async tx(gid, m, beepmsg) {
        let flag = await this.getConfIncludeName()
        if (flag == "1") {
            beepmsg = { title: `[${this.getDeviceName()}]`, body: beepmsg }
        }

        let group = this.groupsdb[gid];
        if (group) {
            var name = this.groupsdb[gid].me.displayName;
            this.eptcloud.sendTextToGroup2(gid, m, beepmsg, null, name, (e, r) => {
                log.info("sending text", e, r);
            });
        } else {
            log.info("Group " + gid + " doesn't exist");
        }
    }

    async tx2(gid, m, beepmsg, beepdata) {
        let flag = await this.getConfIncludeName()
        if (flag == "1" && beepmsg.title)
            beepmsg.title = `[${this.getDeviceName()}] ${beepmsg.title}`;

        let group = this.groupsdb[gid];
        if (group) {
            var name = this.groupsdb[gid].me.displayName;
            this.eptcloud.sendTextToGroup2(gid, m, beepmsg, beepdata, name, (e, r) => {
                log.info("sending text", e, r);
            });
        } else {
            log.info("Group " + gid + " doesn't exist");
        }
    }

    // check if device name should be included
    // sometimes it is helpful if multiple devices are bound to one app
    getConfIncludeName() {
        return rclient.hgetAsync("sys:config", "includeNameInNotification");
    }
};
