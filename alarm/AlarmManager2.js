/*    Copyright 2016-2025 Firewalla Inc.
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
const Alarm = require('./Alarm.js');

const rclient = require('../util/redis_manager.js').getRedisClient()
const sclient = require('../util/redis_manager.js').getSubscriptionClient()
const pclient = require('../util/redis_manager.js').getPublishClient();

const bone = require("../lib/Bone.js");

const util = require('util');

const moment = require('moment-timezone/moment-timezone.js');
moment.tz.load(require('../vendor_lib/moment-tz-data.json'));

const fc = require('../net2/config.js')

const f = require('../net2/Firewalla.js');

const DNSManager = require('../net2/DNSManager.js');
const dnsManager = new DNSManager('info');

const delay = require('../util/util.js').delay;

const Policy = require('./Policy.js');

const PolicyManager2 = require('./PolicyManager2.js');
const pm2 = new PolicyManager2();

const IntelTool = require('../net2/IntelTool');
const intelTool = new IntelTool();
const validator = require('validator');

let instance = null;

const alarmPendingKey = "alarm_pending";
const alarmActiveKey = "alarm_active";
const alarmArchiveKey = "alarm_archive";
// activated event-only alarms, never archived
const eventAlarmActiveKey = "event_alarm_active";
// the zset a query type of loadActiveAlarmsAsync reads, any other type reads the archive
const queryTypeKeys = { active: alarmActiveKey, event: eventAlarmActiveKey };
// alarms of the last 30 calendar days are kept on box, today included, same as MSP, i.e. the
// window begins at midnight of (today - 29 days)
const ALARM_WINDOW_DAYS = 30;
// on the day the clock falls back, the window spans one DST offset more than 30 x 24h, alarm
// keys have to outlive that, otherwise a counted alarm would have no data behind it. 2 hours is
// the largest DST offset in the timezone database
const ALARM_EXPIRE_SLACK = 2 * 60 * 60;
const EVENT_WINDOW_DAYS = 14;
const ExceptionManager = require('./ExceptionManager.js');
const exceptionManager = new ExceptionManager();

const tm = require('./TrustManager.js');

const Exception = require('./Exception.js');

const alarmIDKey = "alarm:id";
const alarmPrefix = "_alarm:";
const initID = 1;

const c = require('../net2/MessageBus.js');

const fConfig = require('../net2/config.js').getConfig();

const DNSTool = require('../net2/DNSTool.js')
const dnsTool = new DNSTool()

const HostTool = require('../net2/HostTool.js');
const hostTool = new HostTool();

const Queue = require('../util/BeeQueue.js')
const LRU = require('lru-cache');

const sem = require('../sensor/SensorEventManager.js').getInstance();
const era = require('../event/EventRequestApi.js');

const alarmDetailPrefix = "_alarmDetail:";

// per pointer field on an alarm: how to delete the rule or exception it names, and how to tell it
// still exists (a stats writer can re-create the hash of a deleted one, so look for the id field)
const RESULT_REFS = {
  result_policy: {
    key: id => pm2.getPolicyKey(id), idField: 'pid',
    remove: id => pm2.disableAndDeletePolicy(id)
  },
  result_exception: {
    key: id => exceptionManager.getExceptionKey(id), idField: 'eid',
    remove: id => exceptionManager.deleteException(id)
  },
};

// the pointer a result stands on, nothing for results that are not backed by a rule or an exception.
// An allow stands on its exception, or on its rule when it came from alarm:addRule
function resultRefOf(alarm) {
  switch (alarm.result) {
    case 'block': return 'result_policy';
    case 'allow': return alarm.result_exception ? 'result_exception' : 'result_policy';
  }
}

// compares before deleting: a newer block or allow may have rewritten the alarm since the pointer was read.
// result_revoked keeps what the alarm was handled as, so a reader can tell "revoked" from "never handled"
const CLEAR_RESULT_LUA = `
if redis.call('HGET', KEYS[1], ARGV[1]) == ARGV[2] and redis.call('HGET', KEYS[1], 'result') == ARGV[3] then
  local n = redis.call('HDEL', KEYS[1], 'result', ARGV[1], 'result_method')
  redis.call('HSET', KEYS[1], 'result_revoked', ARGV[3])
  return n
end
return 0`;

// HDEL and HMSET in one step. ARGV: how many fields to delete, those fields, then the field/value pairs
const WRITE_ALARM_LUA = `
local n = tonumber(ARGV[1])
redis.call('HDEL', KEYS[1], unpack(ARGV, 2, n + 1))
return redis.call('HMSET', KEYS[1], unpack(ARGV, n + 2))`;

function setAlarmResult(alarm, result, ref, refId, auto) {
  alarm[ref] = refId;
  alarm.result = result;
  if (auto) alarm.result_method = "auto";
}

const _ = require('lodash');

const IntelManager = require('../net2/IntelManager.js')
const intelManager = new IntelManager('info');
const Identity = require('../net2/Identity.js');
const IdentityManager = require('../net2/IdentityManager.js');
const Constants = require('../net2/Constants.js');
const { extractIP, getMacPseudonymizerOrNull } = require('../net2/FlowUtil.js')

const TimeUsageTool = require('../flow/TimeUsageTool.js');

const sysManager = require('../net2/SysManager.js');
const net = require('net');

const featureName = 'msp_sync_alarm';
const featureSkipDeviceInfoEnrich = 'alarm_skip_device_info_enrich';

// box's own interface MACs rarely change, cache OUI lookups to avoid reading OUI file on every alarm
const selfMacVendorCache = new Map();

// ipv6Addr of a host:mac entry is a JSON array, the last one is the newest
function ipOfMacEntry(entry) {
  return entry.ipv4 || entry.ipv4Addr || JSON.parse(entry.ipv6Addr || '[]').pop();
}

// TODO: Support suppress alarm for a while

class alarmIndexCache {
  constructor() {
    this.cache = new LRU({max: 1000, maxAge: 3600 * 1000 * 24, updateAgeOnGet: true});
    this._lock = Promise.resolve();
    this._disabled = 0;
    this._size = 0;
  }

  has(type) {return this.cache.has(type)};
  get(type) {return this.cache.get(type)};
  keys() {return this.cache.keys()};
  values() {return this.cache.values()};
  length() {return this.list().length};
  // get all cached alarm IDs
  list() {
    return this.cache.values().reduce((r, v) => { return r.concat(Object.keys(v))}, []);
  }
  size() {
    return this._size;
  }
  reset() {
    this._disabled = 1;
    this._size = 0;
    return this.cache.reset();
  }
  // approximate size in bytes
  _sizeof(v) {
    const t = typeof v;
    switch (t) {
      case 'string':
        return 12 + 4 * Math.ceil(v.length / 4);
      case 'number':
        return 8;
      case 'boolean':
        return 4;
      case 'object':
        return this._objsize(v);
    }
    log.info("unexpected data type", t, v);
    return 0;
  }

  _objsize(v) {
    let s = 0;
    if (_.isArray(v)) {
      return v.reduce((r, v) => {return r + this._sizeof(v)}, 0);
    }
    for (const key in v) {
      s += this._sizeof(key);
      s += this._sizeof(v[key]);
    }
    return s;
  }

  async set(type, value, maxAge) {
    await this._lock;
    this._lock = (async () => {
      try {
        this.cache.set(type, value, maxAge);
        return Promise.resolve();
      } catch (err) {
        log.warn(`cannot set ${type} ${value} to cache`, err.message);
      } finally {
        this._lock = Promise.resolve();
      }
    })();
  };

  // alarm {type: '', aid: '1', state: '', ..}
  async add(alarm) {
    await this._lock;
    this._lock = (async () => {
      const atype = alarm.type;
      delete alarm.type;
      try {
        if (this.cache.keys().length == 0) {
          this._size = 0;
        }
        if (!this.cache.has(atype)) {
          this.cache.set(atype, {});
          this._size += this._sizeof(atype);
        };
        let item = this.cache.get(atype);
        if (item[alarm.aid]) {
          this._size -= this._sizeof(item[alarm.aid]);
        }
        item[alarm.aid] = alarm;
        this._size += this._sizeof(alarm);
        if (this._size >= 5000000) { // 5m
          log.warn(`[high memory usage] alarm cache consumes approximate ${this._size} bytes of memory`);
        }
        this.cache.set(atype, item);
        return Promise.resolve();
      } catch (err) {
        log.warn(`cannot add alarm ${atype} index cache`, alarm, err.message);
      } finally {
        this._lock = Promise.resolve();
      }
    })();
  }

  // alarm {type: '', aid: '1'}
  async remove(aid) {
    await this._lock;
    this._lock = (async () => {
      try {
        let atypes = this.cache.keys();
        if (!atypes || atypes.length == 0) {
          this._size = 0;
          return;
        }
        for (const atype of atypes) {
          const item = this.cache.get(atype);
          if (!item || !_.isObject(item)) {
            log.info(`skip outdated alarm cache type ${atype}`);
            this.cache.delete(atype);
            continue;
          }
          if (item[aid]) this._size -= this._sizeof(item[aid]);
          delete item[aid];
          // clear top-level key
          if (Object.keys(item).length == 0) {
            this.cache.del(atype);
            this._size -= this._sizeof(atype);
          }
          this.cache.set(atype, item);
        }
        return Promise.resolve();
      } catch (err) {
        log.warn(`cannot remove alarm ${aid} from cache`, err.message);
      } finally {
        // Ensure the mutex is released even if an error occurs
        this._lock = Promise.resolve();
      }
    })();
  }
}

module.exports = class {
  constructor() {
    if (instance == null) {
      instance = this;
      this.publisher = new c('info');
      this.indexCache = new alarmIndexCache();

      this.setupAlarmQueue();

      if (f.isApi()) {
        this.refreshAlarmCache();
        setInterval(() => {
          this.refreshAlarmCache();
        }, 3600000) // refresh alarm cache every 60m

        sclient.subscribe("alarm:updateCache");
        sclient.subscribe("alarm:removeCache");
        sclient.on("message", (channel, message) => {
          switch (channel) {
            case "alarm:updateCache": {
              log.info('received event alarm:updateCache', message);
              const data = JSON.parse(message);
              this._updateAlarmCache(data);
              break;
            }
            case "alarm:removeCache": {
              log.info('received event alarm:removeCache', message);
              const data = JSON.parse(message);
              this._deleteAlarmCache(data);
              break;
            }
          }
        });
      }

      if (f.isMain()) {
        // clean timeout pending alarms every 60s
        setInterval(() => {
          this.cleanPendingQueue();
        }, 60000);

        sclient.subscribe("config:feature:dynamic:disable");
        sclient.subscribe("alarm:create");
        sclient.subscribe("alarm:mspsync");

        sclient.on("message", (channel, message) => {
          switch (channel) {
            case "config:feature:dynamic:disable": {
              if (message === featureName) {
                log.info('received event config:feature:dynamic:disable', featureName)
                this.cleanPendingQueue();
              }
              break;
            }
            case "alarm:create": {
              log.info('received event alarm:create')
              this.createAlarm(JSON.parse(message));
              break;
            }
            case "alarm:mspsync": {
              log.info('received event alarm:mspsync')
              this._mspSyncAlarm(JSON.parse(message));
              break;
            }
          }
        });
      }
    }
    return instance;
  }

  async __updateCache(aid) {
    if (await this.isEventAlarm(aid)) {
      await this.indexCache.remove(aid);
      return;
    }
    const r = await rclient.hmgetAsync(alarmPrefix + aid, 'type', 'aid', 'state', 'alarmTimestamp');
    const a = {type: r[0], aid: r[1], state: r[2] || '', ts: Number(r[3]) || 0};
    if (await rclient.zscoreAsync(alarmArchiveKey, aid) !== null) a.archived = 1;
    await this.indexCache.add(a);
  }

  async _updateAlarmCache(data) {
    if (data.aids) {
      for (const aid of data.aids) {
        await this.__updateCache(aid);
      }
    }
    if (data.aid) {
      await this.__updateCache(data.aid);
    }
  }

  async _deleteAlarmCache(data) {
    if (data.aid) {
      await this.indexCache.remove(data.aid);
    }
    if (data.aids) {
      for (const aid of data.aids) {
       await this.indexCache.remove(aid);
      }
    }
  }

  async _fallbackAlarmCache(types) {
    if (!types || !_.isArray(types)) return true;

    let unseen = false;
    for (const atype of types) {
      if (!this.indexCache.has(atype)) {
        // try to cache alarm type, cache should already be enabled
        await this.indexCache.set(atype, {});
        unseen = true;
      }
    }
    if (unseen) await this._syncUnseenAlarmCache();

    for (const atype of types) {
      if (!this.indexCache.has(atype)) return true;
    }
    return false;
  }

  // a pending alarm can be activated as an event while a cache fill runs, after __updateCache
  // already removed it. Nothing is awaited between the check and the add, so a later activation's
  // removal still lands after this add
  async _addLoadedToCache(a, data) {
    if (data.pendingAlarmIDs.includes(a.aid) && await this.isEventAlarm(a.aid)) return;
    await this.indexCache.add(a);
  }

  async _syncUnseenAlarmCache() {
    // only check alarms not been cached
    const data = await this.loadAlarmIDs();
    const alarmIds = Object.values(data).flat();
    const cachedAids = this.indexCache.list();
    const unseenAids = alarmIds.filter( i => cachedAids.indexOf(i) == -1);
    if (unseenAids.length == 0) return;
    let multi = rclient.multi();
    unseenAids.map((aid) => {
      multi.hmget(alarmPrefix + aid, 'type', 'aid', 'state', 'alarmTimestamp');
    });
    const results = await multi.execAsync();
    for (const r of results) {
      if (!r[1]) {
        continue
      }
      const a = {type: r[0], aid: r[1], state: r[2] || '', ts: Number(r[3]) || 0};
      if (data.archivedAlarmIDs.indexOf(r[1]) >= 0) a.archived = 1;
      await this._addLoadedToCache(a, data);
    }
  }

  async refreshAlarmCache() {
    const disabled = await rclient.getAsync(Constants.REDIS_KEY_ALARM_CACHED) == "0";
    if (disabled) {
      log.info("alarm cache disabled");
      this.indexCache.reset();
      return;
    }
    try {
        const start = Date.now();
        const data = await this.loadAlarmIDs();
        const alarmIds = Object.values(data).flat();
        let multi = rclient.multi();
        alarmIds.map((aid) => {
          multi.hmget(alarmPrefix + aid, 'type', 'aid', 'state', 'alarmTimestamp');
        });

        const results = await multi.execAsync();
        const rs_rt = Math.floor(Date.now()-start)/1000;

        // remove dead cache
        const cachedAids = this.indexCache.list();
        const deadAids = cachedAids.filter( i => alarmIds.indexOf(i) == -1);
        for (const aid of deadAids) {
          await this.indexCache.remove(aid);
        }
        // add current alarm
        for (const r of results) {
          if (!r[1]) {
            continue
          }
          const a = {type: r[0], aid: r[1], state: r[2] || '', ts: Number(r[3]) || 0};
          // archived alarms need additional mark
          if (data.archivedAlarmIDs.indexOf(r[1]) >= 0) a.archived = 1;
          await this._addLoadedToCache(a, data);
        }
        this.indexCache._disabled = 0;
        log.info(`Refresh alarm index ${this.indexCache.length()} items finished in ${Math.floor(Date.now()-start)/1000} (io ${rs_rt}) seconds (approximate size ${this.indexCache.size()} bytes)`)
    } catch (err) {
      log.error('Failed to refresh alarm index', err.message);
    }
  }

  async _mspSyncAlarm(data) {
    for (const cmd in data ) {
      await this.mspSyncAlarm(cmd, data[cmd]);
    }
  }

  async createAlarm(data) {
    if (!f.isMain()) {
      return;
    }
    if (!data) {
      log.warn('cannot create alarm, invalid parameters');
      return;
    }

    try {
      const alarm = this._genAlarm(await this._alignAlarmInfo(data));
      if (!alarm) {
        log.warn('cannot create alarm, invalid parameter type', data.type)
        return;
      }
      log.info('alarm:create', alarm);
      await this.enrichDeviceInfo(alarm).catch((err) => {
        if (fc.isFeatureOn(featureSkipDeviceInfoEnrich)) {
          log.info('alarm:create skip device info enrich on error by feature flag', featureSkipDeviceInfoEnrich);
          return;
        }
        throw err;
      });
      this.enqueueAlarm(alarm); // use enqueue to ensure no dup alarms
    } catch (err) {
      log.warn('cannot create alarm', err.message);
    }
  }

  async cleanPendingQueue() {
    const alarmIds = await rclient.zrangeAsync(alarmPendingKey, 0, -1);
    const timeout = parseFloat(_.get(fc.getConfig(), 'alarms.apply.default.timeout')) || 600;  // default 600s timeout, at least 60s
    const deadline = new Date() / 1000 - Math.max(timeout, 60);
    for (const aid of alarmIds) {
      try {
        const alarmKey = alarmPrefix + aid;
        if (await rclient.existsAsync(alarmKey) == 0) {
          log.warn('cannot get pending alarm detail, auto clean', aid);
          await rclient.zremAsync(alarmPendingKey, aid);
          pclient.publishAsync("alarm:removeCache", JSON.stringify({aid:aid}));
          continue;
        }
        const data = await rclient.hmgetAsync(alarmKey, 'state', 'alarmTimestamp');
        if (data.length < 2) {
          log.warn('cannot get pending alarm detail', aid);
          continue
        }
        // check timestamp
        const outdated = parseFloat(data[1]) < deadline;

        switch (data[0]) {
          case Constants.ST_INIT:
          case Constants.ST_PENDING: {
            if (!this.isAlarmSyncMspEnabled() || outdated ) {
              log.info('pending alarm fallback to active', aid);
              await this.activateAlarm({state: Constants.ST_READY, aid: aid, alarmTimestamp: data[1]}, {origin:{state: data[0]}, 'p.msp.decision':'timeout'});
            }
            break;
          }
          case Constants.ST_READY: {
            // activate immediately, normally active alarms should not in pending queue
            await this.activateAlarm({state: Constants.ST_READY, aid: aid, alarmTimestamp: data[1]}, {origin:{state: data[0]}});
            break;
          }
          case Constants.ST_ACTIVATED:
          case Constants.ST_IGNORE: {
            await rclient.zremAsync(alarmPendingKey, aid);
            break;
          }
          default: {
            log.warn('cannot handle pending alarms', aid, data);
            break;
          }
        }
      } catch (err) {
        log.error('fail to scan pending alarms', err.message);
      }
    }
  }

  isAlarmSyncMspEnabled() {
    return fc.isFeatureOn(featureName);
  }

  isCyberSecurityEnabled() {
    return fc.isFeatureOn("cyber_security")
  }

  isMuteAlarm(alarm) {
    // TODO: specify p.msp.type value if needed
    if (alarm.type == "ALARM_CUSTOMIZED_SECURITY" && alarm["p.msp.type"] && !this.isCyberSecurityEnabled() ) {
      log.info("Alarm category cyber_security is disabled", alarm);
      return true
    }
    return false
  }

  // every process queues alarms, only FireMain processes them. Jobs stay in redis while FireMain
  // restarts, so other processes only add jobs
  async setupAlarmQueue() {
    this.queue = new Queue('alarm-FireMain', {
      removeOnFailure: true,
      removeOnSuccess: true,
      isWorker: f.isMain(),
      // FireMon and FireApi wait for the result of a job. A stored job is freed only by its event, so
      // no process stores jobs; a waiting caller is kept in jobWaiters and freed by its own timeout
      getEvents: f.isMonitor() || f.isApi(),
      sendEvents: f.isMain(),
      storeJobs: false
    })

    this.queue.on('error', (err) => {
      log.error("Queue got err:", err)
    })

    this.jobWaiters = new Map();
    for (const event of ['job succeeded', 'job failed'])
      this.queue.on(event, (id, result) => {
        const waiter = this.jobWaiters.get(String(id));
        if (waiter) waiter(event == 'job succeeded' && result);
      });

    if (!f.isMain())
      return this.queue.ready();

    this.queue.on('failed', (job, err) => {
      log.error(`Job ${job.id} failed with error ${err.message}`, job.data);
    });

    // no process uses a queue of its own, so jobs left in one are dropped
    for (const name of ['FireMon', 'FireApi']) {
      const obsolete = new Queue(`alarm-${name}`, { isWorker: false, getEvents: false, sendEvents: false, storeJobs: false });
      obsolete.destroy().then(() => obsolete.close()).catch(err => {
        log.error(`Failed to remove alarm queue alarm-${name}`, err.message);
      });
    }

    // puts back a job that was being processed when FireMain stopped
    this.queue.checkStalledJobs(5000).catch(err => {
      log.error("Failed to check stalled alarm jobs", err.message);
    });

    // an alarm is checked against the identities and network profiles in memory, and jobs queued while
    // FireMain was down are waiting already. Bounded, so a load that never ends does not hold alarms forever
    const NetworkProfileManager = require('../net2/NetworkProfileManager.js');
    for (let i = 0; i < 300 && !(NetworkProfileManager.isInitialized() && IdentityManager.isInitialized()); i++)
      await delay(1000);
    log.info("Start processing alarm queue");

    this.queue.process(async (job, done) => {
      const maxAge = _.get(fc.getConfig(), 'alarms.queue.maxAge', 3600);
      if (Date.now() - job.options.timestamp > maxAge * 1000) {
        log.info(`Drop alarm job ${job.id} queued more than ${maxAge}s ago`, job.data.alarm && job.data.alarm.type);
        return;
      }
      const event = job.data;
      const alarm = this.jsonToAlarm(event.alarm);
      if (this.isAlarmSyncMspEnabled()) {
        if (alarm["p.msp.ready"]) {
          this.applyConfig(alarm, ['state']);
        } else {
          this.applyConfig(alarm, []);
        }
      }

      if (this.isMuteAlarm(alarm)) {
        return;
      }

      log.debug('processing job', event)

      if (alarm["p.local.decision"] === "ignore") {
        log.info("Alarm ignored by p.local.decision:", alarm);
        return;
      }

      const action = event.action;

      switch (action) {
        case "create": {
          // the result for a caller of enqueueAlarm that waits: the alarm ID, or the code of the error
          let result;
          try {
            log.verbose("Try to create alarm:", event.alarm);
            let aid = await this.checkAndSaveAsync(alarm, event.profile);
            if (aid > 0) log.info(`Alarm ${aid} is created successfully`);
            result = Number(aid);
          } catch (err) {
            result = err.code || false;
            if (err.code === 'ERR_DUP_ALARM' ||
                err.code === 'ERR_NO_RELATED_APP_TIME_USAGE' ||
                err.code === 'ERR_BLOCKED_BY_POLICY_ALREADY' ||
                err.code === 'ERR_BLOCKED_BY_TRUST_ALREADY' ||
                err.code === 'ERR_COVERED_BY_EXCEPTION') {
              log.verbose("failed to create alarm:", err.message);
            } else {
              log.error("failed to create alarm:", err);
            }
          }

          done();

          // the handler is async, so the job's result is what it returns, not what done() gets
          return result;
        }

        default:
          log.error("unrecoganized alarm enforcement action:" + action)
          done()
          break
      }
    })

    return this.queue.ready();
  }

  createAlarmIDKey() {
    return rclient.setAsync(alarmIDKey, initID);
  }

  async getNextID() {
    const result = await rclient.getAsync(alarmIDKey);

    if (!result) {
      await this.createAlarmIDKey();
      return initID
    }

    return rclient.incrAsync(alarmIDKey);
  }

  async addToActiveQueue(alarm) {
    let score = parseFloat(alarm.alarmTimestamp);
    let id = alarm.aid;
    await rclient.zaddAsync(alarmActiveKey, score, id);
  }

  async addToPendingQueue(alarm) {
    let score = parseFloat(alarm.alarmTimestamp);
    return await rclient.zaddAsync(alarmPendingKey, 'NX', score, alarm.aid);
  }

  removeFromActiveQueueAsync(alarmID) {
    return rclient.zremAsync(alarmActiveKey, alarmID)
  }

  // chekc if required attributes present
  validateAlarm(alarm) {
    let keys = alarm.requiredKeys();
    for (var i = 0; i < keys.length; i++) {
      let k = keys[i];
      if (!alarm[k]) {
        // typically bug occurs if reaching this code block
        log.error("Invalid payload for " + alarm.type + ", missing " + k, new Error("").stack);
        log.error("Invalid alarm is: " + alarm);
        return false;
      }
    }

    return true;
  }

  createAlarmFromJson(json, callback) {
    callback = callback || function () { }

    callback(null, this.jsonToAlarm(json));
  }

  // dropFields: removed in the same atomic write, since HMSET never removes a field
  async updateAlarm(alarm, dropFields = []) {
    if (!alarm instanceof Alarm.Alarm) alarm = this.jsonToAlarm(alarm)
    if (!alarm) throw new Error('Failed to create Alarm object')

    const alarmKey = alarmPrefix + alarm.aid;
    if (dropFields.length) {
      await rclient.evalAsync(WRITE_ALARM_LUA, 1, alarmKey, dropFields.length, ...dropFields, ..._.flatten(Object.entries(alarm.redisfy())))
    } else {
      await rclient.hmsetAsync(alarmKey, alarm.redisfy())
    }
    pclient.publishAsync("alarm:updateCache", JSON.stringify({aid:alarm.aid}));
    return alarm
  }

  async mspIgnoreAlarm(alarmID, options={}) {
    if (options.origin && options.origin.state == Constants.ST_IGNORE){
      return
    }
    let mspDec = 'ignore';
    if (options.origin && options.origin['p.msp.decision']) {
      mspDec = options.origin['p.msp.decision'] + ',' + mspDec;
    }
    await rclient.hsetAsync(alarmPrefix + alarmID, 'p.msp.decision', mspDec);
    await this.archiveAlarm(alarmID);
    await rclient.zremAsync(alarmPendingKey, alarmID);
  }

  async ignoreAlarm(alarmID, info) {
    log.info("Going to ignore alarm " + alarmID);
    const userInput = info.info;
    const matchAll = info.matchAll;
    const alarm = await this.getAlarm(alarmID)
    if (!alarm) {
      throw new Error(`Invalid alarm id: ${alarmID}`)
    }
    if (matchAll && !await this.isEventAlarm(alarm.aid)) {
      const relatedAlarmIds = await this.loadRelatedAlarms(alarm, userInput);
      for (const aid of relatedAlarmIds) {
        await this.archiveAlarm(aid)
      }
      return relatedAlarmIds
    } else {
      await this.archiveAlarm(alarm.aid)
      return [alarm.aid]
    }
  }

  async reportBug(alarmID, feedback) {
    log.info("Going to report feedback on alarm", alarmID, feedback);

    //      await this.ignoreAlarm(alarmID) // TODO: report issue to cloud
  }

  // Emmit Alarm:NewAlarm event, effectively create application notifications
  async notifAlarm(alarmID) {
    let alarm = await this.getAlarm(alarmID);
    if (!alarm) {
      log.error(`Invalid Alarm (id: ${alarmID})`)
      return;
    }

    // publish to others
    sem.sendEventToAll({
      type: "Alarm:NewAlarm",
      message: "A new alarm is generated",
      alarmID: alarm.aid
    });
  }

  // exclude extended info from basic info, these two info will be stored separately

  parseRawAlarm(alarm) {
    const alarmCopy = JSON.parse(JSON.stringify(alarm));
    const keys = Object.keys(alarmCopy);
    const extendedInfo = {};

    keys.forEach((key) => {
      if (key.startsWith("e.") || key.startsWith("r.")) {
        extendedInfo[key] = alarmCopy[key];
        delete alarmCopy[key];
      }
    });

    return { basic: alarmCopy, extended: extendedInfo };
  }

  // eventOnly: whether the alarm gets the event TTL, decided from the alarm itself by default
  async saveAlarm(alarm, eventOnly, keepExpiry) {
    if (!(alarm instanceof Alarm.Alarm)) alarm = this.jsonToAlarm(alarm)
    if (!alarm) return
    if (eventOnly === undefined) eventOnly = alarm.isEventOnly()
    // covnert to string to make it consistent
    if (!alarm.aid) alarm.aid = await this.getNextID() + ""

    const alarmKey = alarmPrefix + alarm.aid;

    for (const alarmKey in alarm) {
      const value = alarm[alarmKey];
      if (value === null || value === undefined) {
        delete alarm[alarmKey];
        continue;
      }

      // basic key or extended key
      if (alarmKey.startsWith("p.") || alarmKey.startsWith("e.")) {
        if (value && value.constructor && ["Object", "Array"].includes(value.constructor.name)) {
          // for hash or array, need to convert it to JSON string first
          alarm[alarmKey] = JSON.stringify(value);
        }
      }
    }

    const redisfied = alarm.redisfy()

    const { basic, extended } = this.parseRawAlarm(redisfied);

    await rclient.hmsetAsync(alarmKey, basic)

    let expiring = (eventOnly ? this.getEventExpires() : (fConfig.sensors.OldDataCleanSensor.alarm.expires || 24 * 60 * 60 * ALARM_WINDOW_DAYS)) + ALARM_EXPIRE_SLACK;  // a month, 14 days for an event
    if (!keepExpiry)
      await rclient.expireatAsync(alarmKey, parseInt((+new Date) / 1000) + expiring);

    // add extended info, extended info are optional
    (async () => {
      const extendedAlarmKey = `${alarmDetailPrefix}${alarm.aid}`;
      // if there is any extended info
      if (Object.keys(extended).length !== 0 && extended.constructor === Object) {
        await rclient.hmsetAsync(extendedAlarmKey, extended);
        if (!keepExpiry)
          await rclient.expireatAsync(extendedAlarmKey, parseInt((+new Date) / 1000) + expiring);
      }

    })().catch((err) => {
      log.error(`Failed to store extended data for alarm ${alarm.aid}, err: ${err}`);
    })

    // save pending
    if (this.isAlarmSyncMspEnabled() && alarm.state == Constants.ST_PENDING) {
      const queued = await this.addToPendingQueue(alarm);
      if (queued == 1) {
        pclient.publishAsync("alarm:pending", JSON.stringify({aid: alarm.aid}));
      }
    }
    pclient.publishAsync("alarm:updateCache", JSON.stringify({aid:alarm.aid}));
    return alarm.aid;
  }

  async removeAlarmAsync(alarmID) {
    await rclient.zremAsync(alarmPendingKey, alarmID);
    await rclient.zremAsync(alarmArchiveKey, alarmID);
    await rclient.zremAsync(eventAlarmActiveKey, alarmID);
    await this.removeFromActiveQueueAsync(alarmID);
    await this.deleteExtendedAlarm(alarmID);
    await rclient.unlinkAsync(alarmPrefix + alarmID);
    pclient.publishAsync("alarm:removeCache", JSON.stringify({aid:alarmID}));
  }

  // macs: a mac or guid, or an array of them
  async deleteMacRelatedAlarms(macs) {
    const macSet = new Set([].concat(macs).map(mac => mac.toUpperCase()))
    let alarms = await this.loadRecentAlarmsAsync(60 * 60 * 24 * 7, [alarmPendingKey, alarmActiveKey, eventAlarmActiveKey]);
    let related = alarms
      .filter(alarm => _.isString(alarm['p.device.mac']) &&
        macSet.has(alarm['p.device.mac'].toUpperCase()))
      .map(alarm => alarm.aid);

    if (related.length) {
      await rclient.zremAsync(alarmActiveKey, related);
      await rclient.zremAsync(eventAlarmActiveKey, related);
      await rclient.unlinkAsync(related.map(id => alarmDetailPrefix + id));
      await rclient.unlinkAsync(related.map(id => alarmPrefix + id));
      pclient.publishAsync("alarm:removeCache", JSON.stringify({aids:related}));
    }
  }

  async dedup(alarm, profile) {
    // expirationTime managed within Alarm sub classes
    let duration = profile && profile.cooldown || alarm.getExpirationTime() || 15 * 60; // 15 minutes
    log.debug('dedup', duration, profile)

    // counted from the alarm's creation, its job may have waited in the queue for longer than the cooldown
    const existingAlarms = await this.loadRecentAlarmsAsync(duration, [alarmPendingKey, alarmActiveKey, eventAlarmActiveKey], alarm.alarmTimestamp)

    let dups = existingAlarms
      .filter((a) => a != null && alarm.isDup(a));

    if (dups.length > 0) {
      const latest = dups[0].timestamp;
      const dupAlarmID = dups[0].aid;
      let cooldown = duration - (Date.now() / 1000 - latest);

      log.info(util.format(
        ':dedup: Latest alarm %s happened at %s, cooldown: %s / %s',
        dupAlarmID,
        new Date(latest * 1000).toLocaleString(),
        moment.duration(cooldown * 1000).humanize(), moment.duration(duration * 1000).humanize()
      ));

      return true
    } else {
      return false
    }
  }

  async hasRelatedAppTimeUsage(alarm) {
    const CHECK_TYPES = ["ALARM_VIDEO", "ALARM_GAME"];
    if (!CHECK_TYPES.includes(alarm.type)) {
      return true;
    }
    const appId = alarm['p.dest.app.id'];
    if (!appId) {
      return true;
    }
    const endTimestamp = alarm.alarmTimestamp || Date.now()/1000;
    const startTimestamp = endTimestamp - 300; // check timeusage in last 300 seconds 

    const queryOptions = {
      deviceId: alarm['p.device.id'],
      apps: [appId],
      startTime: startTimestamp,
      endTime: endTimestamp,
      granularity: "hour",
      uidIsDevice: true,
      includeSlots: false,
      includeIntervals: false
    };

    try {
      const stats = await TimeUsageTool.getAppTimeUsageStats(
        queryOptions.deviceId,
        null,
        queryOptions.apps,
        queryOptions.startTime,
        queryOptions.endTime,
        queryOptions.granularity,
        queryOptions.uidIsDevice,
        queryOptions.includeSlots,
        queryOptions.includeIntervals
      );

      const totalMins = _.get(stats, ["appTimeUsage", appId, "totalMins"], 0);
      if (!totalMins) {
        log.info("Alarm has no related app time usage", alarm.type, alarm["p.device.mac"], appId, alarm["p.dest.name"]);
      }
      return totalMins > 0;
    } catch (err) {
      log.error("hasRelatedAppTimeUsage error:", err);
      return false;
    }
  }

  // resolves to whether the job was saved, a failure is logged and not thrown.
  // With wait, which works only in FireMon and FireApi, it resolves to the result of the job instead:
  // the alarm ID as a number when the checks let the alarm through (0 when the cloud then ignored
  // it), the error code when it was refused, and false or nothing when the job was not saved, was
  // dropped, or gave no result within twice the job timeout
  async enqueueAlarm(alarm, retry = true, profile, wait = false) {
    if (this.queue) {
      const job = this.queue.createJob({
        alarm,
        profile,
        action: "create"
      })
      try {
        // bounds the queue while FireMain is down or behind
        const maxWaiting = _.get(fc.getConfig(), 'alarms.queue.maxWaiting', 1000);
        const { waiting } = await this.queue.checkHealth();
        if (waiting >= maxWaiting) {
          if (!this.queueFull) log.warn(`Alarm queue has ${waiting} waiting jobs, drop new alarms until it goes below ${maxWaiting}`);
          this.queueFull = true;
          return false;
        }
        this.queueFull = false;
        const jobTimeout = _.get(fc.getConfig(), 'alarms.queue.jobTimeout', 60) * 1000;
        job.timeout(jobTimeout);
        if (!wait) {
          await job.save();
          return true;
        }
        // the ID is set here, not by redis at save, so the waiter exists before FireMain can finish the job
        const id = require('uuid').v4();
        const jobResult = new Promise(resolve => {
          const timer = setTimeout(() => {
            log.warn(`No result of alarm job ${id} in ${jobTimeout * 2 / 1000}s`);
            this.jobWaiters.get(id)(false);
          }, jobTimeout * 2);
          this.jobWaiters.set(id, result => {
            clearTimeout(timer);
            this.jobWaiters.delete(id);
            resolve(result);
          });
        });
        await job.setId(id).save().catch(err => {
          if (this.jobWaiters.has(id)) this.jobWaiters.get(id)(false);
          throw err;
        });
        return await jobResult;
      } catch (err) {
        log.error("Failed to create alarm job", err.message);
      }
    }
    return false;
  }

  applyConfig(alarm, excludes=[]) {
    excludes.push('timeout');
    const cfg = fc.getConfig().alarms;
    const defaultCfg = fc.getDefaultConfig().alarms;
    const alarmConfig = {};
    if (defaultCfg && defaultCfg.apply) {
      Object.assign(alarmConfig, defaultCfg.apply);
    }
    if (cfg && cfg.apply) {
      Object.assign(alarmConfig, cfg.apply);
    }
    log.debug("alarm config apply", alarmConfig, alarm.type);
    const alias = Alarm.alarmType2alias(alarm.type);
    if (alarmConfig.hasOwnProperty(alias)) {
      alarm.apply(_.omit(alarmConfig[alias], excludes));
    } else if (alarmConfig.default){ // default
      alarm.apply(_.omit(alarmConfig.default, excludes));
    }
  }

  // a lite update alarm version, return modified attrs with origin value
  async _applyAlarm(alarm) {
    if (!alarm || !alarm.aid) {
      log.warn('alarm must have aid to apply changes', alarm);
      return;
    }
    const alarmKey = alarmPrefix + alarm.aid;
    const orig_alarm = await rclient.hgetallAsync(alarmKey);
    if (!orig_alarm) {
      log.warn('cannot apply alarm change, alarm not found', alarm.aid);
      return;
    }
    log.debug('apply alarm attrs', alarm, 'to', orig_alarm);
    // box-owned, an update keeps the stored pseudonym
    delete alarm['p.device.hmid'];
    let attrs = {state: orig_alarm.state}; // origin attrs
    if (orig_alarm.hasOwnProperty('p.msp.decision')) {
      attrs['p.msp.decision'] = orig_alarm['p.msp.decision'];
    }

    // only allow reapply state: ignore -> ready or active -> ignore
    let redecision = (orig_alarm.state == Constants.ST_ACTIVATED && alarm.state == Constants.ST_IGNORE) || ( orig_alarm.state == Constants.ST_IGNORE && alarm.state == Constants.ST_READY);
    for (const k in alarm) {
      if (alarm[k] != orig_alarm[k]) {
        attrs[k] = orig_alarm[k];
      }
      if (k == "state" && alarm[k] != Constants.ST_READY && alarm[k] != Constants.ST_IGNORE) {
        log.warn('apply alarm invalid state, skip change state', alarm);
        delete alarm[k];
        continue;
      }
      if (k == "state" && alarm[k] != orig_alarm.state && (orig_alarm.state == Constants.ST_ACTIVATED || orig_alarm.state == Constants.ST_IGNORE) && !redecision) {
        log.warn('alarm already activated or ignored, skip change state', alarm);
        delete alarm[k];
        continue
      }
    }

    try {
      alarm['applyTimestamp'] = Date.now()/1000;
      alarm['type'] = orig_alarm.type;
      // a partial update, so the stored alarm decides the TTL
      await this.saveAlarm(alarm, this.jsonToAlarm(orig_alarm).isEventOnly(), true);
    } catch (err) {
      log.warn('fail to save alarm changes', alarm, err.message);
    }
    return attrs;
  }

  async _onState(alarm, options={}) {
    switch (alarm.state) {
      case Constants.ST_READY: {
        if (options.origin['p.msp.decision']) {
          options['p.msp.decision'] = options.origin['p.msp.decision'] + ',active';
        } else {
          options['p.msp.decision'] = 'active';
        }
        await this.activateAlarm(alarm, options);
        break;
      }
      case Constants.ST_IGNORE: {
        await this.mspIgnoreAlarm(alarm.aid, options)
        break;
      }
      default: {
        log.info('skip handle state change of alarm', alarm, options);
      }
    }
  }

  async onAlarmSyncEvent(alarm, attrs, options = {}) {
    if (!attrs) {
      return
    }
    for (const attr in attrs) {
      switch (attr) {
        case 'state': {
          const opt = Object.assign({}, options, {origin:attrs});
          await this._onState(alarm, opt);
          break;
        }
      }
    }
  }

  async mspSyncAlarm(cmd, alarms) {
    switch (cmd) {
      case 'apply': {
        if (_.isArray(alarms)){
          for (const alarm of alarms) {
            // update alarm simple attrs, too heavy to use updateAlarm
            const attrs = await this._applyAlarm(alarm);
            await this.onAlarmSyncEvent(alarm, attrs);
          }
        }
        break;
      }
      default:
        log.warn('cannot handle msp sync alarm command', cmd, alarms);
    }
  }

  async checkAndSave(alarm, callback) {
    callback = callback || function () { };

    try {
      let res = await this.checkAndSaveAsync(alarm);
      callback(null, res);
    }
    catch (err) {
      callback(err, null);
    }
  }

  async checkAndSaveAsync(alarm, profile) {
    // the pseudonym is generated after arbitration from this box's key; a caller's copy, under either name,
    // and a job queued before an upgrade must not reach the cloud with the MAC
    delete alarm['p.device.hmid'];
    delete alarm.hmid;
    const il = require('../intel/IntelLoader.js');

    alarm = await il.enrichAlarm(alarm);

    let verifyResult = this.validateAlarm(alarm);
    if (!verifyResult) {
      throw new Error("invalid alarm, failed to pass verification");
    }

    log.verbose("Checking if similar alarms are generated recently");
    const hasDup = await this.dedup(alarm, profile);

    if (hasDup) {
      log.info("Skipped dup alarm", alarm.type, "dest:", alarm["p.dest.name"], alarm["p.dest.ip"],
        "src:", alarm["p.device.name"], alarm["p.device.ip"]);
      let err = new Error("duplicated with existing alarms");
      err.code = 'ERR_DUP_ALARM';
      throw err;
    }

    const matches = await exceptionManager.match(alarm);

    if (exceptionManager.isFirewallaCloud(alarm) || matches && matches.length) {
      matches.forEach((e) => {
        exceptionManager.updateMatchCount(e.eid); // async incr the match count for each matched exception
      });
      const err3 = new Error("alarm is covered by exceptions");
      err3.code = 'ERR_COVERED_BY_EXCEPTION';
      throw err3;
    }

    log.verbose("Checking if alarm has related app time usage");
    const hasRelatedAppTimeUsage = await this.hasRelatedAppTimeUsage(alarm);
    if (!hasRelatedAppTimeUsage) {
      const err4 = new Error("alarm has no related app time usage");
      err4.code = 'ERR_NO_RELATED_APP_TIME_USAGE';
      throw err4;
    }

    const devicePolicy = _.get(await alarm.getDevice(), 'policy', {})
    const NetworkProfileManager = require('../net2/NetworkProfileManager.js');
    const networkPolicy = _.get(alarm['p.intf.id'] && NetworkProfileManager.getNetworkProfile(alarm['p.intf.id']), 'policy', {})
    const HostManager = require('../net2/HostManager.js');
    const systemPolicy = new HostManager().policy || {}

    // don't do policy match for emergency access and customized alarm
    // emergency access on the device, its network or the whole box bypasses rule enforcement, so a rule must not mute the alarm;
    // each test mirrors the acl() of that level: Host/Identity/NetworkProfile enforce only on true, HostManager bypasses on == false
    if ((!devicePolicy.hasOwnProperty('acl') || devicePolicy.acl === true)
      && (!networkPolicy.hasOwnProperty('acl') || networkPolicy.acl === true)
      && systemPolicy.acl != false
      && alarm.type !== "ALARM_CUSTOMIZED"
    ) {
      // an IDS alarm carrying the rule of its own block would be covered by that very rule; the user's own rules still count
      let ownRule = null;
      if (alarm["p.ips.action"] === "blocked" && alarm.result_policy)
        ownRule = alarm.result_policy;
      const policyMatch = await pm2.match(alarm, ownRule)

      if (policyMatch) {
        // already matched some policy

        const err2 = new Error("alarm is covered by policies");
        err2.code = 'ERR_BLOCKED_BY_POLICY_ALREADY';
        throw err2;
      }
    }

    const trustMatch = await tm.matchAlarm(alarm);
    if (trustMatch) {
      const trustErr = new Error("alarm is covered by trust");
      trustErr.code = 'ERR_BLOCKED_BY_TRUST_ALREADY';
      throw trustErr;
    }

    const arbitrationResult = alarm.needCloudArbitration() ? await bone.arbitration(alarm) : alarm;

    if (!arbitrationResult) {
      throw new Error("invalid alarm, failed to pass cloud verification");
    }

    alarm = this.jsonToAlarm(arbitrationResult);

    if (!alarm) {
      throw new Error("invalid alarm json from cloud");
    }

    if (alarm["p.cloud.decision"] && alarm["p.cloud.decision"] === 'ignore') {
      log.info(`Alarm is ignored by cloud: ${alarm}`);
      return 0;
    } else {
      if (alarm["p.cloud.decision"] && alarm["p.cloud.decision"] === 'block') {
        log.info(`Decision from cloud is auto-block`, alarm.type, alarm["p.device.ip"], alarm["p.dest.ip"]);
      }
    }

    // HACK, update rdns if missing, sometimes intel contains ip => domain, but rdns entry is missing
    const destName = alarm["p.dest.name"]
    const destIP = alarm["p.dest.ip"]
    if (destName && destIP && destName !== destIP) {
      dnsTool.addReverseDns(destName, [destIP])
    }

    // added after arbitration, which posts the alarm with its clear MAC to the cloud
    await this.addDeviceHmid(alarm);
    const alarmID = await this.saveAlarm(alarm)
    await this.activateAlarm(alarm, {origin:{state: Constants.ST_INIT}});

    // invoke post alarm generated hook logic
    if (alarm.onGenerated instanceof Function) {
      alarm.onGenerated().catch((err) => {
        log.error(`Failed to invoke onGenerated hook on alarm ${alarmID}`);
      })
    }
    return alarmID
  }

  async _activateAlarm(alarm, unarchive = false, key = alarmActiveKey) {
    let score = parseFloat(alarm.alarmTimestamp) || new Date() / 1000;
    if (unarchive) {
      await rclient.zremAsync(alarmArchiveKey, alarm.aid);
    }
    return await rclient.multi()
      .zrem(alarmPendingKey, alarm.aid)
      .zadd(key, 'NX', score, alarm.aid)
      .execAsync();
  }

  async activateAlarm(alarm, options={}) {
    log.info('activate alarm', alarm, options);
    let unarchive = false;

    if (this.isAlarmSyncMspEnabled()) {
      if ((alarm.state && alarm.state == Constants.ST_ACTIVATED) || (options.origin && options.origin.state == Constants.ST_ACTIVATED)) {
        log.warn(`alarm ${alarm.aid} already activated`)
        return;
      }
      // check state
      if (alarm.state && alarm.state == Constants.ST_PENDING) {
        log.debug(`alarm ${alarm.aid} still pending`)
        return;
      }
      if (alarm.state && alarm.state == Constants.ST_READY && options.origin && options.origin.state == Constants.ST_IGNORE) {
        unarchive = true
      }
    }

    alarm.state = Constants.ST_ACTIVATED;
    const alarmKey = alarmPrefix + alarm.aid;
    let updateAttrs = ['state', Constants.ST_ACTIVATED];
    if (options['p.msp.decision']) {
      updateAttrs.push('p.msp.decision', options['p.msp.decision']);
    }
    await rclient.hmsetAsync(alarmKey, updateAttrs);

    const orig_alarm = await rclient.hgetallAsync(alarmKey);
    alarm = Object.assign({}, orig_alarm, alarm);
    const alarmObj = this.jsonToAlarm(alarm);
    const eventOnly = alarmObj.isEventOnly();
    const result  = await this._activateAlarm(alarm, unarchive, eventOnly ? eventAlarmActiveKey : alarmActiveKey);
    pclient.publishAsync("alarm:updateCache", JSON.stringify({aid:alarm.aid}));
    // result[1] is the reply of `zadd NX`, 1 only when the alarm actually entered the active or event queue.
    const activated = result && result[1] == 1;
    const mspDecided = _.get(options, 'origin.state') == Constants.ST_PENDING && options['p.msp.decision'] != 'timeout';
    if (activated && !mspDecided) {
      pclient.publishAsync("alarm:activated", JSON.stringify({aid: alarm.aid}));
    }
    // keyed on the transition, not alarm:activated, so MSP-decided and pending-timeout activations log it too
    if (activated) {
      this._addActionEvent(alarm).catch((err) => {
        log.error(`Failed to add action event for alarm ${alarm.aid}`, err);
      });
    }

    // check alarm state change results
    if (this.isAlarmSyncMspEnabled() && result.length >= 2) {
      if (result[0] != 1 && !(options.origin && options.origin.state == Constants.ST_INIT)) {
        log.warn('error remove alarm from pending queue', alarm.aid, result[0]);
      }
      if (result[1] != 1) {
        log.warn('error add alarm to active queue', alarm.aid, result[1]);
      }
    }
    // record security alarm count on hostInfo
    if (!eventOnly && alarm['p.device.mac'] && Alarm.isSecurityAlarm(alarm.type)) {
      const mac = alarm['p.device.mac'].toUpperCase();
      try {
        await hostTool.incrFieldInMAC(mac, 'security_alarm', 1);
      } catch (err) {
        log.warn(`Failed to count security alarm ${alarm['p.device.mac']}`, err);
      }
    }

    try {
      log.verbose("AlarmManager:Check:AutoBlock", alarm.aid);
      const ret = await this.shouldAutoBlock(alarm);
      if (fConfig && fConfig.policy &&
        fConfig.policy.autoBlock &&
        fc.isFeatureOn("cyber_security.autoBlock") && ret
      ) {

        // auto block if num is greater than the threshold
        await this.blockFromAlarmAsync(alarm.aid, {
          method: "auto",
          info: {
            category: alarm["p.dest.category"] || "",
            method: "auto"
          }
        })

        // if = intel feedback
        if (alarm['p.dest.ip']) {
          alarm["if.target"] = alarm['p.dest.ip'];
          alarm["if.type"] = "ip";
          bone.submitIntelFeedback("autoblock", alarm);
        }
      }

    } catch (err) {
      log.error('Failed on alarm autoblock', err)
    } finally {
      if (alarmObj.shouldNotify())
        this.notifAlarm(alarm.aid);
    }
  }

  async _addActionEvent(alarm) {
    const a = this.jsonToAlarm(alarm);
    if (!a || !a.shouldGenerateEvent())
      return;
    const event = a.toActionEvent();
    // one event per alarm, an MSP re-decision re-activates the same aid
    if (await rclient.hsetnxAsync(alarmPrefix + alarm.aid, 'eventLogged', 1) != 1)
      return;
    await era.addActionEvent(event.action_type, event.action_value, event.labels, Math.round(parseFloat(alarm.alarmTimestamp) * 1000));
  }

  _genAlarm(a = {}) {
    const alarmType = Alarm.alias2alarmType(a.type);
    let proto = Alarm.mapping[alarmType];
    if (!proto) {
      return null
    }
    let alarm;
    let ts = a.timestamp || Date.now()/1000;
    // Outbound constructors
    if (proto instanceof Alarm.OutboundAlarm) {
      alarm = new proto.constructor(ts, a.device, a['p.dest.id'], _.omit(a, ['type', 'device', 'p.dest.id']));
    } else {
      switch (proto.constructor.name) {
        case 'VulnerabilityAlarm':{
          alarm = new proto.constructor(ts, a.device, a['p.vid'], _.omit(a, ['type', 'device', 'p.vid']));
          break;
        }
        case 'BroNoticeAlarm': {
          alarm = new proto.constructor(ts, a.device, a['p.noticeType'], a['p.message'], _.omit(a, ['type', 'device', 'p.noticeType', 'p.message']));
          break;
        }
        case 'IntelAlarm': {
          alarm = new proto.constructor(ts, a.device, a['p.severity'],  _.omit(a, ['type', 'device', 'p.severity']));
          break;
        }
        default: {
          alarm = new proto.constructor(ts, a.device, _.omit(a, ['type', 'device']));
          break;
        }
      }
    }
    if (alarm["p.msp.ready"]) {
      alarm.state = Constants.ST_READY;
      alarm["p.msp.decision"] = "create"
    }
    log.debug('alarm generated', alarm);
    return alarm;
  }

  async shouldAutoBlock(alarm) {
    if (!fConfig || !fConfig.policy ||
      !fConfig.policy.autoBlock ||
      !fc.isFeatureOn("cyber_security.autoBlock"))
      return false;

    const ip = alarm["p.dest.ip"];
    let ret;
    if (ip) ret = await intelTool.unblockExists(ip);
    if (ret) return false;
    
    const domain = alarm["p.dest.name"];
    ret = domain && await intelTool.unblockExists(domain);
    if (ret) return false;

    if (alarm && alarm.type === 'ALARM_NEW_DEVICE' &&
      fc.isFeatureOn("new_device_block")) {
      return true;
    }

    if (alarm["p.cloud.decision"] === "block" ||
      alarm["p.action.block"] === "true" || alarm["p.action.block"] === true) {
      return true
    }

    return false;
  }

  jsonToAlarm(json) {
    if (!json)
      return null;

    let proto = Alarm.mapping[json.type];
    if (proto) {
      let obj = Object.assign(Object.create(proto), json);
      obj.message = obj.localizedMessage(); // append locaized message info
      if (obj["p.flow"]) {
        delete obj["p.flow"];
      }

      for (const key of Object.keys(obj)) {
        if (obj.isRawStringKey(key)) continue;
        const value = obj[key];
        // try to convert string of JSON object/array to JSON format
        if (_.isString(value) && (validator.isJSON(value) || value === "undefined")) {
          try {
            if (value === "undefined")
              delete obj[key];
            else
              obj[key] = JSON.parse(value);
          } catch (err) { log.warn("fail to convert to alarm, key", key, err.message) }
        } else if (_.isString(value) && Alarm.numberKeys.has(key)) {
          obj[key] = Number(value);
        }
      }
      return obj;
    } else {
      log.error(`Unsupported alarm type ${json.type} alarm ${json.aid}`);
      return null;
    }
  }

  async getAlarm(alarmID) {
    const results = await this.idsToAlarmsAsync([alarmID])
    if (results == null || results.length === 0) {
      throw new Error("alarm not exists");
    }

    return results[0];
  }

  async getValidAlarm(alarmID) {
    const alarm = await this.getAlarm(alarmID)

    if (!alarm) {
      log.error("Invalid alarm ID:", alarmID);
      throw new Error("Invalid alarm ID: " + alarmID);
    }

    return alarm
  }

  // cleanStale false reads only, for a caller that must not change alarm state
  async idsToAlarmsAsync(ids, withDetails = false, cleanStale = true) {
    if (!Array.isArray(ids)) throw new Error('Non-array ID input')

    const multi = rclient.multi();

    ids.forEach((aid) => {
      multi.hgetall(alarmPrefix + aid);
    });

    if (withDetails) {
      ids.forEach(aid => {
        multi.hgetall(alarmDetailPrefix + aid);
      });
    }

    const results = await multi.execAsync()

    if (cleanStale) await this.removeStaleResults(results.slice(0, ids.length))

    if (withDetails) {
      for (let i = 0; i < ids.length; i++) {
        if (!results[ids.length + i]) continue;
        Object.keys(results[ids.length + i])
          .filter(key => key.startsWith('r.'))
          .forEach(key => delete results[ids.length + i][key])
        Object.assign(results[i], results[ids.length + i])
      }
    }

    // don't filter result and keep the original id to alarm mapping
    return results.slice(0, ids.length).map(r => this.jsonToAlarm(r))
  }

  // Runs on the raw hashes, before jsonToAlarm builds the message from the result fields. Fails open:
  // when the check fails the alarms stay as stored and the next read tries again.
  async removeStaleResults(hashes) {
    try {
      const probes = [];
      for (const ref of Object.keys(RESULT_REFS)) {
        const byId = _.groupBy(hashes.filter(h => h && resultRefOf(h) === ref && h[ref]), ref);
        for (const id of Object.keys(byId)) probes.push({ ref, id, alarms: byId[id] });
      }
      if (probes.length === 0) return;

      const replies = await rclient.pipelineAndLog(probes.map(({ ref, id }) =>
        ['hexists', RESULT_REFS[ref].key(id), RESULT_REFS[ref].idField]));

      // an Error reply is not 0
      const stale = probes.filter((p, i) => replies[i] === 0);
      for (const ref of Object.keys(RESULT_REFS)) {
        const alarms = _.flatMap(stale.filter(p => p.ref === ref), 'alarms');
        if (alarms.length === 0) continue;

        for (const a of alarms) log.verbose(`Alarm ${a.aid} points to ${ref} ${a[ref]}, which no longer exists`);
        await this.clearAlarmResults(alarms, ref);
        log.info(`Cleared the result of ${alarms.length} alarm(s) whose ${ref} no longer exists`);
      }
    } catch (err) {
      log.error('Failed to remove stale alarm results', err);
    }
  }

  idsToAlarms(ids, callback = function () { }) {
    return util.callbackify(this.idsToAlarmsAsync).bind(this)(ids, callback)
  }

  // This function will only return when there is new alarm data or timeout
  async fetchNewAlarms(sinceTS, { timeout }) {
    const alarms = await this.loadAlarmsByTimestamp(sinceTS);
    timeout = timeout || 60;

    if (alarms.length > 0) {
      return alarms;
    }

    // wait for new alarm coming or timeout
    const result = await Promise.race([
      delay(timeout * 1000),
      this.newAlarmEvent()
    ]);

    if (result) {
      return [result];
    } else {
      return [];
    }
  }

  async newAlarmEvent() {
    return new Promise((resolve, reject) => {
      sem.once("Alarm:NewAlarm", (event) => {
        this.getAlarm(event.alarmID).then(resolve, reject);
      });
    });
  }

  async loadAlarmsByTimestamp(sinceTS) {
    sinceTS = sinceTS || 0;

    // zrevrangebyscore alarm_active 1544164497 0 withscores limit 0 10
    // use ( to exclude sinceTS itself
    const alarmIDs = await rclient.zrevrangebyscoreAsync(alarmActiveKey, new Date() / 1000, `(${sinceTS}`);

    let alarms = await this.idsToAlarmsAsync(alarmIDs);

    alarms = alarms.filter((a) => a != null);

    return alarms;
  }

  // windowEnd: the time duration counts back from, now by default
  async loadRecentAlarmsAsync(duration, keys = [alarmPendingKey, alarmActiveKey], windowEnd) {
    duration = duration || 10 * 60;

    let scoreMax = new Date() / 1000 + 1;
    let scoreMin;
    if (duration == "-inf") {
      scoreMin = "-inf";
    } else {
      scoreMin = (windowEnd || scoreMax) - duration;
    }

    let recentResults = [];

    for (const key of keys) {
      try {
        const alarmIDs = await rclient.zrevrangebyscoreAsync(key, scoreMax, scoreMin);
        const results = await this.idsToAlarmsAsync(alarmIDs);
        if (results) {
          recentResults = recentResults.concat(results.filter((a) => a != null));
        }
      } catch (err) {
        log.warn(`cannot get alarms from ${key}`, err.message);
      }
    }
    return recentResults;
  }

  async loadPendingAlarms(options) {
    const offset = options && options.offset || 0 // default starts from 0
    const limit = options && options.limit || 50 // default load 50 alarms
    // default to the begin of the last 30 days in calendar date, same as MSP
    const beginTs = options && !_.isNil(options.beginTs) && !isNaN(options.beginTs)
      ? Number(options.beginTs) : this.getAlarmWindowBeginTs()
    let alarmIDs = await rclient.zrevrangebyscoreAsync(alarmPendingKey,
        "+inf", beginTs, "limit", offset, limit);
    let alarms = await this.idsToAlarmsAsync(alarmIDs);
    return alarms.filter((a) => a != null)
  }

  async loadArchivedAlarms(options) {
    options = options || {}

    const offset = options.offset || 0 // default starts from 0
    const limit = options.limit || 50 // default load 50 alarms
    // default to the begin of the last 30 days in calendar date, same as MSP
    const beginTs = !_.isNil(options.beginTs) && !isNaN(options.beginTs)
      ? Number(options.beginTs) : this.getAlarmWindowBeginTs()

    let alarmIDs = await rclient.
      zrevrangebyscoreAsync(alarmArchiveKey,
        "+inf",
        beginTs,
        "limit",
        offset,
        limit);

    let alarms = await this.idsToAlarmsAsync(alarmIDs);

    alarms = alarms.filter((a) => a != null)

    return alarms
  }

  // membership rather than the class decides, so an alarm activated before it became event-only still archives
  async isEventAlarm(alarmID) {
    return await rclient.zscoreAsync(eventAlarmActiveKey, alarmID) !== null;
  }

  // an event stays in its own zset, results set on it included
  async archiveAlarm(alarmID) {
    if (await this.isEventAlarm(alarmID)) return;
    const result = await rclient.multi()
      .zrem(alarmActiveKey, alarmID)
      .zadd(alarmArchiveKey, 'nx', new Date() / 1000, alarmID)
      .execAsync();
    pclient.publishAsync("alarm:updateCache", JSON.stringify({aid:alarmID}));
    return result;
  }

  async archiveAlarmByExceptionAsync(exceptionID) {
    const exception = await exceptionManager.getException(exceptionID);
    // only archives, which an event never is, so a result there would only keep it from a later block or mute
    const alarms = await this.findSimilarAlarmsByException(exception, undefined, false);
    for (const alarm of alarms) {
      // not a block or an allow, so resultRefOf leaves it alone
      await this.resolveAlarm(alarm, { result: 'archiveByException', ref: 'result_exception', refId: exception.eid });
    }
    return alarms;
  }

  async listExtendedAlarms() {
    const list = await rclient.scanResults(`${alarmDetailPrefix}*`);

    return list.map(l => l.substring(alarmDetailPrefix.length))
  }

  async listBasicAlarms() {
    const list = await rclient.scanResults(`_alarm:*`);

    return list.map(l => l.substring(7))
  }

  async deleteExtendedAlarm(alarmID) {
    await rclient.unlinkAsync(`${alarmDetailPrefix}${alarmID}`);
  }

  numberOfAlarms(callback) {
    callback = callback || function () { }

    rclient.zcount(alarmActiveKey, "-inf", "+inf", (err, result) => {
      if (err) {
        callback(err);
        return;
      }

      // TODO: support more than 20 in the future
      callback(null, result > 20 ? 20 : result);
    });
  }

  // begin timestamp of the last <days> days in calendar date, today included, in box's timezone,
  // i.e. midnight of (today - 29 days) for a 30 days window. same as MSP, which queries alarms
  // of the last 30 days within [today - 29 days 00:00, now]
  // nowTs is the moment the window is evaluated at, defaults to now, pass it in to get a
  // deterministic result
  getAlarmWindowBeginTs(days = ALARM_WINDOW_DAYS, nowTs = Date.now() / 1000) {
    const tz = sysManager.getTimezone();
    const now = tz && moment.tz.zone(tz) ? moment.unix(nowTs).tz(tz) : moment.unix(nowTs);
    // subtract before startOf, in timezones where midnight does not exist on a DST start day,
    // startOf('day') gives the first valid moment of the day instead
    return now.subtract(days - 1, 'days').startOf('day').unix();
  }

  async numberOfArchivedAlarms(beginTs = this.getAlarmWindowBeginTs()) {
    const count = await rclient.zcountAsync(alarmArchiveKey, beginTs, "+inf");
    return count;
  }

  async getActiveAlarmCount(beginTs = this.getAlarmWindowBeginTs()) {
    return rclient.zcountAsync(alarmActiveKey, beginTs, '+inf');
  }

  getEventExpires() {
    return fConfig.sensors.OldDataCleanSensor.alarm.eventExpires || 24 * 60 * 60 * EVENT_WINDOW_DAYS;
  }

  // the calendar days an event is kept, same as its TTL
  getEventAlarmWindowBeginTs() {
    return this.getAlarmWindowBeginTs(Math.round(this.getEventExpires() / 86400));
  }

  async getEventAlarmCount(beginTs = this.getEventAlarmWindowBeginTs()) {
    return rclient.zcountAsync(eventAlarmActiveKey, beginTs, '+inf');
  }

  async getPendingAlarmCount(beginTs = this.getAlarmWindowBeginTs()) {
    return await rclient.zcountAsync(alarmPendingKey, beginTs, '+inf');
  }

  async loadAlarmIDs() {
    const activeAlarmIDs = await rclient.zrangeAsync(alarmActiveKey, 0, -1);
    const archivedAlarmIDs = await rclient.zrangeAsync(alarmArchiveKey, 0, -1);
    const pendingAlarmIDs = await rclient.zrangeAsync(alarmPendingKey, 0, -1);
    return {
      activeAlarmIDs, archivedAlarmIDs, pendingAlarmIDs
    }
  }

  // ** lagacy prototype loadActiveAlarms(count, callback)
  //
  // options:
  //  count: number of alarms returned, default 50
  //  ts: timestamp used to query alarms, default to now
  //  ts2: the other end of the query window, i.e. the begin timestamp of the query, or the end
  //       timestamp if asc is true. default to the begin of the last 30 days in calendar date
  //       (+inf if asc is true)
  //  asc: return results in ascending order, default to false
  loadActiveAlarms(options, callback) {
    if (_.isFunction(options)) {
      callback = options;
    }
    callback = callback || function () { }

    this.loadActiveAlarmsAsync(options)
      .then(res => callback(null, res))
      .catch(err => {
        log.error("Failed to load active alarms: " + err);
        callback(err)
      })
  }

  _filterQueryType(alarm, type) {
    switch (type) {
      case 'active':
        return alarm.state == type && alarm.archived != 1;
      case 'pending':
      case 'ignore':
        return alarm.state == type;
      default:
        return alarm.state == 'active' && alarm.archived == 1;
    }
  }

  _queryCachedAlarmIds(count, ts, asc, type, filters, ts2) {
    let ids = [];
    if (filters && filters.types && _.isArray(filters.types)) {
      for (const atype of filters.types) {
        if (!this.indexCache.has(atype)) continue;
        const entries = Object.values(this.indexCache.get(atype));
        if (entries.length == 0) continue;
        let tmp = entries.filter(i => this._filterQueryType(i, type)).filter(i=>{if (asc) return i.ts > ts && i.ts <= ts2; return i.ts < ts && i.ts >= ts2});
        if (asc) tmp = tmp.reverse();
        ids = ids.concat(tmp.map( (i) => {return {aid: i.aid, ts: i.ts}}));
      }
    }
    ids.sort( (x,y) => {if (asc) return x.ts - y.ts; return y.ts - x.ts});
    return ids.map(i => i.aid).slice(0, count);
  }

  async loadActiveAlarmsAsync(options = {}) {
    let count, ts, ts2, asc, type, filters, withDetails;

    if (_.isNumber(options)) {
      options = { count: options };
    }

    ({ count = 50, ts = Date.now() / 1000, ts2, asc = false, type = 'active', filters, withDetails = false } = options);

    // ts2 is the other end of the query window, default to the begin of the last 30 days in
    // calendar date (the event window for events), so that alarms returned are consistent
    // with alarm counts in init data
    const windowBeginTs = type == 'event' ? this.getEventAlarmWindowBeginTs() : this.getAlarmWindowBeginTs();
    ts2 = !_.isNil(ts2) && !isNaN(ts2) ? Number(ts2) : (asc ? Infinity : windowBeginTs);
    const scoreBound = _.isFinite(ts2) ? ts2 : (asc ? '+inf' : '-inf');

    let ids;
    // the index cache never holds events
    if (filters && type != 'event' && this.indexCache._disabled != 1 && !await this._fallbackAlarmCache(filters.types)) {
      log.debug("query from cache, cached keys", this.indexCache.keys());
      ids = this._queryCachedAlarmIds(count, ts, asc, type, filters, ts2);
    } else {
      log.debug(`query from redis, cache fallback ${this.indexCache.keys()} disabled ${this.indexCache._disabled}` );
      const key = queryTypeKeys[type] || alarmArchiveKey;
      let query = asc ?
        rclient.zrangebyscoreAsync(key, '(' + ts, scoreBound, 'limit', 0, count) :
        rclient.zrevrangebyscoreAsync(key, '(' + ts, scoreBound, 'limit', 0, count);
      ids = await query;
    }

    let alarms = await this.idsToAlarmsAsync(ids, withDetails)

    return alarms.filter(Boolean)
  }

  async getAlarmDetail(aid) {
    const key = `${alarmDetailPrefix}${aid}`
    const detail = await rclient.hgetallAsync(key);
    if (detail) {
      for (let key in detail) {
        if (key.startsWith("r.")) {
          delete detail[key];
        }
      }
    }

    return detail;
  }

  // parseDomain(alarm) {
  //   if(!alarm["p.dest.name"] ||
  //      alarm["p.dest.name"] === alarm["p.dest.ip"]) {
  //     return null // not support ip only alarm
  //   }

  //   let fullName = alarm["p.dest.name"]

  //   let items = fullName.split(".")



  // }

  // the alarms a rule is compared against: the latest active alarms and events. Resolving one archives
  // a regular alarm, archiveAlarm leaves an event in place
  async loadSimilarCandidates(withEvents = true) {
    const active = await this.loadActiveAlarmsAsync(200);
    if (!withEvents) return active;
    const events = await this.loadActiveAlarmsAsync({ count: 200, type: 'event' });
    return active.concat(events);
  }

  async findSimilarAlarmsByPolicy(policy) {
    let alarms = await this.loadSimilarCandidates();
    return alarms.filter((alarm) => {
      if (alarm.result && alarm.result !== "") {
        return false
      }

      if (policy.match(alarm)) {
        return true
      } else {
        return false
      }
    })
  }

  // sets the result of an alarm and archives it
  async resolveAlarm(alarm, { result, ref, refId, auto = false, archive = true }) {
    // every other pointer goes in the same atomic write: a concurrent resolve may have set one since this
    // alarm was read, and the readers pick one of the pointers, so a leftover would stand next to the wrong result
    const others = Object.keys(RESULT_REFS).filter(r => r !== ref);
    others.forEach(r => delete alarm[r]);

    setAlarmResult(alarm, result, ref, refId, auto);

    await this.updateAlarm(alarm, others);

    if (archive) await this.archiveAlarm(alarm.aid);
  }

  // one alarm at a time, so a failure leaves out that alarm only. Returns the alarms that went through
  async resolveRelatedAlarms(alarms, resolve, by) {
    const resolved = [];
    for (const a of alarms) {
      try {
        await resolve(a);
        resolved.push(a);
      } catch (err) {
        log.error(`Failed to resolve alarm ${a.aid} with ${by}: ${err}`);
      }
    }
    return resolved;
  }

  // the flags of a rule request, from the duplicate status that checkAndSave reports
  ruleSaveFlags(status) {
    return { alreadyExists: status === "duplicated", updated: status === "duplicated_and_updated" };
  }

  // FIXME: make it transactional
  // saves the rule and sets the result of the alarm it came from, which stays active for an auto block.
  // The result is the action of the saved rule unless the caller names one.
  // archive: alarm:block leaves an alarm that is, or was, auto blocked active
  async saveAlarmRule(alarm, p, { result, auto = false, archive = !(auto || alarm.result_method === "auto") } = {}) {
    const { policy, alreadyExists } = await pm2.checkAndSaveAsync(p)

    await this.resolveAlarm(alarm, {
      result: result || policy.action, ref: 'result_policy', refId: policy.pid, auto, archive
    });

    return { policy, alreadyExists }
  }

  async findSimilarAlarmsByException(exception, curAlarmID, withEvents = true) {
    let alarms = await this.loadSimilarCandidates(withEvents);
    return alarms.filter((alarm) => {
      if (alarm.aid === curAlarmID) {
        return false // ignore current alarm id, since it's already blocked
      }

      if (alarm.result && alarm.result !== "") {
        return false
      }

      if (exception.match(alarm)) {
        return true
      } else {
        return false
      }
    })
  }

  blockFromAlarm(alarmID, info, callback) {
    return util.callbackify(this.blockFromAlarmAsync).bind(this)(alarmID, info, callback || function () { })
  }

  // the rule an alarm turns into, from the alarm and the info of the request
  async buildPolicyFromAlarm(alarm, value) {
    const info = value.info;

    let p = {
      alarm_type: alarm.type,
      aid: alarm.aid,
      reason: alarm.type,
    };

    if (alarm["p.blockby"] == 'fastdns') {
      p.blockby = 'fastdns';

      // use dns block for active protect
      p.dnsmasq_only = true;
    }

    if (alarm["p.blockby"] === 'ip_intel') {
      p.blockby = 'ip_intel';
    }

    //BLOCK
    switch (alarm.type) {
      case "ALARM_NEW_DEVICE":
      case "ALARM_DEVICE_OFFLINE":
      case "ALARM_DEVICE_BACK_ONLINE":
      case "ALARM_ABNORMAL_BANDWIDTH_USAGE":
        p.type = "mac";
        p.target = alarm["p.device.mac"];
        break;

      // case "ALARM_BRO_NOTICE":
      //   const {type, target} = require('../extension/bro/BroNotice.js').getBlockTarget(alarm);
      //
      //   if(type && target) {
      //     p.type = type;
      //     p.target = target;
      //   } else {
      //     log.error("Unsupported alarm type for blocking: ", alarm)
      //     throw new Error("Unsupported alarm type for blocking: " + alarm.type)
      //   }
      //   break;

      case "ALARM_UPNP": {
        p.type = "mac"

        let targetMac = alarm["p.device.mac"];

        // policy should be created with mac
        if (!targetMac) {
          let targetIp = alarm["p.device.ip"];

          const result = await dnsManager.resolveLocalHostAsync(targetIp).catch(() => null)
          if (!result) {
            throw new Error("Alarm doesn't have mac and unable to resolve ip:", targetIp);
          }

          targetMac = result.mac;
        }

        p.localPort = alarm["p.upnp.private.port"];
        p.protocol = alarm["p.upnp.protocol"];
        p.target = targetMac;
        p.direction = "inbound";

        p.flowDescription = alarm.message;

        break;
      }

      default:

        if (p.blockby === 'ip_intel') {
          p.type = "ip";
          p.target = alarm["p.dest.ip"];
        } else if (alarm["p.dest.name"] === alarm["p.dest.ip"]) {
          p.type = "ip";
          p.target = alarm["p.dest.ip"];
        } else {
          p.type = "dns";
          p.target = alarm["p.dest.name"];
        }

        if (info) {
          switch (info.type) {
            case "dns":
            case "domain":
              p.type = "dns"
              p.target = info.target
              break
            case "ip":
              p.type = "ip"
              p.target = info.target
              break
            case "category":
              p.type = "category";
              p.target = info.target;
              break;
            case "devicePort":
              p.type = info.type;
              p.target = info.target;
              break;
            case "country":
              p.type = info.type;
              p.target = info.target;
              break;
            case "mac":
            case "internet":
              if (alarm["p.device.mac"]) {
                p.type = info.type;
                p.target = "TAG";
                p.scope = [alarm["p.device.mac"]]; // by default block internet from alarm will be applied to device level, this will be changed if info.tag or info.intf is set
              }
            default:
              break
          }
          const additionalPolicyKeys = ["direction", "action", "localPort", "remotePort", "dnsmasq_only", "protocol"];
          for (const key of additionalPolicyKeys) {
            if (info.hasOwnProperty(key))
              p[key] = info[key];
          }
        }
        break;
    }

    if (!p.type || !p.target) {
      throw new Error("Unsupported Action!")
    }

    p["if.type"] = p.type;
    p["if.target"] = p.target;

    if (value.method) {
      p.method = value.method;
    }

    if (info) {
      if (info.type === 'dns' && info.exactMatch == true) {
        p.domainExactMatch = "1";
      }

      if (info.method) {
        p.method = info.method;
      }

      if (info.device) {
        p.scope = [info.device];
      }

      p.tag = [];
      if (info.intf) {
        p.tag.push(Policy.INTF_PREFIX + info.intf); // or use tag array
        if (p.scope && !info.device)
          delete p.scope;
        if (p.type === "mac" && hostTool.isMacAddress(p.target))
          delete p.target;
      }

      for (const type of Object.keys(Constants.TAG_TYPE_MAP)) {
        const config = Constants.TAG_TYPE_MAP[type];
        const prefix = config.ruleTagPrefix.substring(0, config.ruleTagPrefix.length - 1); // strip last colon, e.g., tag:
        if (_.has(info, prefix)) {
          p.tag.push(`${config.ruleTagPrefix}${info[prefix]}`);
          if (p.scope && !info.device)
            delete p.scope;
        }
      }

      if (info.matchAllDevice) {
        if (p.scope)
          delete p.scope;
        if (p.type === "mac" && hostTool.isMacAddress(p.target))
          p.target = "TAG";
      }

      if (info.category) {
        p.category = info.category
      } else {
        p.category = ""
      }

      if (info.app) {
        p.matchAppId = info.app;
      }

      if (_.isObject(info.customizedKeys)) {
        for (const key of Object.keys(info.customizedKeys))
          p[key] = info.customizedKeys[key];
      }

    } else {
      if (p.type === 'dns') {
        p.domainExactMatch = "1"; // by default enable domain exact match
      }
    }

    // add additional info
    // TODO: we will want to obsolete target_name & target_ip on android app
    switch (p.type) {
      case "mac":
        p.target_name = alarm["p.device.name"] || alarm["p.device.ip"];
        p.target_ip = alarm["p.device.ip"];
        break;
      case "ip":
        p.target_name = alarm["p.dest.name"] || alarm["p.dest.ip"];
        p.target_ip = alarm["p.dest.ip"];
        break;
      case "dns":
        p.target_name = alarm["p.dest.name"] || alarm["p.dest.ip"];
        p.target_ip = alarm["p.dest.ip"];
        break;
      case "category":
        p.target_name = alarm["p.dest.category"];
        p.target_ip = alarm["p.dest.ip"];
        break;
      default:
        break;
    }

    // record the direction of the trigger flow when block is created from alarm.
    if ("p.local_is_client" in alarm) {
      if (Number(alarm["p.local_is_client"]) === 1) {
        p.fd = "in";
      } else if (Number(alarm["p.local_is_client"]) === 0) {
        p.fd = "out";
      }
    }

    p = new Policy(p);

    log.info("Policy object:", p);

    return p;
  }

  async blockFromAlarmAsync(alarmID, value) {
    log.info("Going to block alarm " + alarmID);
    log.info("value: ", value);

    const info = value.info;

    const alarm = await this.getValidAlarm(alarmID)

    log.info("Alarm to block:", alarm);

    const p = await this.buildPolicyFromAlarm(alarm, value);

    // alarm:block records block even for a rule that allows
    const { policy, alreadyExists } = await this.saveAlarmRule(alarm, p, { result: 'block', auto: value.method === "auto" });

    log.info("Trying to find if any other active alarms are covered by this new policy")
    const alarms = await this.findSimilarAlarmsByPolicy(p)
    const blockedAlarms = await this.resolveRelatedAlarms(alarms.filter(a => a.aid != alarm.aid), async a => {
      log.info(`Alarm to block: ${a.aid}`)
      await this.resolveAlarm(a, {
        result: 'block', ref: 'result_policy', refId: policy.pid, auto: info && info.method === "auto"
      });
      log.info(`Alarm ${a.aid} is blocked successfully`)
    }, `policy ${policy.pid}`)
    return { policy, blockedAlarms, alreadyExists }
  }

  async allowFromAlarm(alarmID, info) {
    log.info("Going to allow alarm " + alarmID);

    let userInput = info.info;

    const alarm = await this.getValidAlarm(alarmID)

    log.info("Alarm to allow: ", alarm);

    const e = await this.createException(alarm, userInput);

    // FIXME: make it transactional
    // set alarm handle result + add policy

    const { exception, alreadyExists } = await exceptionManager.checkAndSave(e)

    await this.resolveAlarm(alarm, { result: 'allow', ref: 'result_exception', refId: exception.eid });
    log.info("Trying to find if any other active alarms are covered by this new exception")
    let alarms = await this.findSimilarAlarmsByException(exception, alarm.aid)
    if (alarms && alarms.length > 0) {
      const allowedAlarms = await this.resolveRelatedAlarms(alarms, async a => {
        log.info(`Alarm to allow: ${a.aid}`)
        await this.resolveAlarm(a, {
          result: 'allow', ref: 'result_exception', refId: exception.eid, auto: info.method === "auto"
        });
        log.info(`Alarm ${a.aid} is allowed successfully`)
      }, `exception ${exception.eid}`)
      return { exception, allowedAlarms, alreadyExists }
    } else {
      log.info("No similar alarms are found")
      return { exception, alreadyExists }
    }
  }

  // what a rule from an alarm can not be, checked on the built rule before anything is saved
  checkAlarmRule(alarm, p, info) {
    if (!["block", "allow"].includes(p.action))
      throw { code: 400, msg: `Unsupported action ${p.action}` };

    // the types createException can express, which is how the related alarms are found.
    // It builds its own matcher for a bro notice, whatever the rule is
    if (!["dns", "ip", "category", "country"].includes(p.type) || alarm.type === "ALARM_BRO_NOTICE")
      throw { code: 400, msg: `Unsupported rule type ${p.type} for ${alarm.type}` };

    // the builder leaves a rule without a scope global, which would make an allow cover every device
    if (!(p.scope || p.guids || p.tag || info.matchAllDevice))
      throw { code: 400, msg: "A device, a network, a group or matchAllDevice is required" };

    if (p.type === "ip" && p.target !== alarm["p.dest.ip"])
      throw { code: 400, msg: "The target of an ip rule has to be the destination ip of the alarm" };

    if (info.exactMatch && !p.domainExactMatch)
      throw { code: 400, msg: "exactMatch needs info.type dns" };
  }

  // saves a block or an allow rule from an alarm, and resolves the other active alarms the rule covers
  async addRuleFromAlarm(alarmID, value) {
    log.info("Going to add a rule from alarm " + alarmID);
    log.info("value: ", value);

    const info = value.info || {};
    // the Policy constructor throws a plain error for internet, which the app would get as a 500
    if (info.type === "internet")
      throw { code: 400, msg: "Unsupported rule type internet" };

    const alarm = await this.getValidAlarm(alarmID)

    const p = await this.buildPolicyFromAlarm(alarm, value);
    this.checkAlarmRule(alarm, p, info);

    // the user decided on this alarm, so it is archived even when an auto block left it active
    const { policy, alreadyExists } = await this.saveAlarmRule(alarm, p, { archive: true });

    log.info("Trying to find if any other active alarms are covered by this new policy")
    // from the saved rule, a duplicate returns the one in place. The exception is only a matcher and is not saved
    const e = await this.createException(alarm, {
      type: policy.type, target: policy.target, device: _.head(policy.scope) || _.head(policy.guids), tag: policy.tag
    }, { exactDomain: !!policy.domainExactMatch });
    const alarms = await this.findSimilarAlarmsByException(e, alarm.aid)
    const otherAlarms = await this.resolveRelatedAlarms(alarms.filter(a => policy.matchesDirection(a, true)), async a => {
      await this.resolveAlarm(a, { result: policy.action, ref: 'result_policy', refId: policy.pid });
      log.verbose(`Alarm ${a.aid} is resolved by policy ${policy.pid}`)
    }, `policy ${policy.pid}`)

    return { policy, otherAlarms: otherAlarms.map(a => ({ aid: a.aid })), ...this.ruleSaveFlags(alreadyExists) }
  }

  unblockFromAlarm(alarmID, info, callback) {
    this.unblockFromAlarmAsync(alarmID, info).then(
      res => callback(null, res),
      err => callback(err, null)
    )
  }

  async unblockFromAlarmAsync(alarmID, info) {
    log.info("Going to unblock alarm " + alarmID);
    await this.unhandleAlarm(alarmID, () => 'result_policy');
  }

  unallowFromAlarm(alarmID, info, callback) {
    this.unallowFromAlarmAsync(alarmID, info).then(
      res => callback(null, res),
      err => callback(err, null)
    )
  }

  async unallowFromAlarmAsync(alarmID, info) {
    log.info("Going to unallow alarm " + alarmID);
    // a stray unallow on a block follows the exception, so it never touches the rule of the block
    await this.unhandleAlarm(alarmID, alarm => alarm.result === 'allow' ? resultRefOf(alarm) : 'result_exception');
  }

  // pickRef: which pointer of the alarm to follow
  async unhandleAlarm(alarmID, pickRef) {
    const alarm = await this.getValidAlarm(alarmID)

    const ref = pickRef(alarm);

    // FIXME: make it transactional
    // the rule or exception goes first, so a failed clear is healed by the next read
    await RESULT_REFS[ref].remove(alarm[ref]);
    await this.clearAlarmResults([alarm], ref);
  }

  // HDEL, not '' and updateAlarm: redisfy() drops empty fields and HMSET never removes a field
  async clearAlarmResults(alarms, ref) {
    const withRef = alarms.filter(a => a[ref] && resultRefOf(a) === ref);
    if (withRef.length === 0) return;

    const replies = await rclient.pipelineAndLog(withRef.map(a =>
      ['eval', CLEAR_RESULT_LUA, 1, alarmPrefix + a.aid, ref, a[ref], a.result]));

    // a 0 or an Error reply: the alarm in redis was not cleared, so the copy in hand is left as read
    withRef.forEach((a, i) => {
      if (!(replies[i] > 0)) return;
      a.result_revoked = a.result;
      delete a.result;
      delete a[ref];
      delete a.result_method;
    });
  }

  // identities carry a guid in p.device.mac, and 0.0.0.0 alarms an all-zero placeholder
  async addDeviceHmid(alarm) {
    const mac = alarm['p.device.mac'];
    if (typeof mac !== 'string' || !hostTool.isMacAddress(mac) || mac === '00:00:00:00:00:00') return;
    const pseudonymizer = await getMacPseudonymizerOrNull();
    if (pseudonymizer) alarm['p.device.hmid'] = pseudonymizer.pseudonymize(mac);
  }

  async _alignAlarmInfo(alarm) { // alarm object
    if (!alarm.hasOwnProperty("p.device.ip") && alarm["p.device.mac"]) {
      const device = await dnsManager.resolveMac(alarm['p.device.mac'].toUpperCase());
      if (device) {
        alarm["p.device.ip"] = ipOfMacEntry(device) || '';
      }
    }
    if (!alarm.hasOwnProperty("p.dest.name") && alarm["p.dest.ip"]) {
      alarm["p.dest.name"] = await dnsTool.getDns(alarm["p.dest.ip"]);
    }
    return alarm
  }

  async getSelfMacVendor(mac) {
    const cached = selfMacVendorCache.get(mac);
    // retry miss after a while, OUI file may not be ready yet
    if (cached && (cached.vendor || Date.now() - cached.ts < 3600 * 1000))
      return cached.vendor;
    const WlanVendorInfo = require('../util/WlanVendorInfo.js');
    const vendor = await WlanVendorInfo.lookupMacVendor(mac);
    selfMacVendorCache.set(mac, { vendor, ts: Date.now() });
    return vendor;
  }

  // device ip, mac and VPN guid of an alarm from a mac or guid and/or an ip, enrichDeviceInfo fills in the rest.
  // null when it is neither a known host nor an identity
  // withIntf adds p.intf.id, which a network-scoped mute matches on. It is opt-in so that the alarms of other callers keep their payload
  async getDeviceAlarmFields({ ip, mac, withIntf = false }) {
    const macEntry = mac && await hostTool.getMACEntry(mac);
    if (macEntry) {
      // the entry's ipv4 first, then the event's source ip, which beats the entry's address lists (a host can have several)
      const fields = { "p.device.ip": macEntry.ipv4 || ip || ipOfMacEntry(macEntry), "p.device.mac": mac };
      if (withIntf && macEntry.intf) fields["p.intf.id"] = macEntry.intf;
      return fields;
    }
    const identity = ip ? IdentityManager.getIdentityByIP(ip) : mac && IdentityManager.getIdentityByGUID(mac);
    if (!identity) return null;
    const guid = identity.getGUID();
    // identity ips may carry a subnet mask
    const identityIP = (identity.getIPs()[0] || '').split('/')[0];
    const fields = { "p.device.ip": ip || identityIP || undefined, "p.device.mac": guid, "p.device.guid": guid };
    const intf = withIntf && identity.getNicUUID();
    if (intf) fields["p.intf.id"] = intf;
    return fields;
  }

  async enrichDeviceInfo(alarm) {
    const ignoreAlarmTypes = ['ALARM_SCREEN_TIME', 'ALARM_DUAL_WAN', 'ALARM_VPN_CLIENT_CONNECTION'];
    if (ignoreAlarmTypes.includes(alarm.type)) return alarm;
    let deviceIP = alarm["p.device.ip"];
    // a box-level MSP alarm has no device
    if (alarm.type === "ALARM_CUSTOMIZED_MSP" && !deviceIP) return alarm;
    if (!deviceIP) {
      throw new Error("requiring p.device.ip");
    }

    if (deviceIP === "0.0.0.0") {
      // do nothing for 0.0.0.0
      Object.assign(alarm, {
        "p.device.name": "0.0.0.0",
        "p.device.id": "0.0.0.0",
        "p.device.mac": "00:00:00:00:00:00",
        "p.device.macVendor": "Unknown"
      });

      return alarm;
    }

    if (sysManager.isMyIP(deviceIP, false) || sysManager.isMyIP6(deviceIP, false)) {
      // device is the router itself, fill in from interface info directly,
      // host:* records of the box itself may be missing or polluted by other devices
      let mac = net.isIPv4(deviceIP) ? sysManager.myMACViaIP4(deviceIP) : sysManager.myMACViaIP6(deviceIP);
      // the app shows a MAC it doesn't list as a removed device, e.g. a VPN interface's placeholder or a WAN port
      if (mac && !await hostTool.getMACEntry(mac)) mac = null;
      alarm["p.device.name"] = "Firewalla";
      if (mac) {
        Object.assign(alarm, {
          "p.device.id": mac,
          "p.device.mac": mac,
          "p.device.macVendor": await this.getSelfMacVendor(mac) || "Unknown",
        });
      } else {
        // a caller may have filled in the interface MAC already, e.g. AuthLogPlugin for a WAN port
        for (const key of ["p.device.id", "p.device.mac", "p.device.macVendor"]) delete alarm[key];
      }
      return alarm;
    }

    const mac = alarm['p.device.mac']
    const HostManager = require("../net2/HostManager.js");
    const hostManager = new HostManager();
    let host
    if (alarm['p.device.guid'])
      host = IdentityManager.getIdentityByGUID(alarm['p.device.guid'])
    else
      host = await hostManager.getIdentityOrHost(mac || deviceIP)

    if (host == null) {
      log.error("Failed to find host " + deviceIP + " in database");
      throw new Error("host " + deviceIP + " not found");
    }

    const deviceName = host.getReadableName();
    const deviceID = host.getGUID();

    Object.assign(alarm, {
      "p.device.name": deviceName,
      "p.device.id": deviceID,
      "p.device.mac": deviceID,
      "p.device.macVendor": host.o.macVendor || "Unknown",
    });

    if (host instanceof Identity) {
      const realLocal = IdentityManager.getEndpointByIP(deviceIP);
      alarm[host.constructor.getKeyOfUIDInAlarm()] = host.getUniqueId();
      alarm["p.device.guid"] = host.getGUID();
      if (realLocal) {
        alarm["p.device.real.ip"] = realLocal;
      }
    }
    let realIP = alarm["p.device.real.ip"];
    if (realIP) {
      realIP = extractIP(realIP)
      const whoisInfo = await intelManager.whois(realIP).catch((err) => { });
      if (whoisInfo) {
        if (whoisInfo.netRange) {
          alarm["e.device.ip.range"] = whoisInfo.netRange;
        }

        if (whoisInfo.cidr) {
          alarm["e.device.ip.cidr"] = whoisInfo.cidr;
        }

        if (whoisInfo.orgName) {
          alarm["e.device.ip.org"] = whoisInfo.orgName;
        }

        if (whoisInfo.country) {
          if (Array.isArray(whoisInfo.country)) {
            alarm["e.device.ip.country"] = whoisInfo.country[0];
          } else {
            alarm["e.device.ip.country"] = whoisInfo.country;
          }
        }

        if (whoisInfo.city) {
          alarm["e.dest.ip.city"] = whoisInfo.city;
        }
      }
      // intel
      const intel = await intelTool.getIntel(realIP)
      if (intel && intel.app) {
        alarm["p.device.app"] = intel.app
      }
      if (intel && intel.category) {
        alarm["p.device.category"] = intel.category;
      }

      // location
      if (intel && intel.country)
        alarm["p.device.country"] = intel.country;

      if (intel && intel.latitude && intel.longitude) {
        alarm["p.device.latitude"] = parseFloat(intel.latitude)
        alarm["p.device.longitude"] = parseFloat(intel.longitude)
      } else {
        const loc = await intelManager.ipinfo(realIP)
        if (loc && loc.loc) {
          const ll = loc.loc.split(",");
          if (ll.length === 2) {
            alarm["p.device.latitude"] = parseFloat(ll[0]);
            alarm["p.device.longitude"] = parseFloat(ll[1]);
          }
          if (loc.country)
            alarm["p.device.country"] = loc.country;
        }
      }

    }

    return alarm;
  }

  async loadRelatedAlarms(alarm, userInput) {
    const alarms = await this.loadRecentAlarmsAsync("-inf");
    const e = await this.createException(alarm, userInput);
    if (!e) throw new Error("Unsupported Action!");
    const related = alarms
      .filter(relatedAlarm => e.match(relatedAlarm)).map(alarm => alarm.aid);
    return related || []
  }

  async ignoreAllAlarmAsync() {
    const alarmIDs = await rclient.zrangeAsync(alarmActiveKey, 0, -1);
    let multi = rclient.multi();
    for (const alarmID of alarmIDs) {
      log.info("ignore alarm_id:" + alarmID);
      multi.zrem(alarmActiveKey, alarmID);
      multi.zadd(alarmArchiveKey, 'nx', new Date() / 1000, alarmID);
    }
    await multi.execAsync();
    pclient.publishAsync("alarm:updateCache", JSON.stringify({aids:alarmIDs}));
    return alarmIDs;
  }

  async deleteActiveAllAsync() {
    const alarmIDs = await rclient.zrangeAsync(alarmActiveKey, 0, -1);
    let multi = rclient.multi();
    for (const alarmID of alarmIDs) {
      log.info("delete active alarm_id:" + alarmID);
      multi.zrem(alarmActiveKey, alarmID);
      multi.unlink(`${alarmDetailPrefix}${alarmID}`);
      multi.unlink(alarmPrefix + alarmID);
    }
    await multi.execAsync();
    pclient.publishAsync("alarm:removeCache", JSON.stringify({aids:alarmIDs}));
    return alarmIDs;
  }

  async deleteArchivedAllAsync() {
    const alarmIDs = await rclient.zrangeAsync(alarmArchiveKey, 0, -1);
    let multi = rclient.multi();
    for (const alarmID of alarmIDs) {
      log.info("delete archive alarm_id:" + alarmID);
      multi.zrem(alarmArchiveKey, alarmID);
      multi.unlink(`${alarmDetailPrefix}${alarmID}`);
      multi.unlink(alarmPrefix + alarmID);
    }
    await multi.execAsync();

    pclient.publishAsync("alarm:removeCache", JSON.stringify({aids:alarmIDs}));
    return alarmIDs;
  }

  // exactDomain: the rule it stands for is exact, so a dns exception keeps the name without the *. that covers subdomains
  async createException(alarm, userInput, { exactDomain = false } = {}) {
    let i_target = null;
    let i_type = null;
    //IGNORE
    switch (alarm.type) {
      case "ALARM_NEW_DEVICE":
      case "ALARM_DEVICE_OFFLINE":
      case "ALARM_DEVICE_BACK_ONLINE":
      case "ALARM_ABNORMAL_BANDWIDTH_USAGE":
        i_type = "mac"; // place holder, not going to be matched by any alarm/policy
        i_target = alarm["p.device.mac"];
        break;
      case "ALARM_UPNP":
        i_type = "devicePort";
        if (userInput) {
          switch (userInput.type) {
            case "deviceAllPorts":
              i_type = "deviceAllPorts";
              break;
            case "deviceAppPort":
              i_type = "deviceAppPort";
              break;
            default:
              // do nothing
              break;
          }
        }
        // policy should be created with mac
        if (alarm["p.device.mac"]) {
          i_target = util.format("%s:%s:%s",
            alarm["p.device.mac"],
            alarm["p.upnp.private.port"],
            alarm["p.upnp.protocol"]
          )
        } else {
          let targetIp = alarm["p.device.ip"];
          const result = await dnsManager.resolveLocalHostAsync(targetIp).catch(() => null)
          if (!result) {
            throw new Error("Alarm doesn't have mac and unable to resolve ip:", targetIp);
          }
          i_target = util.format("%s:%s:%s",
            result.mac,
            alarm["p.upnp.private.port"],
            alarm["p.upnp.protocol"]
          )
        }
        break;
      case "ALARM_BRO_NOTICE":
        // these are just a place holder to workaround the current logic
        // we probably need to deprecate the i_type & i_target check later in this function
        // as well as if.type and if.target in exception
        i_type = 'broNotice'
        i_target = userInput.target || 'ALARM_BRO_NOTICE'
        break;
      case "ALARM_ACA":
        // a finding without a destination, like a scan of many hosts, is muted for its device and detector
        if (!alarm["p.dest.ip"] && !alarm["p.dest.name"]) {
          i_type = "acaType";
          i_target = alarm["p.aca.type"];
          break;
        }
        // falls through: one with a destination is muted by it, like the other alarms
      default:
        if (alarm["p.dest.name"] === alarm["p.dest.ip"]) {
          i_type = "ip";
          i_target = alarm["p.dest.ip"];
        } else {
          i_type = "dns";
          i_target = alarm["p.dest.name"];
        }
        if (userInput) {
          switch (userInput.type) {
            case "domain":
            case "dns":
              i_type = "dns"
              i_target = userInput.target
              break
            case "ip":
              i_type = "ip"
              i_target = userInput.target
              break
            case "category":
              i_type = "category";
              i_target = userInput.target;
              break;
            case "country":
              i_type = "country";
              i_target = userInput.target;
              break;
            case "ipOrg":
            case "sslO":
            case "domainRegister":
              i_type = userInput.type;
              i_target = userInput.target;
              break;
            case "mspExtType":
              i_type = "mspExtType";
              i_target = alarm["p.msp.ext.type"];
              break;
            default:
              break
          }
        }
        break;
    }
    if (userInput && userInput.archiveAlarmByType) {
      //user can archive all alarms for a specific type
      //eg: archive all ALARM_DEVICE_OFFLINE alarms
      //only match alarm type, ignore p.device.mac,p.dest.ip, etc
      i_type = alarm.type;
      i_target = alarm.type;
    }
    if (!i_type || !i_target) {
      throw new Error("Unsupported Action!")
    }
    // TODO: may need to define exception at more fine grain level
    let e = new Exception({
      type: alarm instanceof Alarm.Alarm ? alarm.getExceptionAlarmType() : alarm.type,
      alarm_type: alarm.type,
      reason: alarm.type,
      aid: alarm.aid,
      "if.type": i_type,
      "if.target": i_target,
      category: (userInput && userInput.category) || ""
    });
    switch (i_type) {
      case "mac":
        e["p.device.mac"] = alarm["p.device.mac"];
        e["target_name"] = alarm["p.device.name"];
        e["target_ip"] = alarm["p.device.ip"];
        break;
      case "mspExtType":
        e["p.msp.ext.type"] = i_target;
        e["target_name"] = i_target;
        break;
      case "acaType":
        e["p.aca.type"] = alarm["p.aca.type"];
        e["p.device.mac"] = alarm["p.device.mac"];
        e["target_name"] = alarm["p.device.name"];
        e["target_ip"] = alarm["p.device.ip"];
        break;
      case "ip":
        e["p.dest.ip"] = alarm["p.dest.ip"];
        e["target_name"] = alarm["p.dest.name"] || alarm["p.dest.ip"];
        e["target_ip"] = alarm["p.dest.ip"];
        break;
      case "domain":
      case "dns": {
        const name = exactDomain ? i_target : `*.${i_target}` // add *. prefix to domain for dns matching
        e["p.dest.name"] = name
        e["target_name"] = name
        e["target_ip"] = alarm["p.dest.ip"];
        break;
      }
      case "category":
        e["p.dest.category"] = i_target;
        e["target_name"] = i_target;
        e["target_ip"] = alarm["p.dest.ip"];
        break;
      case "country":
        e["p.dest.country"] = i_target;
        e["target_name"] = i_target;
        e["target_ip"] = alarm["p.dest.ip"];
        break;
      case "devicePort":
        e["p.device.mac"] = alarm["p.device.mac"];
        if (alarm.type === 'ALARM_UPNP') {
          e["p.upnp.private.port"] = alarm["p.upnp.private.port"];
          e["p.upnp.protocol"] = alarm["p.upnp.protocol"];
        }
        break
      case "deviceAllPorts":
        e["p.device.mac"] = alarm["p.device.mac"];
        break;
      case "deviceAppPort":
        e["p.device.mac"] = alarm["p.device.mac"];
        if (alarm.type === 'ALARM_UPNP') {
          const description = alarm["p.upnp.description"];
          if (description.startsWith("WhatsApp")) {
            e["p.upnp.description"] = "WhatsApp*"; //special handling for WhatsApp
          } else {
            e["p.upnp.description"] = description;
          }
        }
        break;
      case "ipOrg":
        e["e.dest.ip.org"] = i_target;
        if (alarm["p.device.mac"]) {
          e["p.device.mac"] = alarm["p.device.mac"];
        }
        break;
      case "sslO":
        e["e.dest.ssl.O"] = i_target;
        if (alarm["p.device.mac"]) {
          e["p.device.mac"] = alarm["p.device.mac"];
        }
        break;
      case "domainRegister":
        e["e.dest.domain.register"] = i_target;
        if (alarm["p.device.mac"]) {
          e["p.device.mac"] = alarm["p.device.mac"];
        }
        break;
      default:
        // not supported
        break;
    }
    if (userInput && userInput.device) {
      e["p.device.mac"] = userInput.device; // always attach p.device.mac info to expcetion if useInput applied
    }

    if (userInput && !_.isEmpty(userInput.tag)) {
      if (!userInput.device && e["p.device.mac"])
        delete e["p.device.mac"];
      for (const tagStr of userInput.tag) {
        const parsed = Policy.parseTagStr(tagStr);
        if (!parsed)
          continue;
        if (parsed.type === "intf")
          e["p.intf.id"] = parsed.uid;
        else
          e[Constants.TAG_TYPE_MAP[parsed.type].alarmIdKey] = [parsed.uid];
      }
    }

    if (userInput && userInput.intf) {
      if (!userInput.device && e["p.device.mac"])
        delete e["p.device.mac"];
      e["p.intf.id"] = userInput.intf;
    }

    const extraProps = ["cronTime", "duration", "expireTs", "idleTs"];
    for (const prop of extraProps) {
      if (userInput.hasOwnProperty(prop))
        e[prop] = userInput[prop];
    }

    for (const key of Object.keys(userInput)) {
      if (key.startsWith("p.")) {
        e[key] = userInput[key];
      }
    }
    log.info("Exception object:", e);
    return e;
  }
}
