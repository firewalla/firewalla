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
'use strict';

const log = require('../net2/logger.js')(__filename);

let util = require('util');

let Sensor = require('./Sensor.js').Sensor;

const rclient = require('../util/redis_manager.js').getRedisClient()
const sclient = require('../util/redis_manager.js').getSubscriptionClient()
const Constants = require('../net2/Constants.js');
const PolicyManager2 = require('../alarm/PolicyManager2.js')
const pm2 = new PolicyManager2()

const ExceptionManager = require('../alarm/ExceptionManager.js')
const em = new ExceptionManager()

const HostTool = require('../net2/HostTool.js')
const hostTool = new HostTool();
const Host = require('../net2/Host.js');
const HostManager = require('../net2/HostManager.js');
const TagManager = require('../net2/TagManager.js');
const hostManager = new HostManager();
const NetworkProfileManager = require('../net2/NetworkProfileManager.js');
const MessageBus = require('../net2/MessageBus.js');
const messageBus = new MessageBus('info');
const { deleteHostsRelatedData, resetDap } = require('../net2/DeviceCleanup.js');
const flowStore = require('../net2/FlowStore.js');

const _ = require('lodash');

const IntelTool = require('../net2/IntelTool');
const intelTool = new IntelTool();

const migrationPrefix = "oldDataMigration";

const CommonKeys = require('../net2/CommonKeys.js');

const { exec, execFile } = require('child-process-promise');

const platform = require('../platform/PlatformLoader.js').getPlatform();

const { REDIS_KEY_REDIS_KEY_COUNT, REDIS_KEY_CPU_USAGE } = require('../net2/Constants.js')
const fsp = require('fs').promises;
const f = require('../net2/Firewalla.js');
const sysManager = require('../net2/SysManager.js');
const Policy = require('../alarm/Policy.js');

const MIN_HOST_TTL = 6 * 3600;
const MAX_HOST_TTL_EXPIRY_PER_RUN = 200; // per network
// a candidate stays expirable while it has not been active since it was read and has not been
// pinned or DHCP-reserved since the exemption set was built
const EXPIRABLE_CHECK = 'local v = redis.call("hmget", KEYS[1], "lastActiveTimestamp", "firstFoundTimestamp", "pinned") ' +
  'if (v[1] or v[2]) ~= ARGV[1] or v[3] or redis.call("sismember", KEYS[3], ARGV[2]) == 1 ' +
  'or redis.call("sismember", KEYS[4], ARGV[2]) == 1 then return 0 end ';
const IS_EXPIRABLE_SCRIPT = EXPIRABLE_CHECK + 'return 1';
// removes an expirable host:mac and returns its fields
const UNLINK_IF_EXPIRABLE_SCRIPT = EXPIRABLE_CHECK +
  'local h = redis.call("hgetall", KEYS[1]) ' +
  'redis.call("unlink", KEYS[1]) redis.call("zrem", KEYS[2], ARGV[2]) return h';
const ZADD_IF_EXISTS_SCRIPT = 'if redis.call("exists", KEYS[1]) == 0 then return 0 end ' +
  'return redis.call("zadd", KEYS[2], ARGV[1], ARGV[2])';
// removes the members of a MAC index whose record (ARGV[1] .. mac) is gone, in one step so a record
// written meanwhile keeps its member
const ZREM_WITHOUT_RECORD_SCRIPT = 'local n = 0 ' +
  'for _, mac in ipairs(redis.call("zrange", KEYS[1], 0, -1)) do ' +
  'if redis.call("exists", ARGV[1] .. mac) == 0 then redis.call("zrem", KEYS[1], mac) n = n + 1 end end ' +
  'return n';

function arrayDiff(a, b) {
  return a.filter(function(i) {return b.indexOf(i) < 0;});
}

class OldDataCleanSensor extends Sensor {
  getExpiredDate(type) {
    let platformRetentionTimeMultiplier = 1;
    switch (type) {
      case "conn":
      case "flowDNS":
      case "flowLocal":
      case "auditDrop":
      case "auditLocalDrop":
      case "categoryflow":
      case "appflow":
        platformRetentionTimeMultiplier = platform.getRetentionTimeMultiplier();
        break;
      case "auditAccept":
        platformRetentionTimeMultiplier = platform.getDNSFlowRetentionTimeMultiplier();
        break;
    }
    let expireInterval = (this.config[type] && this.config[type].expires * platformRetentionTimeMultiplier) || 0;
    if(expireInterval < 0) {
      return null;
    }

    let minInterval = 30 * 60;
    expireInterval = Math.max(expireInterval, minInterval);

    return Date.now() / 1000 - expireInterval;
  }

  getCount(type) {
    let platformRetentionCountMultiplier = 1;
    switch (type) {
      case "conn":
      case "flowDNS":
      case "flowLocal":
      case "auditDrop":
      case "auditLocalDrop":
      case "categoryflow":
      case "appflow":
        platformRetentionCountMultiplier = platform.getRetentionCountMultiplier();
        break;
      case "auditAccept":
        platformRetentionCountMultiplier = platform.getDNSFlowRetentionCountMultiplier();
        break;
    }
    let count = (this.config[type] && this.config[type].count * platformRetentionCountMultiplier) || 10000;
    if(count < 0) {
      return null;
    }
    return count;
  }

  async cleanByExpireDate(key, expireDate) {
    const count = await rclient.zremrangebyscoreAsync(key, "-inf", expireDate);
    if(count > 10) {
      log.verbose(util.format("%d entries in %s are cleaned by expired date", count, key));
    }
    await rclient.persistAsync(key)
    return count;
  }

  async cleanToCount(key, leftOverCount) {
    const count = await rclient.zremrangebyrankAsync(key, 0, -1 * leftOverCount)
    if(count > 10) {
      log.info(util.format("%d entries in %s are cleaned by count", count, key));
    }
    return count;
  }

  // maxMem is the trigger threshold, not the hard memory limit
  async cleanByMaxMem(key, maxMem, keepCount = 100) {
    if (!maxMem)
      return;
    try {
      // SAMPLES 0 walks the whole key and can block Redis, avoid using it
      const usage = Number(await rclient.memoryAsync("usage", key, "SAMPLES", 100));
      if (!Number.isFinite(usage) || usage <= maxMem)
        return;
      const removed = await this.cleanToCount(key, keepCount + 1); // +1 to keep the first kept member
      log.info(`${key} MEMORY USAGE ${usage} > ${maxMem}, kept latest ${keepCount}, removed ${removed}`);
    } catch (err) {
      log.error('Error cleaning by maxMem', key, err);
    }
  }

  async buildHostTTLContext(enabled) {
    const ctx = { ttlByIntf: {}, retained: new Set(), candidatesByIntf: {}, invalidate: [], candidates: [], otherJobExpires: !enabled };
    if (!enabled) {
      log.verbose('hostTTL expiry is running in the other clean job, skipped in this one');
      return ctx;
    }
    try {
      const globalTTL = this.config['host:mac'].expires;
      for (const [uuid, np] of Object.entries(NetworkProfileManager.networkProfiles)) {
        let ttl = np.getPolicyFast('hostTTL');
        if (ttl === undefined || ttl === null)
          continue;
        if (typeof ttl === 'string' && ttl.trim() !== '')
          ttl = Number(ttl);
        if (typeof ttl !== 'number' || !Number.isFinite(ttl) || ttl <= 0) {
          log.verbose(`Ignoring invalid hostTTL of network ${uuid}`, ttl);
          continue;
        }
        if (ttl < MIN_HOST_TTL) {
          log.info(`hostTTL ${ttl} of network ${uuid} is below ${MIN_HOST_TTL}, using ${MIN_HOST_TTL}`);
          ttl = MIN_HOST_TTL;
        }
        ctx.ttlByIntf[uuid] = Math.min(ttl, globalTTL);
      }
      // an incomplete exemption set could delete a kept device, so hostTTL is skipped this run
      if (!_.isEmpty(ctx.ttlByIntf))
        ctx.retained = await hostManager.getAlwaysVisibleMACs(await hostManager.getPortforwardConfig(true), true, true);
    } catch (err) {
      log.error('Failed to read hostTTL of networks or the devices exempt from it, only the global host expiry applies', err);
      ctx.ttlByIntf = {};
    }
    return ctx;
  }

  async regularClean(fullClean = false, withHostTTL = true) {
    let batch = []
    const maxMemKeys = []
    const hostTTLCtx = await this.buildHostTTLContext(withHostTTL)
    // one lookup per tag in a clean, a tag has many time series keys
    this.tagExists = new Map()
    const execBatch = async () => {
      await rclient.pipelineAndLog(batch)
      batch = []
      // only after the keys are gone, or a read in between caches them again
      for (const mac of hostTTLCtx.invalidate)
        hostTool.invalidateMacEntryCache(mac)
      hostTTLCtx.invalidate = []
    }
    await rclient.scanAll(null, async (keys) => {
      for (const key of keys) {
        for (const {type, filterFunc, count, expireInterval, fullCleanOnly, customCleanerFunc, dropTTL, limits} of this.filterFunctions) {
          if (fullCleanOnly && !fullClean)
            continue;
          if (filterFunc(key)) {
            if (customCleanerFunc) {
              try {
                await customCleanerFunc(type, key, batch, hostTTLCtx)
              } catch(err) {
                log.error('Error executing customized clean', type, key, err)
              }
            } else if (type === "api_stats" || type == "dhcp_event") {
              if (expireInterval) {
                batch.push(['zremrangebyscore', key, "-inf", Date.now() - expireInterval * 1000]);
              }
              if (count) {
                batch.push(['zremrangebyrank', key, 0, -count])
              }
            } else {
              if (expireInterval) {
                batch.push(['zremrangebyscore', key, "-inf", Date.now() / 1000 - expireInterval]);
                // remove expire on those keys as they are now managed by OldDataCleanSensor
                if (dropTTL)
                  batch.push(['persist', key]);
              }
              if (count) {
                batch.push(['zremrangebyrank', key, 0, -count])
              }
            }
            const maxMem = limits && limits.maxMem;
            if (maxMem) {
              const keepCount = (limits && limits.keepCount) || 100;
              maxMemKeys.push({ key, maxMem, keepCount })
            }
          }
        }

        if (batch.length > 200)
          await execBatch()
      }
    });
    if (batch.length)
      await execBatch()
    await this.expireHostTTLCandidates(hostTTLCtx)
    // add a protection to prevent memory usage from growing too large
    for (const { key, maxMem, keepCount } of maxMemKeys)
      await this.cleanByMaxMem(key, maxMem, keepCount)
  }

  async cleanExceptions() {
    const queueKey = "exception_queue";

    try {
      // remove non-existing exception from queue
      let exQueue = await rclient.smembersAsync(queueKey)
      let invalidQueue = []

      for (let id of exQueue) {
        let exist = await em.exceptionExists(id);
        if (!exist) invalidQueue.push(id)
      }

      if(!_.isEmpty(invalidQueue)) {
        await rclient.sremAsync(queueKey, invalidQueue);
      }
    }
    catch(err) {
      log.error("Error cleaning exceptions", err);
    }
  }

  async cleanFlowGraph(type, key, batch) {
    const ttl = await rclient.ttlAsync(key);
    if(ttl === -1) {
      batch.push(['unlink', key]);
    }
  }

  // drop names of subdomains2:<suffix> (net2/DNSTool.js) not seen in 24 hours, aligned with the lifetime of
  // rdns:domain:<name>. this is the only place old names are pruned, readers do not prune
  async cleanSubdomains(type, key, batch) {
    batch.push(['zremrangebyscore', key, '-inf', Date.now() / 1000 - 86400]);
  }

  // traffic stats of a tag that no longer exists are not written or read any more, but its
  // 1day and 1month keys would stay for years
  async cleanTagTimeSeries(type, key, batch) {
    const uid = key.split(':').slice(-3)[0];
    if (!this.tagExists.has(uid))
      this.tagExists.set(uid, await TagManager.tagUidExists(uid));
    if (!this.tagExists.get(uid))
      batch.push(['unlink', key]);
  }

  async cleanFlowGraphWhenInitializng() {
    return exec("redis-cli keys 'flowgraph:*' | xargs -n 100 redis-cli unlink");
  }

  async cleanUserAgents() {
    // FIXME: not well coded here, deprecated code
    let MAX_AGENT_STORED = 150;
    let keys = await rclient.scanResults("host:user_agent:*");
    for (let j in keys) {
      let count = await rclient.scardAsync(keys[j]);
      if (count > MAX_AGENT_STORED) {
        log.info(keys[j], " pop count ", count - MAX_AGENT_STORED);
        for (let i = 0; i < count - MAX_AGENT_STORED; i++) {
          try {
            await rclient.spopAsync(keys[j]);
          } catch(err) {
            log.info(keys[j], " count ", count - MAX_AGENT_STORED, err);
          }
        }
      }
    }
  }

  async cleanFlowX509(type, key, batch) {
    const ttl = await rclient.ttlAsync(key);
    if(ttl === -1) {
      batch.push(['expire', key, this.config[type].expires || 600]);
    }
  }

  async cleanHostData(type, key, batch, hostTTLCtx) {
    const expireInterval = this.config[type] && this.config[type].expires
    const expireTS = Date.now() / 1000 - expireInterval;
    const results = await rclient.hmgetAsync(key, 'lastActiveTimestamp', 'firstFoundTimestamp', 'intf')
    if (!results) return
    const activeTS = results[0] || results[1]
    if (!activeTS) return
    if (activeTS < expireTS) {
      log.info(key, "Deleting due to timeout", activeTS);
      batch.push(['unlink', key])
      if (type == 'host:mac') {
        batch.push(['zrem', Constants.REDIS_KEY_HOST_ACTIVE, key.substring(9)])
        hostTTLCtx.invalidate.push(key.substring(9))
      }
    } else if (type == 'host:mac') {
      if (await this.expireByHostTTL(key, activeTS, results[2], hostTTLCtx))
        return
      // the other job may expire the device before this batch runs, don't re-add it then
      if (hostTTLCtx.otherJobExpires)
        batch.push(['eval', ZADD_IF_EXISTS_SCRIPT, 2, key, Constants.REDIS_KEY_HOST_ACTIVE, activeTS, key.substring(9)])
      else
        batch.push(['zadd', Constants.REDIS_KEY_HOST_ACTIVE, activeTS, key.substring(9)])
    }
  }

  // returns true when the device is left to expireHostTTLCandidates
  async expireByHostTTL(key, activeTS, intf, ctx) {
    const ttl = ctx.ttlByIntf[intf];
    if (!ttl || activeTS >= Date.now() / 1000 - ttl)
      return false;
    const mac = key.substring(9);
    // explicitly kept devices are left to the global expiry
    if (ctx.retained.has(mac))
      return false;
    if ((ctx.candidatesByIntf[intf] || 0) >= MAX_HOST_TTL_EXPIRY_PER_RUN)
      return false;

    ctx.candidatesByIntf[intf] = (ctx.candidatesByIntf[intf] || 0) + 1;
    ctx.candidates.push({ key, mac, activeTS, intf });
    return true;
  }

  async expireHostTTLCandidates(ctx) {
    if (!ctx.candidates.length)
      return;
    const expired = [];
    let resetDapOn = true;
    let noDapReset = 0;
    for (const { key, mac, activeTS, intf } of ctx.candidates) {
      let removed, dapReset = false
      const keys = [key, Constants.REDIS_KEY_HOST_ACTIVE, Constants.REDIS_KEY_HOST_PINNED, Constants.REDIS_KEY_HOST_DHCPCONF];
      try {
        // a device active again, pinned or reserved since the scan keeps its record and its DAP state
        if (!await rclient.evalAsync(IS_EXPIRABLE_SCRIPT, keys.length, ...keys, activeTS, mac))
          continue;
        // DAP looks the device up through FireApi, so it is reset while host:mac still exists
        if (resetDapOn)
          resetDapOn = dapReset = await resetDap([mac]);
        removed = await rclient.evalAsync(UNLINK_IF_EXPIRABLE_SCRIPT, keys.length, ...keys, activeTS, mac);
      } catch (err) {
        // the device is kept and retried next run
        log.error('Failed to expire by hostTTL', key, err);
        continue;
      }
      if (!removed) // active again, pinned or reserved since the scan
        continue;
      expired.push(mac);
      if (!dapReset)
        noDapReset++;
      log.info(key, "Deleting due to hostTTL", activeTS, intf);
      hostTool.invalidateMacEntryCache(mac);
      // tear down the device in every process, after its key is gone. It carries the removed fields,
      // as FireMain may never have loaded the device, and FireApi/FireMon may hold one FireMain does not
      messageBus.publish("DiscoveryEvent", "Device:Delete", mac, Object.assign(_.fromPairs(_.chunk(removed, 2)), { mac }));
    }
    if (!resetDapOn)
      log.warn(`DAP resets stopped after a failure, ${noDapReset} devices expired by hostTTL without one`);
    if (expired.length)
      await deleteHostsRelatedData(expired);
  }

  async cleanDuplicatedPolicy() {
    const policies = await pm2.loadActivePoliciesAsync();

    let toBeDeleted = []

    for (let i = 0; i < policies.length; i++) {
      let p = policies[i]
      for (let j = i + 1; j < policies.length; j++) {
        let p2 = policies[j]
        if (p && p.isEqual(p2)) {
          toBeDeleted.push(p)
          break
        }
      }
    }

    for (let k in toBeDeleted) {
      let p = toBeDeleted[k]
      await pm2.deletePolicy(p.pid);
    }
  }

  async cleanDuplicatedException() {
    let exceptions = [];
    try {
      exceptions = await em.loadExceptionsAsync();
    } catch (err) {
      log.error("Error when loadExceptions", err);
    }

    let toBeDeleted = []

    for (let i = 0; i < exceptions.length; i++) {
      let e = exceptions[i]
      for (let j = i + 1; j < exceptions.length; j++) {
        let e2 = exceptions[j]
        if (e && e2 && e.isEqualToException(e2)) {
          toBeDeleted.push(e)
          break
        }
      }
    }

    for (let k in toBeDeleted) {
      let e = toBeDeleted[k]
      try {
        await em.deleteException(e.eid);
      } catch (err) {
        log.error("Error when delete exception", err);
      }
    }
  }

  async cleanInvalidMACAddress() {
    const macs = await hostTool.getAllMACs();
    const invalidMACs = macs.filter((m) => {
      return m.match(/[a-f]+/) != null
    })
    return Promise.all(
      invalidMACs.map(m => hostTool.deleteMac(m))
    )
  }

  // a host:mac record also expires on its own TTL, which leaves its member in host:active:mac;
  // cleanHostData only visits records that still exist
  async cleanHostActive() {
    const count = await rclient.evalAsync(ZREM_WITHOUT_RECORD_SCRIPT, 1, Constants.REDIS_KEY_HOST_ACTIVE, hostTool.getMacKey(''));
    if (count)
      log.info(`Removed ${count} devices without a record from ${Constants.REDIS_KEY_HOST_ACTIVE}`);
  }

  async cleanupAlarmExtendedKeys() {
    // scan _alarm and _alarmDetail together
    const keys = await rclient.scanResults('_alarm*');
    const basicAlarms = keys.filter(key => key.startsWith('_alarm:')).map(key => Number(key.substring(7)));
    const extendedAlarms = keys.filter(key => key.startsWith('_alarmDetail:')).map(key => Number(key.substring(13)));

    const diff = arrayDiff(extendedAlarms, basicAlarms);
    if (diff.length) {
      log.info("Cleaning up alarm extended keys", diff);
      await rclient.unlinkAsync(diff.map(id => '_alarmDetail:' + id));
    }
  }

  async cleanAlarmIndex() {
    try {
      const batch = []
      for (const key of ["alarm_active", "alarm_archive", "event_alarm_active"]) {
        const index = await rclient.zrangebyscoreAsync(key, '-inf', '+inf');
        // exists returns a numbers of all existing with provided list, so this has to be done separately
        const data = await rclient.pipelineAndLog(index.map(id => ['exists', '_alarm:'+id]))
        for (let i in index) {
          if (!data[i]) batch.push(['zrem', key, index[i]])
        }
      }
      await rclient.pipelineAndLog(batch)
    } catch(err) {
      log.error("Error cleaning alarm indexes", err);
    }
  }

  async cleanBrokenPolicy(type, key, batch) {
    let policy = await rclient.hgetallAsync(key);
    let policyKeys = Object.keys(policy);
    if (policyKeys.length == 1 && policyKeys[0] == 'pid') {
      batch.push(
        ['zrem', "policy_active", policy.pid],
        ['zrem', "active_bypass_policy", policy.pid],
        ['unlink', key],
      )
      log.info("Remove broken policy:", policy.pid);
    }
  }

  async cleanSecurityIntelTracking() {
    const key = intelTool.getSecurityIntelTrackingKey();
    const intelKeys = await rclient.zrangeAsync(key, 0, -1);

    for(const intelKey of intelKeys) {
      if(!intelKey.startsWith("intel:ip:")) {
        continue;
      }

      const exists = await rclient.existsAsync(intelKey);
      if(exists !== 1) { // not existing any more
        await rclient.zremAsync(key, intelKey);
      }
    }
  }

  async countIntelData() {
    const counts = { }
    const prefixes = [ 'intel:ip:', 'intel:url:', 'inteldns:' ]
    for (const prefix of prefixes) {
      counts[prefix] = 0
    }
    await rclient.scanAll(null, results => {
      results.forEach(key => {
        for (const prefix of prefixes) {
          if (key.startsWith(prefix)) counts[prefix] ++
        }
      })
    })

    await rclient.hmsetAsync(REDIS_KEY_REDIS_KEY_COUNT, counts)
  }

  // async cleanBlueRecords() {
  //   const keyPattern = "blue:history:domain:*"
  //   const keys = await rclient.scanResults(keyPattern);
  //   for (let i = 0; i < keys.length; i++) {
  //     const key = keys[i];
  //     await rclient.zremrangebyscoreAsync(key, '-inf', Math.floor(new Date() / 1000 - 3600 * 48)) // keep two days
  //   }
  // }

  async oneTimeJob() {
    await this.cleanDuplicatedPolicy();
    await this.cleanDuplicatedException();
    await this.cleanInvalidMACAddress();
    await this.cleanFlowGraphWhenInitializng();
  }

  async scheduledJob(fullClean = false) {
    if (fullClean ? this.fullCleanRunning : this.regularCleanRunning) {
      log.warn(`The previous ${fullClean ? "full clean" : "regular clean"} scheduled job is still running, skip this time`);
      return;
    }
    // a regular and a full clean may overlap, only one of them expires devices by hostTTL
    const withHostTTL = !this.hostTTLRunning;
    try {
      if (fullClean)
        this.fullCleanRunning = true;
      else
        this.regularCleanRunning = true;
      log.info(`Start ${fullClean ? "full" : "regular"} cleaning old data in redis`)

      if (withHostTTL)
        this.hostTTLRunning = true;
      await this.regularClean(fullClean, withHostTTL);
      await flowStore.clean(type => ({ expire: this.getExpiredDate(type), count: this.getCount(type) })).catch(err => {
        log.error('Failed to clean flow database', err);
      });
      await this.cleanHostActive();
      await Host.destroyOrphanEnvs().catch(err => {
        log.error('Failed to destroy ipsets of removed devices', err);
      });

      await this.cleanUserAgents();
      await this.cleanupAlarmExtendedKeys();
      await this.cleanAlarmIndex();
      await this.cleanExceptions();
      await this.cleanSecurityIntelTracking();

      await this.countIntelData()

      if (fullClean)
        await this.cleanupLegacyNetworkUUIDs();

      // await this.cleanBlueRecords()
      log.info("scheduledJob is executed successfully");
    } catch(err) {
      log.error("Failed to run scheduled job, err:", err);
    } finally {
      if (fullClean)
        this.fullCleanRunning = false;
      else
        this.regularCleanRunning = false;
      if (withHostTTL)
        this.hostTTLRunning = false;
    }
  }

  listen() {
    // the message will be published in cronjob
    sclient.on("message", (channel, message) => {
      if(channel === "OldDataCleanSensor") {
        switch (message) {
          case "Start": {
            this.scheduledJob();
            break;
          }
          case "FullClean": {
            this.scheduledJob(true);
            break;
          }
          default:
        }
      }
    });
    sclient.subscribe("OldDataCleanSensor");
    log.info("Listen on channel FlowDataCleanSensor");
  }

  async legacySchedulerMigration() {
    const key = `${migrationPrefix}:legacySchedulerMigration`;
    const result = await rclient.typeAsync(key);
    if(result !== "none") {
      return;
    }

    const policyRules = await pm2.loadActivePoliciesAsync();
    for(const rule of policyRules) {
      if(rule.cronTime === "* * * * 1" && rule.duration === "432000") {
        rule.cronTime = "0 0 * * 1,2,3,4,5";
        rule.duration = "86390";
        await pm2.updatePolicyAsync(rule);
      } else if(rule.cronTime === "* * * * 6" && rule.duration === "172800") {
        rule.cronTime = "0 0 * * 0,6";
        rule.duration = "86390";
        await pm2.updatePolicyAsync(rule);
      }
    }

    await rclient.setAsync(key, "1");
    return;
  }

  async deleteObsoletedData() {
    const patterns = [/^flow:tag:.*:recent$/, /^flow:intf:.*:recent$/, /^stats:hour:/]

    const batch = [ ['unlink', 'flow:global:recent'] ]
    await rclient.scanAll(null, async (keys) => {
      for (const key of keys) {
        if (patterns.some(p => key.match(p)))
          batch.push(['unlink', key])
      }
    })
    await rclient.pipelineAndLog(batch)
  }

  async cleanupRedisSetCache(key, maxCount) {
    const curSize = rclient.scardAsync(key);
    if(curSize && curSize > maxCount) {
      await rclient.unlinkAsync(key); // since it's a cache key, safe to delete it
    }
  }

  async cleanupLegacyNetworkUUIDs() {
    const networkConfigs = (await rclient.zrangeAsync("history:networkConfig", 0, -1) || []).map(data => {
      try {
        const json = JSON.parse(data);
        return json;
      } catch (err) {
        return null;
      }
    }).filter(o => _.isObject(o));

    const uuids = new Set();
    for (const networkConfig of networkConfigs) {
      const intfConfig = _.get(networkConfig, "interface", {});      
      for (const typeKey of Object.keys(intfConfig)) {
        const intfs = intfConfig[typeKey];
        for (const name of Object.keys(intfs)) {
          const uuid = _.get(intfs, [name, "meta", "uuid"]);
          if (uuid)
            uuids.add(uuid);
        }
      }
    }
    const currentIntfs = sysManager.getLogicInterfaces() || [];
    for (const intf of currentIntfs) {
      if (intf.uuid)
        uuids.add(intf.uuid);
    }

    // remove rules that use a legacy network uuid
    const rules = await pm2.loadActivePoliciesAsync({includingDisabled: true});
    for (const rule of rules) {
      if (rule.pid && _.isArray(rule.tag) && rule.tag.every(s => s.startsWith(Policy.INTF_PREFIX) && !uuids.has(s.substring(Policy.INTF_PREFIX.length)))) {
        log.info(`Rule ${rule.pid} is applied to a legacy network, will be deleted`, rule);
        await pm2.disableAndDeletePolicy(rule.pid).catch((err) => {});
      }
    }

    // remove leftover network uuid directory that are no longer used in historical network config data from dnsmasq config directory
    const files = await fsp.readdir(`${f.getUserConfigFolder()}/dnsmasq`, {withFileTypes: true}).catch((err) => {
      log.error("Failed to readdir on dnsmasq config folder", err.message);
      return [];
    });

    for (const file of files) {
      if (file.isDirectory() && file.name) {
        let shouldRemove = false;
        // VPN client config directory
        if (file.name.startsWith("VC:") || file.name.startsWith("VWG:")) {
          // TODO
        } else {
          if (file.name.startsWith("WAN:") && file.name.length === 45 && (file.name.endsWith("_hard") || file.name.endsWith("_soft"))) {
            // WAN PBR config directory
            if (!uuids.has(file.name.substring(4, 40)))
              shouldRemove = true;
          } else {
            // network uuid config directory
            if (file.name.length === 36 && !uuids.has(file.name))
              shouldRemove = true;
          }
        }
        if (shouldRemove) {
          log.info(`Directory ${file.name} under ${f.getUserConfigFolder()}/dnsmasq is no longer used in any historical network config, delete it`);
          await execFile("rm", ["-rf", `${f.getUserConfigFolder()}/dnsmasq/${file.name}`]).catch((err) => {});
        }
      }
    }
  }

  registerFilterFunctions() {
    // need to take into consideration the time complexity of the filter function, it will be applied on all keys
    // these flow types no longer set TTL on write, their leftover TTL should be dropped here
    this._registerFilterFunction("conn", (key) => key.startsWith("flow:conn:"), false, null, true);
    this._registerFilterFunction("flowDNS", (key) => key.startsWith("flow:dns:"), false, null, true);
    this._registerFilterFunction("flowLocal", (key) => key.startsWith("flow:local:"), false, null, true);
    this._registerFilterFunction("auditDrop", (key) => key.startsWith("audit:drop:"), false, null, true);
    // audit:dns:* holds allowed DNS records (dnsmasq_log_allow_redis), keep them like audit:accept:*
    this._registerFilterFunction("auditAccept", (key) => key.startsWith("audit:accept:") || key.startsWith("audit:dns:"), false, null, true);
    this._registerFilterFunction("auditLocalDrop", (key) => key.startsWith("audit:local:drop"), false, null, true);
    this._registerFilterFunction("http", (key) => key.startsWith("flow:http:"));
    this._registerFilterFunction("x509", key => key.startsWith("flow:x509:"), false, this.cleanFlowX509.bind(this));
    this._registerFilterFunction("flowgraph", key => key.startsWith("flowgraph:"), false, this.cleanFlowGraph);
    this._registerFilterFunction("notice", (key) => key.startsWith("notice:"), false, null, true);
    this._registerFilterFunction("monitor", (key) => key.startsWith("monitor:flow:"));
    this._registerFilterFunction("categoryflow", (key) => key.startsWith("categoryflow:"));
    this._registerFilterFunction("appflow", (key) => key.startsWith("appflow:"));
    this._registerFilterFunction("safe_urls", (key) => key === CommonKeys.intel.safe_urls);
    // the total number of these two entries are proportional to traffic volume, instead of number of devices
    // regularClean may take much more time to scan all matched keys, so only do it in full clean
    this._registerFilterFunction("dns", (key) => key.startsWith("rdns:ip:"), true);
    this._registerFilterFunction("dns", (key) => key.startsWith("rdns:domain:"), true);
    this._registerFilterFunction("perf", (key) => key.startsWith("perf:"));
    this._registerFilterFunction("dns_proxy", (key) => key.startsWith("dns_proxy:"));
    this._registerFilterFunction("action_history", (key) => key === "action:history");
    this._registerFilterFunction("networkConfigHistory", (key) => key === "history:networkConfig");
    this._registerFilterFunction("internetSpeedtest", (key) => key === "internet_speedtest_results");
    this._registerFilterFunction("dhclientRecord", (key) => key.startsWith("dhclient_record:"));
    this._registerFilterFunction("cpu_usage", (key) => key === REDIS_KEY_CPU_USAGE);
    this._registerFilterFunction("device_flow_ts", (key) => key === "deviceLastFlowTs");
    this._registerFilterFunction("user_agent2", key => key.startsWith('host:user_agent2:'))
    this._registerFilterFunction("dm", (key) => key.startsWith("dm:host:"), true);
    this._registerFilterFunction("host:ip4", key => key.startsWith('host:ip4:'), false, this.cleanHostData.bind(this))
    this._registerFilterFunction("host:ip6", key => key.startsWith('host:ip6:'), false, this.cleanHostData.bind(this))
    this._registerFilterFunction("host:mac", key => key.startsWith('host:mac:'), false, this.cleanHostData.bind(this))
    this._registerFilterFunction("digitalfence", key => key.startsWith('digitalfence:'), false, this.cleanHostData.bind(this))
    this._registerFilterFunction("policy", key => key.match(/^policy:[0-9]+/), false, this.cleanBrokenPolicy.bind(this))
    this._registerFilterFunction("internet_flows", (key) => key.startsWith("internet_flows:"));
    this._registerFilterFunction("dhcp_event", (key) => key.startsWith("dnsmasq.dhcp.event:"));
    this._registerFilterFunction("api_stats", (key) => key.startsWith("api:stats:"));
    this._registerFilterFunction("sigDetectedServers", (key) => key.startsWith("category:") && key.endsWith(":sigDetectedServers"));
    this._registerFilterFunction("ntp_off_set", (key) => key === Constants.REDIS_KEY_NTP_OFF_SET);
    this._registerFilterFunction("radius_event", (key) => key === Constants.REDIS_KEY_RADIUS_EVENTS);
    this._registerFilterFunction("flow_domain:", (key) => key.startsWith("flow_domain:"));
    this._registerFilterFunction("subdomains2", (key) => key.startsWith("subdomains2:"), false, this.cleanSubdomains);
    // timedTraffic:<stat>[:lo[:<direction>]]:tag:<uid>:<granularity>:<ts>. A blockStatsAggrCounter series is
    // named from a setting key and event values, which may read "tag:<x>" without being a tag
    this._registerFilterFunction("tagTimeSeries", (key) => /^timedTraffic:(?!blockStatsAggrCounter:)\w+(:lo(:\w+)?)?:tag:[^:]+:\w+:\d+$/.test(key), false, this.cleanTagTimeSeries.bind(this));
  }

  // dropTTL is only for types whose write path no longer sets TTL, otherwise persist fights with it
  _registerFilterFunction(type, filterFunc, fullCleanOnly = false, customCleanerFunc, dropTTL = false) {
    let platformRetentionCountMultiplier = 1;
    let platformRetentionTimeMultiplier = 1;
    switch (type) {
      case "conn":
      case "flowDNS":
      case "flowLocal":
      case "auditDrop":
      case "auditAccept":
      case "auditLocalDrop":
      case "categoryflow":
      case "appflow":
        platformRetentionCountMultiplier = platform.getRetentionCountMultiplier();
        platformRetentionTimeMultiplier = platform.getRetentionTimeMultiplier();
        break;
    }
    let count = (this.config[type] && this.config[type].count * platformRetentionCountMultiplier) || 10000;
    let expireInterval = (this.config[type] && this.config[type].expires * platformRetentionTimeMultiplier) || 0;
    const limits = this.config[type] && this.config[type].limits;
    if (count < 0)
      count = null;
    if (expireInterval < 0)
      expireInterval = null;
    this.filterFunctions.push({type, filterFunc, count, expireInterval, fullCleanOnly, customCleanerFunc, dropTTL, limits});
  }

  run() {
    super.run();

    try {
      this.listen();

      this.legacySchedulerMigration();

      this.deleteObsoletedData();

      this.filterFunctions = [];
      this.registerFilterFunctions();
    } catch(err) {
      log.error('Failed to run one time jobs', err);
    }

    setTimeout(() => {
      this.scheduledJob();
      this.oneTimeJob();
      setInterval(() => {
        this.scheduledJob();
      }, 1000 * 60 * 45); // cleanup every 45 minutes
    }, 1000 * 60 * 5); // first time in 5 mins
  }
}

module.exports = OldDataCleanSensor;
