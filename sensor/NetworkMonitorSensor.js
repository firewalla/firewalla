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

const log = require('../net2/logger.js')(__filename);

const Sensor = require('./Sensor.js').Sensor;

const execFile = require('child-process-promise').execFile;
const f = require('../net2/Firewalla.js');
const fc = require('../net2/config.js');
const extensionManager = require('./ExtensionManager.js')
const rclient = require('../util/redis_manager.js').getRedisClient();
const sysManager = require('../net2/SysManager.js');
const sem = require('./SensorEventManager.js').getInstance();
const Message = require('../net2/Message.js');

const era = require('../event/EventRequestApi.js');
const Alarm = require('../alarm/Alarm.js');
const AlarmManager2 = require('../alarm/AlarmManager2.js');
const alarmManager2 = new AlarmManager2();
const HostManager = require('../net2/HostManager.js');
const hostManager = new HostManager();

const KEY_PREFIX = `metric:monitor`;
const KEY_PREFIX_RAW = `${KEY_PREFIX}:raw`;
const KEY_PREFIX_STAT = `${KEY_PREFIX}:stat`;
const FEATURE_NETWORK_MONITOR = "network_monitor";
const POLICY_KEYNAME = 'network_monitor';
const MONITOR_PING = "ping";
const MONITOR_DNS = "dns";
const MONITOR_HTTP = "http";
const MONITOR_TYPES = [ MONITOR_PING, MONITOR_DNS, MONITOR_HTTP];
const DEFAULT_SYSTEM_POLICY_STATE = true;
const SAMPLE_INTERVAL_MIN = 60;
const SAMPLE_DEFAULT_OPTS = { "manual": false, "saveResult": true }
const JOB_SCOPE_SYSTEM = "system";
const JOB_SCOPE_DEVICE = "device";
const _ = require('lodash');
const Constants = require('../net2/Constants.js');
const fsp = require('fs').promises;


class NetworkMonitorSensor extends Sensor {

  constructor(config) {
    super(config)
    this.adminSwitch = false;
    this.sampleJobs = {};
    this.processJobs = {};
    // scheduledKey -> { scope, target, cfg, active }, tracks what each running job was started with
    // so that a reload can skip jobs whose target/config did not actually change
    this.jobMeta = {};
    this.cachedPolicy = { "system": {}, "devices": {} };
    this.alerts = {};
  }

  /*
  Default config in config.json might have following supported PLACEHOLDERS
  ---------------------------------------------------------------------------
    "NetworkMonitorSensor": {
      "GLOBAL": {
        "clean": {
          "processInterval": 300,
          "expirePeriod": 86400
        }
      },
      "MY_GATEWAYS": {
        "ping": {
          "sampleTick": 1,
          "sampleCount": 20,
          "sampleInterval": 300,
          "minSampleRounds": 30,
          "alarmDelayRTT": 600,
          "alarmDelayLossrate": 60,
          "lossrateLimit": 0.5,
          "tValue": 2.576,
          "processInterval": 3600,
          "expirePeriod": 86400
        }
      },
      "MY_DNSES": {
        "dns": {
          "lookupName": "check.firewalla.com",
          "sampleCount": 5,
          "sampleInterval": 180,
          "minSampleRounds": 30,
          "alarmDelayRTT": 360,
          "alarmDelayLossrate": 30,
          "lossrateLimit": 0.5,
          "tValue": 2.576,
          "processInterval": 3600,
          "expirePeriod": 86400
        }
      },
      "https://check.firewalla.com": {
        "http": {
          "sampleCount": 5,
          "sampleInterval": 180,
          "minSampleRounds": 30,
          "alarmDelayRTT": 360,
          "alarmDelayLossrate": 30,
          "lossrateLimit": 0.5,
          "tValue": 2.576,
          "processInterval": 3600,
          "expirePeriod": 86400
        }
      }
    }
  ----------------------------------------------------------------------------
   */
  loadRuntimeConfig(cfg, intf) {
    let runtimeConfig = {};
    if (cfg) {
      try {
        log.info("Loading runtime network monitor config ...");
        Object.keys(cfg).forEach ( key => {
          switch (key) {
            case "MY_GATEWAYS":
              // only use gateway of WAN that is currently active
              const gw = intf ? sysManager.myGateway(intf) : sysManager.myDefaultGateway();
              if (gw) {
                runtimeConfig[gw] = {...runtimeConfig[gw], ...cfg[key]};
              }
              break;
            case "MY_DNSES": {
              const dnsList = intf ? sysManager.myDNS(intf) : sysManager.myDefaultDns();
              if (dnsList.length > 1) {
                runtimeConfig["MY_DNSES"] = {...runtimeConfig["MY_DNSES"], ...cfg[key]};
                for (const monitorType of Object.keys(runtimeConfig["MY_DNSES"])) {
                  const mtCfg = runtimeConfig["MY_DNSES"][monitorType];
                  if (mtCfg && typeof mtCfg === 'object') {
                    let targets;
                    switch (mtCfg.groupMode) {
                      case "primary":   targets = [dnsList[0]]; break;
                      case "secondary": targets = dnsList.slice(1).length > 0 ? dnsList.slice(1) : dnsList; break;
                      case "combine":
                      default:          targets = dnsList; break;
                    }
                    runtimeConfig["MY_DNSES"][monitorType] = {...mtCfg, groupTargets: targets};
                  }
                }
              } else {
                for (const dns of dnsList) {
                  runtimeConfig[dns] = {...runtimeConfig[dns], ...cfg[key]};
                }
              }
              break;
            }
            default:
              runtimeConfig[key] = {...runtimeConfig[key], ...cfg[key]};
              break;
          }
        });
        log.debug(`input config ${intf ? `of ${intf}` : ""}: `, JSON.stringify(cfg,null,4));
        log.debug(`runtime config ${intf ? `of ${intf}` : ""}: `, JSON.stringify(runtimeConfig,null,4));
      } catch(err) {
        log.error("Failed to load default network monitor config: ", err);
      }
    }
    return runtimeConfig;
  }

  async applyCachedPolicy() {
    log.info("Apply cached policy ... ");
    log.debug("cachedPolicy: ", this.cachedPolicy);
    try {
      const systemPolicy = this.cachedPolicy.system;
      if ( systemPolicy && !_.isEmpty(systemPolicy) ) {
        this.reapplySystemPolicy(systemPolicy);
      }
      for (const mac in this.cachedPolicy.devices) {
        const deviceConfig = this.cachedPolicy.devices[mac]
        this.applyPolicyDevice(deviceConfig.host, deviceConfig.policy.state, deviceConfig.policy.config);
      }
    } catch (err) {
      log.error( "failed to apply cached policy: ", err);
    }
  }

  async globalOn() {
    log.info("run globalOn ...");
    this.adminSwitch = true;
    this.applyCachedPolicy();
  }

  async globalOff() {
    log.info("run globalOff ...");
    this.adminSwitch = false;
    this.applyCachedPolicy();
  }

  async run() {
    
    log.info("run NetworkMonitorSensor ...");

    this.hookFeature(FEATURE_NETWORK_MONITOR);

    sem.on(Message.MSG_SYS_NETWORK_INFO_RELOADED, () => {
      log.info("Schedule reload NetworkMonitorSensor since network info is reloaded");
      try {
        // only need to reapply system policy since MY_GATEWAYS and MY_DNSES may be referred
        const systemPolicy = this.cachedPolicy && this.cachedPolicy.system;
        if (systemPolicy && !_.isEmpty(systemPolicy)) {
          this.reapplySystemPolicy(systemPolicy);
        }
      } catch (err) {
        log.error("Failed to reapply policy of NetworkMonitorSensor after network info is reloaded", err);
      }
    });

    /*
     * apply policy upon policy change or startup
     */
    extensionManager.registerExtension(POLICY_KEYNAME, this, {
      applyPolicy: this.applyPolicy,
      start: this.start,
      stop: this.stop
    });

  }

  /*
   * Re-apply system policy without blindly restarting every job: a job whose target and config
   * are unchanged keeps running with its original timer, so a burst of network reload events
   * (e.g. flapping IPv6 prefix delegation) does not repeatedly cancel it before it ever fires.
   * Only jobs no longer covered by the new policy are stopped.
   */
  reapplySystemPolicy(policy) {
    for (const scheduledKey in this.jobMeta) {
      if (this.jobMeta[scheduledKey].scope === JOB_SCOPE_SYSTEM)
        this.jobMeta[scheduledKey].active = false;
    }
    this.applyPolicySystem(policy);
    for (const scheduledKey of Object.keys(this.jobMeta)) {
      const meta = this.jobMeta[scheduledKey];
      if (meta.scope === JOB_SCOPE_SYSTEM && !meta.active) {
        log.info(`${scheduledKey} is no longer covered by system policy, stop it`);
        this.stopScheduledJob(scheduledKey);
      }
    }
  }

  applyPolicySystem(policy, intfUUID) {
    const state = policy.state;
    const config = policy.config;
    if (intfUUID) {
      const iface = sysManager.getInterfaceViaUUID(intfUUID);
      if (!iface) {
        log.warn(`intferface with uuid ${intfUUID} is not found, will not apply policy on it`);
        return;
      }
      const intf = iface.name;
      log.info(`Apply monitoring policy change with state(${state})${intf ? ` on ${intf}` : ""} and config`, config);

      try {
        const runtimeState = (typeof state === 'undefined' || state === null) ? DEFAULT_SYSTEM_POLICY_STATE : state;
        const runtimeConfig = this.loadRuntimeConfig(config || this.config, intf);
        log.debug("runtimeState: ", runtimeState);
        log.debug("runtimeConfig: ", runtimeConfig);
        Object.keys(runtimeConfig).forEach(targetIP => {
          if (targetIP == "GLOBAL") // GLOBAL job was previously used for cleaning legacy data, it is deprecated as clean job is CPU intensive and legacy data will be automatically cleaned by redis ttl
            return;
          if (runtimeState && this.adminSwitch) {
            this.startMonitorDevice(targetIP, targetIP, runtimeConfig[targetIP], intf, JOB_SCOPE_SYSTEM);
          } else {
            this.stopMonitorDevice(targetIP, intf);
          }
        });
      } catch (err) {
        log.error("failed to apply monitoring policy change: ", err);
      }
    } else {
      const wanConfs = policy.wanConfs || {};
      const wanType = sysManager.getWanType();
      const primaryWanIntf = sysManager.getPrimaryWanInterface();
      const primaryWanUUID = primaryWanIntf && primaryWanIntf.uuid;
      // apply wan specific jobs embedded in wanConfs
      for (const wanIntf of sysManager.getWanInterfaces()) {
        const uuid = wanIntf.uuid;
        if (_.has(wanConfs, uuid))
          this.applyPolicySystem(wanConfs[uuid], uuid);
        else {
          // use global config as a fallback for primary WAN or all wans in load balance mode
          if (uuid === primaryWanUUID || wanType === Constants.WAN_TYPE_LB)
            this.applyPolicySystem(policy, uuid);
        }
      }
    }
    return;
  }

  getCfgNumber(cfg,cfgKey,defValue,minValue) {
    let cfgValue = defValue;
    if ( cfgKey in cfg ) {
      if (cfg[cfgKey] >= minValue) {
        cfgValue = cfg[cfgKey];
      } else {
        cfgValue = minValue;
        log.warn(`${cfgKey} value(${cfg[cfgKey]}) too small, use minimum value(${minValue}) instead`);
      }
    } else {
      log.warn(`${cfgKey} undefined, use default value(${defValue}) instead`);
    }
    return cfgValue;
  }

  // targets and lookup names come from policy and API input, with no shell they only need to stay one non-option argument
  isPlainArg(value) {
    return typeof value === 'string' && /^[^-+@\s]\S*$/.test(value);
  }

  isValidURL(url) {
    return typeof url === 'string' && /^https?:\/\/\S+$/i.test(url);
  }

  // a probe exits non-zero on loss or timeout, its output is still used
  async runProbe(cmd, args) {
    return execFile(cmd, args).catch((err) => {
      log.debug(`${cmd} exited with error on ${args[args.length - 1]}:`, err.message);
      return err;
    });
  }

  getCfgString(cfg,cfgKey,defValue) {
    let cfgValue = defValue;
    if ( cfgKey in cfg && /\S/.test(cfg[cfgKey]) ) {
      cfgValue = cfg[cfgKey];
    } else {
      log.warn(`${cfgKey} undefined or blank, use default value(${defValue}) instead`);
    }
    return cfgValue;
  }

  // resolves to the error result of a test on an interface without carrier or internet, otherwise null
  async checkIntfReady(monitorType, name) {
    if (!await this.isCarrierOn(name)) {
      log.error(`Carrier of interface ${name} is not on, skip ${monitorType} test on it`);
      return {status: `ERROR: carrier of interface ${name} is not on`, data: {}};
    }
    if (!_.get(sysManager.getInterface(name), "ready")) {
      log.error(`Interface ${name} is not ready, skip ${monitorType} test on it`);
      return {status: `ERROR: interface ${name} is not ready`, data: {}};
    }
    return null;
  }

  async samplePing(target, cfg, opts) {
    log.debug(`sample PING to ${target}`, opts);
    log.debug("config: ", cfg);
    if (cfg.groupTargets && cfg.groupTargets.length >= 1) {
      return this.sampleCombined(MONITOR_PING, target, cfg, opts);
    }
    if (!this.isPlainArg(target)) {
      log.error(`invalid ping target ${target}`);
      return {status: "ERROR: invalid target", data: {}};
    }
    try {
      const timeNow = Math.floor(Date.now()/1000);
      const timeSlot = ('sampleInterval' in cfg) ?  (timeNow - timeNow % (cfg.sampleInterval)) : timeNow ;
      cfg.sampleTick = this.getCfgNumber(cfg,'sampleTick',1,0.01);
      cfg.sampleCount = this.getCfgNumber(cfg,'sampleCount',20,1);
      let rtid = 0;
      if (opts.intf) {
        const intf = sysManager.getInterface(opts.intf);
        if (!intf || !_.has(intf, "rtid")) {
          log.error(`Cannot find rtid of interface ${opts.intf}, skip ping test on it`);
          return {status: `ERROR: interface ${opts.intf} is not found`, data: {}};
        }
        const notReady = await this.checkIntfReady(MONITOR_PING, opts.intf);
        if (notReady) return notReady;

        rtid = intf.rtid;
      }
      const args = ["ping", "-i", String(cfg.sampleTick), ...(rtid ? ["-m", String(rtid)] : []), "-c", String(cfg.sampleCount), "-W", "1", "-4", "-n", "--", target];
      const result = await this.runProbe("sudo", args);
      const data = [];
      for (const line of (result && result.stdout || "").split("\n")) {
        const m = !line.includes("DUP!") && line.match(/time=([\d.]+)/);
        if (m) data.push(parseFloat(m[1]));
      }
      return { "status": "OK", "data": await this.recordSampleDataInRedis(MONITOR_PING, target, timeSlot, data, cfg, opts)};
    } catch (err) {
      log.error("failed to sample PING:",err.message);
      return { "status":`ERROR: ${err.message}`, "data": {}};
    }
  }

  async sampleDNS(target, cfg, opts) {
    log.debug(`sample DNS to ${target}`);
    log.debug("config: ", cfg);
    if (cfg.groupTargets && cfg.groupTargets.length >= 1) {
      return this.sampleCombined(MONITOR_DNS, target, cfg, opts);
    }
    cfg.lookupName = this.getCfgString(cfg,'lookupName','github.com');
    if (!this.isPlainArg(target) || !this.isPlainArg(cfg.lookupName)) {
      log.error(`invalid dns target ${target} or lookup name ${cfg.lookupName}`);
      return {status: "ERROR: invalid target or lookupName", data: {}};
    }
    try {
      const timeNow = Math.floor(Date.now()/1000);
      const timeSlot = ('sampleInterval' in cfg) ?  (timeNow - timeNow % (cfg.sampleInterval)) : timeNow ;
      cfg.sampleTick = this.getCfgNumber(cfg,'sampleTick',1,1); // dig does not allow timeout less than 1 second
      let data = [];
      cfg.sampleCount = this.getCfgNumber(cfg,'sampleCount',5,1);
      let bindIP = null;
      if (opts.intf) {
        const notReady = await this.checkIntfReady(MONITOR_DNS, opts.intf);
        if (notReady) return notReady;
        bindIP = sysManager.myIp(opts.intf);
        if (!bindIP) {
          log.error(`Cannot find IP address to bind on interface ${opts.intf}, skip dns test on it`);
          return {status: `ERROR: ip address on interface ${opts.intf} is not found`, data: {}};
        }
      }
      for (let i=0;i<cfg.sampleCount;i++) {
        const args = [`@${target}`, ...(bindIP ? ["-b", bindIP] : []), "+tries=1", `+timeout=${cfg.sampleTick}`, cfg.lookupName];
        const result = await this.runProbe("dig", args);
        const m = (result && result.stdout || "").match(/Query time: (\d+)/);
        if (m) {
          data.push(parseInt(m[1]));
        }
      }
      return { "status": "OK", "data": await this.recordSampleDataInRedis(MONITOR_DNS, target, timeSlot, data, cfg, opts)};
    } catch (err) {
      log.error("failed to sample DNS:",err.message);
      return { "status":`ERROR: ${err.message}`, "data": {}};
    }
  }

  async sampleCombined(monitorType, groupKey, cfg, opts) {
    log.debug(`sample ${monitorType} group with key ${groupKey}, targets: ${cfg.groupTargets}`);
    try {
      const timeNow = Math.floor(Date.now() / 1000);
      const timeSlot = ('sampleInterval' in cfg) ? (timeNow - timeNow % cfg.sampleInterval) : timeNow;
      const singleCfg = Object.assign({}, cfg);
      delete singleCfg.groupTargets;
      const singleOpts = Object.assign({}, opts, { saveResult: false });

      const sampleFn = (target) => {
        switch (monitorType) {
          case MONITOR_PING: return this.samplePing(target, Object.assign({}, singleCfg), singleOpts);
          case MONITOR_DNS:  return this.sampleDNS(target, Object.assign({}, singleCfg), singleOpts);
          case MONITOR_HTTP: return this.sampleHTTP(target, Object.assign({}, singleCfg), singleOpts);
        }
      };
      const results = await Promise.all(cfg.groupTargets.map(sampleFn));
      // no target could be tested, e.g. the WAN is down, that is not a loss
      if (results.every(result => result.status !== "OK"))
        return results[0];

      let combinedLossrate = 1;
      let bestData = [];
      let bestMedian = Infinity;

      for (const result of results) {
        const stat = result && result.data && result.data.stat;
        const lossrate = (stat && stat.lossrate !== undefined) ? stat.lossrate : 1;
        combinedLossrate = parseFloat((combinedLossrate * lossrate).toFixed(4));
        if (stat && stat.median !== undefined && stat.median < bestMedian) {
          bestMedian = stat.median;
          bestData = (result.data && result.data.data) || [];
        }
      }

      return {
        "status": "OK",
        "data": await this.recordSampleDataInRedis(monitorType, groupKey, timeSlot, bestData, cfg, opts, combinedLossrate)
      };
    } catch (err) {
      log.error(`failed to sample ${monitorType} group:`, err.message);
      return { "status": `ERROR: ${err.message}`, "data": {} };
    }
  }

  async sampleHTTP(target, cfg, opts) {
    log.debug(`sample HTTP to ${target}`);
    log.debug("config: ", cfg);
    if (cfg.groupTargets && cfg.groupTargets.length >= 1) {
      return this.sampleCombined(MONITOR_HTTP, target, cfg, opts);
    }
    if (!this.isValidURL(target)) {
      log.error(`invalid http target ${target}`);
      return {status: "ERROR: invalid target", data: {}};
    }
    try {
      const timeNow = Math.floor(Date.now()/1000);
      const timeSlot = ('sampleInterval' in cfg) ?  (timeNow - timeNow % (cfg.sampleInterval)) : timeNow ;
      let data = [];
      cfg.sampleCount = this.getCfgNumber(cfg,'sampleCount',5,1);
      let bindIP = null;
      if (opts.intf) {
        const notReady = await this.checkIntfReady(MONITOR_HTTP, opts.intf);
        if (notReady) return notReady;
        bindIP = sysManager.myIp(opts.intf);
        if (!bindIP) {
          log.error(`Cannot find IP address to bind on interface ${opts.intf}, skip http test on it`);
          return {status: `ERROR: ip address on interface ${opts.intf} is not found`, data: {}};
        }
      }
      for (let i=0;i<cfg.sampleCount;i++) {
        try {
          // body goes to /dev/null so stdout only holds time_total
          const args = ["-sk", "-m", "10", ...(bindIP ? ["--interface", bindIP] : []), "-o", "/dev/null", "-w", "%{time_total}\n", target];
          const result = await this.runProbe("curl", args);
          if (result && result.stdout && result.stdout.trim()) {
            data.push(parseFloat(result.stdout.trim()));
          }
        } catch (err2) {
          log.error("curl command failed:",err2);
        }
      }
      return { "status": "OK", "data": await this.recordSampleDataInRedis(MONITOR_HTTP, target, timeSlot, data,cfg, opts)};
    } catch (err) {
      log.error("failed to sample HTTP:",err.message);
      return { "status":`ERROR: ${err.message}`, "data": {}};
    }
  }

  scheduleSampleJob(monitorType, target, cfg, intf) {
    log.info(`schedule a sample job ${monitorType}${intf ? ` on ${intf}` : ""} with target(${target})`);
    log.debug("config:",cfg);
    let scheduledJob = null;
    // prevent too low value in sample interval, clamp on a copy so that the caller's config object
    // (which is kept in jobMeta and compared against the policy on the next reload) is left intact
    let jobCfg = cfg;
    if (cfg.sampleInterval<SAMPLE_INTERVAL_MIN) {
      log.warn(`sample interval(${cfg.sampleInterval}) too low, using ${SAMPLE_INTERVAL_MIN} instead`);
      jobCfg = Object.assign({}, cfg, {sampleInterval: SAMPLE_INTERVAL_MIN});
    }
    const opts = Object.assign({}, SAMPLE_DEFAULT_OPTS);
    if (intf)
      opts.intf = intf;
    switch (monitorType) {
      case MONITOR_PING: {
        scheduledJob = setInterval(() => {
          this.samplePing(target, jobCfg, opts);
        }, 1000*jobCfg.sampleInterval);
        break;
      }
      case MONITOR_DNS: {
        scheduledJob = setInterval(() => {
          this.sampleDNS(target, jobCfg, opts);
        }, 1000*jobCfg.sampleInterval);
        break;
      }
      case MONITOR_HTTP: {
        scheduledJob = setInterval(() => {
          this.sampleHTTP(target, jobCfg, opts);
        }, 1000*jobCfg.sampleInterval);
        break;
      }
    }
    return scheduledJob;
  }

  async sampleOnce(monitorType, target, cfg, saveResult, intf) {
    if (target === "MY_DNSES") {
      const dnsList = intf ? sysManager.myDNS(intf) : sysManager.myDefaultDns();
      if (!dnsList || dnsList.length === 0)
        return { status: "ERROR: no DNS configured", data: {} };
      if (dnsList.length === 1) {
        target = dnsList[0];
      } else {
        const groupMode = cfg && cfg.groupMode;
        let groupTargets;
        switch (groupMode) {
          case "primary":   groupTargets = [dnsList[0]]; break;
          case "secondary": groupTargets = dnsList.slice(1).length > 0 ? dnsList.slice(1) : dnsList; break;
          case "combine":
          default:          groupTargets = dnsList; break;
        }
        cfg = {...(cfg || {}), groupTargets};
      }
    }
    log.info(`run a sample job ${monitorType}${intf ? ` on ${intf}` : ""} with target(${target})`);
    log.debug("config:",cfg);
    await hostManager.loadPolicyAsync();
    const hostPolicy = hostManager.policy;
    log.debug("hostPolicy:",hostPolicy);
    let mcfg = cfg;
    if ( hostPolicy && hostPolicy[POLICY_KEYNAME] &&
         hostPolicy[POLICY_KEYNAME]['config'] &&
         hostPolicy[POLICY_KEYNAME]['config'][target] &&
         hostPolicy[POLICY_KEYNAME]['config'][target][monitorType] ) {
      mcfg = { ...hostPolicy[POLICY_KEYNAME]['config'][target][monitorType], ...cfg};
      log.info(`input config merged with system policy:`,mcfg);
    } else {
      mcfg = cfg;
      log.warn(`NO applicable system policy on ${target} for ${monitorType}, use input config:`,mcfg);
    }
    const opts = Object.assign({}, SAMPLE_DEFAULT_OPTS, { manual: true });
    if (intf)
      opts.intf = intf;
    if (typeof saveResult == typeof(true))
      opts.saveResult = saveResult;
    let result = {status:"unknown", data:{}};
    switch (monitorType) {
      case MONITOR_PING:
        result = await this.samplePing(target, mcfg, opts);
        break;
      case MONITOR_DNS:
        result = await this.sampleDNS(target, mcfg, opts);
        break;
      case MONITOR_HTTP:
        result = await this.sampleHTTP(target, mcfg, opts);
        break;
    }
    return result;
  }

  startMonitorDevice(key, target, cfg, intf = null, scope = JOB_SCOPE_DEVICE) {
    log.debug(`check monitor jobs of ${key}${intf ? ` on ${intf}` : ""} against target(${target})`);
    log.debug("config: ", cfg);
    if (!cfg) return;
    for ( const monitorType of Object.keys(cfg) ) {
      const scheduledKey = `${key}-${monitorType}${intf ? `-${intf}` : ""}`;
      const mtCfg = cfg[monitorType];
      const meta = this.jobMeta[scheduledKey];
      if ( meta && _.isEqual(meta.target, target) && _.isEqual(meta.cfg, mtCfg) ) {
        // target and config are unchanged, keep the job running as is so its timer is not reset
        log.debug(`${monitorType} on ${key}${intf ? ` on ${intf}` : ""} is running with the same target/config, keep it as is`);
        meta.active = true;
      } else {
        if (meta) {
          log.info(`target/config of ${scheduledKey} changed, rescheduling ...`);
          this.stopScheduledJob(scheduledKey);
        } else {
          log.info(`start monitoring ${key}${intf ? ` on ${intf}` : ""} with target(${target})`);
        }
        this.sampleJobs[scheduledKey] = this.scheduleSampleJob(monitorType, target, mtCfg, intf);
        log.debug(`scheduling process job ${monitorType} on ${key} ...`);
        this.processJobs[scheduledKey] = this.scheduleProcessJob(monitorType, target, mtCfg, intf);
        this.jobMeta[scheduledKey] = { scope, target, cfg: mtCfg, active: true };
      }
    }
  }

  stopScheduledJob(scheduledKey) {
    if ( scheduledKey in this.sampleJobs ) {
      log.debug(`UNscheduling sample job ${scheduledKey} ...`);
      clearInterval(this.sampleJobs[scheduledKey]);
      delete(this.sampleJobs[scheduledKey]);
    }
    if ( scheduledKey in this.processJobs ) {
      log.debug(`UNscheduling process job ${scheduledKey} ...`);
      clearInterval(this.processJobs[scheduledKey]);
      delete(this.processJobs[scheduledKey]);
    }
    delete(this.jobMeta[scheduledKey]);
  }

  stopMonitorDevice(key, intf = null) {
    log.info(`stop monitoring ${key}${intf ? ` on ${intf}` : ""} ...`)
    for ( const monitorType of MONITOR_TYPES ) {
      this.stopScheduledJob(`${key}-${monitorType}${intf ? `-${intf}` : ""}`);
    }
  }

  stopMonitorDeviceAll() {
    log.info(`stop ALL monitoring jobs ...`)
    for (const scheduledKey of _.union(Object.keys(this.sampleJobs), Object.keys(this.processJobs))) {
      this.stopScheduledJob(scheduledKey);
    }
  }

  applyPolicyDevice(host, state, cfg) {
    try {
      log.info(`Apply policy on device ${host.o.mac}/${host.o.ipv4Addr} with state(${state}) and config(${cfg}) ...`);
      const key = host.o.mac;
      if ( state && this.adminSwitch ) {
          // always restart to run with latest config
          this.stopMonitorDevice(key);
          this.startMonitorDevice(key, host.o.ipv4Addr, cfg);
      } else {
          this.stopMonitorDevice(key);
      }
    } catch (err) {
      log.error(`failed to apply policy on device ${host.o.mac}/${host.o.ipv4Addr}: `,err);
    }
  }

  applyPolicy(host, ip, policy) {
    log.info(`Apply network monitor policy with host(${host && host.o && host.o.mac}), ip(${ip})`);
    log.debug("policy: ",policy);
    try {
        if (ip === '0.0.0.0') {
            this.cachedPolicy.system = policy;
            this.reapplySystemPolicy(policy);
        } else {
            if (!host) return;
            if (host.constructor.name === "Host" && policy) {
              this.cachedPolicy.devices[host.o.mac] = {"host":host, "policy": policy};
              this.applyPolicyDevice(host, policy.state, policy.config);
            }
            
        }
    } catch (err) {
        log.error("Got error when applying policy", err);
    }
  }

  async getNetworkMonitorData() {
    log.info("Trying to get network monitor data...")
    try {
      let result = {};
      // TODO: better build a index instead of using scan here
      const scanResults = await rclient.scanResults(`${KEY_PREFIX_RAW}:*`, 10000)
      const rawResults = await rclient.pipelineAndLog(scanResults.map(key => ['hgetall', key]))
      for ( const i in rawResults) {
        const raw = rawResults[i]
        if ( raw ) {
          Object.keys(raw).forEach(k => {
            const obj = JSON.parse(raw[k]);
            raw[k] = {
              stat: obj.stat
            };
          });
          result[scanResults[i]] = raw;
        }
      }
      return result;
    } catch (err) {
      log.error("failed to get network monitor config: ",err.message);
      return {};
    }
  }

  async apiRun(){
    extensionManager.onGet("networkMonitorData", async (msg,data) => {
      return await this.getNetworkMonitorData();
    });

    extensionManager.onCmd("sampleOnce", async (msg,data) => {
      log.debug("data:",data);
      return await this.sampleOnce(data.monitor_type, data.target, data.config, data.save_result, data.intf);
    });
  }

  getMeanMdev(flist) {
    if (flist.length === 0 ) return [0,0];
    const mean = flist.reduce((sum,x) => sum+x, 0)/flist.length;
    const variance = flist.reduce( (variance,curr) => variance + (curr - mean)*(curr - mean),0 )/flist.length;
    const mdev = Math.sqrt(variance);
    return [ mean, mdev ];
  }

  // When the current run of bad samples started, kept in redis to survive a restart. Tests started
  // from the app neither start, extend nor end a run
  async trackBadRun(isBad, metric, monitorType, target, cfg, intfObj, opts) {
    if (opts.manual) return null;
    const key = `${Constants.REDIS_KEY_MONITOR_BAD_SINCE}:${monitorType}:${target}${intfObj ? `:${intfObj.uuid}` : ""}:${metric}`;
    if (!isBad) {
      await rclient.delAsync(key);
      return null;
    }
    // samples further apart than this are not one run. 300s more, as a restart delays the next sample by minutes
    const ttl = Math.ceil(2.5 * cfg.sampleInterval) + 300;
    await rclient.setAsync(key, Date.now(), "NX", "EX", ttl);
    await rclient.expireAsync(key, ttl);
    return Number(await rclient.getAsync(key));
  }

  async checkRTT(monitorType, target, cfg, mean, intfObj, opts) {
    const statRediskey = `${KEY_PREFIX_STAT}:${monitorType}:${target}${intfObj ? `:${intfObj.uuid}` : ""}`;
    const alertKey = statRediskey+":rtt";
    try {
      const [overallMean, overallMdev] = await rclient.hmgetAsync(statRediskey, "mean", "mdev");
      if (overallMean===null||overallMdev===null) {
        log.info("no stat data yet in ",statRediskey);
        return;
      }
      // t-score: 1.960(95%) 2.576(99%)
      const meanLimit = Number(overallMean) + cfg.tValue * Number(overallMdev);
      const minAlarmLatencyMs = cfg.hasOwnProperty("minAlarmLatencyMs") && Number(cfg.minAlarmLatencyMs) || 50;
      const minAlarmLatencyMultiplier = cfg.hasOwnProperty("minAlarmLatencyMultiplier") && Number(cfg.minAlarmLatencyMultiplier) || 4;
      log.debug(`Checking RTT with alertKey(${alertKey}) mean(${mean}) meanLimit(${meanLimit}) ${intfObj ? `on ${intfObj.name}` : ""}`);
      // suppress alarm if sample latency is not significant
      if ( mean > meanLimit && (mean >= minAlarmLatencyMs || mean >= minAlarmLatencyMultiplier * overallMean)) {
        log.warn(`RTT value(${mean}) is over limit(${meanLimit}) in ${alertKey}`);
        if ( ! (this.alerts.hasOwnProperty(alertKey)) ) {
          this.alerts[alertKey] = setTimeout(() => {
            // ONLY sending alarm in Dev
            if ( f.isDevelopmentVersion() && fc.isFeatureOn(`${FEATURE_NETWORK_MONITOR}_alarm`) ) {
              log.info(`sending alarm on ${alertKey} for RTT mean(${mean}) over meanLimit(${meanLimit})`);
              let alarmDetail = {
                  "p.monitorType": monitorType,
                  "p.target": target,
                  "p.rttLimit": meanLimit,
                  "p.rtt": mean
              }
              if (intfObj)
                alarmDetail["p.intf.uuid"] = intfObj.uuid;
              if ( monitorType === 'dns' ) {
                alarmDetail["p.lookupName"] = cfg.lookupName;
              }
              const alarm = new Alarm.NetworkMonitorRTTAlarm(new Date() / 1000, null, alarmDetail);
              alarmManager2.enqueueAlarm(alarm);
            }
          }, cfg.alarmDelayRTT*1000)
          log.debug(`prepare alert on ${alertKey} to send in ${cfg.alarmDelayRTT} seconds, alerts=`,this.alerts);
        }
        // ALWAYS sending event
        let labels = {
          "target":target,
          "rtt":mean,
          "rttLimit":meanLimit
        }
        if (intfObj) {
          labels.wan_intf_uuid = intfObj.uuid;
          labels.wan_intf_name = intfObj.name;
        }
        if ( monitorType === 'dns' ) {
          labels.lookupName = cfg.lookupName;
        }
        const badSince = await this.trackBadRun(true, "rtt", monitorType, target, cfg, intfObj, opts);
        if (badSince)
          labels.bad_since = badSince;
        era.addActionEvent(`${monitorType}_RTT`,1,labels);
      } else {
        if (this.alerts.hasOwnProperty(alertKey)) {
          clearTimeout(this.alerts[alertKey]);
          delete this.alerts[alertKey];
        }
        await this.trackBadRun(false, "rtt", monitorType, target, cfg, intfObj, opts);
      }

    } catch (err) {
      log.error(`failed to check RTT of ${monitorType}:${target},`,err);
    }
  }

  async checkLossrate(monitorType, target, cfg, lossrate, intfObj, opts) {
    const alertKey = `${KEY_PREFIX_STAT}:${monitorType}:${target}:lossrate${intfObj ? `:${intfObj.uuid}` : ""}`;
    try {
      log.debug(`Checking lossrate(${lossrate}) against lossrateLimit(${cfg.lossrateLimit}) with alertKey(${alertKey}) ${intfObj ? `on ${intfObj.name}` : ""}`);
      if ( lossrate > cfg.lossrateLimit ) {
        log.warn(`Loss rate (${lossrate}) is over limit(${cfg.lossrateLimit}) in ${alertKey}`);
        if ( ! this.alerts.hasOwnProperty(alertKey) ) {
          this.alerts[alertKey] = setTimeout(() => {
            // ONLY sending alarm in Dev
            if ( f.isDevelopmentVersion() && fc.isFeatureOn(`${FEATURE_NETWORK_MONITOR}_alarm`) ) {
              log.info(`sending alarm on ${alertKey} for lossrate(${lossrate}) over lossrateLimit(${cfg.lossrateLimit})`);
              let alarmDetail = {
                "p.monitorType": monitorType,
                "p.target": target,
                "p.lossrateLimit": cfg.lossrateLimit,
                "p.lossrate": lossrate
              }
              if (intfObj)
                alarmDetail["p.intf.uuid"] = intfObj.uuid;
              if ( monitorType === 'dns' ) {
                alarmDetail["p.lookupName"] = cfg.lookupName;
              }
              const alarm = new Alarm.NetworkMonitorLossrateAlarm(new Date() / 1000, null, alarmDetail);
              alarmManager2.enqueueAlarm(alarm);
            }
          }, cfg.alarmDelayLossrate*1000)
          log.debug(`prepare alert on ${alertKey} to send in ${cfg.alarmDelayLossrate} seconds, alerts=`,this.alerts);
        }
        // ALWAYS sending event
        let labels = {
          "target":target,
          "lossrate":lossrate,
          "lossrateLimit":cfg.lossrateLimit
        }
        if (intfObj) {
          labels.wan_intf_uuid = intfObj.uuid;
          labels.wan_intf_name = intfObj.name;
        }
        if ( monitorType === 'dns' ) {
          labels.lookupName = cfg.lookupName;
        }
        const badSince = await this.trackBadRun(true, "lossrate", monitorType, target, cfg, intfObj, opts);
        if (badSince)
          labels.bad_since = badSince;
        era.addActionEvent(`${monitorType}_lossrate`,1,labels);
      } else {
        if (this.alerts.hasOwnProperty(alertKey)) {
          clearTimeout(this.alerts[alertKey]);
          delete this.alerts[alertKey];
        }
        await this.trackBadRun(false, "lossrate", monitorType, target, cfg, intfObj, opts);
      }
    } catch (err) {
      log.error(`failed to check loss rate of ${monitorType}:${target},`,err);
    }
  }

  async recordSampleDataInRedis(monitorType, target, timeSlot, data, cfg, opts, lossrateOverride = undefined) {
    const count = cfg.sampleCount;
    let intfObj = null;
    if (opts.intf) {
      intfObj = sysManager.getInterface(opts.intf);
      if (!intfObj || !intfObj.uuid) {
        log.error(`Interface ${intfObj} is not found, cannot record sample data`);
        return;
      }
    }
    const redisKey = `${KEY_PREFIX_RAW}:${monitorType}:${target}${intfObj ? `:${intfObj.uuid}` : ""}`;
    let result = null;
    log.debug(`record sample data(${JSON.stringify(data,null,4)}) in ${redisKey} at ${timeSlot}`);
    try {
      const dataSorted = [...data].sort( (a,b) => {
        return a-b
      })
      const l = dataSorted.length;
      if (l === 0) {
        // no data, 100% loss (or combined lossrate if overridden)
        const lossrate = (lossrateOverride !== undefined) ? parseFloat(lossrateOverride.toFixed(4)) : 1;
        if (!opts || opts.saveResult !== false)
          this.checkLossrate(monitorType, target, cfg, lossrate, intfObj, opts);
        result = {
          "data": data,
          "manual": (opts && opts.manual) ? opts.manual : false,
          "stat" : {
            "lossrate"  : lossrate
          }
        }
      } else {
        const [mean,mdev] = this.getMeanMdev(data);
        if (!opts || opts.saveResult !== false)
          this.checkRTT(monitorType, target, cfg, mean, intfObj, opts);
        const lossrate = (lossrateOverride !== undefined)
          ? parseFloat(lossrateOverride.toFixed(4))
          : parseFloat(Number((count-data.length)/count).toFixed(4));
        if (!opts || opts.saveResult !== false)
          this.checkLossrate(monitorType, target, cfg, lossrate, intfObj, opts);
        result = {
          "data": data,
          "manual": (opts && opts.manual) ? opts.manual : false,
          "stat" : {
            "median": parseFloat(((l%2 === 0) ? (dataSorted[l/2-1]+dataSorted[l/2])/2 : dataSorted[(l-1)/2]).toFixed(1)),
            "min"   : parseFloat(dataSorted[0].toFixed(1)),
            "max"   : parseFloat(dataSorted[l-1].toFixed(1)),
            "mean"  : parseFloat(mean.toFixed(1)),
            "lossrate"  : lossrate
          }
        }
      }
      if (!opts || opts.saveResult !== false) {
        const resultJSON = JSON.stringify(result);
        log.debug(`record result in ${redisKey} at ${timeSlot}: ${resultJSON}`);
        await rclient.hsetAsync(redisKey, timeSlot, resultJSON);
        await rclient.expireAsync(redisKey, 2 * cfg.expirePeriod);
      }
    } catch (err) {
      log.error(`failed to record sample data of ${monitorType} for ${target}:`, err);
    }
    return result;
  }

  async processJob(monitorType,target,cfg, intf) {
    log.debug(`start process ${monitorType} data for ${target}`);
    log.debug("config: ", cfg);
    let intfObj = null;
    if (intf) {
      intfObj = sysManager.getInterface(intf);
      if (!intfObj) {
        log.error(`Cannot find interface ${intf}, skip process job on it`);
        return;
      }
    }
    try {
      const expireTS = Math.floor(Date.now()/1000) - cfg.expirePeriod;
      const scanKey = `${KEY_PREFIX_RAW}:${monitorType}:${target}${intfObj ? `:${intfObj.uuid}` : ""}`;
      let allMeans = [];
      let allLossrates = [];
      let scanCursor = 0;
      log.debug("expireTS=",expireTS);
      log.debug("scanKey=",scanKey);
      while ( true ) {
        const scanResult = await rclient.hscanAsync(scanKey,scanCursor);
        log.debug("scanResult:",scanResult);
        if ( !scanResult ) {
          log.error(`hscan on key(${scanKey}) failed at cursor(${scanCursor}) with invalid result`);
          break;
        }
        for ( let i=0; i<scanResult[1].length; i+=2) {
          const ts = scanResult[1][i];
          if ( ts < expireTS ) { // clean expired data
            log.debug(`deleting expired(${ts}>${expireTS}) data`);
            await rclient.hdelAsync(scanKey, ts);
          } else { // collect effective data to calculate stats
            const result_json = scanResult[1][i+1];
            log.debug(`scanKey=${scanKey}, ts=${ts}, result_json=${result_json}`);
            const result = JSON.parse(result_json);
            if (result && result.stat) {
              log.debug(`collect data of ${scanKey} at ${ts}`);
              // choose mean for overall stats for estimation
              if ( result.stat.mean ) {
                allMeans.push(parseFloat(result.stat.mean));
              }
              if ( result.stat.lossrate ) {
                allLossrates.push(parseFloat(result.stat.lossrate));
              }
              log.debug("allMeans.length:",allMeans.length);
              log.debug("allLossrates.length:",allLossrates.length);
            }
          }
        }
        scanCursor = parseInt(scanResult[0]);
        if ( scanCursor === 0 ) break; // scan finishes when cursor back to 0
      }

      // calcualte and record stats
      allMeans.sort((a,b) => a-b );
      const l = allMeans.length
      if (l >= cfg.minSampleRounds) {
        const statKey = `${KEY_PREFIX_STAT}:${monitorType}:${target}${intfObj ? `:${intfObj.uuid}` : ""}`;
        const [mean,mdev] = this.getMeanMdev(allMeans);
        const [lrmean,lrmdev] = this.getMeanMdev(allLossrates);
        log.debug("record stat data at ",statKey);
        await rclient.hsetAsync(statKey, "min", parseFloat(allMeans[0].toFixed(1)));
        await rclient.hsetAsync(statKey, "max", parseFloat(allMeans[l-1].toFixed(1)));
        await rclient.hsetAsync(statKey, "median", parseFloat(((l%2 === 0) ? (allMeans[l/2-1]+allMeans[l/2])/2 : allMeans[(l-1)/2]).toFixed(1)));
        await rclient.hsetAsync(statKey, "mean", parseFloat(mean.toFixed(1)));
        await rclient.hsetAsync(statKey, "mdev", parseFloat(mdev.toFixed(1)));
        await rclient.hsetAsync(statKey, "lrmean", parseFloat(lrmean.toFixed(4)));
        await rclient.hsetAsync(statKey, "lrmdev", parseFloat(lrmdev.toFixed(4)));
        await rclient.expireAsync(statKey, 2 * cfg.expirePeriod);
      } else {
        log.warn(`not enough rounds(${l} < ${cfg.minSampleRounds}) of sample data to calcualte stats`);
      }
    } catch (err) {
      log.error(`failed to process data of ${monitorType} for target(${target}): `,err);
    }
  }

  scheduleProcessJob(monitorType, target, cfg, intf) {
    log.info(`scheduling process job for ${monitorType}${intf ? ` on ${intf}` : ""} with target(${target})`);
    log.debug("config: ",cfg);
    const scheduledJob = setInterval(() => {
      this.processJob(monitorType, target, cfg, intf);
    }, 1000*cfg.processInterval);
    return scheduledJob;
  }

  async isCarrierOn(intf) {
    return fsp.readFile(`/sys/class/net/${intf}/carrier`, {encoding: "utf8"}).then(content => content.trim() === "1").catch((err) => false);
  }
}

module.exports = NetworkMonitorSensor;
