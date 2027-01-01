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
const net = require('net')

const log = require('./logger.js')(__filename);

const rclient = require('../util/redis_manager.js').getRedisClient()
const MessageBus = require('./MessageBus.js');
const messageBus = new MessageBus('info')

const { exec, execFile } = require('child-process-promise')

const ipset = require('./Ipset.js');
const _ = require('lodash');

const timeSeries = require('../util/TimeSeries.js').getTimeSeries()
const util = require('util');
const getHitsAsync = util.promisify(timeSeries.getHits).bind(timeSeries)

const platformLoader = require('../platform/PlatformLoader.js');
const platform = platformLoader.getPlatform();

const spoofer = require('./Spoofer')
const sysManager = require('./SysManager.js');
const { localDayStart } = require('../util/TimeSlot.js');
const { omitSecrets, getLocalDomainSuffix } = require('../util/util.js');
const flowUtil = require('./FlowUtil.js');
const DNSManager = require('./DNSManager.js');
const dnsManager = new DNSManager('error');
const FlowAggrTool = require('./FlowAggrTool');
const flowAggrTool = new FlowAggrTool();

const FireRouter = require('./FireRouter.js');
const fwapc = require('./fwapc.js');

const Host = require('./Host.js');

const FRPManager = require('../extension/frp/FRPManager.js')
const fm = new FRPManager()
const frp = fm.getSupportFRP()

const sem = require('../sensor/SensorEventManager.js').getInstance();
const sensorLoader = require('../sensor/SensorLoader.js');
const { countUniqueDests, countUniqueDestFields, effectiveBlockStatsSettings } = require('../sensor/BlockStatsFilter.js');

const AlarmManager2 = require('../alarm/AlarmManager2.js');
const ActionOpData = require('../lib/ActionOpData.js');
const alarmManager2 = new AlarmManager2();

const PolicyManager2 = require('../alarm/PolicyManager2.js');
const policyManager2 = new PolicyManager2();

const ExceptionManager = require('../alarm/ExceptionManager.js');
const exceptionManager = new ExceptionManager();

const sm = require('./SpooferManager.js')

const modeManager = require('./ModeManager.js');
const Mode = require('./Mode.js');

const f = require('./Firewalla.js');

const license = require('../util/license.js')

const fConfig = require('./config.js').getConfig();

const fc = require('./config.js')

const asyncNative = require('../util/asyncNative.js');
const Ranges = require('../util/Ranges.js');

const HostTool = require('../net2/HostTool.js')
const hostTool = new HostTool()

const tokenManager = require('../util/FWTokenManager.js');
const Bone = require('../lib/Bone.js');
const country = require('../extension/country/country.js');
const VPNClient = require('../extension/vpnclient/VPNClient.js');
const vpnClientEnforcer = require('../extension/vpnclient/VPNClientEnforcer.js');

const DNSTool = require('../net2/DNSTool.js')
const dnsTool = new DNSTool()

const NetworkProfileManager = require('./NetworkProfileManager.js');
const TagManager = require('./TagManager.js');
const IdentityManager = require('./IdentityManager.js');
const VirtWanGroupManager = require('./VirtWanGroupManager.js');

const CategoryUpdater = require('../control/CategoryUpdater.js');
const categoryUpdater = new CategoryUpdater();

const Dnsmasq = require('../extension/dnsmasq/dnsmasq.js');
const dnsmasq = new Dnsmasq();

const fs = require('fs');

const freeradius = require("../extension/freeradius/freeradius.js");
const SysInfo = require('../extension/sysinfo/SysInfo.js');

const INACTIVE_TIME_SPAN = 60 * 60 * 24 * 7;
// matches EventSummarySensor's RETENTION_SECS (7 days), but counted in local calendar days
const EVENT_SUMMARY_RETENTION_DAYS = 7;
const EVENT_SUMMARY_MAX_RECORDS = 50; // per bucket, this is inlined in every init response
const NETWORK_METRIC_PREFIX = "metric:throughput:stat";
// block stats inlined in every init response, per entry
const BLOCK_STATS_INIT_MAX_IDENTITIES = 5;
const BLOCK_STATS_INIT_MAX_DESTS = 5;
// daily inbound block records inlined in every init response, per day
const DAILY_INBOUND_BLOCK_INIT_RECORDS = 10;

// the n records with the highest cnt, without reordering the input
function topByCnt(records, n) {
  return records.slice().sort((a, b) => b.cnt - a.cnt).slice(0, n);
}

let instance = null;
const sclient = require('../util/redis_manager.js').getSubscriptionClient();
const Message = require('../net2/Message.js');
const moment = require('moment-timezone/moment-timezone.js');
moment.tz.load(require('../vendor_lib/moment-tz-data.json'));

const eventApi = require('../event/EventApi.js');
const Metrics = require('../extension/metrics/metrics.js');
const Constants = require('./Constants.js');
const ethCounters = require('./EthCounters.js');
const TAG_RULE_PREFIXES = Object.values(Constants.TAG_TYPE_MAP).map(t => t.ruleTagPrefix);
const { Rule } = require('./Iptables.js');
const iptc = require('../control/IptablesControl.js');
const QoS = require('../control/QoS.js');
const Monitorable = require('./Monitorable.js')
const AsyncLock = require('../vendor_lib/async-lock');
const TimeUsageTool = require('../flow/TimeUsageTool.js');
const NetworkProfile = require('./NetworkProfile.js');
const KernelCrashMonitor = require('./KernelCrashMonitor.js');
const lock = new AsyncLock();
const scheduler = require('../util/scheduler.js');
// one expiry run can announce more devices than the default 1000 pending, bounded by its per-network cap
const expiryLock = new AsyncLock({ maxPending: Infinity });
const blockControl = require('../control/BlockControl.js');

// Firewalla gear sends its MAC as the chassis ID, with type mac or local
function isFirewallaLldpNeighbor(entry) {
  return _.isPlainObject(entry) && ['mac', 'local'].includes(String(entry.chassis_type).toLowerCase())
    && /^20:6d:31(:[0-9a-f]{2}){3}$/i.test(String(entry.chassis_id).trim());
}

module.exports = class HostManager extends Monitorable {
  constructor() {
    if (!instance) {
      super({})
      this.hosts = {}; // all, active, dead, alarm
      this.hostsdb = {};
      this.hosts.all = [];
      this.spoofing = true;

      // make sure cached host is created/deleted in all processes
      messageBus.subscribe("DiscoveryEvent", "Device:Create", null, (channel, type, mac, obj) => {
        this.createHost(obj, !f.isMain()).catch(err => {
          log.error('Error creating host', err, obj)
        })
      })
      messageBus.subscribe("DiscoveryEvent", "Device:Delete", null, async (channel, type, mac, obj) => {
        // an expiry run announces its devices at once, tear those down one at a time
        if (obj && obj.mac)
          await expiryLock.acquire('DEVICE_EXPIRY', () => this.removeHost(mac, obj))
        else
          await this.removeHost(mac)
      })

      // updates hostsdb when host is updated
      messageBus.subscribe('Host:Updated', null, null, async (channel, mac, id, obj) => {
        let host = this.getHostFastByMAC(mac)
        // once we are confident everything is in sync, we might be able to get rid of getHostsAsync()
        if (!host) {
          host = await this.getHostAsync(mac).catch(err => {
            log.error('Failed to get host on Host:Updated', err, obj)
          })
          if (!host) return
        }

        this.syncV4DB(host, obj && obj.ipv4Addr)
        this.syncV6DB(host)
      })

      sclient.subscribe(Message.MSG_SYS_TIMEZONE_RELOADED);

      // ONLY register for these events in FireMain process
      if(f.isMain()) {
        this.qosGate = new scheduler.ChangeGate("HostManager", () => this.qosInputs(), () => sysManager.isInputGateOn());
        sem.once('IPTABLES_READY', async () => {
          try {
            await this.getHostsAsync()
            this.scheduleApplyPolicy()
          } catch(err) {
            log.error('Failed to initalize system', err)
          }

          sem.on(Message.MSG_SYS_NETWORK_INFO_RELOADED, async () => {
            this.qosGate.touch();
            await this.qosGate.run(async () => {
              // global qos config will be applied to default WAN, need to re-apply in case of network change
              if (this.policy && _.has(this.policy, "qos"))
                await this.qos(this.policy.qos);

              if (this.policy && _.has(this.policy, "app"))
                await this.app(this.policy.app);
            });
          })

          setInterval(() => this.validateSpoofs(), 5 * 60 * 1000)
        })

        // beware that MSG_SYS_NETWORK_INFO_RELOADED will trigger scan from sensors and thus generate Scan:Done event
        // getHosts will be invoked here to reflect updated hosts information
        log.info("Subscribing Scan:Done event...")
        messageBus.subscribe("DiscoveryEvent", "Scan:Done", null, async (channel, type, ip, obj) => {
          if (!sysManager.isIptablesReady()) {
            log.warn(channel, type, "Iptables is not ready yet, skipping...");
            return;
          }
          log.info("New Host May be added rescan");
          const result = await this.getHostsAsync()
          if (!result || !_.isArray(result)) return

          await asyncNative.eachLimit(result, 30, async host => {
            try {
              await host.updateHostsFile()
            } catch(err) {
              log.error(`Failed to update hosts file for ${JSON.stringify(host)}`, err);
            }
          })
        });

        this.keepalive();
        setInterval(()=>{
          this.keepalive();
        },1000*60*5);
      }

      this.loadWifiSDAddr()
      if (f.isApi()) {
        sem.on(Message.MSG_SYS_NETWORK_INFO_RELOADED, () => {
          this.loadWifiSDAddr()
        })

        // API depends on these lists, also FireApi initializes faster
        this.buildsHostLists()
      }

      instance = this;
    }
    return instance;
  }

  async buildsHostLists() {
    try {
      const hosts = await this.getHostsAsync({includeInactiveHosts: true})
      const activeHosts = []
      const dhcpconf = []
      const pinned = []
      for (const host of hosts) {
        if (host.o.lastActiveTimestamp || host.o.firstFoundTimestamp)
          activeHosts.push(host.o.lastActiveTimestamp || host.o.firstFoundTimestamp, host.getGUID())

        if (await this._hasDHCPReservation(host.o))
          dhcpconf.push(host.getGUID())
        if (host.o.pinned)
          pinned.push(host.getGUID())
      }
      if (activeHosts.length)
        await rclient.zaddAsync(Constants.REDIS_KEY_HOST_ACTIVE, activeHosts)
      if (dhcpconf.length)
        await rclient.saddAsync(Constants.REDIS_KEY_HOST_DHCPCONF, dhcpconf)
      if (pinned.length)
        await rclient.saddAsync(Constants.REDIS_KEY_HOST_PINNED, pinned)
    } catch(err) {
      log.error('Failed to build host lists', err)
    }
  }

  async loadWifiSDAddr() {
    this.wifiSDAddresses = await rclient.smembersAsync('sys:wifiSD:addresses').catch(()=>[])
      .map(mac => mac.toUpperCase())
  }

  async save() { /* do nothing */ }

  async keepalive() {
    const mode = await modeManager.mode();
    // keepalive ping devices' IPv6 addresses to keep bitbridge6 working properly, no need to do this in other modes
    if (mode !== Mode.MODE_AUTO_SPOOF)
      return;
    log.info("HostManager:Keepalive");
    for (let i in this.hostsdb) {
      if (i.startsWith("host:mac")) {
        let _h = this.hostsdb[i];
        _h.keepalive();
      }
    }
  }

  async validateSpoofs() {
    const flag = await Mode.isSpoofModeOn();
    if (!flag) return

    const allIPv6Addrs = [];
    const allIPv4Addrs = [];
    for (let h in this.hostsdb) {
      let hostbymac = this.hostsdb[h];
      if (hostbymac && h.startsWith("host:mac")) {
        if (Array.isArray(hostbymac.ipv6Addr) && !hostbymac.ipv6Addr.some(ip => sysManager.isMyIP6(ip))) {
          allIPv6Addrs.push(... hostbymac.ipv6Addr);
        }
        if (hostbymac.o.ipv4Addr && !sysManager.isMyIP(hostbymac.o.ipv4Addr)) {
          allIPv4Addrs.push(hostbymac.o.ipv4Addr);
        }
      }
    }
    spoofer.validateV6Spoofs(allIPv6Addrs);
    spoofer.validateV4Spoofs(allIPv4Addrs);
  }

  async basicDataForInit(json, options) {
    let networkinfo = sysManager.getDefaultWanInterface();
    if (networkinfo && networkinfo.gateway === null) {
      delete networkinfo.gateway;
    }

    json.network = _.omit(networkinfo, ["subnetAddress4", "subnetAddress6"]);

    sysManager.updateInfo();

    if(f.isDocker() &&
      ! options.simulator &&
      fConfig.docker &&
      fConfig.docker.hostIP
    ) {
      // if it is running inside docker, and app is not from simulator
      // use docker host as the network ip
      json.network.ip_address = fConfig.docker.hostIP;
    }

    json.cpuid = platform.getBoardSerial();
    json.uptime = process.uptime();

    if(sysManager.language) {
      json.language = sysManager.language;
    } else {
      json.language = 'en'
    }

    json.releaseType = f.getReleaseType()
    if (platform.isFireRouterManaged())
      json.firmwareReleaseType = await FireRouter.getReleaseType();

    if(sysManager.timezone) {
      json.timezone = sysManager.timezone;
    }

    json.features = { // do not change these settings, it will impact how app works
      archiveAlarm: true,
      alarmMoreItems: true,
      ignoreAlarm: true,
      reportAlarm: true,
      [ActionOpData.APP_FEATURE]: true
    }

    json.runtimeFeatures = fc.getFeatures()
    json.runtimeDynamicFeatures = fc.getDynamicFeatures()

    if(f.isDocker()) {
      json.docker = true;
    }

    let branch = f.getBranch()
    if(branch === "master") {
      json.isBeta = true
    } else {
      json.isBeta = false
    }

    json.updateTime = Date.now();
    if (f.isApi()) {
      const SSH = require('../extension/ssh/ssh.js');
      const ssh = new SSH();
      const obj = await ssh.loadPassword();
      json.ssh = obj && obj.password;
      json.sshTs = obj && obj.timestamp;
    }
    if (sysManager.sysinfo.oper && sysManager.sysinfo.oper.LastScan) {
      json.lastscan = sysManager.sysinfo.oper.LastScan;
    }
    json.systemDebug = sysManager.isSystemDebugOn();
    json.version = sysManager.config.version;
    if (_.isNumber(json.version)) {
      let exp = 0;
      while (!Number.isInteger(json.version * Math.pow(10, exp)) && exp < 10)
        exp++;
      json.versionStr = sysManager.config.versionStr || json.version.toFixed(Math.max(exp, 3));
    }
    json.longVersion = f.getLongVersion(json.versionStr || json.version);
    json.lastCommitDate = f.getLastCommitDate()
    json.device = "Firewalla (beta)"
    json.publicIp = sysManager.publicIp;
    json.publicIp6s = sysManager.publicIp6s;
    json.ddns = sysManager.ddns;
    if (sysManager.sysinfo && sysManager.sysinfo[sysManager.config.monitoringInterface2])
      json.secondaryNetwork = sysManager.sysinfo && sysManager.sysinfo[sysManager.config.monitoringInterface2];
    json.remoteSupport = frp.started;
    json.model = platform.getName();
    json.variant = await platform.getVariant();
    json.branch = f.getBranch();
    if(frp.started && f.isApi()) {
      json.remoteSupportStartTime = frp.startTime;
      json.remoteSupportEndTime = frp.endTime;
      json.remoteSupportConnID = frp.port + ""
      json.remoteSupportPassword = json.ssh
    }
    json.license = sysManager.license;
    if(!json.license) {
      json.license = license.getLicense()
    }
    json.ept = sysManager.ept;
    // The encipher (ept) token itself is stripped from init (Bone.getSysept); the
    // app only needs its type to tell the legacy scheme from the new kid-based one.
    const eptTokenType = Bone.getEptTokenType();
    if (eptTokenType) json.eptTokenType = eptTokenType;
    if (sysManager.publicIp) {
      json.publicIp = sysManager.publicIp;
    }
    if (sysManager.publicIps) {
      json.publicIps = sysManager.publicIps;
    }
    if (sysManager.upgradeEvent) {
      json.upgradeEvent = sysManager.upgradeEvent;
    }
    const sysInfo = await SysInfo.getSysInfo();
    json.no_auto_upgrade = sysInfo.no_auto_upgrade
    json.distCodename = sysInfo.distCodename;
    json.osUptime = sysInfo.osUptime;
    json.fanSpeed = await platform.getFanSpeed();
    json.kernelVersion = sysInfo.kernelVersion;
    if (sysInfo.usbInfo) // absent if the USB bus cannot be listed, which is not the same as nothing plugged in
      json.usbInfo = sysInfo.usbInfo;
    if (sysInfo.dockerEmmcUsage && sysInfo.dockerEmmcUsage.length > 0)
      json.dockerEmmcUsage = sysInfo.dockerEmmcUsage;
    const cpuUsageRecords = await rclient.zrangebyscoreAsync(Constants.REDIS_KEY_CPU_USAGE, Date.now() / 1000 - 60, Date.now() / 1000).map(r => JSON.parse(r));
    json.sysMetrics = {
      memUsage: sysInfo.realMem,
      totalMem: sysInfo.totalMem,
      load1: sysInfo.load1,
      load5: sysInfo.load5,
      load15: sysInfo.load15,
      diskInfo: sysInfo.diskInfo,
      cpuUsage1: cpuUsageRecords
    }
  }

  async hostsToJson(hosts, options = {}) {
    // no key, no hmid
    const pseudonymizer = await flowUtil.getMacPseudonymizerOrNull();
    let _hosts = [];
    for (const host of hosts) {
      const json = host.toJson();
      if (pseudonymizer && json.mac) json.hmid = pseudonymizer.pseudonymize(json.mac);
      _hosts.push(json);
    }
    if (platform.isFireRouterManaged()) {
      await this.enrichSTAInfo(_hosts);
      await this.enrichApInfo(_hosts);
    }

    // Reduce json size of init response
    if (!options.includeScanResults) {
      return _hosts
    }
    await Promise.all(_hosts.map(async host => {
      await this.enrichWeakPasswordScanResult(host, "mac");
      await this.enrichNseScanResult(host, "mac", "suspect");
    }));
    return _hosts
  }

  // if staStatus is unavailable, no changes to avoid flapping on transient failures
  async _getAllSTAStatus() {
    const staStatus = await fwapc.getAllSTAStatus().catch((err) => {
      log.error(`Failed to get STA status from fwapc`, err.message);
      return null;
    });
    return _.isObject(staStatus) ? staStatus : null;
  }

  async enrichSTAInfo(hosts) {
    const staStatus = await this._getAllSTAStatus();
    for (const host of hosts) {
      const mac = host.mac;
      if (staStatus && mac && staStatus[mac])
        host.staInfo = staStatus[mac];
      await this._validateAutoGroup(host, staStatus);
    }
  }

  // host json of a single device, drops a stale autoGroup like enrichSTAInfo does
  async validateAutoGroup(host) {
    if (!host.autoGroup)
      return;
    await this._validateAutoGroup(host, await this._getAllSTAStatus());
  }

  async _validateAutoGroup(host, staStatus) {
    if (!host.autoGroup)
      return;
    const mac = host.mac;
    const hostObj = this.getHostFastByMAC(mac);
    // without staStatus the connection is unknown, only a deleted group is dropped
    if (!staStatus) {
      if (hostObj && await hostObj.resetAutoGroupIfTagGone())
        delete host.autoGroup;
      else if (hostObj && hostObj.o.autoGroup)
        host.autoGroup = hostObj.o.autoGroup;
      return;
    }
    const autoGroup = hostObj && await hostObj.getHostAutoGroup(staStatus[mac]);
    if (autoGroup) {
      host.autoGroup = autoGroup;
      if (staStatus[mac]) // refresh autoGroup ts if still connected
        await hostObj.touchAutoGroup(autoGroup);
    } else {
      delete host.autoGroup;
    }
  }

  async enrichApInfo(hosts) {
    const apStatus = await fwapc.getAssetsStatus().catch((err) => {
      log.error(`Failed to get ap status from fwapc`, err.message);
      return null;
    });

    await this._enrichApInfo(hosts, apStatus);
  }

  async _enrichApInfo(hosts, apStatus) {
    if (_.isObject(apStatus)) {
      for (const host of hosts) {
        const mac = host.mac;
        if (mac && apStatus[mac]) {
          // override ip4 to br-lan0
          const asset = apStatus[mac];
          if (asset && asset.addrs && asset.addrs["br-lan0"] && asset.addrs["br-lan0"].ip4) {
            host.ip = asset.addrs["br-lan0"].ip4;
            const intfInfo = sysManager.getInterfaceViaIP(host.ip);
            host.intf = intfInfo && intfInfo.uuid;
          }
        }
      }
    }
  }

  async assetsInfoForInit(json) {
    if (platform.isFireRouterManaged()) {
      const assetsStatus = await fwapc.getAssetsStatus().catch((err) => {
        log.error(`Failed to get assets status from fwapc`, err.message);
        return null;
      });
      if (assetsStatus) {
        json.assets = {};
        for (const key of Object.keys(assetsStatus)) {
          json.assets[key] = assetsStatus[key];
        }
      }

      const apControllerStatus = await fwapc.getControllerInfo().catch((err) => {
        log.error(`Failed to get controller info from fwapc`, err.message);
        return null;
      });
      if (apControllerStatus) {
        json.apController = apControllerStatus;
      }
    }
  }

  async pairingAssetsForInit(json) {
    if (platform.isFireRouterManaged()) {
      const pairingAssets = await fwapc.getPairingStatus().catch((err) => {
        log.error(`Failed to get pairing assets from firerouter`, err.message);
        return null;
      });
      if (pairingAssets) {
        json.pairingAssets = pairingAssets;
      }
    }
  }

  async enrichWeakPasswordScanResult(host, uidKey) {
    const uid = host[uidKey];
    if (uid) {
      const key = `weak_password_scan:${uid}`;
      const result = await rclient.getAsync(key).then((data) => JSON.parse(data)).catch((err) => null);
      if (result)
        host.weakPasswordScanResult = result;
    }
  }

  async enrichNseScanResult(host, uidKey, prefix='') {
    const uid = host[uidKey];
    if (uid) {
      let rkey = `nse_scan`;
      rkey = prefix ? `${rkey}:${prefix}:${uid}`: `${rkey}:${uidKey}:${uid}`;
      const result = await rclient.hgetallAsync(rkey);
      if (result) {
        for (const key in result) {
          try {
            const keyobj = JSON.parse(result[key]);
            result[key] = keyobj;
          } catch (err) {
            log.warn('fail to parse nse scan result', key, err.message);
          }
        }
        host.nseScanResult = result;
      }
    }
  }

  async getStats(statSettings, target, metrics) {
    const subKey = target && target != '0.0.0.0' ? ':' + target : '';
    const { granularities, hits} = statSettings;
    const stats = {}
    if (!metrics) { // default (full) metrics
      metrics = [ 'upload', 'download', 'conn', 'ntp' ]
      if (platform.isDNSFlowSupported()) metrics.push('dns')
      if (platform.isAuditLogSupported()) {
        metrics.push('ipB', 'dnsB', 'ipB:lo:intra')
        if (target && target != '0.0.0.0') // remove irrelevant matrics from init
          metrics.push('ipB:lo:in', 'ipB:lo:out')
      }
      metrics.push('intra:lo', 'conn:lo:intra')
      if (target && target != '0.0.0.0') // remove irrelevant matrics from init
        metrics.push('upload:lo', 'download:lo', 'conn:lo:in', 'conn:lo:out')
    }
    await Promise.all(metrics.map(async metric => {
      const s = await getHitsAsync(metric + subKey, granularities, hits)
      if (granularities == Constants.TS_GRAN_1MINUTE) {
        if (s[s.length - 1] && s[s.length - 1][1] == 0)
          s.pop()
        else if (s.length > 60)
          s.shift()
      }
      if (['intra:lo', 'conn:lo:intra', 'ipB:lo:intra'].includes(metric)) {
        // global local bandwidth and connection are being counted twice
        // the result should always be interger, but use Math.floor as a safe guard
        s.forEach((h, i) => s[i][1] = Math.floor(h[1]/2))
      }
      stats[metric] = s
    }));
    return this.generateStats(stats);
  }

  async newLast24StatsForInit(json, target, metrics, options) {
    json.newLast24 = await this.getStats({granularities: Constants.TS_GRAN_1HOUR, hits: 24}, target, metrics);
    if (options.legacyLocalBlock) {
      this.mergeStats(json.newLast24);
    }
  }

  async last12MonthsStatsForInit(json, target, metrics, options) {
    json.last12Months = await this.getStats({granularities: Constants.TS_GRAN_1MONTH, hits: 12}, target, metrics);
    if (options.legacyLocalBlock) {
      this.mergeStats(json.last12Months);
    }
  }

  async monthlyDataUsageForInit(json) {
    const enable = fc.isFeatureOn('data_plan');
    const dataPlan = await this.getDataUsagePlan();
    if (dataPlan && enable)
      json.dataUsagePlan = dataPlan;
    const globalDate = dataPlan && dataPlan.date || 1;
    json.monthlyDataUsage = _.pick(await this.monthlyDataStats(null, globalDate), [
      'totalDownload', 'totalUpload', 'monthlyBeginTs', 'monthlyEndTs'
    ])
    const monthlyDataUsageOnWans = {};
    const wanConfs = dataPlan && dataPlan.wanConfs || {};
    const wanIntfs = sysManager.getWanInterfaces();
    for (const wanIntf of wanIntfs) {
      const date = wanConfs[wanIntf.uuid] && wanConfs[wanIntf.uuid].date || globalDate;
      monthlyDataUsageOnWans[wanIntf.uuid] = _.pick(await this.monthlyDataStats(`wan:${wanIntf.uuid}`, date), 
        ["totalDownload", "totalUpload", "monthlyBeginTs", "monthlyEndTs"]
      );
    }
    json.monthlyDataUsageOnWans = monthlyDataUsageOnWans;
  }

  async monthlyDataStats(mac, date) {
    if (!date) {
      const dataPlan = await this.getDataUsagePlan();
      date = dataPlan && dataPlan.date || 1;
    }
    const timezone = sysManager.getTimezone();
    const now = timezone ? moment().tz(timezone) : moment();
    let nextOccurrence = (now.get("date") >= date ? moment(now).add(1, "months") : moment(now)).endOf("month").startOf("day");
    while (nextOccurrence.get("date") !== date) {
      if (nextOccurrence.get("date") >= date)
        nextOccurrence.subtract(nextOccurrence.get("date") - date, "days");
      else
        nextOccurrence.add(1, "months").endOf("month").startOf("day");
    }
    let diffMonths = 0;
    while (moment(nextOccurrence).subtract(diffMonths, "months").unix() > now.unix())
      diffMonths++;
      
    const monthlyBeginMoment = moment(nextOccurrence).subtract(diffMonths, "months"); // begin moment of this cycle

    const monthlyBeginTs = monthlyBeginMoment.unix();
    const monthlyEndMoment = moment(monthlyBeginMoment).add(1, "months").endOf("month").startOf("day");
    if (monthlyEndMoment.get("date") > date)
      monthlyEndMoment.subtract(monthlyEndMoment.get("date") - date, "days");
    const monthlyEndTs = monthlyEndMoment.unix();
    const days = Math.floor((now.unix() - monthlyBeginTs) / 86400) + 1;

    const downloadKey = `download${mac ? ':' + mac : ''}`;
    const uploadKey = `upload${mac ? ':' + mac : ''}`;
    const download = await getHitsAsync(downloadKey, Constants.TS_GRAN_1DAY, days) || [];
    const upload = await getHitsAsync(uploadKey, Constants.TS_GRAN_1DAY, days) || [];
    return Object.assign({
      monthlyBeginTs,
      monthlyEndTs
    }, this.generateStats({ download, upload }))
  }

  async appConfsForInit(json) {
    const appCloudConfig = await rclient.getAsync(Constants.REDIS_KEY_APP_TIME_USAGE_CLOUD_CONFIG).then(result => result && JSON.parse(result)).catch(err => null);
    if (_.isObject(appCloudConfig) && !_.isEmpty(_.get(appCloudConfig, "appConfs"))) {
      const appConfs = {};
      for (const app of Object.keys(appCloudConfig.appConfs)) {
        if (!_.isEmpty(appCloudConfig.appConfs[app].features))
            appConfs[app] = _.pick(appCloudConfig.appConfs[app], "features");
      }
      if (!_.isEmpty(appConfs))
        json.appConfs = appConfs;
    }
  }

  utcOffsetBetweenTimezone(tz) {
    if (!tz) return 0;
    const offset1 = moment().utcOffset() * 60 * 1000;
    const offset2 = moment().tz(tz).utcOffset() * 60 * 1000;
    const offset = offset2 - offset1;
    return offset;
  }

  async last60MinStatsForInit(json, target, metrics, options) {
    json.last60 = await this.getStats({granularities: Constants.TS_GRAN_1MINUTE, hits: 61}, target, metrics);
    if (options.legacyLocalBlock) {
      this.mergeStats(json.last60);
    }
  }

  async last30daysStatsForInit(json, target, metrics, options) {
    json.last30 = await this.getStats({granularities: Constants.TS_GRAN_1DAY, hits: 30}, target, metrics);
    if (options.legacyLocalBlock) {
      this.mergeStats(json.last30);
    }
  }

  async policyDataForInit(json) {
    log.debug("Loading polices");
    json.policy = await this.loadPolicyAsync()
  }

  async extensionDataForInit(json) {
    log.debug("Loading ExtentsionPolicy");
    let extdata = {};

    const portforwardConfig = await this.getPortforwardConfig();
    if (portforwardConfig)
      extdata['portforward'] = portforwardConfig;

    const fpp = await sensorLoader.initSingleSensor('FamilyProtectPlugin');
    const familyConfig = await fpp.getFamilyConfig();
    log.debug(`FamilyConfig: ${JSON.stringify(familyConfig)}`);
    const effectiveServers = familyConfig && familyConfig.servers && familyConfig.servers.length > 0
      ? familyConfig.servers : await fpp.familyDnsAddr();
    extdata.family = Object.assign({}, familyConfig, { servers: effectiveServers, killSwitch: !familyConfig || familyConfig.killSwitch !== false });

    const ruleStatsPlugin = await sensorLoader.initSingleSensor('RuleStatsPlugin');
    const initTs = await ruleStatsPlugin.getFeatureFirstEnabledTimestamp();
    extdata.ruleStats = { "initTs": initTs };

    const adblockPlugin = await sensorLoader.initSingleSensor('AdblockPlugin');
    if (adblockPlugin) {
      extdata.adblockStats = await adblockPlugin.getAdblockStats();
    }

    extdata.ntp = {
      localServerStatus: fc.isFeatureOn('ntp_redirect') ?
        Number(await rclient.getAsync(Constants.REDIS_KEY_NTP_SERVER_STATUS)) : null,
      // updated by NTPRedirectPlugin whether or not ntp_redirect is on
      timeSource: await rclient.getAsync(Constants.REDIS_KEY_NTP_TIME_SOURCE) || null,
      lastSyncedFrom: await rclient.getAsync(Constants.REDIS_KEY_NTP_LAST_SYNCED_FROM) || null
    }

    json.extension = extdata;
  }

  async dohConfigDataForInit(json) {
    const dc = require('../extension/dnscrypt/dnscrypt.js');
    const selectedServers = await dc.getServers();
    const customizedServers = await dc.getCustomizedServers();
    const allServers = await dc.getAllServerNames();
    json.dohConfig = Object.assign(await dc.getSettings(), {selectedServers, allServers, customizedServers});
  }

  async ntpConfigDataForInit(json) {
    const NTPRedirectPlugin = require('../sensor/NTPRedirectPlugin.js');
    json.ntpConfig = await NTPRedirectPlugin.getNtpConfig();
  }

  async unboundConfigDataForInit(json) {
    const unbound = require('../extension/unbound/unbound.js');
    const config = await unbound.getUserConfig();
    json.unboundConfig = config;
  }

  async safeSearchConfigDataForInit(json) {
    const config = await rclient.getAsync("ext.safeSearch.config").then((result) => JSON.parse(result)).catch(err => null);
    json.safeSearchConfig = config;
  }

  // strict: throw on a read or parse error instead of returning null
  async getPortforwardConfig(strict = false) {
    return rclient.getAsync("extension.portforward.config").then((data) => {
      if (data) {
        const config = JSON.parse(data);
          return config;
      } else
        return null;
    }).catch((err) => {
      if (strict) throw err
      return null
    });
  }

  async newAlarmDataForInit(json) {
    // alarms of the last 30 days, begin time is aligned to calendar date, same as MSP
    const beginTs = alarmManager2.getAlarmWindowBeginTs();
    json.activeAlarmCount = await alarmManager2.getActiveAlarmCount(beginTs);
    json.newAlarms = await alarmManager2.loadActiveAlarmsAsync({ ts2: beginTs });
    const eventBeginTs = alarmManager2.getEventAlarmWindowBeginTs();
    json.eventAlarmCount = await alarmManager2.getEventAlarmCount(eventBeginTs);
    json.eventAlarms = await alarmManager2.loadActiveAlarmsAsync({ type: 'event', ts2: eventBeginTs });
  }

  async pendingAlarmNumberForInit(json) {
    const count = await alarmManager2.getPendingAlarmCount();
    json.pendingAlarmCount = count;
    return json;
  }

  async archivedAlarmNumberForInit(json) {
    log.debug("Reading total number of archived alarms");
    const count = await alarmManager2.numberOfArchivedAlarms();
    json.archivedAlarmCount = count;
    return json;
  }

  async externalScanDataForInit(json) {
    const scanResult = {};
    const result = await rclient.hgetallAsync(Constants.REDIS_KEY_EXT_SCAN_RESULT) || {};
    const wans = sysManager.getWanInterfaces();
    for (const wan of wans) {
      if (_.has(result, wan.uuid)) {
        try {
          scanResult[wan.uuid] = JSON.parse(result[wan.uuid]);
        } catch (err) {
          log.error(`Failed to parse external scan result on ${wan.uuid}`, err.message);
        }
      }
    }
    json.extScan = scanResult;
  }

  natDataForInit(json) {
    log.debug("Reading nat data");

    return new Promise((resolve, reject) => {
      rclient.hgetall("sys:scan:nat", (err, data) => {
        if(err) {
          reject(err);
          return;
        }

        if (data) {
          json.scan = {};
          for (let d in data) {
            json.scan[d] = JSON.parse(data[d]);
            if(typeof json.scan[d].description === 'object') {
              json.scan[d].description = ""
            }
          }
        }

        resolve(json);
      });
    });
  }

  async weakPasswordDataForInit(json) {
    const result = await rclient.hgetallAsync(Constants.REDIS_KEY_WEAK_PWD_RESULT);
    if (!result)
      return {};
    if (_.has(result, "tasks")) {
      try {
        result.tasks = JSON.parse(result.tasks);
      } catch (err) {
        result.tasks = {};
      }
    }
    if (_.has(result, "lastCompletedScanTs"))
      result.lastCompletedScanTs = Number(result.lastCompletedScanTs);
    if (result.tasks) {
      const latestKeys = Object.entries(result.tasks).sort((a,b) => {return (a[1].ts || 0) - (b[1].ts || 0)}).splice(Object.keys(result.tasks).length-1, 1).map(i=>i[0]);
      if (latestKeys.length > 0) {
        const latestTasks = {};
        latestTasks[latestKeys[0]] = result.tasks[latestKeys[0]];
        result.tasks = latestTasks;
      }
      result.tasks = Ranges.limitInternalScanResult(result.tasks);
    }
    json.weakPasswordScanResult = result;
  }

  async nseScanDataForInit(json) {
    const result = await rclient.hgetallAsync(Constants.REDIS_KEY_NSE_RESULT);
    if (!result)
      return {};
    if (_.has(result, "dhcp"))
      result.dhcp = JSON.parse(result.dhcp);
    if (_.has(result, "lastCompletedScanTs"))
      result.lastCompletedScanTs = Number(result.lastCompletedScanTs);
    if (result.dhcp) {
      const latestKeys = Object.entries(result.dhcp).sort((a,b) => {return (a[1].ts || 0) - (b[1].ts || 0)}).splice(Object.keys(result.dhcp).length-1, 1).map(i=>i[0]);
      if (latestKeys.length > 0) {
        const latestTasks = {};
        latestTasks[latestKeys[0]] = result.dhcp[latestKeys[0]];
        result.dhcp = latestTasks;
      }
    }
    json.nseScanResult = result;
  }

  async freeradiusForInit(json, options) {
    const freeradiusData = await freeradius.getFreeRadiusDataForInit(options);
    if (freeradiusData) {
      json.freeradius = freeradiusData;
    }
  }

  async hostsInfoForInit(json, options) {
    log.debug("Reading host stats");

    const hosts = await this.getHostsAsync(options)

    // keeps total download/upload only for sorting on app
    await Promise.all([
      asyncNative.eachLimit(hosts, 30, async host => {
        const stats = await this.getStats({granularities: Constants.TS_GRAN_1HOUR, hits: 24}, host.o.mac, ['upload', 'download']);
        host.flowsummary = {
          inbytes: stats.totalDownload,
          outbytes: stats.totalUpload
        }
      }),
      this.loadHostsPolicyRules(hosts),
    ])
    json.hosts = await this.hostsToJson(hosts, options);

    json.totalHosts = hosts.length;

    return json;
  }

  async dhcpRangeForInit(network, json) {
    const key = network + "DhcpRange";
    let dhcpRange = await dnsTool.getDefaultDhcpRange(network);
    const data = await this.loadPolicyAsync()
    if (data && data.dnsmasq) {
      const dnsmasqConfig = data.dnsmasq;
      if (dnsmasqConfig[network + "DhcpRange"]) {
        dhcpRange = dnsmasqConfig[network + "DhcpRange"];
      }
    }
    if (dhcpRange)
      json[key] = dhcpRange;
  }

  async dhcpPoolUsageForInit(json) {
    const stats = await dnsmasq.getDhcpPoolUsage();
    json.dhcpPoolUsage = stats;
  }

  async modeForInit(json) {
    log.debug("Reading mode");
    const mode = await modeManager.mode();
    json.mode = mode;

    if (mode === "dhcp") {
      if (platform.isOverlayNetworkAvailable()) {
        await this.dhcpRangeForInit("alternative", json);
        await this.dhcpRangeForInit("secondary", json);
      }
      json.dhcpServerStatus = await rclient.getAsync("sys:scan:dhcpserver");
    }
  }

  async ruleGroupsForInit(json) {
    const rgs = await policyManager2.getAllRuleGroupMetaData();
    json.ruleGroups = rgs;
  }

  async virtWanGroupsForInit(json) {
    const vwgs = await VirtWanGroupManager.toJson();
    json.virtWanGroups = vwgs;
  }

  async internetSpeedtestResultsForInit(json, limit = 50) {
    const end = Date.now() / 1000;
    const begin = Date.now() / 1000 - 86400 * 30;
    const results = (await rclient.zrevrangebyscoreAsync("internet_speedtest_results", end, begin, 'limit', 0, limit) || []).map(e => {
      try {
        const r = JSON.parse(e);
        r.manual = r.manual || false;
        return r;
      } catch (err) {
        return null;
      }
    }).filter(e => e !== null && e.success).slice(0, limit); // return at most 50 recent results from recent to earlier
    json.internetSpeedtestResults = results;
  }

  async listLatestAllStateEvents(json, stateEventTypeFilter) {
    try {
      log.debug("Listing latest all state events");
      const latestAllStateEvents = await eventApi.listLatestStateEventsAll(true, stateEventTypeFilter);
      if (latestAllStateEvents) json.latestAllStateEvents = latestAllStateEvents;
    } catch (err) {
      log.error("failed to get latest all state events:",err);
    }
  }

  async listLatestErrorStateEvents(json, stateEventTypeFilter) {
    try {
      log.debug("Listing latest error state events");
      const latestErrorStateEvents = await eventApi.listLatestStateEventsError(true, stateEventTypeFilter);
      if (latestErrorStateEvents) json.latestStateEventsError = latestErrorStateEvents;
    } catch (err) {
      log.error("failed to get latest error state events:",err);
    }
  }

  async getLatestConnStates(json) {
    if (platform.isFireRouterManaged()) {
      try {
        const status = await FireRouter.getWanConnectivity(false);
        json.wanTestResult = status;
      } catch(err) {
        log.error("Got error when get wan connectivity, err:", err);
      }
    }
  }

  async networkMonitorEventsForInit(json) {
    const end = Date.now(); // key of events is time in milliseconds
    const begin = end - 86400 * 1000; // last 24 hours
    const events = await eventApi.listEvents(begin, end, 0, -1, false, true, [
      {event_type: "state", sub_type: "overall_wan_state"},
      {event_type: "action", sub_type: "ping_RTT"},
      {event_type: "action", sub_type: "dns_RTT"},
      {event_type: "action", sub_type: "http_RTT"},
      {event_type: "action", sub_type: "ping_lossrate"},
      {event_type: "action", sub_type: "dns_lossrate"},
      {event_type: "action", sub_type: "http_lossrate"},
      {event_type: "action", sub_type: "system_reboot"}
    ]);
    // get the last state event before 24 hours ago
    const previousStateEvents = await eventApi.listEvents("-inf", begin, 0, 1, true, true, [
      {event_type: "state", sub_type: "overall_wan_state"}
    ]);
    const networkMonitorEvents = (_.isArray(previousStateEvents) && previousStateEvents.slice(0, 1) || []).concat(_.isArray(events) && events.slice(-250) || []);
    json.networkMonitorEvents = networkMonitorEvents;
  }

  /*
   * The classified events that last happened BEFORE the networkMonitorEvents window.
   *
   * networkMonitorEventsForInit() above covers the last 24 hours. A type whose most recent event is
   * older than that is invisible there, so the app cannot tell "this has not happened in a day"
   * from "this has never happened". These entries fill that in: one per classified type, each the
   * whole event including last_ts, so the app can render how long a type has been quiet.
   */
  async previousEventsByTypeForInit(json) {
    const begin = Date.now() - 86400 * 1000; // same 24 hour window as networkMonitorEventsForInit
    json.previousEventsByType = await eventApi.listLastEventsBefore(begin);
  }

  async policyRuleNumberForInit(json) {
      const count = await policyManager2.countActivePolicyNumber()
      json.policyRuleNumber = count
  }

  // what is blocked
  async policyRulesForInit(json) {
    log.debug("Reading policy rules");
    let rules = await policyManager2.loadActivePoliciesAsync({includingDisabled: 1})
    // filters out rules with inactive devices
    const policyRules = []
    const screentimeRules = []
    for (const rule of rules) {
      if (rule.action == 'screentime') {
        screentimeRules.push(rule)
      } else {
        policyRules.push(rule)
      }
    }

    let rulesWithAlarmID = rules.filter((p) => _.has(p, "aid"));
    const alarmIDs = rulesWithAlarmID.map((p) => p.aid);

    const alarms = await alarmManager2.idsToAlarmsAsync(alarmIDs)

    for(let i = 0; i < rulesWithAlarmID.length; i ++) {
      if(rulesWithAlarmID[i] && alarms[i]) {
        rulesWithAlarmID[i].alarmMessage = alarms[i].localizedInfo();
        rulesWithAlarmID[i].alarmTimestamp = alarms[i].timestamp;
      }
    }

    rules.sort((x,y) => {
      if(y.timestamp < x.timestamp) {
        return -1
      } else {
        return 1
      }
    })

    json.policyRules = policyRules;
    json.screentimeRules = screentimeRules;
  }

  filterPolicyRules(rules, hosts) {
    return rules.filter(rule => {
      if (!_.isEmpty(rule.scope) && !rule.scope.some(mac => hosts.some(host => host.mac == mac))
        || !_.isEmpty(rule.guids) && !rule.guids.some(guid => IdentityManager.getIdentityByGUID(guid))
      ) {
        return false
      }
      if (!_.isEmpty(rule.tag)) {
        const {intfs, tags} = policyManager2.parseTags(rule.tag);
        // not filtering interface as we still want rules on misconfigured interface or stopped VPNServer
        // client'll filter unrecognized interface
        if (tags.length && !tags.some(t => TagManager.getTagByUid(t))) {
          return false
        }
      }

      return true
    })
  }

  // whats is allowed
  async exceptionRulesForInit(json) {
    log.debug("Reading exception rules");
    let rules = await exceptionManager.loadExceptionsAsync()

    /*
    rules = rules.filter((r) => {
      return r.type != "ALARM_NEW_DEVICE" // allow new device is default
    })
    */

    let alarmIDs = rules.map((p) => p.aid);

    const alarms = await alarmManager2.idsToAlarmsAsync(alarmIDs)

    for (let i = 0; i < rules.length; i++) {
      if (rules[i] && alarms[i]) {
        rules[i].alarmMessage = alarms[i].localizedInfo();
        rules[i].alarmTimestamp = alarms[i].timestamp;
      }
    }

    rules.sort((x, y) => {
      if (y.timestamp < x.timestamp) {
        return -1
      } else {
        return 1
      }
    })

    json.exceptionRules = rules
  }

  filterExceptions(rules, hosts) {
    return rules.filter(rule => {
      // not filtering interface as we still want rules on misconfigured interface or stopped VPNServer
      // client'll filter unrecognized interface
      if (!rule
        || !_.isEmpty(rule['p.device.mac']) && !hosts.some(host => host.mac == rule['p.device.mac']) && !IdentityManager.getIdentityByGUID(rule['p.device.mac'])
      ) {
        return false
      }
      return true
    })
  }

  async loadHostsPolicyRules(hosts = this.hosts.all) {
    log.debug("Reading individual host policy rules");
    await asyncNative.eachLimit(hosts, 50, host => host.loadPolicyAsync())
  }

  async loadDDNSForInit(json) {
    log.debug("Reading DDNS");

    let ddnsString = await rclient.hgetAsync("sys:network:info", "ddns");
    if(ddnsString) {
      try {
        let ddns = JSON.parse(ddnsString);
        json.ddns = ddns;
      } catch(err) {
        log.error("Failed to parse ddns string:", ddnsString);
      }
    }
    const ddnsToken = await rclient.hgetAsync("sys:network:info", "ddnsToken");
    if (ddnsToken) {
      try {
        json.ddnsToken = JSON.parse(ddnsToken);
      } catch (err) {
        log.error(`Failed to parse ddns token`);
      }
    }
      
  }

  async getCloudURL(json) {
    const url = await rclient.getAsync("sys:bone:url");
    if(json && json.ept && json.ept.url && json.ept.url !== url)  {
      json.ept.url = url;
    }
  }

  async systemdRestartMetrics(json) {
    const result = await rclient.hgetallAsync("stats:systemd:restart");
    json.serviceStartFrequency = result;
  }

  async boxMetrics(json) {
    const result = await Metrics.getMetrics();
    json.boxMetrics = result;
  }

  /*
   * data here may be used to recover Firewalla configuration
   */
  async getCheckInAsync() {
    let json = {};
    let hosts = []
    let requiredPromises = [
      this.getHostsAsync().then(res => hosts = res),
      this.policyDataForInit(json),
      this.extensionDataForInit(json),
      this.modeForInit(json),
      this.policyRulesForInit(json),
      this.policyRuleNumberForInit(json),
      this.exceptionRulesForInit(json),
      this.natDataForInit(json),
      this.getCloudURL(json),
      this.networkConfig(json, true),
      this.powerModeForInit(json),
      this.networkProfilesForInit(json),
      this.networkMetrics(json),
      this.getCpuUsage(json),
      this.listLatestAllStateEvents(json),
      this.listLatestErrorStateEvents(json),
      this.internetSpeedtestResultsForInit(json, 5),
      this.systemdRestartMetrics(json),
      this.boxMetrics(json),
      this.assetsInfoForInit(json),
      this.pairingAssetsForInit(json),
      this.addMsp2CheckIn(json),
      this.basicDataForInit(json, {}),
      this.kernelCrashInfoForInit(json),
      rclient.hgetallAsync(Constants.REDIS_KEY_EPT_UNSIGNED_COUNT).then(res => json.unsignedCommands = res || {}),
    ]

    await Promise.all(requiredPromises);

    json.hostCount = hosts.length;
    json.policyRules = this.filterPolicyRules(json.policyRules, hosts);
    json.exceptionRules = this.filterExceptions(json.exceptionRules, hosts);

    let firstBinding = await rclient.getAsync("firstBinding")
    if(firstBinding) {
      json.firstBinding = firstBinding
    }

    json.bootingComplete = await f.isBootingComplete()

    // Delete anything that may be private
    if (json.ssh) delete json.ssh
    if (json.remoteSupportConnID) delete json.remoteSupportConnID;
    if (json.remoteSupportPassword) delete json.remoteSupportPassword;
    // names a server the user may have typed in
    _.unset(json, 'extension.ntp.lastSyncedFrom');
    if (json.policy && json.policy.wireguard && json.policy.wireguard.privateKey) delete json.policy.wireguard.privateKey;

    // freeradius server, client and user secrets; the mspd token saved at onboarding
    for (const section of ['freeradius_server', 'mspd'])
      if (json.policy && json.policy[section])
        json.policy = Object.assign({}, json.policy, { [section]: omitSecrets(json.policy[section]) });
    // MACs of wired clients behind AP downlink ports stay off the cloud; app init keeps them.
    // LLDP neighbors other than Firewalla gear (box, AP, switch) can be user devices
    if (_.isPlainObject(json.assets))
      json.assets = _.mapValues(json.assets, a => {
        if (!_.isPlainObject(a)) return a;
        const asset = _.omit(a, ['downlinkEtherMacs', 'downlinkEtherMacsMap']);
        if (_.isPlainObject(asset.lldp) && Array.isArray(asset.lldp.entries))
          asset.lldp = Object.assign({}, asset.lldp, { entries: asset.lldp.entries.filter(isFirewallaLldpNeighbor) });
        return asset;
      });
    return json;
  }

  async vpnClientProfilesForInit(json) {
    Object.assign(json, await VPNClient.getVPNProfilesForInit())
  }

  async jwtTokenForInit(json) {
    const token = await tokenManager.getToken();
    if(token) {
      json.jwt = token;
    }
  }

  async groupNameForInit(json) {
    const groupName = await f.getBoxName();
    if(groupName) {
      json.groupName = groupName;
    }
  }

  async asyncBasicDataForInit(json) {
    const [speed, nicStates, versionUpdate, customizedCategories] = await Promise.all([
      platform.getNetworkSpeed(),
      platform.getNicStates(),
      sysManager.getVersionUpdate(),
      categoryUpdater.getCustomizedCategories(),
    ]);
    if (platform.isFireRouterManaged()) {
      for (const intf in nicStates) {
        const channel = _.get(FireRouter.getInterfaceViaName(intf), 'state.channel')
        if (channel) nicStates[intf].channel = channel
      }
      json.stpStatus = await FireRouter.getBridgeStpStatus().catch(() => ({}));
      // sshd listens on a limited number of addresses, `dropped` are the networks SSH does not work on
      const sshdListenState = await FireRouter.getSshdListenState().catch(() => null);
      if (sshdListenState)
        json.sshdListenState = sshdListenState;
    }
    json.nicSpeed = speed;
    json.nicStates = nicStates;
    // after the assignment on purpose: asyncBasicDataForInit runs under Promise.allSettled, so a
    // throw here would otherwise drop nicStates from init data entirely. It fills the same object
    await this.nicCountersForInit(nicStates);
    if (versionUpdate)
      json.versionUpdate = versionUpdate;
    json.customizedCategories = customizedCategories;
  }

  // the counters NicStateSensor collects every minute, taken from redis instead of the NIC so
  // that building init data costs no ethtool call. A counter reads -1 on a NIC that cannot
  // count it, e.g. atlantic counts neither PAUSE frames nor CRC errors, which is not the same
  // as a 0 from a port that has seen none. It is absent only before the first round has run.
  // What the app gets is the total since that port's last Reset Stats, see resetNicCounters
  async nicCountersForInit(nicStates) {
    const [ethInfo, resetAt] = await Promise.all([
      rclient.hgetallAsync(Constants.REDIS_KEY_ETH_INFO).catch(() => null),
      rclient.hgetallAsync(Constants.REDIS_KEY_ETH_INFO_BASE).catch(() => null),
    ]);
    if (!ethInfo) return;
    // hgetall of a key that is not there answers null, and a null read as a number is a 0 -
    // which would date every port's counters to 1970 instead of leaving the field out
    const baseline = resetAt || {};
    for (const intf in nicStates) {
      for (const metric in ethCounters.ETH_COUNTERS) {
        const spec = ethCounters.ETH_COUNTERS[metric];
        if (!spec.nicStates)
          continue;
        const value = ethInfo[`${intf}_${spec.key}`];
        if (value !== undefined && !isNaN(value))
          nicStates[intf][metric] = ethCounters.sinceReset(Number(value), baseline[`${intf}_${spec.key}`]);
      }
      // when this port started counting, in seconds. Absent until it has been reset at least
      // once, where the app shows the Reset Stats button without a "counting since" line
      const since = baseline[`${intf}_${ethCounters.STATS_SINCE}`];
      if (since !== undefined && !isNaN(since))
        nicStates[intf].statsSinceTs = Number(since);
    }
  }

  // Zero an ethernet port's counters as far as the app is concerned, the box side of Reset
  // Stats. The lifetime totals keep running - the checkin and SysInfo still carry what the port
  // has counted over its life - and what this stores is where the app's numbers start from, so
  // a reset cannot lose a count or be undone by a collection round landing on top of it. A
  // counter stored as -1 is left out: that port cannot count it, and a 0 would claim it has
  // seen none. firecommit#11022
  async resetNicCounters(nics) {
    const statsSince = Math.floor(Date.now() / 1000);
    // not caught on purpose: a reset that cannot read the lifetime totals cannot put them aside,
    // and baselining what the NIC reports now instead would hand the app the whole lifetime
    // count of a port whose hardware counter has been through a reboot since. Fail the command
    // and let the app ask again, rather than acknowledge a reset that did not take
    const totals = await rclient.hgetallAsync(Constants.REDIS_KEY_ETH_INFO) || {};
    for (const nic of nics) {
      const baseline = {};
      let context = null;
      for (const metric in ethCounters.ETH_COUNTERS) {
        const spec = ethCounters.ETH_COUNTERS[metric];
        // what the app sees, which is what it asked to reset. The lifetime counters the cloud
        // reads out of the checkin are not part of a port's stats in the app and keep running
        if (!spec.nicStates)
          continue;
        const key = `${nic}_${spec.key}`;
        const stored = totals[key];
        if (stored !== undefined) {
          if (!isNaN(stored) && Number(stored) >= 0)
            baseline[key] = Number(stored);
          continue;
        }
        // nothing stored yet, i.e. the first collection round has not run on this box. Read the
        // NIC now, so that the port starts at 0 rather than at what the hardware has counted
        // over its life, which is what that first round will seed the total with
        context = context || ethCounters.nicContext(nic);
        const value = await ethCounters.read(metric, context).catch(() => null);
        if (typeof value === 'number' && !isNaN(value))
          baseline[key] = value;
      }
      baseline[`${nic}_${ethCounters.STATS_SINCE}`] = statsSince;
      await rclient.hmsetAsync(Constants.REDIS_KEY_ETH_INFO_BASE, baseline);
    }
    return { statsSinceTs: statsSince };
  }

  async getGuessedRouters(json) {
    try {
      const routersString = await rclient.getAsync("guessed_router");
      if(routersString) {
        const routers = JSON.parse(routersString);
        if(!_.isEmpty(routers)) {
          json.guessedRouters = routers;
        }
      }
    } catch (err) {
      log.error("Failed to get guessed routers:", err);
    }
  }

  async addMsp2CheckIn(json) {
    const msp = await this.getGuardian({});
    if (msp) {
      json.msp = _.pick(msp, ['id', 'name', 'plan', 'channel']);
    }
  }

  async getGuardian(json) {
    const data = await rclient.getAsync("ext.guardian.business");
    if(!data) {
      return;
    }

    try {
      const result = JSON.parse(data);
      if(result) {
        json.guardianBiz = result;
        return result;
      }
    } catch(err) {
      log.error(`Failed to parse data, err: ${err}`);
      return;
    }
  }

  async getMspData(json) {
    const data = await rclient.getAsync(Constants.REDIS_KEY_MSP_DATA);
    if(!data) {
      return;
    }
    try {
      const result = JSON.parse(data);
      if(result) {
        json.mspData = result;
        return result;
      }
    } catch(err) {
      log.error(`Failed to parse data, err: ${err}`);
      return;
    }
  }

  async getGuardians(json) {
    const Guardian = require('../sensor/Guardian.js');
    const result = []
    // each alias's socket.io secret sid (null: none), never the secret; the key tells MSP this firmware supports it
    const sioSids = {};
    let aliases = await rclient.zrangeAsync("guardian:alias:list", 0, -1);
    aliases = _.uniq((aliases || []).concat("default"));
    await Promise.all(aliases.map(async alias => {
      const guardian = new Guardian(alias, {}, false);
      const guardianInfo = await guardian.getGuardianInfo();
      result.push(guardianInfo);
      const sioSecret = await guardian.getSioSecret();
      sioSids[alias] = sioSecret ? sioSecret.sid : null;
    }))
    json.guardians = result;
    json.guardianSioSids = sioSids;
  }

  async getDataUsagePlan() {
    const data = await rclient.getAsync(Constants.REDIS_KEY_DATA_PLAN_SETTINGS);

    try {
      const result = JSON.parse(data);
      return result;
    } catch(err) {
      log.error(`Failed to parse ${Constants.REDIS_KEY_DATA_PLAN_SETTINGS}, err: ${err}`);
      return null;
    }
  }

  async encipherMembersForInit(json) {
    let members = await rclient.smembersAsync("sys:ept:members")
    if(members && members.length > 0) {
      const mm = members.map((m) => {
        try {
          return JSON.parse(m)
        } catch(err) {
          return null
        }
      }).filter((x) => x != null)

      if(mm && mm.length > 0) {
        const names = await rclient.hgetallAsync("sys:ept:memberNames")
        const emails = await rclient.hgetallAsync(Constants.REDIS_KEY_EPT_MEMBER_EMAILS)
        const lastVisits = await rclient.hgetallAsync("sys:ept:member:lastvisit")
        const history = await rclient.hgetallAsync("sys:ept:members:history")

        if(emails) {
          mm.forEach((m) => {
            if (m.eid && emails[m.eid])
              m.name = emails[m.eid]
          })
        }

        if(names) {
          mm.forEach((m) => {
            m.dName = m.eid && names[m.eid]
          })
        }

        if(lastVisits) {
          mm.forEach((m) => {
            m.lastVisit = m.eid && lastVisits[m.eid]
          })
        }

        if (history) {
          mm.forEach((m) => {
            const hStr = m.eid && history[m.eid];
            if (!hStr)
              return;
            // {\"deviceName\":\"iPhone 16 Pro 18.0\",\"msg\":\"paired at 1727166695,unpaired at 1728560998;paired at 1729947426,\"}
            try {
              const h = JSON.parse(hStr);
              const msg = h.msg;
              if (msg) {
                const pairs = msg.split(';');
                let lastPairTs = 0;
                for (const pair of pairs) {
                  const records = pair.split(',');
                  for (const record of records) {
                    if (record.startsWith("paired"))
                      lastPairTs = record.split(" ")[2];
                    if (record.startsWith("unpaired"))
                      lastPairTs = 0;
                  }
                }
                if (lastPairTs && !isNaN(lastPairTs))
                  m.lastPairTs = lastPairTs;
              }
            } catch (err) {
              log.error(`Failed to find lastPairTs of ${m.eid}`, err);
            }
          });
        }

        json.eMembers = mm
      }
    }
  }

  async networkConfig(json, filterSensitive = false) {
    if (!platform.isFireRouterManaged())
      return;
    let config = await FireRouter.getConfig(true);
    if (filterSensitive) {
      // keys and passwords sit in many sections (VPN peers, AP profiles, mesh), strip them at every depth
      config = omitSecrets(config);
      if (config && config.interface && config.interface.pppoe) {
        for (const key in config.interface.pppoe) {
          const temp = _.omit(config.interface.pppoe[key], ['username']);
          config.interface.pppoe[key] = temp;
        }
      }
      if (config && config.hostapd) {
        for (const key of Object.keys(config.hostapd)) {
          if (config.hostapd[key].params) {
            const temp = _.omit(config.hostapd[key].params, ['ssid']);
            config.hostapd[key].params = temp;
          }
        }
      }
      if (config && config.interface && config.interface.wlan) {
        for (const key of Object.keys(config.interface.wlan)) {
          const temp = _.omit(config.interface.wlan[key], ['wpaSupplicant']);
          config.interface.wlan[key] = temp;
        }
      }
      for (const asset of Object.values(_.get(config, ['apc', 'assets']) || {}))
        for (const section of ['sysConfig', 'switchSysConfig'])
          for (const field of ['seq', 'magicTelnet', 'magicDebug'])
            _.unset(asset, [section, field]);
    }
    json.networkConfig = config;
  }

  async powerModeForInit(json) {
    if (platform.isPDOSupported()) {
      const powerMode = await FireRouter.getPowerMode().catch((err) => {
        log.error("failed to get power mode: ", err);
        return null;
      });
      if (powerMode) {
        json.powerMode = powerMode;
      }
    }
  }

  async tagsForInit(json, timeUsageApps, includeAppTimeSlots, includeAppTimeIntervals) {
    const [, supportedApps] = await Promise.all([
      TagManager.refreshTags(),
      TimeUsageTool.getSupportedApps(),
    ]);
    const tags = await TagManager.toJson();
    const timezone = sysManager.getTimezone();
    if (!timeUsageApps)
      timeUsageApps = supportedApps;
    else
      timeUsageApps = _.intersection(timeUsageApps, supportedApps);

    const appTimeTags = [];
    await asyncNative.eachLimit(Object.keys(tags), 50, async uid => {
      const tag = tags[uid];
      const type = tag.type || Constants.TAG_TYPE_GROUP;
      const initDataKey = _.get(Constants.TAG_TYPE_MAP, [type, "initDataKey"]);
      const needAppTimeInInitData = _.get(Constants.TAG_TYPE_MAP, [type, "needAppTimeInInitData"], false);
      if (initDataKey) {
        if (!json[initDataKey])
          json[initDataKey] = {};
        json[initDataKey][uid] = Object.assign({}, tag);
        if (needAppTimeInInitData)
          appTimeTags.push({uid, initDataKey});
      }
    })

    // today's app time usage on these tags
    const begin = (timezone ? moment().tz(timezone) : moment()).startOf("day").unix();
    const end = begin + 86400;
    // a tag may need thousands of redis reads, the limit bounds how many replies are held in memory at once
    await asyncNative.eachLimit(appTimeTags, 5, async ({uid, initDataKey}) => {
      const statsPromises = [
        TimeUsageTool.getAppTimeUsageStats(`tag:${uid}`, null, timeUsageApps, begin, end, "hour", false, includeAppTimeSlots, includeAppTimeIntervals),
      ];
      statsPromises.push(TimeUsageTool.getAppTimeUsageStats(`tag:${uid}`, null, ["internet"], begin, end, "hour", false, includeAppTimeSlots, includeAppTimeIntervals));

      const [{appTimeUsage, appTimeUsageTotal, categoryTimeUsage}, internetStats] = await Promise.all(statsPromises);

      json[initDataKey][uid].appTimeUsageToday = appTimeUsage;
      json[initDataKey][uid].appTimeUsageTotalToday = appTimeUsageTotal;
      json[initDataKey][uid].categoryTimeUsageToday = categoryTimeUsage;
      json[initDataKey][uid].internetTimeUsageToday = _.get(internetStats, ["appTimeUsage", "internet"]);
    })
  }

  async btMacForInit(json) {
    json.btMac = await rclient.getAsync("sys:bt:mac");
  }

  async networkProfilesForInit(json) {
    await NetworkProfileManager.refreshNetworkProfiles(true);
    json.networkProfiles = await NetworkProfileManager.toJson();
  }

  async getVPNInterfaces() {
      let intfs;
      try {
          const result = await exec("ls -l /sys/class/net | awk '/vpn_|tun_/ {print $9}'")
          intfs = result.stdout.split("\n").filter(line => line.length > 0);
      } catch (err) {
          log.error("failed to get VPN interfaces: ",err);
          intfs = [];
      }
      return intfs;
  }

  async networkMetrics(json) {
    try {
      const config = await FireRouter.getConfig();
      const ethxs =  Object.keys(config.interface.phy);
      const vpns = await this.getVPNInterfaces();
      const ifs = [ ...ethxs, ...vpns ];
      let nm = {};
      await Promise.all(ifs.map( async (ifx) => {
          nm[ifx] = nm[ifx] || {};
          nm[ifx]['rx'] = await rclient.hgetallAsync(`${NETWORK_METRIC_PREFIX}:${ifx}:rx`);
          nm[ifx]['tx'] = await rclient.hgetallAsync(`${NETWORK_METRIC_PREFIX}:${ifx}:tx`);
      }));
      json.networkMetrics = nm;
    } catch (err) {
      log.error("failed to get network metrics from redis: ", err);
      json.networkMetrics = {};
    }
  }

  async getCpuUsage(json) {
    let result = {};
    try{
      const psOutput = await exec("ps -e -o %cpu=,cmd= | awk '$2~/Fire[AM]/ {print $0}'");
      psOutput.stdout.match(/[^\n]+/g).forEach( line => {
        const columns = line.match(/[^ ]+/g);
        result[columns[1]] = columns[0];
      })
    } catch(err) {
      log.error("failed to get CPU usage with ps: ", err);
    }
    json.cpuUsage = result;
  }

  async identitiesForInit(json) {
    await IdentityManager.generateInitData(json);
    log.debug('identities finished')
  }

  async getWlanInfo(json) {
    const wlan = {}

    wlan.channels = await FireRouter.getWlanChannels().catch((err) => {
      log.error("Got error when getting wlans channels:", err);
      return {};
    })

    json.wlan = wlan
    return wlan
  }

  async getConfigForInit(json) {
    json.userConfig = await fc.getUserConfig()

    json.profiles = {}
    const profileConfig = fc.getConfig().profiles || {}
    for (const category in profileConfig) {
      if (category == 'default') continue
      const currentDefault = profileConfig.default && profileConfig.default[category]
      const cloudDefault = _.get(await fc.getCloudConfig(), ['profiles', 'default', category], currentDefault)
      json.profiles[category] = {
        default: currentDefault || 'default',
        list: Object.keys(profileConfig[category]).filter(p => p != 'default'),
        subTypes: Object.keys(profileConfig[category][cloudDefault])
      }
      if (category == 'alarm') {
        json.profiles.alarm.defaultLargeUpload2TxMin = _.get(
          fc.getConfig().profiles.alarm, [currentDefault, 'large_upload_2', 'txMin'],
          fc.getConfig().profiles.alarm.default.large_upload_2.txMin
        )
      }
    }

  }

  async toJson(options = {}) {
    const json = await this.toJson2(options);
    delete json._partialInit;
    return json;
  }

  async toJson2(options = {}) {
    const json = {};

    let requiredPromises = [
      this.hostsInfoForInit(json, options),
      this.freeradiusForInit(json, options),
      this.newLast24StatsForInit(json, null, options.tsMetrics, options),
      this.last60MinStatsForInit(json, null, options.tsMetrics, options),
      this.extensionDataForInit(json),
      this.dohConfigDataForInit(json),
      this.ntpConfigDataForInit(json),
      this.unboundConfigDataForInit(json),
      this.safeSearchConfigDataForInit(json),
      this.last30daysStatsForInit(json, null, options.tsMetrics, options),
      this.last12MonthsStatsForInit(json, null, options.tsMetrics, options),
      this.policyDataForInit(json),
      this.modeForInit(json),
      this.policyRulesForInit(json),
      this.policyRuleNumberForInit(json),
      this.exceptionRulesForInit(json),
      this.newAlarmDataForInit(json),
      this.pendingAlarmNumberForInit(json),
      this.archivedAlarmNumberForInit(json),
      this.natDataForInit(json),
      this.externalScanDataForInit(json),
      this.weakPasswordDataForInit(json),
      this.nseScanDataForInit(json),
      this.encipherMembersForInit(json),
      this.jwtTokenForInit(json),
      this.groupNameForInit(json),
      this.asyncBasicDataForInit(json),
      this.getGuessedRouters(json),
      this.getGuardian(json),
      this.getGuardians(json),
      this.getMspData(json),
      this.monthlyDataUsageForInit(json),
      this.networkConfig(json),
      this.powerModeForInit(json),
      this.networkProfilesForInit(json),
      this.networkMetrics(json),
      this.identitiesForInit(json),
      this.tagsForInit(json, options.timeUsageApps, options.includeAppTimeSlots, options.includeAppTimeIntervals),
      this.btMacForInit(json),
      this.vpnClientProfilesForInit(json),
      this.ruleGroupsForInit(json),
      this.virtWanGroupsForInit(json),
      this.getLatestConnStates(json),
      this.listLatestAllStateEvents(json, options.stateEventTypeFilter),
      this.listLatestErrorStateEvents(json, options.stateEventTypeFilter),
      this.loadDDNSForInit(json),
      this.basicDataForInit(json, options),
      this.internetSpeedtestResultsForInit(json),
      this.networkMonitorEventsForInit(json),
      this.previousEventsByTypeForInit(json),
      // this.dhcpPoolUsageForInit(json), // should be re-implemented before putting into use
      this.assetsInfoForInit(json),
      this.pairingAssetsForInit(json),
      this.getConfigForInit(json),
      this.miscForInit(json),
      this.appConfsForInit(json),
      this.resourcesForInit(json),
      this.extraTimeRequestsForInit(json),
      this.recentBlockStatsForInit(json, options.blockStatsAggrFilter),
      this.categoryAggrCounterForInit(json),
      this.eventSummaryForInit(json),
      execFile("sudo", ["systemctl", "is-active", "firekick"]).then(() => json.isBindingOpen = 1).catch(() => json.isBindingOpen = 0),
    ];

    if (platform.isAuditLogSupported())
      requiredPromises.push(this.dailyInboundBlockStatsForInit(json))

    for (const i in requiredPromises) {
      requiredPromises[i] = (async() => {
        const ts = Date.now()
        await requiredPromises[i]
        log.debug(`promise ${i} finished`, (Date.now() - ts)/1000)
      })()
    }
    const results = await Promise.allSettled(requiredPromises);
    const failures = results.filter(r => r.status === 'rejected');
    if (failures.length > 0) {
      for (const f of failures) log.error("Required init section failed:", f.reason);
      json._partialInit = true;
    }

    json.policyRules = this.filterPolicyRules(json.policyRules, json.hosts);
    json.exceptionRules = this.filterExceptions(json.exceptionRules, json.hosts);
    
    await policyManager2.formatPoliciesForApp(json.policyRules);

    log.debug("Promise array finished")

    return json
  }

  async resourcesForInit(json) {
    if (f.isApi()) {
      try {
        const apiSensorLoader = require('../sensor/APISensorLoader.js');
        const resourcePlugin = await apiSensorLoader.getSensor('ResourcePlugin');
        if (resourcePlugin) {
          json.resources = await resourcePlugin.getAllResources();
        } else {
          json.resources = [];
        }
      } catch (err) {
        log.error(`Failed to load resources for init: ${err.message}`);
        json.resources = [];
      }
    }
  }

  async extraTimeRequestsForInit(json) {
    if (f.isApi()) {
      try {
        const accessRequestManager = require('../alarm/AccessRequestManager.js').getInstance();

        const extraTimeRequests = await accessRequestManager.listAllRequests({ todayOnly: true });
        json.extraTimeRequests = extraTimeRequests;
      } catch (err) {
        log.error(`Failed to load extra time requests for init: ${err.message}`);
        json.extraTimeRequests = [];
      }
    }
  }

  // the readable name of a block stats identity or device, null when it no longer exists
  _getBlockStatsName(id) {
    const tagPrefix = TAG_RULE_PREFIXES.find(p => id.startsWith(p));
    if (tagPrefix) {
      const tag = TagManager.getTagByUid(id.substring(tagPrefix.length));
      return tag ? tag.getReadableName() : null;
    }
    const monitorable = this.getHostFastByMAC(id) || IdentityManager.getIdentityByGUID(id);
    return monitorable ? monitorable.getReadableName() : null;
  }

  // the init filter for block stats from the init option blockStatsAggrFilter. A non-empty
  // includedKeys keeps only those keys, otherwise excludedKeys drops its keys. keyCaps sets the
  // caps per key, each falling back to the default when it isn't a positive integer
  _getBlockStatsInitFilter(filter) {
    if (!_.isPlainObject(filter)) filter = {};
    const included = !_.isEmpty(filter.includedKeys) && Array.isArray(filter.includedKeys) ? new Set(filter.includedKeys) : null;
    const excluded = Array.isArray(filter.excludedKeys) ? new Set(filter.excludedKeys) : new Set();
    const keyCaps = _.isPlainObject(filter.keyCaps) ? filter.keyCaps : {};
    const isValid = v => Number.isInteger(v) && v > 0;
    return {
      includes: key => included ? included.has(key) : !excluded.has(key),
      capOf: key => {
        const cap = _.has(keyCaps, key) && _.isPlainObject(keyCaps[key]) ? keyCaps[key] : {};
        return {
          identitiesCap: isValid(cap.identitiesCap) ? cap.identitiesCap : BLOCK_STATS_INIT_MAX_IDENTITIES,
          destsCap: isValid(cap.destsCap) ? cap.destsCap : BLOCK_STATS_INIT_MAX_DESTS
        };
      }
    };
  }

  // drops records of identities and devices that no longer exist and resolves their names. For
  // init (initCap set), which inlines every entry, devices are left out and identities and dests
  // are capped. The entry counts unique values of each dest field across records, e.g. deviceCnt, destCnt
  resolveBlockStatsEntry(entry, initCap) {
    const records = [];
    const destLists = []; // before the init cap, for the entry level counts
    for (const r of entry.records || []) {
      const name = this._getBlockStatsName(r.identity);
      if (name === null) continue;
      const deviceNames = new Map();
      const getDeviceName = mac => {
        if (!deviceNames.has(mac)) deviceNames.set(mac, this._getBlockStatsName(mac));
        return deviceNames.get(mac);
      };
      const devices = r.devices.filter(d => getDeviceName(d.mac) !== null)
        .map(d => ({ mac: d.mac, name: getDeviceName(d.mac) }));
      // a removed device's dests go with it. Dests have no device when it isn't in the setting's destKeys
      const dests = r.dests.filter(d => !d.device || getDeviceName(d.device) !== null)
        .sort((a, b) => b.cnt - a.cnt);
      destLists.push(dests);
      const record = Object.assign({}, r, { name, dests, devices, deviceCnt: devices.length, destCnt: countUniqueDests(dests) });
      if (initCap) {
        delete record.devices;
        record.dests = dests.slice(0, initCap.destsCap);
      }
      records.push(record);
    }
    const topRecords = initCap ? topByCnt(records, initCap.identitiesCap) : records;
    return Object.assign({}, entry, {
      records: topRecords.map(r => _.omit(r, 'name')),
      identities: topRecords.map(r => ({ id: r.identity, name: r.name })),
      identityCnt: records.length,
      ...countUniqueDestFields(_.flatten(destLists))
    });
  }

  // reads raw persisted block stats bucket payloads for index entries with score in
  // [minScore, maxScore] (redis score syntax - prefix a bound with "(" for exclusive),
  // newest bucket first. Reads the index rather than guessing bucket timestamps from the
  // current slotSecs config, since slotSecs may have changed since older buckets were written
  async _getBlockStatsBuckets(minScore, maxScore) {
    let bucketTimestamps;
    try {
      // ZREVRANGEBYSCORE takes max before min
      bucketTimestamps = await rclient.zrevrangebyscoreAsync(Constants.REDIS_KEY_BLOCK_STATS_AGGR_INDEX, maxScore, minScore);
    } catch (err) {
      log.error(`Failed to load block stats index: ${err.message}`);
      return [];
    }
    if (_.isEmpty(bucketTimestamps)) return [];
    const keys = bucketTimestamps.map(ts => `${Constants.REDIS_KEY_BLOCK_STATS_AGGR_PREFIX}${ts}`);
    const buckets = [];
    try {
      const values = await rclient.mgetAsync(keys);
      values.forEach((v, i) => {
        if (!v) return;
        try {
          buckets.push(JSON.parse(v));
        } catch (err) {
          log.error(`Failed to parse block stats bucket ${bucketTimestamps[i]}`, err.message);
        }
      });
    } catch (err) {
      log.error(`Failed to load block stats buckets: ${err.message}`);
    }
    return buckets;
  }

  async recentBlockStatsForInit(json, blockStatsAggrFilter) {
    const retentionSecs = 604800; // 7 days, matches BlockStatsSensor's redis TTL
    const cutoff = Math.floor(Date.now() / 1000) - retentionSecs;
    const buckets = await this._getBlockStatsBuckets(cutoff, '+inf');
    json.recentBlockStatsAggr = this._resolveBlockStatsBuckets(buckets, this._getBlockStatsInitFilter(blockStatsAggrFilter));
  }

  async _getAggrCounterSettings() {
    const cloudConfig = await rclient.getAsync(Constants.REDIS_KEY_BLOCK_STATS_AGGR_CLOUD_CONFIG).then(r => r && JSON.parse(r)).catch(() => null);
    const localConfig = _.get(fc.getConfig(), ['sensors', 'BlockStatsSensor']);
    return effectiveBlockStatsSettings(cloudConfig, localConfig).filter(s => s.aggrCounter);
  }

  // { [counterKey]: { total24h, total7d, daily7d } }, read in one MULTI
  async _getAggrCounterSummaries(counterKeys) {
    if (_.isEmpty(counterKeys)) return {};
    const multi = timeSeries.redis.multi();
    const queued = counterKeys.map(k => [k, timeSeries.queueRecentSummary(multi, `${Constants.TS_KEY_BLOCK_STATS_AGGR_COUNTER_PREFIX}${k}`)]);
    const results = await multi.execAsync();
    const counters = {};
    let offset = 0;
    for (const [k, q] of queued)
      counters[k] = timeSeries.parseRecentSummary(q, results.slice(offset, offset += q.resultSlots), `block stats counter ${k}`);
    return counters;
  }

  // { [settingKey]: { total24h, total7d, daily7d } } of every aggrCounter in the current block stats
  // config, zeros before its first hit. Dimension values are left to getCategoryAggrCounterDimensions
  async categoryAggrCounterForInit(json) {
    try {
      const settings = await this._getAggrCounterSettings();
      json.categoryAggrCounter = await this._getAggrCounterSummaries(settings.map(s => s.key));
    } catch (err) {
      log.error(`Failed to load block stats counters: ${err.message}`);
      json.categoryAggrCounter = {};
    }
  }

  // { [dimension]: { [value]: { total24h, total7d, daily7d } } } of a configured aggrCounter key,
  // for the values hit in the last 7 days. Only the dimensions in the current config are listed
  async getCategoryAggrCounterDimensions(key) {
    const setting = (await this._getAggrCounterSettings()).find(s => s.key === key);
    if (!setting || _.isEmpty(setting.aggrCounter.dimensions)) return {};
    const since = Math.floor(Date.now() / 1000) - 86400 * 7;
    const members = await rclient.zrangebyscoreAsync(Constants.REDIS_KEY_BLOCK_STATS_AGGR_COUNTER_INDEX, `(${since}`, '+inf');
    const values = {}; // counter key => [dimension, value]
    for (const dimension of setting.aggrCounter.dimensions) {
      const prefix = `${key}::${dimension}::`;
      for (const member of members)
        if (member.startsWith(prefix)) values[member] = [dimension, member.slice(prefix.length)];
    }
    const summaries = await this._getAggrCounterSummaries(Object.keys(values));
    const dimensions = _.fromPairs(setting.aggrCounter.dimensions.map(d => [d, {}]));
    for (const [counterKey, [dimension, value]] of Object.entries(values))
      dimensions[dimension][value] = summaries[counterKey];
    return dimensions;
  }

  // inbound blocks of today and the previous local days, newest first; the counts cover every
  // stored member, records only the top ones
  async dailyInboundBlockStatsForInit(json) {
    const tz = sysManager.getTimezone();
    const dayStarts = [localDayStart(Date.now() / 1000, tz)];
    while (dayStarts.length < FlowAggrTool.DAILY_SUMFLOW_DAYS)
      dayStarts.push(localDayStart(dayStarts[dayStarts.length - 1] - 1, tz));

    json.dailyInboundBlockStats = await Promise.all(dayStarts.map(async ts => {
      const [ipB, ifB] = await Promise.all(['ipB', 'ifB'].map(dimension =>
        flowAggrTool.getTopSumFlowByKey(flowAggrTool.getDailySumFlowKey('global', dimension, 'out', ts), 400)
      ));
      // by country only, so blocks spread over several WANs or devices add up to one region
      const records = new Map();
      for (const flow of ipB.concat(ifB)) {
        const c = country.getCountry(flow.ip) || '';
        if (!records.has(c))
          records.set(c, c ? {country: c, cnt: 0} : {cnt: 0});
        records.get(c).cnt += Number(flow.count);
      }
      return {
        ts,
        records: topByCnt(Array.from(records.values()), DAILY_INBOUND_BLOCK_INIT_RECORDS),
        deviceCnt: new Set(ipB.map(f => f.device)).size,
        intfCnt: new Set(ifB.map(f => f.device)).size,
        countryCnt: records.size - (records.has('') ? 1 : 0),
      };
    }));
  }

  // block stats buckets whose ts falls in [begin, end), newest first, with every identity and
  // device that still exists
  async getBlockStatsInRange(begin, end) {
    const buckets = await this._getBlockStatsBuckets(begin, `(${end}`);
    return this._resolveBlockStatsBuckets(buckets, null);
  }

  // initFilter (from _getBlockStatsInitFilter) is set for init only
  _resolveBlockStatsBuckets(buckets, initFilter) {
    return buckets.map(payload => Object.assign(payload, {
      blockStats: payload.blockStats
        .filter(entry => !initFilter || initFilter.includes(entry.key))
        .map(entry => this.resolveBlockStatsEntry(entry, initFilter && initFilter.capOf(entry.key)))
    }));
  }

  // strips the sensor's internal bookkeeping fields (record group key, first/last event ts) and
  // caps the record count to the busiest ones - MAX_RECORDS_PER_KEY x buckets x settings would
  // otherwise be inlined in every init response, the same concern resolveBlockStatsEntry
  // addresses by truncating identities and dests
  summarizeEventSummaryBucket(payload) {
    const records = topByCnt(payload.records || [], EVENT_SUMMARY_MAX_RECORDS)
      .map(r => _.omit(r, ['_k', '_firstTs', '_lastTs']));
    return { ts: payload.ts, du: payload.du, key: payload.key, records };
  }

  async eventSummaryForInit(json) {
    // align the cutoff to local midnight so this is the last 7 CALENDAR days, "now - 604800" would
    // yield 7 days plus a partial 8th. Same shape as AlarmManager2.getAlarmWindowBeginTs
    const tz = sysManager.getTimezone();
    const now = tz && moment.tz.zone(tz) ? moment().tz(tz) : moment();
    const cutoff = now.subtract(EVENT_SUMMARY_RETENTION_DAYS - 1, 'days').startOf('day').unix();

    let redisKeys;
    try {
      // ZREVRANGEBYSCORE takes max before min. Members are full key strings, so the bucket
      // boundaries never have to be reconstructed from the (possibly since-changed) config
      redisKeys = await rclient.zrevrangebyscoreAsync(Constants.REDIS_KEY_EVENT_SUMMARY_INDEX, '+inf', cutoff);
    } catch (err) {
      log.error(`Failed to load event summary index: ${err.message}`);
      json.eventSummary = [];
      return;
    }
    if (_.isEmpty(redisKeys)) {
      json.eventSummary = [];
      return;
    }
    const buckets = [];
    try {
      const values = await rclient.mgetAsync(redisKeys);
      values.forEach((v, i) => {
        if (!v) return;
        try {
          buckets.push(this.summarizeEventSummaryBucket(JSON.parse(v)));
        } catch (err) {
          log.error(`Failed to parse event summary bucket ${redisKeys[i]}`, err.message);
        }
      });
    } catch (err) {
      log.error(`Failed to load event summary buckets: ${err.message}`);
    }
    json.eventSummary = buckets;
  }

  async miscForInit(json) {
    json.nameInNotif = await rclient.hgetAsync("sys:config", "includeNameInNotification")
    const fnlFlag = await rclient.hgetAsync("sys:config", "forceNotificationLocalization");
    if(fnlFlag === "1") {
      json.forceNotifLocal = true;
    } else {
      json.forceNotifLocal = false;
    }

    // for any pi doesn't have firstBinding key, they are old versions
    let firstBinding = await rclient.getAsync("firstBinding")
    if(firstBinding) {
      json.firstBinding = firstBinding
    }

    json.bootingComplete = await f.isBootingComplete()

    json.localDomainSuffix = getLocalDomainSuffix(await rclient.getAsync(Constants.REDIS_KEY_LOCAL_DOMAIN_SUFFIX));
    const noForward = await rclient.getAsync(Constants.REDIS_KEY_LOCAL_DOMAIN_NO_FORWARD);
    json.localDomainNoForward = noForward && JSON.parse(noForward) || false;
    json.cpuProfile = await this.getCpuProfile();
  }

  async kernelCrashInfoForInit(json) {
    json.kernelCrashInfo = await KernelCrashMonitor.getCrashInfo();
  }

  getHostsFast() {
    return this.hosts.all;
  }

  getHostFastByMAC(mac) {
    if (mac == null) {
      return null;
    }

    return this.hostsdb[`host:mac:${mac.toUpperCase()}`];
  }

  getHostFast(ip, fam = 4) {
    if (ip == null) {
      return null;
    }

    return this.hostsdb[`host:ip${fam}:${ip}`]
  }

  getHostFast6(ip6) {
    if(ip6) {
      return this.hostsdb[`host:ip6:${ip6}`]
    }

    return null
  }

  getHost(target, callback) {
    callback = callback || function() {}

    this.getHostAsync(target)
      .then(res => callback(null, res))
      .catch(err => {
        callback(err);
      })
  }

  async getIdentityOrHost(target, noEnvCreation = false) {
    let monitorable
    if (IdentityManager.isGUID(target)) {
      // this is very fast key lookup
      monitorable = IdentityManager.getIdentityByGUID(target)
      return monitorable
    } else {
      monitorable = await this.getHostAsync(target, noEnvCreation)
      if (monitorable) return monitorable

      return IdentityManager.getIdentityByIP(target)
    }
  }

  async getHostAsync(target, noEnvCreation = false) {
    let host, o;
    if (hostTool.isMacAddress(target)) {
      host = this.hostsdb[`host:mac:${target}`];
      o = await hostTool.getMACEntry(target)
      if (o)
        o.mac = target;
    } else {
      const fam = net.isIP(target)
      if (!fam) return null

      o = await dnsManager.resolveLocalHostAsync(target)
      host = this.hostsdb[`host:ip${fam}:${target}`];
    }
    if (host && o) {
      await host.update(Host.parse(o));
      return host;
    }

    if (o == null) return null;

    host = new Host(Host.parse(o), noEnvCreation);

    this.hostsdb[`host:mac:${o.mac}`] = host
    const index = this.hosts.all.findIndex(h => h.o.mac === o.mac)
    if (index == -1)
      this.hosts.all.push(host);
    else
      this.hosts.all[index] = host;

    if (o.ipv4Addr) this.hostsdb[`host:ip4:${o.ipv4Addr}`] = host
    this.syncV6DB(host)

    return host
  }

  // an instance's activity since the expiry reaches host:mac through its save, so redis alone is read
  async isBackSinceExpiry(mac, expired) {
    const [firstFound, lastActive] = await rclient.hmgetAsync(`host:mac:${mac}`, 'firstFoundTimestamp', 'lastActiveTimestamp')
    if (firstFound && Number(firstFound) !== Number(expired.firstFoundTimestamp || 0))
      return true
    return Boolean(lastActive) && Number(lastActive) > Number(expired.lastActiveTimestamp || expired.firstFoundTimestamp || 0)
  }

  // expired: the host:mac of a device removed by expiry, read before its removal
  async removeHost(mac, expired) {
    // the teardown is queued, the device may have come back since its expiry. Only activity counts,
    // as FireMain's own teardown briefly rewrites host:mac with spoofing fields only
    if (expired && await this.isBackSinceExpiry(mac, expired)) {
      log.info(`Device ${mac} is back since its expiry, skipping its teardown`)
      return
    }
    // a host dropped from hostsdb keeps its instance, and loading it from redis would map its
    // possibly stale address in hostsdb again
    let host = this.getHostFastByMAC(mac) || Host.getInstance(mac)
    log.info('Removing host cache', mac)
    if (!host)
      host = await this.getHostAsync(mac, true); // do not create env for host as it will be destroyed soon
    // FireMain may never have loaded an expired device, whose policy, hosts file and address
    // mappings still need the teardown
    if (!host && expired && f.isMain())
      host = new Host(Host.parse(expired), true)
    if (!host) {
      // other processes hold nothing for an expired device they never loaded
      log.verbose(`Cannot find host with MAC address: ${mac}`);
      return;
    }

    // a stale address may already map to the device that took it over
    if (this.hostsdb[`host:ip4:${host.o.ipv4Addr}`] === host) {
      delete this.hostsdb[`host:ip4:${host.o.ipv4Addr}`]
      log.info('Removing host cache', host.o.ipv4Addr)
    }
    if (Array.isArray(host.ipv6Addr)) {
      host.ipv6Addr.forEach(ip6 => {
        if (this.hostsdb[`host:ip6:${ip6}`] !== host) return
        log.info('Removing host cache', ip6)
        delete this.hostsdb[`host:ip6:${ip6}`]
      })
    }
    delete this.hostsdb[`host:mac:${mac}`]

    this.hosts.all = this.hosts.all.filter(host => host.o.mac != mac)
    await host.destroy().catch((err) => {
      log.error(`Failed to destroy device ${mac}`, err.message);
    });
  }

  async createHost(o, noWrite = false) {
    let host = await this.getHostAsync(o.mac)
    if (host) {
      log.info('createHost: already exist', o.mac)
      await host.update(o, false, !noWrite)
      return host
    }

    // a removed device whose queued teardown has not run yet keeps its instance, which the
    // constructor would return as is, old timestamps included
    host = Host.getInstance(o.mac)
    if (host) {
      log.info('createHost: instance still held', o.mac)
      await host.update(o, false, !noWrite)
    } else {
      host = new Host(o)
      !noWrite && await host.save()
    }

    this.hostsdb[`host:mac:${o.mac}`] = host
    const index = this.hosts.all.findIndex(h => h.o.mac === o.mac)
    if (index == -1)
      this.hosts.all.push(host);
    else
      this.hosts.all[index] = host;

    this.syncV6DB(host)
    return host
  }

  // maps ipv4 to host in hostsdb. host.o may already hold the new address when this runs
  // (Host.onUpdate), so the previous one is found in hostsdb instead of on the host
  syncV4DB(host, ipv4) {
    if (!host || !ipv4) return
    const key = `host:ip4:${ipv4}`
    for (const k of Object.keys(this.hostsdb)) {
      if (k !== key && k.startsWith('host:ip4:') && this.hostsdb[k] === host)
        delete this.hostsdb[k]
    }
    this.hostsdb[key] = host
  }

  syncV6DB(host) {
    if (!host || !host.ipv6Addr || !Array.isArray(host.ipv6Addr)) return

    for (const ip6 of host.ipv6Addr) {
      this.hostsdb[`host:ip6:${ip6}`] = host
    }
  }

  // take hosts list, get mac address, look up mac table, and see if
  // ipv6 or ipv4 addresses needed updating
  async syncHost(host, ipv6AddrOld) {
    if (host.o.mac == null) {
      log.error("HostManager:Sync:Error:MacNull", host.o.mac, host.o.ipv4Addr, host.o);
      throw new Error("No mac")
    }

    let ipv6array = ipv6AddrOld ? JSON.parse(ipv6AddrOld) : [];
    if (host.ipv6Addr == null) {
      host.ipv6Addr = [];
    }

    let needsave = false;

    // if updated ipv6 array is not same as the old ipv6 array, need to save the new ipv6 array to redis host:mac:
    // the number of addresses in new array is usually fewer than the old since Host.cleanV6() cleans up the expired addresses
    if (!_.isArray(ipv6array) || ipv6array.some(a => !host.ipv6Addr.includes(a)) || host.ipv6Addr.some(a => !ipv6array.includes(a)))
      needsave = true;

    if (needsave == true) {
      await host.save()
    }
  }

  getHosts(callback) {
    callback = callback || function(){}

    util.callbackify(this.getHostsAsync).bind(this)(callback)
  }

  // this only returns ture for host that has individual policies, we don't need to worry about
  // tag policies until dhcpIgnore on tag is considered as standalone policy (other than working
  // together with interface policy)
  async _hasDHCPReservation(h) {
    try {
      // if the ip allocation on an old (stale) device is changed in fireapi, firemain will not execute ipAllocation function on the host object, which sets intfIp in host:mac
      // therefore, need to check policy:mac to determine if the device has reserved IP instead of host:mac
      let policy
      if (_.get(this.hostsdb, ['host:mac:' + h.mac, policy])) {
        policy = this.hostsdb['host:mac:' + h.mac].policy.ipAllocation
      } else {
        policy = JSON.parse(await rclient.hgetAsync('policy:mac:' + h.mac, 'ipAllocation'))
      }
      if (!policy) return false
      if (policy.dhcpIgnore) return true
      if (platform.isFireRouterManaged()) {
        if (policy.allocations && Object.keys(policy.allocations).some(uuid => policy.allocations[uuid].type === "static" && sysManager.getInterfaceViaUUID(uuid)))
          return true;
      } else {
        if (policy.type === "static")
          return true;
      }
    } catch (err) { }
    return false;
  }

  // devices kept visible however long they have been inactive: port forward targets, DHCP
  // reservations, APC assets, and pinned devices when includePinned is set
  // strict: throw when the APC assets cannot be read instead of leaving them out
  async getAlwaysVisibleMACs(portforwardConfig, includePinned, strict = false) {
    const macs = new Set()
    if (portforwardConfig && Array.isArray(portforwardConfig.maps))
      portforwardConfig.maps.forEach(p => macs.add(p.toMac))

    for (const mac of await rclient.smembersAsync(Constants.REDIS_KEY_HOST_DHCPCONF))
      macs.add(mac)

    if (includePinned)
      for (const mac of await rclient.smembersAsync(Constants.REDIS_KEY_HOST_PINNED))
        macs.add(mac)

    if (platform.isFireRouterManaged()) {
      try {
        const networkConfig = await FireRouter.getConfig();
        const assets = _.get(networkConfig, ["apc", "assets"]);
        if (_.isObject(assets)) {
          for (const assetMac of Object.keys(assets)) {
            if (hostTool.isMacAddress(assetMac))
              macs.add(assetMac.toUpperCase());
          }
        }
      } catch (err) {
        log.error("Failed to get APC assets from FireRouter config", err.message);
        if (strict) throw err
      }
    }
    return macs
  }

  // super resource-heavy function, be careful when calling this
  async getHostsAsync(options = {}) {
    log.verbose("getHosts: started");
    const forceReload = options.forceReload || false;
    const includeInactiveHosts = options.includeInactiveHosts || false;
    const includePinnedHosts = options.includePinnedHosts || false;
    const includePrivateMac = options.hasOwnProperty("includePrivateMac") ? options.includePrivateMac : true;

    const hosts = await lock.acquire("LOCK_GET_HOSTS", async () => {
      // Only allow requests be executed in a frenquency lower than 1 per minute
      const getHostsActiveExpire = Math.floor(new Date() / 1000) - 60 // 1 min
      if (!forceReload && this.getHostsLast && this.getHostsLast > getHostsActiveExpire && _.isEqual(this.getHostsLastOptions, options)) {
        log.verbose("getHosts: too frequent, returning cache");
        if(this.hosts.all && this.hosts.all.length > 0){
          return this.hosts.all
        }
      }
  
      this.getHostsActive = true
      this.getHostsLast = Math.floor(new Date() / 1000);
      this.getHostsLastOptions = options;
      // end of mutx check
      const portforwardConfig = await this.getPortforwardConfig();

      for (let h in this.hostsdb) {
        if (this.hostsdb[h]) {
          this.hostsdb[h]._mark = false;
        }
      }
      const inactiveTS = Date.now()/1000 - fc.getConfig().timing['host.active'] || INACTIVE_TIME_SPAN
      const visibleMACs = new Set()
      for (const mac of await hostTool.getMACsByTime(inactiveTS))
        visibleMACs.add(mac)
      for (const mac of await this.getAlwaysVisibleMACs(portforwardConfig, includePinnedHosts))
        visibleMACs.add(mac)

      const MACs = includeInactiveHosts ? new Set(await hostTool.getMACsByTime(0)) : visibleMACs
      this._totalHosts = MACs.size;
      let multiarray = [];
      for (const mac of MACs) {
        multiarray.push(['hgetall', hostTool.getMacKey(mac)])
      }
      const replies = await rclient.multi(multiarray).execAsync();
      log.debug("getHosts: multi hgetall done");
      await asyncNative.eachLimit(replies, 50, async (o) => {
        if (!o || !o.mac) {
          // defensive programming
          return;
        }
        if (!hostTool.isMacAddress(o.mac)) {
          log.error(`Invalid MAC address: ${o.mac}`);
          return;
        }
        o.devId = "hosts:" + o.mac;
        const ipv6AddrOld = o.ipv6Addr
        if (o.ipv4) {
          o.ipv4Addr = o.ipv4;
        }
        const hasNonLocalIP = o.ipv4Addr && !sysManager.isLocalIP(o.ipv4Addr);
        const isPrivateMac = o.mac && hostTool.isPrivateMacAddress(o.mac);
        // device might be created during migration with only found ts but no active ts
        // always return devices that has DHCP reservation or port forwards
        const valid = !isPrivateMac || includePrivateMac
        if (!valid)
          return;
        if (hasNonLocalIP) {
          // do not show non-local IP to prevent confusion
          o.ipv4Addr = undefined;
          o.ipv4 = undefined;
        }
  
        //log.info("Processing GetHosts ",o);
        let hostbymac = this.hostsdb["host:mac:" + o.mac];
        let hostbyip = o.ipv4Addr ? this.hostsdb["host:ip4:" + o.ipv4Addr] : null;
  
        if (hostbymac == null) {
          hostbymac = new Host(Host.parse(o));
          this.hosts.all.push(hostbymac);
          this.hostsdb['host:mac:' + o.mac] = hostbymac;
        } else {
          if (o.ipv4 != hostbymac.o.ipv4) {
            // the physical host get a new ipv4 address
            // remove host:ip4 entry from this.hostsdb only if the entry belongs to this mac
            if (hostbyip && hostbyip.o.mac === o.mac)
              delete this.hostsdb['host:ip4:' + hostbymac.o.ipv4]
          }
  
          try {
            const ipv6Addr = o.ipv6Addr && JSON.parse(o.ipv6Addr) || []
            if (hostbymac.ipv6Addr && Array.isArray(hostbymac.ipv6Addr)) {
              // verify if old ipv6 addresses in 'hostbymac' still exists in new record in 'o'
              for (const oldIpv6 of hostbymac.ipv6Addr) {
                if (!ipv6Addr.includes(oldIpv6)) {
                  // the physical host dropped old ipv6 address
                  this.hostsdb['host:ip6:' + oldIpv6] = null;
                }
              }
            }
          } catch(err) {
            log.error('Failed to check v6 address of', o.mac, err)
          }
  
          await hostbymac.update(Host.parse(o));
        }
  
        // do not update host:ip4 entries in this.hostsdb since it may be previously occupied by other host
        // it will be updated later by checking if there is double mapping
        // this.hostsdb['host:ip4:' + o.ipv4Addr] = hostbymac;
        // ipv6 address conflict hardly happens, so update here is relatively safe
        this.syncV6DB(hostbymac)
  
        hostbymac.stale = !visibleMACs.has(hostbymac.o.mac);
        hostbymac._mark = true;

        if (this.wifiSDAddresses.includes(o.mac)) hostbymac.wifiSD = true
        // two mac have the same IP,  pick the latest, until the otherone update itself
        if (hostbyip != null && hostbyip.o.mac != hostbymac.o.mac) {
          if ((hostbymac.o.lastActiveTimestamp || 0) > (hostbyip.o.lastActiveTimestamp || 0)) {
            log.verbose(`${hostbymac.o.mac} is more up-to-date than ${hostbyip.o.mac}`);
            this.hostsdb['host:ip4:' + o.ipv4Addr] = hostbymac;
          } else {
            log.verbose(`${hostbyip.o.mac} is more up-to-date than ${hostbymac.o.mac}`);
            this.hostsdb['host:ip4:' + o.ipv4Addr] = hostbyip;
          }
        } else {
          // update host:ip4 entries in this.hostsdb here if it is a new IPv4 address or belongs to the same device
          if (o.ipv4Addr)
            this.hostsdb['host:ip4:' + o.ipv4Addr] = hostbymac;
        }
        await hostbymac.cleanV6()
        if (f.isMain()) {
          await this.syncHost(hostbymac, ipv6AddrOld)
          hostbymac.updateHostsFile().catch((err) => {
            log.error(`Failed to update hosts file of ${hostbymac.o.mac}`, err.message);
          });
        }
      })
  
      // NOTE: all hosts dropped are still kept in Host.instances
      this.hostsdb = _.pickBy(this.hostsdb, {_mark: true})
      this.hosts.all = _.filter(this.hosts.all, {_mark: true})
      this.hosts.all = _.uniqBy(this.hosts.all, _.property("o.mac")); // in case multiple Host objects with same MAC addresses are added to the array due to race conditions
  
      // for (const key in this.hostsdb) {
      //   if (!this.hostsdb[key]._mark) {
      //     this.hostsdb[key].destory()
      //     delete this.hostsdb[key]
      //   }
      // }
      // // all hosts dropped should have been destroyed, but just in case
      // const groupsByMark = _.groupBy(this.hosts.all, '_mark')
      // for (const host of groupsByMark.false || []) { host.destroy() }
      // this.hosts.all = groupsByMark.true || []
  
      this.hosts.all.sort(function (a, b) {
        return (b.o.lastActiveTimestamp || 0) - (a.o.lastActiveTimestamp || 0);
      })
  
      log.verbose("getHosts: done, Devices: ", this.hosts.all.length);
  
      return this.hosts.all;
    }).catch((err) => {
      log.error(`Error occurred in getHostsAsync`, err.message);
      return this.hosts.all;
    });
    return hosts;
  }

  getUniqueId() { return '0.0.0.0' }

  static getClassName() { return 'System' }

  _getPolicyKey() { return 'policy:system' }

  static defaultPolicy() {
    const policy = Object.assign(super.defaultPolicy(), {
      qos: {state: false},
      ntp_redirect: { state: false },
      basic_suricata: { ruleSets: [] },
      msp_suricata: { ruleSets: [] },
      dns_proxy: {},
      ddns: {},
      nse_scan: { state: false },
      internet_speedtest: {},
      apiInterface: { state: false }, // FireApi listens on the monitoring interfaces
      device_service_scan: true, // DeviceServiceScanSensor scans when the system key is missing
    })
    // no value stops a scheduled scan: any valid cron starts a job, and InternalScanSensor rolls back one without
    delete policy.weak_password_scan;
    return policy;
  }

  // the clients a system vpnClient policy names: multiClients, or the policy itself in the single client form
  static vpnClientsOf(policy) {
    if (!_.isObject(policy)) return [];
    return (_.isArray(policy.multiClients) ? policy.multiClients : [ policy ]).filter(c => _.isObject(c));
  }

  static vpnClientProfileId(client) {
    return client.type && client[client.type] && client[client.type].profileId || null;
  }

  // stops a client: only the identity goes in, vpnClient() saves any settings it is given
  static _vpnClientStop(client) {
    return { type: client.type, state: false, [client.type]: { profileId: HostManager.vpnClientProfileId(client) } };
  }

  // the name server fields of the system dnsmasq policy and the dnsmasq.js server list each sets. a field sets
  // its servers only when it holds an array, PolicyManager.dnsmasq() and _dnsmasqClearing() both go by this
  static dnsServerFields() {
    return { secondaryDnsServers: 'secondary', alternativeDnsServers: 'alternative' };
  }

  // PolicyManager.dnsmasq() sets only the name servers a value holds, so one applied and gone since is cleared
  // with [], as never set. an already cleared one is left out, so the next round settles on value
  static _dnsmasqClearing(value, applied) {
    if (!_.isObject(applied)) return value;
    const gone = Object.keys(HostManager.dnsServerFields())
      .filter(k => Array.isArray(applied[k]) && applied[k].length > 0 && !Array.isArray(_.get(value, k)));
    if (gone.length === 0) return value;
    return Object.assign({}, value, ...gone.map(k => ({ [k]: [] })));
  }

  // a removed vpnClient stops each client it started, its default names none
  static removedPolicy(key, applied) {
    if (key === 'vpnClient' && _.isObject(applied)) {
      return { multiClients: HostManager.vpnClientsOf(applied).filter(c => HostManager.vpnClientProfileId(c))
        .map(c => HostManager._vpnClientStop(c)) };
    }
    if (key === 'dnsmasq')
      return HostManager._dnsmasqClearing(super.removedPolicy(key, applied), applied);
    return super.removedPolicy(key, applied);
  }

  // vpnClient() acts only on the clients the policy names, so one running client the policy no longer names
  // is stopped by adding it with state false, ahead of the retained clients so a slow or failing start can't hold it up
  static reconciledPolicy(key, value, applied) {
    if (key === 'dnsmasq') return HostManager._dnsmasqClearing(value, applied);
    if (key !== 'vpnClient') return value;
    // a value that is not an object names no client, vpnClientsOf gives none
    const named = new Set(HostManager.vpnClientsOf(value).map(c => HostManager.vpnClientProfileId(c)));
    const dropped = HostManager.vpnClientsOf(applied)
      .filter(c => c.state === true && HostManager.vpnClientProfileId(c) && !named.has(HostManager.vpnClientProfileId(c)));
    if (dropped.length === 0) return value;
    return { multiClients: [ ...dropped.map(c => HostManager._vpnClientStop(c)), ...HostManager.vpnClientsOf(value) ] };
  }

  // the policy keys setPolicyAsync() merges into the stored object, a sub-key the request leaves out stays
  static mergedPolicyKeys() { return ['dnsmasq', 'vpn'] }

  async setPolicyAsync(name, policy, syncToMsp = false) {
    if (!this.policy) await this.loadPolicyAsync();
    if (HostManager.mergedPolicyKeys().includes(name)) {
      policy = Object.assign({}, this.policy[name], policy)
    }

    await super.setPolicyAsync(name, policy, syncToMsp)
  }

  async ipAllocation(policy) {
    await dnsmasq.writeAllocationOption(null, policy)
  }

  isMonitoring() {
    return this.spoofing;
  }

  async getQosConfs() {
    try {
      const qosString = await rclient.hgetAsync('policy:system', 'qos')
      if (!qosString) return null

      const qosConfs = JSON.parse(qosString)
      return qosConfs
    } catch(err) {
      log.error('Error reading policy:system => qos', err)
      return null
    }
  }
  async getAppConfs() {
    try {
      const appString = await rclient.hgetAsync('policy:system', 'app')
      if (!appString) return null

      const appConfs = JSON.parse(appString)
      return appConfs
    } catch(err) {
      log.error('Error reading policy:system => app', err)
      return null
    }
  }

  // what qos() and app() read from the network: the WAN roles, and readiness where it counts
  async qosInputs() {
    const wans = sysManager.getWanInterfaces();
    const wanConfUUIDs = Object.keys(_.get(this.policy, "app.bandwidth.wanConfs") || {});
    const uuids = _.uniq(wans.map(w => w.uuid).concat(wanConfUUIDs)).sort();
    const primaryWan = sysManager.getPrimaryWanInterface();
    const uuidViews = await sysManager.interfaceInputs(uuids.map(uuid => sysManager.getInterfaceViaUUID(uuid)), ['uuid', 'type', 'backup', 'ready']);
    // app() skips backups whatever their readiness
    for (const view of uuidViews)
      if (view.backup === true)
        delete view.ready;
    return {
      policy: _.cloneDeep({ qos: this.policy && this.policy.qos, app: this.policy && this.policy.app }),
      wanType: sysManager.getWanType(),
      primaryWan: primaryWan && primaryWan.uuid,
      wans: await sysManager.interfaceInputs(wans, ['name', 'uuid', 'type', 'backup']),
      uuidViews,
      defaultWan: await sysManager.interfaceInputs([sysManager.getDefaultWanInterface()], ['uuid', 'backup'])
    };
  }

  async qos(policy, wanUUID) {
    if (wanUUID) { // per-wan config
      let upload = true;
      let download = true;
      await NetworkProfile.ensureCreateEnforcementEnv(wanUUID);
      const oifSet = NetworkProfile.getOifIpsetName(wanUUID);
      if (_.isObject(policy)) {
        if (_.has(policy, "upload"))
          upload = policy.upload;
        if (_.has(policy, "download"))
          download = policy.download;
      }
      // add fallback connmark rule for upload/download traffic
      let mark = 0x0;
      if (upload)
        mark |= 0x800000;
      if (download)
        mark |= 0x10000;
      let rule4 = new Rule("mangle").chn("FW_QOS_GLOBAL_FALLBACK")
        .mdl("set", `--match-set ${ipset.CONSTANTS.IPSET_MONITORED_NET} src,src`)
        .mdl("set", `! --match-set ${ipset.CONSTANTS.IPSET_MONITORED_NET} dst,dst`)
        .mdl("set", `--match-set ${oifSet} dst,dst`)
        .jmp(`CONNMARK --set-xmark 0x${(mark & QoS.QOS_UPLOAD_MASK).toString(16)}/0x${QoS.QOS_UPLOAD_MASK.toString(16)}`)
        .comment(`global-qos`);
      let rule6 = rule4.clone().fam(6);
      await iptc.addRule(rule4.opr('-A'));
      await iptc.addRule(rule6.opr('-A'));

      rule4 = new Rule("mangle").chn("FW_QOS_GLOBAL_FALLBACK")
        .mdl("set", `! --match-set ${ipset.CONSTANTS.IPSET_MONITORED_NET} src,src`)
        .mdl("set", `--match-set ${oifSet} src,src`)
        .mdl("set", `--match-set ${ipset.CONSTANTS.IPSET_MONITORED_NET} dst,dst`)
        .jmp(`CONNMARK --set-xmark 0x${(mark & QoS.QOS_DOWNLOAD_MASK).toString(16)}/0x${QoS.QOS_DOWNLOAD_MASK.toString(16)}`)
        .comment(`global-qos`);
      rule6 = rule4.clone().fam(6);
      await iptc.addRule(rule4.opr('-A'));
      await iptc.addRule(rule6.opr('-A'));
    } else { // global config
      let state = false;
      let qdisc = "fq_codel";
      switch (typeof policy) {
        case "boolean":
          state = policy;
          break;
        case "object":
          state = _.has(policy, "state") ? policy.state : true;
          qdisc = policy.qdisc || "fq_codel";
          break;
        default:
          return;
      }
      // FW_QOS_GLOBAL_FALLBACK is rebuilt as flush-then-append with awaits in between, so two
      // concurrent runs interleave into flush/flush/append/append and duplicate every rule. The
      // callers are not serialized with each other (one firerouter reload emits
      // MSG_SYS_NETWORK_INFO_RELOADED twice, and PolicyManager applies policies in parallel), so
      // this has to be guarded here rather than at any single call site. Only the global branch
      // takes the lock, the per-wan branch above is re-entered below while it's still held.
      await lock.acquire("LOCK_QOS_GLOBAL", async () => {
        await iptc.addRule(new Rule('mangle').chn('FW_QOS_GLOBAL_FALLBACK').opr('-F'));
        await iptc.addRule(new Rule('mangle').fam(6).chn('FW_QOS_GLOBAL_FALLBACK').opr('-F'));
        const wanConfs = _.isObject(policy) && policy.wanConfs || {};
        const wanType = sysManager.getWanType();
        const primaryWanIntf = sysManager.getPrimaryWanInterface();
        const primaryWanUUID = primaryWanIntf && primaryWanIntf.uuid;
        if (platform.isFireRouterManaged()) {
          for (const wanIntf of sysManager.getWanInterfaces()) {
            const uuid = wanIntf.uuid;
            if (_.has(wanConfs, uuid))
              await this.qos(wanConfs[uuid], uuid);
            else {
              // use global config as a fallback for primary WAN or all wans in load balance mode
              if (uuid === primaryWanUUID || wanType === Constants.WAN_TYPE_LB)
                await this.qos(policy, uuid)
            }
          }
        }

        if (!state) {
          await platform.setQoSBandwidth(Constants.QOS_MAX_BANDWIDTH_MBPS, Constants.QOS_MAX_BANDWIDTH_MBPS);
        } else {
          const appConfs = await this.getAppConfs();
          this.app(appConfs).catch((err) => {
            log.error(`Failed to set app qos bandwidth`, err.message);
          });
        }
        await this.setupDefaultQosAutoRules();
        await this.setupDscpOverride();
        await platform.switchQoS(state, qdisc);
      });
    } 
  }

  async setupDscpOverride() {
    const qosConfs = await this.getQosConfs();
    let op = '-D';
    if (qosConfs && qosConfs.state === true && qosConfs.enableDscpOverride === true) {
      op = '-A';
    }

    let rule = new Rule("mangle").chn("FW_POSTROUTING")
      .jmp(`FW_POSTROUTING_DSCP_OVERRIDE`);
    await iptc.addRule(rule.opr(op));
    let rule6 = rule.clone().fam(6);
    await iptc.addRule(rule6.opr(op));
  }

  async setupDefaultQosAutoRules() {
    const qosConfs = await this.getQosConfs();
    let op = '-D';
    if (qosConfs && qosConfs.state === true && qosConfs.enableDefaultQosRules === true) {
      op = '-A';
    }
    // setup default qos auto rules to FW_QOS_AUTO chain 
    let rule4 = new Rule("mangle").chn("FW_QOS_AUTO")
    .mdl("set", `--match-set ${ipset.CONSTANTS.IPSET_MONITORED_NET} src,src`)
    .mdl("set", `! --match-set ${ipset.CONSTANTS.IPSET_MONITORED_NET} dst,dst`)
    .mdl("dscp", "--dscp 0x2e")
    .jmp(`CONNMARK --set-xmark 0x${QoS.QOS_UPLOAD_MASK.toString(16)}/0x${QoS.QOS_UPLOAD_MASK.toString(16)}`)
    .comment(`fw_qos_auto_upload`);
    let rule6 = rule4.clone().fam(6);
    await iptc.addRule(rule4.opr(op));
    await iptc.addRule(rule6.opr(op));

    rule4 = new Rule("mangle").chn("FW_QOS_AUTO")
      .mdl("set", `! --match-set ${ipset.CONSTANTS.IPSET_MONITORED_NET} src,src`)
      .mdl("set", `--match-set ${ipset.CONSTANTS.IPSET_MONITORED_NET} dst,dst`)
      .mdl("dscp", "--dscp 0x2e")
      .jmp(`CONNMARK --set-xmark 0x${QoS.QOS_DOWNLOAD_MASK.toString(16)}/0x${QoS.QOS_DOWNLOAD_MASK.toString(16)}`)
      .comment(`fw_qos_auto_download`);
    rule6 = rule4.clone().fam(6);
    await iptc.addRule(rule4.opr(op));
    await iptc.addRule(rule6.opr(op));

    // setup default qos auto rules to FW_POSTROUTING_DSCP_OVERRIDE chain
    rule4 = new Rule("mangle").chn("FW_POSTROUTING_DSCP_OVERRIDE")
      .mdl("mark", `--mark 0x${QoS.QOS_UPLOAD_MASK.toString(16)}/0x${QoS.QOS_UPLOAD_MASK.toString(16)}`)
      .jmp(`DSCP --set-dscp 0x2e`)
      .comment(`fw_qos_auto_upload`);
    rule6 = rule4.clone().fam(6);
    await iptc.addRule(rule4.opr(op));
    await iptc.addRule(rule6.opr(op));

    rule4 = new Rule("mangle").chn("FW_POSTROUTING_DSCP_OVERRIDE")
      .mdl("mark", `--mark 0x${QoS.QOS_DOWNLOAD_MASK.toString(16)}/0x${QoS.QOS_DOWNLOAD_MASK.toString(16)}`)
      .jmp(`DSCP --set-dscp 0x2e`)
      .comment(`fw_qos_auto_download`);
    rule6 = rule4.clone().fam(6);
    await iptc.addRule(rule4.opr(op));
    await iptc.addRule(rule6.opr(op));


    // setup default tc rules auto redirect these packets which are marked by FW_QOS_AUTO chain to high priority queue
    for (const direction of ['upload', 'download']) {
      const device = direction === 'upload' ? 'ifb0' : 'ifb1';
      const fwmask = direction === 'upload' ? QoS.QOS_UPLOAD_MASK : QoS.QOS_DOWNLOAD_MASK;
      const filterId = Number(127).toString(16);
      const classId = Number(Constants.NO_LIMIT_HIGH_PRIO_CLASS_ID).toString(16);
      let tcCmd = `sudo tc filter replace dev ${device} parent 1: handle 800::0x${filterId} prio 1 u32 match mark 0x${fwmask.toString(16)} 0x${fwmask.toString(16)} flowid 1:0x${classId}`;
      await exec(tcCmd).catch((err) => {
        log.error(`Failed to create tc filter ${tcCmd}`, err.message);
      });
    }

  }

  async acl(state) {
    if (state == false) {
      await ipset.add(ipset.CONSTANTS.IPSET_ACL_OFF, ipset.CONSTANTS.IPSET_MATCH_ALL_SET4);
      await ipset.add(ipset.CONSTANTS.IPSET_ACL_OFF, ipset.CONSTANTS.IPSET_MATCH_ALL_SET6);
    } else {
      await ipset.del(ipset.CONSTANTS.IPSET_ACL_OFF, ipset.CONSTANTS.IPSET_MATCH_ALL_SET4);
      await ipset.del(ipset.CONSTANTS.IPSET_ACL_OFF, ipset.CONSTANTS.IPSET_MATCH_ALL_SET6);
    }
    // refresh connmark to ensure the acl takes effect immediately on established connections
    blockControl.scheduleRefreshConnmark();
  }

  async app(policy) {
    if (!policy) {
      return;
    }
    // serialize with concurrent callers: app() is reached from the policy apply path, from the
    // MSG_SYS_NETWORK_INFO_RELOADED handler and from qos() itself, and overlapping runs race on
    // setQoSBandwidth, leaving whichever happens to finish last in effect.
    await lock.acquire("LOCK_QOS_APP", async () => {
      //following part should be executed when app conf changes or WAN changes
      //only set the speed limit base on config when qos is adaptive mode otherwise set to max speed

      // get current qos mode
      const qosConfs = await this.getQosConfs();
      if (!qosConfs || !qosConfs.state || qosConfs.mode !== Constants.QOS_MODE_ADAPTIVE) {
        log.info("Set app Qos to max speed since qos is not in adaptive mode");
        await platform.setQoSBandwidth(Constants.QOS_MAX_BANDWIDTH_MBPS, Constants.QOS_MAX_BANDWIDTH_MBPS);
        return;
      }

      // for load balance mode, set the speed rate limit to sum of all WANs
      // for failover mode, set the speed to primary WAN only
      // const appConfs = await this.getAppConfs();
      const wanType = sysManager.getWanType();
      const bandwidth = policy && policy.bandwidth || {};
      let uploadSpeed = parseInt(bandwidth.upload) || 0;
      let downloadSpeed = parseInt(bandwidth.download) || 0;
      if (bandwidth.wanConfs) {
        let totalUpload = 0;
        let totalDownload = 0;
        const activeWanIntf = sysManager.getDefaultWanInterface();
        const activeWanUUID = activeWanIntf && activeWanIntf.uuid;
        // a load_balance backup is the default WAN only while it carries all traffic alone, like the active primary_standby WAN
        const backupInUse = wanType === Constants.WAN_TYPE_LB && activeWanIntf && activeWanIntf.backup === true;
        if (wanType === Constants.WAN_TYPE_FAILOVER || wanType === Constants.WAN_TYPE_SINGLE || backupInUse) {
          if (_.has(bandwidth.wanConfs, activeWanUUID)) {
            const wanConf = bandwidth.wanConfs[activeWanUUID];
            totalUpload = parseInt(wanConf.upload) || 0;
            totalDownload = parseInt(wanConf.download) || 0;
          }
        } else if (wanType === Constants.WAN_TYPE_LB) {
          for (const [wanId, wanConf] of Object.entries(bandwidth.wanConfs)) {
            const intf = sysManager.getInterfaceViaUUID(wanId);
            if (!intf || intf.type !== "wan" || !intf.ready || intf.backup === true)
              continue;
            totalUpload += parseInt(wanConf.upload) || 0;
            totalDownload += parseInt(wanConf.download) || 0;
          }
        }
        uploadSpeed = totalUpload;
        downloadSpeed = totalDownload;
      }
      log.info(`Set app QoS bandwidth to upload: ${uploadSpeed} mbps, download: ${downloadSpeed} mbps`);

      await platform.setQoSBandwidth(uploadSpeed, downloadSpeed);
    });
  }

  async aclTimer(policy = {}) {
    if (this._aclTimer)
      clearTimeout(this._aclTimer);
    if (policy.hasOwnProperty("state") && !isNaN(policy.time) && policy.time) {
      const nextState = policy.state;
      if (Number(policy.time) > Date.now() / 1000) {
        this._aclTimer = setTimeout(() => {
          log.info(`Set acl to ${nextState} in acl timer`);
          this.setPolicy("acl", nextState);
          this.setPolicy("aclTimer", {});
        }, policy.time * 1000 - Date.now());
      } else {
        // old timer is already expired when the function is invoked, maybe caused by system reboot
        if (!this.policy || !this.policy.acl || this.policy.acl != nextState) {
          log.info(`Set acl to ${nextState} immediately in acl timer`);
          this.setPolicy("acl", nextState);
        }
        this.setPolicy("aclTimer", {});
      }
    }
  }

  async spoof(state) {
    this.spoofing = state;
    if (state == false) {
      // create dev flag file if it does not exist, and restart bitbridge
      // bitbridge binary will be replaced with mock file if this flag file exists
      try {
        await fs.promises.access(`${f.getFirewallaHome()}/bin/dev`, fs.constants.F_OK)
      } catch(err) {
        await execFile("touch", [`${f.getFirewallaHome()}/bin/dev`])
        sm.scheduleReload();
      }
    } else {
      const redisSpoofOff = await rclient.getAsync('sys:bone:spoofOff');
      if (redisSpoofOff) {
        return;
      }
      // remove dev flag file if it exists and restart bitbridge
      try {
        await fs.promises.access(`${f.getFirewallaHome()}/bin/dev`, fs.constants.F_OK)
        await execFile("rm", [`${f.getFirewallaHome()}/bin/dev`])
        sm.scheduleReload();
      } catch(err) {}
    }
  }

  async enhancedSpoof(state) {
    await modeManager.toggleCompatibleSpoof(state);
  }

  async shield(policy) {

  }

  // what is bound directly to a VPN client profileId or 'VWG:<uuid>', for its connectivity alarms
  async getVpnUsage(id) {
    const start = Date.now();
    const usage = { devicecount: await this.getVpnActiveDeviceCount(id) };
    try {
      const wanUUID = id.startsWith(Constants.ACL_VIRT_WAN_GROUP_PREFIX) ? id : `${Constants.ACL_VPN_CLIENT_WAN_PREFIX}${id}`;
      const routes = await policyManager2.countRouteRules(wanUUID);
      const dnscrypt = require('../extension/dnscrypt/dnscrypt.js');
      const unbound = require('../extension/unbound/unbound.js');
      // bound as dnscrypt.setOutgoingFWMarkKey and unbound.prepareConfigFile read it
      const boundHere = (vpnClient) => vpnClient && vpnClient.state && vpnClient.profileId === id ? 1 : 0;
      const dohApplied = fc.isFeatureOn('doh') ? boundHere((await dnscrypt.getSettings()).vpnClient) : 0;
      const unboundApplied = fc.isFeatureOn('unbound') ? boundHere((await unbound.getConfig()).vpnClient) : 0;
      Object.assign(usage, routes, { dohApplied, unboundApplied });
    } catch (err) {
      // fail open, the alarm and the reconnect after it matter more than these counts
      log.error(`Failed to read usage of VPN ${id}`, err.message);
    }
    log.verbose(`Usage of VPN ${id} read in ${Date.now() - start} ms`, usage);
    return usage;
  }

  async getVpnActiveDeviceCount(profileId) {
    let activeHosts = this.getActiveHosts();
    let iCount = 0;
    for (const host of activeHosts) {
      const ip4 = host.o.ipv4Addr;
      if (!ip4)
        continue;
      // first check if device is in a LAN, otherwise VPN client will not take effect at all
      const iface = sysManager.getInterfaceViaIP(ip4);
      if (!iface || !iface.name || !iface.uuid)
        continue;
      let isInLAN = false;
      if (iface.type === "lan")
        isInLAN = true;
      if (platform.isOverlayNetworkAvailable()) {
        // on red/blue/navy, if overlay and primary network are in the same subnet, getInterfaceViaIP will return primary network, which is LAN
        if (sysManager.inMySubnets4(ip4, `${iface.name}:0`))
          isInLAN = true;
      }
      if (!isInLAN)
        continue;
      // check device level vpn client settings
      let pid = await host.getVpnClientProfileId();
      if (pid) {
        if (pid === profileId)
          iCount += 1;
        continue;
      }
      // check group level vpn client settings
      let tags = [];
      for (const type of Object.keys(Constants.TAG_TYPE_MAP)) {
        const uids = await host.getTags(type) || [];
        tags.push(...uids);
      }
      tags = _.uniq(tags);
      let tagMatched = false;
      for (const uid of tags) {
        const tag = TagManager.getTagByUid(uid);
        if (tag) {
          pid = await tag.getVpnClientProfileId();
          if (pid) {
            if (pid === profileId)
              iCount += 1;
            tagMatched = true;
            break;
          }
        }
      }
      if (tagMatched)
        continue;
      // check network level vpn client settings
      const uuid = iface.uuid;
      const networkProfile = uuid && NetworkProfileManager.getNetworkProfile(uuid);
      if (networkProfile) {
        pid = await networkProfile.getVpnClientProfileId();
        if (pid) {
          if (pid === profileId)
            iCount += 1;
          continue;
        }
      }
    }
    return iCount;
  }

  async getVPNClientInstance(profile, fast = true) {
    const type = profile.type
    const profileId = HostManager.vpnClientProfileId(profile);
    if (!profileId) {
      throw new Error("VPN client profileId is not specified");
    }
    const instance = VPNClient.getInstance(profileId)
    if (instance) return instance
    else if (fast) throw new Error(`VPN client ${profileId} not found`)

    const c = VPNClient.getClass(type);
    if (!c) {
      throw new Error(`Unsupported VPN client type: ${type}`);
    }
    const exists = await c.profileExists(profileId);
    if (!exists) {
      throw new Error(`VPN client ${profileId} does not exist`)
    }
    return new c({ profileId });
  }

  async _isStrictVPN(policy) {
    try {
      const vpnClient = await this.getVPNClientInstance(policy)
      const settings = await vpnClient.loadSettings();
      return settings.strictVPN;
    } catch(err) {
      log.error(err.message)
      return false
    }
  }

  /// return a list of profile id of every enabled VPN client, kill switch or not. Route rules with
  /// routeType=hard block on disconnect regardless of strictVPN, so OSI matches them against this.
  getAllActiveVPNClients(policy) {
    const list = [];
    const multiClients = policy.multiClients;
    if (_.isArray(multiClients)) {
      for (const client of multiClients) {
        if (!client.state)
          continue;
        const profileId = HostManager.vpnClientProfileId(client);
        if (profileId)
          list.push(profileId);
      }
    }

    return list;
  }

  /// return a list of profile id
  async getAllActiveStrictVPNClients(policy) {
    const list = [];
    const multiClients = policy.multiClients;
    if (_.isArray(multiClients)) {
      for (const client of multiClients) {
        const state = client.state;
        if (state) {
          const result = await this._isStrictVPN(client);
          if (result) {
            list.push(HostManager.vpnClientProfileId(client));
          }
        }
      }
    }   

    return list;
  }

  async vpnClient(policy) {
    /*
      multiple vpn clients config
      {
        "multiClients": [
          {
            "type": "wireguard",
            "state": true,
            "wireguard": {
              "profileId": "xxxxx"
            }
          },
          {
            "type": "openvpn",
            "state": true,
            "openvpn": {
              "profileId": "yyyyy"
            }
          }
        ]
      }
    */

    const updatedClients = HostManager.vpnClientsOf(policy).map(p => Object.assign({}, p))

    // reads every profile into memory
    await VPNClient.getVPNProfilesForInit()

    for (const policy of updatedClients) {
      const { type, state } = policy
      const profileId = HostManager.vpnClientProfileId(policy);
      if (!profileId) continue
      let settings = policy[type] && policy[type].settings || {};
      let vpnClient
      try {
        vpnClient = await this.getVPNClientInstance(policy);
      } catch(err) {
        log.error(err)
        continue
      }
      if (Object.keys(settings).length > 0)
        await vpnClient.saveSettings(settings);
      settings = await vpnClient.loadSettings(); // settings is merged with default settings
      const rtId = await vpnClientEnforcer.getRtId(vpnClient.getInterfaceName());
      if (!rtId) {
        log.error(`Routing table id is not found for ${profileId}`);
        continue
      }
      if (state === true) {
        let setupResult = true;
        await vpnClient.setup().catch((err) => {
          // do not return false here since following start() operation should fail
          log.error(`Failed to setup ${type} client for ${profileId}`, err);
          setupResult = false;
        });
        if (!setupResult) {
          continue
        }
        await vpnClient.start();
      } else {
        // proceed to stop anyway even if setup is failed
        await vpnClient.setup().catch((err) => {
          log.error(`Failed to setup ${type} client for ${profileId}`, err);
        });
        // a failed stop does not keep the other clients from stopping
        await vpnClient.stop().catch((err) => {
          log.error(`Failed to stop ${type} client ${profileId}`, err);
        });
      }
    }

    sem.sendEventToFireMain({
      type: Message.MSG_OSI_GLOBAL_VPN_CLIENT_POLICY_DONE,
      message: ""
    });
  }

  async tags() { /* not supported */ }

  policyToString() {
    if (this.policy == null || Object.keys(this.policy).length == 0) {
      return "No policy defined";
    } else {
      let msg = "";
      for (let k in this.policy) {
        msg += k + " : " + this.policy[k] + "\n";
      }
      return msg;
    }
  }

  getPolicyFast() {
    return this.policy;
  }

  // where new-device quarantine applies: the quarantine groups, and for each quarantine-on network
  // its group (the network switch wins over the system switch). Empty while the feature is off.
  // Only networks whose devices the box discovers are covered (o.monitoring, which is not the
  // Monitoring switch): elsewhere no check ever runs, so a device would stay blocked. VPN networks
  // are left out because their clients have no MAC. The Monitoring switch is not read: as for a
  // group's own rules, acl_off_set stops enforcement where it is off
  getNewDeviceTagConfig() {
    const tagUids = new Set();
    const networks = {};
    if (!fc.isFeatureOn('new_device_tag'))
      return { tagUids, networks };
    const systemPolicy = this.policy && this.policy.newDeviceTag || {};
    for (const network of Object.values(NetworkProfileManager.networkProfiles)) {
      if (network.o.monitoring !== true || network.isVPNInterface())
        continue;
      const networkPolicy = network.policy && network.policy.newDeviceTag || {};
      const policy = networkPolicy.state && networkPolicy || systemPolicy.state && systemPolicy || null;
      if (!policy || !policy.tag)
        continue;
      tagUids.add(String(policy.tag));
      networks[network.getUniqueId()] = String(policy.tag);
    }
    return { tagUids, networks };
  }

  getActiveHosts() {
    const activeTimestampThreshold = Date.now() / 1000 - 7 * 86400;
    return this.hosts.all.filter(host => host.o && host.o.lastActiveTimestamp > activeTimestampThreshold)
  }

  getAllMonitorables() {
    return this.getActiveHosts().concat(IdentityManager.getAllIdentitiesFlat())
  }

  // return a list of mac addresses that's active in last xx days
  getActiveMACs() {
    return this.getActiveHosts().map(host => host.o.mac);
  }

  // return: Array<{intf: string, macs: Array<string>}>
  getActiveIntfs() {
    let intfMap = {};
    this.getActiveHosts().filter(host => host && host.o.intf)
      .forEach(host => {
        host = host.o
        if (intfMap[host.intf]) {
          intfMap[host.intf].push(host.mac);
        } else {
          intfMap[host.intf] = [host.mac];
        }
      });

    if (platform.isFireRouterManaged()) {
      const guids = IdentityManager.getAllIdentitiesGUID();
      for (const guid of guids) {
        const identity = IdentityManager.getIdentityByGUID(guid);
        const nicUUID = identity.getNicUUID();
        if (nicUUID) {
          if (intfMap[nicUUID]) {
            intfMap[nicUUID].push(guid);
          } else {
            intfMap[nicUUID] = [guid];
          }
        }
      }
    }

    return _.map(intfMap, (macs, intf) => {
      return {intf, macs: _.uniq(macs)};
    });
  }

  // need active host?
  getIntfMacs(intf) {
    let macs = this.hosts.all.filter(host => host && host.o.intf && (host.o.intf == intf)).map(host => host.o.mac);
    return _.uniq(macs);
  }

  // return: Array<{tag: number, macs: Array<string>}>
  async getActiveTags(types = Object.keys(Constants.TAG_TYPE_MAP)) {
    let tagMap = {};
    this.getAllMonitorables()
      .forEach(m => {
        const tags = m && m.policy && types.flatMap(type => m.policy[Constants.TAG_TYPE_MAP[type].policyKey]).filter(t => !_.isEmpty(t));
        if (!tags) return
        for (const tag of tags) {
          if (tagMap[tag])
            tagMap[tag].push(m.getGUID());
          else
            tagMap[tag] = [m.getGUID()];
        }
      });

    return _.map(tagMap, (macs, tag) => {
      return {tag, macs: _.uniq(macs)};
    });
  }

  // need active host?
  async getTagMacs(tag) {
    tag = tag.toString();
    const macs = this.hosts.all.filter(host => {
      return host.o && host.policy && Object.keys(Constants.TAG_TYPE_MAP).flatMap(type => host.policy[Constants.TAG_TYPE_MAP[type].policyKey] || []).map(String).includes(tag.toString())
    }).map(host => host.o.mac);
    const guids = IdentityManager.getAllIdentitiesFlat().filter(identity => identity.policy && Object.keys(Constants.TAG_TYPE_MAP).flatMap(type => identity.policy[Constants.TAG_TYPE_MAP[type].policyKey] || []).map(String).includes(tag.toString())).map(identity => identity.getGUID());
    return _.uniq(macs.concat(guids));
  }

  getActiveHumanDevices() {
    const HUMAN_TRESHOLD = 0.05

    this.hosts.all.filter((h) => {
      if(h.o && h.o.mac) {
        const dtype = h.o.dtype
        try {
          const dtypeObject = JSON.parse(dtype)
          const human = dtypeObject.human
          return human > HUMAN_TRESHOLD
        } catch(err) {
          return false
        }
      } else {
        return false
      }
    })
    return this.hosts.all.map(h => h.o.mac).filter(mac => mac != null)
  }

  async getActiveHostsFromSpoofList(limit) {
    let activeHosts = []

    let monitoredIP4s = await rclient.smembersAsync("monitored_hosts")

    for(let i in monitoredIP4s) {
      let ip4 = monitoredIP4s[i]
      let host = this.getHostFast(ip4)
      if(host && host.o.lastActiveTimestamp > limit) {
        activeHosts.push(host)
      }
    }

    let monitoredIP6s = await rclient.smembersAsync("monitored_hosts6")

    for(let i in monitoredIP6s) {
      let ip6 = monitoredIP6s[i]
      let host = this.getHostFast6(ip6)
      if(host && host.o.lastActiveTimestamp > limit) {
        activeHosts.push(host)
      }
    }

    // unique
    activeHosts = activeHosts.filter((elem, pos) => {
      return activeHosts.indexOf(elem) === pos
    })

    return activeHosts
  }

  cleanHostOperationHistory() {
    // reset oper history for each device
    if(this.hosts && this.hosts.all) {
      for(let i in this.hosts.all) {
        let h = this.hosts.all[i]
        if(h.oper) {
          h.oper = {};
        }
      }
    }
  }

  generateStats(stats) {
    const result = {}
    for (const metric in stats) {
      result[metric] = stats[metric]
      result['total' + metric[0].toUpperCase() + metric.slice(1) ] = _.sumBy(stats[metric], 1)
    }
    return result
  }

  mergeStats(stats) {
    if (!stats.ipB) return

    const tsMap = {}
    for (const metric of ['ipB', 'ipB:lo:intra', 'ipB:lo:in', 'ipB:lo:out']) {
      if (stats[metric]) {
        stats[metric].forEach(([ts, v]) => {
          tsMap[ts] = (tsMap[ts] || 0) + v
        })
        const totalKey = 'total' + metric[0].toUpperCase() + metric.slice(1)
        if (metric != 'ipB') {
          stats.totalIpB += stats[totalKey]
          delete stats[metric]
          delete stats[totalKey]
        }
      }
    }
    stats.ipB = Object.entries(tsMap).map(([ts, v]) => [Number(ts), v]).sort(([a], [b]) => a - b)
  }

  async getCpuProfile() {
    try {
      const name = await rclient.getAsync('platform:profile:active');
      const content = name ? await rclient.hgetAsync('platform:profile', name) : null;
      if (name && content) {
        return {
          name: name,
          content: content
        }
      }
    } catch (e) {
      log.warn('getCpuProfile error', e)
    }
  }
}
