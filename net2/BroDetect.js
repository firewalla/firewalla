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

const LogReader = require('../util/LogReader.js');

const rclient = require('../util/redis_manager.js').getRedisClient()
const flowCodecCompat = require('./FlowCodecCompat');
// Keep experimental packed writes opt-in until all raw readers and rollback
// procedures have been validated on an appliance.
const packedFlowWrites = process.env.FIREWALLA_PACKED_FLOW_WRITES === '1';
const encodeStoredFlow = packedFlowWrites ? require('./FlowCodecSimple').encodeFlow : JSON.stringify;

const ipUtil = require("../util/IPUtil.js");

const sysManager = require('./SysManager.js');
const platformLoader = require('../platform/PlatformLoader.js');
const platform = platformLoader.getPlatform();
const Alarm = require('../alarm/Alarm.js');
const AM2 = require('../alarm/AlarmManager2.js');
const am2 = new AM2();
const flowTool = require('./FlowTool.js')
const conntrack = require('../net2/Conntrack.js')

const broNotice = require('../extension/bro/BroNotice.js');

const HostManager = require('../net2/HostManager')
const hostManager = new HostManager();
const Identity = require('./Identity.js')
const IdentityManager = require('./IdentityManager.js');
const Monitorable = require('./Monitorable')
const HostTool = require('../net2/HostTool.js')
const hostTool = new HostTool()
const IntelTool = require('./IntelTool.js')
const intelTool = new IntelTool()

const Accounting = require('../control/Accounting.js');
const accounting = new Accounting();

const DNSTool = require('../net2/DNSTool.js')
const dnsTool = new DNSTool()

const firewalla = require('../net2/Firewalla.js');
const Message = require('../net2/Message.js');
const sl = require('../sensor/SensorLoader.js');
const mode = require('../net2/Mode.js')

const linux = require('../util/linux.js');

const l2 = require('../util/Layer2.js');

const CategoryUpdater = require('../control/CategoryUpdater.js')
const categoryUpdater = new CategoryUpdater()

const { getTimeSeries, STATS_GRANULARITIES } = require("../util/TimeSeries.js")
const timeSeries = getTimeSeries()

const FlowAggrTool = require('./FlowAggrTool')
const flowAggrTool = new FlowAggrTool()

const sem = require('../sensor/SensorEventManager.js').getInstance();
const fc = require('../net2/config.js')
const config = fc.getConfig().bro

const APP_MAP_SIZE = 1000;
const SIG_MAP_SIZE = 1000;
const PROXY_CONN_SIZE = 100;
const DNS_CACHE_SIZE = 100;
// max age (seconds) of a bpid block marker, checked against its own write time (bpidts) rather
// than the conn hash's TTL, which slides forward on every read and would otherwise let a stale
// marker suppress a flow indefinitely
const BLOCK_MARKER_MAX_AGE = 600;

const httpFlow = require('../extension/flow/HttpFlow.js');
const NetworkProfileManager = require('./NetworkProfileManager.js')
const _ = require('lodash');
const fsp = require('fs').promises;

const {formulateHostname, isDomainValid, delay} = require('../util/util.js');
const { getUniqueTs, extractIP } = require('./FlowUtil.js')

const LRU = require('lru-cache');
const Constants = require('./Constants.js');
// per-WAN usage is only read by the data plan, which sums daily buckets
const WAN_GRANULARITIES = [Constants.TS_GRAN_1DAY]
const FireRouter = require('./FireRouter.js');
const DestIPFoundHook = require('../hook/DestIPFoundHook.js');
const destIPFoundHook = new DestIPFoundHook();
destIPFoundHook.setConfig(_.get(fc.getConfig(), 'hooks.DestIPFoundHook', {}));

const TYPE_MAC = "mac";
const TYPE_VPN = "vpn";

/*
 *
 *  config.bro.notice.path {
 *  config.bro.intel.path {
 *
 *  config.bro.notice.monitor {
 *      'type':'action'
 *  }
 *
 * {"ts":1463726594.405281,"note":"Scan::Port_Scan","msg":"192.168.2.153 scanned at least 15 unique ports of host 192.168.2.111 in 0m0s","sub":"local","src":"192.168.2.153","dst":"192.168.2.111","peer_descr":"bro","actions":["Notice::ACTION_LOG"],"suppress_for":3600.0,"dropped":false}
 *
 * x509
{"ts":1464811516.502757,"id":"F1zrEA4jvTA90H5uVc","certificate.version":3,"certificate.serial":"053FCE9BA6805B00","certificate.subject":"C=US,ST=California,O=Apple
 Inc.,OU=management:idms.group.506364,CN=*.icloud.com","certificate.issuer":"C=US,O=Apple Inc.,OU=Certification Authority,CN=Apple IST CA 2 - G1","certificate.not_
valid_before":1424184331.0,"certificate.not_valid_after":1489848331.0,"certificate.key_alg":"rsaEncryption","certificate.sig_alg":"sha256WithRSAEncryption","certif
icate.key_type":"rsa","certificate.key_length":2048,"certificate.exponent":"65537","san.dns":["*.icloud.com"],"basic_constraints.ca":false}

{"ts":1473403205.383678,"uid":"CKyWkpbu7tXTHyoLd","id.orig_h":"192.168.2.225","id.orig_p":51020,"id.resp_h":"52.89.107.175","id.resp_p":443,"version":"TLSv12","cipher":"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256","server_name":"firewalla.encipher.io","resumed":true,"established":true}


{"ts":1473403304.343692,"uid":"CUErnP2cnw0z5Ilj07","id.orig_h":"192.168.2.221","id.orig_p":64096,"id.resp_h":"203.205.179.152","id.resp_p":80,"trans_depth":1,"method":"POST","host":"caminorshort.weixin.qq.com","uri":"/mmtls/32fc51a3","user_agent":"MicroMessenger Client","request_body_len":537,"response_body_len":226,"status_code":200,"status_msg":"OK","tags":[],"orig_fuids":["FMcFnE1TMNpElbp7Ce"],"resp_fuids":["FG0eXV2blQRAslCcOg"]}

 *
 */

function ValidateIPaddress(ipaddress) {
  if (/^(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/.test(ipaddress)) {
    return (true)
  }
  return (false)
}

class BroDetect {

  initWatchers() {
    const watchers = {
      "intelLog": [config.intel.path, this.processIntelData],
      "noticeLog": [config.notice.path, this.processNoticeData, 5000], // wait 5 seconds for ssl.log to cache the conn host and cert failure
      "dnsLog": [config.dns.path, this.processDnsData],
      "httpLog": [config.http.path, this.processHttpData],
      "sslLog": [config.ssl.path, this.processSslData],
      "connLog": [config.conn.path, this.processConnData, 2000], // wait 2 seconds for appmap population
      "connLongLog": [config.connLong.path, this.processLongConnData],
      "connLogDev": [config.conn.pathdev, this.processConnData],
      "x509Log": [config.x509.path, this.processX509Data],
      "knownHostsLog": [config.knownHosts.path, this.processknownHostsData],
      "signatureLog": [config.signature.path, this.processSignatureData],
    };

    for(const watcher in watchers) {
      const [file, func, delayMs] = watchers[watcher];
      this[watcher] = new LogReader(file, false, delayMs);
      this[watcher].on('line', func.bind(this));
      this[watcher].watch();
    }
  }

  constructor() {
    log.info('Initializing BroDetect')
    if (!firewalla.isMain() && !firewalla.isTest())
      return;
    if (firewalla.isMain()) // no cloud fetch from test runs
      broNotice.startIssuerListLoaders().catch(err => log.error("Failed to load invalid cert issuer lists", err.message));
    this.appmap = new LRU({max: APP_MAP_SIZE, maxAge: 10800 * 1000});
    this.sigmap = new LRU({max: SIG_MAP_SIZE, maxAge: 10800 * 1000});
    this.proxyConn = new LRU({max: PROXY_CONN_SIZE, maxAge: 60 * 1000});
    this.dnsCache = new LRU({max: DNS_CACHE_SIZE, maxAge: 3600 * 1000});
    this.bridgeLocalFlow = new LRU({max: 1000, maxAge: 10 * 1000});
    this.sameNetworkFlowDedup = new LRU({max: 1000, maxAge: 180 * 1000});
    this.oIntfCache = new LRU({max: 1000, maxAge: 10 * 1000}); // for rate limited A=C log
    this.dnsCount = 0
    this.dnsHit = 0
    this.dnsMatch = 0
    this.outportarray = [];

    let c = require('./MessageBus.js');
    this.publisher = new c();

    this.flowstash = {
      conn: { keys: new Set(['flow:conn:system']), ignore: {} },
      local: { keys: new Set(['flow:local:system']) },
      dns: { keys: new Set(['flow:dns:system']) }
    }
    this.lastRotate = { conn: Date.now() / 1000, local: Date.now() / 1000, dns: Date.now() / 1000 }
    this.rotateFlowstashTask = {}
    this.rotateFlowstashTask.conn = setInterval(async () => {
      this.rotateFlowStash('conn')
    }, config.conn.flowstashExpires * 1000)
    // stagger rotations to flat redis IO
    setTimeout(() => {
      this.rotateFlowStash('local')
      this.rotateFlowstashTask.local = setInterval(() => {
        this.rotateFlowStash('local')
      }, config.local.flowstashExpires * 1000)
    }, config.local.flowstashExpires * 1000 / 3)
    setTimeout(() => {
      this.rotateFlowStash('dns')
      this.rotateFlowstashTask.dns = setInterval(() => {
        this.rotateFlowStash('dns')
      }, config.dns.flowstashExpires * 1000)
    }, config.dns.flowstashExpires * 1000 * 2 / 3)

    this.activeMac = {};
    this.incTs = 0;

    setInterval(() => {
      this._activeMacHeartbeat();
    }, 60000);

    this.timeSeriesCache = { }
    this.tsWriteInterval = config.conn.tsWriteInterval || 10000
    this.recordTrafficTask = setInterval(() => {
      this.writeTrafficCache().catch(err => {
        log.error('Error writing timeseries', err)
      })
    }, this.tsWriteInterval)

    this.activeLongConns = new Map();
    this.lastActiveLongConnPrintTsMap = new Map();
    setInterval(() => {
      const now = Date.now() / 1000
      const connCount = this.activeLongConns.size
      if (connCount > 1000) {
        if (now - (this.lastActiveLongConnPrintTsMap.get("warn") || 0) > 300) {
          log.warn('Active long conn:', connCount);
          this.lastActiveLongConnPrintTsMap.set("warn", now);
        }
      } else if (connCount > 500) {
        if (now - (this.lastActiveLongConnPrintTsMap.get("info") || 0) > 300) {
          log.info('Active long conn:', connCount);
          this.lastActiveLongConnPrintTsMap.set("info", now);
        }
      } else {
        log.debug('Active long conn:', connCount);
      }
      for (const uid of this.activeLongConns.keys()) {
        const lastTick = this.activeLongConns.get(uid).ts + this.activeLongConns.get(uid).duration
        if (lastTick + config.connLong.expires < now)
          this.activeLongConns.delete(uid)
      }
    }, 60 * 1000)
  }

  async _activeMacHeartbeat() {
    for (let mac in this.activeMac) {
      let entry = this.activeMac[mac];
      let host = {
        mac: mac,
        from: "macHeartbeat"
      };
      if (entry.ipv4Addr && net.isIPv4(entry.ipv4Addr)) {
        host.ipv4 = entry.ipv4Addr;
        host.ipv4Addr = entry.ipv4Addr;
      }
      if (entry.ipv6Addr && Array.isArray(entry.ipv6Addr) && entry.ipv6Addr.length > 0) {
        host.ipv6Addr = entry.ipv6Addr;
      }
      if (host.ipv4Addr || host.ipv6Addr) {
        const intfInfo = host.ipv4Addr ? sysManager.getInterfaceViaIP4(host.ipv4Addr) : host.ipv6Addr.map(ip6 => sysManager.getInterfaceViaIP6(ip6)).find(i => i);
        if (!intfInfo || !intfInfo.uuid) {
          log.error(`HeartBeat: Unable to find nif uuid, ${host.ipv4Addr}, ${host.ipv6Addr}, ${mac}`);
          continue;
        }
        sem.emitEvent({
          type: "DeviceUpdate",
          message: `Device network activity heartbeat ${host.ipv4Addr || host.ipv6Addr} ${host.mac}`,
          host,
          suppressEventLogging: true
        });
      }
    }
    if (firewalla.isDevelopmentVersion()) {
      if (await sysManager.isBridgeMode()) {
        // probably need to add permanent ARP entries to arp table in bridge mode
        await l2.updatePermanentArpEntries(this.activeMac);
      }
    }
    this.activeMac = {};
  }

  async start() {
    if (firewalla.isMain()) {
      this.initWatchers();
      this.wanNicStatsCache = await this.getWanNicStats();
      sem.on(Message.MSG_SYS_NETWORK_INFO_RELOADED, async () => {
        this.wanNicStatsCache = await this.getWanNicStats();
      });
    }
  }

  depositeAppMap(src, sport, dst, dport, value) {
    if (ValidateIPaddress(value.host)) {
      return;
    }

    if (sysManager.isOurCloudServer(value.host)) {
      return;
    }
    const key = `${src}:${sport}:${dst}:${dport}`;
    this.appmap.set(key, value);
  }

  withdrawAppMap(src, sport, dst, dport, preserve = false) {
    const key = `${src}:${sport}:${dst}:${dport}`;
    let obj = this.appmap.get(key);
    if (obj && !preserve) {
      this.appmap.del(key);
    }
    return obj;
  }

  addConnSignature(uid, sigId) {
    if (!this.sigmap.has(uid))
      this.sigmap.set(uid, {});
    this.sigmap.get(uid)[sigId] = 1;
  }

  getConnSignatures(uid) {
    if (!this.sigmap.has(uid) || !_.isObject(this.sigmap.get(uid)))
      return null;
    return Object.keys(this.sigmap.get(uid));
  }

  async processHttpData(data) {
    try {
      const obj = JSON.parse(data);

      const ip = obj['id.resp_h']

      let host = obj.host
      if (host) {
        // workaround for https://github.com/zeek/zeek/issues/1844
        if (host.match(/^\[?[0-9a-e]{1,4}$/)) {
          host = ip || ''
        }

        host = extractIP(host)
        obj.host = host
      }

      // HTTP proxy, drop host info
      if (obj.method == 'CONNECT' || obj.proxied) {
        this.proxyConn.set(obj.uid, true)
        log.verbose('Drop HTTP CONNECT', host, obj['id.orig_h'], obj['id.resp_h'])

        // in case SSL record processed already

        // HTTP & SSL functions might still run into racing condition
        // adding a lock doesn't really worth the performance penalty, simply adds a delay here
        await delay((config.http.proxyIntelRemoveDelay || 30) * 1000)

        // adds uid to ignore list, related af will be removed later on saving conn log, or on flow stash rotation
        // won't be querying redis for written flows here as the cost is probably too much for this feature
        // it's possible that conn log goes to the next flowstash but we're just ingoring it for now
        const key = `${obj['id.orig_h']}:${ip}`
        if (!this.flowstash.conn.ignore[key]) {
          this.flowstash.conn.ignore[key] = new Set()
        }
        this.flowstash.conn.ignore[key].add(obj.uid)

        this.withdrawAppMap(obj['id.orig_h'], obj['id.orig_p'], ip, obj['id.resp_p']);
        await conntrack.delConnEntries(obj['id.orig_h'], obj['id.orig_p'], ip, obj['id.resp_p'], 'tcp');

        await rclient.unlinkAsync(intelTool.getSSLCertKey(ip))

        await dnsTool.removeReverseDns(host, ip);
        await dnsTool.removeDns(ip, host);

        // DestIPFoundHook might have added intel:ip before everything get reversed
        const intel = await intelTool.getIntel(ip)
        if (intel && (intel.host == host || intel.sslHost == host || intel.dnsHost == host)) {
          delete intel.host
          delete intel.sslHost
          delete intel.dnsHost
          delete intel.category

          // remove domain related info and but keep the stub data to prevent rapid cloud fetch
          await intelTool.removeIntel(ip)
          await intelTool.addIntel(ip, intel)
        }

        return
      }

      httpFlow.process(obj);
      const appCacheObj = {
        uid: obj.uid,
        host: host,
        proto: "http",
        ip: obj["id.resp_h"]
      };
      // this data can be used across processes, e.g., live flows in FireAPI
      if (appCacheObj.host && obj["id.orig_h"] && obj["id.resp_h"] && obj["id.orig_p"] && obj["id.resp_p"]) {
        const data = {};
        data[Constants.REDIS_HKEY_CONN_HOST] = appCacheObj.host;
        data.proto = "http";
        data.ip = obj["id.resp_h"];
        await conntrack.setConnEntries(obj["id.orig_h"], obj["id.orig_p"], obj["id.resp_h"], obj["id.resp_p"], "tcp", data, 600);
        this.depositeAppMap(obj["id.orig_h"], obj["id.orig_p"], obj["id.resp_h"], obj["id.resp_p"], appCacheObj);
      }
    } catch (err) {
      log.error("Processing HTTP data", err, data);
    }
  }

  /*
    {"ts":1464244116.539545,"uid":"CwMpfX2Ya0NkxBCqbe","id.orig_h":"192.168.2.221","id.orig_p":58937,"id.resp_h":"199.27.79.143","id.resp_p":443,"fuid":"FmjEXV3czWtY9ykTG8","file_mime_type":"application/pkix-cert","file_desc":"199.27.79.143:443/tcp","seen.indicator":"forms.aweber.com","seen.indicator_type":"Intel::DOMAIN","seen.where":"X509::IN_CERT","seen.node":"bro","sources":["from http://hosts-file.net/psh.txt via intel.criticalstack.com"]}
    */

  processIntelData(data) {
    try {
      let obj = JSON.parse(data);
      log.info("Intel:New", data, obj);
      if (obj['id.orig_h'] == null) {
        log.error("Intel:Drop", obj);
        return;
      }
      if (config.intel.ignore[obj.note] == null) {
        let strdata = JSON.stringify(obj);
        let key = "intel:" + obj['id.orig_h'];
        let redisObj = [key, obj.ts, strdata];
        log.debug("Intel:Save", redisObj);
        rclient.zadd(redisObj, (err, response) => {
          if (err) {
            log.error("Intel:Save:Error", err);
          } else {
            if (config.intel.expires) {
              rclient.expireat(key, parseInt((+new Date) / 1000) + config.intel.expires);
            }
            this.publisher.publish("DiscoveryEvent", "Intel:Detected", obj['id.orig_h'], obj);
            this.publisher.publish("DiscoveryEvent", "Intel:Detected", obj['id.resp_h'], obj);
          }
        });
      } else {
        log.debug("Intel:Drop", JSON.parse(data));
      }
    } catch (e) {
      log.error("Intel:Error Unable to save", e, e.stack, data);
    }
  }

  isIdentityLAN(intfInfo) {
    return intfInfo && intfInfo.name && (intfInfo.name == "tun_fwvpn" || intfInfo.name.startsWith("wg") || intfInfo.name.startsWith("awg"))
  }

  recordDeviceHeartbeat(mac, ts, ip, fam = 4) {
    // do not record into activeMac if it is earlier than 5 minutes ago, in case the IP address has changed in the last 5 minutes
    if (ts > Date.now() / 1000 - 300) {
      if (sysManager.isLinkLocal(ip, fam)) return; // ignore link local address
      let macIPEntry = this.activeMac[mac];
      if (!macIPEntry)
        macIPEntry = { ipv6Addr: [] };
      if (fam == 4) {
        macIPEntry.ipv4Addr = ip;
      } else if (fam == 6) {
        if (!macIPEntry.ipv6Addr.includes(ip)) {
          macIPEntry.ipv6Addr.push(ip);
        }
      }
      this.activeMac[mac] = macIPEntry;
    }
  }

  async saveDNSFlow(obj) {
    if (platform.isDNSFlowSupported() && fc.isFeatureOn('dns_flow')) try {
      const now = Date.now() / 1000
      const dnsFlow = {
        ts: Math.round((obj.ts) * 100) / 100,
        _ts: getUniqueTs(now), // _ts is the last time updated, make it unique to avoid missing flows in time-based query
        dn: obj.query,
        sh: obj["id.orig_h"],
        dh: obj["id.resp_h"],
        dp: obj["id.resp_p"],
        as: obj.answers,
        ct: 1,
      }

      // save only A & AAAA requests for now, qtype might be missing
      if (obj.qtype && obj.qtype != 1 && obj.qtype != 28) return

      if (obj.query.endsWith('.arpa')) return

      const localFam = net.isIP(dnsFlow.sh)
      if (!localFam) {
        log.error('Dns:Error:Drop Invalid source IP', dnsFlow.sh)
        return
      }

      let localMac = obj.orig_l2_addr && obj.orig_l2_addr.toUpperCase()
      let monitorable

      let intfInfo = sysManager.getInterfaceViaIP(dnsFlow.sh);
      const isIdentityIntf = this.isIdentityLAN(intfInfo)

      if (localFam == 4 && sysManager.isMyIP(dnsFlow.sh) ||
        localFam == 6 && sysManager.isMyIP6(dnsFlow.sh)) {
        return
      }

      if (!localMac) {
        if (isIdentityIntf)
          monitorable = await this.waitAndGetIdentity(dnsFlow.sh)
        if (monitorable) {
          localMac = IdentityManager.getGUID(monitorable);
          dnsFlow.rl = IdentityManager.getEndpointByIP(dnsFlow.sh);
          if (!intfInfo)
            intfInfo = monitorable.getNicName() && sysManager.getInterface(monitorable.getNicName());
        }
      } else {
        if (sysManager.isMyMac(localMac)) {
          log.debug("Discard incorrect local MAC from DNS log: ", localMac, dnsFlow.sh);
          localMac = null
        }

        monitorable = hostManager.getHostFastByMAC(localMac);
        if (!monitorable) {
          if (localFam == 4) {
            monitorable = hostManager.getHostFast(dnsFlow.sh);
          } else if (localFam == 6) {
            monitorable = hostManager.getHostFast6(dnsFlow.sh);
          }
        }

        this.recordDeviceHeartbeat(localMac, dnsFlow.ts, dnsFlow.sh, localFam)
      }

      if (!hostTool.isMonitoring(monitorable, intfInfo && intfInfo.uuid) || !this.isDNSCacheOn(intfInfo, monitorable)) {
        return;
      }

      if (!localMac && !isIdentityIntf) {
        localMac = await hostTool.getMacByIPWithCache(dnsFlow.sh)
      }

      if (!localMac || localMac.constructor.name !== "String") {
        log.verbose('NO LOCAL MAC! Drop DNS', JSON.stringify(obj))
        return
      }

      // a line without orig_l2_addr gets its MAC from the IP above, its device and groups apply too
      if (!monitorable) monitorable = hostManager.getHostFastByMAC(localMac)
      const tags = await hostTool.getTags(monitorable, intfInfo && intfInfo.uuid)
      // v6 link-local addresses have no interface by IP
      const intfUUID = intfInfo && intfInfo.uuid || monitorable && monitorable.getNicUUID()
      if (!await hostTool.isRecordingOn(monitorable, intfUUID, tags)) return
      Object.assign(dnsFlow, tags)

      this.recordTraffic({ dns: 1 }, localMac);
      this.recordTraffic({ dns: 1 }, 'global');
      if (intfInfo) {
        this.recordTraffic({ dns: 1 }, 'intf:' + intfInfo.uuid);
      }
      for (const key in tags) {
        dnsFlow[key] = tags[key]
        for (const tag of tags[key]) {
          this.recordTraffic({ dns: 1 }, 'tag:' + tag);
        }
      }

      if (!fc.isFeatureOn('dns_flow_record')) return;
      const key = "flow:dns:" + localMac;
      this.flowstash.dns.keys.add(key)
      const commands = [ ['zadd', key, dnsFlow._ts, JSON.stringify(dnsFlow)] ]
      dnsFlow.mac = localMac
      commands.push(['zadd', `flow:dns:system`, dnsFlow._ts, JSON.stringify(dnsFlow)])
      await rclient.pipelineAndLog(commands)

    } catch(err) {
      log.error('Error saving DNS flow', JSON.stringify(obj), err)
    }
  }

  async processDnsData(data) {
    let obj = JSON.parse(data);
    if (obj == null || obj["id.resp_p"] != 53) {
      return;
    }
    if (obj.answers && obj.answers.length)
      obj.answers = obj.answers.filter(a => !a.startsWith('<unknown type'))

    // only logs request with answers at this moment
    if (!(obj["id.orig_h"] && obj.answers && obj.answers.length && obj.query && obj.query.length))
      return

    if (sysManager.isLocalOrSearchDomain(obj.query)) return

    await this.saveDNSFlow(obj)

    try {
      this.dnsCount ++
      // include device mac/ip here so conntrack could be updated
      const cacheKey = `${obj.query}:${obj.qtype}`
      // use peek, we don't want the popular searches always cached and never update redis
      const cached = this.dnsCache.peek(cacheKey)
      if (cached) this.dnsHit ++
      const cacheHit = cached && obj.answers.every(as => cached.has(as))
      if (cacheHit) {
        // if (this.dnsMatch++ % 10 == 0) log.verbose(`Duplicated DNS ${this.dnsMatch} / ${this.dnsHit} / ${this.dnsCount} `)
        log.silly("processDnsData:DNS:Duplicated:", obj['query'], JSON.stringify(obj['answers']));
      } else {
        this.dnsCache.set(cacheKey, new Set(obj.answers))
      }
      if (obj["qtype_name"] === "PTR") {
        if (cacheHit) return

        // reverse DNS query, the IP address is in the query parameter, the domain is in the answers
        if (obj["query"].endsWith(".in-addr.arpa")) {
          // ipv4 reverse DNS query
          const address = obj["query"].substring(0, obj["query"].length - ".in-addr.arpa".length).split('.').reverse().join('.');
          if (!address || !net.isIPv4(address) || ipUtil.isPrivate(address))
            return;
          const domains = obj["answers"]
            .filter(answer => !net.isIP(answer) && isDomainValid(answer)).map(answer => formulateHostname(answer));
          if (domains.length == 0)
            return;
          for (const domain of domains) {
            if (sysManager.isLocalOrSearchDomain(domain))
              continue;
            await dnsTool.addReverseDns(domain, [address]);
            await dnsTool.addDns(address, domain, config.dns.expires);
          }
          sem.emitEvent({
            type: 'DestIPFound',
            ip: address,
            from: "dns",
            suppressEventLogging: true
          });
        }
      } else {
        if (!isDomainValid(obj["query"]))
          return;

        // always sets conntrack so we keep the latest domain ip mapping
        const answers = obj['answers'].filter(answer => !firewalla.isReservedBlockingIP(answer) && net.isIP(answer));
        const query = formulateHostname(obj['query']);
        // l2 addr is added to dns.log in dns-mac-logging.zeek
        const clientKey = conntrack.getDNSClientKey(obj["orig_l2_addr"], obj["id.orig_h"]);
        for (const answer of answers) {
          await conntrack.setConnEntries(
            clientKey, "", answer, "", "dns",
            {proto: "dns", ip: answer, host: query.toLowerCase()}, 600
          );
        }

        if (cacheHit) return

        const cnames = obj['answers']
          .filter(answer => !net.isIP(answer) && isDomainValid(answer)).map(answer => formulateHostname(answer));

        if (sysManager.isLocalOrSearchDomain(query))
          return;
        // record reverse dns as well for future reverse lookup
        await dnsTool.addReverseDns(query, answers);
        for (const cname of cnames)
          await dnsTool.addReverseDns(cname, answers);

        for (const answer of answers) {
          await dnsTool.addDns(answer, query, config.dns.expires);
          for (const cname of cnames) {
            await dnsTool.addDns(answer, cname, config.dns.expires);
          }
          /* No need to emit DestIPFound from dns log as it is more precise in processConnData,
           * this can reduce unnecessary overhead in DestIPFoundHook */
        }
      }
    } catch (e) {
      log.error("Detect:Dns:Error", e, data, e.stack);
    }
  }

  // We now seen a new flow coming ... which might have a new ip getting discovered, lets take care of this
  indicateNewFlowSpec(flowspec) {
    let ip = flowspec.lh;
    if (!this.pingedIp) {
      this.pingedIp = new LRU({max: 10000, maxAge: 1000 * 60 * 60 * 24, updateAgeOnGet: false})
    }
    if (!this.pingedIp.has(ip)) {
      // probably issue ping here for ARP cache and later used in IPv6DiscoverySensor
      if (net.isIPv6(ip)) {
        // ip -6 neighbor may expire the ping pretty quickly, need to ping a few times to have sensors
        // pick up the new data
        log.debug("Conn:Learned:Ip", "ping ", ip, flowspec.uid);
        linux.ping6(ip)
        setTimeout(() => {
          linux.ping6(ip)
        }, 1000 * 60 * 4);
        setTimeout(() => {
          linux.ping6(ip)
        }, 1000 * 60 * 8);
        this.pingedIp.set(ip, true)
      }
    }
  }

  /*
   * {"ts":1464303791.790091,"uid":"CosE7p2gSFbxvdRig2","id.orig_h":"fe80::6a5b:35ff:fec9:b9cb","id.orig_p":143,"id.resp_h":"ff02::16","id.resp_p":0,"proto":"icmp","conn_state":"OTH","local_orig":false,"local_resp":false,"missed_bytes":0,"orig_pkts":1,"orig_ip_bytes":196,"resp_pkts":0,"resp_ip_bytes":0,"tunnel_parents":[]}

    2016-05-27T06:00:34.110Z - debug: Conn:Save 0=flow:conn:in:192.168.2.232, 1=1464328691.497809, 2={"ts":1464328691.497809,"uid":"C3Lb6y27y6fEbngara","id.orig_h":"192.168.2.232","id.orig_p":58137,"id.resp_h":"216.58.194.194","id.resp_p":443,"proto":"tcp","service":"ssl","duration":136.54717,"orig_bytes":1071,"resp_bytes":5315,"conn_state":"SF","local_orig":true,"local_resp":false,"missed_bytes":0,"history":"ShADadFf","orig_pkts":48,"orig_ip_bytes":4710,"resp_pkts":34,"resp_ip_bytes":12414,"tunnel_parents":[]}
  */

  isDNSCacheOn(intf, monitorable) {
    let policy = _.get(monitorable, 'policy.dnsmasq.dnsCaching', undefined)
    if (policy !== undefined)
      return policy

    if (intf) {
      const uuid = intf && intf.uuid;
      const networkProfile = NetworkProfileManager.getNetworkProfile(uuid);
      policy = _.get(networkProfile, 'policy.dnsmasq.dnsCaching', undefined)
      if (policy !== undefined)
        return policy
    }

    return (monitorable && monitorable.constructor || Monitorable).defaultPolicy().dnsmasq.dnsCaching;
  }

  // groups are only checked when tags are given, as computing them costs more
  async isConnFlowValid(intf, monitorable, tags) {
    let m = mode.getSetupModeSync()
    if (!m) {
      return true               // by default, always consider as valid
    }

    // ignore any devices' traffic who is set to monitoring off
    if (!tags) return hostTool.isMonitoring(monitorable, intf && intf.uuid)
    return hostTool.isRecordingOn(monitorable, intf && intf.uuid, tags)
  }

  // Decide whether a same-network local flow should be dropped.
  //
  // Three possible traffic sources: normal zeek, RSPAN zeek (isRspan), AP/switch bridge (bridge).
  //
  // Different stpPorts: the router is the common ancestor.
  //   - Zeek sees the routed flow: keep.
  //   - RSPAN or bridge see a mirrored/bridged copy: drop.
  //
  // Same or unknown stpPorts: the switch/AP is the common ancestor.
  //   - If either host is wireless: AP bridge is the authoritative source (full-duplex view);
  //     RSPAN only catches one direction for wireless → drop RSPAN, keep bridge.
  //   - If both hosts are wired: first source to register the 5-tuple wins (LRU dedup).
  //   - Zeek (non-bridge, non-rspan) on same segment: invalid, drop.
  //
  // srcHost / dstHost and flowKey are optional (omitted at the early gate).
  _dropLocalSameNetworkFlow(bridge, isRspan, srcStpPort, dstStpPort, srcHost = null, dstHost = null, flowKey = null) {
    if (srcStpPort && dstStpPort && (srcStpPort !== dstStpPort || srcStpPort.startsWith("wlan"))) {
      // different physical port or same native Wi-Fi AP interface — router is common ancestor; RSPAN/bridge copies are redundant
      return isRspan || bridge;
    }
    // same or unknown stp port
    if (!isRspan && !bridge) {
      // plain zeek on same-network segment and same ethernet port — should not be seen by zeek directly
      return true;
    }
    // RSPAN or bridge (AP/switch) traffic
    if (srcHost || dstHost) {
      const srcIsWireless = srcHost && srcHost.isWirelessDevice && srcHost.isWirelessDevice();
      const dstIsWireless = dstHost && dstHost.isWirelessDevice && dstHost.isWirelessDevice();
      if (srcIsWireless || dstIsWireless) {
        // at least one wireless device: AP has full visibility; RSPAN only sees one direction
        return isRspan;
      }
    }
    // both wired (or unknown): first source to register the 5-tuple wins
    if (flowKey) {
      const source = isRspan ? 'rspan' : 'ap_switch';
      if (this.sameNetworkFlowDedup.has(flowKey)) {
        return this.sameNetworkFlowDedup.get(flowKey) !== source; // drop if different source, keep if the same source
      }
      this.sameNetworkFlowDedup.set(flowKey, source);
    }
    return false;
  }

  // decide whether a uni-directional UDP flow was blocked, from the conn entry ACLAuditLogPlugin/APCMsgSensor write on block
  _isBlockedUDPFlow(connEntry, outIntfId, localFlow) {
    // explicit block marker from the audit/AP path, works for local and internet flows alike.
    // Age it off its own write time (bpidts), not the hash's TTL: getConnEntries refreshes the
    // whole hash's TTL on every read, so without an independent write timestamp a marker that's
    // merely being read (because the flow is still uni-directional) would never expire even after
    // the rule that caused it is long gone.
    if (connEntry && _.has(connEntry, Constants.REDIS_HKEY_CONN_BPID)) {
      const bpidTs = Number(connEntry[Constants.REDIS_HKEY_CONN_BPID_TS])
      if (!bpidTs || Date.now() / 1000 - bpidTs <= BLOCK_MARKER_MAX_AGE) return true
      // marker is stale - fall through to the same logic as if no marker were present
    }
    // local flows never get a conn entry from the A=C accept log, so absence means nothing here.
    // Treating it as blocked drops legitimate uni-directional local UDP (see 40bcfbd33)
    if (localFlow) return false
    // legacy heuristic for internet-bound flows: an allowed flow gets oIntf from the A=C log
    return !outIntfId
  }

  async validateConnData(obj) {
    const threshold = config.threshold;
    const iptcpRatio = threshold.IPTCPRatio || 10000;
    const S2S3MaxBytes = threshold.S2S3MaxBytes || 100000; // 100KB

    const missed_bytes = obj.missed_bytes;
    const resp_bytes = obj.resp_bytes;
    const orig_bytes = obj.orig_bytes;
    const orig_ip_bytes = obj.orig_ip_bytes;
    const resp_ip_bytes = obj.resp_ip_bytes;
    const orig_pkts = obj.orig_pkts;
    const resp_pkts = obj.resp_pkts;
    const resp_port = obj["id.resp_p"];
    // missed bytes that are randomly skipped on ssl traffic may lead to inaccurate ip tcp ratio
    // check random-pick-ssl in local.bro, HTTPS drops rate is 50%
    const multipler = resp_port == 443 ? 2 : 1;

    // S2 and S3 with enough volumn, ignore
    if (missed_bytes > S2S3MaxBytes && (missed_bytes == orig_bytes || missed_bytes == resp_bytes)) {
      log.debug("Conn:Drop:MissedBytes:Equal", obj.conn_state, obj);
      return false
    }

    if (missed_bytes / (resp_bytes + orig_bytes) > threshold.missedBytesRatio * multipler) {
        log.debug("Conn:Drop:MissedBytes:RatioTooLarge", obj.conn_state, obj);
        return false;
    }

    if (orig_ip_bytes && orig_bytes &&
      (orig_ip_bytes > 1000 || orig_bytes > 1000) &&
      orig_pkts > 0 && (orig_ip_bytes / orig_pkts < 1400) && // if multiple packets are assembled into one packet, orig(resp)_ip_bytes may be much less than orig(resp)_bytes
      (orig_bytes / orig_ip_bytes) > iptcpRatio * multipler) {
      log.debug("Conn:Drop:IPTCPRatioTooLow:Orig", obj.conn_state, obj);
      return false;
    }

    if (resp_ip_bytes && resp_bytes &&
      (resp_ip_bytes > 1000 || resp_bytes > 1000) &&
      resp_pkts > 0 && (resp_ip_bytes / resp_pkts < 1400) &&
      (resp_bytes / resp_ip_bytes) > iptcpRatio * multipler) {
      log.debug("Conn:Drop:IPTCPRatioTooLow:Resp", obj.conn_state, obj);
      return false;
    }

    if(threshold.maxSpeed) {
      const maxBytesPerSecond = threshold.maxSpeed / 8;
      const duration = obj.duration;
      const maxBytes = maxBytesPerSecond * duration;

      // more than the therotical possible number
      if(obj.missed_bytes > maxBytes) {
        log.debug("Conn:Drop:MissedBytes:TooLarge", obj.conn_state, obj);
        return false;
      }

      // if duration too small then it's probably just 1 packet
      if(obj.resp_bytes > maxBytes && duration > 0.0001 || obj.resp_bytes > 2000 && duration <= 0.0001) {
        log.debug("Conn:Drop:RespBytes:TooLarge", obj.conn_state, obj);
        return false;
      }

      if(obj.orig_bytes > maxBytes && duration > 0.0001 || obj.orig_bytes > 2000 && duration <= 0.0001) {
        log.debug("Conn:Drop:OrigBytes:TooLarge", obj.conn_state, obj);
        return false;
      }
    }

    // this is a very old check, assume it was added for something in spoof mode
    // FTP data channel would fail this check and never get logged
    if (obj.proto == "tcp" && await mode.isSpoofModeOn()) {
      if (obj.resp_bytes > threshold.tcpZeroBytesResp && obj.orig_bytes == 0 && obj.conn_state == "SF") {
        log.error("Conn:Adjusted:TCPZero", obj.conn_state, obj);
        return false
      }
      else if (obj.orig_bytes > threshold.tcpZeroBytesOrig && obj.resp_bytes == 0 && obj.conn_state == "SF") {
        log.error("Conn:Adjusted:TCPZero", obj.conn_state, obj);
        return false
      }
    }

    if (obj.orig_bytes > threshold.logLargeBytesOrig) {
      log.verbose("Conn:Debug:Orig_bytes:", obj.orig_bytes, obj.uid, obj['id.orig_h'], obj['id.resp_h']);
    }
    if (obj.resp_bytes > threshold.logLargeBytesResp) {
      log.verbose("Conn:Debug:Resp_bytes:", obj.resp_bytes, obj.uid, obj['id.orig_h'], obj['id.resp_h']);
    }

    return true;
  }

  async processLongConnData(data) {
    return this.processConnData(data, true);
  }

  reverseConnFlow(obj) {
    const tuples = [
      ["id.orig_h", "id.resp_h"],
      ["id.orig_p", "id.resp_p"],
      ["orig_bytes", "resp_bytes"],
      ["local_orig", "local_resp"],
      ["orig_pkts", "resp_pkts"],
      ["orig_ip_bytes", "resp_ip_bytes"],
      ["orig_l2_addr", "resp_l2_addr"]
    ];
    for (const tuple of tuples) {
      const tmp = obj[tuple[0]];
      obj[tuple[0]] = obj[tuple[1]];
      obj[tuple[1]] = tmp;
    }
  }

  async waitAndGetIdentity(ip) {
    let identity = IdentityManager.getIdentityByIP(ip);
    let retry = 2
    while (!identity && !IdentityManager.isInitialized() && retry--) {
      await delay(10 * 1000)
      identity = IdentityManager.getIdentityByIP(ip);
    }
    return identity
  }

  async processConnData(data, long = false, reverseLocal = false) {
    try {
      let obj = JSON.parse(data);
      if (obj == null) {
        log.silly("Conn:Drop", data);
        return;
      }

      const orig = obj["id.orig_h"];
      const resp = obj["id.resp_h"];
      const orig_p = obj["id.orig_p"];
      const resp_p = obj["id.resp_p"];

      // from zeek script heartbeat-flow
      if (obj.uid == '0' && orig == '0.0.0.0' && resp == '0.0.0.0') {
        await rclient.multi()
          .zadd('flow:conn:00:00:00:00:00:00', Date.now() / 1000, data)
          .expire('flow:conn:00:00:00:00:00:00', config.conn.expires)
          .execAsync()
        // return here so it doesn't go to flow stash
        return
      }

      if (obj.proto == "icmp") {
        return;
      }

      if (obj.service && obj.service == "dns" || [53, 5353].includes(resp_p) || [53, 5353].includes(orig_p)) {
        return;
      }

      if (orig == '127.0.0.1' || resp == '127.0.0.1' || orig == '::1' || resp == '::1')
        return

      // drop layer 3
      if (obj.orig_ip_bytes == 0 && obj.resp_ip_bytes == 0) {
        // log.debug("Conn:Drop:ZeroLength", obj.conn_state, obj);
        return;
      }

      if (obj.proto == 'udp') {
        // IP header (20) + UDP header (8)
        if (obj.orig_ip_bytes && obj.orig_bytes == undefined) obj.orig_bytes = obj.orig_ip_bytes - 28
        if (obj.resp_ip_bytes && obj.resp_bytes == undefined) obj.resp_bytes = obj.resp_ip_bytes - 28
      }

      if (obj.orig_bytes == undefined || obj.resp_bytes == undefined) {
        // log.debug("Conn:Drop:NullBytes", obj);
        return;
      }

      // drop layer 4
      if (obj.orig_bytes == 0 && obj.resp_bytes == 0) {
        // log.debug("Conn:Drop:ZeroLength2", obj.conn_state, obj);
        return;
      }

      // when reversed, number on long conn is substraced and might fail here
      if (!reverseLocal && !await this.validateConnData(obj)) {
        return;
      }

      /*
       * the s flag is a short packet flag,
       * meaning the flow was not detect complete.  This can happen due to pcap runs before
       * the firewall, and due to how spoof working, there are periods that packets may
       * leak, which causes the strange detection.  This need to be look at later.
       *
       * this problem does not exist in DHCP mode.
       *
       * when flag is set to 's', intel should ignore
       */
      if (obj.proto == "tcp") {
        // beware that OTH may occur in long lasting connections intermittently
        // states count as normal: S1, S2, S3, SF, RSTO, RSTR, OTH
        if ((obj.conn_state == "REJ" ||
          obj.conn_state == "RSTOS0" || obj.conn_state == "RSTRH" ||
          obj.conn_state == "SH" || obj.conn_state == "SHR" ||
          obj.conn_state == "S0") && (obj.orig_bytes == 0 || obj.resp_bytes == 0)) {
          log.debug("Conn:Drop:State:P1", obj.conn_state, data);
          // return directly for the traffic flagged as 's'
          return;
        }

        if (["RSTR", "RSTO", "S1", "S3", "SF"].includes(obj.conn_state) && obj.orig_pkts <= 10 && (obj.orig_bytes == 0 || obj.resp_bytes == 0)) {
          log.debug("Conn:Drop:TLS", obj.conn_state, data);
          // Likely blocked by TLS. In normal cases, the first packet is SYN, the second packet is ACK, the third packet is SSL client hello. conn_state will be "RSTR"
          // However, if zeek is listening on bridge interface, it will not capture tcp-reset from iptables due to br_netfilter kernel module.
          // In this case, the remote server will send a FIN after 60 seconds and may be rejected by local device. The orig_pkts will be 4. conn_state may be "RSTO", "S3", or "SF".
          // In rare cases, the originator will re-transmit data packets if the tcp-reset from iptables is not received. The orig_pkts will be more than 3 (or 4 if zeek listens on bridge). conn_state will be "RSTO" or "RSTR"
          // Another possible corner case is, after RST is sent to the originator without being seen by zeek, zeek will still record the conn_state as "S1" if there is no subsequent packets from both sides
          return;
        }
      }

      let flowdir = "in";
      let lhost = null;
      let dhost = null;
      const origMac = obj.orig_l2_addr && (obj.orig_l2_addr.length == 17 ? obj.orig_l2_addr.toUpperCase() : obj.orig_l2_addr);
      const respMac = obj.resp_l2_addr && (obj.resp_l2_addr.length == 17 ? obj.resp_l2_addr.toUpperCase() : obj.resp_l2_addr);
      let localMac = null;
      let dstMac = null;
      let intfId = null;
      const localOrig = obj["local_orig"];
      const localResp = obj["local_resp"];
      let localFlow = false
      let bridge = obj["bridge"] || false;
      const isRspan = obj.node === Constants.WORKER_ID_RSPAN ||
        (obj.vlan != null && FireRouter.getRspanVids().has(Number(obj.vlan)));

      log.silly("ProcessingConnection:", obj.uid, orig, resp, obj['id.resp_p'],
        long ? 'long' : '', reverseLocal ? 'reverseLocal' : '');

      // fd: in, this flow initiated from inside
      // fd: out, this flow initated from outside, it is more dangerous

      // zeek uses networks.cfg (check BroControl.js) determining local_orig and local_resp
      // so this is IP based and pretty realiable, except for multicast addresses
      if (localOrig == true && localResp == true) {
        if (!fc.isFeatureOn(Constants.FEATURE_LOCAL_FLOW) ||
          !(await mode.isRouterModeOn() || await sysManager.isBridgeMode())
        ) return;

        if (reverseLocal) {
          flowdir = 'out'
          lhost = resp
          dhost = orig
          localMac = respMac
          dstMac = origMac
        } else {
          flowdir = 'in';
          lhost = orig;
          dhost = resp;
          localMac = origMac;
          dstMac = respMac;
        }
        // Switch ACL accounting has no initiator/responder concept; use 'lo' so
        // these flows do not contribute to directional (in/out) sumflow buckets.
        if (obj.switch) flowdir = 'lo'
        localFlow = true
      } else if (localOrig == true && localResp == false) {
        flowdir = "in";
        lhost = orig;
        dhost = resp;
        localMac = origMac;
      } else if (localOrig == false && localResp == true) {
        flowdir = "out";
        lhost = resp;
        dhost = orig;
        localMac = respMac;
      } else {
        log.debug("Conn:Error:Drop", data, orig, resp, localOrig, localResp);
        return;
      }

      if (localMac == "FF:FF:FF:FF:FF:FF" || localFlow && respMac == 'FF:FF:FF:FF:FF:FF')
        return;

      const fam = net.isIP(lhost)
      if (!fam) {
        log.error('Conn:Error:Drop Invalid local IP', lhost)
        return
      }

      // ignore any traffic originated or to walla itself
      if (fam == 4 && (sysManager.isMyIP(orig) || sysManager.isMyIP(resp))
       || fam == 6 && (sysManager.isMyIP6(orig) || sysManager.isMyIP6(resp))) {
        return
      }

      // exclude traffic to gateway from local flow (bridge mode)
      if (localFlow && (sysManager.myGateways(fam).includes(orig) || sysManager.myGateways(fam).includes(resp)))
        return

      let intfInfo = sysManager.getInterfaceViaIP(lhost, fam);
      let dstIntfInfo = localFlow && sysManager.getInterfaceViaIP(dhost, fam);
      // Direction-aware 5-tuple key used by the same-network dedup LRU.
      const sameNetworkFlowKey = `${obj.proto}:${orig}:${orig_p}:${resp}:${resp_p}`;
      // do not process traffic between devices in the same network unless bridge flag is set (from fwap)
      // stpPort refinement: if both hosts have different stpPorts the router is the common ancestor —
      // keep zeek's own flow and drop the AP/RSPAN duplicate (see _dropLocalSameNetworkFlow).
      // When stpPort is unknown for either host, defer to the authoritative gate below after host
      // objects are fully resolved.
      if (intfInfo && dstIntfInfo && intfInfo.uuid == dstIntfInfo.uuid) {
        const srcHost = hostManager.getHostFast(lhost, fam);
        const dstHost = hostManager.getHostFast(dhost, fam);
        const srcStpPort = srcHost && srcHost.getStpPort();
        const dstStpPort = dstHost && dstHost.getStpPort();
        // Only early-drop when both stpPorts are known; otherwise defer to the authoritative gate. Only ethernet devices have stpPort.
        if (srcStpPort && dstStpPort && this._dropLocalSameNetworkFlow(bridge, isRspan, srcStpPort, dstStpPort))
          return;
      }
      // ignore multicast IP
      try {
        // zeek has problem recognizeing multicast addresses as local, so direction could be wrong
        if (fam == 4 && (
          sysManager.isMulticastIP4(lhost, intfInfo && intfInfo.name) ||
          sysManager.isMulticastIP4(dhost, dstIntfInfo && dstIntfInfo.name)
        ) || fam == 6 && (
          sysManager.isMulticastIP6(lhost) ||
          sysManager.isMulticastIP6(dhost)
        )) {
          log.silly("Conn:Drop:Multicast", obj.uid, orig, resp);
          return;
        }
        if (sysManager.isMyServer(resp) || sysManager.isMyServer(orig)) {
          log.silly("Conn:Drop:MyServer", obj.uid, orig, resp);
          return;
        }
      } catch (e) {
        log.debug("Conn:Data:Error checking multicast", e);
        return;
      }

      const isIdentityIntf = this.isIdentityLAN(intfInfo)
      const isDstIdentityIntf = this.isIdentityLAN(dstIntfInfo)

      // local flow will be recorded twice on two different interfaces by zeek, only count the ingress flow on one interface
      // TODO: this condition check does not cover the case if both ends are VPN devices, but this rarely happens
      if (
        localFlow &&
        !reverseLocal &&
        (
          (origMac && sysManager.isMyMac(origMac)) ||                         // egress copy, source MAC rewritten to the box
          (isIdentityIntf && respMac) ||                                      // VPN -> LAN, egress copy on the LAN side
          (!isIdentityIntf && isDstIdentityIntf && !origMac && !respMac)      // LAN -> VPN, egress copy on the tunnel has no MAC
        )
      )
        return;

      let localType = TYPE_MAC;
      let realLocal = null;
      let monitorable = null;
      if (isIdentityIntf) {
        monitorable = await this.waitAndGetIdentity(lhost);
        if (monitorable) {
          localMac = IdentityManager.getGUID(monitorable);
          if (fam == 4 || fam == 6)
            realLocal = IdentityManager.getEndpointByIP(lhost);
          localType = TYPE_VPN;
        } else {
          log.verbose('Identity Not Found! Drop flow', data)
          return
        }
      } else {
        // local flow in router mode, gateway is always Firewalla's mac
        // local flow in bridge mode, one side might be NATed as gateway MAC, thus discarded here
        // for non-local flows, this only happens in simple mode
        if (localMac && !reverseLocal && (sysManager.isMyMac(localMac) ||
          localFlow && await sysManager.isBridgeMode() && intfInfo && intfInfo.gatewayMac == localMac
        )) {
          log.debug("Discard incorrect local MAC address from bro log: ", localMac, lhost);
          localMac = null; // discard local mac from bro log since it is not correct
        }

        if (!localMac)
          localMac = await hostTool.getMacByIPWithCache(lhost)
        if (localMac)
          monitorable = hostManager.getHostFastByMAC(localMac);
        else {
          log.verbose('NO LOCAL MAC! Drop flow', data)
          return
        }

        // recored device heartbeat
        // as flows with invalid conn_state are removed, all flows here could be considered as valid
        // this should be done before device monitoring check, we still want heartbeat update from unmonitored devices
        if (obj.proto == 'tcp' || flowdir == 'in' && obj.orig_pkts || flowdir == 'out' && obj.resp_pkts)
          this.recordDeviceHeartbeat(localMac, Math.round((obj.ts + obj.duration) * 100) / 100, lhost, fam)
      }

      // for v6 link-local addresses
      if (!intfInfo && monitorable) {
        intfInfo = sysManager.getInterfaceViaUUID(monitorable && monitorable.o.intf);
      }

      if (!await this.isConnFlowValid(intfInfo, monitorable))
        return;

      if (obj.proto === "udp" && accounting.isBlockedDevice(localMac)) {
        return; // ignore udp traffic if they are not valid
      }

      /*
      if ((obj.orig_bytes > obj.orig_ip_bytes || obj.resp_bytes > obj.resp_ip_bytes) && obj.proto == "tcp") {
        log.debug("Conn:Burst:Adjust1", obj);
        obj.orig_bytes = obj.orig_ip_bytes;
        obj.resp_bytes = obj.resp_ip_bytes;
      }
      */

      if (obj.orig_bytes == null) {
        obj.orig_bytes = 0;
      }
      if (obj.resp_bytes == null) {
        obj.resp_bytes = 0;
      }

      if (obj.duration == null) {
        obj.duration = 0;
      }

      // keep only 2 digits after decimal to save memory
      obj.ts = Math.round(obj.ts * 100) / 100
      obj.duration = Math.round(obj.duration * 100) / 100

      let connEntry, outIntfId
      if (!localFlow && orig && resp && orig_p && resp && obj['proto']) {
        connEntry = await conntrack.getConnEntries(orig, orig_p, resp, resp_p, obj['proto'], 600);
        if (connEntry) {
          const { oIntf, redirect } = connEntry
          if (oIntf) outIntfId = oIntf.startsWith(Constants.ACL_VPN_CLIENT_WAN_PREFIX) ? oIntf : oIntf.substring(0, 8)
          if (redirect) return
        } else if (obj.conn_state === "OTH" || obj.conn_state === "SF" || (obj.proto === "tcp" && !_.get(obj, "history", "").startsWith("S"))) {
          connEntry = await conntrack.getConnEntries(resp, resp_p, orig, orig_p, obj['proto'], 600);
          // if reverse flow is found in conntrack, likely flow direction from zeek is wrong after zeek is restarted halfway
          if (connEntry) {
            if (connEntry.redirect) return
            // if 'history' starts with '^', it means connection direction is flipped by zeek's heuristic
            // it is instructed by likely_server_ports in zeek config and we trust it
            if (!(obj.history && obj.history.startsWith('^'))) {
              this.reverseConnFlow(obj);
              await this.processConnData(JSON.stringify(obj), long);
              return;
            }
          }
        }
      }
      // for local flows, fetch connEntry to get apid written by ACLAuditLogPlugin or APCMsgSensor
      if (!connEntry && localFlow && orig && resp && orig_p && resp_p && obj['proto']) {
        connEntry = await conntrack.getConnEntries(orig, orig_p, resp, resp_p, obj['proto'], 600);
      }

      if (flowdir == "in" && !localFlow)
        conntrack.setConnRemote(obj['proto'], resp, resp_p);

      // Long connection aggregation
      const uid = obj.uid
      if (long || this.activeLongConns.has(uid) && !reverseLocal) {
        // zeek has a bug that stales connection and keeps popping them in conn_long.log
        if (obj.ts + obj.duration < Date.now() / 1000 - config.connLong.expires) return

        const previous = this.activeLongConns.get(uid) || { ts: obj.ts, orig_bytes:0, resp_bytes: 0, duration: 0, lastTick: obj.ts}

        // already aggregated
        if (previous.duration > obj.duration) return;

        // this.activeLongConns[uid] will be cleaned after certain time of inactivity
        if (!long && obj.proto === "tcp" && (obj.conn_state === "SF" || obj.conn_state === "RSTO" || obj.conn_state === "RSTR")) // explict termination of a TCP connection in conn.log (not conn_long.log)
          this.activeLongConns.delete(uid);
        else
          this.activeLongConns.set(uid, Object.assign(_.pick(obj, ['ts', 'orig_bytes', 'resp_bytes', 'duration']), {lastTick: Date.now() / 1000}))

        // make fields in obj reflect the bytes and time in the last fragment of a long connection
        obj.duration = Math.round(Math.max(0.01, obj.ts + obj.duration - previous.lastTick) * 100) / 100 // duration is at least 0.01
        obj.ts = Math.round(Math.max(previous.ts + previous.duration, previous.lastTick) * 100) / 100
        obj.orig_bytes -= previous.orig_bytes
        obj.resp_bytes -= previous.resp_bytes

        if (obj.orig_bytes <= 0 && obj.resp_bytes <= 0) {
          log.silly("Conn:Drop:ZeroLength_Long", obj.uid, orig, orig_p, resp, resp_p);
          return;
        }
      }

      if (intfInfo && intfInfo.uuid) {
        intfId = intfInfo.uuid.substring(0, 8); // use only first potion to save memory
      } else {
        // no monitorable happens as it might not have been created as flow is seen
        // no interface doesn't really makes sense here
        log.error('Conn: Unable to find nif uuid', lhost, localMac);
        return
      }

      // save flow under the destination host key for per device indexing
      // do this after we get real bytes in long connection
      let dstMonitorable = null;
      let dstRealLocal = null
      if (localFlow) {
        if (isDstIdentityIntf) {
          dstMonitorable = await this.waitAndGetIdentity(dhost);
          if (dstMonitorable) {
            dstMac = IdentityManager.getGUID(dstMonitorable);
            dstRealLocal = IdentityManager.getEndpointByIP(dhost);
          }
        } else {
          // local flow in router mode, gateway is always Firewalla's mac
          // local flow in bridge mode, one side might be NATed as gateway MAC, thus discarded here
          // for non-local flows, this only happens in simple mode
          if (dstMac && !reverseLocal && (sysManager.isMyMac(dstMac) || 
            localFlow && await sysManager.isBridgeMode() && dstIntfInfo && dstIntfInfo.gatewayMac == dstMac
          )) {
            // double check dest mac for spoof leak
            log.debug("Discard incorrect dest MAC address from bro log: ", dstMac, dhost);
            dstMac = null
          }

          if (!dstMac)
            dstMac = await hostTool.getMacByIPWithCache(dhost)
          if (dstMac)
            dstMonitorable = hostManager.getHostFastByMAC(dstMac);
          else {
            log.verbose('NO DST MAC! Drop flow', data);
            return;
          }
        }

        if (!dstIntfInfo || !dstIntfInfo.uuid) {
          // this usually happens on ipv6 link local address
          if (dhost && dhost.startsWith("fe80")) {
            const uuid = dstMonitorable && dstMonitorable.getNicUUID();
            if (uuid) {
              dstIntfInfo = sysManager.getInterfaceViaUUID(uuid);
            }
          }
          if (!dstIntfInfo || !dstIntfInfo.uuid) {
            log.error('Conn: Unable to find dst intf', dhost, dstMac);
            return;
          }
        }
        if (intfInfo.uuid == dstIntfInfo.uuid && !isIdentityIntf && !isDstIdentityIntf) {
          // only ethernet devices are considered here, VPN device is filtered by identity intf check
          const srcStpPort = monitorable && monitorable.getStpPort && monitorable.getStpPort();
          const dstStpPort = dstMonitorable && dstMonitorable.getStpPort && dstMonitorable.getStpPort();
          if (this._dropLocalSameNetworkFlow(bridge, isRspan, srcStpPort, dstStpPort, monitorable, dstMonitorable, sameNetworkFlowKey))
            return;
        }
        if (obj.proto === "udp" && accounting.isBlockedDevice(dstMac)) {
          return
        }

        // zeek records local flow multiple times, on each involving interface that zeek listens to
        // if source is a VPN client, IP is NATed on the other interface and zeek sees it from Firewalla itself thus dropped already
        // don't drop in this case. also connection going to VPN client is not possible in bridge mode
        if (!reverseLocal && !isIdentityIntf) {
          const pcapZeekPlugin = sl.getSensor("PcapZeekPlugin");

          // on physical ports, same-network traffic between two ports is captured on both, in router mode too
          if (pcapZeekPlugin && pcapZeekPlugin.listenOnParentIntf) {
            // there's duplicated logs for local flows, and the duplicates are almost identical.
            // by removing zeek worker on port connecting gateway, we could be getting 1-2 logs, depending on how many zeek worker sees the traffic
            // there's no way to know from the a single log whether a duplicate exists, so a short lived cached is used for dedup here
            const key = `${obj.proto}:${orig}:${orig_p}:${resp}:${resp_p}`
            if (this.bridgeLocalFlow.has(key)) {
              log.verbose("Drop duplicated bridge traffic on eth: ", key);
              return
            }
            this.bridgeLocalFlow.set(key, true)
          } else if (dstIntfInfo.gatewayMac == localMac && (await sysManager.isBridgeMode() || await platform.hasIntegratedAPAssets())) {
            // drop log captured on dst interface
            log.verbose("Drop duplicated bridge traffic on dst interface: ", lhost, dhost);
            return
          }
        }

        if (!reverseLocal) {
          // dst == resp && dstMac == respMac
          // writes obj so reverse processing doesn't have to do this
          obj["orig_l2_addr"] = localMac
          obj["resp_l2_addr"] = dstMac

          this.processConnData(JSON.stringify(obj), false, true)
        }
      }

      // flowstash is the aggregation of flows within FLOWSTASH_EXPIRES seconds
      const now = Date.now() / 1000; // keep it as float, reduce the same score flows

      const tmpspec = {
        ts: obj.ts, // ts stands for start timestamp
        _ts: getUniqueTs(now), // _ts is the last time updated, make it unique to avoid missing flows in time-based query
        sh: orig, // source
        dh: resp, // dstination
        ob: Number(obj.orig_bytes), // transfer bytes
        rb: Number(obj.resp_bytes),
        ct: 1, // count
        fd: flowdir, // flow direction
        lh: lhost, // this is local ip address
        intf: intfId, // intf id
        du: obj.duration,
        pr: obj.proto,
        ltype: localType
      };

      // id.orig_p can be an array in local flow
      if (obj['id.orig_p']) tmpspec.sp = _.isArray(obj['id.orig_p']) ? obj['id.orig_p'] : [obj['id.orig_p']];
      if (obj['id.resp_p']) tmpspec.dp = obj['id.resp_p'];

      // uids is only used to correlate with uri in http.log
      if (obj.service === "http")
        tmpspec.uids = [obj.uid];

      if (localFlow) {
        tmpspec.dmac = dstMac
        if (reverseLocal) tmpspec.reverse = true
        if (dstIntfInfo) tmpspec.dIntf = dstIntfInfo.uuid.substring(0, 8)
        if (obj.switch) {
          tmpspec.switch = true
          // Reverse pass: write the entry from mac2's side (sh == lh), as fd 'lo' has no direction
          // (mac2.ob = what mac2 sent = resp_bytes; mac2.rb = what mac2 received = orig_bytes).
          if (reverseLocal) {
            tmpspec.sh = resp
            tmpspec.dh = orig
            tmpspec.ob = Number(obj.resp_bytes)
            tmpspec.rb = Number(obj.orig_bytes)
          }
        }
        if (dstRealLocal)
          tmpspec.drl = extractIP(dstRealLocal)
      } else {
        if (outIntfId) {
          tmpspec.oIntf = outIntfId // egress intf id
          if (tmpspec.pr == 'tcp')
            this.oIntfCache.set(`${tmpspec.sh}:${tmpspec.dh}:${tmpspec.dp}`, outIntfId);
        } else if (tmpspec.pr == 'tcp') {
          const oIntf = this.oIntfCache.get(`${tmpspec.sh}:${tmpspec.dh}:${tmpspec.dp}`);
          if (oIntf)
            tmpspec.oIntf = oIntf;
        }
      }

      if (connEntry && connEntry.apid && Number(connEntry.apid)) {
        tmpspec.apid = Number(connEntry.apid); // allow rule id
      }

      if (connEntry && connEntry.rpid && Number(connEntry.rpid)) {
        tmpspec.rpid = Number(connEntry.rpid); // route rule id
      }

      if (connEntry && connEntry.dpid && Number(connEntry.dpid)) {
        tmpspec.dpid = Number(connEntry.dpid); // disturb rule id
      }
      
      const tags = await hostTool.getTags(monitorable, intfInfo && intfInfo.uuid)
      const dstTags = await hostTool.getTags(dstMonitorable, dstIntfInfo && dstIntfInfo.uuid)
      // either end unmonitored drops the flow, the reverse pass of a local flow checks both ends too
      if (!await this.isConnFlowValid(intfInfo, monitorable, tags)
        || localFlow && !await this.isConnFlowValid(dstIntfInfo, dstMonitorable, dstTags))
        return
      Object.assign(tmpspec, tags)
      if (Object.keys(dstTags).length) tmpspec.dstTags = dstTags;

      if (monitorable instanceof Identity)
        tmpspec.guid = IdentityManager.getGUID(monitorable);
      if (realLocal)
        tmpspec.rl = extractIP(realLocal);

      // might be blocked UDP packets, checking conntrack
      // ACLAuditLogPlugin/APCMsgSensor write bpid on the conn entry when a UDP packet is dropped
      if (tmpspec.pr == 'udp' && (tmpspec.ob == 0 || tmpspec.rb == 0)
        && this._isBlockedUDPFlow(connEntry, outIntfId, localFlow)) {
        log.verbose('Dropping blocked UDP', JSON.stringify(tmpspec))
        return
      }

      const sigs = this.getConnSignatures(uid);
      if (!_.isEmpty(sigs))
        tmpspec.sigs = sigs;

      let afobj, afhost

      const ipPairKey = `${orig}:${resp}`
      if (!this.flowstash.conn.ignore[ipPairKey] || !this.flowstash.conn.ignore[ipPairKey].has(uid)) {
        afobj = this.withdrawAppMap(orig, obj['id.orig_p'], resp, obj['id.resp_p'], long || this.activeLongConns.has(obj.uid)) || connEntry;
        // only use information in app map for outbound flow, af describes remote site
        const afApplicable = flowdir === "in" || localFlow
        if ((!afobj || !afobj.host) && afApplicable) {
          // use recent DNS lookup records from this IP as a fallback to parse application level info
          const srcKey = (flowdir == 'in' ? localMac : dstMac) || orig
          afobj = await conntrack.getConnEntries(srcKey, "", resp, "", "dns", 600);
          if (afobj && afobj.host)
            // sync application level info from recent DNS lookup to five-tuple key of this connection
            await conntrack.setConnEntries(orig, obj["id.orig_p"], resp, obj["id.resp_p"], obj.proto, afobj, 600);
        }

        if (afobj && afobj.host && afApplicable) {
          if (!tmpspec.af) tmpspec.af = {}
          tmpspec.af[afobj.host] = _.pick(afobj, ["proto"]);
          afhost = afobj.host
        }
      }

      const ruleStatsPlugin = sl.getSensor("RuleStatsPlugin");
      // account rule hits for allow/disturb/route.
      // disturb and allow are mutually exclusive (disturb wins); route is independent.
      // with emitted flows and only skip the reverse local pass.
      if (!reverseLocal && ruleStatsPlugin) {
        if (tmpspec.apid && tmpspec.apid === Constants.GLOBAL_ALLOW_DOMAIN_RULE_HIT) {
          const matchedHost = afhost || (connEntry && connEntry.host);
          if (matchedHost) {
            const matchedPIDs = await ruleStatsPlugin.getMatchedPids({
              ac: 'allow', type: 'ip', sh: orig, sp: [orig_p], dh: resp, dp: resp_p,
              pr: obj.proto, fd: flowdir, af: { [matchedHost]: _.get(tmpspec, ["af", matchedHost], {}) }, sec: 0
            });
            if (matchedPIDs && matchedPIDs.length > 0) {
              log.debug('Conn:MatchedAllowRuleByHost', obj.uid, orig, resp, obj['id.resp_p'], matchedHost, matchedPIDs);
              tmpspec.apid = matchedPIDs[0];
            }
          }
          if (tmpspec.apid === Constants.GLOBAL_ALLOW_DOMAIN_RULE_HIT) {
            log.verbose(`failed to match any allow rule pid for connection with host ${afhost} and five tuple ${orig}:${orig_p} -> ${resp}:${resp_p}`);
            tmpspec.apid = undefined;
          }
        }

        const lastHitFlow = Object.assign({}, tmpspec, { mac: localMac }, localFlow ? { local: true } : {});
        const hitPid = tmpspec.dpid || tmpspec.apid;
        const hitAc = tmpspec.dpid ? "disturb" : "allow";
        if (hitPid) {
          ruleStatsPlugin.accountRule({ pid: hitPid, ac: hitAc, ct: 1, ts: tmpspec.ts });
          ruleStatsPlugin.recordLastHitFlow(hitPid, lastHitFlow, 'flow');
        }
        if (tmpspec.rpid) {
          ruleStatsPlugin.accountRule({ pid: tmpspec.rpid, ac: "route", ct: 1, ts: tmpspec.ts });
          ruleStatsPlugin.recordLastHitFlow(tmpspec.rpid, lastHitFlow, 'flow');
        }
      }

      this.indicateNewFlowSpec(tmpspec);

      const traffic = [tmpspec.ob, tmpspec.rb]
      if (tmpspec.fd == 'in' || tmpspec.fd == 'lo') traffic.reverse()

      const tuple = { download: traffic[0], upload: traffic[1] }
      if (localFlow) {
        this.recordLocalTraffic({
          mac: localMac, upload: tuple.upload, download: tuple.download,
          intf: intfInfo && intfInfo.uuid,
          dIntf: dstIntfInfo && dstIntfInfo.uuid,
          tags, dstTags
        })

        // Switch accounting records represent aggregated bytes over an interval, not
        // individual connections — skip the connection-count timeseries.
        if (!obj.switch) {
          const tupleConn = {conn: tmpspec.ct}

          this.recordTraffic(tupleConn, 'lo:intra:global')
          this.recordTraffic(tupleConn, `lo:${flowdir}:${localMac}`)

          if (dstIntfInfo && intfInfo.uuid == dstIntfInfo.uuid) {
            this.recordTraffic(tupleConn, 'lo:intra:intf:' + intfInfo.uuid)
          } else {
            this.recordTraffic(tupleConn, `lo:${flowdir}:intf:${intfInfo.uuid}`)
          }

          for (const key in tags) {
            for (const tag of tags[key]) {
              if (dstTags[key] && dstTags[key].includes(tag)) {
                this.recordTraffic(tupleConn, 'lo:intra:tag:' + tag)
              } else {
                this.recordTraffic(tupleConn, `lo:${flowdir}:tag:${tag}`)
              }
            }
          }
        }
      } else {
        tuple.conn = tmpspec.ct
        this.recordTraffic(tuple, localMac);
        this.recordTraffic(tuple, 'global');
        this.recordTraffic(tuple, 'intf:' + intfInfo.uuid);
        for (const key in tags) {
          for (const tag of tags[key]) {
            this.recordTraffic(tuple, 'tag:' + tag);
          }
        }
      }

      const remoteIPAddress = (tmpspec.lh === tmpspec.sh ? tmpspec.dh : tmpspec.sh);
      let remoteHost = null;
      if (afhost && _.isObject(afobj) && afobj.ip === remoteIPAddress) {
        remoteHost = afhost;
      }

      // For non-local flows, resolve intel BEFORE persisting so a minimal snapshot is
      // baked onto the record (single write; reflects what was known at process time).
      // processIP also writes intel:ip and emits MSG_FLOW_ENRICHED, so this replaces the
      // former async DestIPFound hop. Bounded by the hook's worker pool.
      if (!localFlow) {
        const enrichFlow = Object.assign({}, tmpspec, {
          ip: remoteIPAddress,
          host: remoteHost,
          intf: intfInfo.uuid, // intf in tmpspec is truncated
          from: "flow",
          mac: localMac
        });
        try {
          // resolves null (without blocking) when the enrich backlog is saturated
          const intel = await destIPFoundHook.appendNewFlow(enrichFlow, true);
          if (intel) {
            // compact keys to save memory: c = category (coded), cc = security category of 'intel'
            if (intel.category)
              tmpspec.c = await intelTool.categoryToNumber(intel.category);
            const cc = intelTool.getIntelCategory(intel);
            if (cc)
              tmpspec.cc = cc;
            // per-flow app is deprecated by app time usage, which accounts app activity
            // by domain with its own dedicated config
            // if (intel.app)
            //   tmpspec.a = intel.app;
            // zeek didn't capture a host for this flow (no af) but processIP resolved one
            // (SSL cert / reverse DNS): persist it in af so the read path still gets
            // f.host now that intel:ip is no longer read at query time
            if (intel.host && _.isEmpty(tmpspec.af))
              tmpspec.af = { [intel.host]: {} };
          }
        } catch (err) {
          log.error("Failed to resolve inline intel for", remoteIPAddress, err);
        }
      }

      // Single flow written to redis (carries the intel snapshot when resolved above);
      // aggregated on flow stash expiration and removed in most cases
      const key = flowTool.getLogKey(localMac, {direction: tmpspec.fd, local: localFlow})
      let strdata = encodeStoredFlow(tmpspec);

      // beware that _ts is used as score in flow:conn:* zset, since _ts is always monotonically increasing
      let redisObj = [key, tmpspec._ts, strdata];
      this.flowstash[localFlow ? 'local' : 'conn'].keys.add(key)

      // adding keys to flowstash (but not redis)
      tmpspec.mac = localMac
      if (localFlow) tmpspec.local = true

      if (tmpspec.fd == 'out' && !localFlow) {
        this.recordOutPort(localMac, tmpspec);
      }

      const multi = rclient.multi()
      multi.zadd(redisObj)
      // mac has been added to tmpspec here
      if (!localFlow || !reverseLocal) {
        const systemKey = localFlow ? 'flow:local:system' : 'flow:conn:system'
        multi.zadd(systemKey, tmpspec._ts, encodeStoredFlow(tmpspec))
      }
      // no need to set ttl here, OldDataCleanSensor will take care of it
      if (flowAggrTool.shouldUpdateDeviceLastFlowTs(localMac, now))
        multi.zadd("deviceLastFlowTs", now, localMac);
      await multi.execAsync().catch(
        err => log.error("Failed to save tmpspec: ", tmpspec, err)
      )

      if (localFlow) {
        // no need to go through DestIPFoundHook
        sem.emitLocalEvent({
          type: Message.MSG_FLOW_ENRICHED,
          suppressEventLogging: true,
          flow: Object.assign({}, tmpspec, {intf: intfInfo.uuid, dIntf: dstIntfInfo && dstIntfInfo.uuid}),
        });
      }

    } catch (e) {
      log.error("Conn:Error Unable to save", e, data);
    }
  }

  // flowstash no longer stores all flows being prcoessed, instead it just stores the redis key being touched
  // so we don't have to duplicate flows in Node, just read from redis on rotation is good enough
  async rotateFlowStash(type) {
    const flowstash = this.flowstash[type]
    this.flowstash[type] = { keys: new Set([`flow:${type}:system`]), ignore: {} }
    let end = Date.now() / 1000
    const start = this.lastRotate[type]
    this.lastRotate[type] = end

    // delay the whole process of read/remove/write so we have less memory footprint
    setTimeout(async () => {
      log.info(`${type}:Save:Summary ${start} ${end}`);

      for (const key of flowstash.keys) try {
        const reader = type === 'dns' ? rclient : require('../util/redis_manager.js').getBufferRedisClient();
        const flows = await reader.zrangebyscoreAsync(key, '(' + start, end, ...(type === 'dns' ? [] : ['WITHSCORES']))
        const systemFlow = key.endsWith(':system')

        // Redis orders tied scores by member bytes, which differ across formats.
        // Compare logical JSON content only within tied-score groups. Non-tied
        // records retain their existing order and DNS rotation is unchanged.
        const records = [];
        if (type === 'dns') {
          for (const member of flows) records.push(JSON.parse(member));
        } else {
          const canonical = value => JSON.stringify(value, (name, item) => {
            if (!item || typeof item !== 'object' || Array.isArray(item)) return item;
            return Object.fromEntries(Object.keys(item).sort().map(k => [k, item[k]]));
          });
          for (let i = 0; i < flows.length;) {
            let j = i + 2;
            while (j < flows.length && String(flows[j + 1]) === String(flows[i + 1])) j += 2;
            const group = [];
            for (let k = i; k < j; k += 2) {
              const flow = flowCodecCompat.decode(flows[k]);
              group.push({flow, order: j - i > 2 ? Buffer.from(canonical(flow)) : null});
            }
            if (group.length > 1) group.sort((a, b) => Buffer.compare(a.order, b.order));
            for (const item of group) records.push(item.flow);
            i = j;
          }
        }

        const stashed = {};
        for (const f of records) {

          // need to insert mac into flow descriptor for system flows
          const descriptor = (systemFlow ? f.mac+':' : '')
            + (type == 'dns'
              ? `${f.sh}:${f.dh}:${f.dn}`
              : `${f.sh}:${f.dh}:${f.oIntf || ""}:${f.dp || ""}:${f.pr || ""}`)

          if (type == 'conn' && f.uids && f.uids.length && f.fd === "in" && !f.af) try {
            // try resolve host info for previous flows again here
            // have to do this before flow aggregation as source port does matter
            const uid = f.uids[0];
            const ipPairKey = `${f.sh}:${f.dh}`
            if (!flowstash.ignore[ipPairKey] || !flowstash.ignore[ipPairKey].has(uid)) {
              const afobj = this.withdrawAppMap(f.sh, f.sp[0] || 0, f.dh, f.dp, this.activeLongConns.has(uid)) || await conntrack.getConnEntries(f.sh, f.sp[0] || 0, f.dh, f.dp, f.pr, 600);;
              if (afobj && afobj.host) {
                f.af = { [afobj.host]: _.pick(afobj, ["proto"]) };
              }
            }
          } catch (e) {
            log.error("Conn:Save:AFMAP:EXCEPTION", e);
          }

          const flowspec = stashed[descriptor];
          if (!flowspec) {
            stashed[descriptor] = f;
          } else {
            flowspec.ct += 1;
            if (flowspec.ts > f.ts) {
              // update start timestamp
              flowspec.ts = f.ts;
            }
            // update last time updated
            flowspec._ts = Math.max(flowspec._ts, f._ts);

            if (type == 'dns') {
              flowspec.as = _.union(flowspec.as, f.as)
            } else {
              flowspec.ob += f.ob;
              flowspec.rb += f.rb;
              // TBD: How to define and calculate the duration of flow?
              //      The total time of network transfer?
              //      Or the length of period from the beginning of the first to the end of last flow?
              // Fow now, we use the length of period from to keep it consistent with app time usage calculation
              const ets = Math.max(flowspec.ts + flowspec.du, f.ts + f.du)
              flowspec.du = Math.round((ets - flowspec.ts) * 100) / 100;
              const uid = f.uids && f.uids[0]
              if (uid) {
                if (!flowspec.uids)
                  flowspec.uids = [uid]
                else if (!flowspec.uids.includes(uid))
                  flowspec.uids.push(uid)
              }

              if (f.sp) {
                flowspec.sp = _.union(flowspec.sp, f.sp)
              }
              if (!_.isEmpty(f.sigs))
                flowspec.sigs = _.union(flowspec.sigs, f.sigs);
              if (f.af) {
                if (!flowspec.af) flowspec.af = {}
                Object.assign(flowspec.af, f.af);
              }
            }
          }
        }

        let transaction = [];
        transaction.push(['zremrangebyscore', key, '('+start, end]);

        for (const descriptor in stashed) {
          const spec = stashed[descriptor];
          log.debug(`${type}:Save:Stash`, key, descriptor);

          if (spec._ts < start || spec._ts > end) log.warn('Stashed flow out of range', start, end, spec)
          if (spec._ts > end) end = spec._ts
          const strdata = JSON.stringify(spec);
          // _ts is the last time this flowspec is updated

          transaction.push(['zadd', key, spec._ts, strdata])
        }
        // no need to set ttl here, OldDataCleanSensor will take care of it

        await rclient.pipelineAndLog(transaction)
        log.verbose(`${type}:Save:Done`, key, start, end, records.length, '=>', Object.keys(stashed).length);

      } catch (err) {
        log.error(`${type}:Save:Error`, key, start, end, err);
      }
    }, config[type].flowstashExpires * 1000);
  }

  cleanUpSanDNS(obj) {
    // san.dns may be an array, need to convert it to string to avoid redis warning
    if (obj["san.dns"] && obj["san.dns"].constructor === Array) {
      obj["san.dns"] = JSON.stringify(obj["san.dns"]);
    }

    if (obj["san.ip"] && obj["san.ip"].constructor === Array) {
      obj["san.ip"] = JSON.stringify(obj["san.ip"]);
    }

    if (obj["san.email"] && obj["san.email"].constructor === Array) {
      obj["san.email"] = JSON.stringify(obj["san.email"]);
    }
  }

  /*
  {"ts":1506313273.469781,"uid":"CX5UTb3cZi0zJdeQqe","id.orig_h":"192.168.2.191","id.orig_p":57334,"id.resp_h":"45.57.26.133","id.resp_p":443,"version":"TLSv12","cipher":"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256","server_name":"ipv4_1-lagg0-c004.1.sjc005.ix.nflxvideo.net","resumed":true,"established":true}
  */
  async processSslData(data) {
    try {
      let obj = JSON.parse(data);
      if (obj == null) {
        log.error("SSL:Drop", obj);
        return;
      }

      if (obj.orig_alpn && obj.orig_alpn.includes("ntske/1")
        && obj['id.orig_h'] && obj['id.resp_p'] && obj['id.resp_p'] == 4460) { // NTS KE exchange, add related device to ignore NTP intercept list
        let devId = await hostTool.getMacByIPWithCache(obj['id.orig_h']);
        if (!devId) {
          const identity = await this.waitAndGetIdentity(obj['id.orig_h']);
          if (identity)
            devId = identity.getGUID();
        }

        if (devId) {
          const ntpRedPlugin = sl.getSensor("NTPRedirectPlugin");
          if (ntpRedPlugin) {
            log.debug(`NTS KE exchange detected, local devId: ${devId}, server IP: ${obj['id.resp_h']}, server port: ${obj['id.resp_p']}`);
            await ntpRedPlugin.updateNtpOff(devId, 'add', true).catch((err) => {
              log.error(`Failed to add ${devId} to NTP off set`, err);
            });
          }
        }
      }

      if (this.proxyConn.get(obj.uid)) {
        log.verbose('Drop SSL because HTTP CONNECT recorded', obj.uid, obj.server_name)
        this.proxyConn.del(obj.uid)
        return
      }

      let dst = obj["id.resp_h"];
      // do not process ssl log that does not pass the certificate validation, only keep why it failed
      if (obj["validation_status"] && obj["validation_status"] !== "ok") {
        if (!firewalla.isReservedBlockingIP(dst))
          await this.saveCertValidationFailure(obj);
        return;
      }
      if (firewalla.isReservedBlockingIP(dst))
        return;
      if (obj['server_name']) {
        obj['server_name'] = obj['server_name'].toLocaleLowerCase();
      }
      let dsthost = obj['server_name'];
      let subject = obj['subject'];
      let key = intelTool.getSSLCertKey(dst)
      let cert_chain_fuids = obj['cert_chain_fuids']; // present in zeek 3.x
      let cert_chain_fps = obj['cert_chain_fps']; // present in zeek 4.x
      let cert_id = null;
      let flowdir = "in";
      if (cert_chain_fuids != null && cert_chain_fuids.length > 0) {
        cert_id = cert_chain_fuids[0];
        log.debug("SSL:CERT_ID ", cert_id, subject, dst);
      } else {
        if (cert_chain_fps != null && cert_chain_fps.length > 0) {
          cert_id = cert_chain_fps[0];
        }
      }

      if ((subject != null || dsthost != null) && dst != null) {
        let xobj = {};
        if (subject != null) {
          xobj['subject'] = subject;
        }
        if (dsthost != null) {
          xobj['server_name'] = dsthost;
        }
        log.silly("SSL: host:ext:x509:Save", key, xobj);

        this.cleanUpSanDNS(xobj);

        try {
          const multi = rclient.multi()
          multi.unlink(key) // delete before hmset in case number of keys is not same in old and new data
          multi.hmset(key, xobj)
          if (config.ssl.expires) {
            multi.expireat(key, parseInt(Date.now() / 1000) + config.ssl.expires);
          }
          await multi.execAsync()
        } catch(err) {
          log.error("host:ext:x509:save:Error", key, subject);
        }
      } else if (cert_id != null) try {
        log.debug("SSL:CERT_ID flow.ssl creating cert", cert_id);
        const cert = await rclient.hgetallAsync("flow:x509:" + cert_id)
        log.debug("SSL:CERT_ID found ", cert);
        if (cert != null && cert["certificate.subject"]) {
          const xobj = {
            'subject': cert['certificate.subject']
          };
          if (cert.server_name) {
            xobj.server_name = cert.server_name;
          } else if (cert["certificate.subject"]) {
            const regexp = /CN=.*,/;
            const matches = cert["certificate.subject"].match(regexp);
            if (!_.isEmpty(matches)) {
              const match = matches[0];
              let server_name = match.split(/=|,/)[1];
              if (server_name.startsWith("*."))
                server_name = server_name.substring(2);
              xobj.server_name = server_name;
            }
          }

          this.cleanUpSanDNS(xobj);

          const multi = rclient.multi()
          multi.unlink(key) // delete before hmset in case number of keys is not same in old and new data
          multi.hmset(key, xobj)
          if (config.ssl.expires) {
            multi.expireat(key, parseInt(Date.now() / 1000) + config.ssl.expires);
          }
          await multi.execAsync()
          log.debug("SSL:CERT_ID Saved", key, xobj);
        } else {
          log.debug("SSL:CERT_ID flow.x509:notfound" + cert_id);
        }
      } catch(err) {
        log.error("Error saving SSL cert", cert_id, err)
      }

      // Cache
      let appCacheObj = {
        uid: obj.uid,
        host: obj.server_name,
        proto: "ssl",
        ip: dst
      };

      // this data can be used across processes, e.g., live flows in FireAPI
      if (appCacheObj.host && obj["id.orig_h"] && obj["id.resp_h"] && obj["id.orig_p"] && obj["id.resp_p"]) {
        const data = {};
        data[Constants.REDIS_HKEY_CONN_HOST] = appCacheObj.host;
        data.proto = "ssl";
        data.ip = dst;
        await conntrack.setConnEntries(obj["id.orig_h"], obj["id.orig_p"], obj["id.resp_h"], obj["id.resp_p"], obj.proto || "tcp", data, 600);
        this.depositeAppMap(obj["id.orig_h"], obj["id.orig_p"], obj["id.resp_h"], obj["id.resp_p"], appCacheObj);
      }
      /* this piece of code uses http to map dns */
      if (flowdir === "in" && obj.server_name) {
        await dnsTool.addReverseDns(obj.server_name, [dst]);
        await dnsTool.addDns(dst, obj.server_name, config.dns.expires);
      }
    } catch (e) {
      log.error("SSL:Error Unable to save", e, data);
    }
  }

  // fields from ssl-cert-chain.zeek, merged into the conn entry of the failed handshake, next to the SNI cached at
  // ClientHello. per connection, so another failing site on the same ip can't overwrite it before the notice is read
  async saveCertValidationFailure(obj) {
    if (!obj.cert_chain_issuers) return;
    if (!obj["id.orig_h"] || !obj["id.orig_p"] || !obj["id.resp_h"] || !obj["id.resp_p"]) return;
    const fps = obj.cert_chain_fps || [];
    const notBefore = obj.cert_chain_not_valid_before || [];
    const notAfter = obj.cert_chain_not_valid_after || [];
    // one object per cert on the verification path, leaf first, ending with the store root when found.
    // Each cert's issuer is the next one's subject; when the path stops short of a store root, the CA that wasn't
    // found ends it as a subject-only entry, with no cert data. DNs as objects, easier for the app than RFC 2253 strings
    const issuers = obj.cert_chain_issuers;
    const subjects = obj.cert_chain_subjects || [];
    const chain = fps.map((fp, i) => ({
      fp, subject: subjects[i] != null ? intelTool.parseDN(subjects[i]) : undefined, not_valid_before: notBefore[i], not_valid_after: notAfter[i]
    }));
    const top = chain.length - 1;
    if (top >= 0 && top < issuers.length && issuers[top] !== subjects[top])
      chain.push({ subject: intelTool.parseDN(issuers[top]) });
    // culprit fields are always written, empty when unknown: the merge keeps a field it isn't given, and a reused
    // connection tuple must not carry an earlier failure's culprit
    const data = { validation_status: obj.validation_status, cert_chain: JSON.stringify(chain), validation_failed_issuer: "", validation_failed_issuer_dn: "", validation_failed_fp: "" };
    // the first failed cert is enough to tell which CA broke the chain
    if (obj.validation_failed_certs) {
      data.validation_failed_issuer = JSON.stringify(intelTool.parseDN(obj.validation_failed_issuers[0]));
      // as zeek logged it, a stable string to mute the CA by
      data.validation_failed_issuer_dn = obj.validation_failed_issuers[0];
      data.validation_failed_fp = fps[obj.validation_failed_certs[0]] || "";
    }
    await conntrack.setConnEntries(obj["id.orig_h"], obj["id.orig_p"], obj["id.resp_h"], obj["id.resp_p"], "tcp", data, 600);
  }

  processX509Data(data) {
    try {
      let obj = JSON.parse(data);
      if (obj == null) {
        log.error("X509:Drop", data);
        return;
      }

      if (obj["certificate.subject"] && obj["certificate.subject"] === "CN=firewalla.encipher.io") {
        log.debug("X509:Self Ignoring", data);
        return;
      }

      let key = "flow:x509:" + (obj.hasOwnProperty("id") ? obj["id"] : obj["fingerprint"]);
      log.debug("X509:Save", key, obj);

      this.cleanUpSanDNS(obj);

      rclient.hmset(key, obj, (err, value) => {
        if (err == null) {
          if (config.x509.expires) {
            rclient.expireat(key, parseInt((+new Date) / 1000) + config.x509.expires);
          }
        } else {
          log.error("X509:Save:Error", err);
        }
      });
    } catch (e) {
      log.error("X509:Error Unable to save", e, data, e.stack);
    }
  }

  //{"ts":1465878273.418592,"host":"192.168.2.239"}
  processknownHostsData(data) {
    try {
      let obj = JSON.parse(data);
      if (obj == null) {
        log.error("KnownHosts:Drop", obj);
        return;
      }

      let ip = obj.host;
      if (!ip) {
        log.error("Invalid knownHosts entry:", obj);
        return;
      }

      if (sysManager.isMyIP(ip)) return

      const intfInfo = sysManager.getInterfaceViaIP(ip);
      if (!intfInfo || !intfInfo.uuid) {
        log.warn(`KnownHosts: Unable to find nif uuid, ${ip}`);
        return;
      }

      log.debug("Found a known host from host:", ip, intfInfo.name);

      l2.getMAC(ip, (err, mac) => {

        if (err || !mac) {
          // not found, ignore this host
          log.error("Not able to found mac address for host:", ip, mac);
          return;
        }

        let host = {
          ipv4: ip,
          ipv4Addr: ip,
          mac: mac,
          from: "broKnownHosts"
        };

        sem.emitEvent({
          type: "DeviceUpdate",
          message: `Found a device via bro known hosts ${host.ipv4} ${host.mac}`,
          host: host
        })

      });

    } catch (e) { }
  }

  //{"ts":1465969866.72256,"note":"Scan::Port_Scan","msg":"192.168.2.190 scanned at least 15 unique ports of host 192.168.2.108 in 0m1s","sub":"local","src":
  //"192.168.2.190","dst":"192.168.2.108","peer_descr":"bro","actions":["Notice::ACTION_LOG"],"suppress_for":3600.0,"dropped":false}


  async processNoticeData(data) {
    if(!fc.isFeatureOn("cyber_security")) return;
    try {
      let obj = JSON.parse(data);
      if (obj.note == null) {
        return;
      }

      // TODO: on DHCP mode, notice could be generated on ethx or ethx:0 first
      // and the other one will be suppressed. And we'll lost either device/dest info

      log.debug("Notice:Processing", obj);
      if (config.notice.ignore[obj.note] == null) {
        let lh = null;
        let dh = null;

        // using src & dst by default, or id.orig_h & id.resp_h
        if (obj.src) {
          lh = obj.src;
          dh = obj.dst || (obj['id.orig_h'] == obj.src ? obj['id.resp_h'] : obj['id.orig_h']);
        } else {
          lh = obj['id.orig_h'];
          dh = obj['id.resp_h'];
        }

        lh = lh || "0.0.0.0";
        dh = dh || "0.0.0.0";

        // make sure lh points to local device, a known device whose address is outside the box's
        // subnets counts as local so the alarm is filed under it
        if (lh && !sysManager.isLocalIP(lh) && !await hostTool.getMacEntryByIPRecord(lh)) {
          let tmp = lh;
          lh = dh;
          dh = tmp;
        }

        let message = obj.msg;
        let noticeType = obj.note;
        let timestamp = parseFloat(obj.ts);

        // TODO: create dedicate alarm type for each notice type
        let alarm = new Alarm.BroNoticeAlarm(timestamp, lh, noticeType, message, {
          "p.device.ip": lh,
          "p.dest.ip": dh
        });

        alarm = await broNotice.processNotice(alarm, obj);
        if (!alarm) return;

        // after processNotice, which may file the alarm under another device; lets a network-scoped rule mute it
        const deviceIP = alarm["p.device.ip"];
        const monitorable = await hostManager.getIdentityOrHost(deviceIP).catch(() => null); // the alarm still goes out without it
        const intf = monitorable && monitorable.getNicUUID() || _.get(sysManager.getInterfaceViaIP(deviceIP), 'uuid');
        if (intf) alarm["p.intf.id"] = intf;
        if (!await hostTool.isRecordingOn(monitorable, intf)) return;

        am2.enqueueAlarm(alarm);
      }
    } catch (e) {
      log.error("Notice:Error Unable to save", e, data);
    }
  }

  async processSignatureData(data) {
    const obj = JSON.parse(data);
    const {uid, sig_id, src_addr, src_port, dst_addr, dst_port} = obj;
    if (!uid || !sig_id)
      return;
    this.addConnSignature(uid, sig_id);

    const sigDataObj = {
      localAddr: src_addr,
      remoteAddr: dst_addr,
      localPorts: src_port,
      remotePorts: dst_port,
      sigId: sig_id,
    };


    if (!sysManager.isLocalIP(src_addr)) {
      sigDataObj.localAddr = dst_addr;
      sigDataObj.remoteAddr = src_addr;
      sigDataObj.localPorts = dst_port;
      sigDataObj.remotePorts = src_port;
    }
    log.debug(`Signature ${sig_id} sigDataObj:`, sigDataObj);

    const publicIPs = sysManager.getPublicIPs();
    if (publicIPs && _.isObject(publicIPs)) {
      for (const [_intf, ip] of Object.entries(publicIPs)) {
        if (ip === sigDataObj.remoteAddr) {
          log.debug(`Signature ${sig_id} is detected on public IP ${ip}, skipping signature data processing`);
          return;
        }
      }
    } else {
      log.error("Failed to get public IPs");
      return;
    }

    await categoryUpdater.processSignatureData(sigDataObj);
  }

  async getWanNicStats() {
    const wanIntfs = sysManager.getWanInterfaces();
    const result = {};
    for (const wanIntf of wanIntfs) {
      const name = wanIntf.name;
      const uuid = wanIntf.uuid;
      if (!wanIntf.ip_address || !wanIntf.gateway)
        continue;
      let rxBytes = await fsp.readFile(`/sys/class/net/${name}/statistics/rx_bytes`, 'utf8').then((result) => Number(result.trim())).catch((err) => {
        log.error(`Failed to read rx_bytes of ${name} in /sys/class/net`);
        return null;
      });
      let txBytes = await fsp.readFile(`/sys/class/net/${name}/statistics/tx_bytes`, 'utf8').then((result) => Number(result.trim())).catch((err) => {
        log.error(`Failed to read tx_bytes of ${name} in /sys/class/net`);
        return null;
      });
      if (rxBytes === null || txBytes === null)
        continue;
      const files = await fsp.readdir(`/sys/class/net/${name}`).catch((err) => {
        log.error(`Failed to read directory of ${name} in /sys/class/net`);
        return [];
      });
      for (const file of files) {
        // exclude bytes from upper vlan interfaces
        if (file.startsWith(`upper_${name}.`)) {
          rxBytes -= await fsp.readFile(`/sys/class/net/${name}/${file}/statistics/rx_bytes`, 'utf8').then((result) => Number(result.trim())).catch((err) => 0);
          txBytes -= await fsp.readFile(`/sys/class/net/${name}/${file}/statistics/tx_bytes`, 'utf8').then((result) => Number(result.trim())).catch((err) => 0);
        }
      }
      result[name] = {rxBytes: Math.max(0, rxBytes), txBytes: Math.max(0, txBytes), uuid};
    }
    return result;
  }

  async writeTrafficCache() {
    const toRecord = this.timeSeriesCache
    this.timeSeriesCache = { ts: Date.now() / 1000 }
    this.recordTraffic({}, 'global') // initialize global key, so wan traffic always get recoreded
    const duration = this.timeSeriesCache.ts - toRecord.ts
    const lastTS = Math.floor(toRecord.ts)

    const wanNicStats = await this.getWanNicStats();
    let wanNicRxBytes = 0;
    let wanNicTxBytes = 0;
    const wanTraffic = {};
    // a safe-check to filter abnormal rx/tx bytes spikes that may be caused by hardware bugs
    const threshold = config.threshold;
    const maxBytes = threshold.maxSpeed / 8 * duration;
    for (const iface of Object.keys(wanNicStats)) {
      if (this.wanNicStatsCache && this.wanNicStatsCache[iface]) {
        const uuid = wanNicStats[iface].uuid;
        // 1 mega bytes buffer in case there are multiple VLANs on a physical WAN port and bytes deduction may result in a negative result because statistics on different interfaces are not read at the same time
        let rxBytes = wanNicStats[iface].rxBytes >= this.wanNicStatsCache[iface].rxBytes - 1000000 ? Math.max(0, wanNicStats[iface].rxBytes - this.wanNicStatsCache[iface].rxBytes) : wanNicStats[iface].rxBytes;
        let txBytes = wanNicStats[iface].txBytes >= this.wanNicStatsCache[iface].txBytes - 1000000 ? Math.max(0, wanNicStats[iface].txBytes - this.wanNicStatsCache[iface].txBytes) : wanNicStats[iface].txBytes;
        if (rxBytes >= maxBytes) {
          log.warn('WAN rx exceeded', uuid, rxBytes, '>', threshold.maxSpeed, '/', duration);
          rxBytes = 0;
        }
        if (txBytes >= maxBytes) {
          log.warn('WAN tx exceeded', uuid, txBytes, '>', threshold.maxSpeed, '/', duration);
          txBytes = 0;
        }
        if (uuid) {
          wanTraffic[uuid] = {rxBytes, txBytes};
        }
        wanNicRxBytes += rxBytes;
        wanNicTxBytes += txBytes;
      }
    }
    this.wanNicStatsCache = wanNicStats;

    const isRouterMode = await mode.isRouterModeOn();
    if (isRouterMode) {
      for (const uuid of Object.keys(wanTraffic)) {
        if (wanTraffic[uuid].rxBytes)
          timeSeries.recordHit(`download:wan:${uuid}`, lastTS, wanTraffic[uuid].rxBytes, undefined, WAN_GRANULARITIES)
        if (wanTraffic[uuid].txBytes)
          timeSeries.recordHit(`upload:wan:${uuid}`, lastTS, wanTraffic[uuid].txBytes, undefined, WAN_GRANULARITIES)
      }
    }

    log.silly('toRecord', toRecord)
    for (const key in toRecord) {
      const subKey = key == 'global' ? '' : ':' + (key.endsWith('global') ? key.slice(0, -7) : key)
      const download = isRouterMode && key == 'global' ? wanNicRxBytes : toRecord[key].download;
      const upload = isRouterMode && key == 'global' ? wanNicTxBytes : toRecord[key].upload;
      download && timeSeries.recordHit('download' + subKey, lastTS, download)
      upload && timeSeries.recordHit('upload' + subKey, lastTS, upload)
      toRecord[key].intra && timeSeries.recordHit('intra' + subKey, lastTS, toRecord[key].intra, undefined, STATS_GRANULARITIES)
      toRecord[key].conn && timeSeries.recordHit('conn' + subKey, lastTS, toRecord[key].conn, undefined, STATS_GRANULARITIES)
      toRecord[key].dns && timeSeries.recordHit('dns' + subKey, lastTS, toRecord[key].dns, undefined, STATS_GRANULARITIES)
    }

    timeSeries.exec()
  }

  recordLocalTraffic({ mac, upload, download, intf, dIntf, tags, dstTags }) {
    const tuple = { upload, download };
    const tupleIntra = { intra: (upload || 0) + (download || 0) };

    this.recordTraffic(tupleIntra, 'lo:global')
    this.recordTraffic(tuple, 'lo:' + mac)

    if (intf) {
      if (intf === dIntf)
        this.recordTraffic(tupleIntra, 'lo:intf:' + intf)
      else
        this.recordTraffic(tuple, 'lo:intf:' + intf)
    }

    for (const key in tags) {
      for (const tag of tags[key]) {
        if (dstTags && dstTags[key] && dstTags[key].includes(tag))
          this.recordTraffic(tupleIntra, 'lo:tag:' + tag)
        else
          this.recordTraffic(tuple, 'lo:tag:' + tag)
      }
    }
  }

  recordTraffic(tuple, key) {
    if (!this.timeSeriesCache[key]) {
      this.timeSeriesCache[key] = { upload: 0, download: 0, intra: 0, conn: 0, dns: 0 }
    }
    for (const measure in tuple)
      this.timeSeriesCache[key][measure] += tuple[measure]
  }

  recordOutPort(mac, tmpspec) {
    log.debug("recordOutPort: ", tmpspec);
    const key = mac + ":" + tmpspec.dp;
    let ats = tmpspec.ts;  //last alarm time
    let oldData = null;
    let oldIndex = this.outportarray.findIndex((dataspec) => dataspec && dataspec.key == key);
    if (oldIndex > -1) {
      oldData = this.outportarray.splice(oldIndex, 1)[0];
      ats = oldData.ats;
    }
    let newData = {key: key, ts: tmpspec.ts, ats: ats};
    const expireInterval = 15 * 60; // 15 minute;
    if (oldData == null || (oldData != null && oldData.ats < newData.ts - expireInterval)) {
      newData.ats = newData.ts;  //set
      sem.sendEventToFireMain({
        type: "NewOutPortConn",
        flow: tmpspec,
        suppressEventLogging: true
      });
    }
    //put the latest port flow at the end
    this.outportarray.push(newData);
    let maxsize = 9000; //limit size to optimize memory and prevent extremes
    if (this.outportarray.length > maxsize) {
      this.outportarray.shift();
    }
  }
}

module.exports = new BroDetect()
