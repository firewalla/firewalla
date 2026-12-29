/*    Copyright 2021-2024 Firewalla Inc.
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

const log = require('../net2/logger.js')(__filename)

const Sensor = require('./Sensor.js').Sensor
const extensionManager = require('./ExtensionManager.js')
const f = require('../net2/Firewalla.js')
const fireRouter = require('../net2/FireRouter.js')
const delay = require('../util/util.js').delay;
const flowTool = require('../net2/FlowTool');
const sysManager = require('../net2/SysManager.js');
const platform = require('../platform/PlatformLoader.js').getPlatform()
const HostManager = require('../net2/HostManager.js')
const hostManager = new HostManager()
const identityManager = require('../net2/IdentityManager');
const sem = require('./SensorEventManager.js').getInstance();
const Mode = require('../net2/Mode.js');
const sclient = require('../util/redis_manager.js').getSubscriptionClient()
const fwapc = require('../net2/fwapc.js');
const VPNClient = require('../extension/vpnclient/VPNClient.js')

const fsp = require('fs').promises;
const { exec, execFile } = require('child-process-promise');
const { spawn, ChildProcess } = require('child_process')
const { createInterface, Interface } = require('readline')
const _ = require('lodash')
const { Address6 } = require('ip-address')

const unitConvention = { KB: 1024, MB: 1024*1024, GB: 1024*1024*1024, TB: 1024*1024*1024*1024 };

const liveMetrics = require('../extension/metrics/liveMetrics');

class LiveStatsPlugin extends Sensor {
  registerStreaming(data) {
    const { streaming, target, type, queries } = data;
    const id = streaming.id
    if (! (id in this.streamingCache)) {
      this.streamingCache[id] = { target, type, queries }
    }
    this.streamingCache[id].ts = Date.now() / 1000
    return this.streamingCache[id]
  }

  resetThroughputCache(cache) {
    if (!cache) return
    if (cache.iftop) {
      cache.iftop.stdout && cache.iftop.stdout.unpipe()
      // iftop is invoked as root, cannot be terminated with kill()
      execFile("sudo", ["pkill", "-P", String(cache.iftop.pid)]).catch(() => {})
      delete cache.iftop
    }
    if (cache.rl) {
      cache.rl.close()
      delete cache.rl
    }
    if (cache.timeout)
      clearTimeout(cache.timeout)
  }

  resetLatencyCache(cache) {
    if (!cache) return
    if (cache.ping) {
      cache.ping.proc && cache.ping.proc.stdout && cache.ping.proc.stdout.unpipe()
      execFile("kill", [String(cache.ping.proc.pid)]).catch((err) => {})
      if (cache.ping.rl) {
        cache.ping.rl.close();
      }
      delete cache.ping
    }
  }

  cleanupStreaming() {
    for (const id in this.streamingCache) {
      const cache = this.streamingCache[id];

      if (cache.ts < Math.floor(new Date() / 1000) - (this.config.cacheTimeout || 30)) {
        log.verbose('Cleaning cache for', cache.target || id)
        this.resetThroughputCache(cache)
        this.resetLatencyCache(cache)
        if (cache.interval) clearInterval(cache.interval)
        delete this.streamingCache[id]
      }
    }
  }

  lastFlowTS(flows) { // flows must be in asc order
    if (flows.length == 0) {
      return 0;
    }
    return flows[flows.length-1].ts;
  }

  async apiRun() {
    this.activeConnCount = await this.getActiveConnections();
    this.streamingCache = Object.create(null);

    sem.on('LiveStatsPlugin', message => {
      try {
        if (!message.id)
          log.verbose(Object.keys(this.streamingCache))
        else {
          const logObject = this.streamingCache[message.id]
          for (const key in logObject || {}) {
            if (logObject[key] instanceof ChildProcess)
              logObject[key] = _.pick(logObject[key], ['pid', 'spawnargs'])
            if (logObject[key] instanceof Interface)
              logObject[key] = 'readline.Interface { ... }'
          }
          log.verbose(message.id, logObject)
        }
      } catch(err) {
        log.error('Error logging', message, err)
      }
    })

    setInterval(() => {
      this.cleanupStreaming()
    }, (this.config.cleanInterval || 30) * 1000);

    this.timer = setInterval(async () => {
      try {
        this.activeConnCount = await this.getActiveConnections();
      } catch(err) {
        log.error('Failed to get active connection count', err)
      }
    }, 300 * 1000); // every 5 mins;

    extensionManager.onGet("liveMetrics",async(_msg,data)=>{
      return liveMetrics.collectMetrics();
    })

    extensionManager.onGet("liveStats", async (_msg, data) => {
      const cache = this.registerStreaming(data);
      const { type, target, queries } = data
      const response = {}

      if (queries && queries.latency) {
        // only support device ping latency
        if (type === "host") {
          const latency = await this.getDeviceLatency(target);
          response.latency = latency ? [ latency ] : [];
        }
      }

      if (queries && queries.staInfo) {
        // only support device sta information
        if (type === "host") {
          const staStatus = await fwapc.getAllSTAStatus(true);
          if (staStatus && staStatus[target])
            response.staInfo = [Object.assign({ target }, staStatus[target])];
          else
            response.staInfo = [];
        }
      }

      if (queries && queries.flows) {
        let lastTS = cache.flowTs;

        const now = Math.floor(new Date() / 1000);
        const flows = [];

        if(!lastTS) {
          const prevFlows = await this.getFlows(type, target, undefined, queries.flows)
          while (prevFlows.length) flows.push(prevFlows.shift())
          lastTS = this.lastFlowTS(flows) && now;
        } else {
          if (lastTS < now - 60) {
            lastTS = now - 60; // self protection, ignore very old ts
          }
        }

        const newFlows = await this.getFlows(type, target, lastTS, queries.flows);
        while (newFlows.length) flows.push(newFlows.shift())

        const newFlowTS = this.lastFlowTS(flows) || lastTS;
        cache.flowTs = newFlowTS;
        response.flows = flows
      }

      if (queries && queries.throughput) {
        switch (type) {
          case 'host': {
            let result;
            const assetType = await this.getAssetType(target);
            if (assetType === 'switch') {
              const switchMap = await fwapc.getSwitchStatus();
              if (this.isSwitchStatusOnline(switchMap && switchMap[target])) {
                result = await this.getSwitchThroughput(target, cache);
              } else {
                delete cache.switchMetricsPrev;
                result = { target, type: 'switch', tx: 0, rx: 0, ports: [], lagPorts: [] };
              }
            } else if (assetType === 'ap') {
              const apMap = await fwapc.getAssetsStatus();
              if (this.isAPStatusOnline(apMap && apMap[target])) {
                result = await this.getAPThroughput(target);
              } else {
                result = { target, type: 'ap', tx: 0, rx: 0 };
              }
            } else {
              result = await this.getDeviceThroughput(target);
            }
            response.throughput = result ? [ result ] : []
            break;
          }
          case 'vpnClient': {
            const vpnClient = VPNClient.getInstance(target)
            if (!vpnClient) {
              throw new Error(`Invalid VPN client ${target}`)
            }
            const name = vpnClient.getInterfaceName()
            response.throughput = [ Object.assign( {name, target, type}, await this.getIntfThroughput(vpnClient.name) ) ]
            break
          }
          case 'intf': {
            const intf = sysManager.getInterfaceViaUUID(target)
            if (!intf) {
              throw new Error(`Invalid Interface ${target}`)
            }
            const name = intf.name
            response.throughput = [ Object.assign( {name, target, type}, await this.getIntfThroughput(name, true) ) ]
            break
          }
          case 'system': {
            const interfaces = _.union(platform.getAllNicNames(), fireRouter.getLogicIntfNames())
            _.remove(interfaces, name => name.endsWith(':0') || !sysManager.getInterface(name))
            response.throughput = interfaces
            .map(name => ({ name, target: sysManager.getInterface(name).uuid, type: 'intf' }))

            if (queries.throughput.vpnClient) {
              const policy = await hostManager.getPolicyAsync('vpnClient') || {}
              const vpnClients = await Promise.all(
                // policy:system should have all enabled VPN clients
                HostManager.vpnClientsOf(policy)
                  .map( vc => vc.state && hostManager.getVPNClientInstance(vc).catch(err => log.debug(err.message)) )
              )
              response.throughput.push(... vpnClients
                .filter(Boolean)
                .map(c => ({name: c.getInterfaceName(), target: c.profileId, type: 'vpnClient'}) )
              )
            }

            for (const intf of response.throughput) {
              Object.assign(intf, await this.getIntfThroughput(intf.name, intf.type === 'intf'))
            }

            if (queries.throughput.devices) {
              for (const intf of sysManager.getMonitoringInterfaces()) {
                // exclude primary network in DHCP mode, this is mainly for old models that have different subnets
                // for primary and overlay
                // bridge mode is only supported with FireRouter so don't worry about it
                if (!platform.isFireRouterManaged() && await Mode.isDHCPModeOn() && intf.type == 'wan') continue

                const devices = _.get(await this.getIntfDeviceThroughput(intf.uuid), 'devices', {})
                const result = response.throughput.find(i => intf.uuid == i.target)
                if (result)
                  Object.assign(result, { devices })
                else
                  response.throughput.push({ name: intf.name, target: intf.uuid, devices })
              }
            }

            response.ports = await this.getPortsThroughput()
            response.bands = await this.getBandsThroughput()
            break;
          }
          case 'phyIntf': {
            if (!await this.validIntfName(target)) {
              throw new Error(`Invalid interface ${target}`)
            }
            response.throughput = [ Object.assign( {name: target, target, type}, await this.getIntfThroughput(target) ) ]
            break
          }
          case 'wlanIntfs': {
            response.throughput = await this.getWlanThroughput()
            break
          }
        }
      }

      // backward compatibility, only returns intf stats
      if (!queries) {
        const intfs = fireRouter.getLogicIntfNames();
        const intfStats = [];
        const promises = intfs.map( async (intf) => {
          const rate = await this.getIntfThroughput(intf, true);
          intfStats.push(rate);
        });
        promises.push(delay(1000)); // at least wait for 1 sec
        await Promise.all(promises);
        return { flows: [], intfStats, activeConn: 0 }
      }

      // only supports global activeConn now
      if (queries && queries.activeConn && type == 'system') {
        response.activeConn = this.activeConnCount
      }

      log.silly('Response:', response)
      return response
    });

    sclient.subscribe("Mode:Change");
    sclient.on("message", async (channel, message) => {
      // monitoring mode switching to spoof, reset cache and start iftop with extra filter
      if (channel === "Mode:Change") {
        log.info(`Setting mode to ${message}, restarting iftop ...`)
        for (const id in this.streamingCache) {
          const cache = this.streamingCache[id]
          if (cache.iftop) {
            log.info('Resetting cache for', id)
            this.resetThroughputCache(cache)
          }
        }
      }
    })

    await hostManager.getHostsAsync();
  }

  async getDeviceLatency(target) {
    const host = hostManager.getHostFastByMAC(target) || identityManager.getIdentityByGUID(target);
    if (!host) {
      throw new Error(`Invalid host ${target}`);
    }
    const ip = host.constructor.name === "Host" ? host.o.ipv4Addr : host.getIPs()[0];
    if (!ip) {
      log.error(`Host ${target} does not have an IP address`);
      return {target, latency: -1};
    }
    let cache = this.streamingCache[target] || {};
    if (!cache.ping) {
      try {
        this.resetLatencyCache(cache);
        cache.ping = {};
        this.streamingCache[target] = cache;
        const pingArgs = ['-W', '1', '-O', ip];
        const ping = spawn('ping', pingArgs);
        ping.on('error', (err) => {
          log.error(`ping error for ${target}`, err.message);
        });
        const rl = createInterface(ping.stdout);
        rl.on('line', (line) => {
          if (line.startsWith("no answer yet")) {
            cache.ping.latency = -1;
          } else {
            const timeStr = line.split(' ').find(seg => seg.startsWith("time="));
            if (timeStr) {
              const latency = timeStr.split('=')[1];
              if (isNaN(latency))
                cache.ping.latency = -1;
              else
                cache.ping.latency = Number(latency);
            }
          }
        });
        rl.on('error', (err) => {
          log.error(`error parsing ping output for ${target}`, err.message)
        });
        cache.ping = {proc: ping, rl}
      } catch (err) {
        log.error(`Failed to get device latency of ${target}`, err.message);
      }
    }
    cache.ts = Date.now() / 1000
    return { target: target, latency: cache.ping.latency};
  }

  async getDeviceThroughput(target) {
    const host = hostManager.getHostFastByMAC(target) || identityManager.getIdentityByGUID(target);
    if (!host) {
      throw new Error(`Invalid host ${target}`)
    }

    const cache = _.get(await this.getIntfDeviceThroughput(host.getNicUUID()), ['devices', host.getGUID()], {tx: 0, rx: 0})

    // due to legacy reasons, traffic direction of individual device/identity is flipped on App,
    // reverse it here to get it correctly shown on App
    return {target, tx: cache.rx, rx: cache.tx}
  }

  /**
   * Matches switch_base SwitchStatus::is_online (status ts is Unix seconds).
   */
  isSwitchStatusOnline(st) {
    if (!st || st.ts == null)
      return false;
    const nowSec = Math.floor(Date.now() / 1000);
    return nowSec - Number(st.ts) < 60;
  }

  // heartbeat ts in 60s
  isAPStatusOnline(ap) {
    if (!ap || ap.ts == null)
      return false;
    const nowSec = Math.floor(Date.now() / 1000);
    return nowSec - Number(ap.ts) < 60;
  }

  /**
   * Classify a MAC from the local apc.assets config, so an ordinary client never pays for
   * a fwapc status round trip. Returns 'switch', 'ap' or null.
   */
  async getAssetType(mac) {
    if (!mac)
      return null;
    const assets = _.get(await fireRouter.getConfig(false, false), ['apc', 'assets']);
    if (!_.isObject(assets))
      return null;
    const asset = assets[mac];
    if (!asset)
      return null;
    const model = String(asset.model || '').toLowerCase();
    return model === 'switch' || model.startsWith('fwsw-') ? 'switch' : 'ap';
  }

  async getAPThroughput(target) {
    const info = await fwapc.getAssetLiveStats(target);
    const { ports = [], bands = [] } = this.formatAPThroughput(info) || {};
    const rate = (v) => { const n = Number(v); return Number.isFinite(n) ? n : 0; };
    const aggTx = ports.reduce((s, p) => s + rate(p.txRate), 0) + bands.reduce((s, p) => s + rate(p.txRate), 0);
    const aggRx = ports.reduce((s, p) => s + rate(p.rxRate), 0) + bands.reduce((s, p) => s + rate(p.rxRate), 0);
    return { target, type: 'ap', tx: aggTx, rx: aggRx, ports, bands };
  }

  formatAPThroughput(info) {
    const ports = [];
    const bands = [];
    const portMap = info && info.ports && typeof info.ports === 'object' ? info.ports : null;
    if (!portMap)
      return { ports, bands };

    for (const p of Object.values(portMap)) {
      if (!p || typeof p !== 'object')
        continue;
      if (p.type === 'wifi') {
        // by default, uplink is on 6g bands, not override original 6g uplink
        if (info.uplink && p.band === '6g' && !p.uplink) {
          p.uplink = info.uplink;
        }
        bands.push(p);
      } else if (p.type === 'ether') {
        ports.push(p);
      }
    }
    return { ports, bands };
  }

  /**
   * Totals plus per-port / per-LAG byte maps from a switch metrics NDJSON sample.
   * @param {object|null|undefined} sample - parsed SwitchMetricsEvent
   * @returns {{ tx: number, rx: number, ts: number, ports: Record<string, {tx: number, rx: number}>, lags: Record<string, {tx: number, rx: number}> }}
   */
  aggregateSwitchMetricBytes(sample) {
    if (!sample || typeof sample !== 'object') {
      return { tx: 0, rx: 0, ts: Date.now(), ports: {}, lags: {} };
    }
    const portRows = sample.port_statistics || sample.portStatistics || [];
    const lagRows = sample.lag_statistics || sample.lagStatistics || [];
    const ports = {};
    const lags = {};
    let tx = 0;
    let rx = 0;
    for (const p of portRows) {
      const id = p && p.port != null ? String(p.port) : '';
      if (!id)
        continue;
      const ptx = p.txBytes != null ? Number(p.txBytes) : 0;
      const prx = p.rxBytes != null ? Number(p.rxBytes) : 0;
      ports[id] = Object.assign({}, p, { tx: ptx, rx: prx });
      tx += ptx;
      rx += prx;
    }
    for (const p of lagRows) {
      const id = p && p.port != null ? String(p.port) : '';
      if (!id)
        continue;
      const ptx = p.txBytes != null ? Number(p.txBytes) : 0;
      const prx = p.rxBytes != null ? Number(p.rxBytes) : 0;
      lags[id] = Object.assign({}, p, { tx: ptx, rx: prx });
    }
    let ts = sample.ts != null ? Number(sample.ts) : NaN;
    if (!Number.isFinite(ts) || ts <= 0) {
      ts = Date.now();
    }
    return { tx, rx, ts, ports, lags };
  }

  /**
   * Bytes/s per id from byte counter maps at two timestamps (same units as getIntfThroughput; no backward jump).
   */
  _switchThroughputRatesFromMaps(prevMap, currMap, dtSec) {
    const rows = [];
    if (!currMap || dtSec <= 0)
      return rows;
    for (const id of Object.keys(currMap)) {
      const c = currMap[id];
      const p = prevMap && prevMap[id];
      let tx = 0;
      let rx = 0;
      if (p) {
        if (c.tx >= p.tx)
          tx = Math.round((c.tx - p.tx) / dtSec);
        if (c.rx >= p.rx)
          rx = Math.round((c.rx - p.rx) / dtSec);
      }
      rows.push(Object.assign({}, c, { port: id, tx, rx }));
    }
    rows.sort((a, b) => a.port.localeCompare(b.port, undefined, { numeric: true, sensitivity: 'base' }));
    return rows;
  }

  /**
   * Bytes/s from switch byte counters via fwapc metrics stream (same units as intf/device throughput).
   * @param {string} target - switch asset uid
   * @param {object} streamCache - this.streamingCache[streamingId] from liveStats
   */
  async getSwitchThroughput(target, streamCache) {
    const emptySwitchThroughput = () => ({
      target,
      type: 'switch',
      tx: 0,
      rx: 0,
      ports: [],
      lagPorts: [],
    });
    let metrics;
    try {
      metrics = await fwapc.getSwitchMetricsLast(target);
    } catch (err) {
      log.error('getSwitchMetricsLast failed', target, err.message);
      return emptySwitchThroughput();
    }
    if (!metrics || !metrics.sample) {
      return emptySwitchThroughput();
    }
    const agg = this.aggregateSwitchMetricBytes(metrics && metrics.sample);
    const prev = streamCache.switchMetricsPrev;

    let tx = 0;
    let rx = 0;
    let ports = [];
    let lagPorts = [];
    if (prev && agg.ts > prev.ts) {
      const dtSec = (agg.ts - prev.ts) / 1000;
      if (dtSec > 0) {
        if (agg.tx >= prev.tx)
          tx = Math.round((agg.tx - prev.tx) / dtSec);
        if (agg.rx >= prev.rx)
          rx = Math.round((agg.rx - prev.rx) / dtSec);
        ports = this._switchThroughputRatesFromMaps(prev.ports, agg.ports, dtSec);
        lagPorts = this._switchThroughputRatesFromMaps(prev.lags, agg.lags, dtSec);
      }
    }

    streamCache.switchMetricsPrev = {
      tx: agg.tx,
      rx: agg.rx,
      ts: agg.ts,
      ports: agg.ports,
      lags: agg.lags,
    };
    return { target, type: 'switch', tx, rx, ports, lagPorts };
  }

  getPcapNet(intf, family) {
    let subnet = family == 4 ? intf.subnetAddress4 : (intf.subnetAddress6 && intf.subnetAddress6[0])
    if (!subnet) return null

    // TODO: only 1 subnet is supported now, assume v6 addresses are in the same subnet
    if (family == 6 && intf.subnetAddress6.length > 1) {
      log.verbose(`${intf.name} has more than 1 v6 subnet`, intf.subnetAddress6.map(s => s.address))
      if (subnet.subnetMask == 128) { // static IP, trying to find one with dynamic range
        subnet = intf.subnetAddress6.find(n => n.subnetMask < 128) || subnet
      }
    }
    // v6, if only /128 address is found, set it to /64
    if (subnet.subnetMask == 128) {
      log.warn(`${intf.name} have only static v6 IP, using /64 for traffic capture`)
      subnet = new Address6(subnet.addressMinusSuffix + '/64')
    }
    // pcap filter `net` requires using the starting address
    const pcapNet = subnet.startAddress().address + subnet.subnet

    log.debug(`pcapNet for ${intf.name} is ${pcapNet}`)

    return pcapNet
  }

  async getIntfDeviceThroughput(intfUUID) {
    let cache = this.streamingCache[intfUUID] || {}
    if (!cache.iftop || !cache.rl) try {
      const intf = sysManager.getInterfaceViaUUID(intfUUID)
      if (!intf) {
        throw new Error(`Invalid interface ${intfUUID}`)
      }

      log.verbose('(Re)Creating interface device throughput cache ...', intfUUID, intf.name)
      this.resetThroughputCache(cache)
      cache = this.streamingCache[intfUUID] = {}

      const iftopCmd = [
        'stdbuf', '-o0', '-e0',
        platform.getIftopPath(), '-c', platform.getPlatformFilesPath() + '/iftop.conf'
      ]

      iftopCmd.push('-i', intf.name, '-t')
      const pcapFilter = []
      const pcapSubnets = []

      for (const v of [4,6]) {
        const IPs = intf[`ip${v}_addresses`]
        log.debug(`v${v} for`, intf.name, 'IPs', IPs)
        if (IPs && IPs.length) {
          pcapFilter.push(... IPs.map(ip => `not host ${ip}`))
        }

        const pcapNet = this.getPcapNet(intf, v)
        if (!pcapNet) continue

        // use -F/-G to get traffic direction, but only one subnet each family is allowed
        // https://code.blinkace.com/pdw/iftop/-/blob/master/iftop.c#L285-351
        iftopCmd.push(v == 4 ? '-F' : '-G', pcapNet)

        pcapSubnets.push(pcapNet)
        pcapFilter.push(`not src and dst net ${pcapNet}`)

        const pcapNetsLan = []
        for (const lan of sysManager.getInterfaces().filter(i => i.uuid != intfUUID)) {
          const pcapNetLan = this.getPcapNet(lan, v)
          if (!pcapNetLan) continue
          pcapNetsLan.push(pcapNetLan)
        }
        if (pcapNetsLan.length)
          pcapFilter.push(`not (net ${pcapNet} and (net ${pcapNetsLan.join(' or ')}))`)
      }

      if (await Mode.isSpoofModeOn()) {
        // filter traffic between Firewalla and router: IP in monitoring subnet but with Firewalla's MAC
        pcapFilter.push(... ['src', 'dst'].map(dir =>
          `not (ether ${dir} ${intf.mac_address} and (${dir} net ${pcapSubnets.join(' or ')}))`
        ))
      }

      // exclude multicast traffic
      pcapFilter.push("(not net 224.0.0.0/4)");
      // only include L4 protocols and exclude TCP packets with SYN/FIN/RST flags
      pcapFilter.push("(udp or icmp or (tcp[13] & 0x7 == 0) or (ip6[6] == 6 && ip6[53] & 0x7 == 0))")

      iftopCmd.push('-f', pcapFilter.join(' and '))

      // sudo has to be the first command otherwise stdbuf won't work for privileged command
      const iftop = spawn('sudo', iftopCmd);
      log.verbose(iftop.spawnargs)
      iftop.on('error', err => {
        log.error(`iftop error for ${intf.name}`, err.toString());
      });
      iftop.stderr.on('data', data => {
        const str = data.toString()
        if (str.toLowerCase().includes('err')) log.error(str)
      })

      const rl = createInterface(iftop.stdout);
      rl.on('line', line => {
        // only parse line with direction indicator or end of session mark
        if (!line.includes('=')) return

        //   1 192.168.89.144                           =>       326B       757B     2.13KB      223KB
        //      *                                       <=       336B     1.08KB     2.48KB      225KB
        //============================================================================================
        const segments = line.trim().split(/[ \t]+/)
        if (segments.length < 4) {
          // end of a single session, reset aggregate flag of all devices
          for (const device in cache.devices) {
            if (cache.devices[device].add)
              cache.devices[device].add = false
            else
              delete cache.devices[device]
          }
          log.debug(cache.devices)

          if (cache.timeout) clearTimeout(cache.timeout)
          // if no traffic is captured, iftop doesn't print anything, thus leave no chance for code to be run
          // with readline, set a timer here to clear what's left in the cache
          cache.timeout = setTimeout(() => {
            delete cache.devices
          }, 10 * 1000)
          return
        }
        // log.debug(line)

        let ip, numSlot, tx
        if (segments[0] != '*') {
          tx = true
          cache.lastLineIP = ip = segments[1]
          numSlot = 3
        } else {
          tx = false
          ip = cache.lastLineIP
          numSlot = 2
        }

        const parseUnits = segments[numSlot].match(/([\d.]+)(\w+)/)
        if (!parseUnits || parseUnits.length < 3) {
          log.error('Error parsing:', line)
          return
        }
        let throughput = Number(parseUnits[1]) // 26.6
        if (parseUnits[2] in unitConvention) // KB, MB, GB
          throughput = throughput * unitConvention[parseUnits[2]]

        const host = hostManager.getHostFast(ip) || hostManager.getHostFast6(ip) || identityManager.getIdentityByIP(ip);
        if (!host) return

        const guid = host.getGUID()
        const add = _.get(cache, ['devices', guid, 'add'], false)
        // log.debug('device', guid, add, cache.devices && cache.devices[guid])
        if (!add) {
          _.set(cache, ['devices', guid, tx ? 'tx' : 'rx'], throughput)
          // set the aggregate flag only when both direction is done
          if (!tx) cache.devices[guid].add = true
        } else {
          // this has been set before, no need to use _.set()
          cache.devices[guid][tx ? 'tx' : 'rx'] += throughput
        }
      });
      rl.on('error', err => {
        log.error(`error parsing throughput output for ${intf.name}`, err.toString());
      });

      cache.iftop = iftop
      cache.rl = rl
    } catch(err) {
      log.error('Failed to get device throughput for', intfUUID, err)
    }

    cache.ts = Date.now() / 1000
    return { intf: intfUUID, devices: _.mapValues(cache.devices, d => { return { tx: d.tx, rx: d.rx } } ) }
  }

  async getIntfThroughput(intf, logical = false) {
    let intfCache = this.streamingCache[intf]
    const interval = 2 // get nic stats every 2 sec to align with iftop
    if (!intfCache) {
      intfCache = this.streamingCache[intf] = {}
      intfCache.prev = await this.getIntfStats(intf)
      intfCache.interval = setInterval(async () => {
        if (intfCache.sampling) return
        intfCache.sampling = true
        try {
          const current = await this.getIntfStats(intf)
          const rates = this.intfRates(intfCache.prev, current)
          Object.assign(intfCache, rates, { name: intf, prev: current })
        } catch (err) {
          log.error('failed to fetch stats for', intf, err.message)
        } finally {
          intfCache.sampling = false
        }
      }, interval * 1000)
    }
    intfCache.ts = Math.floor(Date.now() / 1000)

    // A physical port and its logical WAN can be requested in either order.
    const rate = logical && intfCache.logical || intfCache
    return { name: intf, rx: rate.rx || 0, tx: rate.tx || 0 }
  }

  // Only direct 802.1Q children. Bridges, bond members and nested VLANs
  // must not be subtracted again. A VLAN need not be named parent.vid.
  async getVlanChildren(intf, fs = fsp) {
    try {
      const base = `/sys/class/net/${intf}`
      const uppers = (await fs.readdir(base)).filter(file => file.startsWith('upper_'))
      const children = await Promise.all(uppers.map(async file => {
        const event = await fs.readFile(`${base}/${file}/uevent`, 'utf8')
        return /^DEVTYPE=vlan$/m.test(event) ? file.slice('upper_'.length) : null
      }))
      return children.filter(Boolean).sort()
    } catch (err) {
      log.debug('Failed to read VLAN list', err.message)
      return null
    }
  }

  async getIntfStats(intf) {
    const wan = (fireRouter.getWanIntfNames() || []).includes(intf)
    const children = wan ? await this.getVlanChildren(intf) : []
    const names = [intf, ...(children || [])]
    const timestamp = Number(process.hrtime.bigint()) / 1e9
    const counters = await Promise.all(names.map(async name => {
      const read = async file => {
        const value = await fsp.readFile(`/sys/class/net/${name}/${file}`, 'utf8').catch(() => '')
        return /^\d+$/.test(value.trim()) ? Number(value) : null
      }
      const [rx, tx, index] = await Promise.all([
        read('statistics/rx_bytes'), read('statistics/tx_bytes'),
        names.length > 1 ? read('ifindex') : 0
      ])
      return { name, rx, tx, index }
    }))
    return { counters, timestamp, complete: children !== null }
  }

  intfRates(previous, current) {
    const interval = current.timestamp - previous.timestamp
    if (interval <= 0) return { rx: 0, tx: 0, logical: { rx: 0, tx: 0 } }
    const before = previous.counters
    const after = current.counters
    const delta = (i, key) => {
      const a = before[i][key], b = after[i][key]
      return a === null || b === null || b < a ? null : b - a
    }
    const same = previous.complete && current.complete && before.length === after.length &&
      after.every((c, i) => c.name === before[i].name && c.index !== null && c.index === before[i].index)
    const rates = { logical: {} }
    for (const key of ['rx', 'tx']) {
      const raw = delta(0, key)
      rates[key] = raw === null ? 0 : raw / interval
      // Subtract same-direction deltas, not absolute counters with unrelated
      // lifetimes. Skip a direction for one interval after a reset or change.
      let bytes = same ? raw : null
      for (let i = 1; bytes !== null && i < after.length; i++) {
        const tagged = delta(i, key)
        bytes = tagged === null ? null : bytes - tagged
      }
      rates.logical[key] = bytes === null ? 0 : Math.max(0, bytes) / interval
    }
    return rates
  }

  async getPortsThroughput() {
    const nicStates = await platform.getNicStates()
    const wanNames = fireRouter.getWanIntfNames() || []
    const ports = []
    for (const name of platform.getEthernetNicNames()) {
      const nic = nicStates[name]
      if (!nic)
        continue
      // wanIntfNames comes from raw router config, sysinfo type is rewritten to lan in DHCP mode
      const uplink = wanNames.includes(name)
      const { tx, rx } = await this.getIntfThroughput(name)
      ports.push({
        name,
        target: name,
        type: 'phyIntf',
        role: uplink ? 'wan' : 'lan',
        uplink,
        speed: Number(nic.speed) || -1,
        carrier: Number(nic.carrier) || 0,
        duplex: nic.duplex || 'unknown',
        tx,
        rx,
      })
    }
    return ports
  }

  async getBandsThroughput() {
    const intfs = await this.getWlanIntfs()
    const bandMap = {}
    for (const intf of intfs) {
      const { ssid, band } = await this.getWlanIdentity(intf)
      if (!band)
        continue
      const { tx, rx } = await this.getIntfThroughput(intf.name)
      if (!bandMap[band]) {
        bandMap[band] = {
          band,
          type: 'wlanBand',
          tx: 0,
          rx: 0,
          uplink: { intfs: [], tx: 0, rx: 0 },
          downlink: { intfs: [], tx: 0, rx: 0 },
        }
      }
      const entry = bandMap[band]
      entry.tx += tx
      entry.rx += rx
      const wlanIntf = { name: intf.name, ssid, tx, rx }
      if (intf.role === 'wan')
        wlanIntf.rssi = await this.getWlanRssi(intf)

      const link = intf.role === 'wan' ? entry.uplink : entry.downlink
      link.intfs.push(wlanIntf)
      link.tx += tx
      link.rx += rx
    }
    const bands = Object.values(bandMap)
    bands.sort((a, b) => (a.band || '').localeCompare(b.band || ''))
    return bands
  }

  async getWlanThroughput() {
    const intfs = await this.getWlanIntfs() // include wan and lan
    const result = []
    for (const intf of intfs) {
      const { ssid, band } = await this.getWlanIdentity(intf)
      const { tx, rx } = await this.getIntfThroughput(intf.name)
      result.push({ name: intf.name, target: intf.name, type: 'wlanIntf', role: intf.role, ssid, band, tx, rx })
    }
    return result
  }

  // eg:
  // [
  //   { name: 'wlan24g_85db07', role: 'ap' },
  //   { name: 'wlan5g_85db07', role: 'ap' },
  //   { name: 'wlan0', role: 'wan' }
  // ]
  async getWlanIntfs() {
    const apDir = `${f.getFireRouterRuntimeInfoFolder()}/hostapd`
    const wanNames = fireRouter.getWanIntfNames() || []
    const intfs = []

    for (const path of await this.listCtrlSockets()) {
      const name = path.substring(path.lastIndexOf('/') + 1)
      const role = path.startsWith(`${apDir}/`) ? 'ap' : 'wan'
      if (role == 'wan' && !wanNames.includes(name))
        continue
      if (await this.validIntfName(name))
        intfs.push({ name, role })
    }
    return intfs
  }

  async listCtrlSockets() {
    const runDir = f.getFireRouterRuntimeInfoFolder()
    const dirs = `${runDir}/hostapd ${runDir}/wpa_supplicant` // one dir per station intf, hence maxdepth 2
    const { stdout } = await exec(`sudo find ${dirs} -maxdepth 2 -type s -printf "%p\\n" 2>/dev/null || true`)
      .catch(err => { log.error('Failed to list wlan ctrl sockets', err.message); return { stdout: '' } })
    return stdout.split('\n').map(path => path.trim()).filter(Boolean)
  }

  async getWlanIdentity(intf) {
    if (!this.wlanIdentityCache)
      this.wlanIdentityCache = {}
    const cached = this.wlanIdentityCache[intf.name]
    const now = Date.now()
    if (cached && now - cached.ts < 30000)
      return cached

    const wpaCli = await this.getWpaCli()
    if (!wpaCli)
      return { ssid: null, band: null }

    const ctrlDir = this.getWpaCtrlDir(intf)
    const identity = await execFile("sudo", [wpaCli, "-p", ctrlDir, "-i", intf.name, "status"])
      .then(result => this.parseWpaStatus(result.stdout, intf.name))
      .catch(err => {
        log.error('Failed to get wpa status of', intf.name, err.message)
        return { ssid: null, band: null }
      })

    identity.ts = now
    this.wlanIdentityCache[intf.name] = identity
    return identity
  }

  async getWpaCli() {
    if (this.wpaCli === undefined)
      this.wpaCli = await platform.getWpaCliBinPath()
    return this.wpaCli
  }

  getWpaCtrlDir(intf) {
    const runDir = f.getFireRouterRuntimeInfoFolder()
    if (intf.role == 'ap')
      return `${runDir}/hostapd`
    return `${runDir}/wpa_supplicant/${intf.name}`
  }

  async getWlanRssi(intf) {
    const wpaCli = await this.getWpaCli()
    if (!wpaCli)
      return null

    const ctrlDir = this.getWpaCtrlDir(intf)
    return execFile("sudo", [wpaCli, "-p", ctrlDir, "-i", intf.name, "signal_poll"])
      .then(result => this.parseWpaSignalPoll(result.stdout))
      .catch(err => {
        log.error('Failed to get wpa signal of', intf.name, err.message)
        return null
      })
  }

  parseWpaStatus(output, intf) {
    const kv = {}
    for (const line of String(output).split('\n')) {
      const idx = line.indexOf('=')
      if (idx > 0)
        kv[line.substring(0, idx).trim()] = line.substring(idx + 1).trim()
    }

    let ssid = kv.ssid // station
    if (ssid === undefined) {
      for (const key of Object.keys(kv)) { // ap, e.g. bss[1]=wlan5g_7e4c3d -> ssid[1]
        if (key.startsWith('bss[') && kv[key] === intf) {
          ssid = kv[`ssid${key.substring(3)}`]
          break
        }
      }
    }
    if (ssid === undefined)
      ssid = null
    else if (ssid.includes('\\x')) // hostap escapes non-printable bytes, a UTF-8 ssid comes as \xe4\xb8\xad
      ssid = Buffer.from(
          ssid.replace(/\\x([0-9a-f]{2})/gi, (_, hex) =>
              String.fromCharCode(parseInt(hex, 16))
          ),
          'latin1'
      ).toString('utf8');

    const freq = Number(kv.freq) // band from frequency, channel numbers collide across bands
    let band = null
    if (freq >= 2400 && freq < 2500) band = '2g'
    else if (freq >= 4900 && freq < 5925) band = '5g'
    else if (freq >= 5925 && freq <= 7125) band = '6g'

    return { ssid, band }
  }

  parseWpaSignalPoll(output) {
    for (const line of String(output).split('\n')) {
      if (!line.startsWith('RSSI='))
        continue
      const rssi = Number(line.substring(5).trim())
      return isNaN(rssi) ? null : rssi
    }
    return null
  }

  // guard against shell injection and confirm the nic exists on the box
  async validIntfName(name) {
    if (!name || !/^[a-zA-Z0-9._-]+$/.test(name))
      return false
    return fsp.access(`/sys/class/net/${name}`).then(() => true).catch(() => false)
  }

  async getFlows(type, target, ts, opts) {
    const now = Math.floor(Date.now() / 1000);
    const ets = ts ? now - 2 : now
    ts = ts || now - 60
    const options = {
      ts,
      ets,
      count: 100,
      asc: true
    }
    if (Object.keys(opts).length) {
      Object.assign(options, opts)
    } else {
      options.regular = true
      options.dns = true
      options.audit = true
    }

    if (type && target) {
      switch (type) {
        case 'host':
          options.mac = target
          break;
        case 'tag':
          options.tag = target
          break;
        case 'intf':
          options.intf = target
          break;
        case 'system':
          break;
        default:
          log.error("Unsupported type", type)
          return []
      }

    }
    const flows = await flowTool.prepareRecentFlows(options);
    return flows;
  }

  buildActiveConnGrepString() {
    const wanIPs = sysManager.myWanIps().v4;
    let str = "grep -v TIME_WAIT | fgrep -v '127.0.0.1' ";
    for(const ip of wanIPs) {
      str += `| egrep -v '=${ip}.*=${ip}'`;
    }
    return str;
  }

  async getActiveConnections() {
    // TBD, to be improved on the data accuracy and data parsing
    try {
      const ipv4Cmd = `sudo conntrack -o extended -L | ${this.buildActiveConnGrepString()} | wc -l`;
      log.debug(ipv4Cmd);
      const ipv4Count = await exec(ipv4Cmd);
      try {
        await execFile("sudo", ["modinfo", "nf_conntrack_ipv6"]); // check if ipv6 kernel module is loaded, if not loaded, do not use the ipv6 data, which is not correct
        const ipv6Cmd = "sudo conntrack -L -f ipv6 2>/dev/null | fgrep -v =::1 | wc -l";
        const ipv6Count = await exec(ipv6Cmd);
        return Number(ipv4Count.stdout) + Number(ipv6Count.stdout);
      } catch(err) {
        log.debug("IPv6 conntrack kernel module not available");
        return Number(ipv4Count.stdout);
      }
    } catch(err) {
      log.error("Failed to get active connections, err:", err);
      return 0;
    }
  }
}

module.exports = LiveStatsPlugin;
