/*    Copyright 2026 Firewalla Inc.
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
const net = require('net');
const readline = require('readline');
const { spawn } = require('child_process');
const { execFile } = require('child-process-promise');

const log = require('../net2/logger.js')(__filename);
const Sensor = require('./Sensor.js').Sensor;
const fc = require('../net2/config.js');
const rclient = require('../util/redis_manager.js').getRedisClient();
const pclient = require('../util/redis_manager.js').getPublishClient();
const Message = require('../net2/Message.js');
const Constants = require('../net2/Constants.js');
const sysManager = require('../net2/SysManager.js');
const FireRouter = require('../net2/FireRouter.js');
const HostTool = require('../net2/HostTool.js');
const hostTool = new HostTool();
const DNSTool = require('../net2/DNSTool.js');
const dnsTool = new DNSTool();
const delay = require('../util/util.js').delay;
const ipUtil = require('../util/IPUtil.js');
const platform = require('../platform/PlatformLoader.js').getPlatform();

// both have to be on: aca turns findings into alarms, aca_box_egress turns this sensor on
const ACA_FEATURE = 'aca';
const FEATURE_NAME = 'aca_box_egress';
const FINDING_TYPE = 'box_new_egress';

// every destination outside the known services, with how often and when it was seen, to grow the known list from
const SEEN_KEY = 'box_egress:seen';
const SEEN_TTL = 30 * 86400;

// written by InternetSpeedtestPlugin: each speed test the box ran, with the server it used
const SPEEDTEST_RESULT_KEY = 'internet_speedtest_results';
const SPEEDTEST_MEMORY = 30 * 86400;

// traceroute and mtr send each probe to the next udp port from 33434 on, up to 30 hops with 3 probes each
const TRACEROUTE_PORTS = { first: 33434, last: 33534 };
// the zones of firewalla's own DDNS names, which FireRouter and the VPN clients resolve at their name servers directly
const FIREWALLA_ZONES = ['firewalla.org', 'firewalla.com'];

const DEFAULTS = {
  // seconds between checks of the WAN addresses, the VPN ports and the upstream DNS
  refreshInterval: 300,
  // seconds to wait for the name of a destination that has none yet, as its DNS answer may still be on its way
  nameWait: 10,
  // services the box itself uses on every box: a destination matches by one of its domain names or its address, and the port
  knownServices: [],
};

// Watches the connections the box itself starts towards the internet and reports any destination outside the services every box is known to use.
// conntrack keeps a connection's original source from before NAT, so a filter on the WAN address keeps only what the box itself started:
// a LAN device's connection still has the device's own address there even after NAT gives it the WAN address on the wire.
class BoxEgressSensor extends Sensor {
  constructor(config) {
    super(config);
    // watch key -> its running process: a conntrack per WAN address, a DNS capture per WAN interface
    this.watchers = new Map();
    this.upstreamDnses = [];
    this.vpnPorts = [];
    // name servers of the firewalla zones, as the box's own DNS answers listed them
    this.firewallaNameServers = new Set();
  }

  getSettings() {
    return Object.assign({}, DEFAULTS, this.config);
  }

  async run() {
    const settings = this.getSettings();
    await this.refresh();
    setInterval(() => {
      this.refresh().catch((err) => {
        log.error('Failed to refresh the box egress watchers', err.message);
      });
    }, settings.refreshInterval * 1000);
  }

  // keeps one conntrack process per WAN address and one DNS capture per WAN interface, or none when the feature is off
  async refresh() {
    // watch key -> what to run and where its lines go
    const wanted = new Map();
    if (fc.isFeatureOn(ACA_FEATURE) && fc.isFeatureOn(FEATURE_NAME)) {
      this.upstreamDnses = this.getUpstreamDnses();
      this.vpnPorts = await this.getVpnPorts();
      for (const wan of this.getWans()) {
        for (const address of wan.addresses) {
          // conntrack -E refuses -f; the family follows from the address
          wanted.set(`conntrack ${address}`, {
            args: ['conntrack', '-E', '-e', 'NEW', '-o', 'extended', '-b', '8388608', '-s', address],
            onLine: (line) => this.processLine(line),
          });
        }
        // the answers to the box's own lookups, and to the ones dnsmasq forwards for the LAN, all come back to the WAN address;
        // the box asks its upstream resolvers directly, not dnsmasq, so nothing else records what its own programs looked up
        const hosts = wan.addresses.map((address) => `dst host ${address}`).join(' or ');
        const filter = `udp and src port 53 and (${hosts})`;
        wanted.set(`dns ${wan.name} ${filter}`, {
          args: ['tcpdump', '-l', '-n', '-vv', '-i', wan.name, filter],
          onLine: (line) => this.processDnsLine(line),
        });
      }
    }

    for (const key of Array.from(this.watchers.keys())) {
      if (!wanted.has(key)) {
        await this.stopWatcher(key);
      }
    }
    for (const [key, watch] of wanted) {
      if (!this.watchers.has(key)) {
        this.startWatcher(key, watch.args, watch.onLine);
      }
    }
  }

  // each WAN interface that is up, with its global addresses; a link-local IPv6 address never carries internet traffic
  getWans() {
    const wans = [];
    for (const intf of sysManager.getWanInterfaces()) {
      if (intf.ready === false) {
        continue;
      }
      const addresses = [];
      for (const address of (intf.ip4_addresses || []).concat(intf.ip6_addresses || [])) {
        const plain = String(address).split('/')[0].toLowerCase();
        if (!net.isIP(plain) || plain.startsWith('fe80:')) {
          continue;
        }
        addresses.push(plain);
      }
      if (addresses.length) {
        wans.push({ name: intf.name, addresses: _.uniq(addresses) });
      }
    }
    return wans;
  }

  // the resolvers dnsmasq forwards the LAN devices' lookups to: those lookups leave from the WAN address but are the devices' own
  getUpstreamDnses() {
    const dnses = (sysManager.myDnses() || []).concat(sysManager.myDefaultDns6() || []);
    return _.uniq(dnses.map((dns) => String(dns).toLowerCase()));
  }

  // a WireGuard or AmneziaWG interface sends from its listen port to its peers, wherever a roaming client happens to be
  async getVpnPorts() {
    const ports = [];
    if (!platform.isFireRouterManaged()) {
      return ports;
    }
    const networkConfig = await FireRouter.getConfig();
    for (const type of ['wireguard', 'amneziawg']) {
      const interfaces = _.get(networkConfig, ['interface', type], {});
      for (const intf of Object.values(interfaces)) {
        if (intf.enabled && intf.listenPort) {
          ports.push(Number(intf.listenPort));
        }
      }
    }
    return _.uniq(ports);
  }

  startWatcher(key, args, onLine) {
    log.info(`Start ${key}`);
    const child = spawn('sudo', args);
    const watcher = { child: child, stopped: false };
    this.watchers.set(key, watcher);

    const reader = readline.createInterface({ input: child.stdout });
    reader.on('line', (line) => {
      onLine(line).catch((err) => {
        log.warn(`Failed to process a line of ${key}: ${line}`, err.message);
      });
    });
    child.on('exit', (code) => {
      if (watcher.stopped) {
        return;
      }
      // still wanted: it died on its own, e.g. netlink trouble, so it comes back at the next refresh
      log.warn(`${key} exited with ${code}, it restarts at the next refresh`);
      this.watchers.delete(key);
    });
  }

  async stopWatcher(key) {
    const watcher = this.watchers.get(key);
    this.watchers.delete(key);
    if (!watcher) {
      return;
    }
    log.info(`Stop ${key}`);
    watcher.stopped = true;
    // sudo does not pass on a signal from a process in the command's own process group, and FireMain is in it,
    // so the command under sudo is stopped as root; sudo exits with it
    await execFile('sudo', ['pkill', '-P', String(watcher.child.pid)]).catch((err) => {
      log.warn(`Failed to stop ${key}`, err.message);
    });
  }

  // a tcpdump -vv DNS answer, e.g. "q: A? www.github.com. 2/0/0 www.github.com. CNAME github.com., github.com. A 20.172.24.160",
  // as [{ ip, names }]: each answered address with the name that was asked and the name the record is for
  parseDnsLine(line) {
    const question = /\sq: \S+\? (\S+?)\.? /.exec(line);
    if (!question) {
      return [];
    }
    const asked = question[1].toLowerCase();
    const answers = [];
    const recordPattern = /(\S+?)\.? (A|AAAA) ([0-9a-fA-F:.]+?)(?=[,\s]|$)/g;
    let record = recordPattern.exec(line);
    while (record) {
      const ip = record[3].toLowerCase();
      if (net.isIP(ip)) {
        answers.push({ ip: ip, names: _.uniq([asked, record[1].toLowerCase()]) });
      }
      record = recordPattern.exec(line);
    }
    return answers;
  }

  // the name servers an NS answer lists for a firewalla zone, e.g. "q: NS? dd.firewalla.org. 4/0/1 dd.firewalla.org. NS ns-203.awsdns-25.com., ..."
  parseFirewallaNameServers(line) {
    const servers = [];
    const recordPattern = /(\S+?)\.? NS (\S+?)\.?(?=[,\s]|$)/g;
    let record = recordPattern.exec(line);
    while (record) {
      const zone = record[1].toLowerCase();
      for (const firewallaZone of FIREWALLA_ZONES) {
        if (zone === firewallaZone || zone.endsWith(`.${firewallaZone}`)) {
          servers.push(record[2].toLowerCase());
          break;
        }
      }
      record = recordPattern.exec(line);
    }
    return servers;
  }

  async processDnsLine(line) {
    for (const server of this.parseFirewallaNameServers(line)) {
      this.firewallaNameServers.add(server);
    }
    for (const answer of this.parseDnsLine(line)) {
      for (const name of answer.names) {
        await dnsTool.addDns(answer.ip, name);
      }
    }
  }

  // one conntrack event line as { proto, src, dst, sport, dport }, from its original direction, or null when it is not a new connection
  parseLine(line) {
    // e.g. "[NEW] ipv4 2 tcp 6 120 SYN_SENT src=...": family, protocol and its number, timeout, then the state for tcp
    const header = /\[NEW\]\s+ipv[46]\s+\d+\s+(\S+)\s+\d+\s+\d+\s+(\S+)/.exec(line);
    if (!header) {
      return null;
    }
    // with nf_conntrack_tcp_loose, a packet of a connection conntrack already forgot, like sshd's late reply to an inbound
    // client, starts a new entry from the middle with the box as its source; only a SYN the box sent opens a connection
    if (header[1] === 'tcp' && header[2] !== 'SYN_SENT') {
      return null;
    }
    const conn = { proto: header[1] };
    // the first src, dst, sport and dport are the original direction, the second ones the reply
    for (const field of ['src', 'dst', 'sport', 'dport']) {
      const match = new RegExp(`\\s${field}=(\\S+)`).exec(line);
      if (match) {
        conn[field] = match[1];
      }
    }
    if (!conn.src || !conn.dst) {
      return null;
    }
    conn.dst = conn.dst.toLowerCase();
    if (conn.sport) {
      conn.sport = Number(conn.sport);
    }
    if (conn.dport) {
      conn.dport = Number(conn.dport);
    }
    return conn;
  }

  // what an ordinary connection of the box is, by how it looks rather than where it goes; null when nothing says
  getKnownKind(conn) {
    // a ping carries no port; the box pings for its WAN checks and its VPN clients, left out for now
    if (conn.proto === 'icmp' || conn.proto === 'icmpv6') {
      return 'ping';
    }
    if ((conn.dport === 53 || conn.dport === 853) && this.upstreamDnses.includes(conn.dst)) {
      return 'forwarded dns';
    }
    if (conn.proto === 'udp' && this.vpnPorts.includes(conn.sport)) {
      return 'vpn peer';
    }
    // ntpd sends from port 123, which it holds, so no other program can; other NTP clients are known by the pool names they looked up
    if (conn.proto === 'udp' && conn.dport === 123 && conn.sport === 123) {
      return 'ntp';
    }
    // the box's DHCP client renewing a WAN lease with the upstream server; dhclient holds port 68, and 546 for DHCPv6
    if (conn.proto === 'udp' && conn.sport === 68 && conn.dport === 67) {
      return 'dhcp';
    }
    if (conn.proto === 'udp' && conn.sport === 546 && conn.dport === 547) {
      return 'dhcp';
    }
    return null;
  }

  // false for the box's own networks, whatever their addresses, for multicast, and for any other address that is not public,
  // like the private network a WAN sits in behind another router: none of them is the internet this sensor watches
  isOnInternet(ip) {
    if (sysManager.isLocalIP(ip)) {
      return false;
    }
    if (this.getPublicIps().includes(ip)) {
      return false;
    }
    return ipUtil.isPublic(ip);
  }

  // the addresses the internet sees the box at, its own or those of the router in front of it: traffic to them comes back to
  // the box's own side, like a lookup of its own DDNS name sent to the address it resolves to
  getPublicIps() {
    let ips = [];
    if (sysManager.publicIp) {
      ips.push(sysManager.publicIp);
    }
    // one per WAN, by interface name
    if (sysManager.publicIps) {
      ips = ips.concat(Object.values(sysManager.publicIps));
    }
    if (Array.isArray(sysManager.publicIp6s)) {
      ips = ips.concat(sysManager.publicIp6s);
    }
    return ips.map((ip) => String(ip).toLowerCase());
  }

  // the known service the destination belongs to, by its names in the box's DNS cache or its address, or null
  findKnownService(conn, domains) {
    for (const service of this.getSettings().knownServices) {
      if (Array.isArray(service.protocols) && !service.protocols.includes(conn.proto)) {
        continue;
      }
      if (Array.isArray(service.ports) && !service.ports.includes(conn.dport)) {
        continue;
      }
      if ((service.ips || []).includes(conn.dst)) {
        return service;
      }
      for (const suffix of service.domains || []) {
        for (const domain of domains) {
          if (domain === suffix || domain.endsWith(`.${suffix}`)) {
            return service;
          }
        }
      }
    }
    return null;
  }

  // a port 43 connection to a whois server util/Whois.js recorded in the last day, by its name or by the address it falls back to;
  // which servers that is follows from IANA's referrals, so it covers every top-level domain without a list to keep up
  async isOwnWhoisLookup(conn, domains) {
    if (conn.proto !== 'tcp' || conn.dport !== 43) {
      return false;
    }
    const since = Date.now() / 1000 - 86400;
    const servers = await rclient.zrangebyscoreAsync(Constants.REDIS_KEY_WHOIS_RECENT_SERVERS, since, '+inf');
    if (servers.includes(conn.dst)) {
      return true;
    }
    for (const domain of domains) {
      if (servers.includes(domain)) {
        return true;
      }
    }
    return false;
  }

  // the server of a speed test the box ran lately, by the host the test recorded, e.g. "speedtest1.online.sh.cn:8080";
  // an Ookla server carries its operator's own name, which no list of domains covers
  async isOwnSpeedtestServer(conn, domains) {
    const since = Date.now() / 1000 - SPEEDTEST_MEMORY;
    const results = await rclient.zrangebyscoreAsync(SPEEDTEST_RESULT_KEY, since, '+inf');
    for (const raw of results) {
      const host = _.get(JSON.parse(raw), ['server', 'host']);
      if (!host) {
        continue;
      }
      const portStart = host.lastIndexOf(':');
      const name = host.slice(0, portStart).toLowerCase();
      const port = Number(host.slice(portStart + 1));
      if (port !== conn.dport) {
        continue;
      }
      if (name === conn.dst || domains.includes(name)) {
        return true;
      }
    }
    return false;
  }

  // a DNS query to a name server of a firewalla zone: FireRouter and the VPN clients ask them directly for a fresh address of a
  // firewalla DDNS name, all of them at once, so it is the box's own; the names of these servers are random, so no list can hold them
  isFirewallaNameServerQuery(conn, domains) {
    if (conn.dport !== 53) {
      return false;
    }
    for (const domain of domains) {
      if (this.firewallaNameServers.has(domain)) {
        return true;
      }
    }
    return false;
  }

  isTracerouteProbe(conn) {
    return conn.proto === 'udp' && conn.dport >= TRACEROUTE_PORTS.first && conn.dport <= TRACEROUTE_PORTS.last;
  }

  // whether the destination, by its names or its address, is one the box is known to reach on its own
  async isKnownDestination(conn, domains) {
    if (this.findKnownService(conn, domains)) {
      return true;
    }
    if (await this.isOwnWhoisLookup(conn, domains)) {
      return true;
    }
    if (await this.isOwnSpeedtestServer(conn, domains)) {
      return true;
    }
    return this.isFirewallaNameServerQuery(conn, domains);
  }

  async getNames(ip) {
    const names = await dnsTool.getAllDns(ip);
    return names.map((name) => String(name).toLowerCase());
  }

  async processLine(line) {
    const conn = this.parseLine(line);
    if (!conn) {
      return;
    }
    if (this.getKnownKind(conn)) {
      return;
    }
    if (!this.isOnInternet(conn.dst)) {
      return;
    }
    // one traceroute is dozens of probes on as many ports, so every run, whatever it traced, counts as one thing the box did;
    // no wait for a name either, which would hold every probe of a long run in memory at once
    if (this.isTracerouteProbe(conn)) {
      const tracerouteKey = 'udp/traceroute';
      await this.recordSeen(tracerouteKey, conn, []);
      await this.publishFinding(conn, [], tracerouteKey);
      return;
    }

    let domains = await this.getNames(conn.dst);
    if (await this.isKnownDestination(conn, domains)) {
      return;
    }
    // the DNS answer comes before the connection, but the two are read apart, so the name that makes it known may land
    // a moment later, also on an address that already carries other names, like a CDN address shared by many sites
    const hadNames = domains.length > 0;
    const nameWait = this.getSettings().nameWait;
    await delay(nameWait * 1000);
    domains = await this.getNames(conn.dst);
    if (!hadNames) {
      // a destination that never gets a name was reached without a lookup the box saw, which is worth knowing apart from the alarm
      log.warn(`No name for ${conn.proto} ${conn.dst}:${conn.dport} at first, after waiting ${nameWait}s: ${domains.join(', ') || 'still none'}`);
    }
    if (await this.isKnownDestination(conn, domains)) {
      return;
    }

    // a destination is its name when the box looked one up, else its address
    const target = domains[0] || conn.dst;
    const key = `${conn.proto}/${conn.dport || 0}/${target}`;
    await this.recordSeen(key, conn, domains);
    // every one goes out; the box_new_egress rule of AcaLogPlugin alarms once a day per destination
    await this.publishFinding(conn, domains, key);
  }

  async recordSeen(key, conn, domains) {
    const now = Date.now() / 1000;
    let seen = null;
    try {
      seen = JSON.parse(await rclient.hgetAsync(SEEN_KEY, key));
    } catch (err) {
      // a broken record starts again
    }
    if (!seen) {
      seen = { dst: conn.dst, domains: domains, count: 0, first: now };
    }
    seen.count++;
    seen.last = now;
    seen.lastDst = conn.dst;
    await rclient.hsetAsync(SEEN_KEY, key, JSON.stringify(seen));
    await rclient.expireAsync(SEEN_KEY, SEEN_TTL);
  }

  // the LAN interface that stands for the box itself: AcaLogPlugin finds a device by its host record, which a VPN interface's
  // placeholder MAC does not have, and the interfaces come in no fixed order, so the first one is not good enough
  async getBoxLan() {
    for (const intf of sysManager.getMonitoringInterfaces()) {
      if (!intf.ip_address || !intf.mac_address) {
        continue;
      }
      const entry = await hostTool.getMACEntry(intf.mac_address.toUpperCase());
      if (entry) {
        return intf;
      }
    }
    return null;
  }

  // the same shape as a line of aca.log, so AcaLogPlugin decides on it like on any other finding;
  // its device is the box itself, named by its LAN address and MAC because the box keeps no host record for its WAN address
  async publishFinding(conn, domains, key) {
    const lan = await this.getBoxLan();
    if (!lan) {
      log.warn(`No LAN address to report ${key} under`);
      return;
    }
    const where = conn.dport ? `${conn.dst}:${conn.dport}` : conn.dst;
    let name = '';
    if (domains.length) {
      name = ` (${domains[0]})`;
    }
    const finding = {
      ts: Date.now() / 1000,
      type: FINDING_TYPE,
      src: lan.ip_address,
      src_l2_addr: lan.mac_address.toLowerCase(),
      dst: conn.dst,
      dst_p: conn.dport,
      proto: conn.proto,
      domain: domains[0],
      msg: `the box itself connected to ${where}${name} over ${conn.proto}, which is not a service Firewalla boxes are known to use`,
      evidence: { key: key, domains: domains, wanAddress: conn.src, sport: conn.sport },
    };
    log.info(`Box egress outside the known services: ${key}`);
    await pclient.publishAsync(Message.MSG_ACA_FINDING, JSON.stringify(finding));
  }
}

module.exports = BoxEgressSensor;
