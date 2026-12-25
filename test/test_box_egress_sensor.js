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

'use strict'

const chai = require('chai');
const expect = chai.expect;

const rclient = require('../util/redis_manager.js').getRedisClient();
const pclient = require('../util/redis_manager.js').getPublishClient();
const DNSTool = require('../net2/DNSTool.js');
const HostTool = require('../net2/HostTool.js');
const sysManager = require('../net2/SysManager.js');
const BoxEgressSensor = require('../sensor/BoxEgressSensor.js');

const DEFAULT_CONFIG = require('../net2/config.json').sensors.BoxEgressSensor;

const WAN = '192.168.201.140';

// lines as conntrack -E -e NEW -o extended prints them
const LINES = {
  tcp: `    [NEW] ipv4     2 tcp      6 120 SYN_SENT src=${WAN} dst=120.48.56.97 sport=40312 dport=59484 [UNREPLIED] src=120.48.56.97 dst=${WAN} sport=59484 dport=40312`,
  traceroute: `    [NEW] ipv4     2 udp      17 30 src=${WAN} dst=8.8.8.8 sport=43030 dport=33434 [UNREPLIED] src=8.8.8.8 dst=${WAN} sport=33434 dport=43030`,
  tracerouteOther: `    [NEW] ipv4     2 udp      17 30 src=${WAN} dst=223.254.189.145 sport=57390 dport=33461 [UNREPLIED] src=223.254.189.145 dst=${WAN} sport=33461 dport=57390`,
  ownPublicIp: `    [NEW] ipv4     2 udp      17 30 src=${WAN} dst=117.131.15.178 sport=48640 dport=53 [UNREPLIED] src=117.131.15.178 dst=${WAN} sport=53 dport=48640`,
  support: `    [NEW] ipv4     2 tcp      6 120 SYN_SENT src=${WAN} dst=54.149.186.74 sport=50700 dport=10000 [UNREPLIED] src=54.149.186.74 dst=${WAN} sport=10000 dport=50700`,
  nameServerQuery: `    [NEW] ipv4     2 udp      17 30 src=${WAN} dst=205.251.196.210 sport=48920 dport=53 [UNREPLIED] src=205.251.196.210 dst=${WAN} sport=53 dport=48920`,
  sshReply: `    [NEW] ipv4     2 tcp      6 300 ESTABLISHED src=${WAN} dst=114.55.128.117 sport=22 dport=45563 [UNREPLIED] src=114.55.128.117 dst=${WAN} sport=45563 dport=22`,
  dns: `    [NEW] ipv4     2 udp     17 30 src=${WAN} dst=192.168.203.1 sport=36932 dport=53 [UNREPLIED] src=192.168.203.1 dst=${WAN} sport=53 dport=36932`,
  ping: `    [NEW] ipv4     2 icmp     1 30 src=${WAN} dst=1.1.1.1 type=8 code=0 id=38340 [UNREPLIED] src=1.1.1.1 dst=${WAN} type=0 code=0 id=38340`,
  vpn: `    [NEW] ipv4     2 udp      17 30 src=${WAN} dst=117.64.81.64 sport=51820 dport=61240 [UNREPLIED] src=117.64.81.64 dst=${WAN} sport=61240 dport=51820`,
  ntp: `    [NEW] ipv4     2 udp      17 30 src=${WAN} dst=5.161.94.12 sport=123 dport=123 [UNREPLIED] src=5.161.94.12 dst=${WAN} sport=123 dport=123`,
  quad9: `    [NEW] ipv4     2 tcp      6 120 SYN_SENT src=${WAN} dst=9.9.9.9 sport=50003 dport=443 [UNREPLIED] src=9.9.9.9 dst=${WAN} sport=443 dport=50003`,
  ntpOtherPort: `    [NEW] ipv4     2 udp      17 30 src=${WAN} dst=185.125.190.122 sport=48211 dport=123 [UNREPLIED] src=185.125.190.122 dst=${WAN} sport=123 dport=48211`,
  dhcp: `    [NEW] ipv4     2 udp      17 30 src=${WAN} dst=192.168.203.1 sport=68 dport=67 [UNREPLIED] src=192.168.203.1 dst=${WAN} sport=67 dport=68`,
  whois: `    [NEW] ipv4     2 tcp      6 120 SYN_SENT src=${WAN} dst=192.0.47.59 sport=50000 dport=43 [UNREPLIED] src=192.0.47.59 dst=${WAN} sport=43 dport=50000`,
  cloud: `    [NEW] ipv4     2 tcp      6 120 SYN_SENT src=${WAN} dst=35.81.240.158 sport=50001 dport=443 [UNREPLIED] src=35.81.240.158 dst=${WAN} sport=443 dport=50001`,
  speedtest: `    [NEW] ipv4     2 tcp      6 120 SYN_SENT src=${WAN} dst=222.68.195.1 sport=40800 dport=8080 [UNREPLIED] src=222.68.195.1 dst=${WAN} sport=8080 dport=40800`,
  wanCheck: `    [NEW] ipv4     2 tcp      6 120 SYN_SENT src=${WAN} dst=104.16.132.229 sport=40900 dport=80 [UNREPLIED] src=104.16.132.229 dst=${WAN} sport=80 dport=40900`,
  // not the internet: a scan of one of the box's own LANs, a LAN with public addresses, the network the WAN sits in, multicast
  ownLan: `    [NEW] ipv4     2 tcp      6 120 SYN_SENT src=${WAN} dst=192.168.135.48 sport=40400 dport=80 [UNREPLIED] src=192.168.135.48 dst=${WAN} sport=80 dport=40400`,
  ownLan6: `    [NEW] ipv6     10 tcp      6 120 SYN_SENT src=2409:871e:d00:40::1 dst=2409:871E:d00:41::20 sport=50010 dport=443 [UNREPLIED] src=2409:871e:d00:41::20 dst=2409:871e:d00:40::1 sport=443 dport=50010`,
  wanSide: `    [NEW] ipv4     2 udp      17 30 src=${WAN} dst=192.168.201.1 sport=40500 dport=1900 [UNREPLIED] src=192.168.201.1 dst=${WAN} sport=1900 dport=40500`,
  otherPrivate: `    [NEW] ipv4     2 tcp      6 120 SYN_SENT src=${WAN} dst=10.217.240.48 sport=40600 dport=80 [UNREPLIED] src=10.217.240.48 dst=${WAN} sport=80 dport=40600`,
  multicast: `    [NEW] ipv4     2 udp      17 30 src=${WAN} dst=224.0.0.2 sport=40700 dport=1985 [UNREPLIED] src=224.0.0.2 dst=${WAN} sport=1985 dport=40700`,
  ipv6: `    [NEW] ipv6     10 tcp      6 120 SYN_SENT src=2409:871e:d00:40::1 dst=2620:2D:4000:1::1123 sport=50002 dport=443 [UNREPLIED] src=2620:2d:4000:1::1123 dst=2409:871e:d00:40::1 sport=443 dport=50002`,
};

describe('BoxEgressSensor', function () {
  this.timeout(10000);

  const originals = {};
  // the seen records, kept in memory instead of redis so a test never touches the box's own data
  let sensor, domainsByIp, published, seen;
  // the whois servers util/Whois.js recorded lately
  let whoisServers;
  // the speed tests InternetSpeedtestPlugin recorded lately, as it stores them
  let speedtestResults;

  before(() => {
    originals.getAllDns = DNSTool.prototype.getAllDns;
    originals.publishAsync = pclient.publishAsync;
    originals.getMonitoringInterfaces = sysManager.getMonitoringInterfaces;
    originals.hgetAsync = rclient.hgetAsync;
    originals.hsetAsync = rclient.hsetAsync;
    originals.expireAsync = rclient.expireAsync;
    originals.zrangebyscoreAsync = rclient.zrangebyscoreAsync;
    rclient.zrangebyscoreAsync = async (key) => {
      if (key === 'internet_speedtest_results') {
        return speedtestResults;
      }
      return whoisServers;
    };
    rclient.hgetAsync = async (key, field) => seen.has(field) ? seen.get(field) : null;
    rclient.hsetAsync = async (key, field, value) => {
      seen.set(field, value);
      return 1;
    };
    rclient.expireAsync = async () => 1;
    originals.getMACEntry = HostTool.prototype.getMACEntry;
    originals.isLocalIP = sysManager.isLocalIP;
    originals.publicIp = sysManager.publicIp;
    originals.publicIps = sysManager.publicIps;
    originals.publicIp6s = sysManager.publicIp6s;
    // the router in front of the box has the public address, as at the office
    sysManager.publicIp = '117.131.15.178';
    sysManager.publicIps = { eth0: '117.131.15.178' };
    sysManager.publicIp6s = [];
    // the box's own networks here: one LAN with private addresses and one with public ones, and multicast as the real check counts it
    sysManager.isLocalIP = (ip) => ip.startsWith('192.168.135.') || ip.startsWith('2409:871e:d00:41:') || ip.startsWith('224.');
    // wg0 comes first and has only a placeholder MAC with no host record, as on a real box
    sysManager.getMonitoringInterfaces = () => [
      { name: 'wg0', ip_address: '10.82.170.1', mac_address: '02:01:22:22:22:22' },
      { name: 'br0', ip_address: '192.168.135.1', mac_address: '20:6d:31:41:8f:72' },
    ];
    HostTool.prototype.getMACEntry = async (mac) => mac === '20:6D:31:41:8F:72' ? { mac: mac } : null;
    DNSTool.prototype.getAllDns = async (ip) => domainsByIp[ip] || [];
    pclient.publishAsync = async (channel, message) => {
      published.push({ channel: channel, finding: JSON.parse(message) });
    };
  });

  after(() => {
    DNSTool.prototype.getAllDns = originals.getAllDns;
    pclient.publishAsync = originals.publishAsync;
    sysManager.getMonitoringInterfaces = originals.getMonitoringInterfaces;
    HostTool.prototype.getMACEntry = originals.getMACEntry;
    sysManager.isLocalIP = originals.isLocalIP;
    sysManager.publicIp = originals.publicIp;
    sysManager.publicIps = originals.publicIps;
    sysManager.publicIp6s = originals.publicIp6s;
    rclient.hgetAsync = originals.hgetAsync;
    rclient.hsetAsync = originals.hsetAsync;
    rclient.expireAsync = originals.expireAsync;
    rclient.zrangebyscoreAsync = originals.zrangebyscoreAsync;
  });

  beforeEach(() => {
    // no wait for a missing name, except in the test about it
    sensor = new BoxEgressSensor(Object.assign({}, DEFAULT_CONFIG, { nameWait: 0 }));
    sensor.upstreamDnses = ['192.168.203.1'];
    sensor.vpnPorts = [51820];
    domainsByIp = {};
    published = [];
    seen = new Map();
    whoisServers = [];
    speedtestResults = [];
  });

  it('reads the original direction of a new connection', () => {
    const conn = sensor.parseLine(LINES.tcp);
    expect(conn).to.deep.equal({ proto: 'tcp', src: WAN, dst: '120.48.56.97', sport: 40312, dport: 59484 });
    expect(sensor.parseLine(LINES.ipv6).dst).to.equal('2620:2d:4000:1::1123');
    expect(sensor.parseLine('conntrack v1.4.6 (conntrack-tools): 4 flow events have been shown.')).to.be.null;
  });

  it('leaves out a tcp entry picked up from the middle, like a late reply of sshd to an inbound client', () => {
    expect(sensor.parseLine(LINES.sshReply)).to.be.null;
    expect(sensor.parseLine(LINES.dns).proto).to.equal('udp');
  });

  it('knows forwarded dns, vpn peers, ntpd and pings by how they look', () => {
    expect(sensor.getKnownKind(sensor.parseLine(LINES.dns))).to.equal('forwarded dns');
    expect(sensor.getKnownKind(sensor.parseLine(LINES.vpn))).to.equal('vpn peer');
    // any server could listen on 43 or 123, so the port alone says nothing
    expect(sensor.getKnownKind(sensor.parseLine(LINES.whois))).to.be.null;
    expect(sensor.getKnownKind(sensor.parseLine(LINES.ntpOtherPort))).to.be.null;
    expect(sensor.getKnownKind(sensor.parseLine(LINES.ping))).to.equal('ping');
    expect(sensor.getKnownKind(sensor.parseLine(LINES.dhcp))).to.equal('dhcp');
    expect(sensor.getKnownKind(sensor.parseLine(LINES.ntp))).to.equal('ntp');
    expect(sensor.getKnownKind(sensor.parseLine(LINES.tcp))).to.be.null;
  });

  it('knows a service by any of the names the box looked up for the address, on its own ports', () => {
    const conn = sensor.parseLine(LINES.cloud);
    expect(sensor.findKnownService(conn, ['ec2.example.com', 'fwdev.encipher.io']).name).to.equal('firewalla cloud');
    expect(sensor.findKnownService(conn, ['encipher.io.evil.com'])).to.be.null;
    expect(sensor.findKnownService(Object.assign({}, conn, { dport: 8443 }), ['fwdev.encipher.io'])).to.be.null;
  });

  it('reports every connection outside the known services as a finding about the box, and counts it', async () => {
    await sensor.processLine(LINES.tcp);
    await sensor.processLine(LINES.tcp);
    expect(published).to.have.lengthOf(2);
    const finding = published[0].finding;
    expect(published[0].channel).to.equal('aca:finding');
    expect(finding.type).to.equal('box_new_egress');
    // the box has no host record for its WAN address, so the finding names the box by a LAN that has one, not the VPN listed first
    expect(finding.src).to.equal('192.168.135.1');
    expect(finding.src_l2_addr).to.equal('20:6d:31:41:8f:72');
    expect(finding.evidence.wanAddress).to.equal(WAN);
    expect(finding.dst_p).to.equal(59484);
    expect(finding.evidence.key).to.equal('tcp/59484/120.48.56.97');
    expect(JSON.parse(seen.get('tcp/59484/120.48.56.97')).count).to.equal(2);
  });

  it('names a destination by the domain the box looked up', async () => {
    domainsByIp['35.81.240.158'] = ['unknown-service.example.net'];
    await sensor.processLine(LINES.cloud);
    expect(published[0].finding.evidence.key).to.equal('tcp/443/unknown-service.example.net');
    expect(published[0].finding.domain).to.equal('unknown-service.example.net');
  });

  it('reads the asked name and every answered address of a DNS answer', () => {
    const answer = '    192.168.203.1.53 > 192.168.201.140.33729: [udp sum ok] 21955 q: A? www.github.com. 2/0/0 www.github.com. CNAME github.com., github.com. A 20.172.24.160 (72)';
    expect(sensor.parseDnsLine(answer)).to.deep.equal([{ ip: '20.172.24.160', names: ['www.github.com', 'github.com'] }]);
    const twoAddresses = '    192.168.203.1.53 > 192.168.201.140.40191: [udp sum ok] 6581 q: A? api.ipify.org. 2/0/0 api.ipify.org. A 104.26.12.205, api.ipify.org. A 104.26.13.205 (79)';
    expect(sensor.parseDnsLine(twoAddresses).map((a) => a.ip)).to.deep.equal(['104.26.12.205', '104.26.13.205']);
    const ipv6 = '    192.168.203.1.53 > 192.168.201.140.36634: [udp sum ok] 29085 q: AAAA? example.org. 1/0/0 example.org. AAAA 2606:4700:10::AC42:9DED (85)';
    expect(sensor.parseDnsLine(ipv6)).to.deep.equal([{ ip: '2606:4700:10::ac42:9ded', names: ['example.org'] }]);
    expect(sensor.parseDnsLine('    192.168.203.1.53 > 192.168.201.140.40191: [udp sum ok] 7589 q: AAAA? api.ipify.org. 0/0/0 (31)')).to.deep.equal([]);
    expect(sensor.parseDnsLine('15:52:45.921351 IP (tos 0x0, ttl 64, id 50247, offset 0, flags [DF], proto UDP (17), length 107)')).to.deep.equal([]);
  });

  it('counts every traceroute probe, whatever its port or target, as one thing the box did', async () => {
    await sensor.processLine(LINES.traceroute);
    await sensor.processLine(LINES.tracerouteOther);
    expect(published.map((p) => p.finding.evidence.key)).to.deep.equal(['udp/traceroute', 'udp/traceroute']);
    expect(JSON.parse(seen.get('udp/traceroute')).count).to.equal(2);
  });

  it('knows a DNS query to a name server of a firewalla zone, once an NS answer listed it', async () => {
    const answer = '    192.168.203.1.53 > 192.168.201.140.43954: [udp sum ok] 9414 q: NS? dd.firewalla.org. 4/0/1 dd.firewalla.org. NS ns-203.awsdns-25.com., dd.firewalla.org. NS ns-2012.awsdns-59.co.uk., dd.firewalla.org. NS ns-1405.awsdns-47.org., dd.firewalla.org. NS ns-957.awsdns-55.net. ar: . OPT UDPsize=1232 (185)';
    expect(sensor.parseFirewallaNameServers(answer)).to.deep.equal(['ns-203.awsdns-25.com', 'ns-2012.awsdns-59.co.uk', 'ns-1405.awsdns-47.org', 'ns-957.awsdns-55.net']);
    const otherZone = '    192.168.203.1.53 > 192.168.201.140.43955: [udp sum ok] 9415 q: NS? example.com. 1/0/1 example.com. NS a.iana-servers.net. ar: . OPT UDPsize=1232 (80)';
    expect(sensor.parseFirewallaNameServers(otherZone)).to.deep.equal([]);
    const soaOnly = '    192.168.203.1.53 > 192.168.201.140.40561: [udp sum ok] 44340 q: NS? d.firewalla.org. 0/1/1 ns: firewalla.org. SOA ns-55.awsdns-06.com. awsdns-hostmaster.amazon.com. 1 7200 900 1209600 86400 ar: . OPT UDPsize=1232 (127)';
    expect(sensor.parseFirewallaNameServers(soaOnly)).to.deep.equal([]);

    domainsByIp['205.251.196.210'] = ['ns-1234.awsdns-26.org'];
    await sensor.processLine(LINES.nameServerQuery);
    expect(published.map((p) => p.finding.evidence.key)).to.deep.equal(['udp/53/ns-1234.awsdns-26.org']);

    published = [];
    await sensor.processDnsLine('    192.168.203.1.53 > 192.168.201.140.43956: [udp sum ok] 9416 q: NS? firewalla.org. 1/0/1 firewalla.org. NS ns-1234.awsdns-26.org. ar: . OPT UDPsize=1232 (90)');
    await sensor.processLine(LINES.nameServerQuery);
    expect(published).to.have.lengthOf(0);
  });

  it('waits a moment for a name that has not landed yet', async () => {
    sensor.config.nameWait = 0.2;
    setTimeout(() => {
      domainsByIp['35.81.240.158'] = ['fwdev.encipher.io'];
    }, 50);
    await sensor.processLine(LINES.cloud);
    expect(published).to.have.lengthOf(0);
  });

  it('waits for the name that lands late on an address that already has other names', async () => {
    sensor.config.nameWait = 0.2;
    domainsByIp['35.81.240.158'] = ['old-site.example.net'];
    setTimeout(() => {
      domainsByIp['35.81.240.158'] = ['fwdev.encipher.io', 'old-site.example.net'];
    }, 50);
    await sensor.processLine(LINES.cloud);
    expect(published).to.have.lengthOf(0);
  });

  it('knows the public resolvers by their address alone', async () => {
    await sensor.processLine(LINES.quad9);
    expect(published).to.have.lengthOf(0);
  });

  it('knows NTP servers of other clients by their names, and reports them without one', async () => {
    await sensor.processLine(LINES.ntpOtherPort);
    expect(published.map((p) => p.finding.evidence.key)).to.deep.equal(['udp/123/185.125.190.122']);

    published = [];
    domainsByIp['185.125.190.122'] = ['1.ntp.ubuntu.com'];
    await sensor.processLine(LINES.ntpOtherPort);
    expect(published).to.have.lengthOf(0);
  });

  it('knows a whois server only when the box itself chose to ask it', async () => {
    domainsByIp['192.0.47.59'] = ['whois.iana.org'];
    await sensor.processLine(LINES.whois);
    expect(published.map((p) => p.finding.evidence.key)).to.deep.equal(['tcp/43/whois.iana.org']);

    published = [];
    whoisServers = ['whois.iana.org', '192.0.32.59'];
    await sensor.processLine(LINES.whois);
    expect(published).to.have.lengthOf(0);

    // the client falls back to the address when the name does not resolve, and then there is no name to match
    delete domainsByIp['192.0.47.59'];
    whoisServers = ['192.0.47.59'];
    await sensor.processLine(LINES.whois);
    expect(published).to.have.lengthOf(0);
  });

  it('stays quiet about known services and the known kinds', async () => {
    domainsByIp['35.81.240.158'] = ['fwdev.encipher.io'];
    domainsByIp['192.0.47.59'] = ['whois.iana.org'];
    domainsByIp['54.149.186.74'] = ['support.firewalla.com', 'ec2-54-149-186-74.us-west-2.compute.amazonaws.com'];
    whoisServers = ['whois.iana.org'];
    for (const name of ['cloud', 'dns', 'vpn', 'whois', 'ping', 'ntp', 'dhcp', 'support']) {
      await sensor.processLine(LINES[name]);
    }
    expect(published).to.have.lengthOf(0);
    expect(seen.size).to.equal(0);
  });

  it('stays quiet about destinations that are not on the internet', async () => {
    for (const name of ['ownLan', 'ownLan6', 'wanSide', 'otherPrivate', 'multicast', 'ownPublicIp']) {
      await sensor.processLine(LINES[name]);
    }
    expect(published).to.have.lengthOf(0);
    expect(seen.size).to.equal(0);
    expect(sensor.isOnInternet('120.48.56.97')).to.be.true;
    expect(sensor.isOnInternet('2620:2d:4000:1::1123')).to.be.true;
  });

  it('knows a speed test server only when a speed test of the box used it, on the port it used', async () => {
    domainsByIp['222.68.195.1'] = ['speedtest1.online.sh.cn'];
    await sensor.processLine(LINES.speedtest);
    expect(published).to.have.lengthOf(1);

    published = [];
    speedtestResults = [
      JSON.stringify({ success: false }),
      JSON.stringify({ server: { host: 'speedtest1.online.sh.cn:5060' }, success: true }),
      JSON.stringify({ server: { host: 'speedtest1.online.sh.cn:8080' }, success: true }),
    ];
    await sensor.processLine(LINES.speedtest);
    expect(published).to.have.lengthOf(0);
  });

  it('knows the speed test services and the http checks of a WAN by their names', async () => {
    domainsByIp['104.16.132.229'] = ['cp.cloudflare.com'];
    domainsByIp['35.81.240.158'] = ['www.speedtest.net.cdn.cloudflare.net', 'www.speedtest.net'];
    await sensor.processLine(LINES.wanCheck);
    await sensor.processLine(LINES.cloud);
    expect(published).to.have.lengthOf(0);
  });
});
