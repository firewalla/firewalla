/*    Copyright 2016-2024 Firewalla Inc.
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

let chai = require('chai');
let expect = chai.expect;

const { versionCompare, difference, isIpInSubnet } = require('../util/util.js');

describe('Test difference', () => {
    it('should compare the different keys', () => {
        const obj1 = {"newDeviceTag":{"state":false,"tag":0},"app":{"family":{"state":false,"mode":"native","setting":{"gamble":true,"apple_privacy_relay":true,"porn":true,"vpn":true,"doh":true}}},"device_service_scan":true,"ipv6in4":false,"safeSearch":{"state":false},"vulScan":false,"qos":{"state":false,"qdisc":"fq_codel"},"adblock":false,"vpn":{"netmask":"255.255.255.0","state":false,"externalPort":1194,"localPort":1194,"protocol":"udp","serverNetwork":"10.34.191.0"},"vpnClient":{"state":false},"doh":{"state":false},"unbound":{"state":false},"adblock_ext":{"userconfig":{"ads-adv":"on"},"fastmode":true},"monitor":true,"ntp_redirect":{"state":false},"dnsmasq":{"state":false},"family":false,"acl":true,"notify":{"state":1},"enhancedSpoof":false,"vpnClientInited":false,"shadowsocks":{"state":false},"scisurf":{"state":false},"externalAccess":{"state":false}};
        const obj2 = {"newDeviceTag":{"state":false,"tag":0},"app":{"family":{"state":false,"mode":"native","setting":{"gamble":true,"apple_privacy_relay":true,"porn":true,"vpn":true,"doh":true}}},"device_service_scan":true,"ipv6in4":false,"safeSearch":{"state":false},"vulScan":false,"qos":{"state":false,"qdisc":"fq_codel"},"adblock":false,"vpn":{"netmask":"255.255.255.0","state":false,"externalPort":1194,"localPort":1194,"protocol":"udp","serverNetwork":"10.34.191.0"},"vpnClient":{"state":false},"doh":{"state":false},"unbound":{"state":false},"adblock_ext":{"userconfig":{"ads":"on"},"fastmode":true},"monitor":true,"ntp_redirect":{"state":false},"dnsmasq":{"state":false},"family":false,"acl":true,"notify":{"state":1},"enhancedSpoof":false,"vpnClientInited":false,"shadowsocks":{"state":false},"scisurf":{"state":false},"externalAccess":{"state":false}}
        expect(difference(obj2, obj1)).to.be.eql(["adblock_ext"]);
    })

    it('should compare multiple keys', () => {
        const obj1 = {"newDeviceTag":{"state":false,"tag":0, "test":[1,2,3]},"app":{"family":{"state":false,"mode":"native","setting":{"gamble":true,"apple_privacy_relay":true,"porn":true,"vpn":true,"doh":true}}},"device_service_scan":true,"ipv6in4":false,"safeSearch":{"state":false},"vulScan":false,"qos":{"state":false,"qdisc":"fq_codel"},"adblock":false,"vpn":{"netmask":"255.255.255.0","state":false,"externalPort":1194,"localPort":1194,"protocol":"udp","serverNetwork":"10.34.191.0"},"vpnClient":{"state":false},"doh":{"state":false},"unbound":{"state":false},"adblock_ext":{"userconfig":{"ads-adv":"on"},"fastmode":true},"monitor":true,"ntp_redirect":{"state":false},"dnsmasq":{"state":false},"family":false,"acl":true,"notify":{"state":1},"enhancedSpoof":false,"vpnClientInited":false,"shadowsocks":{"state":false},"scisurf":{"state":false},"externalAccess":{"state":false}};
        const obj2 = {"newDeviceTag":{"state":false,"tag":0, "test":[2,3]},"app":{"family":{"state":false,"mode":"native","setting":{"gamble":true,"apple_privacy_relay":true,"porn":true,"vpn":true,"doh":true}}},"device_service_scan":true,"ipv6in4":false,"safeSearch":{"state":false},"vulScan":false,"qos":{"state":true,"qdisc":"fq_codel"},"adblock":false,"vpn":{"netmask":"255.255.255.0","state":false,"externalPort":1194,"localPort":1194,"protocol":"udp","serverNetwork":"10.34.191.0"},"vpnClient":{"state":false},"doh":{"state":false},"unbound":{"state":false},"adblock_ext":{"userconfig":{"ads":"on"},"fastmode":true},"monitor":true,"ntp_redirect":{"state":false},"dnsmasq":{"state":true},"family":false,"acl":true,"notify":{"state":1},"enhancedSpoof":false,"vpnClientInited":false,"shadowsocks":{"state":false},"scisurf":{"state":false},"externalAccess":{"state":false}}
        expect(difference(obj2, obj1)).to.be.eql(['newDeviceTag', 'qos', 'adblock_ext', 'dnsmasq']);
    })

    it('should compare deleted keys', () => {
        const obj1 = {"newDeviceTag":{"state":false,"tag":0, "test":[1,2,3]},"shadowsocks":{"state":false},"scisurf":{"state":false},"externalAccess":{"state":false}};
        const obj2 = {"newDeviceTag":{"state":false,"tag":0},"shadowsocks":{"state":false},"scisurf":1,"externalAccess":{"state":false}, "options": {"ssl": true}, "monitor": true};
        expect(difference(obj2, obj1)).to.be.eql(['newDeviceTag', 'scisurf', 'options', 'monitor']);
    })

    it('should compare null', () => {
        const obj1 = {"newDeviceTag":{"state":false,"tag":0, "test":[1,2,3]},"shadowsocks":{"state":false},"scisurf":{"state":false},"externalAccess":{"state":false}};
        expect(difference(null, obj1)).to.be.eql(['newDeviceTag', 'shadowsocks', 'scisurf', 'externalAccess']);
        expect(difference({}, obj1)).to.be.eql(['newDeviceTag', 'shadowsocks', 'scisurf', 'externalAccess']);
        expect(difference({}, [])).to.be.eql([]);
        expect(difference(null, null)).to.be.eql([]);
        expect(difference(obj1, null)).to.be.eql(['newDeviceTag', 'shadowsocks', 'scisurf', 'externalAccess']);
    })

});

describe('Test versionCompare', () => {
    it('should compare versions', () => {
        expect(versionCompare("", "1.62")).to.be.true;
        expect(versionCompare("1.25", "1.62")).to.be.true;
        expect(versionCompare("1.64 (13)", "1.62")).to.be.false;
        expect(versionCompare("1.62 (13)", "1.62")).to.be.false;
        expect(versionCompare("1.62", "1.62")).to.be.false;
        expect(versionCompare("1.62.10", "1.62.4")).to.be.false;
    });

    it('should compare build numbers of equal versions', () => {
        expect(versionCompare("1.71-18", "1.71-41")).to.be.true;
        expect(versionCompare("1.71-41", "1.71-41")).to.be.false;
        expect(versionCompare("1.71-58", "1.71-41")).to.be.false;
        expect(versionCompare("1.71 (22)", "1.71 (23)")).to.be.true;
        expect(versionCompare("1.71 (23)", "1.71 (23)")).to.be.false;
        expect(versionCompare("2.13.0(116)", "2.13.0(121)")).to.be.true;
        expect(versionCompare("2.13.1(1)", "2.13.0(119)")).to.be.false;
        expect(versionCompare("1.70-99", "1.71-1")).to.be.true;
    });

    it('should ignore a build number only one side carries', () => {
        expect(versionCompare("1.71-18", "1.71")).to.be.false;
        expect(versionCompare("1.71", "1.71-41")).to.be.false;
        expect(versionCompare("4.15.0-70-generic", "4.15.0")).to.be.false;
    });
});

describe('Test isIpInSubnet', () => {
    it('matches by address family', () => {
        expect(isIpInSubnet('2001:db8:1::5', '2001:db8:1::/48')).to.be.true;
        expect(isIpInSubnet('2001:dead::1', '2001:db8:1::/48')).to.be.false;
        expect(isIpInSubnet('2607:f8b0:4004:c1b::64', '2a03:2880::/29')).to.be.false;
        expect(isIpInSubnet('10.1.2.3', '10.0.0.0/8')).to.be.true;
        expect(isIpInSubnet('11.1.2.3', '10.0.0.0/8')).to.be.false;
        expect(isIpInSubnet('2001:db8::1', '10.0.0.0/8')).to.be.false;
        expect(isIpInSubnet('32.1.13.184', '2001:db8::/32')).to.be.false;
    });

    it('treats a bare address as a host route and rejects invalid input', () => {
        expect(isIpInSubnet('192.0.2.1', '192.0.2.1')).to.be.true;
        expect(isIpInSubnet('192.0.2.2', '192.0.2.1')).to.be.false;
        expect(isIpInSubnet('192.0.2.1', 'not-a-subnet')).to.be.false;
        expect(isIpInSubnet('not-an-ip', '10.0.0.0/8')).to.be.false;
        expect(isIpInSubnet(undefined, '10.0.0.0/8')).to.be.false;
    });
});

describe('Test networkChanges', () => {
  const { networkChanges } = require('../util/util.js');
  const lan = (name, uuid, ipv4, intf) => ({ enabled: true, intf: [intf], ipv4, meta: { name, type: "lan", uuid } });
  const dhcp = (gateway) => ({ gateway, lease: 86400, range: { from: gateway, to: gateway.replace(/1$/, "254") } });
  const config = () => ({
    dhcp: { br0: dhcp("192.168.125.1"), br9: dhcp("10.253.243.1") },
    interface: {
      bridge: { br0: lan("LAN 1", "u-br0", "192.168.125.1/24", "eth0"), br9: lan("Test history LAN", "u-br9", "10.253.243.1/24", "eth0.4093") },
      phy: { eth0: { enabled: true, meta: { uuid: "u-eth0" } }, eth1: { dhcp: true, meta: { name: "ISP 1", type: "wan", uuid: "u-eth1" } } },
      vlan: { "eth0.4093": { enabled: true, intf: "eth0", meta: { uuid: "u-vlan" }, vid: 4093 } }
    }
  });

  it('should name a deleted LAN, and not the VLAN or port under it', () => {
    const next = config();
    delete next.dhcp.br9; delete next.interface.bridge.br9; delete next.interface.vlan["eth0.4093"];
    expect(networkChanges(config(), next)).to.eql({ removed: [{ intf: "br9", type: "lan", name: "Test history LAN", uuid: "u-br9" }] });
  });

  it('should name an added LAN', () => {
    const orig = config();
    delete orig.dhcp.br9; delete orig.interface.bridge.br9; delete orig.interface.vlan["eth0.4093"];
    expect(networkChanges(orig, config())).to.eql({ added: [{ intf: "br9", type: "lan", name: "Test history LAN", uuid: "u-br9" }] });
  });

  it('should list the changed fields of a network, its DHCP included', () => {
    const next = config();
    next.interface.bridge.br0.meta.name = "Home";
    next.dhcp.br9.lease = 3600;
    next.interface.phy.eth1.dhcp = false;
    expect(networkChanges(config(), next)).to.eql({ changed: [
      { intf: "br0", type: "lan", name: "Home", uuid: "u-br0", fields: ["meta"], oldName: "LAN 1" },
      { intf: "br9", type: "lan", name: "Test history LAN", uuid: "u-br9", fields: ["dhcp"] },
      { intf: "eth1", type: "wan", name: "ISP 1", uuid: "u-eth1", fields: ["dhcp"] },
    ] });
  });

  it('should count a per-network DNS section as the network\'s', () => {
    const orig = Object.assign(config(), { dns: { br0: { useNameserversFromWAN: true } } });
    const next = Object.assign(config(), { dns: { br0: { useNameserversFromWAN: false } } });
    expect(networkChanges(orig, next)).to.eql({ changed: [{ intf: "br0", type: "lan", name: "LAN 1", uuid: "u-br0", fields: ["dns"] }] });
  });

  it('should count a NAT entry and a move to another port as the network\'s', () => {
    const orig = Object.assign(config(), { nat: { "br0-eth1": { in: "br0", out: "eth1" } } });
    const next = Object.assign(config(), { nat: {} });
    next.interface.phy.eth2 = next.interface.phy.eth1; delete next.interface.phy.eth1;
    expect(networkChanges(orig, next)).to.eql({ changed: [
      { intf: "br0", type: "lan", name: "LAN 1", uuid: "u-br0", fields: ["nat"] },
      { intf: "eth2", type: "wan", name: "ISP 1", uuid: "u-eth1", fields: ["nat"], oldIntf: "eth1" },
    ] });
  });

  it('should not count a network given its uuid on the first save as added', () => {
    const orig = config();
    delete orig.interface.bridge.br0.meta.uuid; delete orig.interface.phy.eth1.meta.uuid;
    const next = config();
    next.dhcp.br0.lease = 3600;
    expect(networkChanges(orig, next)).to.eql({ changed: [{ intf: "br0", type: "lan", name: "LAN 1", uuid: "u-br0", fields: ["dhcp"] }] });
  });

  it('should count a WAN load-balance weight as the WAN\'s', () => {
    // as the App and firerouter's routing plugin write it
    const route = (w) => ({ routing: { global: { default: { type: "load_balance", nextHops: [{ viaIntf: "eth1", weight: w }, { viaIntf: "eth2", weight: 50 }] } } } });
    expect(networkChanges(Object.assign(config(), route(50)), Object.assign(config(), route(80)))).to.eql({ changed: [
      { intf: "eth1", type: "wan", name: "ISP 1", uuid: "u-eth1", fields: ["routing"] }] });
  });

  it('should count a switch to failover and the failover order as each WAN\'s', () => {
    const withWan2 = (routing) => {
      const c = Object.assign(config(), { routing: { global: { default: routing } } });
      c.interface.phy.eth2 = { dhcp: true, meta: { name: "ISP 2", type: "wan", uuid: "u-eth2" } };
      return c;
    };
    const lb = withWan2({ type: "load_balance", nextHops: [{ viaIntf: "eth1", weight: 50 }, { viaIntf: "eth2", weight: 50 }] });
    const failover = withWan2({ type: "primary_standby", viaIntf: "eth1", viaIntf2: "eth2", viaIntfs: ["eth1", "eth2"] });
    const swapped = withWan2({ type: "primary_standby", viaIntf: "eth2", viaIntf2: "eth1", viaIntfs: ["eth2", "eth1"] });
    const both = [
      { intf: "eth1", type: "wan", name: "ISP 1", uuid: "u-eth1", fields: ["routing"] },
      { intf: "eth2", type: "wan", name: "ISP 2", uuid: "u-eth2", fields: ["routing"] },
    ];
    expect(networkChanges(lb, failover)).to.eql({ changed: both });
    expect(networkChanges(failover, swapped)).to.eql({ changed: both });
  });

  it('should leave NAT to an added or removed LAN out of the WAN', () => {
    const orig = Object.assign(config(), { nat: { "br0-eth1": { in: "br0", out: "eth1" } } });
    const next = Object.assign(config(), { nat: { "br0-eth1": { in: "br0", out: "eth1" }, "br7-eth1": { in: "br7", out: "eth1" } } });
    next.interface.bridge.br7 = lan("Kids", "u-br7", "10.0.7.1/24", "eth0");
    expect(networkChanges(orig, next)).to.eql({ added: [{ intf: "br7", type: "lan", name: "Kids", uuid: "u-br7" }] });
  });

  it('should count a field set to false where it was missing', () => {
    const next = config();
    next.interface.phy.eth1.allowOnFirewall = false;
    expect(networkChanges(config(), next)).to.eql({ changed: [
      { intf: "eth1", type: "wan", name: "ISP 1", uuid: "u-eth1", fields: ["allowOnFirewall"] }] });
  });

  it('should tell a network removed from an interface name from the one added on it', () => {
    const next = config();
    next.interface.bridge.br9 = lan("Office", "u-office", "10.9.9.1/24", "eth0.4093");
    next.dhcp.br9 = dhcp("10.9.9.1");
    expect(networkChanges(config(), next)).to.eql({
      added: [{ intf: "br9", type: "lan", name: "Office", uuid: "u-office" }],
      removed: [{ intf: "br9", type: "lan", name: "Test history LAN", uuid: "u-br9" }],
    });
  });

  it('should return nothing when no network changed', () => {
    const next = config();
    next.interface.vlan["eth0.4093"].vid = 4094; // a link under a network, not a network
    expect(networkChanges(config(), next)).to.eql({});
    expect(networkChanges({}, {})).to.eql({});
    expect(networkChanges(null, undefined)).to.eql({});
  });
});

describe('Test withoutNewUuids', () => {
  const { withoutNewUuids } = require('../util/util.js');

  it('should drop only the uuids given to networks saved without one', () => {
    const orig = { interface: { bridge: { br0: { meta: { name: "LAN" } } }, phy: { eth0: { meta: { uuid: "u-eth0" } } } } };
    const value = { interface: { bridge: { br0: { meta: { name: "LAN", uuid: "new" } }, br1: { meta: { uuid: "u-br1" } } }, phy: { eth0: { meta: { uuid: "u-eth0" } } } }, ts: 1 };
    expect(withoutNewUuids(value, orig)).to.eql({ interface: { bridge: { br0: { meta: { name: "LAN" } }, br1: { meta: { uuid: "u-br1" } } }, phy: { eth0: { meta: { uuid: "u-eth0" } } } }, ts: 1 });
    expect(value.interface.bridge.br0.meta.uuid).to.equal("new"); // the request is left as sent
  });
});

describe('Test requestRefIds', () => {
  const { requestRefIds } = require('../util/util.js');
  const isMac = mac => /^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$/.test(mac);
  // the parsers netbot passes, rule enforcement's own
  const Policy = require('../alarm/Policy.js');
  const parsers = { isMac, tag: str => Policy.parseTagStr(str), devicePort: t => require('../alarm/PolicyManager2.js').prototype.parseDevicePortRule(t) };
  const none = { host: [], tag: [], policy: [], alarm: [], network: [], category: [] };

  it('should read a rule\'s devices and groups', () => {
    expect(requestRefIds('policy:create', '0.0.0.0', { tag: ['tag:33', 'intf:u1'], scope: ['aa:bb:cc:dd:ee:ff'] }, parsers))
      .to.eql(Object.assign({}, none, { host: ['AA:BB:CC:DD:EE:FF'], tag: ['33'], network: ['u1'] }));
  });

  it('should read networks and target lists', () => {
    expect(requestRefIds('policy', 'network:u2', { monitor: true }, parsers).network).to.eql(['u2']);
    expect(requestRefIds('policy:create', '0.0.0.0', { type: 'dns', target: 'x.com', action: 'route', wanUUID: 'u3' }, parsers).network).to.eql(['u3']);
    expect(requestRefIds('policy:create', '0.0.0.0', { type: 'dns', target: 'x.com', action: 'route', wanUUID: 'VC:p1' }, parsers).network).to.eql([]);
    expect(requestRefIds('policy:create', '0.0.0.0', { type: 'category', target: 'c1', action: 'block' }, parsers).category).to.eql(['c1']);
    expect(requestRefIds('removeCustomizedCategory', '0.0.0.0', { category: 'c2' }, parsers).category).to.eql(['c2']);
    expect(requestRefIds('updateIncludedElements', '0.0.0.0', { category: 'c3', elements: [] }, parsers).category).to.eql(['c3']);
  });

  it('should read rule ids, including a batch', () => {
    expect(requestRefIds('policy:delete', '0.0.0.0', { policyIDs: ['1', 2] }, parsers).policy).to.eql(['1', '2']);
    expect(requestRefIds('policy:update', '0.0.0.0', { pid: '3', action: 'block' }, parsers).policy).to.eql(['3']);
    expect(requestRefIds('policy:batch', '0.0.0.0', { actions: { delete: [{ pid: '4' }], update: ['5'] } }, parsers).policy).to.eql(['4', '5']);
  });

  it('should read tag, device and alarm ids by item', () => {
    expect(requestRefIds('tag:remove', '0.0.0.0', { uid: 34 }, parsers).tag).to.eql(['34']);
    expect(requestRefIds('tag', '35', { name: 'Kids' }, parsers).tag).to.eql(['35']);
    expect(requestRefIds('host:delete', '0.0.0.0', { mac: 'aa:bb:cc:dd:ee:01' }, parsers).host).to.eql(['AA:BB:CC:DD:EE:01']);
    expect(requestRefIds('alarm:delete', '0.0.0.0', { alarmIDs: ['7', '8'] }, parsers).alarm).to.eql(['7', '8']);
    expect(requestRefIds('policy', 'tag:36', { adblock: true }, parsers).tag).to.eql(['36']);
  });

  it('should read group membership and a port forward device', () => {
    expect(requestRefIds('policy', 'aa:bb:cc:dd:ee:ff', { tags: ['36', 37], userTags: ['tag:38'] }, parsers))
      .to.eql(Object.assign({}, none, { host: ['AA:BB:CC:DD:EE:FF'], tag: ['36', '37', '38'] }));
    expect(requestRefIds('policy', '0.0.0.0', { portforward: { dport: '80', toMac: 'aa:bb:cc:dd:ee:01' } }, parsers).host).to.eql(['AA:BB:CC:DD:EE:01']);
  });

  it('should read every rule tag prefix and a rule target that names a device or group', () => {
    expect(requestRefIds('policy:create', '0.0.0.0', { tag: ['userTag:40', 'deviceTag:41', 'ssidTag:42'] }, parsers).tag).to.eql(['40', '41', '42']);
    expect(requestRefIds('policy:create', '0.0.0.0', { type: 'mac', target: 'aa:bb:cc:dd:ee:02' }, parsers).host).to.eql(['AA:BB:CC:DD:EE:02']);
    expect(requestRefIds('policy:create', '0.0.0.0', { type: 'devicePort', target: 'aa:bb:cc:dd:ee:03:443:tcp' }, parsers).host).to.eql(['AA:BB:CC:DD:EE:03']);
    expect(requestRefIds('policy:create', '0.0.0.0', { type: 'devicePort', target: 'aa:bb:cc:dd:ee:03' }, parsers).host).to.eql([]);
    expect(requestRefIds('policy:create', '0.0.0.0', { type: 'device', target: 'aa:bb:cc:dd:ee:0a', targets: ['aa:bb:cc:dd:ee:0b'] }, parsers).host).to.eql(['AA:BB:CC:DD:EE:0A', 'AA:BB:CC:DD:EE:0B']);
    expect(requestRefIds('policy:create', '0.0.0.0', { pid: '12', type: 'dns', target: 'x.com' }, parsers).policy).to.eql([]); // a copied rule's pid
    expect(requestRefIds('policy:create', '0.0.0.0', { type: 'tag', target: '43' }, parsers).tag).to.eql(['43']);
    expect(requestRefIds('policy:create', '0.0.0.0', { type: 'dns', target: 'aa:bb:cc:dd:ee:04' }, parsers).host).to.eql([]);
  });

  it('should read the rules a batch creates or changes', () => {
    const ids = requestRefIds('policy:batch', '0.0.0.0', { actions: { create: [{ type: 'dns', target: 'x.com', scope: ['aa:bb:cc:dd:ee:05'] }], update: [{ pid: '6', tag: ['tag:44'] }] } }, parsers);
    expect(ids).to.eql(Object.assign({}, none, { host: ['AA:BB:CC:DD:EE:05'], tag: ['44'], policy: ['6'] }));
  });

  it('should read the scope an alarm rule is set to, device lists and a device mute', () => {
    expect(requestRefIds('alarm:block', '0.0.0.0', { alarmID: '9', info: { device: 'aa:bb:cc:dd:ee:06', userTag: '45' } }, parsers))
      .to.eql(Object.assign({}, none, { host: ['AA:BB:CC:DD:EE:06'], tag: ['45'], alarm: ['9'] }));
    expect(requestRefIds('alarm:allow', '0.0.0.0', { alarmID: '10', info: { tag: ['tag:46', 'userTag:47'] } }, parsers).tag).to.eql(['46', '47']);
    expect(requestRefIds('alarm:block', '0.0.0.0', { alarmID: '11', info: { type: 'devicePort', target: 'aa:bb:cc:dd:ee:0c:22:tcp' } }, parsers).host).to.eql(['AA:BB:CC:DD:EE:0C']);
    expect(requestRefIds('setManualSpoof', '0.0.0.0', { mac: 'aa:bb:cc:dd:ee:0d', manualSpoof: true }, parsers).host).to.eql(['AA:BB:CC:DD:EE:0D']);
    // host:create sends the device under host
    expect(requestRefIds('host:create', '0.0.0.0', { host: { mac: 'aa:bb:cc:dd:ee:0e', name: 'printer' } }, parsers).host).to.eql(['AA:BB:CC:DD:EE:0E']);
    expect(requestRefIds('staBssSteer', '0.0.0.0', { staMAC: 'aa:bb:cc:dd:ee:0e' }, parsers).host).to.eql(['AA:BB:CC:DD:EE:0E']);
    expect(requestRefIds('host:identify', '0.0.0.0', { mac: ['aa:bb:cc:dd:ee:07', 'aa:bb:cc:dd:ee:08'] }, parsers).host).to.eql(['AA:BB:CC:DD:EE:07', 'AA:BB:CC:DD:EE:08']);
    expect(requestRefIds('exception:create', '0.0.0.0', { type: 'ALARM_INTEL', 'p.tag.ids': ['48'], 'p.utag.ids': ['49'] }, parsers).tag).to.have.members(['48', '49']);
    expect(requestRefIds('exception:create', '0.0.0.0', { type: 'ALARM_NEW_DEVICE', 'p.device.mac': 'aa:bb:cc:dd:ee:09' }, parsers).host).to.eql(['AA:BB:CC:DD:EE:09']);
  });

  it('should ignore ids under other items and odd values', () => {
    expect(requestRefIds('enableFeature', '0.0.0.0', { featureName: 'adblock', uid: 1, mac: 'x', pid: 2 }, parsers)).to.eql(none);
    expect(requestRefIds('host:delete', undefined, 'not an object', parsers)).to.eql(none);
  });
});
