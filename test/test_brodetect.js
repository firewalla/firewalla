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

'use strict'

let chai = require('chai');
let expect = chai.expect;

const log = require('../net2/logger.js')(__filename);
let bro, conntrack
const execAsync = require('child-process-promise').exec;
const fireRouter = require('../net2/FireRouter.js')
const sysManager = require('../net2/SysManager.js');
const IntelTool = require('../net2/IntelTool.js')
const intelTool = new IntelTool()
const DNSTool = require('../net2/DNSTool.js')
const dnsTool = new DNSTool()
const rclient = require('../util/redis_manager.js').getRedisClient();
const Constants = require('../net2/Constants.js');
const broDetect = require('../net2/BroDetect.js');
const CategoryUpdater = require('../control/CategoryUpdater.js');
const categoryUpdater = new CategoryUpdater();
const DomainTrie = require('../util/DomainTrie.js');
const HostManager = require('../net2/HostManager.js');
const hostManager = new HostManager();

describe('test process conn data', function(){
  this.timeout(35000);

  before(async() => {
    bro = require("../net2/BroDetect.js");
    conntrack = require('../net2/Conntrack.js');
    categoryUpdater.domainPatternTrie = new DomainTrie();
    categoryUpdater.categoryWithPattern = new Set();

    await fireRouter.waitTillReady()
    await sysManager.updateAsync();
  })

  afterEach(() => {
    // source port 9999 for test
  });

  // test this first so activeMac is empty
  it('should not update device active ts if source byte is 0', async() => {
    const hosts = await hostManager.getHostsAsync()
    if (!hosts.length) throw new Error('No hosts found')

    const data = {ts:Date.now(), 'id.orig_h':hosts[0].o.ipv4, 'id.orig_p':57900, 'id.resp_h':"44.242.88.88", 'id.resp_p':8890, proto:"udp", duration:0.3, orig_bytes:0, resp_bytes:674, conn_state:"SF", local_orig:true, local_resp:false, missed_bytes:0, history:"ShADadFf", orig_pkts:0, orig_ip_bytes:403, resp_pkts:4, resp_ip_bytes:890, orig_l2_addr:hosts[0].o.mac, resp_l2_addr:"20:6d:31:01:2b:40" };
    await bro.processConnData(JSON.stringify(data), false);
    expect(bro.activeMac).to.not.have.property(hosts[0].o.mac)

    if (hosts.length < 2) throw new Error('At least 2 hosts required')

    // local flow, on saving with dest device key, activeMac should not be updated
    Object.assign(data, {
      'id.resp_h': hosts[1].o.ipv4,
      resp_l2_addr: hosts[1].o.mac,
      local_resp: true,
      orig_bytes: 100,
      orig_pkts: 4,
      resp_bytes: 0,
      resp_pkts: 0,
      bridge: true,
    })
    await bro.processConnData(JSON.stringify(data), false);
    expect(bro.activeMac).to.have.property(hosts[0].o.mac)
    expect(bro.activeMac).to.not.have.property(hosts[1].o.mac)
  })

  it('should validate conn data', async () => {
    const data = {"ts":1710209544.631895,"uid":"CTPhHjfLC1DepnDF3","id.orig_h":"192.168.1.201","id.orig_p":57985,"id.resp_h":"44.242.60.85","id.resp_p":80,"proto":"tcp","service":"http","duration":0.34476304054260254,"orig_bytes":79,"resp_bytes":674,"conn_state":"SF","local_orig":true,"local_resp":false,"missed_bytes":0,"history":"ShADadFf","orig_pkts":6,"orig_ip_bytes":403,"resp_pkts":4,"resp_ip_bytes":890,"orig_l2_addr":"68:da:73:ac:ff:ff","resp_l2_addr":"20:6d:31:01:bb:bb"};
    const valid = await bro.validateConnData(data);
    expect(valid).to.equal(true);
  });


  it('should processConnData', async() => {
    const intf = sysManager.getInterface("eth0");
    const data = `{"ts":1710209544.631895,"uid":"CTPhHjfLC1DepnDF3","id.orig_h":"${intf.ip_address}","id.orig_p":57985,"id.resp_h":"44.242.60.85","id.resp_p":80,"proto":"tcp","service":"http","duration":0.34476304054260254,"orig_bytes":79,"resp_bytes":674,"conn_state":"SF","local_orig":true,"local_resp":false,"missed_bytes":0,"history":"ShADadFf","orig_pkts":6,"orig_ip_bytes":403,"resp_pkts":4,"resp_ip_bytes":890,"orig_l2_addr":"${intf.mac_address}","resp_l2_addr":"20:6d:31:01:2b:40"}`;
    intf.uuid = "fake"
    sysManager.ipIntfCache.set(intf.ip_address, intf)
    await conntrack.setConnEntries(intf.ip_address, 57985, "44.242.60.85", "80", "tcp", {host:"fake", apid: 88, rpid: 99, proto: 'ssl', ip: '8.8.8.1'}, 600);
    await bro.processConnData(data, false);

    const result = await execAsync(`redis-cli zrevrange flow:conn:in:${intf.mac_address.toUpperCase()} 0 0`);
    const flows = result.stdout.trim();
    expect(JSON.parse(flows).apid).to.equal(88);
    expect(JSON.parse(flows).rpid).to.equal(99);
  });

  it('should processConnData w/o conn info', async() => {
    const intf = sysManager.getInterface("eth0");
    const data = `{"ts":1710209544.631895,"uid":"CTPhHjfLC1DepnDF3","id.orig_h":"${intf.ip_address}","id.orig_p":57900,"id.resp_h":"44.242.88.88","id.resp_p":8890,"proto":"tcp","service":"http","duration":0.34476304054260254,"orig_bytes":79,"resp_bytes":674,"conn_state":"SF","local_orig":true,"local_resp":false,"missed_bytes":0,"history":"ShADadFf","orig_pkts":6,"orig_ip_bytes":403,"resp_pkts":4,"resp_ip_bytes":890,"orig_l2_addr":"${intf.mac_address}","resp_l2_addr":"20:6d:31:01:2b:40"}`;
    intf.uuid = "fake"
    sysManager.ipIntfCache.set(intf.ip_address, intf)
    await bro.processConnData(data, false);

    const result = await execAsync(`redis-cli zrevrange flow:conn:in:${intf.mac_address.toUpperCase()} 0 0`);
    const flows = result.stdout.trim();
    expect(JSON.parse(flows).dh).to.equal('44.242.88.88');
    expect(JSON.parse(flows).apid).to.be.undefined;
    expect(JSON.parse(flows).rpid).to.be.undefined;
  });

  it('should bake the security category onto the flow', async() => {
    const DestIPFoundHook = require('../hook/DestIPFoundHook.js');
    const appendNewFlow = DestIPFoundHook.prototype.appendNewFlow;
    const intf = sysManager.getInterface("eth0");
    const key = `flow:conn:in:${intf.mac_address.toUpperCase()}`;
    const newest = async () => JSON.parse((await rclient.zrevrangeAsync(key, 0, 0))[0]);
    const conn = (dest, port) => `{"ts":${Date.now()/1000},"uid":"CUnitTestIntelCat","id.orig_h":"${intf.ip_address}","id.orig_p":${port},"id.resp_h":"${dest}","id.resp_p":443,"proto":"tcp","service":"ssl","duration":0.3,"orig_bytes":79,"resp_bytes":674,"conn_state":"SF","local_orig":true,"local_resp":false,"missed_bytes":0,"history":"ShADadFf","orig_pkts":6,"orig_ip_bytes":403,"resp_pkts":4,"resp_ip_bytes":890,"orig_l2_addr":"${intf.mac_address}","resp_l2_addr":"00:00:5e:00:53:01"}`;
    intf.uuid = "fake"
    sysManager.ipIntfCache.set(intf.ip_address, intf)

    try {
      // with no conn entry the flow is taken as blocked and not written
      await conntrack.setConnEntries(intf.ip_address, 57910, "203.0.113.20", "443", "tcp", {proto: 'ssl'}, 600);
      await conntrack.setConnEntries(intf.ip_address, 57911, "203.0.113.21", "443", "tcp", {proto: 'ssl'}, 600);

      DestIPFoundHook.prototype.appendNewFlow = async () => ({category: 'intel', cc: '["attackpage","phishing"]'});
      await bro.processConnData(conn('203.0.113.20', 57910), false);
      let flow = await newest();
      expect(flow.dh).to.equal('203.0.113.20');
      expect(intelTool.numberToCategory(flow.c)).to.equal('intel');
      expect(flow.cc).to.equal('phishing');

      DestIPFoundHook.prototype.appendNewFlow = async () => ({category: 'porn', cc: '["phishing"]'});
      await bro.processConnData(conn('203.0.113.21', 57911), false);
      flow = await newest();
      expect(flow.dh).to.equal('203.0.113.21');
      expect(flow.cc).to.be.undefined;
    } finally {
      DestIPFoundHook.prototype.appendNewFlow = appendNewFlow;
    }
  });

  it('processHttpData should remove domain info on http connect', async() => {
    const data = '{"ts":1728719301,"uid":"COBkiT1UEOCvOOKzn6","id.orig_h":"192.168.1.100","id.orig_p":50000,"id.resp_h":"192.168.2.1","id.resp_p":8888,"trans_depth":1,"method":"CONNECT","host":"www.random.org","uri":"www.random.org:443","version":"1.1","user_agent":"curl/8.10.1","request_body_len":0,"response_body_len":0,"status_code":200,"status_msg":"OK","tags":[],"proxied":["PROXY-CONNECTION -> Keep-Alive"]}'
    const ip = '192.168.2.1'
    const host = 'www.random.org'

    await conntrack.setConnEntries('192.168.1.100', 50000, '192.168.2.1', 8888, 'tcp', {host:'unit.test'});
    await rclient.hmsetAsync(intelTool.getSSLCertKey(ip), {host:'unit.test'})
    await intelTool.addIntel(ip, {host, sslHost:host, dnsHost:host, category: 'ut'})
    await dnsTool.addDns(ip, host)
    await dnsTool.addReverseDns(host, [ip])

    await bro.processHttpData(data, false);

    expect(await conntrack.getConnEntries('192.168.1.100', 50000, '192.168.2.1', 8888, 'tcp')).to.not.exist
    expect(await rclient.hgetallAsync(intelTool.getSSLCertKey(ip))).to.not.exist
    expect(await dnsTool.getDns(ip)).to.not.exist
    expect(await dnsTool.getIPsByDomain(host)).to.be.an('array').that.not.include(ip)
    const intel = await intelTool.getIntel(ip)
    expect(intel.host).to.not.exist
    expect(intel.sslHost).to.not.exist
    expect(intel.dnsHost).to.not.exist
    expect(intel.category).to.not.exist
  });

  it.skip('processSignatureData should ', async() => {
    const data = '{"ts":1759056399.516877,"uid":"C9T2j44J5SZt1jaDae","src_addr":"192.168.159.239","src_port":58193,"dst_addr":"54.245.196.33","dst_port":53043,"note":"Signatures::Sensitive_Signature","sig_id":"roblox-sig","event_msg":"192.168.159.239: Possible Roblox UDP traffic (client->server)","sub_msg":"..."}'
    const ip = '54.245.196.33'

    categoryUpdater.isActivated = (category)=>{return true};
    await bro.processSignatureData(data);
  });

  describe('_dropLocalSameNetworkFlow', () => {
    // Same/unknown stpPort: keep the bridge flow, drop zeek's copy (original behavior)
    it('same stpPort, bridge=false -> drop (zeek copy)', () => {
      expect(bro._dropLocalSameNetworkFlow(false, 'eth1', 'eth1')).to.equal(true);
    });
    it('same stpPort, bridge=true -> keep (AP/switch copy)', () => {
      expect(bro._dropLocalSameNetworkFlow(true, 'eth1', 'eth1')).to.equal(false);
    });

    // Different stpPort: router is common ancestor; keep zeek's copy, drop the bridge copy
    it('different stpPort, bridge=false -> keep (zeek copy)', () => {
      expect(bro._dropLocalSameNetworkFlow(false, 'eth1', 'eth2')).to.equal(false);
    });
    it('different stpPort, bridge=true -> drop (AP duplicate)', () => {
      expect(bro._dropLocalSameNetworkFlow(true, 'eth1', 'eth2')).to.equal(true);
    });

    // Unknown stpPort: fall back to original behavior
    it('srcStpPort unknown, bridge=false -> drop', () => {
      expect(bro._dropLocalSameNetworkFlow(false, null, 'eth1')).to.equal(true);
    });
    it('dstStpPort unknown, bridge=false -> drop', () => {
      expect(bro._dropLocalSameNetworkFlow(false, 'eth1', null)).to.equal(true);
    });
    it('both stpPort unknown, bridge=true -> keep', () => {
      expect(bro._dropLocalSameNetworkFlow(true, null, null)).to.equal(false);
    });
  });

});

// pure function, no redis, no fixtures - kept outside the describe above whose before()
// runs fireRouter.waitTillReady()/sysManager.updateAsync(), which this doesn't need
describe('_isBlockedUDPFlow', () => {
  it('local flow with bpid marker -> blocked', () => {
    expect(broDetect._isBlockedUDPFlow({ [Constants.REDIS_HKEY_CONN_BPID]: '42' }, undefined, true)).to.equal(true);
  });
  it('local flow with no conn entry -> not blocked (40bcfbd33 regression guard)', () => {
    expect(broDetect._isBlockedUDPFlow(null, undefined, true)).to.equal(false);
  });
  it('local flow with unrelated conn entry -> not blocked', () => {
    expect(broDetect._isBlockedUDPFlow({ apid: '7' }, undefined, true)).to.equal(false);
  });
  it('bpid sentinel value 0 (number) -> blocked, presence not truthiness', () => {
    expect(broDetect._isBlockedUDPFlow({ [Constants.REDIS_HKEY_CONN_BPID]: 0 }, undefined, true)).to.equal(true);
  });
  it('bpid sentinel value "0" (string, as redis returns) -> blocked, presence not truthiness', () => {
    expect(broDetect._isBlockedUDPFlow({ [Constants.REDIS_HKEY_CONN_BPID]: '0' }, undefined, true)).to.equal(true);
  });
  it('non-local flow with bpid marker overrides a stale oIntf -> blocked', () => {
    expect(broDetect._isBlockedUDPFlow({ [Constants.REDIS_HKEY_CONN_BPID]: '42', oIntf: 'abcd1234' }, 'abcd1234', false)).to.equal(true);
  });
  it('non-local flow, allowed WAN flow with oIntf -> not blocked', () => {
    expect(broDetect._isBlockedUDPFlow({ oIntf: 'abcd1234' }, 'abcd1234', false)).to.equal(false);
  });
  it('non-local flow with no conn entry and no outIntfId -> blocked (legacy fallback)', () => {
    expect(broDetect._isBlockedUDPFlow(null, undefined, false)).to.equal(true);
  });

  describe('bpidts aging (stale marker no longer suppresses forever)', () => {
    it('fresh bpidts within the window -> still blocked', () => {
      const bpidts = Date.now() / 1000 - 10;
      expect(broDetect._isBlockedUDPFlow({ [Constants.REDIS_HKEY_CONN_BPID]: '42', [Constants.REDIS_HKEY_CONN_BPID_TS]: bpidts }, undefined, true)).to.equal(true);
    });
    it('local flow, bpidts older than the max age -> marker is stale, falls back to localFlow=false', () => {
      const bpidts = Date.now() / 1000 - 1000;
      expect(broDetect._isBlockedUDPFlow({ [Constants.REDIS_HKEY_CONN_BPID]: '42', [Constants.REDIS_HKEY_CONN_BPID_TS]: bpidts }, undefined, true)).to.equal(false);
    });
    it('non-local flow, bpidts older than the max age, oIntf present -> stale marker no longer overrides an allowed flow', () => {
      const bpidts = Date.now() / 1000 - 1000;
      expect(broDetect._isBlockedUDPFlow({ [Constants.REDIS_HKEY_CONN_BPID]: '42', [Constants.REDIS_HKEY_CONN_BPID_TS]: bpidts, oIntf: 'abcd1234' }, 'abcd1234', false)).to.equal(false);
    });
    it('non-local flow, bpidts older than the max age, no oIntf -> falls through to the legacy fallback, still blocked', () => {
      const bpidts = Date.now() / 1000 - 1000;
      expect(broDetect._isBlockedUDPFlow({ [Constants.REDIS_HKEY_CONN_BPID]: '42', [Constants.REDIS_HKEY_CONN_BPID_TS]: bpidts }, undefined, false)).to.equal(true);
    });
  });
});

describe('processNoticeData port scan device', function () {
  this.timeout(30000);

  const fc = require('../net2/config.js');
  const broNotice = require('../extension/bro/BroNotice.js');
  // documentation addresses, outside every subnet of a box
  const KNOWN = '2001:db8:6151::10';
  const UNKNOWN = '2001:db8:6151::20';
  const TARGET = 'fe80::200:5eff:fe00:5301';
  let processNotice;
  let captured;

  function portScan(src, dst) {
    return JSON.stringify({
      ts: Date.now() / 1000, note: 'Scan::Port_Scan',
      msg: `${src} scanned at least 18 unique ports of host ${dst} in 1m6s`,
      sub: 'remote', src, dst, actions: ['Notice::ACTION_LOG'], suppress_for: 3600.0,
    });
  }

  before(async function () {
    await fireRouter.waitTillReady();
    await sysManager.updateAsync();
    if (!fc.isFeatureOn('cyber_security')) this.skip();

    const hosts = await hostManager.getHostsAsync();
    const host = hosts.find(h => h.o.mac && !sysManager.isMyMac(h.o.mac));
    if (!host) this.skip();
    // a device seen on the LAN at an address from a prefix the box no longer has
    await rclient.hmsetAsync(`host:ip6:${KNOWN}`, { mac: host.o.mac });
    await rclient.expireAsync(`host:ip6:${KNOWN}`, 120);

    processNotice = broNotice.processNotice;
    broNotice.processNotice = async (alarm) => { captured = alarm; return null; };
  });

  after(async function () {
    if (processNotice) broNotice.processNotice = processNotice;
    await rclient.unlinkAsync(`host:ip6:${KNOWN}`);
  });

  beforeEach(() => { captured = null; });

  it('files the alarm under a known device whose address is outside the box subnets', async function () {
    expect(sysManager.isLocalIP(KNOWN)).to.equal(false);
    await broDetect.processNoticeData(portScan(KNOWN, TARGET));

    expect(captured['p.device.ip']).to.equal(KNOWN);
    expect(captured['p.dest.ip']).to.equal(TARGET);
  });

  it('files the alarm under the target when the scanner is unknown', async function () {
    await broDetect.processNoticeData(portScan(UNKNOWN, TARGET));

    expect(captured['p.device.ip']).to.equal(TARGET);
    expect(captured['p.dest.ip']).to.equal(UNKNOWN);
  });
});

describe('processDnsData answer limit', function () {
  this.timeout(35000);

  const stubbed = [];
  let dnsWrites, reverseWrites, connWrites, savedAnswers, queryId = 0;

  function stub(object, name, replacement) {
    stubbed.push([object, name, object[name], Object.prototype.hasOwnProperty.call(object, name)]);
    object[name] = replacement;
  }

  before(async () => {
    await fireRouter.waitTillReady();
    await sysManager.updateAsync();
    const conntrack = require('../net2/Conntrack.js');
    stub(DNSTool.prototype, 'addDns', async (ip, domain) => { dnsWrites.push(`${ip} ${domain}`) });
    stub(DNSTool.prototype, 'addReverseDns', async (domain, ips) => { reverseWrites.push([domain, ips.length]) });
    stub(conntrack, 'setConnEntries', async () => { connWrites++ });
    stub(broDetect, 'saveDNSFlow', async (obj) => { savedAnswers = obj.answers });
  });
  after(() => {
    for (const [object, name, original, isOwn] of stubbed) {
      if (isOwn) object[name] = original;
      else delete object[name];
    }
  });
  beforeEach(() => {
    dnsWrites = [];
    reverseWrites = [];
    connWrites = 0;
  });

  const names = (count) => Array.from({ length: count }, (_, i) => `c${i}.zz-test.example.com`);
  const ips = (count) => Array.from({ length: count }, (_, i) => `198.51.${Math.floor(i / 250)}.${i % 250 + 1}`);
  const process = (answers, extra = {}) => broDetect.processDnsData(JSON.stringify(Object.assign({
    'id.orig_h': '192.0.2.10', 'id.resp_h': '192.0.2.53', 'id.resp_p': 53, orig_l2_addr: '02:00:00:00:00:01',
    query: `q${queryId++}.zz-test.example.com`, qtype: 1, qtype_name: 'A', answers
  }, extra)));

  it('saves every pair of a normal response, in order', async () => {
    const answers = names(2).concat(ips(3));
    await process(answers);
    expect(savedAnswers).to.deep.equal(answers);
    expect(dnsWrites).to.have.length(9); // 3 addresses, each under the query and 2 cnames
    expect(reverseWrites.map(w => w[1])).to.deep.equal([3, 3, 3]);
    expect(connWrites).to.equal(3);
  });

  it('keeps a response that is exactly at the limit', async () => {
    const answers = names(16).concat(ips(64));
    await process(answers);
    expect(savedAnswers).to.deep.equal(answers);
  });

  it('caps the addresses and names of an oversized response', async () => {
    await process(names(300).concat(ips(300)));
    expect(savedAnswers).to.deep.equal(names(16).concat(ips(64)));
    expect(dnsWrites).to.have.length(64 * 17);
    expect(reverseWrites).to.have.length(17);
    expect(connWrites).to.equal(64);
  });

  it('keeps the addresses when too many names come first, and the names when addresses do', async () => {
    await process(names(500).concat(ips(2)));
    expect(savedAnswers).to.have.length(18);
    await process(ips(500).concat(names(2)));
    expect(savedAnswers).to.have.length(66);
  });

  it('caps the names of a reverse lookup', async () => {
    await process(names(300), { query: '7.100.51.198.in-addr.arpa', qtype: 12, qtype_name: 'PTR' });
    expect(dnsWrites).to.have.length(16);
    expect(reverseWrites).to.have.length(16);
  });
});
