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

const PolicyManager2 = require('../alarm/PolicyManager2.js');
const Policy = require('../alarm/Policy.js');
const Alarm = require('../alarm/Alarm.js');

const domainBlock = require('../control/DomainBlock.js');
const cloudcache = require('../extension/cloudcache/cloudcache');
const DNSMASQ = require('../extension/dnsmasq/dnsmasq.js');
const dnsmasq = new DNSMASQ();
const Bypass = require('../control/Bypass.js');
const Tag = require('../net2/Tag.js');
const { isDomainTargetValid } = require('../util/util.js');

const log = require('../net2/logger.js')(__filename);

describe('Test policy filter', function(){
    this.timeout(30000);
    let policyRules = [];

    before((done) => {
      const content = [
        {
          type: 'mac', action: 'block', direction: 'bidirection',
          timestamp: '1698162755.296', pid: '21', activatedTime: '1709174627.5555'
        },
        {
          type: 'intranet', action: 'block', direction: 'bidirection',
          timestamp: '1709176426.57', pid: '19', activatedTime: '1709174626.604'
        },
        {
          type: 'intranet', action: 'block', direction: 'outbound',
          timestamp: '1709144626.57', pid: '119', activatedTime: '1709174626.604'
        },
        {
          type: 'mac', action: 'allow', direction: 'bidirection',
          timestamp: '1708675027.46', pid: '3220', upnp: 1
        },
        {
          type: 'mac', action: 'block', direction: 'outbound', 
          timestamp: '1709144610.61', pid: '29',
        },
        {
          type: 'country', action: 'allow', direction: 'inbound',
          timestamp: '1701206563.059', pid: '1772', activatedTime: '1701226566.891'
        },
        {
          type: 'intranet', action: 'allow', direction: 'bidirection',
          timestamp: '1700055205.116', pid: '139', activatedTime: '1709174626.604'
        },
        {
          type: 'mac', action: 'qos', direction: 'bidirection',
          trafficDirection: 'upload', target: '20:6D:31:EF:FF:35',
          timestamp: '1646757685.122', activatedTime: '1646357685.296', pid: '1449'
        },
        {
          type: 'mac', action: 'allow', direction: 'inbound',
          timestamp: '1709174625.57', pid: '156', activatedTime: '1709174625.604'
        },
        {
          type: 'intranet', action: 'allow', direction: 'inbound',
          timestamp: '1709174626.57', pid: '159', activatedTime: '1709174626.604'
        },
        {
          type: 'dns', action: 'block', category: 'intel', direction: 'bidirection',
          timestamp: '1637111227.929', activatedTime: '1637229228.76', pid: '1484'
        },
        {
          type: 'intranet', action: 'allow', direction: 'outbound',
          timestamp: '1709164626.57', pid: '149', activatedTime: '1709174626.604'
        },
        {
          type: 'mac', action: 'allow', direction: 'outbound',
          timestamp: '1709179626.57', pid: '1687', activatedTime: '1700011206.375'
        },
        {
          type: 'device', action: 'allow', direction: 'inbound',
          timestamp: '1699077479.42', pid: '1585', activatedTime: '1699077980.017'
        },
        {
          type: 'mac', action: 'block', direction: 'inbound',
          timestamp: '1709174626.57', pid: '22', activatedTime: '1709174627.5555'
        },
        {
          type: 'remotePort', direction: 'outbound', action: 'allow',
          timestamp: '1648018597.597', pid: '1436',
        },
        {
          type: 'country', action: 'route', routeType: 'hard', 'wanUUID': 'uuid', 
          timestamp: '1642562789.692', activatedTime: '1642562789.313', pid: '1457'
        },
        {
          type: 'mac', action: 'block', direction: 'inbound',
          timestamp: '1709221626.61', pid: '87', activatedTime: '1709221626.991'
        },
        {
          type: 'intranet', action: 'block', direction: 'inbound',
          timestamp: '1708210800.61', pid: '129', activatedTime: '1709174626.604'
        },
        {
          type: 'mac', action: 'allow', direction: 'inbound',
          timestamp: '1708675108.753', pid: '3212'
        },
        {
          type: 'ip', action: 'block', direction: 'bidirection',
          timestamp: '1628152313.054', pid: '1508',
          trust: false, target: '117.136.8.132', upnp: false, 
          target_name: '117.136.8.132', dnsmasq_only: false
        },
        {
          type: 'category', action: 'allow', direction: 'inbound',
          timestamp: '1701226563.123', pid: '1773', activatedTime: '1701226571.035'
        }
      ];
      policyRules = content.map(r => {
        return new Policy(r);
      });

      policyRules.sort((a, b) => {
        return b.timestamp - a.timestamp;
      })

      done();
    });
  
    after((done) => {
      done();
    });
  
    it('should split policy rules', async()=> {
      const pm2 = new PolicyManager2();
      const [routeRules, 
        inboundBlockInternetRules, inboundAllowInternetRules,
        inboundBlockIntranetRules, inboundAllowIntranetRules,
        internetRules, intranetRules, outboundAllowRules, otherRules] = pm2.splitRules(policyRules);
      
      expect(routeRules.length).to.equal(1);
      expect(inboundBlockInternetRules.map(r => {return r.pid;})).to.eql(['87', '22']);
      expect(inboundAllowInternetRules.map(r => {return r.pid;})).to.eql(['156', '3212']);
      expect(inboundBlockIntranetRules.map(r => {return r.pid;})).to.eql(['129']);
      expect(inboundAllowIntranetRules.map(r => {return r.pid;})).to.eql(['159']);
      expect(internetRules.map(r => {return r.pid;})).to.eql(['29', '21']);
      expect(intranetRules.map(r => {return r.pid;})).to.eql(['19', '119']);
      expect(outboundAllowRules.map(r => {return r.pid;})).to.eql(['1687', '149', '3220', '139']);
      expect(otherRules.length).to.equal(7);
    });


    it('should get high-impact rules', async() => {
      const pm2 = new PolicyManager2();
      const rules = await pm2.getHighImpactfulRules();
      expect(rules).to.not.be.null;
    })

});

describe('Test remotePort policy protocol match', function(){
  this.timeout(30000);

  function pornAlarm(protocol) {
    const alarm = new Alarm.PornAlarm(1648018597, 'OLIVER1', 'hentaijuggs.com', {
      'p.device.mac': '98:59:7A:48:46:08',
      'p.dest.name': 'hentaijuggs.com',
      'p.dest.port': '443',
    });
    if (protocol) alarm['p.protocol'] = protocol;
    return alarm;
  }

  it('should not match when protocol differs (udp rule vs tcp flow)', () => {
    const policy = new Policy({ type: 'remotePort', target: '443', protocol: 'udp', action: 'block' });
    expect(policy.match(pornAlarm('tcp'))).to.be.false;
  });

  it('should match when protocol is the same', () => {
    const policy = new Policy({ type: 'remotePort', target: '443', protocol: 'tcp', action: 'block' });
    expect(policy.match(pornAlarm('tcp'))).to.be.true;
  });

  it('should match regardless of protocol when rule omits protocol', () => {
    const policy = new Policy({ type: 'remotePort', target: '443', action: 'block' });
    expect(policy.match(pornAlarm('tcp'))).to.be.true;
  });

  it('should enforce protocol on remotePort used as an extra condition', () => {
    const policy = new Policy({ type: 'domain', target: 'hentaijuggs.com', remotePort: '443', protocol: 'udp', action: 'block' });
    expect(policy.match(pornAlarm('tcp'))).to.be.false;
  });
});

describe('Test a port or protocol rule against an alarm without one', function(){
  this.timeout(30000);

  const mac = '98:59:7A:48:46:08';
  function noticeAlarm(inbound) {
    const alarm = new Alarm.BroNoticeAlarm(1648018597, '192.168.1.20', 'Scan::Port_Scan', 'scan', {
      'p.device.mac': mac,
      'p.device.ip': '192.168.1.20',
      'p.dest.ip': '8.8.8.8',
    });
    if (inbound) alarm['p.local_is_client'] = '0';
    return alarm;
  }

  it('does not let a device rule on a remote port cover a notice without a port', () => {
    expect(new Policy({ type: 'mac', target: mac, action: 'block' }).match(noticeAlarm())).to.be.true;
    expect(new Policy({ type: 'mac', target: mac, remotePort: '25', action: 'block' }).match(noticeAlarm())).to.be.false;
  });

  it('does not let an inbound device rule on a local port cover a notice without a port', () => {
    const sysManager = require('../net2/SysManager.js');
    const isMyMac = sysManager.isMyMac;
    sysManager.isMyMac = () => false;
    try {
      const rule = { type: 'mac', target: 'TAG', scope: [mac], direction: 'inbound', action: 'block' };
      expect(new Policy(rule).match(noticeAlarm(true))).to.be.true;
      expect(new Policy(Object.assign({ localPort: '22' }, rule)).match(noticeAlarm(true))).to.be.false;
    } finally {
      sysManager.isMyMac = isMyMac;
    }
  });

  it('does not let a protocol rule cover a notice without a protocol', () => {
    expect(new Policy({ type: 'mac', target: mac, protocol: 'tcp', action: 'block' }).match(noticeAlarm())).to.be.false;
  });

  it('still covers an alarm on the rule port and protocol', () => {
    const alarm = noticeAlarm();
    alarm['p.dest.port'] = '25';
    alarm['p.protocol'] = 'tcp';
    expect(new Policy({ type: 'mac', target: mac, remotePort: '25', protocol: 'tcp', action: 'block' }).match(alarm)).to.be.true;
    alarm['p.dest.port'] = '26';
    expect(new Policy({ type: 'mac', target: mac, remotePort: '25', protocol: 'tcp', action: 'block' }).match(alarm)).to.be.false;
  });
});

describe('Test net rule match', function(){
  this.timeout(30000);

  function intelAlarm(ip) {
    return new Alarm.IntelAlarm(1648018597, 'OLIVER1', 1, {
      'p.device.mac': '98:59:7A:48:46:08',
      'p.dest.ip': ip,
      'p.dest.port': '443',
    });
  }
  const covers = (target, ip) => new Policy({ type: 'net', target, action: 'block' }).match(intelAlarm(ip));

  it('covers only addresses inside an IPv6 subnet', () => {
    expect(covers('2001:db8:1::/48', '2001:db8:1::5')).to.be.true;
    expect(covers('2001:db8:1::/48', '2001:dead::1')).to.be.false;
    expect(covers('2001:db8:1::/48', '2a00:1450::1')).to.be.false;
    expect(covers('2a03:2880::/29', '2a03:2880:f10c:83:face:b00c:0:25de')).to.be.true;
    expect(covers('2a03:2880::/29', '2607:f8b0:4004:c1b::64')).to.be.false;
    expect(covers('2606:4700::/32', '2001:4860:4860::8888')).to.be.false;
  });

  it('keeps IPv4 subnets and never mixes families', () => {
    expect(covers('10.0.0.0/8', '10.1.2.3')).to.be.true;
    expect(covers('10.0.0.0/8', '11.1.2.3')).to.be.false;
    expect(covers('10.0.0.0/8', '2001:db8::1')).to.be.false;
    expect(covers('2001:db8::/32', '32.1.13.184')).to.be.false;
  });
});

describe('Test domain match honours domainExactMatch', function(){
  this.timeout(30000);

  function intelAlarm(destName) {
    return new Alarm.IntelAlarm(1648018597, 'OLIVER1', 1, {
      'p.device.mac': '98:59:7A:48:46:08',
      'p.dest.name': destName,
      'p.dest.ip': '1.2.3.4',
      'p.dest.port': '443',
    });
  }

  it('covers subdomains and the apex without the flag', () => {
    const policy = new Policy({ type: 'dns', target: 'example.com', action: 'block' });
    expect(policy.match(intelAlarm('evil.example.com'))).to.be.true;
    expect(policy.match(intelAlarm('a.b.example.com'))).to.be.true;
    expect(policy.match(intelAlarm('example.com'))).to.be.true;
    expect(policy.match(intelAlarm('notexample.com'))).to.be.false;
  });

  it('covers only the target itself with the flag', () => {
    const policy = new Policy({ type: 'dns', target: 'example.com', action: 'block', domainExactMatch: '1' });
    expect(policy.match(intelAlarm('example.com'))).to.be.true;
    expect(policy.match(intelAlarm('evil.example.com'))).to.be.false;
    expect(policy.match(intelAlarm('a.b.example.com'))).to.be.false;
  });

  // the whole point of the fix: matching has to read the flag the same way enforcement does
  // (alarm/PolicyManager2.js `!policy.domainExactMatch`), or a rule mutes alarms it doesn't block
  it('reads the flag exactly as enforcement does, for every shape it arrives in', () => {
    for (const value of ['1', 'true', true, 1, '0', 'false', false, undefined, '']) {
      const policy = new Policy({ type: 'dns', target: 'example.com', action: 'block', domainExactMatch: value });
      const enforcedExact = !!policy.domainExactMatch;
      expect(policy.matchDomain('evil.example.com'), String(value)).to.equal(!enforcedExact);
      expect(policy.matchDomain('example.com'), String(value)).to.be.true;
    }
  });

  it('matches a *. target against subdomains only, with or without the flag', () => {
    for (const extra of [{}, { domainExactMatch: '1' }]) {
      const policy = new Policy(Object.assign({ type: 'dns', target: '*.example.com', action: 'allow' }, extra));
      const label = JSON.stringify(extra);
      expect(policy.matchDomain('evil.example.com'), label).to.be.true;
      expect(policy.matchDomain('a.b.example.com'), label).to.be.true;
      expect(policy.matchDomain('example.com'), label).to.be.false;
      expect(policy.matchDomain('notexample.com'), label).to.be.false;
    }
  });

  it('does not match an empty domain', () => {
    const policy = new Policy({ type: 'dns', target: 'example.com', action: 'block' });
    expect(policy.matchDomain('')).to.be.false;
    expect(policy.matchDomain(undefined)).to.be.false;
  });
});

describe('Test priorityCompare', function(){
  // returns <0 if `this` outranks the arg, >0 if arg wins, 0 if equal

  const intranetScopedToDevice = new Policy({
    pid: '101', type: 'intranet', action: 'block', direction: 'bidirection',
    scope: ['20:6D:31:01:2B:43'],
  });
  const deviceTargetAllScope = new Policy({
    pid: '102', type: 'device', action: 'block', direction: 'bidirection',
    target: '20:6D:31:01:2B:43',
  });
  const intranetAllScope = new Policy({
    pid: '103', type: 'intranet', action: 'block', direction: 'bidirection',
  });

  it('treats device-scoped and device-target local rules as equal priority', () => {
    expect(intranetScopedToDevice.priorityCompare(deviceTargetAllScope)).to.equal(0);
    expect(deviceTargetAllScope.priorityCompare(intranetScopedToDevice)).to.equal(0);
  });

  it('ranks a device-specific local rule above an all-scope one', () => {
    expect(deviceTargetAllScope.priorityCompare(intranetAllScope)).to.be.below(0);
    expect(intranetAllScope.priorityCompare(deviceTargetAllScope)).to.be.above(0);
  });

  it('reads tag scope from the `tag` field (device group = level 2)', () => {
    const tagGroupRule = new Policy({
      pid: '104', type: 'intranet', action: 'block', tag: ['tag:8'],
    });
    expect(deviceTargetAllScope.priorityCompare(tagGroupRule)).to.be.below(0);
    expect(tagGroupRule.priorityCompare(intranetAllScope)).to.be.below(0);
  });

  it('lets seq band override specificity', () => {
    const highSeqAllScope = new Policy({
      pid: '105', type: 'intranet', action: 'block', seq: 1,
    });
    expect(highSeqAllScope.priorityCompare(deviceTargetAllScope)).to.be.below(0);
  });

  it('prefers allow over block at the same specificity', () => {
    const allowDevice = new Policy({ pid: '106', type: 'device', target: 'AA:BB:CC:DD:EE:FF', action: 'allow' });
    const blockDevice = new Policy({ pid: '107', type: 'device', target: 'AA:BB:CC:DD:EE:FF', action: 'block' });
    expect(allowDevice.priorityCompare(blockDevice)).to.equal(-1);
    expect(blockDevice.priorityCompare(allowDevice)).to.equal(1);
  });
});

describe('Test which rules cover an alarm', function(){
  this.timeout(30000);

  const mac = 'AA:BB:CC:DD:EE:FF';
  const pm2 = new PolicyManager2();
  const origLoad = pm2.loadActivePoliciesAsync;
  let rules = [];

  before(() => { pm2.loadActivePoliciesAsync = async () => rules; });
  after(() => { pm2.loadActivePoliciesAsync = origLoad; });

  const intelAlarm = () => new Alarm.IntelAlarm(1648018597, '192.168.1.10', 'major', {
    'p.device.mac': mac, 'p.dest.name': 'example.com', 'p.dest.ip': '1.2.3.4', 'p.dest.category': 'intel',
  });
  const uploadAlarm = () => new Alarm.AbnormalUploadAlarm(1648018597, '192.168.1.10', '1.2.3.4', {
    'p.device.mac': mac, 'p.dest.ip': '1.2.3.4',
  });
  const dapDeviceBlock = new Policy({ pid: '201', type: 'mac', target: mac, action: 'block', seq: 3, purpose: 'dap' });
  const dapAllow = new Policy({ pid: '202', type: 'category', target: 'dap_aabbccddeeff', action: 'allow', scope: [mac], seq: 3, purpose: 'dap' });
  const blockInternet = new Policy({ pid: '203', type: 'mac', target: mac, action: 'block' });
  const autoBlock = new Policy({
    pid: '204', type: 'dns', target: 'example.com', action: 'block', alarm_type: 'ALARM_INTEL', method: 'auto', category: 'intel',
  });
  const userDomainAllow = new Policy({ pid: '205', type: 'dns', target: 'example.com', action: 'allow' });

  it('does not let a DAP device block cover an intel alarm', async () => {
    rules = [dapAllow, dapDeviceBlock];
    expect(await pm2.match(intelAlarm())).to.be.false;
  });

  it('does not let a REG block internet rule cover an intel alarm', async () => {
    rules = [blockInternet];
    expect(await pm2.match(intelAlarm())).to.be.false;
  });

  it('still lets a HI rule on the same target cover an intel alarm', async () => {
    rules = [dapDeviceBlock, autoBlock];
    expect(await pm2.match(intelAlarm())).to.be.true;
  });

  it('still lets a user allow on the target cover an intel alarm', async () => {
    rules = [dapDeviceBlock, userDomainAllow];
    expect(await pm2.match(intelAlarm())).to.be.true;
  });

  it('does not let a DNS-only fastdns rule outrank a device allow for an intel alarm', async () => {
    // a dnsmasq_only rule leaves a direct IP connection open; the alarm must still reach the full IP block
    const fastdns = new Policy({
      pid: '206', type: 'dns', target: 'example.com', action: 'block', dnsmasq_only: 'true',
      alarm_type: 'ALARM_INTEL', method: 'auto', category: 'intel', blockby: 'fastdns',
    });
    const deviceAllow = new Policy({ pid: '207', type: 'mac', target: mac, action: 'allow' });
    rules = [fastdns, deviceAllow];
    expect(await pm2.match(intelAlarm())).to.be.false;
  });

  it('keeps a device block covering alarms other than intel', async () => {
    rules = [dapDeviceBlock];
    expect(await pm2.match(uploadAlarm())).to.be.true;
  });
});

describe('Test policy filter', function(){
  this.timeout(30000);

  it('should get category domains', async () => {
    const domains = await domainBlock.getCategoryDomains('adblock_strict', true);
    log.debug('getCategoryDomains adblock_strict', domains);
    log.debug('getCategoryDomains porn_bf', await domainBlock.getCategoryDomains('porn_bf', true))
    expect(domains).to.be.not.empty;
  });

  it('should get cloudcache', async() => {
    await cloudcache.enableCache('bf:app.porn_bf');
    let cacheItem = cloudcache.getCacheItem('bf:app.porn_bf');
    await cacheItem.download(false);
    log.debug('cloudcache content', cacheItem.localCachePath);
    const content = await cacheItem.getLocalCacheContent()
    expect(content).to.be.not.empty;
  });
});

describe('Test deleteTagRelatedPolicies unenforce synchronization', function() {
  this.timeout(5000);

  before(async () => {
    // enforceOnQueue() routes through this.queue, which is only wired up via setupPolicyQueue()
    // during normal FireMain startup (net2/main.js) -- initialize it here so the queue actually exists
    await new PolicyManager2().setupPolicyQueue();
  });

  it('should wait for the policy to actually unenforce before returning', async () => {
    const pm2 = new PolicyManager2();
    const uid = 'testTagUnenforce';
    const rule = new Policy({ pid: 'testUnenforcePid', type: 'intranet', action: 'block', tag: [`tag:${uid}`] });

    let unenforceCompleted = false;
    const origLoad = pm2.loadActivePoliciesAsync;
    const origUnenforce = pm2.unenforce;
    const origRemoveBypass = pm2.removeBypassChainForPolicy;
    pm2.loadActivePoliciesAsync = async () => [rule];
    pm2.unenforce = async () => {
      await new Promise(r => setTimeout(r, 50));
      unenforceCompleted = true;
    };
    pm2.removeBypassChainForPolicy = async () => {};

    try {
      await pm2.deleteTagRelatedPolicies(uid);
    } finally {
      pm2.loadActivePoliciesAsync = origLoad;
      pm2.unenforce = origUnenforce;
      pm2.removeBypassChainForPolicy = origRemoveBypass;
    }

    expect(unenforceCompleted).to.be.true;
  });

  // deleteTagRelatedPolicies() unenforces via enforceOnQueue() directly, bypassing enforce()/
  // setupPolicyQueue() -- the only two places that otherwise call removeBypassChainForPolicy() --
  // so it must call it explicitly or the rule's empty FW_<pid>_BYPASS chain lingers forever
  it('should remove the bypass chain for each rule it unenforces', async () => {
    const pm2 = new PolicyManager2();
    const uid = 'testTagBypassCleanup';
    const rule = new Policy({ pid: 'testBypassCleanupPid', type: 'intranet', action: 'block', tag: [`tag:${uid}`] });

    const removedBypassFor = [];
    const origLoad = pm2.loadActivePoliciesAsync;
    const origEnforceOnQueue = pm2.enforceOnQueue;
    const origRemoveBypass = pm2.removeBypassChainForPolicy;
    pm2.loadActivePoliciesAsync = async () => [rule];
    pm2.enforceOnQueue = async () => {};
    pm2.removeBypassChainForPolicy = async (policy) => { removedBypassFor.push(policy.pid); };

    try {
      await pm2.deleteTagRelatedPolicies(uid);
    } finally {
      pm2.loadActivePoliciesAsync = origLoad;
      pm2.enforceOnQueue = origEnforceOnQueue;
      pm2.removeBypassChainForPolicy = origRemoveBypass;
    }

    expect(removedBypassFor).to.deep.equal(['testBypassCleanupPid']);
  });

  it('should restore the old policy when replacement enforcement fails after old policy was unenforced', async () => {
    const pm2 = new PolicyManager2();
    const uid = 'testTagReenforceRollback';
    const rule = new Policy({ pid: 'testReenforcePid', type: 'intranet', action: 'block', tag: [`tag:${uid}`, 'otherTag'] });

    const unenforceCalls = [];
    const enforceCalls = [];
    const origLoad = pm2.loadActivePoliciesAsync;
    const origGetPolicy = pm2.getPolicy;
    const origUnenforce = pm2.unenforce;
    const origEnforce = pm2.enforce;
    pm2.loadActivePoliciesAsync = async () => [rule];
    pm2.getPolicy = async () => rule;
    pm2.unenforce = async (p) => { unenforceCalls.push(p.pid); };
    pm2.enforce = async (p) => {
      enforceCalls.push(p.tag ? [...p.tag] : null);
      if (enforceCalls.length === 1) throw new Error('simulated enforce failure');
    };

    try {
      await pm2.deleteTagRelatedPolicies(uid);
    } finally {
      pm2.loadActivePoliciesAsync = origLoad;
      pm2.getPolicy = origGetPolicy;
      pm2.unenforce = origUnenforce;
      pm2.enforce = origEnforce;
    }

    expect(unenforceCalls).to.deep.equal(['testReenforcePid']);
    // first call = failed attempt with the reduced tag list, second = rollback restoring the old (full) tag list
    expect(enforceCalls.length).to.equal(2);
    expect(enforceCalls[1]).to.deep.equal([`tag:${uid}`, 'otherTag']);
  });
});

// The suite above stubs pm2.unenforce/enforceOnQueue, so it never reaches the real
// _unenforce()/_enforce()/_applyBypass() and can't see resolveRuleScope() or the guard it
// replaced. These tests call the real functions and stub only the outermost iptables/ipset
// seam (__applyRules / Bypass.bypassIptablesRules), matching test_bypass.js's convention of
// stubbing Tag.ensureCreateEnforcementEnv where a case still reaches it directly.
describe('Test _unenforce/_enforce/_applyBypass teardown when a rule\'s tag no longer exists', function() {
  this.timeout(5000);

  it('_unenforce() keeps a dead tag\'s uid in scope so teardown can still match enforcement', async () => {
    const pm2 = new PolicyManager2();
    const uid = 'testDeadTagOnly';
    const rule = new Policy({ pid: 'testDeadTagOnlyPid', type: 'intranet', action: 'block', tag: [`tag:${uid}`] });

    let applyRulesOptions = null;
    const origApplyRules = pm2.__applyRules;
    const origRemoveActivatedTime = pm2._removeActivatedTime;
    pm2.__applyRules = async (options) => { applyRulesOptions = options; };
    pm2._removeActivatedTime = async () => {};

    try {
      await pm2._unenforce(rule);
    } finally {
      pm2.__applyRules = origApplyRules;
      pm2._removeActivatedTime = origRemoveActivatedTime;
    }

    expect(applyRulesOptions).to.not.be.null;
    expect(applyRulesOptions.tags).to.deep.equal([uid]);
  });

  it('_unenforce() keeps a dead tag\'s uid in scope alongside an interface', async () => {
    const pm2 = new PolicyManager2();
    const uid = 'testDeadTagWithIntf';
    const intfUuid = 'testIntfUuid';
    const rule = new Policy({ pid: 'testDeadTagWithIntfPid', type: 'intranet', action: 'block', tag: [`tag:${uid}`, `intf:${intfUuid}`] });

    let applyRulesOptions = null;
    const origApplyRules = pm2.__applyRules;
    const origRemoveActivatedTime = pm2._removeActivatedTime;
    pm2.__applyRules = async (options) => { applyRulesOptions = options; };
    pm2._removeActivatedTime = async () => {};

    try {
      await pm2._unenforce(rule);
    } finally {
      pm2.__applyRules = origApplyRules;
      pm2._removeActivatedTime = origRemoveActivatedTime;
    }

    // before the fix, the guard couldn't fire here (an interface is present), but the
    // unconditional existence filter still silently dropped the dead tag from `tags`
    expect(applyRulesOptions).to.not.be.null;
    expect(applyRulesOptions.tags).to.deep.equal([uid]);
    expect(applyRulesOptions.intfs).to.deep.equal([intfUuid]);
  });

  it('_unenforce() keeps a dead tag alongside a live tag (the reenforce path)', async () => {
    const pm2 = new PolicyManager2();
    const deadUid = 'testDeadTagWithLive';
    const liveUid = 'testLiveTagWithDead';
    const rule = new Policy({ pid: 'testDeadTagWithLivePid', type: 'intranet', action: 'block', tag: [`tag:${deadUid}`, `tag:${liveUid}`] });

    let applyRulesOptions = null;
    const origApplyRules = pm2.__applyRules;
    const origRemoveActivatedTime = pm2._removeActivatedTime;
    pm2.__applyRules = async (options) => { applyRulesOptions = options; };
    pm2._removeActivatedTime = async () => {};

    try {
      await pm2._unenforce(rule);
    } finally {
      pm2.__applyRules = origApplyRules;
      pm2._removeActivatedTime = origRemoveActivatedTime;
    }

    // before the fix, deleteTagRelatedPolicies() routes this rule shape through 'reenforce',
    // which unenforces the old policy carrying both uids; the existence filter silently
    // dropped the dead one from `tags` even though the guard never fired
    expect(applyRulesOptions).to.not.be.null;
    expect(applyRulesOptions.tags).to.deep.equal([deadUid, liveUid]);
  });

  it('_unenforce() on the reported disturb/qos shape keeps the tag uid and the bypass chain name', async () => {
    const pm2 = new PolicyManager2();
    const uid = 'testDeadTagDisturb';
    const rule = new Policy({
      pid: 'testDeadTagDisturbPid', type: 'intranet', action: 'disturb', tag: [`tag:${uid}`],
      increaseLatency: 100, dropPacketRate: 10
    });

    let applyRulesOptions = null;
    const origApplyRules = pm2.__applyRules;
    const origRemoveActivatedTime = pm2._removeActivatedTime;
    pm2.__applyRules = async (options) => { applyRulesOptions = options; };
    pm2._removeActivatedTime = async () => {};

    try {
      await pm2._unenforce(rule);
    } finally {
      pm2.__applyRules = origApplyRules;
      pm2._removeActivatedTime = origRemoveActivatedTime;
    }

    // this is the exact options tuple that, before the fix, produced the leaked
    // FW_DISTURB_QOS_* jumps: a tag-scoped disturb rule rewritten to action 'qos'
    expect(applyRulesOptions).to.not.be.null;
    expect(applyRulesOptions.tags).to.deep.equal([uid]);
    expect(applyRulesOptions.byPassChain).to.equal(`FW_${rule.pid}_BYPASS`);
  });

  it('_unenforce() on a rule whose target is the deleted tag itself is unaffected by the guard', async () => {
    const pm2 = new PolicyManager2();
    const uid = 'testDeletedTagAsTarget';
    // deleteTagRelatedPolicies() reaches this shape via its rule.type === "tag" branch;
    // rule.tag is empty here so the guard (which checks `tag && tag.length`) never applied,
    // with or without the fix -- this just documents that this shape was never at risk
    const rule = new Policy({ pid: 'testDeletedTagAsTargetPid', type: 'tag', action: 'block', target: uid });

    let applyRulesOptions = null;
    const origApplyRules = pm2.__applyRules;
    const origRemoveActivatedTime = pm2._removeActivatedTime;
    const origTagEnsure = Tag.ensureCreateEnforcementEnv;
    pm2.__applyRules = async (options) => { applyRulesOptions = options; };
    pm2._removeActivatedTime = async () => {};
    Tag.ensureCreateEnforcementEnv = async () => {};

    try {
      await pm2._unenforce(rule);
    } finally {
      pm2.__applyRules = origApplyRules;
      pm2._removeActivatedTime = origRemoveActivatedTime;
      Tag.ensureCreateEnforcementEnv = origTagEnsure;
    }

    expect(applyRulesOptions).to.not.be.null;
    expect(applyRulesOptions.tags).to.deep.equal([]);
  });

  it('_enforce() drops a dead tag and stops before __applyRules', async () => {
    const pm2 = new PolicyManager2();
    const uid = 'testDeadTagEnforce';
    const rule = new Policy({ pid: 'testDeadTagEnforcePid', type: 'intranet', action: 'block', tag: [`tag:${uid}`] });

    let applyRulesCalled = false;
    const origApplyRules = pm2.__applyRules;
    const origRefreshActivatedTime = pm2._refreshActivatedTime;
    pm2.__applyRules = async () => { applyRulesCalled = true; };
    pm2._refreshActivatedTime = async () => {};

    try {
      await pm2._enforce(rule);
    } finally {
      pm2.__applyRules = origApplyRules;
      pm2._refreshActivatedTime = origRefreshActivatedTime;
    }

    // the enforce-side guard is unchanged: a tag that no longer exists must still be
    // dropped, or Block.setupTagsRules would create ipsets nothing will ever clean up
    expect(applyRulesCalled).to.be.false;
  });

  it('_unenforce() with a malformed (non-prefixed) tag field still stops before __applyRules', async () => {
    const pm2 = new PolicyManager2();
    const rule = new Policy({ pid: 'testMalformedTagPid', type: 'intranet', action: 'block', tag: ['garbage'] });

    let applyRulesCalled = false;
    const origApplyRules = pm2.__applyRules;
    const origRemoveActivatedTime = pm2._removeActivatedTime;
    pm2.__applyRules = async () => { applyRulesCalled = true; };
    pm2._removeActivatedTime = async () => {};

    try {
      await pm2._unenforce(rule);
    } finally {
      pm2.__applyRules = origApplyRules;
      pm2._removeActivatedTime = origRemoveActivatedTime;
    }

    // the format guard is untouched by the fix: a tag field that names nothing
    // recognizable still has nothing tag-scoped to tear down
    expect(applyRulesCalled).to.be.false;
  });

  it('_applyBypass(policy, "unenforce") keeps a dead tag\'s uid in scope', async () => {
    const pm2 = new PolicyManager2();
    const uid = 'testDeadTagBypassUnenforce';
    const bypassPolicy = new Policy({
      pid: 'testDeadTagBypassUnenforcePid', type: 'country', target: 'US',
      tag: [`tag:${uid}`], affectedPids: ['1']
    });

    let bypassOptions = null;
    const origBypassIptablesRules = Bypass.bypassIptablesRules;
    Bypass.bypassIptablesRules = async (options) => { bypassOptions = options; };

    try {
      await pm2._applyBypass(bypassPolicy, 'unenforce');
    } finally {
      Bypass.bypassIptablesRules = origBypassIptablesRules;
    }

    expect(bypassOptions).to.not.be.null;
    expect(bypassOptions.tags).to.deep.equal([uid]);
  });

  it('_applyBypass(policy, "enforce") drops a dead tag and stops before bypassIptablesRules', async () => {
    const pm2 = new PolicyManager2();
    const uid = 'testDeadTagBypassEnforce';
    const bypassPolicy = new Policy({
      pid: 'testDeadTagBypassEnforcePid', type: 'country', target: 'US',
      tag: [`tag:${uid}`], affectedPids: ['1']
    });

    let bypassCalled = false;
    const origBypassIptablesRules = Bypass.bypassIptablesRules;
    Bypass.bypassIptablesRules = async () => { bypassCalled = true; };

    try {
      await pm2._applyBypass(bypassPolicy, 'enforce');
    } finally {
      Bypass.bypassIptablesRules = origBypassIptablesRules;
    }

    expect(bypassCalled).to.be.false;
  });
});

describe('Test rule input validation', function() {
  this.timeout(5000);

  const fs = require('fs');
  const routing = require('../extension/routing/routing.js');

  it('should reject a line break in the policy target', () => {
    expect(() => new Policy({
      type: 'dns', action: 'block', target: 'example.com\naddress=/evil.com/1.2.3.4'
    })).to.throw(/Invalid control character/);
  });

  it('should reject a line break in the policy resolver', () => {
    expect(() => new Policy({
      type: 'dns', action: 'resolve', target: 'example.com', resolver: '1.2.3.4\nserver=/evil.com/8.8.8.8'
    })).to.throw(/Invalid control character/);
  });

  it('should keep accepting a plain domain target', () => {
    expect(new Policy({ type: 'dns', action: 'block', target: 'Example.com' }).target).to.equal('example.com');
  });

  it('should refuse to write a dnsmasq entry with a line break', async () => {
    const filePath = `/tmp/test_policy_entry_${process.pid}.conf`;
    let err = null;
    try {
      await dnsmasq.writeConfig(filePath, [
        'address=/example.com/0.0.0.0$policy_1',
        'address=/evil.com/1.2.3.4\nlog-queries'
      ]);
    } catch (e) {
      err = e;
    }
    expect(err).to.not.be.null;
    expect(fs.existsSync(filePath)).to.be.false;

    await dnsmasq.writeConfig(filePath, ['address=/example.com/0.0.0.0$policy_1']);
    expect(fs.readFileSync(filePath, 'utf8')).to.equal('address=/example.com/0.0.0.0$policy_1\n');
    fs.unlinkSync(filePath);
  });

  it('should reject a routing table name that is not a plain name', async () => {
    for (const tableName of ['vc_$(id)', 'vc_x"; id #', 'vc_x\n']) {
      let err = null;
      try {
        await routing.createCustomizedRoutingTable(tableName);
      } catch (e) {
        err = e;
      }
      expect(err, `createCustomizedRoutingTable ${JSON.stringify(tableName)}`).to.not.be.null;

      err = null;
      try {
        await routing.removeCustomizedRoutingTable(tableName);
      } catch (e) {
        err = e;
      }
      expect(err, `removeCustomizedRoutingTable ${JSON.stringify(tableName)}`).to.not.be.null;
    }
  });
});

describe('Test policy field validation', function() {
  this.timeout(5000);

  const NL = String.fromCharCode(10);
  const TAB = String.fromCharCode(9);

  // every field is checked, not just target and resolver
  const badFields = [
    { name: 'tag element',     raw: { type: 'dns', target: 'a.com', tag: ['tag:1', 'X' + NL + 'log-queries'] } },
    { name: 'nested app list', raw: { type: 'dns', target: 'a.com', appTimeUsage: { apps: ['ok', 'ba' + NL + 'd'] } } },
    { name: 'cronTime',        raw: { type: 'dns', target: 'a.com', cronTime: '0 0 * * *' + NL + 'x' } },
    { name: 'protocol',        raw: { type: 'dns', target: 'a.com', protocol: 'tcp' + NL + 'x' } },
    { name: 'a tab in target', raw: { type: 'dns', target: 'a.com' + TAB + 'x' } },
  ];

  for (const c of badFields) {
    it(`should reject a control character in the ${c.name}`, () => {
      expect(() => new Policy(c.raw)).to.throw(/Invalid control character/);
    });
  }

  it('should drop a scope element that is not a MAC before the field scan', () => {
    // scope is filtered to MAC addresses in the constructor, so a bad element never reaches a config
    const p = new Policy({
      type: 'mac', target: 'AA:BB:CC:DD:EE:FF', scope: ['AA:BB:CC:DD:EE:FF', 'X' + NL + 'log-queries']
    });
    expect(p.scope).to.deep.equal(['AA:BB:CC:DD:EE:FF']);
  });

  it('should allow a line break in notes, which is free text', () => {
    const p = new Policy({ type: 'dns', action: 'block', target: 'a.com', notes: 'line1' + NL + 'line2' });
    expect(p.notes).to.equal('line1' + NL + 'line2');
  });

  it('should still reject a non line break control character in notes', () => {
    expect(() => new Policy({
      type: 'dns', action: 'block', target: 'a.com', notes: 'a' + String.fromCharCode(0) + 'b'
    })).to.throw(/Invalid control character/);
  });

  // a value defining toJSON would be scanned in the form that method returns, not its real fields
  it('should reject a field that defines toJSON', () => {
    expect(() => new Policy({
      type: 'dns', action: 'block', target: 'a.com', appTimeUsage: { toJSON: () => ({ quota: 60 }) }
    })).to.throw(/Invalid control character/);
  });

  it('should keep accepting a rule with no odd characters anywhere', () => {
    const p = new Policy({
      type: 'dns', action: 'block', target: 'example.com', scope: ['AA:BB:CC:DD:EE:FF'],
      notes: 'blocked by admin', appTimeUsage: { apps: ['youtube'], quota: 60 }
    });
    expect(p.target).to.equal('example.com');
  });

  // the target becomes an iptables --tls-host argument, which is passed to a bash shell
  const domainTargets = [
    ['example.com', true],
    ['*.example.com', true],
    ['a-b_c.example.com', true],
    ['x$(id).com', false],
    ['a;id.com', false],
    ['a`id`.com', false],
    ['a b.com', false],
    ['*.', false],
  ];

  for (const [target, valid] of domainTargets) {
    it(`should report ${JSON.stringify(target)} as ${valid ? 'a valid' : 'an invalid'} domain target`, () => {
      expect(isDomainTargetValid(target)).to.equal(valid);
    });
  }

  it('should not build a TLS rule from a target that is not a domain', async () => {
    const pm2 = new PolicyManager2();
    const policy = new Policy({ pid: 'testTlsTarget', type: 'dns', action: 'block', target: 'x$(id).com' });

    let tlsHostSeen;
    const origRefresh = pm2._refreshActivatedTime;
    const origIsFirewalla = pm2.isFirewallaOrCloud;
    const origAddEntry = dnsmasq.addPolicyFilterEntry;
    const origApplyTls = pm2.__applyTlsRules;
    pm2._refreshActivatedTime = async () => {};
    pm2.isFirewallaOrCloud = () => false;
    dnsmasq.addPolicyFilterEntry = async () => {};
    pm2.__applyTlsRules = async (options) => { tlsHostSeen = options && options.tlsHost };

    try {
      await pm2._enforce(policy);
    } finally {
      pm2._refreshActivatedTime = origRefresh;
      pm2.isFirewallaOrCloud = origIsFirewalla;
      dnsmasq.addPolicyFilterEntry = origAddEntry;
      pm2.__applyTlsRules = origApplyTls;
    }

    expect(tlsHostSeen).to.be.undefined;
  });
});

describe('Test monitorable policy validation', function() {
  this.timeout(5000);

  const policyManager = require('../net2/PolicyManager.js');
  const NL = String.fromCharCode(10);

  function stubTarget(applied) {
    return {
      oper: {},
      constructor: { name: 'Host', getClassName: () => 'Host' },
      getReadableName: () => 'test host',
      getUniqueId: () => 'AA:BB:CC:DD:EE:FF',
      acl: async (v) => { applied.push(['acl', v]) },
      qos: async (v) => { applied.push(['qos', v]) },
      spoof: async (v) => { applied.push(['spoof', v]) },
      ipAllocation: async (v) => { applied.push(['ipAllocation', v]) },
    };
  }

  it('should skip only the policy that carries a control character', async () => {
    const applied = [];
    await policyManager.execute(stubTarget(applied), '1.2.3.4', {
      acl: 'bad' + NL + 'server-high=/evil.com/1.2.3.4',
      qos: false,
    });
    const keys = applied.map(a => a[0]);
    expect(keys).to.not.include('acl');
    expect(keys).to.include('qos');
  });

  it('should skip a policy whose value defines toJSON', async () => {
    const applied = [];
    await policyManager.execute(stubTarget(applied), '1.2.3.4', {
      acl: { toJSON: () => ({ state: true }) },
      qos: false,
    });
    const keys = applied.map(a => a[0]);
    expect(keys).to.not.include('acl');
    expect(keys).to.include('qos');
  });

  it('should apply a policy with no control character', async () => {
    const applied = [];
    await policyManager.execute(stubTarget(applied), '1.2.3.4', { acl: true, qos: false });
    const keys = applied.map(a => a[0]);
    expect(keys).to.include('acl');
    expect(keys).to.include('qos');
  });

  it('should drop a domain that is not a domain from domains_keep_local', async () => {
    let written = null;
    const orig = dnsmasq.writeConfig;
    dnsmasq.writeConfig = async (filePath, entries) => { written = entries };
    try {
      await dnsmasq.keepDomainsLocal('test_keep_local', {
        domains: ['example.com', 'evil.com/1.2.3.4' + NL + 'log-queries', 'ok.example.com'],
        blackhole: '1.2.3.4',
      });
    } finally {
      dnsmasq.writeConfig = orig;
    }
    expect(written).to.deep.equal([
      'server-high=/example.com/1.2.3.4',
      'server-high=/ok.example.com/1.2.3.4',
    ]);
  });

  it('should not write domains_keep_local at all when the blackhole is not an address', async () => {
    let called = false;
    const orig = dnsmasq.writeConfig;
    dnsmasq.writeConfig = async () => { called = true };
    try {
      await dnsmasq.keepDomainsLocal('test_keep_local', {
        domains: ['example.com'],
        blackhole: '1.2.3.4' + NL + 'log-queries',
      });
    } finally {
      dnsmasq.writeConfig = orig;
    }
    expect(called).to.be.false;
  });
});

// _isBypassedFor() decides, per device, whether an active bypass rule cancels a rule. Two shapes
// reach it: an exclusion ("all devices except ..."), which carries no appTimeUsage, and an
// app-time-usage bypass, which only holds while quota is left. Reading appTimeUsage unguarded used
// to throw for the first shape, which took down the whole acl:check API.
describe('Test _isBypassedFor', function() {
  this.timeout(10000);

  const pm2 = new PolicyManager2();
  const MAC = 'AA:BB:CC:DD:EE:FF';
  const OTHER_MAC = '11:22:33:44:55:66';
  const rule = { pid: '100' };

  const exclusion = (extra = {}) => Object.assign({ pid: '200', affectedPids: ['100'] }, extra);

  it('returns false when there is no bypass rule', async () => {
    expect(await pm2._isBypassedFor(rule, MAC, [])).to.equal(false);
    expect(await pm2._isBypassedFor(rule, MAC, undefined)).to.equal(false);
  });

  it('ignores a bypass rule that does not reference the rule', async () => {
    const other = exclusion({ affectedPids: ['999'], scope: [MAC] });
    expect(await pm2._isBypassedFor(rule, MAC, [other])).to.equal(false);
  });

  it('applies an exclusion that has no appTimeUsage', async () => {
    const b = exclusion({ scope: [MAC] });
    expect(await pm2._isBypassedFor(rule, MAC, [b])).to.equal(true);
  });

  it('does not apply an exclusion scoped to another device', async () => {
    const b = exclusion({ scope: [OTHER_MAC] });
    expect(await pm2._isBypassedFor(rule, MAC, [b])).to.equal(false);
  });

  it('applies a bypass rule that has no scope of its own to every device', async () => {
    const b = exclusion();
    expect(await pm2._isBypassedFor(rule, MAC, [b])).to.equal(true);
    expect(await pm2._isBypassedFor(rule, OTHER_MAC, [b])).to.equal(true);
  });

  it('applies an app time usage bypass while quota is left', async () => {
    const b = exclusion({ scope: [MAC], appTimeUsage: { quota: 100 }, appTimeUsed: 30 });
    expect(await pm2._isBypassedFor(rule, MAC, [b])).to.equal(true);
  });

  it('stops applying an app time usage bypass once quota is used up', async () => {
    const b = exclusion({ scope: [MAC], appTimeUsage: { quota: 100 }, appTimeUsed: 500 });
    expect(await pm2._isBypassedFor(rule, MAC, [b])).to.equal(false);
  });

  it('counts extra quota only while it is still valid', async () => {
    const now = Date.now() / 1000;
    const live = exclusion({ scope: [MAC], appTimeUsage: { quota: 100, extraQuota: 500, extraQuotaUntilTs: now + 3600 }, appTimeUsed: 300 });
    const expired = exclusion({ scope: [MAC], appTimeUsage: { quota: 100, extraQuota: 500, extraQuotaUntilTs: now - 1 }, appTimeUsed: 300 });
    expect(await pm2._isBypassedFor(rule, MAC, [live])).to.equal(true);
    expect(await pm2._isBypassedFor(rule, MAC, [expired])).to.equal(false);
  });

  it('matches affectedPids that are stored as strings against a numeric pid', async () => {
    const b = exclusion({ scope: [MAC] });
    expect(await pm2._isBypassedFor({ pid: 100 }, MAC, [b])).to.equal(true);
  });

  // bypassIptablesRules() exempts each excluded object on its own, so the fields are an OR, not an
  // AND. Policy's constructor alone can produce a rule carrying two of them: a scope holding a MAC
  // and a VPN guid is split into scope + guids.
  it('covers both endpoints of a bypass rule that holds a MAC and a VPN guid', async () => {
    const GUID = 'vpn_profile:someClient';
    const b = exclusion({ scope: [MAC], guids: [GUID] });
    expect(await pm2._isBypassedFor(rule, MAC, [b])).to.equal(true);
    expect(await pm2._isBypassedFor(rule, GUID, [b])).to.equal(true);
    expect(await pm2._isBypassedFor(rule, OTHER_MAC, [b])).to.equal(false);
  });

  it('covers a device that is only in the second group of a bypass rule', async () => {
    const orig = pm2.getDeviceByIdentity;
    pm2.getDeviceByIdentity = async () => ({ getTransitiveTags: async () => ({ group: { '6': 1 } }) });
    try {
      const b = exclusion({ tag: ['tag:5', 'tag:6'] });
      expect(await pm2._isBypassedFor(rule, MAC, [b])).to.equal(true);
    } finally {
      pm2.getDeviceByIdentity = orig;
    }
  });

  // the firewall nests a group's device sets into the user tag it is assigned to, so a userTag
  // exclusion reaches the devices of that group
  it('covers a device that reaches the excluded user tag through its group', async () => {
    const orig = pm2.getDeviceByIdentity;
    pm2.getDeviceByIdentity = async () => ({
      getTags: async () => ['6'],                                   // direct: group 6 only
      getTransitiveTags: async () => ({ group: { '6': 1 }, user: { '7': 1 } }),
    });
    try {
      expect(await pm2._isBypassedFor(rule, MAC, [exclusion({ tag: ['userTag:7'] })])).to.equal(true);
      expect(await pm2._isBypassedFor(rule, MAC, [exclusion({ tag: ['userTag:8'] })])).to.equal(false);
    } finally {
      pm2.getDeviceByIdentity = orig;
    }
  });

  // bypassIptablesRules() exempts the tag's network set too, so a device with no tags of its own
  // sitting on a tagged network is covered
  it('covers a device whose network carries the excluded tag', async () => {
    const NetworkProfileManager = require('../net2/NetworkProfileManager.js');
    const origDevice = pm2.getDeviceByIdentity;
    const origProfile = NetworkProfileManager.getNetworkProfile;
    pm2.getDeviceByIdentity = async () => ({
      getTransitiveTags: async () => ({}),            // the device itself has no tags
      getNicUUID: () => 'uuid-lan',
    });
    NetworkProfileManager.getNetworkProfile = uuid => uuid === 'uuid-lan'
      ? { getTags: async type => type === 'group' ? ['9'] : [] }
      : null;
    try {
      expect(await pm2._isBypassedFor(rule, MAC, [exclusion({ tag: ['tag:9'] })])).to.equal(true);
      expect(await pm2._isBypassedFor(rule, MAC, [exclusion({ tag: ['tag:10'] })])).to.equal(false);
    } finally {
      pm2.getDeviceByIdentity = origDevice;
      NetworkProfileManager.getNetworkProfile = origProfile;
    }
  });

  // Tag.tags() nests a child tag's device sets into its parent but not its network set, so a
  // network in a group that belongs to a user is NOT inside that user tag's network set. Claiming
  // the bypass here would hide a rule the firewall still enforces.
  it('does not follow the parents of the network own tags', async () => {
    const NetworkProfileManager = require('../net2/NetworkProfileManager.js');
    const origDevice = pm2.getDeviceByIdentity;
    const origProfile = NetworkProfileManager.getNetworkProfile;
    pm2.getDeviceByIdentity = async () => ({
      getTransitiveTags: async () => ({}),            // untagged device
      getNicUUID: () => 'uuid-lan',
    });
    NetworkProfileManager.getNetworkProfile = () => ({
      // network is in group 6, and group 6 belongs to user 7
      getTags: async type => type === 'group' ? ['6'] : [],
      getTransitiveTags: async () => ({ group: { '6': 1 }, user: { '7': 1 } }),
    });
    try {
      expect(await pm2._isBypassedFor(rule, MAC, [exclusion({ tag: ['tag:6'] })])).to.equal(true);
      expect(await pm2._isBypassedFor(rule, MAC, [exclusion({ tag: ['userTag:7'] })])).to.equal(false);
    } finally {
      pm2.getDeviceByIdentity = origDevice;
      NetworkProfileManager.getNetworkProfile = origProfile;
    }
  });

  it('still matches on device tags when the network has none', async () => {
    const NetworkProfileManager = require('../net2/NetworkProfileManager.js');
    const origDevice = pm2.getDeviceByIdentity;
    const origProfile = NetworkProfileManager.getNetworkProfile;
    pm2.getDeviceByIdentity = async () => ({
      getTransitiveTags: async () => ({ group: { '9': 1 } }),
      getNicUUID: () => 'uuid-lan',
    });
    NetworkProfileManager.getNetworkProfile = () => null;   // network not resolvable
    try {
      expect(await pm2._isBypassedFor(rule, MAC, [exclusion({ tag: ['tag:9'] })])).to.equal(true);
    } finally {
      pm2.getDeviceByIdentity = origDevice;
      NetworkProfileManager.getNetworkProfile = origProfile;
    }
  });

  it('does not bypass when the device cannot be resolved', async () => {
    const orig = pm2.getDeviceByIdentity;
    pm2.getDeviceByIdentity = async () => null;
    try {
      expect(await pm2._isBypassedFor(rule, MAC, [exclusion({ tag: ['tag:5'] })])).to.equal(false);
    } finally {
      pm2.getDeviceByIdentity = orig;
    }
  });

  it('ignores a scheduled bypass rule outside its time window', async () => {
    const scheduler = require('../extension/scheduler/scheduler.js');
    const orig = scheduler.shouldPolicyBeRunning;
    try {
      const b = exclusion({ scope: [MAC], cronTime: '0 9 * * *', duration: 3600 });
      scheduler.shouldPolicyBeRunning = () => 0;
      expect(await pm2._isBypassedFor(rule, MAC, [b])).to.equal(false);
      scheduler.shouldPolicyBeRunning = () => 1800;
      expect(await pm2._isBypassedFor(rule, MAC, [b])).to.equal(true);
    } finally {
      scheduler.shouldPolicyBeRunning = orig;
    }
  });
});

// A disturb policy whose app has disableQuic derives a second, block-action policy that reuses the
// same pid and lands in the filter table's FW_<pid>_BYPASS chain. Whether that happens is read from
// the cloud disturb config, which loads asynchronously.
describe('Test disturb policy bypass plumbing', function() {
  this.timeout(10000);

  const PolicyDisturbManager = require('../alarm/PolicyDisturbManager.js');

  describe('checkIfNeedDisableQuic', () => {
    let origConf, origLoaded;

    beforeEach(() => {
      origConf = PolicyDisturbManager._appConfValue;
      origLoaded = PolicyDisturbManager.configLoaded;
    });

    afterEach(() => {
      PolicyDisturbManager._appConfValue = origConf;
      PolicyDisturbManager.configLoaded = origLoaded;
    });

    it('waits for the cloud config instead of deciding on an empty one', async () => {
      PolicyDisturbManager._appConfValue = {};
      PolicyDisturbManager.configLoaded = new Promise(resolve => setTimeout(() => {
        PolicyDisturbManager._appConfValue = { youtube: { disableQuic: true } };
        resolve();
      }, 50));
      expect(await PolicyDisturbManager.checkIfNeedDisableQuic({ pid: 1, target: 'TLX-dt-youtube' })).to.equal(true);
    });

    it('stays false for an app that does not disable quic', async () => {
      PolicyDisturbManager._appConfValue = { youtube: { disableQuic: true }, netflix: {} };
      PolicyDisturbManager.configLoaded = Promise.resolve();
      expect(await PolicyDisturbManager.checkIfNeedDisableQuic({ pid: 1, target: 'TLX-dt-netflix' })).to.equal(false);
    });
  });

});

// A one time only rule that starts in the future carries idleTs (start) and expireTs (end). expireTs
// is absolute, unlike expire, which is relative to activatedTime and therefore gets re-based to the
// activation moment by _refreshActivatedTime.
describe('Test one time rule with a future start time', function() {
  this.timeout(10000);

  const now = () => Math.floor(Date.now() / 1000);

  describe('expireTs is absolute', () => {
    it('ignores activatedTime and expire', () => {
      const end = now() + 1800;
      const p = new Policy({ type: 'dns', target: 'a.com', expireTs: end, expire: 60,
        timestamp: now() - 36000, activatedTime: now() - 100 });
      expect(p.getWhenExpired()).to.equal(end);
      expect(p.isExpired()).to.equal(false);
      expect(p.willExpireSoon()).to.equal(false);
    });

    it('keeps the remaining window when the rule is activated', () => {
      // created 10h before it starts, 30min window. _enforce refreshes activatedTime to the
      // activation moment, which must not move the end of the window
      const end = now() + 1800;
      const p = new Policy({ type: 'dns', target: 'a.com', expireTs: end, timestamp: now() - 36000 });
      const before = p.getExpireDiffFromNow();
      p.activatedTime = now(); // what _refreshActivatedTime does
      expect(p.getExpireDiffFromNow()).to.be.closeTo(before, 1);
      expect(p.getExpireDiffFromNow()).to.be.closeTo(1800, 1);
    });

    it('reports a window that has already ended as expired', () => {
      const p = new Policy({ type: 'dns', target: 'a.com', expireTs: now() - 10, timestamp: now() - 7200 });
      expect(p.isExpired()).to.equal(true);
    });

    it('parses expireTs from redis as a number and drops an empty one', () => {
      const p = new Policy({ type: 'dns', target: 'a.com', expireTs: '1761100200' });
      expect(p.expireTs).to.equal(1761100200);
      expect(new Policy({ type: 'dns', target: 'a.com', expireTs: '' })).to.not.have.property('expireTs');
      // idleTs is left exactly as it was, getIdleInfo() already coerces it
      expect(new Policy({ type: 'dns', target: 'a.com', idleTs: '1761098400' }).idleTs).to.equal('1761098400');
    });
  });

  describe('relative expire is unchanged', () => {
    it('still counts from activatedTime', () => {
      const p = new Policy({ type: 'dns', target: 'a.com', expire: 3600,
        timestamp: now() - 7200, activatedTime: now() - 60 });
      expect(p.getWhenExpired()).to.be.closeTo(now() + 3540, 1);
      expect(p.isExpired()).to.equal(false);
    });

    it('still falls back to timestamp before activation', () => {
      const p = new Policy({ type: 'dns', target: 'a.com', expire: 3600, timestamp: now() - 7200 });
      expect(p.isExpired()).to.equal(true);
    });

    it('never expires without expire or expireTs', () => {
      const p = new Policy({ type: 'dns', target: 'a.com', timestamp: now() - 7200 });
      expect(p.isExpired()).to.equal(false);
      expect(p.willExpireSoon()).to.equal(false);
    });
  });

  describe('isEqual', () => {
    const base = { type: 'dns', target: 'a.com', timestamp: 1761000000 };

    it('never takes a rule the user made for the rule of an IDS engine block', () => {
      const block = { type: 'ip', target: '203.0.113.5', remotePort: '80', protocol: 'tcp', direction: 'outbound' };
      const engine = new Policy(Object.assign({ zssidsBlock: '1' }, block));
      const manual = new Policy(Object.assign({}, block));
      expect(engine.isEqual(manual)).to.equal(false);
      expect(manual.isEqual(engine)).to.equal(false);
      expect(engine.isEqual(new Policy(Object.assign({ zssidsBlock: '1' }, block)))).to.equal(true);
    });

    it('tells two windows apart', () => {
      const a = new Policy(Object.assign({}, base, { idleTs: 1761098400, expireTs: 1761100200 }));
      const b = new Policy(Object.assign({}, base, { idleTs: 1761098400, expireTs: 1761103800 }));
      expect(a.isEqual(b)).to.equal(false);
    });

    it('tells two windows with the same end but different starts apart', () => {
      const a = new Policy(Object.assign({}, base, { idleTs: 1761098400, expireTs: 1761100200 }));
      const b = new Policy(Object.assign({}, base, { idleTs: 1761094800, expireTs: 1761100200 }));
      expect(a.isEqual(b)).to.equal(false);
      // one side already started (idleTs cleared)
      const c = new Policy(Object.assign({}, base, { expireTs: 1761100200 }));
      expect(a.isEqual(c)).to.equal(false);
    });

    it('compares the start of a window as a number', () => {
      const a = new Policy(Object.assign({}, base, { idleTs: '1761098400', expireTs: '1761100200' }));
      const b = new Policy(Object.assign({}, base, { idleTs: 1761098400, expireTs: 1761100200 }));
      expect(a.isEqual(b)).to.equal(true);
    });

    it('still ignores idleTs of a paused rule without expireTs', () => {
      const a = new Policy(Object.assign({}, base, { idleTs: 1761098400 }));
      const b = new Policy(Object.assign({}, base, { idleTs: 1761105600 }));
      const c = new Policy(Object.assign({}, base));
      expect(a.isEqual(b)).to.equal(true);
      expect(a.isEqual(c)).to.equal(true);
    });

    it('still matches an identical window', () => {
      const a = new Policy(Object.assign({}, base, { idleTs: 1761098400, expireTs: 1761100200 }));
      const b = new Policy(Object.assign({}, base, { idleTs: 1761098400, expireTs: 1761100200 }));
      expect(a.isEqual(b)).to.equal(true);
    });
  });

  describe('dropIfWindowEnded', () => {
    const pm2 = new PolicyManager2();
    let deleted, cleared;

    beforeEach(() => {
      deleted = [];
      cleared = [];
      pm2.deletePolicy = async (pid) => { deleted.push(pid) };
      pm2.removeBypassChainForPolicy = async () => {};
      pm2.updatePolicyAsync = async (p) => { cleared.push(p) };
    });

    afterEach(() => {
      delete pm2.deletePolicy;
      delete pm2.removeBypassChainForPolicy;
      delete pm2.updatePolicyAsync;
    });

    it('drops a rule whose window ended while the box was off', async () => {
      const p = new Policy({ type: 'dns', target: 'a.com', pid: '7', timestamp: now() - 7200,
        idleTs: now() - 3600, expireTs: now() - 1800, autoDeleteWhenExpires: '1', disabled: '1' });
      expect(await pm2.dropIfWindowEnded(p)).to.equal(true);
      expect(deleted).to.deep.equal(['7']);
    });

    it('keeps a rule that is not set to auto delete, but clears its stale start time', async () => {
      const p = new Policy({ type: 'dns', target: 'a.com', pid: '8', timestamp: now() - 7200,
        idleTs: now() - 3600, expireTs: now() - 1800, disabled: '1' });
      expect(await pm2.dropIfWindowEnded(p)).to.equal(true);
      expect(deleted).to.deep.equal([]);
      expect(cleared).to.deep.equal([{ pid: '8', idleTs: '' }]);
    });

    it('lets a rule whose window is still ahead through', async () => {
      const p = new Policy({ type: 'dns', target: 'a.com', pid: '9', timestamp: now(),
        idleTs: now() + 1800, expireTs: now() + 3600, autoDeleteWhenExpires: '1', disabled: '1' });
      expect(await pm2.dropIfWindowEnded(p)).to.equal(false);
      expect(deleted).to.deep.equal([]);
    });

    it('never touches a rule with only a relative expire', async () => {
      const p = new Policy({ type: 'dns', target: 'a.com', pid: '10', timestamp: now() - 7200,
        expire: 60, autoDeleteWhenExpires: '1', disabled: '1' });
      expect(p.isExpired()).to.equal(true);
      expect(await pm2.dropIfWindowEnded(p)).to.equal(false);
      expect(deleted).to.deep.equal([]);
    });
  });
});

describe('Test activatedTime rollback when _enforce fails', function() {
  this.timeout(10000);

  const rclient = require('../util/redis_manager.js').getRedisClient();
  const pid = 'testActivatedTimeRollbackPid';
  const key = `policy:${pid}`;
  const pm2 = new PolicyManager2();
  let origIsFirewallaOrCloud;
  let origEnforceRules;

  beforeEach(async () => {
    await rclient.delAsync(key);
    await rclient.hmsetAsync(key, { pid, type: 'dns', target: 'rollback-test.example', action: 'block', timestamp: String(Date.now() / 1000) });
    origIsFirewallaOrCloud = pm2.isFirewallaOrCloud;
    origEnforceRules = pm2._enforceRules;
  });

  afterEach(async () => {
    pm2.isFirewallaOrCloud = origIsFirewallaOrCloud;
    pm2._enforceRules = origEnforceRules;
    await rclient.delAsync(key);
  });

  it('clears the activatedTime it wrote and rethrows the original error', async () => {
    pm2.isFirewallaOrCloud = () => true;
    const policy = new Policy({ pid, type: 'dns', target: 'rollback-test.example', action: 'block' });

    let error = null;
    await pm2._enforce(policy).catch(err => { error = err; });

    expect(error).to.not.be.null;
    expect(error.message).to.equal("Firewalla and it's cloud service can't be blocked.");
    expect(await rclient.hgetAsync(key, 'activatedTime')).to.be.null;
    expect(policy.activatedTime).to.be.undefined;
  });

  it('keeps an activatedTime that was already set before this enforcement', async () => {
    await rclient.hsetAsync(key, 'activatedTime', '1700000000.5');
    pm2.isFirewallaOrCloud = () => true;
    const policy = new Policy({ pid, type: 'dns', target: 'rollback-test.example', action: 'block', activatedTime: '1700000000.5' });

    let error = null;
    await pm2._enforce(policy).catch(err => { error = err; });

    expect(error).to.not.be.null;
    expect(await rclient.hgetAsync(key, 'activatedTime')).to.equal('1700000000.5');
    expect(policy.activatedTime).to.equal('1700000000.5');
  });

  it('keeps activatedTime when enforcement succeeds', async () => {
    pm2._enforceRules = async () => {};
    const policy = new Policy({ pid, type: 'dns', target: 'rollback-test.example', action: 'block' });

    await pm2._enforce(policy);

    expect(policy.activatedTime).to.be.a('number');
    expect(await rclient.hgetAsync(key, 'activatedTime')).to.equal(String(policy.activatedTime));
  });

  it('does not clear an activatedTime written by another enforcement in the meantime', async () => {
    pm2._enforceRules = async () => {
      await rclient.hsetAsync(key, 'activatedTime', '1800000000.25');
      throw new Error('enforce failed');
    };
    const policy = new Policy({ pid, type: 'dns', target: 'rollback-test.example', action: 'block' });

    let error = null;
    await pm2._enforce(policy).catch(err => { error = err; });

    expect(error.message).to.equal('enforce failed');
    expect(await rclient.hgetAsync(key, 'activatedTime')).to.equal('1800000000.25');
  });

  it('still throws "Policy not exist" before enforcing a deleted policy', async () => {
    await rclient.delAsync(key);
    let enforceRulesCalled = false;
    pm2._enforceRules = async () => { enforceRulesCalled = true; };
    const policy = new Policy({ pid, type: 'dns', target: 'rollback-test.example', action: 'block' });

    let error = null;
    await pm2._enforce(policy).catch(err => { error = err; });

    expect(error.message).to.equal('Policy not exist');
    expect(enforceRulesCalled).to.be.false;
  });
});
