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

const chai = require('chai');
const _ = require('lodash');
const expect = chai.expect;
const { policyDifference, storedForm, ruleUpdateDifference, portForwardChange } = require('../lib/PolicyDiff.js');

describe('policyDifference', () => {
  // the keys of Monitorable.defaultPolicy() these cases use
  const defaults = { doh: { state: false }, safeSearch: { state: false }, monitor: true, acl: true, adblock: false, tags: [] };

  it('compares a key never stored against its default', () => {
    // a device whose policy was never saved in full, and the App's first full write
    const sent = { doh: { state: false }, safeSearch: { state: false }, monitor: true, acl: true, adblock: false, tags: [] };
    expect(policyDifference(sent, { tags: [] }, defaults)).to.eql([]);
    expect(policyDifference({ doh: { state: false } }, {}, defaults)).to.eql([]);
    expect(policyDifference({ monitor: true }, {}, defaults)).to.eql([]);
  });

  it('still lists a real change, also of a key never stored', () => {
    expect(policyDifference({ doh: { state: true }, monitor: true }, { monitor: true }, defaults)).to.eql(['doh']);
    expect(policyDifference({ monitor: false }, {}, defaults)).to.eql(['monitor']);
    expect(policyDifference({ adblock: true }, { adblock: false }, defaults)).to.eql(['adblock']);
    // a key without a default compares with nothing, as before
    expect(policyDifference({ qos: { state: true } }, {}, defaults)).to.eql(['qos']);
  });

  it('takes a stored value over the default', () => {
    expect(policyDifference({ monitor: true }, { monitor: false }, defaults)).to.eql(['monitor']);
  });

  it('counts false, null, empty string and missing as one value', () => {
    expect(policyDifference({ adblock: false, family: null, note: '' }, {}, {})).to.eql([]);
  });

  it('keeps a sub-key sent as false apart from a missing one inside an object', () => {
    // networkApiAccess, default-on notify fields and MonitorablePolicyPlugin tell false from missing
    expect(policyDifference({ apiAccess: {} }, { apiAccess: { enabled: false } }, {})).to.eql(['apiAccess']);
    expect(policyDifference({ notify: { state: 1, phone_paired: false } }, { notify: { state: 1 } }, {})).to.eql(['notify']);
    expect(policyDifference({ ntp_redirect: {} }, { ntp_redirect: { state: false } }, {})).to.eql(['ntp_redirect']);
    expect(policyDifference({ doh: { state: false, server: '' } }, { doh: {} }, defaults)).to.eql(['doh']);
    expect(policyDifference({ doh: { state: false } }, { doh: { state: false } }, defaults)).to.eql([]);
  });

  it('leaves out a sub-key the setter merges back from the stored object', () => {
    // HostManager.setPolicyAsync() merges the stored dnsmasq and vpn into the request's
    const stored = { dnsmasq: { secondaryDnsServers: ['1.1.1.1'], alternativeDnsServers: ['8.8.8.8'] }, vpn: { state: true, noSNAT: true } };
    const merged = ['dnsmasq', 'vpn'];
    expect(policyDifference({ dnsmasq: { secondaryDnsServers: ['1.1.1.1'] } }, stored, defaults, { merged })).to.eql([]);
    expect(policyDifference({ vpn: { state: true } }, stored, defaults, { merged })).to.eql([]);
    expect(policyDifference({ vpn: { state: false } }, stored, defaults, { merged })).to.eql(['vpn']);
    expect(policyDifference({ vpn: { state: true, noSNAT: false } }, stored, defaults, { merged })).to.eql(['vpn']);
    // a target whose setter replaces the object: the dropped sub-key is a change
    expect(policyDifference({ dnsmasq: { secondaryDnsServers: ['1.1.1.1'] } }, stored, defaults)).to.eql(['dnsmasq']);
  });

  it('counts vpn and dnsmasq sent as null, false, 0 or "" on the system target as no change', () => {
    // HostManager.setPolicyAsync() stores Object.assign({}, stored, sent): a value that is no object leaves the stored one
    const stored = { dnsmasq: { secondaryDnsServers: ['1.1.1.1'] }, vpn: { state: true } };
    const merged = ['dnsmasq', 'vpn'];
    for (const v of [null, false, 0, '', true])
      expect(policyDifference({ vpn: v, dnsmasq: v }, stored, defaults, { merged }), JSON.stringify(v)).to.eql([]);
    // a target whose setter replaces the object: null over a stored object is a change
    expect(policyDifference({ vpn: null }, stored, defaults)).to.eql(['vpn']);
  });

  it('takes the change a processor decided for its key', () => {
    // a port forward removal of a forward the box does not have changes nothing
    expect(policyDifference({ portforward: { state: false, dport: 80 } }, {}, defaults, { decided: { portforward: false } })).to.eql([]);
    expect(policyDifference({ portforward: { state: false, dport: 80 } }, {}, defaults, { decided: { portforward: true } })).to.eql(['portforward']);
  });

  it('compares tag lists the way the setter stores them', () => {
    const value = storedForm({ tags: [5], userTags: [7, '8'], deviceTags: [], ssidTags: [9], acl: [1] });
    expect(value).to.eql({ tags: ['5'], userTags: ['7', '8'], deviceTags: [], ssidTags: ['9'], acl: [1] });
    expect(policyDifference(storedForm({ tags: [5] }), { tags: ['5'] }, defaults)).to.eql([]);
    expect(policyDifference(storedForm({ tags: [5, 6] }), { tags: ['5'] }, defaults)).to.eql(['tags']);
  });

  it('leaves out the vpn fields the box writes back itself on the system target', () => {
    // VpnManager start()/stop() return these and PolicyManager vpn() stores them, a later full write sends fewer;
    // the system setter merges them back
    const vpn = { state: true, serverNetwork: '10.1.1.0', netmask: '255.255.255.0', localPort: 1194, externalPort: 1194, protocol: 'udp' };
    const stored = { vpn: Object.assign({ serverNetwork6: 'fd01::/64', portmapped: false }, vpn) };
    expect(policyDifference({ vpn }, stored, defaults, { merged: ['vpn'] })).to.eql([]);
    expect(policyDifference({ vpn: Object.assign({}, vpn, { state: false }) }, stored, defaults, { merged: ['vpn'] })).to.eql(['vpn']);
  });

  it('lists a sub-key the request dropped, a speed test back on the automatic server', () => {
    const server = { state: true, cron: '49 2 * * *', vendor: 'ookla', serverId: '3633' };
    const automatic = { state: true, cron: '49 2 * * *' };
    expect(policyDifference({ internet_speedtest: automatic }, { internet_speedtest: server }, {})).to.eql(['internet_speedtest']);
    expect(policyDifference({ internet_speedtest: server }, { internet_speedtest: automatic }, {})).to.eql(['internet_speedtest']);
    // a sub-key sent as false where none is stored is a change: notify reads a missing default-on type as on
    expect(policyDifference({ notify: { state: 1, ALARM_INTEL: false } }, { notify: { state: 1 } }, {})).to.eql(['notify']);
    expect(policyDifference({ app: { family: { state: false } } }, { app: { family: { state: true } } }, {})).to.eql(['app']);
  });

  it('keeps a null state apart from false inside an object, null is disabled and false unset', () => {
    // SafeSearchPlugin and DNSCryptPlugin: state false follows the group or network, state null turns it off
    expect(policyDifference({ safeSearch: { state: false } }, { safeSearch: { state: null } }, defaults)).to.eql(['safeSearch']);
    expect(policyDifference({ doh: { state: null } }, { doh: { state: false } }, defaults)).to.eql(['doh']);
    expect(policyDifference({ doh: { state: null } }, {}, defaults)).to.eql(['doh']);
    expect(policyDifference({ safeSearch: { state: false } }, {}, defaults)).to.eql([]);
  });

  it('compares lists and values of another type as a whole', () => {
    expect(policyDifference({ tags: ['1'] }, { tags: ['1', '2'] }, defaults)).to.eql(['tags']);
    expect(policyDifference({ doh: true }, { doh: { state: true } }, defaults)).to.eql(['doh']);
  });

  it('reads nothing from a missing stored policy or defaults', () => {
    expect(policyDifference({ monitor: true }, null, null)).to.eql(['monitor']);
    expect(policyDifference({ monitor: false }, undefined, undefined)).to.eql([]);
  });
});

describe('ruleUpdateDifference', () => {
  // a rule as pm2.getPolicy() reads it: redis gives strings, the Policy constructor parses only its own keys
  // (dnsmasq_only, trust, upnp to booleans, scope and the other lists to arrays, empty lists dropped)
  const stored = {
    pid: '12', type: 'dns', target: 'example.com', action: 'block', direction: 'bidirection', disabled: '0',
    dnsmasq_only: false, trust: false, upnp: false, useTLS: 'true', scope: ['AA:BB:CC:DD:EE:01'],
    timestamp: '1798000000.123', updatedTime: '1798000100.5', activatedTime: '1798000100.6', lastActivatedTime: '1798000100.6',
  };
  // what the App sends back (FWPolicyMetaData toPayload, FWBox+Comms updatePolicy): numbers and booleans, guids []
  const sent = Object.assign({}, stored, {
    disabled: 0, dnsmasq_only: 0, trust: '', useTLS: true, guids: [], timestamp: 1798000000.123,
    activatedTime: 1798000100.6, lastActivatedTime: 1798000100.6, updatedTime: 1798000999.1, // set by the handler
  });

  it('lists nothing for an edit that sends the stored rule back as numbers', () => {
    // a box row: disabled 0 over "0" read diff [updatedTime, action, trust, useTLS, timestamp, disabled, direction, dnsmasq_only, guids]
    const after = Object.assign({}, stored, { updatedTime: '1798000999.1' });
    expect(ruleUpdateDifference(sent, stored, after)).to.eql([]);
  });

  it('lists only disabled and idleTs for a pause', () => {
    // a box row: disabled 1 over "0" read diff [updatedTime, idleTs, useTLS, timestamp, lastActivatedTime, activatedTime, disabled, guids]
    const until = Object.assign({}, sent, { disabled: 1, idleTs: 1798090000 });
    const after = Object.assign({}, stored, { disabled: '1', idleTs: '1798090000', updatedTime: '1798000999.1' });
    expect(ruleUpdateDifference(until, stored, after)).to.eql(['disabled', 'idleTs']);
    // paused with no end: idleTs "" is not stored (updatePolicyAsync drops empty fields)
    const always = Object.assign({}, sent, { disabled: 1, idleTs: '' });
    expect(ruleUpdateDifference(always, stored, Object.assign({}, stored, { disabled: '1' }))).to.eql(['disabled']);
  });

  it('lists a field the user changed', () => {
    const edit = Object.assign({}, sent, { target: 'example.org', scope: ['AA:BB:CC:DD:EE:02'] });
    const after = Object.assign({}, stored, { target: 'example.org', scope: ['AA:BB:CC:DD:EE:02'] });
    expect(ruleUpdateDifference(edit, stored, after)).to.eql(['target', 'scope']);
  });

  it('leaves out the fields the box sets itself and the fields the request did not send', () => {
    const after = Object.assign({}, stored, { timestamp: '1798000999', activatedTime: '1798000999', lastActivatedTime: '1798000999', hitCount: '3', lastHitTs: '1798000999' });
    expect(ruleUpdateDifference({ pid: '12', disabled: 0, timestamp: 1, activatedTime: 1, lastActivatedTime: 1, hitCount: 0, lastHitTs: 0 }, stored, after)).to.eql([]);
    expect(ruleUpdateDifference({ pid: '12', notes: 'kids' }, stored, Object.assign({}, stored, { notes: 'kids', cronTime: '0 8 * * *' }))).to.eql(['notes']);
  });

  it('lists the stored field a renamed request field changed', () => {
    // the Policy constructor stores i.target as target, i.type as type, and the identities sent in scope as guids
    const legacy = { pid: '12', 'i.target': 'example.org' };
    expect(ruleUpdateDifference(legacy, stored, Object.assign({}, stored, { target: 'example.org' }))).to.eql(['target']);
    expect(ruleUpdateDifference({ pid: '12', 'i.type': 'domain' }, stored, Object.assign({}, stored, { type: 'domain' }))).to.eql(['type']);
    const peer = { pid: '12', scope: ['AA:BB:CC:DD:EE:01', 'wg_peer:peer-1'] };
    expect(ruleUpdateDifference(peer, stored, Object.assign({}, stored, { guids: ['wg_peer:peer-1'] }))).to.eql(['guids']);
    // a type change re-cases the stored target
    const mac = Object.assign({}, stored, { type: 'ip', target: 'aa:bb:cc:dd:ee:09' });
    expect(ruleUpdateDifference({ pid: '12', type: 'mac' }, mac, Object.assign({}, mac, { type: 'mac', target: 'AA:BB:CC:DD:EE:09' }))).to.eql(['type', 'target']);
    // a stored field the request did not touch still stays out
    expect(ruleUpdateDifference(legacy, stored, Object.assign({}, stored, { target: 'example.org', notes: 'x' }))).to.eql(['target']);
  });

  it('leaves out every field the box writes on a stored rule, whatever stale copy the App sends back', () => {
    const before = Object.assign({}, stored, { appTimeUsed: '3', disturbTimeUsed: '4', statsResetTs: '1798000500', lastHitFlow: '{"kind":"flow","ts":2}',
      zssidsDeviceIPs: '192.168.1.5', dmzModeSuspended: '1', affectedPids: ['7'] });
    const edit = Object.assign({}, before, { notes: 'kids', appTimeUsed: 2, disturbTimeUsed: 1, statsResetTs: 1, lastHitFlow: { kind: 'flow', ts: 1 },
      zssidsDeviceIPs: '', dmzModeSuspended: '', affectedPids: [] });
    expect(ruleUpdateDifference(edit, before, Object.assign({}, edit, { notes: 'kids' }))).to.eql(['notes']);
  });

  it('leaves out shouldDelete, which autoblock revalidation writes', () => {
    // a stale copy sends shouldDelete 0 back over the "1" the box wrote
    const before = Object.assign({}, stored, { shouldDelete: '1' });
    const edit = Object.assign({}, sent, { notes: 'kids', shouldDelete: 0 });
    expect(ruleUpdateDifference(edit, before, Object.assign({}, before, { notes: 'kids', shouldDelete: '0' }))).to.eql(['notes']);
  });

  it('reads nothing from a request that is no object', () => {
    expect(ruleUpdateDifference(null, stored, stored)).to.eql([]);
  });
});

describe('portForwardChange', () => {
  // the forwarder's own matches, by dport alone here. A removal may leave it out
  const match = {
    isSameEntry: (saved, m) => saved.dport === m.dport,
    isRemovedBy: (saved, m) => !m.dport || saved.dport === m.dport
  };
  const enabled = { dport: '80', toPort: '80', protocol: 'tcp', toMac: 'AA:BB:CC:DD:EE:01', enabled: true, state: true };
  const disabled = { dport: '81', toPort: '81', protocol: 'tcp', toMac: 'AA:BB:CC:DD:EE:01', enabled: false };
  const maps = [enabled, disabled];

  it('counts a request identical to a stored forward as no change', () => {
    expect(portForwardChange(Object.assign({}, enabled), maps, match)).to.eql({ change: 'updated', changed: false });
    expect(portForwardChange(Object.assign({}, disabled), maps, match)).to.eql({ change: 'updated', changed: false });
    // the processor takes a missing enabled as true
    expect(portForwardChange(_.omit(enabled, 'enabled'), maps, match)).to.eql({ change: 'updated', changed: false });
    // no description and an empty one read the same
    expect(portForwardChange(Object.assign({}, enabled, { description: '' }), maps, match)).to.eql({ change: 'updated', changed: false });
  });

  it('counts a changed enabled, schedule or description as an update and a forward the box lacks as a creation', () => {
    expect(portForwardChange(Object.assign({}, enabled, { enabled: false }), maps, match)).to.eql({ change: 'updated', changed: true });
    expect(portForwardChange(Object.assign({}, enabled, { cronTime: '0 8 * * *', duration: 3600 }), maps, match)).to.eql({ change: 'updated', changed: true });
    expect(portForwardChange(Object.assign({}, enabled, { description: 'web' }), maps, match)).to.eql({ change: 'updated', changed: true });
    expect(portForwardChange(_.omit(disabled, 'enabled'), maps, match)).to.eql({ change: 'updated', changed: true });
    expect(portForwardChange({ dport: '82', toPort: '82', protocol: 'tcp', toMac: 'AA:BB:CC:DD:EE:01' }, maps, match)).to.eql({ change: 'created', changed: true });
  });

  it('counts a request that replaces several copies of one forward as an update', () => {
    const copies = [disabled, Object.assign({}, disabled, { enabled: true })];
    expect(portForwardChange(Object.assign({}, disabled), copies, match)).to.eql({ change: 'updated', changed: true });
  });

  it('takes a state the processor reads as false as a removal', () => {
    // portforward.js applyRequestJob: obj.state == false
    for (const state of [false, 0, '0', ''])
      expect(portForwardChange(Object.assign({}, enabled, { state }), maps, match), JSON.stringify(state)).to.eql({ change: 'deleted', changed: true });
    // a removal has its own match, wider than the one of an edit
    expect(portForwardChange({ toMac: 'AA:BB:CC:DD:EE:01', state: false }, maps, match)).to.eql({ change: 'deleted', changed: true });
    // removePort() of a forward the forwarder does not have changes nothing
    expect(portForwardChange({ dport: '82', state: '0' }, maps, match)).to.eql({ change: 'deleted', changed: false });
  });

  it('reads nothing from a request that is no object', () => {
    expect(portForwardChange(null, maps, match)).to.equal(null);
  });
});
