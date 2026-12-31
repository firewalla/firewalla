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

'use strict'

const { expect } = require('chai');

const OSIPlugin = require('../sensor/OSIPlugin.js');
const identityManager = require('../net2/IdentityManager.js');
const hostManager = new (require('../net2/HostManager.js'))();
const tagManager = require('../net2/TagManager');
const Ipset = require('../net2/Ipset.js');
const rclient = require('../util/redis_manager.js').getRedisClient();

const KEY = 'osi:rules:active:test';

class FakeIdentity {
  constructor(uid, ips, groups = []) { Object.assign(this, { uid, ips, groups }); }
  getUniqueId() { return this.uid; }
  getIPs() { return this.ips; }
  async getTags(type) { return type === 'group' ? this.groups : []; }
}
class FakeWGPeer extends FakeIdentity { static getNamespace() { return 'wg_peer'; } }
class FakeAWGPeer extends FakeIdentity { static getNamespace() { return 'awg_peer'; } }
class FakeVPNProfile extends FakeIdentity { static getNamespace() { return 'vpn_profile'; } }

describe('Test OSIPlugin identity entries', function() {
  const plugin = Object.create(OSIPlugin.prototype);
  let origIdentities, origGetHostsFast, origSadd, added;

  beforeEach(() => {
    added = [];
    origIdentities = identityManager.allIdentities;
    origGetHostsFast = hostManager.getHostsFast;
    origSadd = rclient.saddAsync;
    identityManager.allIdentities = {
      // the same key on both servers, a rule only applies to the peer it names
      wg_peer: { same: new FakeWGPeer('same', ['10.1.0.2/32']) },
      awg_peer: {
        same: new FakeAWGPeer('same', ['10.2.0.2/32']),
        dual: new FakeAWGPeer('dual', ['10.2.0.3/32', 'fd00::3/128', '0.0.0.0/0', '192.168.9.0/24'], ['99']),
      },
      vpn_profile: { ovpn: new FakeVPNProfile('ovpn', ['10.3.0.2']) },
    };
    hostManager.getHostsFast = () => [];
    rclient.saddAsync = async (key, value) => { added.push(value); };
  });

  afterEach(() => {
    identityManager.allIdentities = origIdentities;
    hostManager.getHostsFast = origGetHostsFast;
    rclient.saddAsync = origSadd;
  });

  it('adds the WireGuard or AmneziaWG peer a rule names', async () => {
    await plugin.processRule({ type: 'mac', guids: ['wg_peer:same'] }, KEY);
    expect(added).to.deep.equal(['identity,same,10.1.0.2/32']);
    added = [];
    await plugin.processRule({ type: 'mac', guids: ['awg_peer:same'] }, KEY);
    expect(added).to.deep.equal(['identity,same,10.2.0.2/32']);
  });

  it('skips a deleted peer and an OpenVPN profile', async () => {
    await plugin.processRule({ type: 'mac', guids: ['awg_peer:gone', 'vpn_profile:ovpn'] }, KEY);
    expect(added).to.deep.equal([]);
  });

  it('leaves out addresses the ipv4 ipset cannot take', async () => {
    await plugin.processRule({ type: 'mac', guids: ['awg_peer:dual'] }, KEY);
    expect(added).to.deep.equal(['identity,dual,10.2.0.3/32', 'identity,dual,192.168.9.0/24']);
    added = [];
    await plugin.processRule({ type: 'mac', tag: ['tag:99'] }, KEY);
    expect(added).to.deep.equal(['identityTag,99,dual,10.2.0.3/32', 'identityTag,99,dual,192.168.9.0/24']);
  });
});

describe('Test OSIPlugin release at startup', function() {
  const cp = require('child-process-promise');
  const sem = require('../sensor/SensorEventManager.js').getInstance();
  const Message = require('../net2/Message.js');
  const path = require.resolve('../sensor/OSIPlugin.js');
  const saved = {};
  let plugin, handlers, flushed, pools, kernel, adminStop, hosts, tags;

  beforeEach(() => {
    flushed = [];
    handlers = {};
    pools = {};
    kernel = {};
    adminStop = false;
    hosts = {};
    tags = {};
    Object.assign(saved, { getHost: hostManager.getHostFastByMAC, tags: tagManager.tags, del: Ipset.del, smembers: rclient.smembersAsync, type: rclient.typeAsync, identities: identityManager.allIdentities,
      execFile: cp.execFile, on: sem.on, once: sem.once, module: require.cache[path] });
    // a copy of the plugin that records its ipset commands instead of running them on the box
    rclient.smembersAsync = async (key) => pools[key] || [];
    rclient.typeAsync = async () => adminStop ? 'string' : 'none';
    identityManager.isInitialized = () => true;
    hostManager.getHostFastByMAC = (mac) => hosts[mac];
    tagManager.tags = tags;
    Ipset.del = async (setName, element) => { flushed.push(element); };
    cp.execFile = async (cmd, args) => {
      if (args[1] === 'test') { // ipset test <set> <subnet>
        if (!(kernel[args[2]] || []).includes(args[3])) throw new Error('is NOT in set');
        return;
      }
      flushed.push(args[args.length - 1]);
    };
    delete require.cache[path];
    const FreshPlugin = require(path);
    sem.on = sem.once = (type, handler) => { handlers[type] = handler; };
    plugin = Object.create(FreshPlugin.prototype);
    plugin.config = {};
    plugin.releaseBrake = async () => { flushed.push('released'); };
    plugin.run();
  });

  afterEach(() => {
    plugin._stop = true; // ends a wait that is still running
    rclient.smembersAsync = saved.smembers;
    rclient.typeAsync = saved.type;
    identityManager.allIdentities = saved.identities;
    hostManager.getHostFastByMAC = saved.getHost;
    tagManager.tags = saved.tags;
    Ipset.del = saved.del;
    delete identityManager.isInitialized;
    cp.execFile = saved.execFile;
    sem.on = saved.on;
    sem.once = saved.once;
    require.cache[path] = saved.module;
  });

  const firstBatchApplied = async () => {
    for (const type of [Message.MSG_OSI_NETWORK_PROFILE_INITIALIZED, Message.MSG_OSI_INBOUND_BLOCK_RULES_DONE,
      Message.MSG_OSI_GLOBAL_VPN_CLIENT_POLICY_DONE, Message.MSG_OSI_RULES_DONE, 'Policy:AllInitialized'])
      await handlers[type]({ type });
  };

  it('opens only the WAN inbound side while rules are still queued', async () => {
    await firstBatchApplied();
    for (const phase of ['init', 'queuing', 'processing'])
      await handlers['Control:StateChanged']({ phase });
    expect(flushed).to.deep.equal(['osi_wan_inbound_set', 'osi_wan_inbound_set6']);
  });

  it('releases the held targets once when the queues are drained', async () => {
    await firstBatchApplied();
    flushed = [];
    await handlers['Control:StateChanged']({ phase: 'autonomous' });
    expect(flushed).to.include.members(['osi_match_all_knob', 'osi_match_all_knob6', 'released']);
    flushed = [];
    await handlers['Control:StateChanged']({ phase: 'autonomous' });
    expect(flushed).to.deep.equal([]);
  });

  it('releases nothing when the queues are drained before the first batch is reported', async () => {
    await handlers['Control:StateChanged']({ phase: 'autonomous' });
    expect(flushed).to.deep.equal([]);
    await firstBatchApplied();
    expect(flushed).to.include.members(['osi_wan_inbound_set', 'osi_match_all_knob', 'released']);
  });

  class HeldPeer extends FakeAWGPeer {
    static getEnforcementIPsetName(uid) { return `set_${uid}`; }
    isIPLoaded() { return Boolean(this.loaded); }
  }
  // both steps of IdentityManager: the address is known, and it is applied by the ipset process
  const setAddress = (peer) => { peer.loaded = true; kernel[`set_${peer.uid}`] = peer.ips; };

  it('holds until the addresses of the peers in both pools are set', async () => {
    const direct = new HeldPeer('direct', ['10.1.0.2/32']), byTag = new HeldPeer('byTag', ['10.2.0.2/32']);
    identityManager.allIdentities = { wg_peer: { direct }, awg_peer: { byTag, other: new HeldPeer('other', ['10.2.0.3/32']) } };
    pools = { 'osi:rules:active': ['identity,direct,10.1.0.2/32', 'mac,20:6D:31:00:00:01'], 'osi:active': ['identityTag,7,byTag,10.2.0.2/32'] };
    await firstBatchApplied();
    flushed = [];
    const released = handlers['Control:StateChanged']({ phase: 'autonomous' });
    setAddress(direct);
    await new Promise(resolve => setTimeout(resolve, 700));
    expect(flushed).to.deep.equal([]); // the peer of the group is still missing
    setAddress(byTag);
    await released; // a peer in no pool is not waited for
    expect(flushed).to.include.members(['osi_match_all_knob', 'released']);
  });

  it('holds while an address is known but not in the kernel yet', async () => {
    const peer = new HeldPeer('peer', ['10.1.0.2/32', '192.168.9.0/24', 'fd00::2/128']);
    identityManager.allIdentities = { awg_peer: { peer } };
    pools = { 'osi:active': ['identity,peer,10.1.0.2/32'] };
    peer.loaded = true;
    expect(await plugin.areHeldPeersReady()).to.be.false;
    kernel.set_peer = ['10.1.0.2/32'];
    expect(await plugin.areHeldPeersReady()).to.be.false;
    kernel.set_peer = ['10.1.0.2/32', '192.168.9.0/24']; // ipv6 is not held
    expect(await plugin.areHeldPeersReady()).to.be.true;
  });

  it('does not wait for peers when OSI is stopped by the admin, also during the wait', async () => {
    identityManager.allIdentities = { awg_peer: { peer: new HeldPeer('peer', ['10.1.0.2/32']) } };
    pools = { 'osi:active': ['identity,peer,10.1.0.2/32'] };
    await firstBatchApplied();
    flushed = [];
    const released = handlers['Control:StateChanged']({ phase: 'autonomous' });
    await new Promise(resolve => setTimeout(resolve, 200));
    expect(flushed).to.deep.equal([]);
    adminStop = true;
    await released;
    expect(flushed).to.include.members(['osi_match_all_knob', 'released']);
  });

  it('does not wait for a deleted peer, but does while the peers are not loaded', async () => {
    identityManager.allIdentities = { wg_peer: {}, awg_peer: {} };
    pools = { 'osi:active': ['identity,gone,10.1.0.2/32'] };
    expect(await plugin.areHeldPeersReady()).to.be.true;
    identityManager.isInitialized = () => false;
    expect(await plugin.areHeldPeersReady()).to.be.false;
  });

  it('stays held and keeps trying when the pools cannot be read', async () => {
    let failures = 2;
    rclient.smembersAsync = async () => { if (failures-- > 0) throw new Error('redis is loading'); return []; };
    await firstBatchApplied();
    flushed = [];
    const released = handlers['Control:StateChanged']({ phase: 'autonomous' });
    await new Promise(resolve => setTimeout(resolve, 200));
    expect(flushed).to.deep.equal([]);
    await released;
    expect(flushed).to.include.members(['osi_match_all_knob', 'released']);
  });

  const PEER = 'I1kq9nSVIMnIwZmtNV17TQshU5+O4JkrrKKy/fl9I00=';
  const peerPool = [`identity,${PEER},10.1.0.2/32`, `identity,${PEER},192.168.9.0/24`, 'identity,other,10.1.0.3/32',
    `identityTag,7,${PEER},10.1.0.4/32`, `identityTag,8,${PEER},10.1.0.5/32`, 'identityTag,7,other,10.1.0.6/32', 'mac,20:6D:31:00:00:01'];

  it('marks only the direct entries of a verified peer', async () => {
    pools = { 'osi:active': peerPool };
    await handlers[Message.MSG_OSI_VERIFIED]({ targetType: 'AWGPeer', uid: PEER });
    expect(flushed).to.deep.equal(['10.1.0.2/32', '192.168.9.0/24']);
  });

  it('marks only the entries of the applied group, whichever of the peer and the group comes first', async () => {
    pools = { 'osi:active': peerPool };
    await handlers[Message.MSG_OSI_TARGET_TAGS_APPLIED]({ targetType: 'WGPeer', uid: PEER, tags: [7] });
    expect(flushed).to.deep.equal([]);
    await handlers[Message.MSG_OSI_VERIFIED]({ targetType: 'Tag', uid: '7' });
    expect(flushed).to.deep.equal(['10.1.0.4/32']);
    flushed = [];
    await handlers[Message.MSG_OSI_TARGET_TAGS_APPLIED]({ targetType: 'WGPeer', uid: PEER, tags: [7] });
    expect(flushed).to.deep.equal(['10.1.0.4/32']);
  });

  // a device or peer: the groups joined, and whether its own policy is applied
  const member = (joined = [], init = false) => ({ joined, init, getAllAppliedTags() { return this.joined; } });
  const MAC = '20:6D:31:00:00:01', MAC2 = '20:6D:31:00:00:02';

  // resolves to false if the held targets are not released within ms
  const releasedIn = (released, ms) => Promise.race([released.then(() => true), new Promise(resolve => setTimeout(resolve, ms, false))]);

  it('holds until the members of a group with a rule have joined it, device and peer', async () => {
    const peer = Object.assign(new HeldPeer('peer', ['10.1.0.2/32']), member());
    setAddress(peer);
    hosts[MAC] = member(['8']); // in another group only
    identityManager.allIdentities = { awg_peer: { peer } };
    pools = { 'osi:rules:active': [`tag,7,${MAC}`, 'identityTag,7,peer,10.1.0.2/32'] };
    await firstBatchApplied();
    flushed = [];
    const released = handlers['Control:StateChanged']({ phase: 'autonomous' });
    hosts[MAC].joined = ['8', '7'];
    expect(await releasedIn(released, 700)).to.be.false; // the peer is still missing
    expect(flushed).to.deep.equal([]);
    peer.joined = ['7'];
    await released;
    expect(flushed).to.include.members(['osi_match_all_knob', 'released']);
  });

  it('waits for a listed member that left the group only until its policy is applied', async () => {
    hosts[MAC] = member(); // no group and no policy loaded yet looks the same as having left
    pools = { 'osi:rules:active': [`tag,7,${MAC}`] };
    expect(await plugin.getMembersNotJoined()).to.have.lengthOf(1);
    hosts[MAC].init = true;
    expect(await plugin.getMembersNotJoined()).to.have.lengthOf(0);
  });

  it('does not wait for a device that is not loaded, a group without members, or a group assigned to a VPN', async () => {
    hosts[MAC2] = member();
    pools = { 'osi:rules:active': [`tag,7,${MAC}`, `mac,${MAC2}`], 'osi:active': [`tag,8,${MAC2}`] };
    expect(await plugin.getMembersNotJoined()).to.have.lengthOf(0);
  });

  it('stops waiting for members after the limit, but not for the address of a peer', async () => {
    const peer = Object.assign(new HeldPeer('peer', ['10.1.0.2/32']), member(['7']));
    hosts[MAC] = member();
    identityManager.allIdentities = { awg_peer: { peer } };
    pools = { 'osi:rules:active': [`tag,7,${MAC}`, 'identityTag,7,peer,10.1.0.2/32'] };
    plugin.config = { memberWait: 0.1 };
    await firstBatchApplied();
    const released = handlers['Control:StateChanged']({ phase: 'autonomous' });
    expect(await releasedIn(released, 700)).to.be.false;
    setAddress(peer);
    await released;
    expect(flushed).to.include.members(['osi_match_all_knob', 'released']);
  });

  const releaseLeft = async () => {
    flushed = [];
    await plugin.releaseLeftMembers();
    return flushed;
  };

  it('removes a device and a peer that left their group from the held ones, once', async () => {
    hosts[MAC] = member([], true);
    const peer = Object.assign(new HeldPeer('peer', ['10.1.0.2/32']), member([], true));
    identityManager.allIdentities = { awg_peer: { peer } };
    pools = { 'osi:active': [`tag,7,${MAC}`, 'identityTag,7,peer,10.1.0.2/32'] };
    await plugin.trackHeldMembers();
    expect(await releaseLeft()).to.have.members([MAC, '10.1.0.2/32']);
    expect(await releaseLeft()).to.deep.equal([]);
  });

  it('keeps a target held while it is a member of one of the groups or assigned to a VPN itself', async () => {
    hosts[MAC] = member(['8'], true);
    hosts[MAC2] = member([], true);
    pools = { 'osi:active': [`tag,7,${MAC}`, `tag,8,${MAC}`, `tag,7,${MAC2}`, `mac,${MAC2}`, 'network,n1,10.9.0.0/24'] };
    await plugin.trackHeldMembers();
    expect(await releaseLeft()).to.deep.equal([]);
  });

  it('keeps a subnet of two peers held until both have left', async () => {
    const wg = Object.assign(new HeldPeer('wg', ['192.168.9.0/24']), member([], true));
    const awg = Object.assign(new HeldPeer('awg', ['192.168.9.0/24']), member());
    identityManager.allIdentities = { wg_peer: { wg }, awg_peer: { awg } };
    pools = { 'osi:active': ['identityTag,7,wg,192.168.9.0/24', 'identityTag,8,awg,192.168.9.0/24'] };
    await plugin.trackHeldMembers();
    expect(await releaseLeft()).to.deep.equal([]);
    awg.init = true;
    expect(await releaseLeft()).to.deep.equal(['192.168.9.0/24']);
  });

  it('keeps a target that left held until its policy and the ones of all groups are applied', async () => {
    pools = { 'osi:active': [`tag,7,${MAC}`] };
    await plugin.trackHeldMembers();
    expect(await releaseLeft()).to.deep.equal([]); // not loaded
    hosts[MAC] = member();
    expect(await releaseLeft()).to.deep.equal([]);
    hosts[MAC] = member(['9'], true);
    tags['9'] = { init: true };
    tags['10'] = { init: false }; // may be the parent of the new group
    expect(await releaseLeft()).to.deep.equal([]);
    tags['10'].init = true;
    expect(await releaseLeft()).to.deep.equal([MAC]);
  });
});
