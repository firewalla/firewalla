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

const chai = require('chai');
const expect = chai.expect;
const proxyquire = require('proxyquire');
const rclient = require('../util/redis_manager').getRedisClient();
const Constants = require('../net2/Constants.js');
const sem = require('../sensor/SensorEventManager.js').getInstance();
const { redactLog } = require('../util/util.js');
const ActionPlugin = require('../sensor/ActionPlugin.js');
const ActionOp = require('../lib/ActionOp.js');

// Trace() is captured through the module boundary, the RecordAction event through sem, so the
// split recordTracelog makes between the two sinks can be asserted (#9465)
const traced = [];
const errors = [];
const nop = () => {};
const ControllerBot = proxyquire('../lib/ControllerBot.js', {
  '../util/audit.js': (mtype, item, target, tracelog) => traced.push({ mtype, item, target, tracelog }),
  '../net2/logger.js': () => ({ error: (...args) => errors.push(args), warn: nop, info: nop, debug: nop, verbose: nop, silly: nop })
});

describe('Test ControllerBot.recordTracelog msp.data', function () {
  this.timeout(30000);

  const mspData = () => ({
    config: { alarms: { apply: { default: { state: 'ready' } } } },
    alarmSummary: { create: 0, ignore: 551, review: 7 },
    targetlists: [{ id: 'TL-1', name: 'a' }],
    mobileAccess: { It8M_iUtwHnv5qrYWN1VyQ: { profileId: 'full_access' } },
    plan: 'business',
  });
  const appInfo = { eid: 'test-eid', appID: 'test-app', platform: 'msp', version: '2.12.0(1)' };
  const ids = [];
  let events;
  let originalEmit;

  const rawmsg = (id, list, item = 'msp.data') => ({
    id, mtype: 'set', target: '0.0.0.0', appInfo, data: { item, value: { list } }
  });

  // seed the precede record GuardianSensor would have written before setMspData
  const seedOrigin = async (id, origin) => {
    ids.push(id);
    await rclient.setAsync(Constants.REDIS_KEY_HISTORY_MSG_PREFIX + id, JSON.stringify({ origin }));
    await rclient.expireAsync(Constants.REDIS_KEY_HISTORY_MSG_PREFIX + id, 120);
  };

  const record = async (msg, code = 200) => {
    traced.length = 0; events = [];
    const bot = Object.create(ControllerBot.prototype);
    await bot.recordTracelog(msg, { code, message: code == 200 ? '' : 'redis write failed' });
    return { traced: traced.slice(), events };
  };

  before(() => {
    originalEmit = sem.emitEvent;
    sem.emitEvent = (event) => { events.push(event); };
  });

  after(async () => {
    sem.emitEvent = originalEmit;
    for (const id of ids) await rclient.unlinkAsync(Constants.REDIS_KEY_HISTORY_MSG_PREFIX + id);
  });

  it('logs a summary to Trace.log but hands the full payload to action:history', async () => {
    const id = 'tracelog-test-changed';
    const next = mspData(); next.alarmSummary = { create: 0, ignore: 552, review: 7 };
    await seedOrigin(id, mspData());
    const { traced, events } = await record(rawmsg(id, next));

    expect(traced).to.have.lengthOf(1);
    expect(traced[0].tracelog.action.value.changed).to.deep.equal(['alarmSummary']);
    expect(traced[0].tracelog.action.value.list).to.be.undefined;

    const emitted = events.filter(e => e.type === 'RecordAction');
    expect(emitted).to.have.lengthOf(1);
    // the whole reason for the split: action:history must still see everything
    expect(emitted[0].action.action.value.list).to.deep.equal(next);
    expect(emitted[0].action.origin).to.deep.equal(mspData());
  });

  it('skips Trace.log when the payload is unchanged, without disturbing action:history', async () => {
    const id = 'tracelog-test-unchanged';
    await seedOrigin(id, mspData());
    const { traced, events } = await record(rawmsg(id, mspData()));

    expect(traced).to.be.empty;
    const emitted = events.filter(e => e.type === 'RecordAction');
    expect(emitted).to.have.lengthOf(1);
    expect(emitted[0].action.action.value.list).to.deep.equal(mspData());
  });

  it('still records an unchanged payload when the set failed', async () => {
    const id = 'tracelog-test-failed';
    await seedOrigin(id, mspData());
    const { traced } = await record(rawmsg(id, mspData()), 500);

    expect(traced).to.have.lengthOf(1);
    expect(traced[0].tracelog.success).to.be.false;
    expect(traced[0].tracelog.error).to.equal('redis write failed');
    // a failed set is not summarized, the attempted payload is what matters
    expect(traced[0].tracelog.action.value.list).to.deep.equal(mspData());
  });

  it('leaves other items alone', async () => {
    const id = 'tracelog-test-other';
    const value = { policy: { block: 1 } };
    const { traced } = await record({
      id, mtype: 'set', target: '0.0.0.0', appInfo, data: { item: 'policy', value }
    });
    expect(traced).to.have.lengthOf(1);
    expect(traced[0].tracelog.action.value).to.deep.equal(value);
  });

  // shapes as the iOS app sends them (saveOvpnProfile for every vpn type), values made up
  const R = '*** redacted ***';
  const vpnCases = [
    {
      name: 'wireguard conf text',
      value: { type: 'wireguard', profileId: 'wg1', config: {}, settings: { routeDNS: true },
        content: '[Interface]\nPrivateKey=AAAA\nAddress=10.0.0.2/32\n[Peer]\nPublicKey=BBBB\nPresharedKey=CCCC\nEndpoint=vpn.example.com:51820\n' },
      expected: { type: 'wireguard', profileId: 'wg1', config: {}, settings: { routeDNS: true }, content: R },
    },
    {
      name: 'openvpn file and credentials',
      value: { type: 'openvpn', profileId: 'ov1', config: {}, settings: { strictVPN: true }, user: 'u', pass: 'p1', password: 'p2',
        content: 'client\nremote vpn.example.com 1194\n<key>\n-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\n</key>\n' },
      expected: { type: 'openvpn', profileId: 'ov1', config: {}, settings: { strictVPN: true }, user: 'u', pass: R, password: R, content: R },
    },
    {
      name: 'amneziawg keys in config',
      value: { type: 'amneziawg', profileId: 'awg1', settings: { mtu: 1380 },
        config: { privateKey: 'AAAA', addresses: ['10.0.0.2/32'], peers: [{ publicKey: 'BBBB', presharedKey: 'CCCC', endpoint: 'vpn.example.com:50077' }] } },
      expected: { type: 'amneziawg', profileId: 'awg1', settings: { mtu: 1380 },
        config: { privateKey: R, addresses: ['10.0.0.2/32'], peers: [{ publicKey: 'BBBB', presharedKey: R, endpoint: 'vpn.example.com:50077' }] } },
    },
    {
      name: 'ipsec files',
      value: { type: 'ipsec', profileId: 'ip1', config: {}, files: [{ path: 'certs/client.key', content: '-----BEGIN PRIVATE KEY-----', permission: '600' }] },
      expected: { type: 'ipsec', profileId: 'ip1', config: {}, files: [{ path: 'certs/client.key', content: R, permission: '600' }] },
    },
    {
      name: 'ipsec client.p12',
      value: { type: 'ipsec', profileId: 'ip2', config: { type: 'ikev2-p12', 'client.p12': 'MIIK', password: 'pw', identity: 'id', server: 'vpn.example.com' } },
      expected: { type: 'ipsec', profileId: 'ip2', config: { type: 'ikev2-p12', 'client.p12': R, password: R, identity: 'id', server: 'vpn.example.com' } },
    },
  ];

  // fields named as secrets are masked where each sink writes: Trace.log formats through redactLog
  // (util/audit.js argumentsToString), action:history through ActionPlugin.redactRecord
  const historyRecord = (action) => ActionPlugin.prototype.redactRecord.call(null, action);

  for (const c of vpnCases) {
    it(`redacts the vpn profile in Trace.log and action:history: ${c.name}`, async () => {
      const original = JSON.parse(JSON.stringify(c.value));
      const msg = { id: `tracelog-test-vpn-${c.value.profileId}`, mtype: 'cmd', target: '0.0.0.0', appInfo, data: { item: 'saveOvpnProfile', value: c.value } };
      const { traced, events } = await record(msg);

      expect(traced).to.have.lengthOf(1);
      expect(redactLog(traced[0].tracelog).action.value).to.deep.equal(c.expected);
      const emitted = events.filter(e => e.type === 'RecordAction');
      expect(emitted).to.have.lengthOf(1);
      expect(historyRecord(emitted[0].action).action.value).to.deep.equal(c.expected);
      // the request the handler applies is left as sent
      expect(c.value).to.deep.equal(original);
    });
  }
});

describe('Test ControllerBot.recordTracelog networkConfig', function () {
  this.timeout(30000);
  const appInfo = { eid: 'test-eid', appID: 'test-app', platform: 'web', version: '1' };
  const id = 'tracelog-test-networkconfig';
  let events;
  let originalEmit;

  before(() => {
    originalEmit = sem.emitEvent;
    sem.emitEvent = (event) => { events.push(event); };
  });
  after(async () => {
    sem.emitEvent = originalEmit;
    await rclient.unlinkAsync(Constants.REDIS_KEY_HISTORY_MSG_PREFIX + id);
  });

  it('puts the networks a save removed and the saved ncid in action, next to the request ncid', async () => {
    const removed = [{ intf: 'br9', type: 'lan', name: 'Test history LAN', uuid: 'u-br9' }];
    const origin = { interface: { bridge: { br9: { meta: { name: 'Test history LAN' } } } } };
    // as netbot _precedeNetworkConfig writes it
    await rclient.setAsync(Constants.REDIS_KEY_HISTORY_MSG_PREFIX + id, JSON.stringify({ origin, diff: { interface: { bridge: {} } }, networks: { removed }, savedNcid: 'nc2' }));
    events = [];
    const bot = Object.create(ControllerBot.prototype);
    await bot.recordTracelog({ id, mtype: 'set', target: '0.0.0.0', appInfo, data: { item: 'networkConfig', value: { config: { ncid: 'nc1', interface: {} } } } }, { code: 200 });
    const action = events.find(e => e.type === 'RecordAction').action;
    expect(action.action.value.config).to.eql({ ncid: 'nc1', notes: 'other config details can be found in network config history in redis', networks: { removed }, savedNcid: 'nc2' });
    expect(action.action.mtype).to.equal('set');
    expect(action.origin).to.eql(origin); // origin and diff kept as they were
    expect(action).to.have.property('diff');
    expect(action).to.not.have.property('networks');
    expect(action).to.not.have.property('savedNcid');
  });
});

describe('Test ControllerBot.recordTracelog refs', function () {
  this.timeout(30000);
  const appInfo = { eid: 'test-eid', appID: 'test-app', platform: 'ios', version: '1' };
  let events;
  let originalEmit;

  before(() => {
    originalEmit = sem.emitEvent;
    sem.emitEvent = (event) => { events.push(event); };
  });
  after(() => { sem.emitEvent = originalEmit; });

  it('keeps only the activity fields the history row needs', async () => {
    const bot = Object.create(ControllerBot.prototype);
    const msg = { id: 'tracelog-test-activity', mtype: 'cmd', target: '0.0.0.0', appInfo,
      data: { item: 'activity:begin',
        value: { activityId: 'a1', kind: 'import', selected: ['rules'], from: { name: 'Home Gold', model: 'gold', version: '1.990', mac: 'AA:BB:CC:DD:EE:FF' } } } };
    events = [];
    await bot.recordTracelog(msg, { code: 200 });
    const [action] = events.filter(e => e.type === 'RecordAction').map(e => e.action);
    expect(action.action).to.eql({ mtype: 'cmd', item: 'activity:begin', value: { activityId: 'a1', kind: 'import', selected: ['rules'], from: { model: 'gold', version: '1.990' } } });
  });

  it('records the action when deleting the precede record fails, without an unhandled rejection', async () => {
    const bot = Object.create(ControllerBot.prototype);
    const msg = { id: 'tracelog-test-del-fails', mtype: 'cmd', target: '0.0.0.0', appInfo, data: { item: 'policy:delete', value: { policyID: '1' } } };
    const delAsync = rclient.delAsync;
    let unhandled = null;
    const onUnhandled = err => { unhandled = err };
    process.on('unhandledRejection', onUnhandled);
    rclient.delAsync = () => Promise.reject(new Error('redis down'));
    try {
      events = [];
      await bot.recordTracelog(msg, { code: 200 });
      await new Promise(resolve => setTimeout(resolve, 50));
    } finally {
      rclient.delAsync = delAsync;
      process.removeListener('unhandledRejection', onUnhandled);
    }
    expect(unhandled).to.equal(null);
    expect(events.filter(e => e.type === 'RecordAction').length).to.equal(1);
  });

  it('records what netbot noted the request did, never a change the request sent', async () => {
    const bot = Object.create(ControllerBot.prototype);
    const msg = { id: 'tracelog-test-change', mtype: 'set', target: '0.0.0.0', appInfo, data: { item: 'policy', value: { portforward: { dport: '80', toPort: '80', protocol: 'tcp', toMac: 'aa:bb:cc:dd:ee:ff' } }, change: 'deleted' } };
    bot.noteRequestChange(msg, 'created');
    events = [];
    await bot.recordTracelog(msg, { code: 200 });
    const [action] = events.filter(e => e.type === 'RecordAction').map(e => e.action);
    expect(action.action.change).to.equal('created');
    const sent = { id: 'tracelog-test-change2', mtype: 'set', target: '0.0.0.0', appInfo, data: { item: 'policy', value: { adblock: true }, change: 'deleted' } };
    events = [];
    await bot.recordTracelog(sent, { code: 200 });
    const [other] = events.filter(e => e.type === 'RecordAction').map(e => e.action);
    expect(other.action).to.not.have.property('change');
  });

  it('leaves refs to ActionPlugin, the group netbot resolved only names the objectId', async () => {
    const bot = Object.create(ControllerBot.prototype);
    const msg = { id: 'tracelog-test-refs', mtype: 'cmd', target: '0.0.0.0', appInfo, data: { item: 'tag:remove', value: { name: 'Kids' } } };
    bot.noteRequestRefs(msg, { tag: { '33': {} } });
    events = [];
    await bot.recordTracelog(msg, { code: 200 });
    const [action] = events.filter(e => e.type === 'RecordAction').map(e => e.action);
    expect(action).to.not.have.property('refs');
    expect(action.action.objectId).to.eql({ uid: '33' });
  });
});

describe('Test ControllerBot.recordTracelog objectId', function () {
  this.timeout(30000);

  const appInfo = { eid: 'test-eid', appID: 'test-app', platform: 'ios', version: '1.71(23)' };
  let events;
  let originalEmit;

  const record = async (item, value, data, code = 200) => {
    traced.length = 0; events = [];
    const bot = Object.create(ControllerBot.prototype);
    const msg = { id: `tracelog-test-objectid-${item}`, mtype: 'cmd', target: '0.0.0.0', appInfo, data: { item, value } };
    await bot.recordTracelog(msg, { code, data, message: code == 200 ? '' : 'failed' });
    return events.filter(e => e.type === 'RecordAction').map(e => e.action);
  };

  before(() => {
    originalEmit = sem.emitEvent;
    sem.emitEvent = (event) => { events.push(event); };
  });

  after(() => {
    sem.emitEvent = originalEmit;
  });

  // responses as the netbot handlers return them, values made up
  const cases = [
    // a copied rule: the request carries the source rule's pid, the response the new one
    { item: 'policy:create', value: { pid: '12', type: 'dns', target: 'a.com' }, data: { pid: '13943', type: 'dns', target: 'a.com' }, expected: { pid: '13943' } },
    { item: 'alarm:block', value: { alarmID: '7' }, data: { pid: '20' }, expected: { pid: '20', aid: '7' } },
    { item: 'alarm:block', value: { alarmID: '7', matchAll: true }, data: { policy: { pid: '21' }, otherAlarms: [] }, expected: { pid: '21', aid: '7' } },
    { item: 'alarm:addRule', value: { alarmID: '7' }, data: { policy: { pid: '22' }, otherAlarms: [] }, expected: { pid: '22', aid: '7' } },
    { item: 'tag:create', value: { name: 'g1' }, data: { uid: '5', name: 'g1' }, expected: { uid: '5' } },
    { item: 'saveVpnProfile', value: { type: 'wireguard', profileId: 'wg1', settings: {} }, data: {}, expected: { profileId: 'wg1' } },
    { item: 'deleteVpnProfile', value: { type: 'wireguard', profileId: 'wg1' }, data: undefined, expected: { profileId: 'wg1' } },
    { item: 'tag:create', value: { name: 'u1', affiliated: { name: 'u1-devices' } }, data: { uid: '6', affiliatedTag: { uid: '7' } }, expected: { uid: '6', affiliatedUid: '7' } },
    // handlers return Policy / Exception instances, not plain objects
    { item: 'exception:create', value: { type: 'ALARM_NEW_DEVICE' }, data: new (class Exception { constructor() { this.eid = '30'; } })(), expected: { eid: '30' } },
    { item: 'alarm:block', value: { alarmID: '8' }, data: new (class Policy { constructor() { this.pid = '23'; } })(), expected: { pid: '23', aid: '8' } },
    { item: 'alarm:allow', value: { alarmID: '7', matchAll: true }, data: { exception: { eid: '31' }, otherAlarms: [] }, expected: { eid: '31', aid: '7' } },
    // an updated user returns the affiliated group's uid as saved in its metadata
    { item: 'tag:create', value: { name: 'u1', affiliated: { name: 'u1-devices' } }, data: { uid: '6', affiliatedTag: '8' }, expected: { uid: '6', affiliatedUid: '8' } },
    // affiliatedTag the app put in obj itself is not a group the box created or resolved
    { item: 'tag:create', value: { name: 'u2', obj: { affiliatedTag: '5' } }, data: { uid: '10', affiliatedTag: '5' }, expected: { uid: '10' } },
    // a policy's own fields can include a custom `policy`, the saved pid is the top-level one
    { item: 'alarm:block', value: { alarmID: '9' }, data: { pid: '24', policy: { pid: '99' } }, expected: { pid: '24', aid: '9' } },
    // ids the box assigns, from the response
    { item: 'createOrUpdateRuleGroup', value: { obj: { name: 'rg' } }, data: { uuid: 'rg-1', name: 'rg' }, expected: { uuid: 'rg-1' } },
    { item: 'createOrUpdateCustomizedCategory', value: { obj: { name: 'c' } }, data: { category: 'cat-1', name: 'c' }, expected: { category: 'cat-1' } },
    { item: 'vipProfile:create', value: { name: 'v', uid: 'vip-1' }, data: { name: 'v', uid: 'vip-1' }, expected: { uid: 'vip-1' } },
    { item: 'policy:batch', value: { actions: { create: [{ type: 'dns' }, { type: 'ip' }], update: [{ pid: '41', disabled: '1' }], delete: ['42'] } },
      data: { create: [{ pid: '40' }, 'duplicated'], update: [{ pid: '41' }], delete: [{ pid: '42' }] }, expected: { pid: ['40', '41', '42'] } },
    // rejected ones are left out
    { item: 'policy:batch', value: { actions: { update: [{ pid: '41' }, { pid: '43' }], delete: ['42', '44'] } },
      data: { create: [], update: [{ pid: '41' }, 'duplicated'], delete: [{ pid: '42' }, 'invalid policy'] }, expected: { pid: ['41', '42'] } },
    // ids the request carries, and handlers that return nothing
    { item: 'policy:update', value: { pid: '1300', disabled: '1' }, data: { pid: '1300' }, expected: { pid: '1300' } },
    { item: 'policy:toggle', value: { pid: 1300 }, data: { pid: '1300' }, expected: { pid: 1300 } },
    { item: 'policy:enable', value: { policyID: '5' }, data: { pid: '5' }, expected: { pid: '5' } },
    { item: 'policy:disable', value: { policyID: '5' }, data: { pid: '5' }, expected: { pid: '5' } },
    { item: 'policy:delete', value: { policyID: '5' }, data: { pid: '5', deleted: true }, expected: { pid: '5' } },
    { item: 'policy:delete', value: { policyIDs: ['5', '6', '7'] }, data: { 5: { pid: '5' }, 6: { pid: '6' }, 7: 'invalid policy' }, expected: { pid: ['5', '6'] } },
    { item: 'policy:resetStats', value: { policyIDs: ['5'] }, data: undefined, expected: { pid: ['5'] } },
    { item: 'alarm:unblock', value: { alarmID: '7' }, data: undefined, expected: { aid: '7' } },
    { item: 'alarm:unallow', value: { alarmID: '7' }, data: undefined, expected: { aid: '7' } },
    { item: 'alarm:unblock_and_allow', value: { alarmID: '7' }, data: undefined, expected: { aid: '7' } },
    { item: 'alarm:ignore', value: { alarmID: '7' }, data: { ignoreIds: ['7'] }, expected: { aid: '7' } },
    { item: 'alarm:ignore', value: { alarmID: '7', matchAll: true }, data: { ignoreIds: ['7', '9'] }, expected: { aid: ['7', '9'] } },
    { item: 'alarm:report', value: { alarmID: '7', feedback: {} }, data: undefined, expected: { aid: '7' } },
    { item: 'alarm:delete', value: { alarmIDs: ['7', '8'] }, data: undefined, expected: { aid: ['7', '8'] } },
    { item: 'alarm:archiveByException', value: { exceptionID: '30' }, data: [{ aid: '7' }, { aid: '9' }], expected: { eid: '30', aid: ['7', '9'] } },
    { item: 'alarm:archiveByException', value: { exceptionID: '30' }, data: [], expected: { eid: '30' } },
    { item: 'exception:update', value: { eid: '30', type: 'ALARM_INTEL' }, data: { eid: '30' }, expected: { eid: '30' } },
    { item: 'exception:delete', value: { exceptionID: '30' }, data: undefined, expected: { eid: '30' } },
    { item: 'tag:remove', value: { uid: '5' }, data: undefined, expected: { uid: '5' } },
    { item: 'removeRuleGroup', value: { uuid: 'rg-1' }, data: undefined, expected: { uuid: 'rg-1' } },
    { item: 'removeCustomizedCategory', value: { category: 'cat-1' }, data: undefined, expected: { category: 'cat-1' } },
    { item: 'deleteCategory', value: { category: 'games' }, data: undefined, expected: { category: 'games' } },
    { item: 'reloadCategoryFromBone', value: { category: 'games' }, data: undefined, expected: { category: 'games' } },
    { item: 'createOrUpdateVirtWanGroup', value: { uuid: 'vw-1', name: 'w', wans: [], type: 'primary_standby' }, data: undefined, expected: { uuid: 'vw-1' } },
    { item: 'removeVirtWanGroup', value: { uuid: 'vw-1' }, data: undefined, expected: { uuid: 'vw-1' } },
    { item: 'vipProfile:delete', value: { uid: 'vip-1' }, data: undefined, expected: { uid: 'vip-1' } },
    { item: 'host:create', value: { host: { mac: 'aa:bb:cc:dd:ee:ff' } }, data: undefined, expected: { mac: 'aa:bb:cc:dd:ee:ff' } },
    { item: 'host:pin', value: { mac: 'aa:bb:cc:dd:ee:ff' }, data: undefined, expected: { mac: 'AA:BB:CC:DD:EE:FF' } },
    { item: 'host:unpin', value: { mac: 'aa:bb:cc:dd:ee:ff' }, data: undefined, expected: { mac: 'AA:BB:CC:DD:EE:FF' } },
    { item: 'host:delete', value: { mac: 'aa:bb:cc:dd:ee:ff' }, data: undefined, expected: { mac: 'AA:BB:CC:DD:EE:FF' } },
    { item: 'host:identify', value: { mac: ['AA:BB:CC:DD:EE:FF', 'AA:BB:CC:DD:EE:00'] }, data: undefined, expected: { mac: ['AA:BB:CC:DD:EE:FF', 'AA:BB:CC:DD:EE:00'] } },
    // without mac every device is identified, the response lists them
    { item: 'host:identify', value: {}, data: [{ mac: 'AA:BB:CC:DD:EE:01' }, { mac: 'AA:BB:CC:DD:EE:02' }], expected: { mac: ['AA:BB:CC:DD:EE:01', 'AA:BB:CC:DD:EE:02'] } },
    { item: 'host:classifyDetails', value: { mac: 'AA:BB:CC:DD:EE:FF' }, data: {}, expected: { mac: 'AA:BB:CC:DD:EE:FF' } },
    { item: 'host:detect', value: { mac: 'AA:BB:CC:DD:EE:FF' }, data: undefined, expected: { mac: 'AA:BB:CC:DD:EE:FF' } },
    { item: 'host:syncAppTimeUsageToTags', value: { mac: 'wg_peer:abc', begin: 1, end: 2 }, data: undefined, expected: { mac: 'wg_peer:abc' } },
    { item: 'setManualSpoof', value: { mac: 'AA:BB:CC:DD:EE:FF', manualSpoof: true }, data: undefined, expected: { mac: 'AA:BB:CC:DD:EE:FF' } },
    { item: 'staBssSteer', value: { staMAC: 'AA:BB:CC:DD:EE:FF', targetAP: '20:6D:31:00:00:01' }, data: undefined, expected: { mac: 'AA:BB:CC:DD:EE:FF' } },
    { item: 'addIncludeDomain', value: { category: 'cat-1', domain: 'a.com' }, data: undefined, expected: { category: 'cat-1' } },
    { item: 'removeIncludeDomain', value: { category: 'cat-1', domain: 'a.com' }, data: undefined, expected: { category: 'cat-1' } },
    { item: 'addExcludeDomain', value: { category: 'games', domain: 'a.com' }, data: undefined, expected: { category: 'games' } },
    { item: 'removeExcludeDomain', value: { category: 'games', domain: 'a.com' }, data: undefined, expected: { category: 'games' } },
    { item: 'updateIncludedElements', value: { category: 'cat-1', elements: ['a.com'] }, data: undefined, expected: { category: 'cat-1' } },
  ];

  for (const c of cases) {
    it(`records the object's id for ${c.item} ${JSON.stringify(c.value)}`, async () => {
      const [action] = await record(c.item, c.value, c.data);
      expect(action.action.objectId).to.deep.equal(c.expected);
      expect(action.action.mtype).to.equal('cmd');
      expect(action).to.not.have.property('objectId');
      // the request is recorded as sent
      expect(action.action.value).to.deep.equal(c.value);
      expect(traced[0].tracelog.action.objectId).to.deep.equal(c.expected);
    });
  }

  it('drops an objectId the request carried', async () => {
    traced.length = 0; events = [];
    const bot = Object.create(ControllerBot.prototype);
    const msg = { id: 'tracelog-test-objectid-forged', mtype: 'cmd', target: '0.0.0.0', appInfo, data: { item: 'policy:search', value: {}, objectId: { pid: '1' } } };
    await bot.recordTracelog(msg, { code: 200, data: {} });
    const [action] = events.filter(e => e.type === 'RecordAction').map(e => e.action);
    expect(action.action).to.not.have.property('objectId');
  });

  it('records the uid a legacy tag:remove by name resolved to', async () => {
    traced.length = 0; events = [];
    const bot = Object.create(ControllerBot.prototype);
    const msg = { id: 'tracelog-test-objectid-tagname', mtype: 'cmd', target: '0.0.0.0', appInfo, data: { item: 'tag:remove', value: { name: 'g1' } } };
    bot.noteRequestRefs(msg, { tag: { 5: { name: 'g1', type: 'group' } } });
    await bot.recordTracelog(msg, { code: 200 });
    const [action] = events.filter(e => e.type === 'RecordAction').map(e => e.action);
    expect(action.action.objectId).to.deep.equal({ uid: '5' });
  });

  it('records no objectId when the command failed', async () => {
    const [action] = await record('policy:create', { type: 'dns' }, { pid: '13943' }, 409);
    expect(action.action).to.not.have.property('objectId');
  });

  it('records no objectId without an id, or for other commands', async () => {
    // a matchAll ignore that found nothing ignored no alarm
    for (const [item, value, data] of [['tag:remove', { name: 'g1' }], ['policy:delete', {}], ['policy:batch', { actions: { create: [{}] } }, { create: ['duplicated'] }],
      ['alarm:ignore', { alarmID: '7', matchAll: true }, { ignoreIds: [] }]]) {
      const [action] = await record(item, value, data);
      expect(action.action, item).to.not.have.property('objectId');
    }
    for (const item of ['policy:search', 'constructor', 'toString']) {
      const [action] = await record(item, { pid: '1' }, { pid: '1' });
      expect(action.action, item).to.not.have.property('objectId');
    }
  });
});

describe('Test ControllerBot.recordTracelog op data', function () {
  const data = { device: { mac: 'AA:BB:CC:00:00:01', name: 'DYphone' } };
  const op = { id: 'eid-1', name: 'rules.rule.created', v: 1, data };
  let events;
  let originalEmit;

  before(() => {
    originalEmit = sem.emitEvent;
    sem.emitEvent = (event) => { events.push(event); };
  });

  after(() => { sem.emitEvent = originalEmit; });

  it('records the sanitized op and gives Trace.log none of its data', async () => {
    traced.length = 0; events = [];
    const sent = { item: 'policy:create', value: {}, op: Object.assign({ host: 'h' }, op) };
    await Object.create(ControllerBot.prototype).recordTracelog({
      id: 'tracelog-test-op', mtype: 'cmd', target: '0.0.0.0', appInfo: { eid: 'eid-1' }, data: ActionOp.normalize(sent)
    }, { code: 200 });
    expect(events.find(e => e.type === 'RecordAction').action.action.op).to.deep.equal(op);
    expect(traced[0].tracelog.action.op).to.deep.equal({ id: 'eid-1', name: 'rules.rule.created', v: 1 });
  });
});

describe('Test ControllerBot.recordTracelog get', function () {
  const appInfo = { eid: 'test-eid', appID: 'test-app', platform: 'ios', version: '1' };
  const op = { id: 'eid-1', name: 'vpn.openvpn.reset', v: 1 };
  let events;
  let originalEmit;

  before(() => {
    originalEmit = sem.emitEvent;
    sem.emitEvent = (event) => { events.push(event); };
  });
  after(() => { sem.emitEvent = originalEmit; });

  // netbot notes a get before running it, the vpnreset handler then renames the request's item
  const record = async (item, extra = { op }) => {
    const msg = { id: `tracelog-test-get-${item}`, mtype: 'get', target: '0.0.0.0', appInfo,
      data: ActionOp.normalize(Object.assign({ item, value: {} }, extra)) };
    const bot = Object.create(ControllerBot.prototype);
    events = [];
    bot.noteRecordedGet(msg);
    if (item === 'vpnreset') msg.data.item = 'device';
    await bot.recordTracelog(msg, { code: 200 });
    return events.filter(e => e.type === 'RecordAction').map(e => e.action);
  };

  it('records get vpnreset with its op in action:history', async () => {
    const actions = await record('vpnreset');
    expect(actions).to.have.lengthOf(1);
    expect(actions[0].action).to.deep.equal({ mtype: 'get', item: 'vpnreset', value: {}, op });
    expect(actions[0].success).to.equal(true);
  });

  it('records no get vpnreset without a named op', async () => {
    for (const extra of [{}, { op: { id: 'eid-1' } }, { op: { id: 'eid-1', name: '' } }, { op: 'eid-1' }])
      expect(await record('vpnreset', extra), JSON.stringify(extra)).to.have.lengthOf(0);
  });

  it('logs only the request item when recording a get fails', async () => {
    const msg = { id: 'tracelog-test-get-fail', mtype: 'get', target: '0.0.0.0', appInfo,
      data: { item: 'vpnreset', value: {}, op } };
    const bot = Object.create(ControllerBot.prototype);
    bot.noteRecordedGet(msg);
    msg.data.item = 'device';
    const emit = sem.emitEvent;
    sem.emitEvent = () => { throw new Error('emit failed'); };
    errors.length = 0;
    try {
      await bot.recordTracelog(msg, { code: 200, data: { ovpnfile: 'sample-profile-text', password: 'sample-phrase' } });
    } finally {
      sem.emitEvent = emit;
    }
    const logged = require('util').inspect(errors, { depth: Infinity });
    expect(errors).to.have.lengthOf(1);
    expect(logged).to.include('emit failed').and.include('vpnreset');
    expect(logged).to.not.include('sample-profile-text');
    expect(logged).to.not.include('sample-phrase');
  });

  it('records no later get on a request object reused after a vpnreset', async () => {
    const msg = { id: 'tracelog-test-get-reused', mtype: 'get', target: '0.0.0.0', appInfo,
      data: ActionOp.normalize({ item: 'vpnreset', value: {}, op }) };
    const bot = Object.create(ControllerBot.prototype);
    bot.noteRecordedGet(msg);
    msg.data.item = 'device';
    events = [];
    await bot.recordTracelog(msg, { code: 200 });
    expect(events.filter(e => e.type === 'RecordAction')).to.have.lengthOf(1);
    // a stream hands the same object back with the next get
    events = [];
    bot.noteRecordedGet(msg);
    await bot.recordTracelog(msg, { code: 500 });
    expect(events.filter(e => e.type === 'RecordAction')).to.have.lengthOf(0);
  });

  it('records no later get answered before netbot notes it on a reused request', async () => {
    const msg = { id: 'tracelog-test-get-early', mtype: 'get', target: '0.0.0.0', appInfo,
      data: ActionOp.normalize({ item: 'vpnreset', value: {}, op }) };
    const bot = Object.create(ControllerBot.prototype);
    bot.noteRecordedGet(msg);
    msg.data.item = 'device';
    events = [];
    await bot.recordTracelog(msg, { code: 200 });
    expect(events.filter(e => e.type === 'RecordAction')).to.have.lengthOf(1);
    // the next get on the same object is refused (401) before the get case runs
    events = [];
    await bot.recordTracelog(msg, { code: 401 });
    expect(events.filter(e => e.type === 'RecordAction')).to.have.lengthOf(0);
  });

  it('records no other get', async () => {
    for (const item of ['vpn', 'device', 'host', 'policy', 'flows', 'shadowsocksResetConfig'])
      expect(await record(item), item).to.have.lengthOf(0);
  });
});
