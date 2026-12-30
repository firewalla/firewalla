/*    Copyright 2016-2025 Firewalla Inc.
 *
 *    ;This program is free software: you can redistribute it and/or  modify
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




const { expect, assert } = require('chai');
const { set } = require('lodash');
let mock;
let sensorInstance;
let cacheSnapshot;

function setupMocks() {
  mock = require('mock-require');
  cacheSnapshot = new Set(Object.keys(require.cache));
  mock('../net2/logger.js', () => ({
    info: () => {},
    warn: () => {},
    error: () => {}
  }));
  
  mock('../sensor/Sensor.js', {
    Sensor: class {}
  });
  
  mock('../sensor/SensorEventManager.js', {
    getInstance: () => ({
      on: () => {},
      emit: () => {}
    })
  });
  
  mock('../net2/MessageBus.js', class {
    constructor() {}
    subscribe() {}
    publish() {}
  });
  
  mock('../net2/config.js', { get: () => {} });
  mock('../net2/HostManager.js', class {});
  mock('../net2/SysManager.js', {});
  mock('../net2/NetworkProfileManager.js', {});
  mock('../alarm/Alarm.js', {});
  mock('../alarm/AlarmManager2.js', class {});
  mock('../alarm/PolicyManager2.js', class {
    constructor() {}
  });
  mock('../util/util.js', {
    getPreferredBName: () => '',
    delay: async () => {}
  });
  
  mock('../net2/TagManager.js', {});
  mock('../net2/PolicyManager.js', { tags: async (target, tagsByType) => target.tags(tagsByType) });
  mock('../net2/HostTool.js', class {});

  const NewDeviceTagSensor = require('../sensor/NewDeviceTagSensor');
  sensorInstance = new NewDeviceTagSensor({});
}

function restoreMocks() {
  mock.stopAll();
  // Only drop modules loaded while the mocks were active. Modules already cached
  // before setupMocks() belong to other test files, and evicting them forces those
  // files' lazy require()s to reload the whole dependency tree mid-run, which blows
  // up in redis_manager.js (bluebird promisifyAll on an already-promisified prototype).
  for (const id of Object.keys(require.cache)) {
    if (!cacheSnapshot.has(id)) {
      delete require.cache[id];
    }
  }
}



describe('NewDeviceTagSensor.isFirewallaAP', () => {
  const mockMode = process.env.MOCK_MODE === 'true';

  before(function() {
    this.timeout(60000);
    if (mockMode) {
      setupMocks();
    }
    const NewDeviceTagSensor = require('../sensor/NewDeviceTagSensor');
    sensorInstance = new NewDeviceTagSensor({});

  });

  after(function() {
    if (mockMode) {
      restoreMocks();
    }
  });

  it('should return true for Firewalla AP MAC address "20:6D:31:6"', () => {
    const host = {
      o: {
        mac: '20:6D:31:61:CC:CC',
        dhcpName: 'notfirewalla'
      }
    }
    const result = sensorInstance.isFirewallaAP(host);
    assert.equal(result, true);
  });

  it('should return true for Firewalla Ceiling AP MAC address, perfix "20:6D:31:7" ', () => {
    const host = {
      o: {
        mac: '20:6D:31:71:CC:CC',
        dhcpName: 'notfirewalla'
      }
    }
    const result = sensorInstance.isFirewallaAP(host);
    assert.equal(result, true);
  });

  it('should return false for non-Firewalla MAC address', () => {
    const host = {
      o: {
        mac: '00:11:22:33:44:55',
        dhcpName: 'notfirewalla'
      }
    }
    const result = sensorInstance.isFirewallaAP(host);
    assert.equal(result, false);
  });

});

// the exempt sets: which MACs and addresses the sensor adds to and removes from them, driven through
// the event handlers. the kernel writes are captured from Ipset.restore
describe('NewDeviceTagSensor exempt sets', function () {
  this.timeout(10000);

  const Ipset = require('../net2/Ipset.js');
  const blockControl = require('../control/BlockControl.js');
  const fc = require('../net2/config.js');
  const HostManager = require('../net2/HostManager.js');
  const hostManager = new HostManager();
  const C = Ipset.CONSTANTS;
  const A = '00:00:5E:00:53:0A';
  const B = '00:00:5E:00:53:0B';
  const saved = {};
  const Host = require('../net2/Host.js');
  const rclient = require('../util/redis_manager.js').getRedisClient();
  const Constants = require('../net2/Constants.js');
  const policyManager = require('../net2/PolicyManager.js');
  let sensor, ops, refreshes, hosts, featureOn, checks, stored, tagged, routed;

  // the onHostUpdated path only reaches the kernel through a promise it does not return
  const settle = () => new Promise(resolve => setTimeout(resolve, 50));

  function record(mac, intf, tags = [], users = []) {
    hosts[mac] = {
      o: { mac, intf, lastActiveTimestamp: 1000 },
      getTags: async type => type === Constants.TAG_TYPE_USER ? users : tags,
      tags: async byType => { tagged.push(byType[Constants.TAG_TYPE_GROUP]); },
    };
    return hosts[mac];
  }

  function exempt(op, mac) {
    return [
      `env ${mac}`,
      `${op} ${C.IPSET_NEW_DEV_EXEMPT_MAC} ${mac}`,
      `${op} ${C.IPSET_NEW_DEV_EXEMPT} ${Host.getIpSetName(mac, 4)}`,
      `${op} ${C.IPSET_NEW_DEV_EXEMPT} ${Host.getIpSetName(mac, 6)}`,
    ];
  }

  before(() => {
    saved.ensureEnv = Host.ensureCreateEnforcementEnv;
    // logged into ops, so a test sees that the per-host sets exist before the restore names them
    Host.ensureCreateEnforcementEnv = async mac => { ops.push(`env ${mac}`); };
    saved.restore = Ipset.restore;
    saved.refresh = blockControl.scheduleRefreshConnmark;
    saved.isFeatureOn = fc.isFeatureOn;
    saved.getHostFastByMAC = hostManager.getHostFastByMAC;
    saved.getHostAsync = hostManager.getHostAsync;
    saved.getHostsAsync = hostManager.getHostsAsync;
    saved.getNewDeviceTagConfig = hostManager.getNewDeviceTagConfig;
    saved.hset = rclient.hsetAsync;
    saved.hdel = rclient.hdelAsync;
    saved.hgetall = rclient.hgetallAsync;
    saved.hget = rclient.hgetAsync;
    // the redis hash of undecided devices, kept out of the box's redis
    const undecidedKey = Constants.REDIS_KEY_NEW_DEVICE_TAG_UNDECIDED;
    rclient.hsetAsync = async (key, mac, network) => { if (key === undecidedKey) stored.set(mac, network); else return saved.hset.call(rclient, key, mac, network); };
    rclient.hdelAsync = async (key, mac) => { if (key === undecidedKey) stored.delete(mac); else return saved.hdel.call(rclient, key, mac); };
    rclient.hgetallAsync = async key => key === undecidedKey ? (stored.size ? Object.fromEntries(stored) : null) : saved.hgetall.call(rclient, key);
    rclient.hgetAsync = async (key, mac) => key === undecidedKey ? (stored.has(mac) ? stored.get(mac) : null) : saved.hget.call(rclient, key, mac);
    Ipset.restore = async lines => { ops.push(...lines); };
    blockControl.scheduleRefreshConnmark = () => { refreshes++; };
    // the group goes through PolicyManager.tags, recorded here and handed to the host double: the real one also
    // refreshes connmark and tells OSI, which are not what these tests count
    saved.pmTags = policyManager.tags;
    policyManager.tags = async (target, byType) => { routed.push(byType); return target.tags(byType); };
    fc.isFeatureOn = (key, dflt) => key === 'new_device_tag' ? featureOn : saved.isFeatureOn(key, dflt);
    hostManager.getHostFastByMAC = mac => hosts[mac] || null;
    hostManager.getHostAsync = async mac => hosts[mac] || null;
    // the hosts FireMain has in memory
    hostManager.getHostsAsync = async () => Object.values(hosts);
    hostManager.getNewDeviceTagConfig = () => ({ tagUids: new Set(['16']), networks: { 'net-a': '16' } });
    const NewDeviceTagSensor = require('../sensor/NewDeviceTagSensor');
    sensor = new NewDeviceTagSensor({});
    // every network has had its policy applied, as after a start
    sensor.networkApplied = () => true;
    // the check itself needs a box; the tests only check that one is or is not started
    sensor.checkAndExecutePolicy = async (mac, host, check) => { checks.push(check); };
  });

  after(() => {
    Host.ensureCreateEnforcementEnv = saved.ensureEnv;
    Ipset.restore = saved.restore;
    blockControl.scheduleRefreshConnmark = saved.refresh;
    policyManager.tags = saved.pmTags;
    fc.isFeatureOn = saved.isFeatureOn;
    hostManager.getHostFastByMAC = saved.getHostFastByMAC;
    hostManager.getHostAsync = saved.getHostAsync;
    hostManager.getHostsAsync = saved.getHostsAsync;
    hostManager.getNewDeviceTagConfig = saved.getNewDeviceTagConfig;
    rclient.hsetAsync = saved.hset;
    rclient.hdelAsync = saved.hdel;
    rclient.hgetallAsync = saved.hgetall;
    rclient.hgetAsync = saved.hget;
  });

  beforeEach(() => {
    ops = [];
    refreshes = 0;
    hosts = {};
    checks = [];
    tagged = [];
    routed = [];
    stored = new Map();
    featureOn = true;
    for (const name of ['checking', 'exempt', 'recentlyDeleted', 'undecided'])
      sensor[name].clear();
    sensor.applied = { tagUids: new Set(['16']), networks: { 'net-a': '16' } };
  });

  it('a check exempts the MAC and the per-host IP sets, created first', async () => {
    await sensor.markExempt(A);
    expect(ops).to.deep.equal(exempt('add', A));
    expect(sensor.exempt.has(A)).to.equal(true);
  });

  it('a delete that follows a check reaches the kernel after it', async () => {
    const exempted = sensor.markExempt(A);
    const deleted = sensor.onDeviceDelete(null, 'Device:Delete', A);
    await Promise.all([exempted, deleted]);
    expect(ops).to.deep.equal(exempt('add', A).concat(exempt('del', A)));
    expect(sensor.exempt.has(A)).to.equal(false);
  });

  it('a check whose device was deleted while it ran writes nothing', async () => {
    record(A);
    const check = sensor.newCheck(A);
    await sensor.onDeviceDelete(null, 'Device:Delete', A);
    ops = [];
    await sensor.markExempt(A, check);
    expect(ops).to.deep.equal([]);
    expect(sensor.exempt.has(A)).to.equal(false);
    expect(sensor.checking.has(A)).to.equal(false);
  });

  it('a delete removes the MAC and the per-host IP sets, and leaves other devices alone', async () => {
    sensor.exempt.add(A);
    sensor.exempt.add(B);
    await sensor.onDeviceDelete(null, 'Device:Delete', A.toLowerCase());
    expect(ops).to.deep.equal(exempt('del', A));
    expect(sensor.exempt.has(A)).to.equal(false);
    expect(sensor.exempt.has(B)).to.equal(true);
    expect(sensor.deletedRecently(A)).to.equal(true);
    expect(refreshes).to.equal(1);
  });

  describe('while a write is running', () => {
    const D = '00:00:5E:00:53:0D';
    let stub, restores, release;

    // the first restore waits for release(), so the calls made meanwhile queue up behind it
    beforeEach(() => {
      stub = Ipset.restore;
      restores = [];
      const gate = new Promise(resolve => { release = resolve; });
      Ipset.restore = async lines => {
        restores.push(lines);
        if (restores.length === 1)
          await gate;
      };
    });

    afterEach(() => {
      Ipset.restore = stub;
    });

    it('the deletes that arrive go out in one restore, in the order they came', async () => {
      const first = sensor.onDeviceDelete(null, 'Device:Delete', A);
      await settle();
      const others = [B, D].map(mac => sensor.onDeviceDelete(null, 'Device:Delete', mac));
      release();
      await Promise.all([first, ...others]);
      const lines = mac => exempt('del', mac).slice(1);
      expect(restores).to.deep.equal([lines(A), lines(B).concat(lines(D))]);
      expect(ops).to.deep.equal([`env ${A}`, `env ${B}`, `env ${D}`]);
    });

    it('a failed restore is reported to the callers waiting for it, and what they queued goes out with the next call', async () => {
      Ipset.restore = async lines => {
        restores.push(lines);
        if (restores.length === 1)
          throw new Error('restore failed');
      };
      const results = await Promise.all([A, B].map(mac =>
        sensor.onDeviceDelete(null, 'Device:Delete', mac).then(() => 'written', err => err.message)));
      expect(results).to.deep.equal(['restore failed', 'restore failed']);
      await sensor.onDeviceDelete(null, 'Device:Delete', D);
      const lines = mac => exempt('del', mac).slice(1);
      expect(restores).to.deep.equal([lines(A), lines(B).concat(lines(D))]);
    });
  });

  it('a delete during the reconcile does not take a device out of the set creation its add lines need', async () => {
    record(A);
    record(B);
    const stub = Host.ensureCreateEnforcementEnv;
    let release;
    const gate = new Promise(resolve => { release = resolve; });
    Host.ensureCreateEnforcementEnv = async mac => {
      ops.push(`env ${mac}`);
      if (mac === A)
        await gate;
    };
    try {
      const reconciled = sensor.reconcile();
      await settle();
      const deleted = sensor.onDeviceDelete(null, 'Device:Delete', B);
      release();
      await Promise.all([reconciled, deleted]);
    } finally {
      Host.ensureCreateEnforcementEnv = stub;
    }
    const adds = ops.indexOf(`add ${C.IPSET_NEW_DEV_EXEMPT} ${Host.getIpSetName(B, 4)}`);
    expect(ops.indexOf(`env ${B}`)).to.be.within(0, adds);
    expect(ops.slice(-4)).to.deep.equal(exempt('del', B));
  });

  it('a create without a check in checking is a restored host: exempt at once', async () => {
    await sensor.onDeviceCreate(null, 'Device:Create', A.toLowerCase(), { mac: A, ipv4Addr: '192.0.2.10' });
    expect(checks).to.deep.equal([]);
    expect(sensor.exempt.has(A)).to.equal(true);
    expect(ops).to.deep.equal(exempt('add', A));
    ops = [];
    await sensor.onDeviceCreate(null, 'Device:Create', A, { mac: A, ipv4Addr: '192.0.2.10' });
    expect(ops).to.deep.equal([]);
  });

  it('a create after a delete starts one fresh check instead of exempting', async () => {
    record(A);
    await sensor.onDeviceDelete(null, 'Device:Delete', A);
    ops = [];
    // a check that is still running, as one waiting for a PPSK candidate
    let finish;
    sensor.checkAndExecutePolicy = async (mac, host, check) => {
      checks.push(check);
      await new Promise(resolve => { finish = resolve; });
    };
    const first = sensor.onDeviceCreate(null, 'Device:Create', A, { mac: A });
    await settle();
    expect(checks).to.have.length(1);
    expect(sensor.checking.get(A)).to.equal(checks[0]);
    expect(sensor.exempt.has(A)).to.equal(false);
    expect(sensor.deletedRecently(A)).to.equal(false);
    expect(ops).to.deep.equal([]);
    // DeviceHook can publish the same create more than once for one discovery
    await sensor.onDeviceCreate(null, 'Device:Create', A, { mac: A });
    expect(checks).to.have.length(1);
    finish();
    await first;
    sensor.checkAndExecutePolicy = async (mac, host, check) => { checks.push(check); };
  });

  it('with the feature off a create only consumes the delete marker', async () => {
    record(A);
    await sensor.onDeviceDelete(null, 'Device:Delete', A);
    ops = [];
    featureOn = false;
    await sensor.onDeviceCreate(null, 'Device:Create', A, { mac: A });
    expect(checks).to.deep.equal([]);
    expect(sensor.exempt.has(A)).to.equal(false);
    expect(sensor.deletedRecently(A)).to.equal(false);
    expect(ops).to.deep.equal([]);
  });

  it('a record write for a MAC the sensor knows nothing about takes the create path', async () => {
    sensor.onHostUpdated('Host:Updated', A.toLowerCase(), undefined, { mac: A, ipv4Addr: '192.0.2.10' });
    await settle();
    expect(sensor.exempt.has(A)).to.equal(true);
    expect(ops).to.deep.equal(exempt('add', A));
  });

  it('a group change re-renders the rules of the groups that entered or left, with no wait for the start enforcement', async () => {
    const PM2 = require('../alarm/PolicyManager2.js');
    const pm2 = new PM2();
    const sem = require('../sensor/SensorEventManager.js').getInstance();
    const kept = { load: pm2.loadActivePoliciesAsync, enqueue: pm2.enforceOnQueue, send: sem.sendEventToFireMain };
    const jobs = [];
    pm2.loadActivePoliciesAsync = async () => [
      { pid: '1', tag: ['tag:16'] },
      { pid: '2', tag: ['tag:17'] },
      { pid: '3', tag: ['tag:18'] },
      { pid: '4', scope: [A] },
    ];
    pm2.enforceOnQueue = async event => { jobs.push(`${event.action} ${event.policy.pid}`); };
    sem.sendEventToFireMain = () => {};
    try {
      hostManager.getNewDeviceTagConfig = () => ({ tagUids: new Set(['17']), networks: { 'net-a': '17' } });
      sensor.started = true;
      // the queue exists once the start enforcement has begun
      pm2.queue = {};
      await sensor.applyConfig();
      expect(jobs).to.deep.equal(['reenforce 1', 'reenforce 2']);
      expect([...sensor.applied.tagUids]).to.deep.equal(['17']);
    } finally {
      pm2.loadActivePoliciesAsync = kept.load;
      pm2.enforceOnQueue = kept.enqueue;
      sem.sendEventToFireMain = kept.send;
      delete pm2.queue;
      hostManager.getNewDeviceTagConfig = () => ({ tagUids: new Set(['16']), networks: { 'net-a': '16' } });
      sensor.started = false;
    }
  });

  it('a group change before the policy queue exists re-renders nothing, the start enforcement renders from the same config', async () => {
    const PM2 = require('../alarm/PolicyManager2.js');
    const pm2 = new PM2();
    const sem = require('../sensor/SensorEventManager.js').getInstance();
    const kept = { load: pm2.loadActivePoliciesAsync, enqueue: pm2.enforceOnQueue, send: sem.sendEventToFireMain };
    let loaded = 0;
    pm2.loadActivePoliciesAsync = async () => { loaded++; return [{ pid: '1', tag: ['tag:17'] }]; };
    pm2.enforceOnQueue = async () => { throw new Error('no queue'); };
    sem.sendEventToFireMain = () => {};
    try {
      expect(pm2.queue).to.equal(undefined);
      hostManager.getNewDeviceTagConfig = () => ({ tagUids: new Set(['17']), networks: { 'net-a': '17' } });
      sensor.started = true;
      await sensor.applyConfig();
      expect(loaded).to.equal(0);
      expect([...sensor.applied.tagUids]).to.deep.equal(['17']);
    } finally {
      pm2.loadActivePoliciesAsync = kept.load;
      pm2.enforceOnQueue = kept.enqueue;
      sem.sendEventToFireMain = kept.send;
      hostManager.getNewDeviceTagConfig = () => ({ tagUids: new Set(['16']), networks: { 'net-a': '16' } });
      sensor.started = false;
    }
  });

  it('a network is added to the network set only after its own sets exist', async () => {
    const NetworkProfile = require('../net2/NetworkProfile.js');
    const kept = { env: NetworkProfile.ensureCreateEnforcementEnv, add: Ipset.add, del: Ipset.del };
    NetworkProfile.ensureCreateEnforcementEnv = async uuid => { ops.push(`net env ${uuid}`); };
    Ipset.add = async (set, member) => { ops.push(`add ${set} ${member}`); };
    Ipset.del = async (set, member) => { ops.push(`del ${set} ${member}`); };
    try {
      await sensor.setNetwork('net-b', true);
      expect(ops).to.deep.equal([
        'net env net-b',
        `add ${C.IPSET_NEW_DEV_NETWORK} ${NetworkProfile.getNetIpsetName('net-b')}`,
        `add ${C.IPSET_NEW_DEV_NETWORK} ${NetworkProfile.getNetIpsetName('net-b', 6)}`,
        `add ${C.IPSET_NEW_DEV_NETWORK} ${NetworkProfile.getNetLinklocalIpsetName('net-b')}`,
      ]);
      ops = [];
      await sensor.setNetwork('net-b', false);
      expect(ops.filter(op => op.startsWith('net env'))).to.deep.equal([]);
      expect(ops).to.have.length(3);
    } finally {
      NetworkProfile.ensureCreateEnforcementEnv = kept.env;
      Ipset.add = kept.add;
      Ipset.del = kept.del;
    }
  });

  it('the reconcile exempts every host in memory except ones being checked and recently deleted ones', async () => {
    const CCHECKING = '00:00:5E:00:53:0C';
    const DDELETED = '00:00:5E:00:53:0D';
    record(A);
    record(B);
    record(CCHECKING);
    record(DDELETED);
    sensor.newCheck(CCHECKING);
    sensor.recentlyDeleted.set(DDELETED, Date.now());
    await sensor.reconcile();
    expect(ops).to.deep.equal([
      `env ${A}`,
      `env ${B}`,
      `create ${C.IPSET_NEW_DEV_EXEMPT_MAC} hash:mac`,
      `create ${C.IPSET_NEW_DEV_EXEMPT} list:set`,
    ].concat(exempt('add', A).slice(1), exempt('add', B).slice(1)));
    expect([...sensor.exempt]).to.have.members([A, B]);
  });

  // net-a is quarantine-on, every other network is quarantine-off
  describe('an off-network device', () => {
    beforeEach(() => {
      sensor.undecided.set(A, 'net-b,');
    });

    it('is left alone by a record write on a quarantine-off network, also after a restart', async () => {
      record(A, 'net-b');
      sensor.onHostUpdated('Host:Updated', A, undefined, { intf: 'net-b', ipv4Addr: '192.0.2.10' });
      await settle();
      expect(checks).to.deep.equal([]);
      expect(sensor.exempt.has(A)).to.equal(false);
      expect(sensor.undecided.get(A)).to.equal('net-b,');
      expect(ops).to.deep.equal([]);
    });

    it('seen on another quarantine-off network stores that one', async () => {
      record(A, 'net-c');
      sensor.onHostUpdated('Host:Updated', A, undefined, { intf: 'net-c' });
      await settle();
      expect(checks).to.deep.equal([]);
      expect(sensor.undecided.get(A)).to.equal('net-c,');
      expect(stored.get(A)).to.equal('net-c,');
    });

    it('seen on a network whose policy is not applied yet stores no network, so nothing is turned on under it later', async () => {
      record(A, 'net-c');
      sensor.networkApplied = () => false;
      try {
        sensor.onHostUpdated('Host:Updated', A, undefined, { intf: 'net-c' });
        await settle();
        expect(sensor.undecided.get(A)).to.equal(',');
        await sensor.exemptOffNetwork(['net-c', '']);
        expect(sensor.undecided.get(A)).to.equal(',');
        expect(sensor.exempt.has(A)).to.equal(false);
      } finally {
        sensor.networkApplied = () => true;
      }
    });

    it('is exempt without a check at a sighting on its stored network once that is quarantine-on', async () => {
      record(A, 'net-a');
      sensor.undecided.set(A, 'net-a,');
      stored.set(A, 'net-a,');
      sensor.newCheck(A);
      sensor.onHostUpdated('Host:Updated', A, undefined, { intf: 'net-a' });
      await settle();
      expect(checks).to.deep.equal([]);
      expect(sensor.checking.has(A)).to.equal(false);
      expect(sensor.exempt.has(A)).to.equal(true);
      expect(sensor.undecided.has(A)).to.equal(false);
      expect(stored.has(A)).to.equal(false);
    });

    it('takes its check at its first sighting on another network that is quarantine-on, once', async () => {
      record(A, 'net-a');
      let finish;
      sensor.checkAndExecutePolicy = async (mac, host, check) => {
        checks.push({ check, host });
        await new Promise(resolve => { finish = resolve; });
      };
      try {
        sensor.onHostUpdated('Host:Updated', A, undefined, { intf: 'net-a' });
        await settle();
        sensor.onHostUpdated('Host:Updated', A, undefined, { intf: 'net-a' });
        await settle();
        expect(checks).to.have.length(1);
        expect(checks[0].host).to.equal(hosts[A].o);
        expect(sensor.checking.get(A)).to.equal(checks[0].check);
        finish();
        await settle();
      } finally {
        sensor.checkAndExecutePolicy = async (mac, host, check) => { checks.push(check); };
      }
    });

    it('a repeated create changes nothing', async () => {
      await sensor.onDeviceCreate(null, 'Device:Create', A, { mac: A });
      expect(checks).to.deep.equal([]);
      expect(ops).to.deep.equal([]);
      expect(sensor.undecided.get(A)).to.equal('net-b,');
    });

    it('a record write at a start, before the reconcile has read the hash, keeps it off-network', async () => {
      sensor.undecided.clear();
      stored.set(A, 'net-b,');
      sensor.onHostUpdated('Host:Updated', A, undefined, { mac: A, intf: 'net-b' });
      await settle();
      expect(checks).to.deep.equal([]);
      expect(ops).to.deep.equal([]);
      expect(sensor.exempt.has(A)).to.equal(false);
      expect(sensor.undecided.get(A)).to.equal('net-b,');
    });

    it('is left to its running check: the group that check has just set is not taken for the decision of its user', async () => {
      record(A, 'net-a', ['16']);
      stored.set(A, 'net-b,');
      const check = sensor.newCheck(A);
      check.running = true;
      sensor.onHostUpdated('Host:Updated', A, undefined, { intf: 'net-a' });
      await settle();
      expect(sensor.checking.get(A)).to.equal(check);
      expect(sensor.undecided.get(A)).to.equal('net-b,');
      expect(stored.get(A)).to.equal('net-b,');
      expect(sensor.exempt.has(A)).to.equal(false);
      // the check then stores where it quarantined the device
      await sensor.markExempt(A, check, 'net-a,16');
      expect(sensor.undecided.get(A)).to.equal('net-a,16');
      expect(stored.get(A)).to.equal('net-a,16');
    });

    it('a group given to it removes its entry and a check not started yet at the next sighting, on a quarantine-off network too', async () => {
      record(A, 'net-b', ['7']);
      stored.set(A, 'net-b,');
      sensor.newCheck(A);
      sensor.onHostUpdated('Host:Updated', A, undefined, { intf: 'net-b' });
      await settle();
      expect(checks).to.deep.equal([]);
      expect(sensor.checking.has(A)).to.equal(false);
      expect(sensor.undecided.has(A)).to.equal(false);
      expect(stored.has(A)).to.equal(false);
      expect(sensor.exempt.has(A)).to.equal(true);
    });

    it('that was made exempt while its groups were read is not checked', async () => {
      const host = record(A, 'net-a');
      host.getTags = async () => { sensor.undecided.delete(A); return []; };
      await sensor.onSighting(A, 'net-a');
      expect(checks).to.deep.equal([]);
      expect(sensor.checking.has(A)).to.equal(false);
    });

    it('a delete removes its entry', async () => {
      stored.set(A, 'net-b,');
      await sensor.onDeviceDelete(null, 'Device:Delete', A);
      expect(sensor.undecided.has(A)).to.equal(false);
      expect(stored.has(A)).to.equal(false);
    });

    it('is exempt without quarantine when quarantine is turned on for its stored network, also while a check runs', async () => {
      const NetworkProfile = require('../net2/NetworkProfile.js');
      const kept = { env: NetworkProfile.ensureCreateEnforcementEnv, add: Ipset.add, del: Ipset.del };
      NetworkProfile.ensureCreateEnforcementEnv = async () => {};
      Ipset.add = async () => {};
      Ipset.del = async () => {};
      sensor.undecided.set(B, 'net-c,');
      stored.set(A, 'net-b,');
      stored.set(B, 'net-c,');
      const check = sensor.newCheck(A);
      try {
        sensor.started = true;
        hostManager.getNewDeviceTagConfig = () => ({ tagUids: new Set(['16']), networks: { 'net-a': '16', 'net-b': '16' } });
        sensor.applied = { tagUids: new Set(['16']), networks: { 'net-a': '16' } };
        await sensor.applyPolicy({}, 'net-b', { state: true, tag: 16 });
        expect(sensor.checking.has(A)).to.equal(false);
        expect(sensor.exempt.has(A)).to.equal(true);
        expect(ops).to.deep.equal(exempt('add', A));
        expect([...sensor.undecided.keys()]).to.deep.equal([B]);
        expect([...stored.keys()]).to.deep.equal([B]);
        // the check that was running finds its token gone and does not count
        ops = [];
        await sensor.markExempt(A, check);
        expect(ops).to.deep.equal([]);
      } finally {
        NetworkProfile.ensureCreateEnforcementEnv = kept.env;
        Ipset.add = kept.add;
        Ipset.del = kept.del;
        hostManager.getNewDeviceTagConfig = () => ({ tagUids: new Set(['16']), networks: { 'net-a': '16' } });
        sensor.started = false;
      }
    });

    it('all on a network leave this.undecided before the first write when quarantine is turned on for it', async () => {
      sensor.undecided.set(B, 'net-b,');
      const hdel = rclient.hdelAsync;
      const seen = [];
      rclient.hdelAsync = async (key, mac) => { seen.push([...sensor.undecided.keys()]); return hdel(key, mac); };
      try {
        await sensor.exemptOffNetwork(['net-b']);
      } finally {
        rclient.hdelAsync = hdel;
      }
      expect(seen).to.deep.equal([[], []]);
      expect(sensor.exempt.has(A) && sensor.exempt.has(B)).to.equal(true);
    });

    it('at a start stays off-network while its stored network is quarantine-off, and is exempt when that was turned on meanwhile', async () => {
      const NetworkProfile = require('../net2/NetworkProfile.js');
      const kept = { env: NetworkProfile.ensureCreateEnforcementEnv, add: Ipset.add };
      NetworkProfile.ensureCreateEnforcementEnv = async () => {};
      Ipset.add = async () => {};
      sensor.undecided.set(B, 'net-a,');
      try {
        sensor.started = true;
        sensor.applied = null;
        await sensor.applyConfig();
        expect(sensor.undecided.get(A)).to.equal('net-b,');
        expect(sensor.undecided.has(B)).to.equal(false);
        expect(sensor.exempt.has(B)).to.equal(true);
        expect(ops).to.deep.equal(exempt('add', B));
      } finally {
        NetworkProfile.ensureCreateEnforcementEnv = kept.env;
        Ipset.add = kept.add;
        sensor.started = false;
      }
    });

    it('is kept out of the exempt sets by the reconcile', async () => {
      sensor.undecided.clear();
      record(A, 'net-b');
      record(B, 'net-a');
      stored.set(A, 'net-b,');
      await sensor.reconcile();
      expect([...sensor.exempt]).to.deep.equal([B]);
      expect([...sensor.undecided.keys()]).to.deep.equal([A]);
      expect(ops.filter(op => op.includes(A))).to.deep.equal([]);
    });
  });

  describe('a quarantined device', () => {
    beforeEach(() => {
      record(A, 'net-a', ['16']);
      sensor.exempt.add(A);
      sensor.undecided.set(A, 'net-a,16');
      stored.set(A, 'net-a,16');
    });

    it('that moves to a quarantine-off network leaves the group, is no longer exempt and is off-network', async () => {
      sensor.onHostUpdated('Host:Updated', A, undefined, { intf: 'net-b' });
      await settle();
      expect(tagged).to.deep.equal([[]]);
      expect(routed).to.deep.equal([{ [Constants.TAG_TYPE_GROUP]: [] }]);
      expect(sensor.undecided.get(A)).to.equal('net-b,');
      expect(stored.get(A)).to.equal('net-b,');
      expect(sensor.exempt.has(A)).to.equal(false);
      expect(ops).to.deep.equal(exempt('del', A));
      expect(refreshes).to.equal(1);
    });

    it('stays in the group on a repeated sighting, and when quarantine is turned off for its network', async () => {
      sensor.onHostUpdated('Host:Updated', A, undefined, { intf: 'net-a' });
      await settle();
      // with no network left its group is no quarantine group any more
      hostManager.getNewDeviceTagConfig = () => ({ tagUids: new Set(), networks: {} });
      try {
        sensor.onHostUpdated('Host:Updated', A, undefined, { intf: 'net-a' });
        await settle();
      } finally {
        hostManager.getNewDeviceTagConfig = () => ({ tagUids: new Set(['16']), networks: { 'net-a': '16' } });
      }
      expect(tagged).to.deep.equal([]);
      expect(sensor.exempt.has(A)).to.equal(true);
      expect(stored.get(A)).to.equal('net-a,16');
      expect(ops).to.deep.equal([]);
    });

    it('that its user released is exempt and no longer followed', async () => {
      record(A, 'net-a', []);
      sensor.onHostUpdated('Host:Updated', A, undefined, { intf: 'net-b' });
      await settle();
      expect(tagged).to.deep.equal([]);
      expect(sensor.undecided.has(A)).to.equal(false);
      expect(stored.has(A)).to.equal(false);
      expect(ops).to.deep.equal(exempt('add', A));
    });

    it('that got a user is no longer followed, and stays in the group on a move', async () => {
      record(A, 'net-a', ['16'], ['3']);
      sensor.onHostUpdated('Host:Updated', A, undefined, { intf: 'net-b' });
      await settle();
      expect(tagged).to.deep.equal([]);
      expect(stored.has(A)).to.equal(false);
      expect(sensor.exempt.has(A)).to.equal(true);
    });

    it('not in memory at the start is exempt at its first sighting, and still followed', async () => {
      sensor.exempt.clear();
      sensor.undecided.clear();
      hosts = {};
      await sensor.reconcile();
      expect(sensor.undecided.get(A)).to.equal('net-a,16');
      expect(ops.filter(op => op.includes(A))).to.deep.equal([]);
      record(A, 'net-a', ['16']);
      sensor.onHostUpdated('Host:Updated', A, undefined, { intf: 'net-a' });
      await settle();
      expect(ops.slice(-4)).to.deep.equal(exempt('add', A));
      expect(stored.get(A)).to.equal('net-a,16');
    });

    it('stays in the group on a move to another quarantine-on network', async () => {
      hostManager.getNewDeviceTagConfig = () => ({ tagUids: new Set(['16']), networks: { 'net-a': '16', 'net-c': '16' } });
      try {
        sensor.onHostUpdated('Host:Updated', A, undefined, { intf: 'net-c' });
        await settle();
      } finally {
        hostManager.getNewDeviceTagConfig = () => ({ tagUids: new Set(['16']), networks: { 'net-a': '16' } });
      }
      expect(tagged).to.deep.equal([]);
      expect(ops).to.deep.equal([]);
      expect(stored.get(A)).to.equal('net-c,16');
    });

    it('that its user moved to another group is no longer followed, and keeps that group on a move', async () => {
      record(A, 'net-a', ['17']);
      sensor.onHostUpdated('Host:Updated', A, undefined, { intf: 'net-b' });
      await settle();
      expect(tagged).to.deep.equal([]);
      expect(sensor.undecided.has(A)).to.equal(false);
      expect(stored.has(A)).to.equal(false);
      expect(ops).to.deep.equal(exempt('add', A));
    });

    it('whose group is no quarantine group any more still leaves it on a move', async () => {
      hostManager.getNewDeviceTagConfig = () => ({ tagUids: new Set(), networks: {} });
      try {
        sensor.onHostUpdated('Host:Updated', A, undefined, { intf: 'net-b' });
        await settle();
      } finally {
        hostManager.getNewDeviceTagConfig = () => ({ tagUids: new Set(['16']), networks: { 'net-a': '16' } });
      }
      expect(tagged).to.deep.equal([[]]);
      expect(stored.get(A)).to.equal('net-b,');
    });
  });
});

// the check itself, with the box's parts stubbed: which outcome a device gets, and what is written
describe('NewDeviceTagSensor check', function () {
  this.timeout(10000);

  const Ipset = require('../net2/Ipset.js');
  const fc = require('../net2/config.js');
  const HostManager = require('../net2/HostManager.js');
  const hostManager = new HostManager();
  const HostTool = require('../net2/HostTool.js');
  const hostTool = new HostTool();
  const Host = require('../net2/Host.js');
  const sysManager = require('../net2/SysManager.js');
  const networkProfileManager = require('../net2/NetworkProfileManager.js');
  const TagManager = require('../net2/TagManager.js');
  const AM2 = require('../alarm/AlarmManager2.js');
  const am2 = new AM2();
  const era = require('../event/EventRequestApi.js');
  const rclient = require('../util/redis_manager.js').getRedisClient();
  const Constants = require('../net2/Constants.js');
  const policyManager = require('../net2/PolicyManager.js');
  const A = '00:00:5E:00:53:0A';
  const saved = {};
  let sensor, ops, alarms, tagged, stored, groupTags, userTags, onGetTags, routed;

  function host(intf) {
    return {
      o: { mac: A, intf, ipv4Addr: '192.0.2.10' },
      getTags: async type => { if (onGetTags) onGetTags(); return type === Constants.TAG_TYPE_USER ? userTags : groupTags; },
      tags: async byType => { tagged.push(byType[Constants.TAG_TYPE_GROUP]); },
      setPolicyAsync: async () => {},
    };
  }

  before(() => {
    const undecidedKey = Constants.REDIS_KEY_NEW_DEVICE_TAG_UNDECIDED;
    saved.hset = rclient.hsetAsync;
    saved.hdel = rclient.hdelAsync;
    rclient.hsetAsync = async (key, mac, network) => { if (key === undecidedKey) stored.set(mac, network); else return saved.hset.call(rclient, key, mac, network); };
    rclient.hdelAsync = async (key, mac) => { if (key === undecidedKey) stored.delete(mac); else return saved.hdel.call(rclient, key, mac); };
    saved.ensureEnv = Host.ensureCreateEnforcementEnv;
    Host.ensureCreateEnforcementEnv = async () => {};
    saved.restore = Ipset.restore;
    Ipset.restore = async lines => { ops.push(...lines); };
    saved.isFeatureOn = fc.isFeatureOn;
    fc.isFeatureOn = (key, dflt) => ['new_device_tag', 'new_device'].includes(key) ? true : saved.isFeatureOn(key, dflt);
    saved.isMyMac = sysManager.isMyMac;
    sysManager.isMyMac = () => false;
    saved.getInterfaceViaUUID = sysManager.getInterfaceViaUUID;
    sysManager.getInterfaceViaUUID = uuid => uuid ? { uuid, gateway: '192.0.2.1' } : null;
    saved.loadPolicyAsync = hostManager.loadPolicyAsync;
    hostManager.loadPolicyAsync = async () => {};
    saved.policy = hostManager.policy;
    hostManager.policy = { newDeviceTag: { state: false } };
    saved.getNetworkProfile = networkProfileManager.getNetworkProfile;
    networkProfileManager.getNetworkProfile = uuid => ({
      init: true,
      policy: { newDeviceTag: uuid === 'net-a' ? { state: true, tag: '16' } : { state: false } },
      _getPolicyKey: () => `policy:network:${uuid}`,
    });
    saved.getNewDeviceTagConfig = hostManager.getNewDeviceTagConfig;
    hostManager.getNewDeviceTagConfig = () => ({ tagUids: new Set(['16']), networks: { 'net-a': '16' } });
    saved.getPolicyTags = TagManager.getPolicyTags;
    TagManager.getPolicyTags = async () => [];
    saved.tagUidExists = TagManager.tagUidExists;
    TagManager.tagUidExists = async () => true;
    saved.getTagByUid = TagManager.getTagByUid;
    TagManager.getTagByUid = () => ({ getTagName: () => 'Quarantine' });
    saved.getCandidate = hostTool.getWirelessDeviceTagCandidate;
    hostTool.getWirelessDeviceTagCandidate = async () => null;
    saved.addActionEvent = era.addActionEvent;
    era.addActionEvent = async () => {};
    saved.enqueueAlarm = am2.enqueueAlarm;
    am2.enqueueAlarm = alarm => { alarms.push(alarm); };
    // as in the exempt sets suite: recorded and handed to the host double
    saved.pmTags = policyManager.tags;
    policyManager.tags = async (target, byType) => { routed.push(byType); return target.tags(byType); };
    saved.getHostAsync = hostManager.getHostAsync;
    const NewDeviceTagSensor = require('../sensor/NewDeviceTagSensor');
    sensor = new NewDeviceTagSensor({});
  });

  after(() => {
    hostManager.getHostAsync = saved.getHostAsync;
    rclient.hsetAsync = saved.hset;
    rclient.hdelAsync = saved.hdel;
    Host.ensureCreateEnforcementEnv = saved.ensureEnv;
    Ipset.restore = saved.restore;
    fc.isFeatureOn = saved.isFeatureOn;
    sysManager.isMyMac = saved.isMyMac;
    sysManager.getInterfaceViaUUID = saved.getInterfaceViaUUID;
    hostManager.loadPolicyAsync = saved.loadPolicyAsync;
    hostManager.policy = saved.policy;
    networkProfileManager.getNetworkProfile = saved.getNetworkProfile;
    hostManager.getNewDeviceTagConfig = saved.getNewDeviceTagConfig;
    TagManager.getPolicyTags = saved.getPolicyTags;
    TagManager.tagUidExists = saved.tagUidExists;
    TagManager.getTagByUid = saved.getTagByUid;
    hostTool.getWirelessDeviceTagCandidate = saved.getCandidate;
    era.addActionEvent = saved.addActionEvent;
    am2.enqueueAlarm = saved.enqueueAlarm;
    policyManager.tags = saved.pmTags;
  });

  beforeEach(() => {
    ops = [];
    alarms = [];
    tagged = [];
    routed = [];
    stored = new Map();
    groupTags = [];
    userTags = [];
    onGetTags = null;
    for (const name of ['checking', 'exempt', 'recentlyDeleted', 'undecided'])
      sensor[name].clear();
  });

  it('a device first seen on a quarantine-off network is off-network: no group, not exempt, one discovery alarm', async () => {
    hostManager.getHostAsync = async () => host('net-b');
    await sensor.checkAndExecutePolicy(A, { mac: A }, sensor.newCheck(A));
    expect(tagged).to.deep.equal([]);
    expect(sensor.exempt.has(A)).to.equal(false);
    expect(sensor.checking.has(A)).to.equal(false);
    expect(sensor.undecided.get(A)).to.equal('net-b,');
    expect(stored.get(A)).to.equal('net-b,');
    expect(ops).to.deep.equal([]);
    expect(alarms).to.have.length(1);
    expect(alarms[0]['p.quarantine']).to.equal(0);
    expect(alarms[0]['p.quarantine.move']).to.equal(undefined);
  });

  it('is quarantined at its first sighting on a quarantine-on network, with a move alarm', async () => {
    hostManager.getHostAsync = async () => host('net-a');
    sensor.undecided.set(A, 'net-b,');
    stored.set(A, 'net-b,');
    await sensor.checkAndExecutePolicy(A, { mac: A, intf: 'net-a' }, sensor.newCheck(A));
    expect(tagged).to.deep.equal([['16']]);
    expect(routed).to.deep.equal([{ [Constants.TAG_TYPE_GROUP]: ['16'] }]);
    expect(sensor.exempt.has(A)).to.equal(true);
    // still undecided: it leaves the group again on a move to a quarantine-off network
    expect(sensor.undecided.get(A)).to.equal('net-a,16');
    expect(stored.get(A)).to.equal('net-a,16');
    expect(ops).to.deep.equal([
      `add ${Ipset.CONSTANTS.IPSET_NEW_DEV_EXEMPT_MAC} ${A}`,
      `add ${Ipset.CONSTANTS.IPSET_NEW_DEV_EXEMPT} ${Host.getIpSetName(A, 4)}`,
      `add ${Ipset.CONSTANTS.IPSET_NEW_DEV_EXEMPT} ${Host.getIpSetName(A, 6)}`,
    ]);
    expect(alarms).to.have.length(1);
    expect(alarms[0]['p.quarantine']).to.equal(1);
    expect(alarms[0]['p.quarantine.move']).to.equal('1');
    expect(alarms[0]['p.intf.id']).to.equal('net-a');
  });

  it('an off-network device that got a user meanwhile is exempt without quarantine and without another alarm', async () => {
    hostManager.getHostAsync = async () => host('net-a');
    userTags = ['3'];
    sensor.undecided.set(A, 'net-b,');
    await sensor.checkAndExecutePolicy(A, { mac: A }, sensor.newCheck(A));
    expect(tagged).to.deep.equal([]);
    expect(sensor.exempt.has(A)).to.equal(true);
    expect(sensor.undecided.has(A)).to.equal(false);
    expect(alarms).to.deep.equal([]);
  });

  it('a new device with a user is not quarantined and gets no alarm', async () => {
    hostManager.getHostAsync = async () => host('net-a');
    userTags = ['3'];
    await sensor.checkAndExecutePolicy(A, { mac: A }, sensor.newCheck(A));
    expect(tagged).to.deep.equal([]);
    expect(sensor.exempt.has(A)).to.equal(true);
    expect(alarms).to.deep.equal([]);
  });

  it('a new device its SSID puts into a group on a quarantine-off network is exempt, not off-network, and gets no alarm', async () => {
    hostManager.getHostAsync = async () => host('net-b');
    hostTool.getWirelessDeviceTagCandidate = async () => '5';
    try {
      await sensor.checkAndExecutePolicy(A, { mac: A }, sensor.newCheck(A));
    } finally {
      hostTool.getWirelessDeviceTagCandidate = async () => null;
    }
    expect(tagged).to.deep.equal([]);
    expect(sensor.exempt.has(A)).to.equal(true);
    expect(sensor.undecided.has(A)).to.equal(false);
    expect(stored.has(A)).to.equal(false);
    expect(alarms).to.deep.equal([]);
  });

  it('a new device on an SSID without a group still gets its alarm', async () => {
    hostManager.getHostAsync = async () => host('net-b');
    hostTool.getWirelessDeviceTagCandidate = async () => 'null';
    try {
      await sensor.checkAndExecutePolicy(A, { mac: A }, sensor.newCheck(A));
    } finally {
      hostTool.getWirelessDeviceTagCandidate = async () => null;
    }
    expect(sensor.undecided.get(A)).to.equal('net-b,');
    expect(alarms).to.have.length(1);
  });

  it('a check cancelled while it waited puts the device in no group', async () => {
    hostManager.getHostAsync = async () => host('net-a');
    const check = sensor.newCheck(A);
    // quarantine turned on for the network, or the device deleted, during the wait for a PPSK candidate
    onGetTags = () => { sensor.checking.delete(A); };
    await sensor.checkAndExecutePolicy(A, { mac: A }, check);
    expect(tagged).to.deep.equal([]);
    expect(sensor.exempt.has(A)).to.equal(false);
    expect(ops).to.deep.equal([]);
    expect(alarms).to.deep.equal([]);
  });
});