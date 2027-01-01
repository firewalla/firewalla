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

'use strict';

const { expect } = require('chai');

let store = {};
let appliedRules = [];
let identities = {};
let isIdentityLoaded = false;
let macEntries = {};
let createdEnvs = [];
let writes = 0;
let warnings = 0;
let isLAN = true;
let isRouterMode = true;
// whether the iptables command of a rule fails
let isRuleFailing = () => false;
let requestCallback;
let iptablesReadyCallback;
let modeAppliedCallback;

const mockRclient = {
  getAsync: async (key) => (store[key] !== undefined ? store[key] : null),
  setAsync: async (key, val) => { writes++; store[key] = val; },
};

// the rules in place after the commands so far, first rule first
function installedRules() {
  const rules = [];
  for (const { operation, text } of appliedRules) {
    const index = rules.indexOf(text);
    if (operation === '-D' && index >= 0) rules.splice(index, 1);
    if (operation === '-I' && index < 0) rules.unshift(text);
    if (operation === '-A' && index < 0) rules.push(text);
  }
  return rules;
}
// [external port, target] of the port forward rules in place
const forwards = () => installedRules().map(text => text.match(/--dport (\S+) .*DNAT --to-destination (\S+)/)).filter(Boolean).map(m => [m[1], m[2]]);
const hairpins = () => installedRules().filter(text => text.endsWith('-j FW_POSTROUTING_HAIRPIN'));

let mock;
let cacheSnapshot;
let PortForward;

function setupMocks(isMain = false) {
  mock = require('mock-require');
  cacheSnapshot = new Set(Object.keys(require.cache));

  mock('../net2/logger.js', () => ({ info: () => {}, warn: () => { warnings++; }, error: () => {}, debug: () => {}, verbose: () => {} }));
  mock('../net2/Firewalla.js', { isMain: () => isMain, getRuntimeInfoFolder: () => '/tmp' });
  mock('../util/redis_manager.js', { getRedisClient: () => mockRclient });
  mock('../sensor/SensorEventManager.js', { getInstance: () => ({
    on: (event, callback) => { if (event === 'Mode:Applied') modeAppliedCallback = callback; },
    once: (event, callback) => { if (event === 'IPTABLES_READY') iptablesReadyCallback = callback; },
    emit: () => {},
  }) });
  mock('../net2/MessageBus.js', function MessageBus() {
    return { subscribe: (channel, type, id, callback) => { requestCallback = callback; } };
  });
  mock('../net2/SysManager.js', {
    getTimezone: () => 'UTC',
    myWanIps: () => ({ v4: [] }),
    getInterfaceViaIP: () => (isLAN ? { name: 'eth1', type: 'lan' } : null),
    inMySubnets4: () => false,
    getDefaultWanInterface: () => null,
    getInterface: () => null,
  });
  // isMacAddress, isProfileIdValid and isUUIDValid follow the rules of the modules they stand for, which do not load without a box
  mock('../net2/HostTool.js', function HostTool() {
    return {
      isMacAddress: mac => /^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$/.test(mac),
      getMACEntry: async mac => {
        if (macEntries[mac] instanceof Error) throw macEntries[mac];
        return macEntries[mac] || null;
      },
      getMacByIP: async ip => Object.keys(macEntries).find(mac => macEntries[mac].ipv4Addr === ip) || null,
    };
  });
  mock('../control/IptablesControl.js', { addRule: async rule => {
    if (isRuleFailing(rule)) return false;
    appliedRules.push({ operation: rule.operation, chain: rule.chain, text: rule.essential() });
  } });
  mock('../platform/PlatformLoader.js', { getPlatform: () => ({ isOverlayNetworkAvailable: () => false }) });
  mock('../net2/IdentityManager.js', { getIdentityByGUID: guid => identities[guid] || null, isInitialized: () => isIdentityLoaded });
  mock('../extension/vpnclient/VPNClient.js', {
    ensureCreateEnforcementEnv: async id => { createdEnvs.push(id); }, getSelfIpsetName: () => 'ipset',
    isProfileIdValid: id => typeof id === 'string' && /^[a-zA-Z0-9_]{1,11}$/.test(id),
  });
  mock('../net2/NetworkProfile.js', { ensureCreateEnforcementEnv: async id => { createdEnvs.push(id); }, getSelfIpsetName: () => 'ipset' });
  mock('../net2/VirtWanGroup.js', { isUUIDValid: uuid => /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(uuid) });
  mock('../net2/Mode.js', { isRouterModeOn: async () => isRouterMode, MODE_ROUTER: 'router' });

  PortForward = require('../extension/portforward/portforward.js');
}

function restoreMocks() {
  mock.stopAll();
  // only drop modules loaded while the mocks were active, see test_AccessRequestManager.js
  for (const id of Object.keys(require.cache)) {
    if (!cacheSnapshot.has(id)) delete require.cache[id];
  }
}

function makeMap(overrides = {}) {
  return Object.assign({
    protocol: 'tcp',
    dport: 8080,
    toIP: '192.168.1.10',
    toMac: '20:6D:31:00:00:01',
    toPort: 80,
    enabled: true,
    active: true,
  }, overrides);
}

// the port forward singleton is cached in the module, build a fresh state for each test
function newPortForward(maps) {
  const pf = new PortForward();
  pf.config = { maps };
  pf.installedRules.clear();
  pf.scheduleCheckTimer = null;
  return pf;
}

const HOUR = 3600;
const now = () => Date.now() / 1000;

describe('PortForward schedule', function () {
  before(() => setupMocks());
  after(() => restoreMocks());
  beforeEach(() => { store = {}; appliedRules = []; });

  describe('validateSchedule', function () {
    it('accepts cronTime with a string duration', function () {
      const map = makeMap({ cronTime: '0 9 * * *', duration: '3600' });
      expect(PortForward.validateSchedule(map)).to.be.null;
      expect(map.cronTime).to.equal('0 9 * * *');
      expect(map.duration).to.equal(3600);
    });

    it('coerces timestamps to numbers and drops empty ones', function () {
      const map = makeMap({ expireTs: String(Math.floor(now()) + 900), idleTs: '' });
      expect(PortForward.validateSchedule(map)).to.be.null;
      expect(map.expireTs).to.be.a('number');
      expect(map).to.not.have.property('idleTs');
    });

    it('rejects a non positive timestamp', function () {
      expect(PortForward.validateSchedule(makeMap({ expireTs: -1 }))).to.be.a('string');
      expect(PortForward.validateSchedule(makeMap({ idleTs: 'soon' }))).to.be.a('string');
    });

    it('rejects an invalid cron expression', function () {
      expect(PortForward.validateSchedule(makeMap({ cronTime: 'every monday', duration: 60 }))).to.be.a('string');
    });

    it('requires duration when cronTime is set, and drops duration without cronTime', function () {
      expect(PortForward.validateSchedule(makeMap({ cronTime: '0 9 * * *' }))).to.be.a('string');
      const map = makeMap({ duration: 60 });
      expect(PortForward.validateSchedule(map)).to.be.null;
      expect(map).to.not.have.property('duration');
    });

    it('normalizes autoDeleteWhenExpires and defaults it to absent, which means true', function () {
      const expireTs = Math.floor(now()) + 900;
      const kept = makeMap({ expireTs, autoDeleteWhenExpires: '0' });
      expect(PortForward.validateSchedule(kept)).to.be.null;
      expect(kept.autoDeleteWhenExpires).to.be.false;

      const deleted = makeMap({ expireTs, autoDeleteWhenExpires: '1' });
      expect(PortForward.validateSchedule(deleted)).to.be.null;
      expect(deleted.autoDeleteWhenExpires).to.be.true;

      const bare = makeMap({ expireTs });
      expect(PortForward.validateSchedule(bare)).to.be.null;
      expect(bare).to.not.have.property('autoDeleteWhenExpires');
    });

    // the app clears an expiry by sending 0; rejecting it would 400 the whole set-policy call
    it('treats 0 as clearing a timestamp rather than as an error', function () {
      const map = makeMap({ expireTs: 0, idleTs: '0' });
      expect(PortForward.validateSchedule(map)).to.be.null;
      expect(map).to.not.have.property('expireTs');
      expect(map).to.not.have.property('idleTs');
    });

    it('drops autoDeleteWhenExpires when there is no expireTs', function () {
      const map = makeMap({ autoDeleteWhenExpires: false });
      expect(PortForward.validateSchedule(map)).to.be.null;
      expect(map).to.not.have.property('autoDeleteWhenExpires');
    });

    it('leaves a plain port forward untouched', function () {
      const map = makeMap();
      expect(PortForward.validateSchedule(map)).to.be.null;
      expect(map).to.deep.equal(makeMap());
    });
  });

  describe('cron window', function () {
    it('reports a port forward inside its window as active', function () {
      const pf = newPortForward([]);
      const map = { cronTime: '0 9 * * *', duration: HOUR };
      // 2026-10-21T09:30:00Z is 30 minutes into the 09:00 window
      const inside = Date.UTC(2026, 9, 21, 9, 30) / 1000;
      expect(pf._inCronWindow(map, inside)).to.be.true;
      expect(pf._isScheduleSuppressed(map, inside)).to.be.false;
    });

    it('reports a port forward outside its window as suppressed', function () {
      const pf = newPortForward([]);
      const map = { cronTime: '0 9 * * *', duration: HOUR };
      const outside = Date.UTC(2026, 9, 21, 10, 30) / 1000;
      expect(pf._inCronWindow(map, outside)).to.be.false;
      expect(pf._isScheduleSuppressed(map, outside)).to.be.true;
    });

    // the schedule timer fires right on the cron boundary, and cron-parser's prev() is strictly
    // before currentDate, so a naive prev() reports the previous window and the start is missed
    it('treats an occurrence exactly at now as the beginning of the window', function () {
      const pf = newPortForward([]);
      const map = { cronTime: '* * * * *', duration: 30 };
      const boundary = Date.UTC(2026, 9, 21, 18, 42, 0) / 1000;
      expect(pf._cronWindowBegin(map, boundary)).to.equal(boundary);
      expect(pf._inCronWindow(map, boundary)).to.be.true;
      expect(pf._inCronWindow(map, boundary - 0.001)).to.be.false;
      expect(pf._inCronWindow(map, boundary + 29)).to.be.true;
      expect(pf._inCronWindow(map, boundary + 30)).to.be.false;
    });

    it('keeps the port closed when the cron expression cannot be parsed', function () {
      const pf = newPortForward([]);
      expect(pf._isScheduleSuppressed({ cronTime: 'nonsense', duration: HOUR }, now())).to.be.true;
    });
  });

  describe('applySchedules', function () {
    const opsOf = (op) => appliedRules.filter(r => r.operation === op);

    it('removes an expired one-time port forward and its iptables rule by default', async function () {
      const map = makeMap({ expireTs: now() + 900 });
      const pf = newPortForward([map]);
      await pf.applySchedules();
      expect(forwards()).to.have.length(1);
      map.expireTs = now() - 1;
      await pf.applySchedules();
      expect(installedRules()).to.have.length(0);
      expect(pf.config.maps).to.have.length(0);
    });

    it('keeps an expired one-time port forward when autoDeleteWhenExpires is false', async function () {
      const map = makeMap({ expireTs: now() + 900, autoDeleteWhenExpires: false });
      const pf = newPortForward([map]);
      await pf.applySchedules();
      expect(forwards()).to.have.length(1);
      map.expireTs = now() - 1;
      await pf.applySchedules();
      expect(installedRules()).to.have.length(0);
      expect(pf.config.maps).to.have.length(1);
      expect(map.enabled).to.be.false;
      expect(map).to.not.have.property('expireTs');
    });

    // regression: expireTs and idleTs both elapsed used to re-enable the entry and install its
    // rule in the very same pass that deleted it from the config, orphaning the iptables rule
    it('does not let an elapsed idleTs resurrect an entry that expired in the same pass', async function () {
      const map = makeMap({ expireTs: now() - 1, idleTs: now() - 1 });
      const pf = newPortForward([map]);
      await pf.applySchedules();
      expect(map.enabled).to.be.false;
      expect(pf.config.maps).to.have.length(0);
      expect(opsOf('-I')).to.have.length(0);
    });

    it('only removes the expired entry, leaving the others alone', async function () {
      const expired = makeMap({ dport: 8080, expireTs: now() - 1 });
      const plain = makeMap({ dport: 8081 });
      const pf = newPortForward([expired, plain]);
      await pf.applySchedules();
      expect(pf.config.maps).to.deep.equal([plain]);
    });

    it('keeps a one-time port forward that has not expired yet', async function () {
      const map = makeMap({ expireTs: now() + 900 });
      const pf = newPortForward([map]);
      await pf.applySchedules();
      expect(map.enabled).to.be.true;
      expect(map.expireTs).to.be.a('number');
      expect(opsOf('-D')).to.have.length(0);
    });

    it('resumes a paused port forward once idleTs is reached', async function () {
      const map = makeMap({ enabled: false, idleTs: now() - 1 });
      const pf = newPortForward([map]);
      await pf.applySchedules();
      expect(map.enabled).to.be.true;
      expect(map).to.not.have.property('idleTs');
      expect(opsOf('-I')).to.have.length.above(0);
    });

    it('leaves a port forward paused while idleTs is in the future', async function () {
      const map = makeMap({ enabled: false, idleTs: now() + 900 });
      const pf = newPortForward([map]);
      await pf.applySchedules();
      expect(map.enabled).to.be.false;
      expect(opsOf('-I')).to.have.length(0);
    });

    it('removes the rule once the cron window is closed, and runs no command after that', async function () {
      const map = makeMap({ cronTime: '* * * * *', duration: HOUR });
      const pf = newPortForward([map]);
      await pf.applySchedules();
      expect(forwards()).to.have.length(1);
      Object.assign(map, { cronTime: '0 0 1 1 *', duration: 60 });
      await pf.applySchedules();
      expect(installedRules()).to.have.length(0);
      expect(map.enabled).to.be.true; // the user facing switch is untouched
      appliedRules = [];
      await pf.applySchedules();
      expect(appliedRules).to.have.length(0);
    });

    it('asserts the rule in while the cron window is open', async function () {
      const map = makeMap({ cronTime: '* * * * *', duration: HOUR });
      const pf = newPortForward([map]);
      await pf.applySchedules();
      expect(opsOf('-I')).to.have.length.above(0);
      expect(opsOf('-D')).to.have.length(0);
    });

    it('installs a port forward without any schedule', async function () {
      const map = makeMap();
      const pf = newPortForward([map]);
      await pf.applySchedules();
      expect(map).to.deep.equal(makeMap({ state: true }));
      expect(forwards()).to.deep.equal([['8080', '192.168.1.10:80']]);
    });
  });

  describe('_shouldBeApplied', function () {
    it('is false for a disabled, inactive or suppressed entry', async function () {
      const pf = newPortForward([]);
      expect(await pf._shouldBeApplied(makeMap())).to.be.true;
      expect(await pf._shouldBeApplied(makeMap({ enabled: false }))).to.be.false;
      expect(await pf._shouldBeApplied(makeMap({ active: false }))).to.be.false;
      expect(await pf._shouldBeApplied(makeMap({ idleTs: now() + 900 }))).to.be.false;
      expect(await pf._shouldBeApplied(makeMap({ expireTs: now() - 1 }))).to.be.false;
      expect(await pf._shouldBeApplied(makeMap({ cronTime: '0 0 1 1 *', duration: 60 }))).to.be.false;
    });
  });

  describe('addPort', function () {
    it('does not apply an entry that is outside of its scheduled window', async function () {
      const pf = newPortForward([]);
      pf.addPort(makeMap({ cronTime: '0 0 1 1 *', duration: 60 }));
      await pf.applySchedules();
      expect(pf.config.maps).to.have.length(1);
      expect(appliedRules).to.have.length(0);
    });

    it('applies an entry that is inside its scheduled window', async function () {
      const pf = newPortForward([]);
      pf.addPort(makeMap({ cronTime: '* * * * *', duration: HOUR }));
      await pf.applySchedules();
      expect(appliedRules.filter(r => r.operation === '-I')).to.have.length.above(0);
    });

    it('does not treat a schedule change on an existing entry as a duplicate', async function () {
      const pf = newPortForward([makeMap({ expireTs: 1000 })]);
      await pf.addPort(makeMap({ expireTs: 2000 }));
      expect(pf.config.maps).to.have.length(1);
      expect(pf.config.maps[0].expireTs).to.equal(2000);
    });

    it('saves autoDeleteWhenExpires being turned off', async function () {
      const expireTs = Math.floor(now()) + 900;
      const pf = newPortForward([makeMap({ expireTs })]);
      await pf.addPort(makeMap({ expireTs, autoDeleteWhenExpires: false }));
      expect(pf.config.maps).to.have.length(1);
      expect(pf.config.maps[0].autoDeleteWhenExpires).to.be.false;
    });
  });

  describe('_getNextScheduleTs', function () {
    it('returns the nearest future boundary across all entries', function () {
      const base = Math.floor(now());
      const pf = newPortForward([
        makeMap({ dport: 8080, expireTs: base + 900 }),
        makeMap({ dport: 8081, idleTs: base + 300 }),
        makeMap({ dport: 8082 }),
      ]);
      expect(pf._getNextScheduleTs(base)).to.equal(base + 300);
    });

    it('returns null when nothing is scheduled', function () {
      const pf = newPortForward([makeMap()]);
      expect(pf._getNextScheduleTs()).to.be.null;
    });

    it('returns the end of the window when now is exactly on the cron boundary', function () {
      const boundary = Date.UTC(2026, 9, 21, 18, 42, 0) / 1000;
      const pf = newPortForward([makeMap({ cronTime: '* * * * *', duration: 30 })]);
      expect(pf._getNextScheduleTs(boundary)).to.equal(boundary + 30);
    });

    it('returns the end of the current cron window', function () {
      const inside = Date.UTC(2026, 9, 21, 9, 30) / 1000;
      const pf = newPortForward([makeMap({ cronTime: '0 9 * * *', duration: HOUR })]);
      expect(pf._getNextScheduleTs(inside)).to.equal(Date.UTC(2026, 9, 21, 10, 0) / 1000);
    });
  });
});

describe('PortForward to an identity', function () {
  const CONFIG_KEY = 'extension.portforward.config';
  const GUID = 'vip:test-1';
  const OTHER_GUID = 'wg_peer:test-2';
  const MAC = '00:00:5E:00:53:01';
  const OTHER_MAC = '00:00:5E:00:53:02';
  const guidMap = (overrides = {}) => makeMap(Object.assign({ toMac: undefined, toGuid: GUID }, overrides));
  const macMap = (overrides = {}) => makeMap(Object.assign({ toMac: MAC }, overrides));
  const identity = ips => ({ isIPLoaded: () => Array.isArray(ips), getIPs: () => ips || [] });
  const plain = maps => JSON.parse(JSON.stringify(maps));
  const savedMaps = () => JSON.parse(store[CONFIG_KEY]).maps;

  after(() => { identities = {}; macEntries = {}; isIdentityLoaded = false; });
  beforeEach(() => { store = {}; appliedRules = []; identities = {}; macEntries = {}; isIdentityLoaded = false; });

  describe('refreshConfig', function () {
    before(() => setupMocks());
    after(() => restoreMocks());

    it('keeps an entry unchanged when its identity is not in memory', async function () {
      const maps = [guidMap(), guidMap({ _type: 'dmz_host', dport: 8081 })];
      const pf = newPortForward(plain(maps));
      await pf.refreshConfig();
      expect(pf.config.maps).to.deep.equal(plain(maps));
      expect(appliedRules).to.have.length(0);
    });

    it('keeps an entry unchanged when the IPs of its identity are not loaded', async function () {
      identities[GUID] = identity(undefined);
      const maps = [guidMap()];
      const pf = newPortForward(plain(maps));
      await pf.refreshConfig();
      expect(pf.config.maps).to.deep.equal(plain(maps));
      expect(appliedRules).to.have.length(0);
    });

    it('keeps an entry whose identity is absent once identities are loaded, removes its rules, and installs them again once the identity is back', async function () {
      const pf = newPortForward([guidMap()]);
      await pf.refreshConfig();
      await pf.applySchedules();
      expect(forwards()).to.deep.equal([['8080', '192.168.1.10:80']]);

      isIdentityLoaded = true;
      warnings = 0;
      for (let i = 0; i < 3; i++) {
        await pf.refreshConfig();
        await pf.applySchedules();
      }
      expect(warnings).to.equal(1);
      expect(savedMaps()).to.have.length(1);
      expect(savedMaps()[0]).to.include({ toGuid: GUID, toIP: '192.168.1.10', active: false });
      expect(installedRules()).to.have.length(0);

      // back in memory before its IPs are: the entry waits for the address
      identities[GUID] = identity(undefined);
      await pf.refreshConfig();
      await pf.applySchedules();
      expect(installedRules()).to.have.length(0);

      identities[GUID] = identity(['192.168.1.20/32']);
      await pf.refreshConfig();
      await pf.applySchedules();
      expect(savedMaps()[0]).to.include({ toIP: '192.168.1.20', active: true });
      expect(forwards()).to.deep.equal([['8080', '192.168.1.20:80']]);
    });

    it('deactivates an entry when its identity is loaded and has no IP', async function () {
      identities[GUID] = identity([]);
      const pf = newPortForward([guidMap()]);
      await pf.applySchedules();
      expect(forwards()).to.have.length(1);
      await pf.refreshConfig();
      await pf.applySchedules();
      expect(savedMaps()).to.have.length(1);
      expect(savedMaps()[0]).to.include({ toGuid: GUID, toIP: null, active: false });
      expect(installedRules()).to.have.length(0);
    });

    it('keeps a toMac entry without a host record, removes its rules, and installs them again once the record is back', async function () {
      macEntries[MAC] = { ipv4Addr: '192.168.1.10' };
      const pf = newPortForward([macMap()]);
      await pf.refreshConfig();
      await pf.applySchedules();
      expect(forwards()).to.have.length(1);

      delete macEntries[MAC];
      warnings = 0;
      for (let i = 0; i < 3; i++) {
        await pf.refreshConfig();
        await pf.applySchedules();
      }
      expect(warnings).to.equal(1);
      expect(savedMaps()).to.have.length(1);
      expect(savedMaps()[0]).to.include({ toMac: MAC, active: false });
      expect(installedRules()).to.have.length(0);

      macEntries[MAC] = { ipv4Addr: '192.168.1.20' };
      await pf.refreshConfig();
      await pf.applySchedules();
      expect(forwards()).to.deep.equal([['8080', '192.168.1.20:80']]);
    });

    it('keeps a legacy entry and its toIP while no device has the address, and installs it once a device has', async function () {
      const pf = newPortForward([macMap({ toMac: undefined })]);
      await pf.refreshConfig();
      await pf.applySchedules();
      expect(savedMaps()).to.have.length(1);
      expect(savedMaps()[0]).to.include({ toIP: '192.168.1.10', active: false });
      expect(savedMaps()[0]).to.not.have.property('toMac');
      expect(appliedRules).to.have.length(0);

      macEntries[MAC] = { ipv4Addr: '192.168.1.10' };
      await pf.refreshConfig();
      await pf.applySchedules();
      expect(savedMaps()[0]).to.include({ toMac: MAC, active: true });
      expect(forwards()).to.have.length(1);
    });

    it('leaves an entry as it is when its lookup fails, and still installs every entry', async function () {
      macEntries[MAC] = new Error('lookup failed');
      macEntries[OTHER_MAC] = { ipv4Addr: '192.168.1.11' };
      const pf = newPortForward([macMap(), macMap({ dport: 8081, toMac: OTHER_MAC, toIP: '192.168.1.11' })]);
      await pf.refreshConfig();
      await pf.applySchedules();
      expect(savedMaps()).to.have.length(2);
      expect(forwards()).to.have.deep.members([['8080', '192.168.1.10:80'], ['8081', '192.168.1.11:80']]);
    });

    it('installs the rules of a new address before the list is saved', async function () {
      macEntries[MAC] = { ipv4Addr: '192.168.1.20' };
      const pf = newPortForward([macMap()]);
      writes = 0;
      await pf.refreshConfig();
      expect(writes).to.equal(0);
      pf.saveConfig = async () => { throw new Error('save failed'); };
      const err = await pf.applySchedules().then(() => null, err => err);
      // the instance is shared by the cases
      delete pf.saveConfig;
      expect(err).to.be.an('error');
      expect(forwards()).to.deep.equal([['8080', '192.168.1.20:80']]);
    });

    it('writes nothing and runs no command when nothing changed', async function () {
      macEntries[MAC] = { ipv4Addr: '192.168.1.10' };
      const pf = newPortForward([macMap(), macMap({ dport: 8081, enabled: false })]);
      await pf.refreshConfig();
      await pf.applySchedules();
      writes = 0;
      appliedRules = [];
      await pf.refreshConfig();
      await pf.applySchedules();
      expect(writes).to.equal(0);
      expect(appliedRules).to.have.length(0);
    });
  });

  describe('requests', function () {
    const removal = toGuid => ({
      applyToAll: '*', wanUUID: '*', extIP: '*', toPort: '*', protocol: '*', toGuid, _type: '*', state: false, dport: '*'
    });
    const send = obj => requestCallback('FeaturePolicy', 'Extension:PortForwarding', undefined, obj);
    const realSetInterval = global.setInterval;

    // the instance keeps its ready flag and request queue, so each case loads the module again
    beforeEach(() => setupMocks(true));
    afterEach(() => { global.setInterval = realSetInterval; restoreMocks(); });

    function newMainPortForward(maps) {
      const pf = newPortForward(maps);
      pf.applyRequestJob.intervalMillis = 0;
      pf._syncDMZAllowRules = async () => {};
      return pf;
    }

    it('removes the port_forward and dmz_host entries of the removed identity only', async function () {
      const kept = [guidMap({ toGuid: OTHER_GUID, dport: 8082, toIP: '192.168.1.11' }), macMap({ dport: 8083, toIP: '192.168.1.12' })];
      const pf = newMainPortForward([guidMap(), kept[0], guidMap({ _type: 'dmz_host', dport: 8081 }), kept[1]]);
      pf.ready = true;
      await pf.applySchedules();
      appliedRules = [];
      await send(removal(GUID));
      expect(savedMaps()).to.deep.equal(plain(kept));
      const chains = appliedRules.filter(r => r.operation === '-D').map(r => r.chain);
      expect(chains).to.include.members(['FW_PRERT_PORT_FORWARD', 'FW_PREROUTING_DMZ_HOST']);
      expect(appliedRules.some(r => r.operation !== '-D')).to.be.false;
    });

    it('installs a request from its toIP while its identity is not loaded, then follows the identity', async function () {
      isIdentityLoaded = true;
      const pf = newMainPortForward([]);
      pf.ready = true;
      await send(guidMap({ active: undefined }));
      expect(savedMaps()[0]).to.include({ toGuid: GUID, toIP: '192.168.1.10', active: true });
      expect(forwards()).to.deep.equal([['8080', '192.168.1.10:80']]);

      // in memory before its IPs are
      identities[GUID] = identity(undefined);
      await pf.refreshConfig();
      await pf.applySchedules();
      await send(guidMap({ dport: 8081, active: undefined }));
      expect(forwards()).to.have.deep.members([['8080', '192.168.1.10:80'], ['8081', '192.168.1.10:80']]);

      identities[GUID] = identity(['192.168.1.20/32']);
      await pf.refreshConfig();
      await pf.applySchedules();
      expect(forwards()).to.have.deep.members([['8080', '192.168.1.20:80'], ['8081', '192.168.1.20:80']]);
    });

    it('saves a request without toIP inactive while its identity is not loaded', async function () {
      isIdentityLoaded = true;
      const pf = newMainPortForward([]);
      pf.ready = true;
      await send(guidMap({ toIP: undefined }));
      expect(savedMaps()[0]).to.include({ toGuid: GUID, active: false });
      expect(installedRules()).to.have.length(0);
    });

    it('holds requests sent after iptables is ready until start() loads the saved list', async function () {
      const maps = [guidMap(), macMap({ dport: 8083, toIP: '192.168.1.12' })];
      store[CONFIG_KEY] = JSON.stringify({ maps });
      const pf = newMainPortForward([]);
      // the toMac entry is not looked up here, only the request path is under test
      pf.refreshConfig = async () => {};

      iptablesReadyCallback();
      await send(removal('vip:unknown'));
      const added = macMap({ dport: 8084, toIP: '192.168.1.13' });
      await send(added);
      expect(savedMaps()).to.deep.equal(plain(maps));

      global.setInterval = () => {};
      await pf.start();
      expect(savedMaps().map(m => m.dport)).to.deep.equal([8080, 8083, 8084]);
      expect(pf.requestQueue).to.have.length(0);
    });
  });
});

describe('PortForward rules of the whole list', function () {
  const CONFIG_KEY = 'extension.portforward.config';
  const MAC = '00:00:5E:00:53:01';
  const OTHER_MAC = '00:00:5E:00:53:02';
  const entry = (overrides = {}) => makeMap(Object.assign({ toMac: MAC }, overrides));
  const savedMaps = () => JSON.parse(store[CONFIG_KEY]).maps;
  const send = obj => requestCallback('FeaturePolicy', 'Extension:PortForwarding', undefined, JSON.parse(JSON.stringify(obj)));
  let pf;

  // the instance keeps its ready flag and request queue, so each case loads the module again
  beforeEach(() => {
    store = {};
    appliedRules = [];
    identities = {};
    macEntries = { [MAC]: { ipv4Addr: '192.168.1.10' }, [OTHER_MAC]: { ipv4Addr: '192.168.1.11' } };
    setupMocks(true);
    pf = newPortForward([]);
    pf.applyRequestJob.intervalMillis = 0;
    pf.ready = true;
  });
  afterEach(() => {
    clearTimeout(pf.scheduleCheckTimer);
    isLAN = true;
    isRouterMode = true;
    isRuleFailing = () => false;
    macEntries = {};
    restoreMocks();
  });

  async function refresh() {
    await pf.refreshConfig();
    await pf.applySchedules();
  }

  it('keeps the hairpin rule until the last entry that needs it is removed', async function () {
    await send(entry());
    await send(entry({ dport: 8081 }));
    expect(hairpins()).to.have.length(1);
    await send(entry({ state: false }));
    expect(forwards()).to.deep.equal([['8081', '192.168.1.10:80']]);
    expect(hairpins()).to.have.length(1);
    await send(entry({ dport: 8081, state: false }));
    expect(installedRules()).to.have.length(0);
  });

  it('takes a MAC address in lower case as the same device', async function () {
    const lower = MAC.toLowerCase();
    await send(entry({ toMac: lower }));
    expect(savedMaps()[0]).to.include({ toMac: MAC, active: true });
    expect(forwards()).to.have.length(1);
    await send(entry({ toMac: lower, enabled: false }));
    expect(savedMaps()).to.have.length(1);
    expect(forwards()).to.have.length(0);
    await send(entry({ toMac: lower }));
    expect(forwards()).to.have.length(1);
    await send(entry({ toMac: lower, state: false }));
    expect(savedMaps()).to.have.length(0);
    expect(installedRules()).to.have.length(0);
  });

  it('keeps the hairpin rule when an entry next to it is outside of its scheduled window', async function () {
    await send(entry());
    await send(entry({ dport: 8081, cronTime: '0 0 1 1 *', duration: 60 }));
    await refresh();
    expect(forwards()).to.deep.equal([['8080', '192.168.1.10:80']]);
    expect(hairpins()).to.have.length(1);
  });

  it('removes the rules when the address is in no LAN any more and installs them once it is again', async function () {
    await send(entry());
    isLAN = false;
    await refresh();
    expect(installedRules()).to.have.length(0);
    expect(savedMaps()).to.have.length(1);
    isLAN = true;
    await refresh();
    expect(forwards()).to.have.length(1);
  });

  it('leaves the saved entry and its rules alone when the lookup of an edit fails', async function () {
    await send(entry());
    macEntries[MAC] = new Error('lookup failed');
    await send(entry({ expireTs: Math.floor(now()) + 900 }));
    expect(pf.config.maps).to.have.length(1);
    expect(pf.config.maps[0]).to.not.have.property('expireTs');
    expect(forwards()).to.have.length(1);
  });

  it('saves an edit of the description without running a command', async function () {
    await send(entry({ description: 'first' }));
    appliedRules = [];
    await send(entry({ description: 'second' }));
    expect(savedMaps().map(m => m.description)).to.deep.equal(['second']);
    expect(appliedRules).to.have.length(0);
  });

  it('finds the entry of a device whatever toIP comes with its toMac', async function () {
    await send(entry());
    await send(entry({ toIP: 'null', state: 0 }));
    expect(savedMaps()).to.have.length(0);
    expect(installedRules()).to.have.length(0);
    await send(entry({ toIP: '192.168.1.99' }));
    expect(forwards()).to.deep.equal([['8080', '192.168.1.10:80']]);
  });

  it('installs an enabled entry that is sent or saved with active false', async function () {
    await send(entry({ active: false }));
    expect(forwards()).to.have.length(1);
    pf.config.maps.push(entry({ dport: 8081, active: false }));
    await refresh();
    expect(forwards()).to.have.length(2);
  });

  it('saves a request for an unknown device and installs it once the device is known', async function () {
    delete macEntries[MAC];
    await send(entry());
    expect(savedMaps()[0].active).to.be.false;
    expect(installedRules()).to.have.length(0);
    macEntries[MAC] = { ipv4Addr: '192.168.1.10' };
    await refresh();
    expect(forwards()).to.have.length(1);
  });

  it('pauses every copy of an entry that is saved more than once', async function () {
    pf.config.maps = [entry(), entry({ extIP: '' })];
    await refresh();
    await send(entry({ enabled: false }));
    expect(savedMaps()).to.have.length(1);
    expect(installedRules()).to.have.length(0);
  });

  // an app resumes by sending back the entry it read, so a state of false must never be saved
  it('installs a paused entry again when the saved entry is sent back enabled', async function () {
    for (const pause of [{ enabled: false }, { enabled: false, idleTs: Math.floor(now()) + 900 }]) {
      await send(entry(pause));
      // what one refresh changes in the list may only be saved by the next
      await refresh();
      await refresh();
      expect(installedRules()).to.have.length(0);
      const saved = savedMaps()[0];
      expect(saved).to.not.have.property('state');
      delete saved.idleTs;
      await send(Object.assign(saved, { enabled: true }));
      expect(savedMaps()).to.have.length(1);
      expect(savedMaps()[0].state).to.be.true;
      expect(forwards()).to.have.length(1);
    }
  });

  it('drops a saved state of false from an entry that is not installed', async function () {
    pf.config.maps = [entry({ enabled: false, idleTs: Math.floor(now()) + 900, state: false })];
    await refresh();
    expect(savedMaps()[0]).to.not.have.property('state');
  });

  it('tries a failed add and a failed delete again on the next refresh', async function () {
    isRuleFailing = rule => rule.operation === '-I';
    await send(entry());
    expect(installedRules()).to.have.length(0);
    isRuleFailing = () => false;
    await refresh();
    expect(forwards()).to.have.length(1);

    isRuleFailing = rule => rule.operation === '-D';
    await send(entry({ state: false }));
    expect(forwards()).to.have.length(1);
    isRuleFailing = () => false;
    await refresh();
    expect(installedRules()).to.have.length(0);
  });

  it('removes the entries a removal with wildcards covers and no other', async function () {
    const all = { applyToAll: '*', wanUUID: '*', extIP: '*', dport: '*', toPort: '*', protocol: '*', _type: '*', state: false };
    const maps = () => [
      entry({ extIP: '203.0.113.7' }),
      entry({ _type: 'dmz_host', dport: 8081, wanUUID: 'VC:test1' }),
      entry({ dport: 8082, toMac: OTHER_MAC, toIP: '192.168.1.11', wanUUID: 'VC:test1' }),
      entry({ dport: 8083, toMac: OTHER_MAC, toIP: '192.168.1.11' }),
    ];
    pf.config.maps = maps();
    // a deleted device
    await send(Object.assign({}, all, { toMac: MAC }));
    expect(savedMaps().map(m => m.dport)).to.deep.equal([8082, 8083]);
    pf.config.maps = maps();
    // a deleted VPN client profile
    await send(Object.assign({}, all, { toMac: '*', toGuid: '*', wanUUID: 'VC:test1' }));
    expect(savedMaps().map(m => m.dport)).to.deep.equal([8080, 8083]);
  });

  it('follows the router mode with DMZ host rules, after the DMZ allow rules', async function () {
    await send(entry());
    await send(entry({ _type: 'dmz_host', dport: undefined, toPort: undefined, protocol: undefined }));
    const isDMZ = text => text.startsWith('FW_PREROUTING_DMZ_HOST ');
    expect(installedRules().filter(isDMZ)).to.have.length(1);
    pf._started = true;
    let installedAtAllowRules;
    pf._syncDMZAllowRules = async () => { installedAtAllowRules = installedRules().filter(isDMZ).length; };
    isRouterMode = false;
    await modeAppliedCallback({ mode: 'spoof' });
    expect(installedAtAllowRules).to.equal(1);
    expect(installedRules().filter(isDMZ)).to.have.length(0);
    expect(forwards()).to.have.length(1);
    isRouterMode = true;
    await modeAppliedCallback({ mode: 'router' });
    expect(installedRules().filter(isDMZ)).to.have.length(1);
  });
});

describe('PortForward fields', function () {
  const CONFIG_KEY = 'extension.portforward.config';
  const MAC = '00:00:5E:00:53:01';
  const UUID = '11111111-2222-4333-8444-555555555555';
  const entry = (overrides = {}) => makeMap(Object.assign({ toMac: MAC }, overrides));
  const plain = maps => JSON.parse(JSON.stringify(maps));
  const savedMaps = () => JSON.parse(store[CONFIG_KEY]).maps;
  // a value JSON can carry that can neither be compared with == nor be turned into a number
  const incomparable = () => JSON.parse('{"toString": null}');
  // a port that is two numbers and a space
  const BAD_PORT = '80 81';

  after(() => { identities = {}; macEntries = {}; });
  beforeEach(() => {
    store = {};
    appliedRules = [];
    identities = {};
    macEntries = { [MAC]: { ipv4Addr: '192.168.1.10' } };
    createdEnvs = [];
  });

  describe('normalizePortRange', function () {
    const { normalizePortRange } = require('../util/util.js');

    it('returns the one plain decimal spelling of a port or a range of ports', function () {
      expect(normalizePortRange(8080)).to.equal('8080');
      expect(normalizePortRange('+8080')).to.equal('8080');
      expect(normalizePortRange('8080:8080')).to.equal('8080');
      expect(normalizePortRange('8000:8010')).to.equal('8000:8010');
      expect(normalizePortRange('+8000-+8010', '-')).to.equal('8000-8010');
    });

    it('returns null for a range that is written with another separator', function () {
      expect(normalizePortRange('8000-8010')).to.be.null;
      expect(normalizePortRange('8000:8010', '-')).to.be.null;
    });
  });

  describe('validateFields', function () {
    before(() => setupMocks());
    after(() => restoreMocks());

    const accepted = {
      'ports as numbers': entry(),
      'ports as text': entry({ dport: '8080', toPort: '80' }),
      'a range of ports': entry({ dport: '8000:8010', toPort: '8000-8010' }),
      'a + in front of a port': entry({ dport: '+8080', toPort: '+80' }),
      'the lowest and the highest port': entry({ dport: 1, toPort: '65535' }),
      'udp': entry({ protocol: 'udp' }),
      'empty optional fields': entry({ extIP: '', wanUUID: '', applyToAll: '', toGuid: '' }),
      'null optional fields': entry({ extIP: null, wanUUID: null, applyToAll: null, toGuid: null }),
      'an external IPv4 address': entry({ extIP: '203.0.113.7' }),
      'the uuid of a network': entry({ wanUUID: UUID }),
      'the uuid of a network in upper case': entry({ wanUUID: UUID.toUpperCase() }),
      'a VPN client profile': entry({ wanUUID: 'VC:abcd_123456' }),
      'applyToAll as a boolean': entry({ applyToAll: true }),
      'applyToAll as a number': entry({ applyToAll: 1 }),
      'applyToAll as text': entry({ applyToAll: 'false' }),
      'an inactive entry without an address': entry({ toIP: null, active: false }),
      'an identity as the target': entry({ toMac: undefined, toGuid: 'wg_peer:AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/AbCdE=' }),
      'an address as the only target': entry({ toMac: undefined }),
      'a toIP that is not an address next to toMac': entry({ toIP: 'null' }),
      'a toIP that is not an address next to toGuid': entry({ toMac: undefined, toGuid: 'vip:test-1', toIP: ['192.168.1.10'] }),
      'a DMZ host without port and protocol': { _type: 'dmz_host', toMac: MAC },
      'a DMZ host with port and protocol': { _type: 'dmz_host', toMac: MAC, protocol: 'tcp', dport: '8000:8010' },
      'schedule fields as text': entry({ expireTs: '1798761600', cronTime: '0 9 * * *', duration: '3600' }),
      'fields that have no rule': entry({ description: 'web server', ts: 1766620800 }),
    };

    const rejected = {
      'null': null,
      'an array': [entry()],
      'text': 'text',
      'a number': 5,
      'a boolean': true,
      'no dport': entry({ dport: undefined }),
      'dport 0': entry({ dport: 0 }),
      'dport 0 as text': entry({ dport: '0' }),
      'dport range from 0': entry({ dport: '0:10' }),
      'dport 65536': entry({ dport: 65536 }),
      'dport 65536 as text': entry({ dport: '65536' }),
      'dport below 0': entry({ dport: -1 }),
      'dport with a fraction': entry({ dport: 80.5 }),
      'dport too large to be written in digits': entry({ dport: 1e21 }),
      'dport with an exponent': entry({ dport: '1e3' }),
      'dport with a leading zero': entry({ dport: '010' }),
      'dport in hex': entry({ dport: '0x50' }),
      'dport as a name': entry({ dport: 'http' }),
      'dport range without a first port': entry({ dport: ':100' }),
      'dport range without a last port': entry({ dport: '100:' }),
      'dport range in reverse': entry({ dport: '8010:8000' }),
      'dport range with the toPort separator': entry({ dport: '8000-8010' }),
      'dport list': entry({ dport: '80,443' }),
      'dport with three parts': entry({ dport: '1:2:3' }),
      'dport with a space': entry({ dport: BAD_PORT }),
      'dport with a space behind': entry({ dport: '80 ' }),
      'dport with a space in front': entry({ dport: ' 80' }),
      'dport with a line break': entry({ dport: '80\n' }),
      'dport with a semicolon': entry({ dport: '80;81' }),
      'dport with a NUL': entry({ dport: '80\u0000' }),
      'dport as an array': entry({ dport: [80] }),
      'dport as an object': entry({ dport: {} }),
      'dport as a boolean': entry({ dport: true }),
      'dport of 100 digits': entry({ dport: '8'.repeat(100) }),
      'no toPort': entry({ toPort: undefined }),
      'toPort 0': entry({ toPort: 0 }),
      'toPort range with the dport separator': entry({ toPort: '8000:8010' }),
      'toPort with a leading zero': entry({ toPort: '080' }),
      'toPort with a space': entry({ toPort: BAD_PORT }),
      'toPort as an array': entry({ toPort: [80] }),
      'no protocol': entry({ protocol: undefined }),
      'protocol in upper case': entry({ protocol: 'TCP' }),
      'protocol as a number': entry({ protocol: 6 }),
      'another protocol': entry({ protocol: 'sctp' }),
      'protocol as an array': entry({ protocol: ['tcp'] }),
      'protocol with a space': entry({ protocol: 'tcp ' }),
      'a DMZ host with a port and no protocol': { _type: 'dmz_host', toMac: MAC, dport: 8080 },
      'another _type': entry({ _type: 'other' }),
      '_type as an array': entry({ _type: ['port_forward'] }),
      'extIP with a mask': entry({ extIP: '203.0.113.7/24' }),
      'extIP as a name': entry({ extIP: 'example.com' }),
      'extIP as an IPv6 address': entry({ extIP: '2001:db8::1' }),
      'extIP out of range': entry({ extIP: '203.0.113.300' }),
      'extIP with a space': entry({ extIP: '203.0.113.7 ' }),
      'extIP with a NUL': entry({ extIP: '203.0.113.7\u0000' }),
      'extIP as an array': entry({ extIP: ['203.0.113.7'] }),
      'extIP as a number': entry({ extIP: 5 }),
      'no target': entry({ toMac: undefined, toIP: undefined }),
      'a name as the only target': entry({ toMac: undefined, toIP: 'example.com' }),
      'an address with a semicolon as the only target': entry({ toMac: undefined, toIP: '192.168.1.10;' }),
      'an array as the only target': entry({ toMac: undefined, toIP: ['192.168.1.10'] }),
      'toMac that is not a MAC address': entry({ toMac: 'not-a-mac' }),
      'toMac with a space': entry({ toMac: MAC + ' ' }),
      'toMac as an array': entry({ toMac: [MAC] }),
      'toMac as a boolean': entry({ toMac: true }),
      'toGuid as a number': entry({ toMac: undefined, toGuid: 5 }),
      'toGuid as an object': entry({ toMac: undefined, toGuid: {} }),
      'toGuid with a space': entry({ toGuid: 'vip:a b' }),
      'toGuid of 65 characters': entry({ toGuid: 'x'.repeat(65) }),
      'wanUUID that is not a uuid': entry({ wanUUID: 'wan-b' }),
      'wanUUID with a space': entry({ wanUUID: UUID + ' ' }),
      'wanUUID as an array': entry({ wanUUID: [UUID] }),
      'wanUUID as a number': entry({ wanUUID: 5 }),
      'a VPN client profile without an id': entry({ wanUUID: 'VC:' }),
      'a VPN client profile id of 12 characters': entry({ wanUUID: 'VC:abcdefghijkl' }),
      'a VPN client profile id with a space': entry({ wanUUID: 'VC:a b' }),
      'a VPN client profile id with a semicolon': entry({ wanUUID: 'VC:a;b' }),
      'applyToAll as an object': entry({ applyToAll: {} }),
      'applyToAll as an array': entry({ applyToAll: [true] }),
      'state as an object': entry({ state: {} }),
      'state as an array': entry({ state: [] }),
      'expireTs as an object': entry({ expireTs: {} }),
      'idleTs as an array': entry({ idleTs: [1798761600] }),
      'duration as an object': entry({ duration: {} }),
      'cronTime as a number': entry({ cronTime: 5 }),
    };

    for (const name of Object.keys(accepted)) {
      it(`accepts ${name} and leaves the entry as it is`, function () {
        const before = plain(accepted[name]);
        expect(PortForward.validateFields(accepted[name])).to.be.null;
        expect(plain(accepted[name])).to.deep.equal(before);
      });
    }

    for (const name of Object.keys(rejected)) {
      it(`returns an error for ${name}`, function () {
        expect(PortForward.validateFields(rejected[name])).to.be.a('string');
      });
    }

    it('names the field in the error', function () {
      for (const key of ['dport', 'toPort', 'protocol', 'extIP', 'toMac', 'toGuid', 'wanUUID', 'applyToAll'])
        expect(PortForward.validateFields(entry({ [key]: [] }))).to.match(new RegExp(`^${key} `));
    });
  });

  describe('isRemoval', function () {
    before(() => setupMocks());
    after(() => restoreMocks());

    it('is true only for an object whose state is false, 0 or empty text', function () {
      for (const state of [false, 0, '0', ''])
        expect(PortForward.isRemoval(entry({ state }))).to.be.true;
      for (const state of [true, undefined, null, [], {}, incomparable()])
        expect(PortForward.isRemoval(entry({ state }))).to.be.false;
      for (const request of [null, [], 'text', false])
        expect(PortForward.isRemoval(request)).to.be.false;
    });
  });

  describe('saved entries', function () {
    before(() => setupMocks());
    after(() => restoreMocks());

    async function load(maps) {
      store[CONFIG_KEY] = JSON.stringify({ maps });
      const pf = newPortForward([]);
      warnings = 0;
      await pf.loadConfig();
      return pf;
    }
    async function refresh(pf) {
      await pf.refreshConfig();
      await pf.applySchedules();
    }

    it('installs the entries around invalid ones, which stay as saved, create nothing and are logged once', async function () {
      const invalid = [
        entry({ dport: BAD_PORT, wanUUID: UUID, state: true }),
        entry({ wanUUID: 'wan-b' }),
        entry({ wanUUID: 'VC:a b' }),
        entry({ toMac: undefined, toIP: 'example.com' }),
        entry({ expireTs: incomparable() }),
      ];
      const pf = await load([entry({ dport: 8081 })].concat(invalid, entry({ dport: 8082 })));
      // an entry that is not installed holds no state
      delete invalid[0].state;
      for (let i = 0; i < 3; i++)
        await refresh(pf);
      expect(savedMaps().slice(1, -1)).to.deep.equal(plain(invalid));
      expect(forwards().map(f => f[0])).to.have.members(['8081', '8082']);
      expect(createdEnvs).to.have.length(0);
      expect(warnings).to.equal(invalid.length);
      expect(pf._getNextScheduleTs()).to.be.null;
    });

    it('installs an entry for each valid form of wanUUID', async function () {
      const pf = await load([entry({ dport: 8081, wanUUID: UUID }), entry({ dport: 8082, wanUUID: 'VC:test1' })]);
      await refresh(pf);
      expect(createdEnvs).to.deep.equal([UUID, 'test1']);
      expect(forwards()).to.have.length(2);
    });

    it('is not applied when its toIP is not an address', async function () {
      const pf = newPortForward([]);
      expect(await pf._shouldBeApplied(entry())).to.be.true;
      expect(await pf._shouldBeApplied(entry({ toIP: 'null' }))).to.be.false;
      expect(await pf._shouldBeApplied(entry({ dport: BAD_PORT }))).to.be.false;
    });

    it('shares the rules between entries that spell the same port differently, and saves each as it was', async function () {
      const maps = [entry({ dport: '80', toPort: '80' }), entry({ dport: '+80', toPort: '+80' }), entry({ dport: '80:80', toPort: '80-80' })];
      const pf = await load(maps);
      await refresh(pf);
      expect(forwards()).to.deep.equal([['80', '192.168.1.10:80']]);
      expect(hairpins()).to.have.length(1);
      expect(savedMaps().map(m => m.dport)).to.deep.equal(['80', '+80', '80:80']);
      pf.config.maps.pop();
      await refresh(pf);
      expect(forwards()).to.have.length(1);
    });

    it('finds an entry behind one whose field cannot be compared, and a wildcard still removes that one', async function () {
      const pf = newPortForward([entry({ dport: 8086, wanUUID: incomparable() }), entry({ dport: 8087, wanUUID: '' })]);
      expect(pf.find(entry({ dport: 8087, wanUUID: '' }))).to.equal(1);
      pf.removePort({ applyToAll: '*', wanUUID: '*', extIP: '*', dport: 8086, toMac: MAC, _type: '*', state: false });
      expect(pf.config.maps.map(m => m.dport)).to.deep.equal([8087]);
    });
  });

  describe('requests', function () {
    const send = obj => requestCallback('FeaturePolicy', 'Extension:PortForwarding', undefined, obj);
    let pf;

    // the instance keeps its ready flag and request queue, so each case loads the module again
    beforeEach(() => {
      setupMocks(true);
      pf = newPortForward([]);
      pf.applyRequestJob.intervalMillis = 0;
      pf.ready = true;
    });
    afterEach(() => { clearTimeout(pf.scheduleCheckTimer); restoreMocks(); });

    it('saves nothing for an invalid request, and applies the request after it', async function () {
      for (const request of [entry({ dport: BAD_PORT }), entry({ wanUUID: 'wan-b' }), entry({ wanUUID: 'VC:a b' }), [entry()], 'text'])
        await send(request);
      expect(pf.config.maps).to.have.length(0);
      expect(store).to.not.have.property(CONFIG_KEY);
      expect(createdEnvs).to.have.length(0);
      expect(appliedRules).to.have.length(0);

      await send(entry({ dport: 8084 }));
      expect(savedMaps().map(m => m.dport)).to.deep.equal([8084]);
      expect(forwards()).to.have.length(1);
    });

    it('installs a request for each valid form of wanUUID', async function () {
      await send(entry({ dport: 8081, wanUUID: UUID }));
      await send(entry({ dport: 8082, wanUUID: 'VC:test1' }));
      expect(new Set(createdEnvs)).to.deep.equal(new Set([UUID, 'test1']));
      expect(forwards()).to.have.length(2);
    });

    it('takes an empty toGuid and a toIP that is not an address next to toMac', async function () {
      await send(entry({ toGuid: '', toIP: 'null' }));
      expect(savedMaps()[0].toIP).to.equal('192.168.1.10');
      expect(forwards()).to.deep.equal([['8080', '192.168.1.10:80']]);
    });

    it('removes an invalid saved entry when it is sent back as a removal, whatever its schedule holds', async function () {
      for (const state of [false, 0]) {
        const invalid = plain(entry({ dport: BAD_PORT, cronTime: 'nonsense', duration: 60 }));
        pf.config.maps = [invalid, entry({ dport: 8085 })];
        await send(Object.assign({}, invalid, { state }));
        expect(savedMaps().map(m => m.dport)).to.deep.equal([8085]);
      }
    });

    it('puts a request in the place of an invalid saved entry it matches', async function () {
      pf.config.maps = [plain(entry({ dport: '080' }))];
      await send(entry({ dport: 80 }));
      expect(savedMaps().map(m => m.dport)).to.deep.equal([80]);
      expect(forwards()).to.deep.equal([['80', '192.168.1.10:80']]);
    });
  });
});
