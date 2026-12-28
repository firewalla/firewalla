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
const expect = chai.expect;
const proxyquire = require('proxyquire').noCallThru();

const redis = {};
const ttls = {};
const rclient = {
  hmgetAsync: async () => ['10', '1'], // mean and mdev checkRTT compares with
  setAsync: async (key, value, nx) => { if (nx !== 'NX' || !(key in redis)) redis[key] = String(value); },
  expireAsync: async (key, ttl) => { ttls[key] = ttl; },
  getAsync: async (key) => key in redis ? redis[key] : null,
  delAsync: async (key) => { delete redis[key]; },
  hsetAsync: async () => {},
};
const events = [];

const NetworkMonitorSensor = proxyquire('../sensor/NetworkMonitorSensor.js', {
  '../net2/logger.js': () => ({ debug: () => {}, info: () => {}, warn: () => {}, error: () => {} }),
  './Sensor.js': { Sensor: class { constructor(config) { this.config = config; } } },
  'child-process-promise': { exec: async () => ({ stdout: '' }) },
  '../net2/Firewalla.js': {},
  '../net2/config.js': {},
  './ExtensionManager.js': {},
  '../util/redis_manager.js': { getRedisClient: () => rclient },
  '../net2/SysManager.js': {},
  './SensorEventManager.js': { getInstance: () => ({ on: () => {}, emit: () => {} }) },
  '../net2/Message.js': {},
  '../event/EventRequestApi.js': { addActionEvent: async (type, value, labels) => { events.push({ type, labels }); } },
  '../alarm/Alarm.js': {},
  '../alarm/AlarmManager2.js': class {},
  // no network_monitor policy, so sampleOnce samples with the config it is given
  '../net2/HostManager.js': class { constructor() { this.policy = {}; } async loadPolicyAsync() {} },
});

describe('NetworkMonitorSensor.sampleOnce', () => {
  let sensor;
  let calls;

  beforeEach(() => {
    sensor = new NetworkMonitorSensor({});
    calls = [];
    sensor.samplePing = async (target, cfg, opts) => {
      calls.push(opts);
      return { status: 'OK', data: {} };
    };
  });

  it('does not carry intf or save_result into a later call that omits them', async () => {
    // what apiRun passes for a sampleOnce cmd with and then without intf/save_result
    await sensor.sampleOnce('ping', '1.1.1.1', {}, false, 'eth1');
    await sensor.sampleOnce('ping', '1.1.1.1', {}, undefined, undefined);

    expect(calls[0]).to.deep.equal({ manual: true, saveResult: false, intf: 'eth1' });
    expect(calls[1]).to.deep.equal({ manual: true, saveResult: true });
  });

  it('keeps the options of a call in flight when another call starts', async () => {
    let release;
    const gate = new Promise(resolve => release = resolve);
    sensor.samplePing = async (target, cfg, opts) => {
      calls.push(opts);
      if (calls.length === 1) await gate;
      return { status: 'OK', data: {} };
    };

    const first = sensor.sampleOnce('ping', '1.1.1.1', {}, false, 'eth1');
    while (calls.length < 1) await new Promise(resolve => setImmediate(resolve));
    await sensor.sampleOnce('ping', '1.1.1.1', {}, true, 'eth2');
    release();
    await first;

    expect(calls[0]).to.not.equal(calls[1]);
    expect(calls[0]).to.deep.equal({ manual: true, saveResult: false, intf: 'eth1' });
    expect(calls[1]).to.deep.equal({ manual: true, saveResult: true, intf: 'eth2' });
  });
});

describe('NetworkMonitorSensor bad sample runs', () => {
  const KEY = 'metric:monitor:bad_since:ping:192.0.2.1:wan1';
  const WAN = { uuid: 'wan1', name: 'ISP' };
  const cfg = { sampleInterval: 300, lossrateLimit: 0.5, tValue: 2, alarmDelayRTT: 600, alarmDelayLossrate: 60 };
  let sensor;

  const loss = (rate, manual = false) => sensor.checkLossrate('ping', '192.0.2.1', cfg, rate, WAN, { manual });
  const rtt = (mean, manual = false) => sensor.checkRTT('ping', '192.0.2.1', cfg, mean, WAN, { manual });

  beforeEach(() => {
    for (const key of Object.keys(redis)) delete redis[key];
    events.length = 0;
    sensor = new NetworkMonitorSensor({});
  });

  afterEach(() => Object.values(sensor.alerts).forEach(clearTimeout));

  it('labels every event of a run with the time of its first bad sample', async () => {
    await loss(1);
    const since = events[0].labels.bad_since;
    expect(since).to.be.closeTo(Date.now(), 1000);
    expect(ttls[`${KEY}:lossrate`]).to.equal(750);

    redis[`${KEY}:lossrate`] = String(since - 600000);
    await loss(1);
    expect(events[1].labels.bad_since).to.equal(since - 600000);
  });

  it('ends the run on a good sample, separately for latency and loss', async () => {
    await loss(1);
    await rtt(500);
    expect(events.map(e => e.type)).to.deep.equal(['ping_lossrate', 'ping_RTT']);
    expect(redis).to.have.all.keys(`${KEY}:lossrate`, `${KEY}:rtt`);

    await loss(0);
    expect(redis).to.have.all.keys(`${KEY}:rtt`);
    await rtt(10);
    expect(redis).to.deep.equal({});
  });

  it('ignores tests started from the app', async () => {
    await loss(1, true);
    expect(events[0].labels).to.not.have.property('bad_since');
    expect(redis).to.deep.equal({});

    await loss(1);
    await loss(0, true);
    expect(redis).to.have.all.keys(`${KEY}:lossrate`);
  });
});
