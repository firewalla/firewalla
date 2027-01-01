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

const expect = require('chai').expect;
const proxyquire = require('proxyquire').noCallThru();
const config = require('../net2/config.json').sensors.EventNotificationSensor;

const MIN = 60 * 1000;
const HOUR = 60 * MIN;
const WAN = 'uuid-wan1';
const AP = '20:6D:31:00:00:01';
const SWITCH = '20:6D:31:00:00:02';

describe('EventNotificationSensor', () => {
  let now, sensor, policy, redis, states, log, pushes, wanStatus, apiSubscribers, primary;

  const rclient = {
    getAsync: async (key) => key in redis ? redis[key] : null,
    setAsync: async (key, value) => { redis[key] = String(value); },
  };
  const eventApi = {
    listStateEvents: async (types) => Object.keys(states).filter(k => types.includes(states[k].state_type))
      .reduce((acc, k) => Object.assign(acc, { [k]: states[k] }), {}),
    getLatestEventsByType: async (type, offset, limit) => {
      expect(limit).to.equal(0);
      return log.filter(e => e.action_type === type && e.ts >= now - offset).sort((a, b) => b.ts - a.ts);
    },
    listEvents: async (min, max, offset, count, reverse, parse, filters) =>
      log.filter(e => e.ts >= min && e.ts <= max && e.state_type === filters[0].sub_type),
  };
  const Sensor = proxyquire('../sensor/EventNotificationSensor.js', {
    '../net2/logger.js': () => ({ verbose: () => {}, info: () => {}, error: () => {} }),
    './Sensor.js': { Sensor: class { constructor(c) { this.config = c; } } },
    '../util/redis_manager.js': {
      getRedisClient: () => rclient,
      getPublishClient: () => ({ pubsubAsync: async (cmd, channel) => [channel, apiSubscribers] })
    },
    './SensorEventManager.js': { getInstance: () => ({ sendEventToFireApi: (event) => pushes.push(event) }) },
    '../net2/SysManager.js': {
      getPrimaryWanInterface: () => primary,
      getInterfaceViaUUID: (uuid) => uuid === WAN ? { name: 'eth0', uuid } : null
    },
    '../net2/FireRouter.js': { getWanConnectivity: async () => wanStatus },
    '../event/EventApi.js': eventApi,
    '../net2/HostManager.js': class { async loadPolicyAsync() { return policy; } },
  });

  // as after a FireMain restart
  const restart = () => {
    sensor = new Sensor(config);
    sensor.startedAt = now;
  };

  // a state reported now, a changed value is also logged as EventRequestHandler does
  const report = (type, key, value, labels = {}, ts = now) => {
    const id = `${type}:${key}`;
    const saved = states[id];
    const changed = saved && saved.state_value !== value;
    const state = { event_type: 'state', state_type: type, state_key: key, state_value: value, ts, labels };
    state.ts0 = saved && !changed ? saved.ts0 : ts;
    if (saved) state.prev_state_value = changed ? saved.state_value : saved.prev_state_value;
    states[id] = state;
    if (changed || !saved && value === 1)
      log.push(Object.assign({}, state, { id: `id${log.length}` }));
  };

  // a sample of a network monitor
  const sample = (bad, target = '192.0.2.1', type = 'ping_lossrate') => {
    const [monitor, metric] = type.split('_');
    const key = `metric:monitor:bad_since:${monitor}:${target}:${WAN}:${metric.toLowerCase()}`;
    if (!bad) {
      delete redis[key];
      return;
    }
    if (!redis[key]) redis[key] = String(now);
    log.push({ event_type: 'action', action_type: type, action_value: 1, ts: now, id: `id${log.length}`,
      labels: { target, wan_intf_uuid: WAN, wan_intf_name: 'ISP', bad_since: Number(redis[key]) } });
  };

  const dns = (value, server = '192.0.2.53') => report('dns', server, value, { wan_intf_uuid: WAN, wan_intf_name: 'ISP' });

  // one tick a minute, step(minute) prepares what redis holds at that tick
  const run = async (minutes, step = () => {}) => {
    for (let i = 0; i < minutes; i++) {
      step(i);
      await sensor.check(now);
      now += MIN;
    }
  };

  const on = (...types) => types.forEach(type => { policy.eventNotify[type] = true; });
  const lastPushKeys = () => Object.keys(redis).filter(k => k.startsWith('event:notif:'));

  beforeEach(() => {
    now = 1800000000000;
    policy = { notify: { state: true }, eventNotify: {}, app: {} };
    redis = {};
    states = {};
    log = [];
    pushes = [];
    wanStatus = { connected: true, wans: { eth0: { wanConnState: { ready: true } } } };
    apiSubscribers = 1;
    primary = { uuid: WAN };
    restart();
  });

  it('ships the approved times, with every cooldown below the TTL of the last push', () => {
    const times = Object.keys(config).map(type => [type, config[type].lastingSecs, config[type].cooldown]);
    expect(times).to.have.deep.members([
      ['wan_high_latency', 600, 14400],
      ['wan_packet_loss', 600, 3600],
      ['wan_dns_failure', 180, 3600],
      ['dns_service_failure', 30, 3600],
      ['ap_switch_offline', 0, 3600],
      ['port_speed_drop', 600, 14400],
      ['network_loop', 0, 3600],
    ]);
  });

  it('sends nothing unless both the type and notifications are on', async () => {
    report('ap_connect_state', AP, 1);
    await run(2);
    on('network_loop');
    await run(2);
    on('ap_switch_offline');
    policy.notify.state = false;
    await run(2);
    expect(pushes).to.be.empty;
    expect(lastPushKeys()).to.be.empty;

    policy.notify.state = true;
    await run(2);
    expect(pushes).to.have.length(1);
  });

  it('sends a payload that names nothing and points at the event', async () => {
    on('ap_switch_offline');
    report('switch_connect_state', SWITCH, 1, { switch_name: 'Office' });
    log.unshift(Object.assign({}, log[0], { state_key: AP, id: 'other' })); // another device, same ts
    await run(1);
    expect(pushes).to.deep.equal([{
      type: 'FW_NOTIFICATION',
      titleKey: 'NOTIF_EVENT_TITLE',
      bodyKey: 'NOTIF_EVENT_BODY',
      titleLocalKey: 'NEW_EVENT_TITLE_ap_switch_offline',
      bodyLocalKey: 'NEW_EVENT_BODY_ap_switch_offline',
      category: 'com.firewalla.category.network_event',
      payload: { ts: log[1].ts, event_type: 'state', sub_type: 'switch_connect_state', event_id: 'id0' }
    }]);
  });

  describe('push rule', () => {
    beforeEach(() => on('ap_switch_offline'));
    const offline = (value) => report('ap_connect_state', AP, value);

    it('sends a lasting problem once, also past the cooldown, a restart and the TTL', async () => {
      offline(1);
      await run(30);
      restart();
      await run(24 * 60);
      expect(pushes).to.have.length(1);
      redis = {}; // the key expired
      await run(10);
      expect(pushes).to.have.length(1);
    });

    it('sends a problem that returned within the cooldown once that is over', async () => {
      offline(1);
      await run(5);
      offline(0);
      await run(5);
      offline(1);
      await run(50);
      expect(pushes).to.have.length(1);
      await run(1);
      expect(pushes).to.have.length(2);
      await run(120);
      expect(pushes).to.have.length(2);
    });

    it('sends nothing for returns that recover within the cooldown', async () => {
      await run(59, i => offline(i % 10 < 5 ? 1 : 0));
      offline(0);
      await run(60);
      expect(pushes).to.have.length(1);
    });

    it('holds a push back without recording it until the WAN and FireApi are up', async () => {
      offline(1);
      wanStatus = { connected: false };
      await run(3);
      wanStatus = { connected: true };
      // the first check after the WAN came back asks for a random delay
      expect(await sensor.check(now)).to.be.true;
      apiSubscribers = 0;
      await run(3);
      expect(pushes).to.be.empty;
      expect(lastPushKeys()).to.be.empty;
      apiSubscribers = 1;
      await run(3);
      expect(pushes).to.have.length(1);
    });

    it('checks again 60 to 90 s after the WAN came back', async () => {
      const { setTimeout, Math: { random } } = global;
      const timers = [];
      global.setTimeout = (fn, delay) => timers.push({ fn, delay });
      try {
        sensor.check = async () => true;
        for (const value of [0, 1]) {
          Math.random = () => value;
          sensor.schedule(0);
          await timers[timers.length - 1].fn();
        }
        sensor.check = async () => false;
        await timers[timers.length - 1].fn();
      } finally {
        global.setTimeout = setTimeout;
        Math.random = random;
      }
      expect(timers.map(t => t.delay)).to.deep.equal([0, MIN, 0, 1.5 * MIN, MIN]);
    });

    it('sends nothing without an event to open', async () => {
      offline(1);
      log = [];
      await run(3);
      expect(pushes).to.be.empty;
      expect(lastPushKeys()).to.be.empty;
    });
  });

  describe('WAN latency and loss', () => {
    beforeEach(() => on('wan_packet_loss', 'wan_high_latency'));

    it('sends after the third bad sample in a row, also when it comes a little early', async () => {
      sample(true);
      await run(5);
      now -= 5000;
      sample(true);
      await run(5);
      expect(pushes).to.be.empty;
      now -= 5000;
      sample(true);
      await run(60, i => i % 5 || sample(true));
      expect(pushes).to.have.length(1);
      expect(pushes[0].titleLocalKey).to.equal('NEW_EVENT_TITLE_wan_packet_loss');
      expect(pushes[0].payload).to.include({ event_type: 'action', sub_type: 'ping_lossrate' });
    });

    it('sends nothing for a run that is over or for tests from the app', async () => {
      await run(11, i => i % 5 || sample(true));
      pushes.length = 0;
      redis = {}; // the run ended before it was looked at
      await run(5);
      log.forEach(e => delete e.labels.bad_since);
      await run(5);
      expect(pushes).to.be.empty;
    });

    it('sends one push for a WAN with several targets', async () => {
      // the second target starts to fail after the push and outlives the cooldown
      await run(100, i => {
        if (i % 5) return;
        sample(true);
        if (i >= 20) sample(true, '192.0.2.2');
      });
      expect(pushes).to.have.length(1);
    });

    it('honors the mute of the WAN, and primaryWan for a primary WAN without its own', async () => {
      const lossy = () => run(11, i => i % 5 || sample(true));
      policy.app.eventMute = { wan: { [WAN]: { loss: true } } };
      await lossy();
      policy.app.eventMute = { primaryWan: { loss: true } };
      await run(1);
      expect(pushes).to.be.empty;
      expect(lastPushKeys()).to.be.empty;

      policy.app.eventMute = { wan: { [WAN]: { latency: true } }, primaryWan: { loss: true } };
      await run(1);
      expect(pushes).to.have.length(1);
    });

    it('does not apply primaryWan to another WAN', async () => {
      primary = { uuid: 'uuid-wan2' };
      policy.app.eventMute = { primaryWan: { latency: true } };
      await run(11, i => i % 5 || sample(true, '192.0.2.1', 'dns_RTT'));
      expect(pushes).to.have.length(1);
      expect(pushes[0].payload.sub_type).to.equal('dns_RTT');
    });
  });

  describe('WAN DNS failure', () => {
    beforeEach(() => {
      on('wan_dns_failure');
      dns(0);
      dns(0, '192.0.2.54');
    });

    it('sends once a single nameserver has failed for 180 s', async () => {
      await run(3, () => dns(1));
      expect(pushes).to.be.empty;
      await run(120, () => { dns(1); dns(0, '192.0.2.54'); });
      expect(pushes).to.have.length(1);
      expect(pushes[0].payload.sub_type).to.equal('dns');
    });

    it('ignores the mutes of the WAN', async () => {
      policy.app.eventMute = { wan: { [WAN]: { latency: true, loss: true } } };
      await run(5, () => dns(1));
      expect(pushes).to.have.length(1);
    });

    it('sends nothing while this WAN is down, even if another one is up', async () => {
      wanStatus.wans = { eth0: { wanConnState: { ready: false } }, eth1: { wanConnState: { ready: true } } };
      await run(10, () => dns(1));
      expect(pushes).to.be.empty;
      expect(lastPushKeys()).to.be.empty;
      wanStatus.wans.eth0.wanConnState.ready = true;
      await run(1, () => dns(1));
      expect(pushes).to.have.length(1);
    });

    it('does not count time without reports or before a restart', async () => {
      dns(1);
      await run(10); // reports paused, e.g. the WAN is down
      await run(2, () => dns(1));
      expect(pushes).to.be.empty;
      restart();
      await run(3, () => dns(1));
      expect(pushes).to.be.empty;
      await run(1, () => dns(1));
      expect(pushes).to.have.length(1);
    });
  });

  describe('DNS service failure', () => {
    beforeEach(() => on('dns_service_failure'));

    it('sends nothing for a service that recovers on the next check', async () => {
      report('dns_service', 'doh', 0);
      await run(2, i => report('dns_service', 'doh', i ? 0 : 1));
      expect(pushes).to.be.empty;
      await run(1, () => report('dns_service', 'doh', 1));
      expect(pushes).to.be.empty;
      await run(1, () => report('dns_service', 'doh', 1));
      expect(pushes).to.have.length(1);
    });

    it('sends for a failed service, not for a disabled or unreported one', async () => {
      report('dns_service', 'doh', 0);
      report('dns_service', 'unbound', 0);
      await run(3, () => report('dns_service', 'unbound', 2));
      expect(pushes).to.be.empty;
      report('dns_service', 'doh', 1);
      now += 4 * MIN;
      await run(1);
      expect(pushes).to.be.empty;
      report('dns_service', 'doh', 1);
      await run(3);
      expect(pushes).to.have.length(1);
      expect(lastPushKeys()).to.deep.equal(['event:notif:dns_service_failure:doh']);
    });
  });

  describe('port speed drop', () => {
    const PORT = `${AP}_eth0`;
    const apSpeed = (from, to) => report('ap_ethernet_speed_change', PORT, to, { last_speed: from, current_speed: to });

    beforeEach(() => {
      on('port_speed_drop');
      report('ap_ethernet_speed_change', PORT, 1000, { last_speed: 0 });
      report('nic_speed', 'eth1', 1000, { ok_value: 2500 });
      now += MIN;
    });

    it('sends after 600 s at a lower speed, for AP and box ports', async () => {
      apSpeed(1000, 100);
      await run(10, () => report('nic_speed', 'eth1', 100));
      expect(pushes).to.be.empty;
      await run(300, () => report('nic_speed', 'eth1', 100));
      expect(pushes.map(p => p.payload.sub_type)).to.have.members(['ap_ethernet_speed_change', 'nic_speed']);
    });

    it('sends nothing for a rise, a short drop or an unplugged cable', async () => {
      await run(20, i => {
        report('nic_speed', 'eth1', i < 5 ? 100 : 2500);
        if (i === 0) apSpeed(1000, 100);
        if (i === 5) report('ap_ethernet_state', PORT, 1);
      });
      expect(pushes).to.be.empty;
    });

    it('sends nothing for an AP port that came back up faster than its last speed event', async () => {
      apSpeed(1000, 10);
      await run(2);
      report('ap_ethernet_state', PORT, 0, { current_speed: 1000 });
      await run(20);
      expect(pushes).to.be.empty;
    });

    it('honors the speed mute of the port', async () => {
      policy.app.eventMute = { port: { box: { eth1: { speed: true } }, ap: { [AP.toLowerCase()]: { eth0: { speed: true } } } } };
      apSpeed(1000, 100);
      await run(20, () => report('nic_speed', 'eth1', 100));
      expect(pushes).to.be.empty;
      policy.app.eventMute.port.ap[AP.toLowerCase()].eth0 = { link: true };
      await run(1);
      expect(pushes).to.have.length(1);
    });
  });

  describe('network loop', () => {
    const PORT = `${SWITCH}_3`;
    beforeEach(() => on('network_loop'));

    it('sends for a port that got blocked, whatever its mutes', async () => {
      policy.app.eventMute = { port: { switch: { [SWITCH.toLowerCase()]: { 3: { link: true, speed: true } } } } };
      report('switch_port_stp_state', PORT, 0);
      now += MIN;
      report('switch_port_stp_state', PORT, 2);
      await run(120);
      expect(pushes).to.have.length(1);
      expect(pushes[0].payload.sub_type).to.equal('switch_port_stp_state');
    });

    it('sends nothing for a port first seen blocked or without a link', async () => {
      report('bridge_port_stp_state', 'eth1', 2);
      report('switch_port_stp_state', PORT, 0);
      now += MIN;
      report('switch_port_stp_state', PORT, 2);
      report('switch_port_state', PORT, 1);
      await run(3);
      expect(pushes).to.be.empty;
    });
  });
});
