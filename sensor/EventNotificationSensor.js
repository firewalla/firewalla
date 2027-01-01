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

const log = require('../net2/logger.js')(__filename);
const Sensor = require('./Sensor.js').Sensor;
const _ = require('lodash');
const rclient = require('../util/redis_manager.js').getRedisClient();
const pclient = require('../util/redis_manager.js').getPublishClient();
const sem = require('./SensorEventManager.js').getInstance();
const sysManager = require('../net2/SysManager.js');
const fireRouter = require('../net2/FireRouter.js');
const Constants = require('../net2/Constants.js');
const eventApi = require('../event/EventApi.js');
const HostManager = require('../net2/HostManager.js');
const hostManager = new HostManager();

const TICK = 60 * 1000;
// TTL of the last push time, in seconds. Older problems are not pushed, so an expired key can't repeat a push
const NOTIF_EXPIRE = 86400;
// these states are reported again at least every minute, an older report says nothing about now
const REPEATED_STATES = ['dns', Constants.STATE_EVENT_DNS_SERVICE, Constants.STATE_EVENT_NIC_SPEED];
const FRESH = 180 * 1000;
// long enough to hold the last event of every run of bad samples still going on
const RUN_LOOKBACK = 3600 * 1000;
// a sample can take up to about 50s, so 3 bad samples 300s apart may span less than 600s
const SAMPLE_TOLERANCE = 60 * 1000;

const MONITOR_TYPES = ['ping', 'dns', 'http'];
const MONITOR_METRICS = {
  wan_high_latency: 'RTT',
  wan_packet_loss: 'lossrate'
};

// link state with the same state_key, i.e. of the same port
const LINK_STATES = {
  nic_speed: 'ethernet_state',
  ap_ethernet_speed_change: 'ap_ethernet_state',
  switch_port_speed_change: 'switch_port_state',
  bridge_port_stp_state: 'ethernet_state',
  ap_port_stp_state: 'ap_ethernet_state',
  switch_port_stp_state: 'switch_port_state'
};

const isLinkDown = link => _.get(link, 'state_value') === 1;
const portOf = state => `${state.state_type}:${state.state_key}`;

function isSpeedDrop(state, link) {
  const before = state.state_type === Constants.STATE_EVENT_NIC_SPEED ? state.prev_state_value : _.get(state, 'labels.last_speed');
  if (!(before > state.state_value) || isLinkDown(link)) return false;
  // an AP sends no speed event when the previous speed was 10, only a link up with the new speed
  return !(link && link.ts > state.ts && _.get(link, 'labels.current_speed') > state.state_value);
}

// a blocked port stays blocked after its cable is pulled. The first state of a port is never
// logged as an event, so there would be nothing to open
const isLoop = (state, link) => state.state_value === 2 && !_.isNil(state.prev_state_value) && !isLinkDown(link);

// isBad: whether a saved state is the problem. object: what the problem is about, pushed once for each
const STATE_RULES = {
  wan_dns_failure: {
    states: ['dns'],
    isBad: state => state.state_value === 1,
    object: state => _.get(state, 'labels.wan_intf_uuid')
  },
  dns_service_failure: {
    states: [Constants.STATE_EVENT_DNS_SERVICE],
    isBad: state => state.state_value === 1,
    object: state => state.state_key
  },
  ap_switch_offline: {
    states: ['ap_connect_state', 'switch_connect_state'],
    isBad: state => state.state_value !== 0,
    object: state => state.state_key
  },
  port_speed_drop: {
    states: [Constants.STATE_EVENT_NIC_SPEED, 'ap_ethernet_speed_change', 'switch_port_speed_change'],
    isBad: isSpeedDrop,
    object: portOf
  },
  network_loop: {
    states: ['bridge_port_stp_state', 'ap_port_stp_state', 'switch_port_stp_state'],
    isBad: isLoop,
    object: portOf
  }
};

const TYPES = Object.keys(MONITOR_METRICS).concat(Object.keys(STATE_RULES));

/*
 * Pushes a notification for network problems, each type turned on in policy eventNotify.
 *
 * Looks at the current state every minute instead of reacting to single events, so a problem that
 * is held back by the cooldown is still pushed once that is over. event:notif:<type>:<object> keeps
 * the time of the last push: a problem that started before it was already pushed.
 */
class EventNotificationSensor extends Sensor {
  constructor(config) {
    super(config);
    this.startedAt = Date.now();
    // state -> when its reports were last seen paused
    this.pausedAt = {};
    this.wanDown = false;
  }

  run() {
    this.schedule(Math.random() * TICK);
  }

  schedule(delay) {
    setTimeout(async () => {
      const wanBack = await this.check().catch((err) => {
        log.error('Failed to check network problems', err.message);
      });
      // many boxes may get their WAN back together. At least a minute, so that
      // FireApi can log in to the cloud and the DNS service check, which runs every minute, can recover
      this.schedule(wanBack ? TICK * (1 + Math.random() / 2) : TICK);
    }, delay);
  }

  // resolves to true if pushes were held back because the WAN has just come back
  async check(now = Date.now()) {
    const policy = await hostManager.loadPolicyAsync();
    if (!_.get(policy, 'notify.state')) return false;
    const types = TYPES.filter(type => _.get(policy, ['eventNotify', type]));
    if (!types.length) return false;

    const states = await this.loadStates(types, now);
    let wanStatus = null;
    for (const type of types) {
      const items = type in MONITOR_METRICS ? await this.monitorItems(MONITOR_METRICS[type]) : this.stateItems(STATE_RULES[type], states, now);
      for (const { object, start, event } of this.problems(items, this.config[type].lastingSecs * 1000, now)) {
        const key = `event:notif:${type}:${object}`;
        const lastPush = Number(await rclient.getAsync(key));
        if (start <= lastPush || now - lastPush < this.config[type].cooldown * 1000)
          continue;
        if (this.isMuted(type, object, event, _.get(policy, 'app.eventMute'))) {
          log.verbose(`${type} is muted`);
          continue;
        }
        const logged = await this.loggedEvent(event);
        if (!logged) {
          log.verbose(`no event found for ${type}`);
          continue;
        }

        wanStatus = wanStatus || await fireRouter.getWanConnectivity(false);
        if (!_.get(wanStatus, 'connected')) {
          this.wanDown = true;
          return false;
        }
        if (this.wanDown) {
          this.wanDown = false;
          return true;
        }
        // with all nameservers of a WAN failing, the WAN itself is down and has its own alarm
        if (type === 'wan_dns_failure' && !this.isWanReady(wanStatus, object))
          continue;
        if (!await this.isFireApiReady()) {
          log.verbose('FireApi is not ready, try again later');
          return false;
        }

        // recorded first, so a failure can't push the same problem every minute
        await rclient.setAsync(key, now, 'EX', NOTIF_EXPIRE);
        this.push(type, logged);
      }
    }
    return false;
  }

  async loadStates(types, now) {
    const stateTypes = _.flatMap(types, type => _.get(STATE_RULES, [type, 'states'], []));
    if (!stateTypes.length) return {};
    const states = await eventApi.listStateEvents(_.union(stateTypes, _.compact(stateTypes.map(t => LINK_STATES[t]))));
    for (const key of Object.keys(states)) {
      if (this.isPaused(states[key], now))
        this.pausedAt[key] = now;
    }
    return states;
  }

  isPaused(state, now) {
    return REPEATED_STATES.includes(state.state_type) && now - state.ts > FRESH;
  }

  // items: { object, start, duration, event }, start and duration in ms

  stateItems(rule, states, now) {
    return Object.keys(states)
      .filter(key => rule.states.includes(states[key].state_type) && !this.isPaused(states[key], now))
      .filter(key => rule.isBad(states[key], states[`${LINK_STATES[states[key].state_type]}:${states[key].state_key}`]))
      .map(key => {
        const state = states[key];
        // counts from report to report: time without them doesn't count, and is unknown before this process started
        const duration = REPEATED_STATES.includes(state.state_type) ?
          state.ts - Math.max(state.ts0, this.pausedAt[key] || 0, this.startedAt) : now - state.ts0;
        return { object: rule.object(state), start: state.ts0, duration, event: state };
      });
  }

  // the runs of bad samples still going on
  async monitorItems(metric) {
    const runs = {};
    for (const monitorType of MONITOR_TYPES) {
      // newest first
      for (const event of await eventApi.getLatestEventsByType(`${monitorType}_${metric}`, RUN_LOOKBACK, 0)) {
        const { target, wan_intf_uuid, bad_since } = event.labels || {};
        const key = `${Constants.REDIS_KEY_MONITOR_BAD_SINCE}:${monitorType}:${target}:${wan_intf_uuid}:${metric.toLowerCase()}`;
        if (bad_since && wan_intf_uuid && !runs[key])
          runs[key] = { object: wan_intf_uuid, start: bad_since, duration: event.ts - bad_since + SAMPLE_TOLERANCE, event };
      }
    }
    const items = [];
    for (const key of Object.keys(runs)) {
      // the key is gone once the run is over
      if (Number(await rclient.getAsync(key)) === runs[key].start)
        items.push(runs[key]);
    }
    return items;
  }

  // One problem per object that has an item lasting long enough. A WAN may have several, e.g. one per
  // nameserver: the problem starts with the earliest of them, so a later one is not a new problem.
  // Items too old to be pushed are left out first, or a target that never answers would hide all others
  problems(items, lasting, now) {
    const recent = items.filter(item => item.object && now - item.start < NOTIF_EXPIRE * 1000);
    return _.values(_.groupBy(recent, 'object')).map(group => ({
      object: group[0].object,
      start: _.min(group.map(item => item.start)),
      event: _.get(_.minBy(group.filter(item => item.duration >= lasting), 'start'), 'event')
    })).filter(problem => problem.event);
  }

  // the per port and per WAN switches of the app, only true mutes. A loop and a WAN DNS failure ignore them
  isMuted(type, object, event, mute) {
    if (type in MONITOR_METRICS) {
      const primary = sysManager.getPrimaryWanInterface();
      const wan = _.get(mute, ['wan', object]) || (_.get(primary, 'uuid') === object && _.get(mute, 'primaryWan'));
      return _.get(wan, type === 'wan_high_latency' ? 'latency' : 'loss') === true;
    }
    if (type === 'port_speed_drop') {
      const { state_type, state_key } = event;
      if (state_type === Constants.STATE_EVENT_NIC_SPEED)
        return _.get(mute, ['port', 'box', state_key, 'speed']) === true;
      const i = state_key.indexOf('_'); // <mac>_<port>
      const device = state_type.startsWith('ap_') ? 'ap' : 'switch';
      return _.get(mute, ['port', device, state_key.slice(0, i).toLowerCase(), state_key.slice(i + 1), 'speed']) === true;
    }
    return false;
  }

  // the entry in event:log the push opens
  async loggedEvent(event) {
    if (event.event_type === 'action') return event;
    const { state_type, state_key, ts0 } = event;
    const events = await eventApi.listEvents(ts0, ts0, 0, -1, false, true, [{ event_type: 'state', sub_type: state_type }]);
    return events.find(e => e.state_key === state_key);
  }

  isWanReady(wanStatus, uuid) {
    const intf = sysManager.getInterfaceViaUUID(uuid);
    return !!intf && _.get(wanStatus, ['wans', intf.name, 'wanConnState', 'ready']) === true;
  }

  // netbot subscribes to this channel right after it registers for FW_NOTIFICATION, and redis drops
  // the subscription when FireApi exits
  async isFireApiReady() {
    const [, count] = await pclient.pubsubAsync('numsub', 'APP:NOTIFY');
    return Number(count) > 0;
  }

  push(type, event) {
    log.info(`Sending notification of ${type}`);
    // nothing that names a device, WAN or domain, it goes to the cloud in cleartext
    sem.sendEventToFireApi({
      type: 'FW_NOTIFICATION',
      titleKey: 'NOTIF_EVENT_TITLE',
      bodyKey: 'NOTIF_EVENT_BODY',
      titleLocalKey: `NEW_EVENT_TITLE_${type}`,
      bodyLocalKey: `NEW_EVENT_BODY_${type}`,
      category: Constants.NOTIF_CATEGORY_NETWORK_EVENT,
      payload: {
        ts: event.ts,
        event_type: event.event_type,
        sub_type: event.state_type || event.action_type,
        event_id: event.id // missing in events logged by older versions
      }
    });
  }
}

module.exports = EventNotificationSensor;
