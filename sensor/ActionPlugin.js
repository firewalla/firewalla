/*    Copyright 2021-2022 Firewalla Inc.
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
const _ = require('lodash');
const { difference, redactLog, redactPair } = require('../util/util.js');
const extensionManager = require('../sensor/ExtensionManager.js');
const Sensor = require('./Sensor.js').Sensor;
const key = "action:history";
const rclient = require('../util/redis_manager').getRedisClient();
const sem = require('./SensorEventManager.js').getInstance();


// action.autoTriggered
// appInfo.operator.id == 'bg_job'
function hiddenAction(record) {
  const { action, target, ts } = record;
  if (action && action.autoTriggered) return true;
  if (_.get(record, 'appInfo.operator.id') === 'bg_job') return true;
  return false;
}

function matchPlatform(record, platform) {
  const recordPlatform = record.appInfo && record.appInfo.platform;
  if (_.isString(platform)) {
    let pls = platform.split(',');
    return pls.includes(recordPlatform);
  }
  return false;
}

class ActionPlugin extends Sensor {
  constructor() {
    super()
  }
  async apiRun() {
    extensionManager.onGet("actionHistory", async (msg, data) => {
      return this.getActionHistory(data);
    });
    sem.on('RecordAction', async (event) => {
      try {
        const action = event.action;
        const target = event.target;
        const ts = Date.now() / 1000;
        await this.recordAction(Object.assign({ ts, target }, action));
      } catch (e) {
        log.warn('Record action error', e);
      }
    })
  }

  async getActionHistory(options = {}) {
    try {
      log.info("get action history options", options);
      let { ts, count, ets, target, item, mtype, items, platform, reverse } = options;
      if (!ets) ets = Date.now() / 1000;
      if (!count) count = 200;
      ts = ts ? `(${ts}` : '-inf';
      let results;
      if (reverse) {
        results = await rclient.zrevrangebyscoreAsync(key, ets, ts, "LIMIT", 0, count);
      } else {
        results = await rclient.zrangebyscoreAsync(key, ts, ets, "LIMIT", 0, count);
      }
      if (results === null || results.length === 0) {
        return {
          count: 0,
          actions: [],
          nextTs: null
        }
      }
      const actionObjects = results
        .map(str => {
          const obj = this.stringToJSON(str)
          if (!obj) return null;
          return obj;
        })
        .filter(x => !!x).filter(i => {
          if (hiddenAction(i)) return false; // skip local action
          if (item) if (!i.action || !i.action.item || i.action.item != item) return false;
          if (items) if (!i.action || !i.action.item || !items.includes(i.action.item)) return false;
          if (target) if (!i.target || i.target != target) return false;
          if (mtype) if (!i.mtype || i.mtype != mtype) return false;
          if (platform) return matchPlatform(i, platform);
          return true
        });

      const result = {
        count: actionObjects.length,
        actions: actionObjects,
        nextTs: actionObjects.length ? actionObjects[actionObjects.length - 1].ts : null
      }
      return result;
    } catch (e) {
      log.warn('Get action history error', e);
      return null;
    }
  }

  async recordAction(action) {
    const ts = action.ts;
    if (_.get(action, 'appInfo.operator.id') === 'bg_job') return; // skip bg_job action
    let newValue = _.get(action, 'action.value');
    if (_.get(action, 'action.item') === 'msp.data' && newValue && newValue.list != null) {
      newValue = newValue.list;
      _.set(action, 'action.value', newValue);
    }
    if (action.origin && newValue && !action.diff) {
      action.diff = difference(newValue, action.origin);
    }

    await rclient.zaddAsync(key, ts, JSON.stringify(this.redactRecord(action)))
  }

  // secrets masked only after the diff is taken, before and after together so a changed one still shows as changed
  redactRecord(action) {
    let { origin, diff } = action;
    let value = _.get(action, 'action.value');
    if (_.isPlainObject(diff)) { // a network config save: changed sections, before in origin and after in diff
      [origin, diff] = redactPair(origin, diff);
      value = redactLog(value);
    } else
      [origin, value] = redactPair(origin, value);
    const record = Object.assign({}, action, { origin, diff });
    if (action.action) record.action = Object.assign({}, action.action, { value });
    return record;
  }

  stringToJSON(string) {
    try {
      return JSON.parse(string);
    } catch (err) {
      log.debug('Failed to parse log', string)
      return null;
    }
  }
}


module.exports = ActionPlugin;