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
const sclient = require('../util/redis_manager.js').getSubscriptionClient();
const aiRuleManager = require('../alarm/AiRuleManager.js');
const aiActionManager = require('../alarm/AiActionManager.js');

// publish anything here to expire now instead of waiting for the next round
const EXPIRE_CHANNEL = 'ai:expire';
const DEFAULT_INTERVAL = 86400;

// Once a day, takes out the rules an LLM wrote that are too old or no longer used, and the records of its finished actions
class AiExpirySensor extends Sensor {

  async run() {
    const interval = this.config.interval || DEFAULT_INTERVAL;
    setInterval(() => {
      this.expire();
    }, interval * 1000);

    sclient.on('message', (channel) => {
      if (channel === EXPIRE_CHANNEL) {
        this.expire();
      }
    });
    sclient.subscribe(EXPIRE_CHANNEL);
  }

  async expire() {
    try {
      const removedRules = await aiRuleManager.expireRules();
      log.info(`Expired ${removedRules} LLM rules`);
    } catch (err) {
      log.error('Failed to expire LLM rules', err);
    }
    try {
      const removedActions = await aiActionManager.expireActions();
      log.info(`Expired ${removedActions} LLM actions`);
    } catch (err) {
      log.error('Failed to expire LLM actions', err);
    }
  }
}

module.exports = AiExpirySensor;
