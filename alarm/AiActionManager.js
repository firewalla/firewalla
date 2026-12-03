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

const net = require('net');

const log = require('../net2/logger.js')(__filename);
const rclient = require('../util/redis_manager.js').getRedisClient();
const Policy = require('./Policy.js');
const PolicyManager2 = require('./PolicyManager2.js');
const pm2 = new PolicyManager2();

// every action an LLM took: id -> what was done, why, and the policy that does it
const ACTIONS_KEY = 'ai:actions';
const ACTION_ID_KEY = 'ai:action:id';

// the only actions an LLM may take, each restrictive and timed, with the most hours it may last
const ALLOWED_ACTIONS = {
  block_destination: 7 * 24,
  pause_device: 24,
};
const MAC_PATTERN = /^([0-9A-F]{2}:){5}[0-9A-F]{2}$/;
const DOMAIN_PATTERN = /^[a-z0-9.-]+\.[a-z]{2,}$/;

// Carries out what an LLM decided to do about a device, as a timed block policy, keeping a record that can take it back
class AiActionManager {

  // answer holds the actions and the verdict and issues they rest on; origin is { source, device }
  async applyActions(answer, origin) {
    const records = [];
    for (const action of answer.actions || []) {
      try {
        this.checkGrounds(action, answer);
        const record = await this.applyAction(action, origin);
        records.push(record);
      } catch (err) {
        log.warn(`Rejected an LLM action ${action.action}: ${err.message}`, action);
      }
    }
    return records;
  }

  // an action runs only on a suspicious device and backs a high issue; a block only toward that issue's destination
  checkGrounds(action, answer) {
    if (answer.verdict !== 'suspicious') {
      throw new Error('the device was not found suspicious');
    }
    const highDests = [];
    for (const issue of answer.issues || []) {
      if (issue.severity === 'high') {
        highDests.push(issue.dest);
      }
    }
    if (highDests.length === 0) {
      throw new Error('no high issue backs it');
    }
    if (action.action === 'block_destination' && !highDests.includes(action.dest)) {
      throw new Error(`no high issue is about ${action.dest}`);
    }
  }

  async applyAction(action, origin) {
    const maxHours = ALLOWED_ACTIONS[action.action];
    if (!maxHours) {
      throw new Error(`action ${action.action} is not allowed`);
    }
    if (!action.reason) {
      throw new Error('an action needs a reason');
    }
    // the device is the one the box asked about, never one the LLM names
    const mac = origin.device;
    if (!MAC_PATTERN.test(mac)) {
      throw new Error(`an action needs the device it came from, not ${mac}`);
    }
    const hours = Number(action.hours);
    if (Number.isNaN(hours) || hours <= 0 || hours > maxHours) {
      throw new Error(`${action.action} may last up to ${maxHours} hours, not ${action.hours}`);
    }

    const id = await rclient.incrAsync(ACTION_ID_KEY);
    const now = Date.now() / 1000;
    const expiresAt = now + hours * 3600;

    // no method "auto": AutoBlocksRevalidationSensor would lift it when cloud intel does not agree
    const fields = {
      action: 'block',
      expireTs: expiresAt,
      // the policy deletes itself when the time is up
      autoDeleteWhenExpires: '1',
      reason: 'ai',
      aiActionId: String(id),
    };
    let dest = null;
    let scope = 'device';
    if (action.action === 'pause_device') {
      fields.type = 'mac';
      fields.target = mac;
    } else {
      dest = String(action.dest || '').trim().toLowerCase();
      if (net.isIP(dest)) {
        fields.type = 'ip';
        fields.target = dest;
        fields.direction = 'outbound';
        if (action.port) {
          fields.remotePort = String(action.port);
        }
      } else if (DOMAIN_PATTERN.test(dest)) {
        fields.type = 'dns';
        fields.target = dest;
      } else {
        throw new Error(`bad destination ${action.dest}`);
      }
      // every device only when asked; otherwise just the device that went there
      if (action.scope === 'network') {
        scope = 'network';
      } else {
        fields.scope = [mac];
      }
    }

    const result = await pm2.checkAndSaveAsync(new Policy(fields));
    const record = {
      id: id,
      action: action.action,
      dest: dest,
      scope: scope,
      hours: hours,
      reason: action.reason,
      source: origin.source,
      device: mac,
      pid: result.policy.pid,
      // alreadyExists is "duplicated" or "duplicated_and_updated": the same block was there before, not ours to lift
      existed: Boolean(result.alreadyExists),
      createdAt: now,
      expiresAt: expiresAt,
    };
    await rclient.hsetAsync(ACTIONS_KEY, String(id), JSON.stringify(record));
    log.info(`LLM action ${id} ${action.action} on ${mac} for ${hours} hours, policy ${record.pid}: ${action.reason}`);
    return record;
  }

  async getActions() {
    const rawRecords = await rclient.hgetallAsync(ACTIONS_KEY);
    const records = [];
    if (!rawRecords) {
      return records;
    }
    for (const id of Object.keys(rawRecords)) {
      try {
        records.push(JSON.parse(rawRecords[id]));
      } catch (err) {
        log.warn(`Unreadable LLM action record ${id}`);
      }
    }
    return records;
  }

  // lifts the block before its time and drops the record
  async removeAction(id) {
    const raw = await rclient.hgetAsync(ACTIONS_KEY, String(id));
    if (!raw) {
      return false;
    }
    const record = JSON.parse(raw);
    if (!record.existed) {
      await pm2.disableAndDeletePolicy(record.pid);
    }
    await rclient.hdelAsync(ACTIONS_KEY, String(id));
    log.info(`LLM action ${id} ${record.action} on ${record.device} removed`);
    return true;
  }

  // a policy past its time has deleted itself already, this only drops the records left behind; returns how many went
  async expireActions() {
    const now = Date.now() / 1000;
    const records = await this.getActions();
    let removed = 0;
    for (const record of records) {
      if (now < record.expiresAt) {
        continue;
      }
      try {
        await this.removeAction(record.id);
        removed++;
      } catch (err) {
        log.warn(`Failed to expire LLM action ${record.id}`, err.message);
      }
    }
    return removed;
  }
}

module.exports = new AiActionManager();
