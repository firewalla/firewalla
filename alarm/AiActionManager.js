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
const sysManager = require('../net2/SysManager.js');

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
// Firewalla's own services and DDNS names; blocking them cuts the box or the app off, whatever the LLM thought
const FIREWALLA_DOMAINS = ['firewalla.com', 'firewalla.net', 'firewalla.org', 'encipher.io'];

// Carries out what an LLM decided to do about a device, as a timed block policy, keeping a record that can take it back
class AiActionManager {

  // answer holds the actions the LLM asked for; origin is { source, device }; the box trusts the LLM's call and only checks each action's own shape
  async applyActions(answer, origin) {
    const records = [];
    for (const action of answer.actions || []) {
      try {
        const record = await this.applyAction(action, origin);
        records.push(record);
      } catch (err) {
        log.warn(`Rejected an LLM action ${action.action}: ${err.message}`, action);
      }
    }
    return records;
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
      const protectedReason = this.getProtectedReason(dest);
      if (protectedReason) {
        throw new Error(`${dest} is ${protectedReason}, never blocked`);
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

  // why a destination must never be blocked, or null when it may be
  getProtectedReason(dest) {
    if (net.isIP(dest)) {
      if (sysManager.isMyIP(dest, false)) {
        return 'an address of the router itself';
      }
      const publicIps = Object.values(sysManager.getPublicIPs() || {});
      if (sysManager.publicIp) {
        publicIps.push(sysManager.publicIp);
      }
      if (publicIps.includes(dest)) {
        return 'the public address of the router itself';
      }
      return null;
    }

    const ddns = sysManager.myDDNS();
    if (ddns && dest === ddns.toLowerCase()) {
      return 'the DDNS name of the router itself';
    }
    for (const domain of FIREWALLA_DOMAINS) {
      if (dest === domain || dest.endsWith(`.${domain}`)) {
        return 'a Firewalla service';
      }
    }
    return null;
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
}

module.exports = new AiActionManager();
