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

const _ = require('lodash');
const crypto = require('crypto');

const log = require('../net2/logger.js')(__filename);
const fc = require('../net2/config.js');
const bone = require('../lib/Bone.js');
const aiRuleManager = require('./AiRuleManager.js');
const aiActionManager = require('./AiActionManager.js');

// the one switch for every LLM question; turning it on means agreeing to send findings, alarms and device summaries to the cloud
const FEATURE_NAME = 'ai_advisor';
const MAX_FIELD_LENGTH = 500;

// the cloud reasoning types, one per kind of question
const FINDING_TYPE = 'aca_judge';
const ALARM_TYPE = 'alarm_judge';
const REVIEW_TYPE = 'device_review';

const DEFAULTS = {
  // seconds; the cloud path drops a request with no answer after about a minute
  timeout: 55,
};

// Every question to the LLM goes through here, to the cloud reasoning service; answers become rules through AiRuleManager and actions through AiActionManager
class AiAdvisor {

  getSettings() {
    return Object.assign({}, DEFAULTS, fc.getConfig().aiAdvisor || {});
  }

  // true when the switch is on and the box can reach the cloud, which needs its cloud token
  isReady() {
    return fc.isFeatureOn(FEATURE_NAME) && Boolean(bone.getToken());
  }

  // the cloud gets the device MAC hashed, the same way DAP sends it: base64(sha256(uppercase MAC with colons))
  hashMac(mac) {
    return crypto.createHash('sha256').update(String(mac).toUpperCase()).digest('base64');
  }

  // ACA judge: a finding a default rule turned into an alarm
  async adviseOnFinding(context, defaultRule) {
    if (!this.isReady()) {
      return;
    }
    const settings = this.getSettings();
    const finding = context.finding;
    const mac = context.device.id;

    // the LLM needs what the device is, not the alarm payload fields
    const meta = {
      context: {
        finding: finding,
        device: _.omit(context.device, ['alarmFields']),
        learned: context.learned,
        cloud: context.cloud,
        summary: context.summary,
      },
      matchedRule: defaultRule,
      mac: this.hashMac(mac),
    };
    log.info(`Ask the LLM about ${finding.type} of ${mac}`);
    const answer = await this.ask(FINDING_TYPE, meta, settings.timeout);
    if (!answer) {
      return;
    }
    const records = await aiRuleManager.applyRules(answer.rules, { source: 'aca_judge', device: mac }, context);
    log.info(`LLM on ${finding.type} of ${mac}: ${answer.verdict}, applied ${records.length} of ${(answer.rules || []).length} rules`);
  }

  // Alarm: a security alarm that was just created as aid; ACA alarms are left to the ACA judge, which already asked
  async adviseOnAlarm(alarm, aid) {
    if (!alarm.isSecurityAlarm() || alarm.type === 'ALARM_ACA') {
      return;
    }
    // an IDS alarm from a signature the LLM wrote is its own conclusion already
    if (aiRuleManager.isAiSignature(alarm['p.suricata.signatureId'])) {
      return;
    }
    const mac = alarm['p.device.mac'];
    if (!mac) {
      return;
    }
    if (!this.isReady()) {
      return;
    }

    const settings = this.getSettings();
    const dest = alarm['p.dest.name'] || alarm['p.dest.ip'] || '';

    // only the alarm's own fields, which an exception can match on; long values are evidence dumps, not needed
    const fields = {};
    for (const key of Object.keys(alarm)) {
      if (key !== 'type' && !key.startsWith('p.')) {
        continue;
      }
      const value = alarm[key];
      if (typeof value === 'string' && value.length > MAX_FIELD_LENGTH) {
        continue;
      }
      fields[key] = value;
    }

    log.info(`Ask the LLM about alarm ${aid} ${alarm.type} of ${mac} to ${dest}`);
    const answer = await this.ask(ALARM_TYPE, { alarm: fields, mac: this.hashMac(mac) }, settings.timeout);
    if (!answer) {
      return;
    }
    const records = await aiRuleManager.applyRules(answer.rules, { source: 'alarm', device: mac });
    log.info(`LLM on alarm ${aid} of ${mac}: ${answer.verdict}, applied ${records.length} of ${(answer.rules || []).length} rules`);
  }

  // Device review: a summary of what one device did lately; returns the answer, whose issues the caller raises
  async adviseOnReview(summary) {
    if (!this.isReady()) {
      return null;
    }
    const settings = this.getSettings();
    const mac = summary.device.mac;
    log.info(`Ask the LLM to review ${mac}: ${summary.traffic.totals.destinations} destinations, ${summary.traffic.flaggedCount} flagged`);
    const answer = await this.ask(REVIEW_TYPE, { summary: summary, mac: this.hashMac(mac) }, settings.timeout);
    if (!answer) {
      return null;
    }
    const origin = { source: 'device_review', device: mac };

    // 1. rules come with any verdict: a normal device can still teach a layer what to leave alone
    const ruleRecords = await aiRuleManager.applyRules(answer.rules, origin);
    log.info(`LLM review of ${mac}: ${answer.verdict}, ${answer.issues.length} issues, applied ${ruleRecords.length} of ${(answer.rules || []).length} rules`);

    // 2. actions taken go back with the answer, so the caller can tell the user
    answer.takenActions = await aiActionManager.applyActions(answer, origin);
    log.info(`LLM review of ${mac}: took ${answer.takenActions.length} of ${(answer.actions || []).length} actions`);
    return answer;
  }

  // the answer, or null after logging why there is none
  async ask(type, meta, timeout) {
    const answer = await bone.fingerReason(type, meta, timeout);
    if (!answer || typeof answer !== 'object') {
      return null;
    }
    if (answer.error) {
      log.warn(`Cloud reasoning gave no answer for ${type}: ${answer.error}`);
      return null;
    }
    return answer;
  }
}

module.exports = new AiAdvisor();
