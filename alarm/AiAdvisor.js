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

const log = require('../net2/logger.js')(__filename);
const fc = require('../net2/config.js');
const rclient = require('../util/redis_manager.js').getRedisClient();
const aiRuleManager = require('./AiRuleManager.js');
const aiActionManager = require('./AiActionManager.js');

// ask the LLM about security alarms no exception covers
const ALARM_FEATURE_NAME = 'alarm_ask_ai';
// one question per subject at a time, even while the first answer is on its way
const ASKED_KEY_PREFIX = 'ai:asked:';
const MAX_FIELD_LENGTH = 500;

// where the LLM service is, e.g. http://192.168.200.239:8787; without it nothing asks the LLM
const LLM_URL_KEY = 'ai:llm:url';
const FINDING_PATH = '/v1/aca/judge';
const ALARM_PATH = '/v1/alarm/judge';
const REVIEW_PATH = '/v1/device/review';

const DEFAULTS = {
  timeout: 180,
  askCooldown: 3600,
};

// Every question to the LLM goes through here; answers become rules through AiRuleManager and actions through AiActionManager
class AiAdvisor {

  getSettings() {
    return Object.assign({}, DEFAULTS, fc.getConfig().aiAdvisor || {});
  }

  // the LLM service address from redis, read every time so it can change without a restart; null when not set
  async getLlmUrl() {
    const url = await rclient.getAsync(LLM_URL_KEY);
    if (!url || !url.trim()) {
      return null;
    }
    return url.trim();
  }

  // ACA judge: a finding a default rule turned into an alarm
  async adviseOnFinding(context, defaultRule) {
    const llmUrl = await this.getLlmUrl();
    if (!llmUrl) {
      return;
    }
    const settings = this.getSettings();
    const finding = context.finding;
    const mac = context.device.id;
    const firstAsk = await this.markAsked(`finding:${finding.type}:${mac}`, settings.askCooldown);
    if (!firstAsk) {
      return;
    }

    // the LLM needs what the device is, not the alarm payload fields
    const body = {
      context: {
        finding: finding,
        device: _.omit(context.device, ['alarmFields']),
        learned: context.learned,
        cloud: context.cloud,
        summary: context.summary,
      },
      matchedRule: defaultRule,
    };
    log.info(`Ask the LLM about ${finding.type} of ${mac}`);
    const answer = await this.post(llmUrl + FINDING_PATH, body, settings.timeout);
    if (!answer) {
      return;
    }
    const records = await aiRuleManager.applyRules(answer.rules, { source: 'aca_judge', device: mac }, context);
    log.info(`LLM on ${finding.type} of ${mac}: ${answer.verdict}, applied ${records.length} of ${(answer.rules || []).length} rules`);
  }

  // Alarm: a security alarm that was just created as aid; ACA alarms are left to the ACA judge, which already asked
  async adviseOnAlarm(alarm, aid) {
    if (!fc.isFeatureOn(ALARM_FEATURE_NAME)) {
      return;
    }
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
    const llmUrl = await this.getLlmUrl();
    if (!llmUrl) {
      return;
    }

    const settings = this.getSettings();
    const dest = alarm['p.dest.name'] || alarm['p.dest.ip'] || '';
    const firstAsk = await this.markAsked(`alarm:${alarm.type}:${mac}:${dest}`, settings.askCooldown);
    if (!firstAsk) {
      return;
    }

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
    const answer = await this.post(llmUrl + ALARM_PATH, { alarm: fields }, settings.timeout);
    if (!answer) {
      return;
    }
    const records = await aiRuleManager.applyRules(answer.rules, { source: 'alarm', device: mac });
    log.info(`LLM on alarm ${aid} of ${mac}: ${answer.verdict}, applied ${records.length} of ${(answer.rules || []).length} rules`);
  }

  // Device review: a summary of what one device did lately; returns the answer, whose issues the caller raises
  async adviseOnReview(summary) {
    const llmUrl = await this.getLlmUrl();
    if (!llmUrl) {
      return null;
    }
    const settings = this.getSettings();
    const mac = summary.device.mac;
    log.info(`Ask the LLM to review ${mac}: ${summary.traffic.totals.destinations} destinations, ${summary.traffic.flaggedCount} flagged`);
    const answer = await this.post(llmUrl + REVIEW_PATH, { summary: summary }, settings.timeout);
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

  // true when no question about the subject is out or was asked lately, and marks it asked
  async markAsked(subject, seconds) {
    const result = await rclient.setAsync(`${ASKED_KEY_PREFIX}${subject}`, '1', 'NX', 'EX', seconds);
    return result === 'OK';
  }

  // the answer, or null after logging why there is none
  async post(url, body, timeout) {
    const response = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(timeout * 1000),
    });
    const answer = await response.json();
    if (!response.ok) {
      log.warn(`LLM at ${url} answered ${response.status}`, answer.error);
      return null;
    }
    return answer;
  }
}

module.exports = new AiAdvisor();
