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
const aiCloud = require('./AiCloud.js');
const aiVerdictStore = require('./AiVerdictStore.js');
const aiRuleManager = require('./AiRuleManager.js');

// set on an alarm once the LLM gave its verdict, so it is not asked about again when it comes back to the alarm queue
const VERDICT_FIELD = 'p.ai.verdict';
const REASON_FIELD = 'p.ai.reason';
// the pattern the verdict is kept under, on alarms whose pattern cannot be worked out from the alarm itself
const PATTERN_FIELD = 'p.ai.pattern';

// the LLM gave no usable answer, so the alarm goes out as it is
const UNANSWERED = { value: 'unanswered' };

// pattern -> the verdict still on its way for it
const pendingVerdicts = new Map();

// Decides, before an alarm reaches the owner, whether its signal is real or noise: the saved verdict when there is one, else the LLM's.
class AiAdvisor {

  isReady() {
    return aiCloud.isReady();
  }

  // a security alarm with no verdict yet; ACA alarms got theirs as findings, in AcaLogPlugin
  shouldJudgeAlarm(alarm) {
    if (!alarm.isSecurityAlarm() || alarm.type === 'ALARM_ACA') {
      return false;
    }
    if (alarm[VERDICT_FIELD]) {
      return false;
    }
    // an IDS alarm from a signature the LLM wrote is its own conclusion already
    if (aiRuleManager.isAiSignature(alarm['p.suricata.signatureId'])) {
      return false;
    }
    if (!alarm['p.device.mac']) {
      return false;
    }
    return this.isReady();
  }

  // { value: 'real' | 'noise' | 'unanswered', reason }; never throws
  async judgeAlarm(alarm) {
    const mac = alarm['p.device.mac'];
    let deviceType = null;
    try {
      deviceType = await this.getDeviceTypeByMac(mac);
    } catch (err) {
      log.warn(`Failed to find the device type of ${mac}, raising its ${alarm.type} as it is`, err.message);
      return UNANSWERED;
    }
    const pattern = aiVerdictStore.patternOfAlarm(alarm, deviceType);
    return this.judge(aiCloud.ALARM_QUESTION, pattern, mac, { alarm: alarm, deviceType: deviceType });
  }

  // { value: 'real' | 'noise' | 'unanswered', reason }; never throws
  async judgeFinding(context, matchedRule) {
    const pattern = aiVerdictStore.patternOfFinding(context.finding, context.device.type);
    return this.judge(aiCloud.FINDING_QUESTION, pattern, context.device.id, { context: context, matchedRule: matchedRule });
  }

  // an error anywhere ends as unanswered, so the alarm still goes out: a missed attack costs more than an extra alarm
  async judge(question, pattern, mac, input) {
    try {
      const verdict = await this.findOrAskVerdict(question, pattern, mac, input);
      if (!verdict) {
        return UNANSWERED;
      }
      if (verdict.value === 'noise') {
        await aiVerdictStore.recordHeldBack(pattern, mac, verdict.reason);
        log.info(`LLM held back ${pattern} of ${mac}: ${verdict.reason}`);
      }
      return verdict;
    } catch (err) {
      log.warn(`Failed to judge ${pattern} for ${mac}, raising it as it is`, err.message);
      return UNANSWERED;
    }
  }

  // the saved verdict while it lasts, else the one asked for however many wait for it; null with no answer
  async findOrAskVerdict(question, pattern, mac, input) {
    const saved = await aiVerdictStore.get(pattern);
    if (saved) {
      log.info(`Reuse the LLM verdict ${saved.value} on ${pattern} for ${mac}, used ${saved.hits} times`);
      return saved;
    }
    // the same alarm or finding often comes many times in a row
    if (pendingVerdicts.has(pattern)) {
      return pendingVerdicts.get(pattern);
    }
    const pendingVerdict = this.askVerdict(question, pattern, mac, input);
    pendingVerdicts.set(pattern, pendingVerdict);
    try {
      return await pendingVerdict;
    } finally {
      pendingVerdicts.delete(pattern);
    }
  }

  async askVerdict(question, pattern, mac, input) {
    log.info(`Ask the LLM about ${pattern} for ${mac}`);
    const answer = await aiCloud.ask(question, mac, input);
    if (!answer || !['real', 'noise'].includes(answer.verdict)) {
      return null;
    }
    const verdict = { value: answer.verdict, reason: String(answer.reason || '') };
    return aiVerdictStore.save(pattern, verdict, question);
  }

  // the user's own choice wins, as in DeviceIdentificationSensor; null when the box could not tell
  getDeviceType(monitorable) {
    return _.get(monitorable, ['o', 'detect', 'feedback', 'type']) || _.get(monitorable, ['o', 'detect', 'type']) || null;
  }

  async getDeviceTypeByMac(mac) {
    // required here: HostManager loads AlarmManager2, which loads this file
    const HostManager = require('../net2/HostManager.js');
    const hostManager = new HostManager();
    const monitorable = await hostManager.getIdentityOrHost(mac);
    return this.getDeviceType(monitorable);
  }
}

module.exports = new AiAdvisor();
module.exports.VERDICT_FIELD = VERDICT_FIELD;
module.exports.REASON_FIELD = REASON_FIELD;
module.exports.PATTERN_FIELD = PATTERN_FIELD;
