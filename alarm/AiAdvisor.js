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
const AsyncLock = require('../vendor_lib/async-lock');
const delay = require('../util/util.js').delay;
const fc = require('../net2/config.js');
const rclient = require('../util/redis_manager.js').getRedisClient();
const bone = require('../lib/Bone.js');
const aiRuleManager = require('./AiRuleManager.js');
const aiActionManager = require('./AiActionManager.js');

// turning it on means agreeing to send findings, alarms and device summaries to the cloud
const FEATURE_NAME = 'ai_advisor';

// the cloud reasoning types
const FINDING_TYPE = 'aca_judge';
const ALARM_TYPE = 'alarm_judge';
const REVIEW_TYPE = 'device_review';

const DEFAULTS = {
  // the cloud path drops a request with no answer after about a minute
  timeoutSeconds: 55,
  // counted from the end of the last question, so it covers fishbone's cooldown however fishbone measures it
  cooldownMs: 11000,
  verdictTtl: 7 * 86400,
};

// set on an alarm once it was judged, so it is not judged again when it comes back to the alarm queue
const VERDICT_FIELD = 'p.ai.verdict';
const REASON_FIELD = 'p.ai.reason';
const VERDICT_KEY_PREFIX = 'ai:verdict:';
const SUPPRESSED_KEY = 'ai:suppressed';
const SUPPRESSED_MAX = 200;

// never sent to the cloud: who the user is and where, not what the traffic did
const ALARM_FIELDS_NOT_SENT = [
  'p.device.name', 'p.device.id', 'p.device.ip', 'p.device.guid', 'p.device.real.ip',
  'p.device.latitude', 'p.device.longitude', 'p.device.country', 'p.device.wgPeer', 'p.device.awgPeer',
];
const ALARM_FIELD_PREFIXES_NOT_SENT = ['p.intf.', 'p.tag.', 'p.utag.'];
// longer alarm values are evidence dumps the LLM does not need
const MAX_FIELD_LENGTH = 500;
const FINDING_FIELDS_NOT_SENT = ['src', 'src_l2_addr', 'uid'];

// fishbone rejects any question within about 10 seconds of the box's last one, whatever its type, so all questions share one line
const CLOUD_LOCK = 'cloud_reasoning';
const MAX_WAITING = 20;
// more than one only for a cooldown another process on the box started, such as dap
const MAX_ATTEMPTS = 3;

// state
const cloudLock = new AsyncLock({ maxPending: MAX_WAITING });
// pattern -> the judgement still on its way for it
const pendingJudgements = new Map();
// ms
let lastAskEnd = 0;

class AiAdvisor {

  // ---- public API ----

  isReady() {
    return fc.isFeatureOn(FEATURE_NAME) && Boolean(bone.getToken());
  }

  // a security alarm the LLM has not judged yet; ACA alarms are left to the ACA judge, which already asked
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

  // { verdict: 'real' | 'noise' | 'unanswered', reason }; never throws
  async judgeAlarm(alarm) {
    const pattern = this.getAlarmPattern(alarm);
    return this.judge(ALARM_TYPE, pattern, alarm['p.device.mac'], { alarm: alarm });
  }

  // { verdict: 'real' | 'noise' | 'unanswered', reason }; never throws
  async judgeFinding(context, defaultRule) {
    const pattern = this.getFindingPattern(context);
    return this.judge(FINDING_TYPE, pattern, context.device.id, { context: context, matchedRule: defaultRule });
  }

  // the cloud's answer with the rules applied and the actions taken in answer.takenActions, or null
  async adviseOnReview(summary) {
    const mac = summary.device.mac;
    log.info(`Ask the LLM to review ${mac}: ${summary.traffic.totals.destinations} destinations, ${summary.traffic.flaggedCount} flagged`);
    const answer = await this.ask(REVIEW_TYPE, mac, { summary: summary });
    if (!answer) {
      return null;
    }
    const origin = { source: 'device_review', device: mac };

    // rules come with any verdict: a normal device can still teach a layer what to leave alone
    const ruleRecords = await aiRuleManager.applyRules(answer.rules, origin);
    log.info(`LLM review of ${mac}: ${answer.verdict}, ${answer.issues.length} issues, applied ${ruleRecords.length} of ${(answer.rules || []).length} rules`);

    answer.takenActions = await aiActionManager.applyActions(answer, origin);
    log.info(`LLM review of ${mac}: took ${answer.takenActions.length} of ${(answer.actions || []).length} actions`);
    return answer;
  }

  // two alarms are the same question whichever device raised them: kind, signature or notice, destination
  getAlarmPattern(alarm) {
    const detail = alarm['p.noticeType'] || alarm['p.suricata.signatureId'] || '';
    const dest = String(alarm['p.dest.name'] || alarm['p.dest.ip'] || '').toLowerCase();
    return `${alarm.type}|${detail}|${dest}`;
  }

  // two findings are the same question for every device of a type: detector, destination and port, device type
  getFindingPattern(context) {
    const finding = context.finding;
    const dest = String(finding.domain || finding.dst || '').toLowerCase();
    const port = finding.dst_p || '';
    const deviceType = context.device.type || 'unknown';
    return `ALARM_ACA|${finding.type}|${dest}|${port}|${deviceType}`;
  }

  // ---- judgements ----

  // an error anywhere ends as unanswered, so the alarm still goes out: a missed attack costs more than an extra alarm
  async judge(questionType, pattern, mac, input) {
    try {
      const judgement = await this.getOrAskJudgement(questionType, pattern, mac, input);
      if (!judgement) {
        return { verdict: 'unanswered' };
      }
      if (judgement.verdict === 'noise') {
        await this.recordSuppressed(pattern, mac, judgement.reason);
        log.info(`LLM kept back ${pattern} of ${mac}: ${judgement.reason}`);
      }
      return judgement;
    } catch (err) {
      log.warn(`Failed to judge ${pattern} for ${mac}, raising it as it is`, err.message);
      return { verdict: 'unanswered' };
    }
  }

  // the saved judgement while it lasts, else the one asked for however many wait for it; null with no answer
  async getOrAskJudgement(questionType, pattern, mac, input) {
    const saved = await this.getSavedJudgement(pattern);
    if (saved) {
      log.info(`Reuse the LLM verdict ${saved.verdict} on ${pattern} for ${mac}, used ${saved.hits} times`);
      return saved;
    }
    // the same alarm or finding often comes many times in a row
    if (pendingJudgements.has(pattern)) {
      return pendingJudgements.get(pattern);
    }
    const pendingJudgement = this.askJudgement(questionType, pattern, mac, input);
    pendingJudgements.set(pattern, pendingJudgement);
    try {
      return await pendingJudgement;
    } finally {
      pendingJudgements.delete(pattern);
    }
  }

  async askJudgement(questionType, pattern, mac, input) {
    log.info(`Ask the LLM about ${pattern} for ${mac}`);
    const answer = await this.ask(questionType, mac, input);
    if (!answer || !['real', 'noise'].includes(answer.verdict)) {
      return null;
    }
    const judgement = { verdict: answer.verdict, reason: String(answer.reason || '') };
    await this.saveJudgement(questionType, pattern, judgement);
    return judgement;
  }

  // counted as used once more; null when there is none or it expired
  async getSavedJudgement(pattern) {
    const key = `${VERDICT_KEY_PREFIX}${pattern}`;
    const saved = await rclient.hgetallAsync(key);
    if (!saved || !saved.verdict) {
      return null;
    }
    const hits = await rclient.hincrbyAsync(key, 'hits', 1);
    return { verdict: saved.verdict, reason: saved.reason, hits: hits };
  }

  async saveJudgement(questionType, pattern, judgement) {
    const key = `${VERDICT_KEY_PREFIX}${pattern}`;
    await rclient.hmsetAsync(key, 'verdict', judgement.verdict, 'reason', judgement.reason, 'by', questionType, 'ts', String(Date.now() / 1000), 'hits', '0');
    await rclient.expireAsync(key, this.getSettings().verdictTtl);
  }

  // what the owner did not see because of the LLM, kept on the box for a person to check; the pattern names the kind and destination
  async recordSuppressed(pattern, mac, reason) {
    const entry = { ts: Date.now() / 1000, device: mac, pattern: pattern, reason: reason };
    await rclient.lpushAsync(SUPPRESSED_KEY, JSON.stringify(entry));
    await rclient.ltrimAsync(SUPPRESSED_KEY, 0, SUPPRESSED_MAX - 1);
    await rclient.expireAsync(SUPPRESSED_KEY, this.getSettings().verdictTtl);
  }

  // ---- cloud ----

  // the cloud's answer, or null; mac is the real MAC of the device the question is about
  async ask(questionType, mac, input) {
    const cloudMeta = this.prepareForCloud(questionType, mac, input);
    // what left the box, which can be tens of KB
    log.debug(`Cloud reasoning request for ${questionType} of ${mac}: ${JSON.stringify(cloudMeta)}`);
    let answer = null;
    try {
      answer = await cloudLock.acquire(CLOUD_LOCK, () => this.askCloud(questionType, cloudMeta));
    } catch (err) {
      // askCloud never throws: the line already holds too many questions
      log.warn(`Skip cloud reasoning for ${questionType} of ${mac}: ${err.message}`);
      return null;
    }
    log.verbose(`Cloud reasoning answer for ${questionType} of ${mac}: ${JSON.stringify(answer)}`);
    if (answer) {
      swapMac(answer.rules, cloudMeta.mac, mac);
    }
    return answer;
  }

  // a usable answer or null; a busy answer without a cooldown means no quota, which waiting does not fix
  async askCloud(questionType, cloudMeta) {
    const settings = this.getSettings();
    for (let attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
      const waitMs = lastAskEnd + settings.cooldownMs - Date.now();
      if (waitMs > 0) {
        log.verbose(`Wait ${waitMs} ms for the cloud reasoning cooldown before asking ${questionType}`);
        await delay(waitMs);
      }
      const answer = await bone.fingerReason(questionType, cloudMeta, settings.timeoutSeconds);
      lastAskEnd = Date.now();

      if (!answer || typeof answer !== 'object') {
        return null;
      }
      if (answer.error) {
        log.warn(`Cloud reasoning gave no answer for ${questionType}: ${answer.error}`);
        return null;
      }
      if (!answer.busy) {
        return answer;
      }
      if (!answer.cooldown) {
        log.warn(`Cloud reasoning is busy without a cooldown for ${questionType}, no answer`);
        return null;
      }
      log.info(`Cloud reasoning still in cooldown for ${questionType} on attempt ${attempt}`);
    }
    log.warn(`Cloud reasoning stayed in cooldown for ${questionType} after ${MAX_ATTEMPTS} attempts, no answer`);
    return null;
  }

  // ---- what leaves the box ----

  // picks what the LLM needs from input, without who the user is and with the MAC hashed; input itself is left as it was
  prepareForCloud(questionType, mac, input) {
    const hashedMac = this.hashMac(mac);

    if (questionType === ALARM_TYPE) {
      const alarm = input.alarm;
      const fields = {};
      for (const key of Object.keys(alarm)) {
        if (key !== 'type' && !key.startsWith('p.')) {
          continue;
        }
        if (ALARM_FIELDS_NOT_SENT.includes(key)) {
          continue;
        }
        if (ALARM_FIELD_PREFIXES_NOT_SENT.some((prefix) => key.startsWith(prefix))) {
          continue;
        }
        const value = alarm[key];
        if (typeof value === 'string' && value.length > MAX_FIELD_LENGTH) {
          continue;
        }
        fields[key] = _.cloneDeep(value);
      }
      fields['p.device.mac'] = hashedMac;
      // the detector's sentence names the device, e.g. "Wei's iPhone accessed site ..."
      const deviceName = alarm['p.device.name'];
      if (deviceName && typeof fields['p.message'] === 'string') {
        fields['p.message'] = fields['p.message'].split(deviceName).join('The device');
      }
      return { alarm: fields, mac: hashedMac };
    }

    if (questionType === FINDING_TYPE) {
      const context = input.context;
      const device = _.omit(context.device, ['alarmFields', 'name']);
      device.id = hashedMac;
      return {
        context: _.cloneDeep({
          finding: _.omit(context.finding, FINDING_FIELDS_NOT_SENT),
          device: device,
          learned: context.learned,
          cloud: context.cloud,
          summary: context.summary,
        }),
        matchedRule: _.cloneDeep(input.matchedRule),
        mac: hashedMac,
      };
    }

    // device review: DeviceReviewPlugin already left out names and the router's own addresses
    const summary = _.cloneDeep(input.summary);
    summary.device.mac = hashedMac;
    // rules the box already has name the device by its real MAC
    swapMac(summary.existingRules, mac, hashedMac);
    return { summary: summary, mac: hashedMac };
  }

  // the way DAP sends a MAC: base64(sha256(uppercase MAC with colons))
  hashMac(mac) {
    return crypto.createHash('sha256').update(String(mac).toUpperCase()).digest('base64');
  }

  getSettings() {
    return Object.assign({}, DEFAULTS, fc.getConfig().aiAdvisor || {});
  }
}

// a rule names its device in match.device.id, match.p.device.mac, or the value of an ignore_macs rule
function swapMac(rules, from, to) {
  for (const rule of rules || []) {
    if (!_.isPlainObject(rule)) {
      continue;
    }
    if (_.isPlainObject(rule.match)) {
      for (const key of ['device.id', 'p.device.mac']) {
        if (rule.match[key] === from) {
          rule.match[key] = to;
        }
      }
    }
    if (rule.field === 'ignore_macs' && rule.value === from) {
      rule.value = to;
    }
  }
}

module.exports = new AiAdvisor();
module.exports.VERDICT_FIELD = VERDICT_FIELD;
module.exports.REASON_FIELD = REASON_FIELD;
