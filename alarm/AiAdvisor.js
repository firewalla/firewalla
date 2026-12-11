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

// the one switch for every LLM question; turning it on means agreeing to send findings, alarms and device summaries to the cloud
const FEATURE_NAME = 'ai_advisor';
const MAX_FIELD_LENGTH = 500;

// the cloud reasoning types, one per kind of question
const FINDING_TYPE = 'aca_judge';
const ALARM_TYPE = 'alarm_judge';
const REVIEW_TYPE = 'device_review';

// never sent to the cloud: who the user is and where, not what the traffic did
const ALARM_FIELDS_NOT_SENT = [
  'p.device.name', 'p.device.id', 'p.device.ip', 'p.device.guid', 'p.device.real.ip',
  'p.device.latitude', 'p.device.longitude', 'p.device.country', 'p.device.wgPeer', 'p.device.awgPeer',
];
// interfaces and the user's own groups and tags
const ALARM_FIELD_PREFIXES_NOT_SENT = ['p.intf.', 'p.tag.', 'p.utag.'];
const FINDING_FIELDS_NOT_SENT = ['src', 'src_l2_addr', 'uid'];

const DEFAULTS = {
  // seconds; the cloud path drops a request with no answer after about a minute
  timeout: 55,
  // counted from the end of the last question, which covers the cooldown whether fishbone starts it when a question arrives or when it is answered
  cooldownMs: 11000,
  // seconds a verdict is reused for alarms of the same pattern before the LLM is asked again
  verdictTtl: 7 * 86400,
};

// one hash per alarm pattern, for every device: the LLM's last verdict on it and how often it was reused
const VERDICT_KEY_PREFIX = 'ai:verdict:';
// the alarms the LLM kept from the user, newest first, so a person can check them
const SUPPRESSED_KEY = 'ai:suppressed';
const SUPPRESSED_MAX = 200;
// set on an alarm once it was judged, so it is not judged again when it comes back to the alarm queue
const VERDICT_FIELD = 'p.ai.verdict';
const REASON_FIELD = 'p.ai.reason';
// pattern -> the question about it still waiting for an answer
const pendingQuestions = new Map();

// fishbone answers "busy" to any question within about 10 seconds of the box's last one, whatever its type, so questions wait in one line
const CLOUD_LOCK = 'cloud_reasoning';
const MAX_WAITING = 20;
const cloudLock = new AsyncLock({ maxPending: MAX_WAITING });
// more than one only for a cooldown started by another process on the box, such as dap
const MAX_ATTEMPTS = 3;
// when the last question to the cloud ended, in ms
let lastAskEnd = 0;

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

  // ACA judge: whether a finding a default rule wants to alarm on reaches the owner; the verdict, or null with no answer
  async judgeFinding(context, defaultRule) {
    const finding = context.finding;
    const mac = context.device.id;
    const pattern = this.getFindingPattern(context);
    const verdict = await this.getOrAskVerdict(pattern, mac, () => this.askAboutFinding(context, defaultRule, pattern));
    if (verdict && verdict.verdict === 'noise') {
      const dest = finding.domain || finding.dst;
      await this.recordSuppressed({ type: `ALARM_ACA ${finding.type}`, 'p.device.mac': mac, 'p.dest.name': dest }, pattern, verdict.reason);
      log.info(`LLM kept back ${finding.type} of ${mac} to ${dest}: ${verdict.reason}`);
    }
    return verdict;
  }

  // the LLM's verdict on a new finding pattern, saved for later findings of the pattern; null without an answer
  async askAboutFinding(context, defaultRule, pattern) {
    const mac = context.device.id;
    // the LLM needs what the device is, not the alarm payload fields
    const meta = {
      context: {
        finding: context.finding,
        device: _.omit(context.device, ['alarmFields']),
        learned: context.learned,
        cloud: context.cloud,
        summary: context.summary,
      },
      matchedRule: defaultRule,
    };
    log.info(`Ask the LLM about ${pattern} for ${mac}`);
    const answer = await this.ask(FINDING_TYPE, meta, mac, this.getSettings().timeout);
    if (!answer || !['real', 'noise'].includes(answer.verdict)) {
      return null;
    }
    const verdict = { verdict: answer.verdict, reason: String(answer.reason || '') };
    await this.saveVerdict(pattern, verdict, FINDING_TYPE);
    return verdict;
  }

  // what makes two findings the same question, whichever device of a kind found it: detector, destination and port, device type
  getFindingPattern(context) {
    const finding = context.finding;
    const dest = String(finding.domain || finding.dst || '').toLowerCase();
    const port = finding.dst_p || '';
    const deviceType = context.device.type || 'unknown';
    return `ALARM_ACA|${finding.type}|${dest}|${port}|${deviceType}`;
  }

  // Alarm: true for a security alarm the LLM has not judged yet; ACA alarms are left to the ACA judge, which already asked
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

  // Alarm: decides whether a security alarm reaches the user; the alarm to raise, with the verdict on it, or null when the LLM kept it back as noise
  async judgeAlarm(alarm) {
    const mac = alarm['p.device.mac'];
    const pattern = this.getAlarmPattern(alarm);
    const verdict = await this.getOrAskVerdict(pattern, mac, () => this.askAboutAlarm(alarm, pattern));

    // with no answer the alarm is raised as before: a missed attack costs more than an extra alarm
    if (!verdict) {
      alarm[VERDICT_FIELD] = 'unanswered';
      return alarm;
    }
    if (verdict.verdict === 'noise') {
      await this.recordSuppressed(alarm, pattern, verdict.reason);
      log.info(`LLM kept back ${alarm.type} of ${mac} to ${alarm['p.dest.name'] || alarm['p.dest.ip']}: ${verdict.reason}`);
      return null;
    }
    alarm[VERDICT_FIELD] = 'real';
    alarm[REASON_FIELD] = verdict.reason;
    return alarm;
  }

  // the LLM's verdict on a new alarm pattern, saved for later alarms of the pattern; null without an answer
  async askAboutAlarm(alarm, pattern) {
    const mac = alarm['p.device.mac'];
    // only the alarm's own fields; long values are evidence dumps, not needed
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

    log.info(`Ask the LLM about ${pattern} for ${mac}`);
    const answer = await this.ask(ALARM_TYPE, { alarm: fields }, mac, this.getSettings().timeout);
    if (!answer || !['real', 'noise'].includes(answer.verdict)) {
      return null;
    }
    const verdict = { verdict: answer.verdict, reason: String(answer.reason || '') };
    await this.saveVerdict(pattern, verdict, ALARM_TYPE);
    return verdict;
  }

  // what makes two alarms the same question, whichever device raised them: kind, signature or notice, and destination
  getAlarmPattern(alarm) {
    const detail = alarm['p.noticeType'] || alarm['p.suricata.signatureId'] || '';
    const dest = String(alarm['p.dest.name'] || alarm['p.dest.ip'] || '').toLowerCase();
    return `${alarm.type}|${detail}|${dest}`;
  }

  // the verdict on a pattern: the saved one while it lasts, else asked once however many wait for it at the same time; null with no answer
  async getOrAskVerdict(pattern, mac, askLlm) {
    const saved = await this.getVerdict(pattern);
    if (saved) {
      log.info(`Reuse the LLM verdict ${saved.verdict} on ${pattern} for ${mac}, used ${saved.hits} times`);
      return saved;
    }
    // the same alarm or finding often comes many times in a row: they all wait for the one question already asked
    if (pendingQuestions.has(pattern)) {
      return pendingQuestions.get(pattern);
    }
    const question = askLlm(); // question is a promise
    pendingQuestions.set(pattern, question);
    try {
      return await question;
    } finally {
      pendingQuestions.delete(pattern);
    }
  }

  // the saved verdict on a pattern, counted as used once more, or null when there is none or it expired
  async getVerdict(pattern) {
    const key = `${VERDICT_KEY_PREFIX}${pattern}`;
    const saved = await rclient.hgetallAsync(key);
    if (!saved || !saved.verdict) {
      return null;
    }
    const hits = await rclient.hincrbyAsync(key, 'hits', 1);
    return { verdict: saved.verdict, reason: saved.reason, hits: hits };
  }

  async saveVerdict(pattern, verdict, by) {
    const key = `${VERDICT_KEY_PREFIX}${pattern}`;
    await rclient.hmsetAsync(key, 'verdict', verdict.verdict, 'reason', verdict.reason, 'by', by, 'ts', String(Date.now() / 1000), 'hits', '0');
    await rclient.expireAsync(key, this.getSettings().verdictTtl);
  }

  // what the user did not see because of the LLM, kept on the box for a person to check
  async recordSuppressed(alarm, pattern, reason) {
    const entry = {
      ts: Date.now() / 1000,
      type: alarm.type,
      device: alarm['p.device.mac'],
      dest: alarm['p.dest.name'] || alarm['p.dest.ip'],
      pattern: pattern,
      reason: reason,
    };
    await rclient.lpushAsync(SUPPRESSED_KEY, JSON.stringify(entry));
    await rclient.ltrimAsync(SUPPRESSED_KEY, 0, SUPPRESSED_MAX - 1);
    await rclient.expireAsync(SUPPRESSED_KEY, this.getSettings().verdictTtl);
  }

  // Device review: a summary of what one device did lately; returns the answer, whose issues the caller raises
  async adviseOnReview(summary) {
    if (!this.isReady()) {
      return null;
    }
    const settings = this.getSettings();
    const mac = summary.device.mac;
    log.info(`Ask the LLM to review ${mac}: ${summary.traffic.totals.destinations} destinations, ${summary.traffic.flaggedCount} flagged`);
    const answer = await this.ask(REVIEW_TYPE, { summary: summary }, mac, settings.timeout);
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

  // the answer, or null after logging why there is none; mac is the real MAC of the device the question is about
  async ask(type, meta, mac, timeout) {
    const cloudMeta = this.prepareForCloud(type, meta, mac);
    // what left the box, which can be tens of KB, so only at debug
    log.debug(`Cloud reasoning request for ${type} of ${mac}: ${JSON.stringify(cloudMeta)}`);
    let answer = null;
    try {
      answer = await cloudLock.acquire(CLOUD_LOCK, () => this.askCloud(type, cloudMeta, timeout));
    } catch (err) {
      // askCloud never throws, so this is the line already holding too many questions
      log.warn(`Skip cloud reasoning for ${type} of ${mac}: ${err.message}`);
      return null;
    }
    log.verbose(`Cloud reasoning answer for ${type} of ${mac}: ${JSON.stringify(answer)}`);
    if (!answer || typeof answer !== 'object') {
      return null;
    }
    if (answer.error) {
      log.warn(`Cloud reasoning gave no answer for ${type}: ${answer.error}`);
      return null;
    }
    this.restoreMacs(answer.rules, mac, cloudMeta.mac);
    return answer;
  }

  // the answer, or null; waits out fishbone's cooldown before each try, and a busy answer without a cooldown means no quota, which waiting does not fix
  async askCloud(type, cloudMeta, timeout) {
    for (let attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
      const waitMs = lastAskEnd + this.getSettings().cooldownMs - Date.now();
      if (waitMs > 0) {
        log.verbose(`Wait ${waitMs} ms for the cloud reasoning cooldown before asking ${type}`);
        await delay(waitMs);
      }
      const answer = await bone.fingerReason(type, cloudMeta, timeout);
      lastAskEnd = Date.now();
      if (!answer || !answer.busy) {
        return answer;
      }
      if (!answer.cooldown) {
        log.warn(`Cloud reasoning is busy without a cooldown for ${type}, no answer`);
        return null;
      }
      log.info(`Cloud reasoning still in cooldown for ${type} on attempt ${attempt}`);
    }
    log.warn(`Cloud reasoning stayed in cooldown for ${type} after ${MAX_ATTEMPTS} attempts, no answer`);
    return null;
  }

  // a copy of meta without fields shared with the rest of the box that the LLM does not need, and with the MAC hashed
  prepareForCloud(type, meta, mac) {
    const cloudMeta = _.cloneDeep(meta);
    const hashedMac = this.hashMac(mac);
    cloudMeta.mac = hashedMac;

    if (type === FINDING_TYPE) {
      const context = cloudMeta.context;
      context.finding = _.omit(context.finding, FINDING_FIELDS_NOT_SENT);
      context.device = _.omit(context.device, ['name']);
      context.device.id = hashedMac;
      return cloudMeta;
    }

    if (type === ALARM_TYPE) {
      const alarm = cloudMeta.alarm;
      const deviceName = alarm['p.device.name'];
      for (const key of Object.keys(alarm)) {
        let sent = !ALARM_FIELDS_NOT_SENT.includes(key);
        for (const prefix of ALARM_FIELD_PREFIXES_NOT_SENT) {
          if (key.startsWith(prefix)) {
            sent = false;
          }
        }
        if (!sent) {
          delete alarm[key];
        }
      }
      alarm['p.device.mac'] = hashedMac;
      // the detector's sentence names the device, e.g. "Wei's iPhone accessed site ..."
      if (deviceName && typeof alarm['p.message'] === 'string') {
        alarm['p.message'] = alarm['p.message'].split(deviceName).join('The device');
      }
      return cloudMeta;
    }

    // device review: DeviceReviewPlugin already left out names and the router's own addresses, only the MAC is left to hash
    const summary = cloudMeta.summary;
    summary.device.mac = hashedMac;

    // rules the box already has name the device by its real MAC; the cloud's copy names it the way the rest of the summary does
    for (const rule of summary.existingRules) {
      if (_.isPlainObject(rule.match)) {
        for (const key of ['device.id', 'p.device.mac']) {
          if (rule.match[key] === mac) {
            rule.match[key] = hashedMac;
          }
        }
      }
      if (rule.field === 'ignore_macs' && rule.value === mac) {
        rule.value = hashedMac;
      }
    }
    return cloudMeta;
  }

  // the cloud only saw the hashed MAC, so its rules name the device by it; the box installs them with the real one
  restoreMacs(rules, mac, hashedMac) {
    for (const rule of rules || []) {
      if (!_.isPlainObject(rule)) {
        continue;
      }
      if (_.isPlainObject(rule.match)) {
        for (const key of ['device.id', 'p.device.mac']) {
          if (rule.match[key] === hashedMac) {
            rule.match[key] = mac;
          }
        }
      }
      if (rule.field === 'ignore_macs' && rule.value === hashedMac) {
        rule.value = mac;
      }
    }
  }
}

module.exports = new AiAdvisor();
