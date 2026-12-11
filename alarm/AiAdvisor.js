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
const net = require('net');

const log = require('../net2/logger.js')(__filename);
const AsyncLock = require('../vendor_lib/async-lock');
const delay = require('../util/util.js').delay;
const ipUtil = require('../util/IPUtil.js');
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
// one writer per pattern, so a verdict is compared with the saved one and written in one step
const saveLock = new AsyncLock();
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
    const mac = alarm['p.device.mac'];
    let deviceType = null;
    try {
      deviceType = await this.getDeviceTypeByMac(mac);
    } catch (err) {
      log.warn(`Failed to find the device type of ${mac}, raising its ${alarm.type} as it is`, err.message);
      return { verdict: 'unanswered' };
    }
    const pattern = this.getAlarmPattern(alarm, deviceType);
    return this.judge(ALARM_TYPE, pattern, mac, { alarm: alarm, deviceType: deviceType });
  }

  // { verdict: 'real' | 'noise' | 'unanswered', reason }; never throws
  async judgeFinding(context, defaultRule) {
    const pattern = this.getFindingPattern(context.finding, context.device.type);
    return this.judge(FINDING_TYPE, pattern, context.device.id, { context: context, matchedRule: defaultRule });
  }

  // the cloud's answer with its rules applied, its verdicts on signals remembered and the actions taken in answer.takenActions, or null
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

    try {
      const savedCount = await this.saveSignalVerdicts(summary, answer.signals);
      log.info(`LLM review of ${mac}: remembered ${savedCount} of ${(answer.signals || []).length} verdicts on signals`);
    } catch (err) {
      // the issues and actions of the answer still stand
      log.warn(`Failed to remember the review's verdicts on signals of ${mac}`, err.message);
    }
    return answer;
  }

  // ---- patterns ----

  // one shape for every source, with no device identity: source|signal|destination|port|device type, an absent part left empty
  buildPattern(source, signal, dest, port, deviceType) {
    const parts = [source, signal || '', String(dest || '').toLowerCase(), port || '', deviceType || 'unknown'];
    return parts.join('|');
  }

  // source is the alarm type, signal the Zeek notice or the IDS signature
  getAlarmPattern(alarm, deviceType) {
    const signal = alarm['p.noticeType'] || alarm['p.suricata.signatureId'];
    const dest = alarm['p.dest.name'] || alarm['p.dest.ip'];
    return this.buildPattern(alarm.type, signal, dest, alarm['p.dest.port'], deviceType);
  }

  // signal is the detector that found it
  getFindingPattern(finding, deviceType) {
    return this.buildPattern('ALARM_ACA', finding.type, finding.domain || finding.dst, finding.dst_p, deviceType);
  }

  // noise is remembered only about one public destination: without one it would hide a whole kind of signal on every device of the type
  canRememberNoise(pattern) {
    const dest = pattern.split('|')[2];
    if (!dest) {
      return false;
    }
    if (net.isIP(dest) !== 0) {
      return ipUtil.isPublic(dest);
    }
    return true;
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
    return this.saveJudgement(questionType, pattern, judgement);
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

  // returns the judgement that now stands for the pattern: a saved real is never replaced by noise
  async saveJudgement(questionType, pattern, judgement) {
    if (judgement.verdict === 'noise' && !this.canRememberNoise(pattern)) {
      log.info(`Not remembering noise on ${pattern}, it names no public destination`);
      return judgement;
    }
    const key = `${VERDICT_KEY_PREFIX}${pattern}`;
    return saveLock.acquire(pattern, async () => {
      const saved = await rclient.hgetallAsync(key);
      if (saved && saved.verdict === 'real' && judgement.verdict === 'noise') {
        log.info(`Keep the saved real verdict on ${pattern} over noise from ${questionType}`);
        return { verdict: saved.verdict, reason: saved.reason };
      }
      await rclient.hmsetAsync(key, 'verdict', judgement.verdict, 'reason', judgement.reason, 'by', questionType, 'ts', String(Date.now() / 1000), 'hits', '0');
      await rclient.expireAsync(key, this.getSettings().verdictTtl);
      return judgement;
    });
  }

  // what the review concluded about the signals it was shown, saved under the patterns the two judges look up; returns how many were saved
  async saveSignalVerdicts(summary, signalVerdicts) {
    const deviceType = summary.device.type;
    const patternById = new Map();
    for (const finding of summary.signals.aca) {
      patternById.set(finding.id, this.getFindingPattern(finding, deviceType));
    }
    for (const alarm of summary.signals.alarms) {
      // an ACA alarm is the finding above it, which has its own id
      if (alarm.id) {
        patternById.set(alarm.id, this.getAlarmPattern(alarm, deviceType));
      }
    }
    for (const heldBack of summary.signals.heldBack) {
      patternById.set(heldBack.id, heldBack.pattern);
    }

    let savedCount = 0;
    for (const signalVerdict of signalVerdicts || []) {
      if (!_.isPlainObject(signalVerdict) || !['real', 'noise'].includes(signalVerdict.verdict)) {
        continue;
      }
      const pattern = patternById.get(signalVerdict.id);
      if (!pattern) {
        log.info(`Skip a review verdict on ${signalVerdict.id}, no such signal in the summary`);
        continue;
      }
      const judgement = { verdict: signalVerdict.verdict, reason: String(signalVerdict.reason || '') };
      if (judgement.verdict === 'noise' && !this.canRememberNoise(pattern)) {
        continue;
      }
      const standing = await this.saveJudgement(REVIEW_TYPE, pattern, judgement);
      if (standing === judgement) {
        savedCount++;
      }
    }
    return savedCount;
  }

  // what the LLM kept back from the owner for this device since a time, newest first, for the review to check again
  async getSuppressed(mac, since) {
    const rawEntries = await rclient.lrangeAsync(SUPPRESSED_KEY, 0, -1);
    const entries = [];
    for (const raw of rawEntries) {
      let entry = null;
      try {
        entry = JSON.parse(raw);
      } catch (err) {
        continue;
      }
      if (entry.device === mac && Number(entry.ts) >= since) {
        entries.push(entry);
      }
    }
    return entries;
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
      // the verdict is reused for every device of this type, so the LLM has to know it
      if (input.deviceType) {
        fields['p.device.type'] = input.deviceType;
      }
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

module.exports = new AiAdvisor();
module.exports.VERDICT_FIELD = VERDICT_FIELD;
module.exports.REASON_FIELD = REASON_FIELD;
