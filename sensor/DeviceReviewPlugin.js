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
const Sensor = require('./Sensor.js').Sensor;
const rclient = require('../util/redis_manager.js').getRedisClient();
const sclient = require('../util/redis_manager.js').getSubscriptionClient();
const AsyncLock = require('../vendor_lib/async-lock');
const lock = new AsyncLock();
const Alarm = require('../alarm/Alarm.js');
const AM2 = require('../alarm/AlarmManager2.js');
const am2 = new AM2();
const HostManager = require('../net2/HostManager.js');
const hostManager = new HostManager();
const aiAdvisor = require('../alarm/AiAdvisor.js');
const aiCloud = require('../alarm/AiCloud.js');
const aiVerdictStore = require('../alarm/AiVerdictStore.js');
const aiRuleManager = require('../alarm/AiRuleManager.js');
const aiActionManager = require('../alarm/AiActionManager.js');
const sysManager = require('../net2/SysManager.js');
const deviceReviewSummary = require('./DeviceReviewSummary.js');

// publish a MAC to review that device now, or anything else to run a round now
const RUN_CHANNEL = 'device_review:run';
const LAST_REVIEW_KEY_PREFIX = 'device_review:last:';
// what reviews called real and showed the owner for a device, one field per destination, read back by DeviceReviewSummary as history
const REPORTED_KEY_PREFIX = 'device_review:reported:';
const RECENT_FINDINGS_KEY_PREFIX = 'aca:findings:';
const ALARM_TYPE = 'ai_review';
// ends every action alarm
const UNDO_SENTENCE = 'Delete the rule in the app to undo it.';
const LOCK_ROUND = 'device_review_round';

const IOT_TYPES = ['camera', 'tv', 'printer', 'smart speaker', 'appliance', 'iot_default'];
const MAC_PATTERN = /^([0-9A-F]{2}:){5}[0-9A-F]{2}$/;

const DEFAULTS = {
  interval: 3600,
  minDevicesPerRound: 3,
  // caps the LLM calls of one round on a network with many devices
  maxDevicesPerRound: 20,
  windowHours: 6,
  topCount: 20,
  reviewCooldown: 86400,
  // a device reviewed lately is reviewed again this soon at the earliest, once it has new signals
  minReviewGap: 3600,
  // finding kinds that count as a new signal; alarms of any security kind count too
  recheckFindingTypes: ['exec_download', 'c2_destination', 'dns_dga', 'dns_tunnel'],
  // finding kinds that rarely happen and matter when they do: all of them go into the summary, up to keyFindingsMax
  keyFindingTypes: ['exec_download', 'c2_destination', 'dns_dga', 'dns_tunnel', 'brute_force', 'fan_out', 'arp_spoof', 'rogue_dhcp', 'rogue_dns'],
  keyFindingsMax: 20,
  // every other kind, like tls_fingerprint or beacon, only shows its newest few and a count
  otherFindingsPerType: 3,
  reportedTtl: 604800,
};

// Every hour, picks a few devices, sums up what each did lately and asks an LLM whether anything looks wrong
class DeviceReviewPlugin extends Sensor {
  getSettings() {
    return Object.assign({}, DEFAULTS, this.config);
  }

  async run() {
    const settings = this.getSettings();
    setInterval(() => {
      this.runRound().catch((err) => {
        log.error('Device review round failed', err);
      });
    }, settings.interval * 1000);

    // for easy test
    sclient.on('message', (channel, message) => {
      if (channel !== RUN_CHANNEL) {
        return;
      }
      const mac = (message || '').toUpperCase();
      let job = null;
      if (MAC_PATTERN.test(mac)) {
        job = this.reviewDevice(mac);
      } else {
        job = this.runRound();
      }
      job.catch((err) => {
        log.error('Device review on request failed', err);
      });
    });
    sclient.subscribe(RUN_CHANNEL);
  }

  async runRound() {
    // a round can take minutes; one asked for meanwhile is skipped, not queued, so rounds never pile up
    if (lock.isBusy(LOCK_ROUND)) {
      log.info('Skip a device review round, the last one is still running');
      return;
    }
    await lock.acquire(LOCK_ROUND, async () => {
      const macs = await this.pickDevices();
      log.info(`Device review round on ${macs.length} devices: ${macs.join(', ')}`);
      for (const mac of macs) {
        await this.reviewDevice(mac).catch((err) => {
          log.warn(`Failed to review ${mac}`, err.message);
        });
      }
    });
  }

  // devices not reviewed lately, and devices reviewed lately that show new signals since; new signals first, then recent findings, then IoT
  async pickDevices() {
    const settings = this.getSettings();
    const now = Date.now() / 1000;
    // getActiveHosts covers 7 days, but a review only reads the last windowHours, so a device quiet since then would only take a slot
    const windowStart = now - settings.windowHours * 3600;
    const activeHosts = [];
    for (const host of hostManager.getActiveHosts()) {
      if (Number(host.o.lastActiveTimestamp) < windowStart) {
        continue;
      }
      // the box itself is in the host table too, but a review reads the traffic the box forwards for a device, never the box's own
      if (sysManager.isMyMac(host.o.mac)) {
        continue;
      }
      activeHosts.push(host);
    }
    const newestAlarmTimes = await this.getNewestSecurityAlarmTimes(settings.reviewCooldown);
    const candidates = [];
    let recheckCount = 0;
    for (const host of activeHosts) {
      const mac = host.o.mac;
      let score = 0;
      const lastReview = await rclient.getAsync(`${LAST_REVIEW_KEY_PREFIX}${mac}`);
      if (lastReview) {
        const lastReviewTime = Number(lastReview);
        if (now - lastReviewTime < settings.minReviewGap) {
          continue;
        }
        const newestAlarmTime = newestAlarmTimes.get(mac) || 0;
        const newestFindingTime = await this.getNewestFindingTime(mac, settings.recheckFindingTypes);
        if (newestAlarmTime <= lastReviewTime && newestFindingTime <= lastReviewTime) {
          continue;
        }
        // something new happened on a device already reviewed, it goes before the ones waiting for their daily turn
        score += 4;
        recheckCount++;
      }
      const findingCount = await rclient.llenAsync(`${RECENT_FINDINGS_KEY_PREFIX}${mac}`);
      if (findingCount > 0) {
        score += 2;
      }
      if (IOT_TYPES.includes(aiAdvisor.getDeviceType(host))) {
        score += 1;
      }
      candidates.push({ mac: mac, score: score });
    }
    candidates.sort((a, b) => b.score - a.score);

    // enough devices per round to review every active device once within the review cooldown
    const roundsPerCooldown = settings.reviewCooldown / settings.interval;
    let perRound = Math.ceil(activeHosts.length / roundsPerCooldown);
    perRound = Math.max(perRound, settings.minDevicesPerRound);
    perRound = Math.min(perRound, settings.maxDevicesPerRound);
    log.info(`${activeHosts.length} active devices, ${candidates.length} to review (${recheckCount} with new signals), ${perRound} per round`);
    return candidates.slice(0, perRound).map((candidate) => candidate.mac);
  }

  // the time of each device's newest security alarm, leaving out the alarms reviews raise themselves
  async getNewestSecurityAlarmTimes(seconds) {
    const alarms = await am2.loadRecentAlarmsAsync(seconds);
    const newestTimes = new Map();
    for (const alarm of alarms) {
      if (!alarm || !alarm.isSecurityAlarm()) {
        continue;
      }
      if (alarm['p.aca.type'] === ALARM_TYPE) {
        continue;
      }
      const mac = alarm['p.device.mac'];
      const time = Number(alarm.timestamp);
      if (!mac || !time) {
        continue;
      }
      if (time > (newestTimes.get(mac) || 0)) {
        newestTimes.set(mac, time);
      }
    }
    return newestTimes;
  }

  // the time of the device's newest finding of one of the given kinds, 0 when there is none
  async getNewestFindingTime(mac, types) {
    // newest first, as AcaLogPlugin pushes them
    const rawFindings = await rclient.lrangeAsync(`${RECENT_FINDINGS_KEY_PREFIX}${mac}`, 0, -1);
    for (const raw of rawFindings) {
      const finding = JSON.parse(raw);
      if (types.includes(finding.type)) {
        return Number(finding.ts) || 0;
      }
    }
    return 0;
  }

  async reviewDevice(mac) {
    // without it the device would be marked reviewed without being asked about
    if (!aiCloud.isReady()) {
      log.verbose(`Skip review of ${mac}, the LLM advisor is off or the box has no cloud token`);
      return;
    }
    const settings = this.getSettings();
    const host = await hostManager.getIdentityOrHost(mac);
    if (!host) {
      log.info(`Skip review of ${mac}, unknown device`);
      return;
    }

    // 1. Sum up what the device did
    const built = await deviceReviewSummary.build(host, settings);
    const summary = built.summary;
    // set before asking, so a slow or failed answer does not make the next round pick it again
    await rclient.setAsync(`${LAST_REVIEW_KEY_PREFIX}${mac}`, String(Date.now() / 1000), 'EX', settings.reviewCooldown);
    if (summary.traffic.totals.conns === 0) {
      log.info(`Skip review of ${mac}, no connections in the last ${settings.windowHours} hours`);
      return;
    }
    // nothing tagged and no detector finding: almost always a normal device, not worth an LLM call
    if (summary.traffic.flaggedCount === 0 && summary.signals.aca.length === 0) {
      log.info(`Skip review of ${mac}, nothing flagged among ${summary.traffic.totals.destinations} destinations`);
      return;
    }

    // 2. Ask the LLM
    log.info(`Ask the LLM to review ${mac}: ${summary.traffic.totals.destinations} destinations, ${summary.traffic.flaggedCount} flagged`);
    const answer = await aiCloud.ask(aiCloud.REVIEW_QUESTION, mac, { summary: summary });
    if (!answer) {
      return;
    }

    // 3. Rules and actions: a normal device can still teach a detector what to leave alone
    const origin = { source: 'device_review', device: mac };
    const ruleRecords = await aiRuleManager.applyRules(answer.rules, origin);
    const actionRecords = await aiActionManager.applyActions(answer.actions, origin);
    log.info(`LLM review of ${mac}: ${answer.verdict}, applied ${ruleRecords.length} of ${(answer.rules || []).length} rules, took ${actionRecords.length} of ${(answer.actions || []).length} actions`);

    // 4. Verdicts on signals: kept so the judges of single alarms and findings reuse them, and a real one is shown to the owner
    const counts = await this.applySignalVerdicts(host, answer.signals, built.signals, settings);
    log.info(`LLM review of ${mac}: kept ${counts.kept} of ${(answer.signals || []).length} verdicts on signals, showed the owner ${counts.shown}`);

    // 5. Tell the owner what Firewalla did
    await this.announceActions(host, actionRecords);
  }

  // signalVerdicts is the LLM's [{ id, verdict, reason, severity }]; signals says what each id is: { pattern, kind, dest }
  async applySignalVerdicts(host, signalVerdicts, signals, settings) {
    const mac = host.o.mac;
    const reportedKey = `${REPORTED_KEY_PREFIX}${mac}`;
    const counts = { kept: 0, shown: 0 };
    for (const signalVerdict of signalVerdicts || []) {
      const signal = signals.get(signalVerdict.id);
      if (!signal || !['real', 'noise'].includes(signalVerdict.verdict)) {
        log.info(`Skip a review verdict on ${signalVerdict.id}, it names no signal of the summary or is neither real nor noise`);
        continue;
      }
      const verdict = { value: signalVerdict.verdict, reason: String(signalVerdict.reason || '') };
      if (verdict.value === 'noise' && !aiVerdictStore.canKeepNoise(signal.pattern)) {
        continue;
      }
      const standing = await aiVerdictStore.save(signal.pattern, verdict, aiCloud.REVIEW_QUESTION);
      if (standing === verdict) {
        counts.kept++;
      }
      // an alarm the owner has seen already needs no second one
      if (verdict.value !== 'real' || signal.kind === 'alarm') {
        continue;
      }

      // one alarm per subject: the alarm dedup drops the same one again within the hour
      const subject = signal.dest || signal.pattern;
      const severity = signalVerdict.severity || 'medium';
      const sent = await this.sendAlarm(host, signal.dest, verdict.reason, severity, `device_review:${mac}:${subject}`, signal.pattern);
      if (!sent) {
        continue;
      }
      counts.shown++;
      // kept as history for later reviews
      const record = { what: verdict.reason, severity: severity, ts: Date.now() / 1000 };
      await rclient.hsetAsync(reportedKey, subject, JSON.stringify(record));
      await rclient.expireAsync(reportedKey, settings.reportedTtl);
    }
    return counts;
  }

  // each action Firewalla took gets its own alarm, so the user knows what changed and how to undo it
  async announceActions(host, actionRecords) {
    for (const action of actionRecords) {
      const message = `${this.describeAction(action)} ${UNDO_SENTENCE}`;
      await this.sendAlarm(host, action.dest, message, 'high', `device_review:action:${action.id}`);
    }
  }

  // one sentence for the user on what Firewalla did
  describeAction(action) {
    if (action.action === 'block_destination' && action.scope === 'network') {
      return `Firewalla blocked every device from reaching ${action.dest} for ${action.hours} hours.`;
    }
    if (action.action === 'block_destination') {
      return `Firewalla blocked this device from reaching ${action.dest} for ${action.hours} hours.`;
    }
    return `Firewalla paused this device's internet access for ${action.hours} hours.`;
  }

  // dest is where the device went, or null; message is what the user reads; dedup keeps one alarm per subject;
  // pattern is the verdict the alarm shows, absent for an alarm about an action
  async sendAlarm(host, dest, message, severity, dedup, pattern) {
    if (!am2.isCyberSecurityEnabled()) {
      return false;
    }
    const mac = host.o.mac;
    const deviceFields = await am2.getDeviceAlarmFields({ ip: host.o.ipv4Addr, mac: mac, withIntf: true });
    if (!deviceFields) {
      log.info(`Skip the review alarm of ${mac}, no device fields`);
      return false;
    }

    const payload = Object.assign({}, deviceFields, {
      'p.aca.type': ALARM_TYPE,
      'p.aca.message': message,
      'p.aca.rule': 'device_review',
      'p.aca.evidence': JSON.stringify({ severity: severity, dest: dest }),
      'p.aca.dedup': dedup,
      // the device may already be blocked from the destination, by an action of this same review
      'p.aca.skipPolicyMatch': true,
    });
    if (pattern) {
      payload[aiAdvisor.VERDICT_FIELD] = 'real';
      payload[aiAdvisor.REASON_FIELD] = message;
      payload[aiAdvisor.PATTERN_FIELD] = pattern;
    }
    if (net.isIP(dest)) {
      payload['p.dest.ip'] = dest;
    } else if (dest) {
      payload['p.dest.name'] = dest;
    }

    const alarm = new Alarm.AcaAlarm(Date.now() / 1000, deviceFields['p.device.ip'], payload);
    const saved = await am2.enqueueAlarm(alarm);
    if (!saved) {
      log.warn(`Failed to enqueue the review alarm of ${mac} about ${dest}`);
      return false;
    }
    log.info(`Alarm ${ALARM_TYPE} of ${mac} about ${dest}: ${message}`);
    return true;
  }
}

module.exports = DeviceReviewPlugin;
