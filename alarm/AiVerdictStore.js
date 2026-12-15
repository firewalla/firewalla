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
const AsyncLock = require('../vendor_lib/async-lock');
const ipUtil = require('../util/IPUtil.js');
const fc = require('../net2/config.js');
const rclient = require('../util/redis_manager.js').getRedisClient();

const VERDICT_KEY_PREFIX = 'ai:verdict:';
const DEFAULT_VERDICT_TTL = 7 * 86400;
// what the LLM kept from the owner, newest first, for a person or a device review to check
const HELD_BACK_KEY = 'ai:suppressed';
const HELD_BACK_MAX = 200;

// one writer per pattern, so a verdict is compared with the saved one and written in one step
const saveLock = new AsyncLock();

// What the LLM concluded about signals, kept on the box so the same question is not asked twice.
// A signal is one alarm or one ACA finding; its pattern names it without the device, so a verdict holds for every device of that type.
// A verdict is { value: 'real' | 'noise', reason }.
class AiVerdictStore {

  // ---- patterns ----

  // source|signal|destination|port|device type, an absent part left empty
  buildPattern(source, signal, dest, port, deviceType) {
    const parts = [source, signal || '', String(dest || '').toLowerCase(), port || '', deviceType || 'unknown'];
    return parts.join('|');
  }

  // the source is the alarm type, the signal its Zeek notice or IDS signature
  patternOfAlarm(alarm, deviceType) {
    const signal = alarm['p.noticeType'] || alarm['p.suricata.signatureId'];
    const dest = alarm['p.dest.name'] || alarm['p.dest.ip'];
    return this.buildPattern(alarm.type, signal, dest, alarm['p.dest.port'], deviceType);
  }

  // the signal is the detector that found it
  patternOfFinding(finding, deviceType) {
    return this.buildPattern('ALARM_ACA', finding.type, finding.domain || finding.dst, finding.dst_p, deviceType);
  }

  // noise is kept only about one public destination: without one it would hide a whole kind of signal on every device of the type
  canKeepNoise(pattern) {
    const dest = pattern.split('|')[2];
    if (!dest) {
      return false;
    }
    if (net.isIP(dest) !== 0) {
      return ipUtil.isPublic(dest);
    }
    return true;
  }

  // ---- verdicts ----

  // the saved verdict, counted as used once more, or null
  async get(pattern) {
    const key = `${VERDICT_KEY_PREFIX}${pattern}`;
    const saved = await rclient.hgetallAsync(key);
    if (!saved || !saved.verdict) {
      return null;
    }
    const hits = await rclient.hincrbyAsync(key, 'hits', 1);
    return { value: saved.verdict, reason: saved.reason, hits: hits };
  }

  // 'real', 'noise' or null, without counting it as used
  async peek(pattern) {
    return rclient.hgetAsync(`${VERDICT_KEY_PREFIX}${pattern}`, 'verdict');
  }

  // returns the verdict that now stands for the pattern; askedBy is the kind of question that gave it
  async save(pattern, verdict, askedBy) {
    if (verdict.value === 'noise' && !this.canKeepNoise(pattern)) {
      log.info(`Not keeping noise on ${pattern}, it names no public destination`);
      return verdict;
    }
    const key = `${VERDICT_KEY_PREFIX}${pattern}`;
    return saveLock.acquire(pattern, async () => {
      const saved = await rclient.hgetallAsync(key);
      // a missed attack costs more than an extra alarm, so real is never replaced by noise
      if (saved && saved.verdict === 'real' && verdict.value === 'noise') {
        log.info(`Keep the saved real verdict on ${pattern} over noise from ${askedBy}`);
        return { value: saved.verdict, reason: saved.reason };
      }
      await rclient.hmsetAsync(key, 'verdict', verdict.value, 'reason', verdict.reason, 'by', askedBy, 'ts', String(Date.now() / 1000), 'hits', '0');
      await rclient.expireAsync(key, this.getVerdictTtl());
      return verdict;
    });
  }

  getVerdictTtl() {
    const settings = fc.getConfig().aiAdvisor || {};
    return settings.verdictTtl || DEFAULT_VERDICT_TTL;
  }

  // ---- held back ----

  async recordHeldBack(pattern, mac, reason) {
    const entry = { ts: Date.now() / 1000, device: mac, pattern: pattern, reason: reason };
    await rclient.lpushAsync(HELD_BACK_KEY, JSON.stringify(entry));
    await rclient.ltrimAsync(HELD_BACK_KEY, 0, HELD_BACK_MAX - 1);
    await rclient.expireAsync(HELD_BACK_KEY, this.getVerdictTtl());
  }

  // what was held back for one device since a time, newest first
  async getHeldBack(mac, since) {
    const rawEntries = await rclient.lrangeAsync(HELD_BACK_KEY, 0, -1);
    const entries = [];
    for (const raw of rawEntries) {
      const entry = JSON.parse(raw);
      if (entry.device === mac && Number(entry.ts) >= since) {
        entries.push(entry);
      }
    }
    return entries;
  }
}

module.exports = new AiVerdictStore();
