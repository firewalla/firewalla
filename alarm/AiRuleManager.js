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

const fsp = require('fs').promises;

const log = require('../net2/logger.js')(__filename);
const f = require('../net2/Firewalla.js');
const rclient = require('../util/redis_manager.js').getRedisClient();
const AsyncLock = require('../vendor_lib/async-lock');
const lock = new AsyncLock();
const ExceptionManager = require('./ExceptionManager.js');
const exceptionManager = new ExceptionManager();
const suricataControl = require('../net2/SuricataControl.js');

// every rule an LLM wrote, whatever layer it went to: id -> what it was, why, and how to take it back
const RULES_KEY = 'ai:rules';
const RULE_ID_KEY = 'ai:rule:id';
// from the packets up
const LAYERS = ['ids', 'aca_detect', 'aca_judge', 'alarm'];

// seconds a rule lives: maxAge always, so a busy rule is judged again; idle only where the box sees hits
const DAY = 86400;
const EXPIRY = {
  ids: { idle: 7 * DAY, maxAge: 30 * DAY },
  aca_detect: { maxAge: 30 * DAY },
  aca_judge: { idle: 14 * DAY, maxAge: 60 * DAY },
  alarm: { maxAge: 30 * DAY },
};

// ids: sids of LLM signatures start here, away from ET and Firewalla's own ranges
const IDS_SID_BASE = 9100000;
const IDS_SID_KEY = 'ai:rule:sid';

// aca_detect: which ignore list each detector has, besides ignore_macs that all of them have
const ACA_CONFIG_FILE = `${f.getUserConfigFolder()}/zssids-aca.json`;
const LOCK_ACA_CONFIG = 'ai_rule_aca_config';
const ACA_IGNORE_FIELDS = {
  beacon: ['ignore_names'],
  direct_ip: ['ignore_ports'],
  dns_dga: ['ignore_suffixes'],
  dns_tunnel: ['ignore_suffixes'],
};
const MAC_PATTERN = /^([0-9A-F]{2}:){5}[0-9A-F]{2}$/;

// aca_judge: read by AcaLogPlugin before its default rules
const ACA_LEARNED_RULES_KEY = 'aca:learned:rules';
const ACA_JUDGE_ACTIONS = ['alarm', 'event', 'drop'];

// Validates a rule an LLM wrote and puts it into the layer it names, keeping a record that can take it back
class AiRuleManager {

  // origin says who asked for the rules, e.g. { source: 'device_review', device: '<MAC>' }
  async applyRules(rules, origin) {
    const records = [];
    for (const rule of rules || []) {
      try {
        const record = await this.applyRule(rule, origin);
        records.push(record);
      } catch (err) {
        log.warn(`Rejected an LLM rule for layer ${rule && rule.layer}: ${err.message}`, rule);
      }
    }
    return records;
  }

  async applyRule(rule, origin) {
    if (!rule || !LAYERS.includes(rule.layer)) {
      throw new Error(`unknown layer ${rule && rule.layer}`);
    }
    if (!rule.reason) {
      throw new Error('a rule needs a reason');
    }

    const id = await rclient.incrAsync(RULE_ID_KEY);
    let applied = null;
    if (rule.layer === 'ids') {
      applied = await this.applyIdsRule(rule);
    } else if (rule.layer === 'aca_detect') {
      applied = await this.applyAcaDetectRule(rule);
    } else if (rule.layer === 'aca_judge') {
      applied = await this.applyAcaJudgeRule(rule, id);
    } else {
      applied = await this.applyAlarmRule(rule, id);
    }

    const now = Date.now() / 1000;
    const record = {
      id: id,
      layer: rule.layer,
      rule: rule,
      applied: applied,
      reason: rule.reason,
      source: origin && origin.source || null,
      device: origin && origin.device || null,
      state: 'active',
      createdAt: now,
      expiresAt: now + EXPIRY[rule.layer].maxAge,
      hits: 0,
      lastHitAt: null,
    };
    await rclient.hsetAsync(RULES_KEY, String(id), JSON.stringify(record));
    log.info(`LLM rule ${id} applied to ${rule.layer}: ${rule.reason}`, applied);
    return record;
  }

  isAiSignature(sid) {
    return Number(sid) > IDS_SID_BASE;
  }

  // a layer that sees its rule match tells it here, so an idle rule can be told from a busy one
  async recordHit(id) {
    const raw = await rclient.hgetAsync(RULES_KEY, String(id));
    if (!raw) {
      return;
    }
    const record = JSON.parse(raw);
    record.hits = (record.hits || 0) + 1;
    record.lastHitAt = Date.now() / 1000;
    await rclient.hsetAsync(RULES_KEY, String(id), JSON.stringify(record));
  }

  // an IDS alert only carries the sid, so find the rule that wrote it
  async recordIdsHit(sid) {
    const records = await this.getRules();
    for (const record of records) {
      if (record.layer === 'ids' && record.applied && Number(record.applied.sid) === Number(sid)) {
        await this.recordHit(record.id);
        return;
      }
    }
  }

  // takes out every rule past its maxAge, or idle for longer than its layer allows; returns how many went
  async expireRules() {
    const now = Date.now() / 1000;
    const records = await this.getRules();
    let removed = 0;
    for (const record of records) {
      const expiry = EXPIRY[record.layer];
      if (!expiry) {
        continue;
      }
      // records written before expiresAt existed fall back to their layer's maxAge
      let expiresAt = record.createdAt + expiry.maxAge;
      if (record.expiresAt) {
        expiresAt = record.expiresAt;
      }
      let why = null;
      if (now >= expiresAt) {
        why = 'past its expiry';
      } else if (expiry.idle) {
        const lastUsed = record.lastHitAt || record.createdAt;
        if (now - lastUsed >= expiry.idle) {
          why = `not hit for ${expiry.idle / DAY} days`;
        }
      }
      if (!why) {
        continue;
      }
      try {
        await this.removeRule(record.id);
        removed++;
        log.info(`LLM rule ${record.id} on ${record.layer} expired: ${why}`);
      } catch (err) {
        log.warn(`Failed to expire LLM rule ${record.id}`, err.message);
      }
    }
    return removed;
  }

  async getRules() {
    const rawRecords = await rclient.hgetallAsync(RULES_KEY);
    const records = [];
    if (!rawRecords) {
      return records;
    }
    for (const id of Object.keys(rawRecords)) {
      try {
        records.push(JSON.parse(rawRecords[id]));
      } catch (err) {
        log.warn(`Unreadable LLM rule record ${id}`);
      }
    }
    return records;
  }

  // takes a rule back out of its layer and drops its record
  async removeRule(id) {
    const raw = await rclient.hgetAsync(RULES_KEY, String(id));
    if (!raw) {
      return false;
    }
    const record = JSON.parse(raw);
    const applied = record.applied || {};
    if (record.layer === 'ids') {
      await fsp.unlink(applied.file).catch(() => {});
    } else if (record.layer === 'aca_detect') {
      if (!applied.existed) {
        await this.editAcaConfig(applied.detector, applied.field, applied.value, false);
      }
    } else if (record.layer === 'aca_judge') {
      await rclient.hdelAsync(ACA_LEARNED_RULES_KEY, applied.name);
    } else if (record.layer === 'alarm') {
      if (!applied.existed) {
        await exceptionManager.deleteException(applied.eid);
      }
    }
    await rclient.hdelAsync(RULES_KEY, String(id));
    log.info(`LLM rule ${id} removed from ${record.layer}`);
    return true;
  }

  // IDS: one signature per file in the LLM rules directory; the box sets msg, classtype and sid itself
  async applyIdsRule(rule) {
    let signature = String(rule.signature || '').trim();
    if (!/^alert\s+(tcp|udp|ip|http|dns|tls)\s+\S+\s+\S+\s+(->|<>)\s+\S+\s+\S+\s*\(.*\)$/.test(signature)) {
      throw new Error('not an alert signature');
    }
    // what the LLM put in these is replaced, so it cannot break Firewalla's alarm format or take a used sid
    signature = signature.replace(/\s*msg\s*:\s*"(?:[^"\\]|\\.)*"\s*;/g, '');
    signature = signature.replace(/\s*(sid|rev|classtype)\s*:[^;]*;/g, '');

    const cause = String(rule.cause || rule.reason).replace(/["\\;{}]/g, ' ').slice(0, 200);
    const msg = `{\\"description\\":\\"{{SRC}} accessed site {{DST}}, which is identified as a network trojan.\\",`
      + `\\"srcOrig\\": true,\\"alarmData\\": {\\"classtype\\":\\"trojan-activity\\",`
      + `\\"classtypeDesc\\":\\"a network trojan\\",\\"cause\\":\\"${cause}\\"}}`;
    const sid = IDS_SID_BASE + await rclient.incrAsync(IDS_SID_KEY);
    const head = signature.slice(0, signature.indexOf('(') + 1);
    let options = signature.slice(signature.indexOf('(') + 1, signature.lastIndexOf(')')).trim();
    if (options && !options.endsWith(';')) {
      options += ';';
    }
    const finalSignature = `${head}msg:"${msg}"; ${options} classtype:trojan-activity; sid:${sid}; rev:1;)`;

    const file = `${suricataControl.getAiRulesDir()}/ai_${sid}.rules`;
    await fsp.mkdir(suricataControl.getAiRulesDir(), { recursive: true });
    await fsp.writeFile(file, finalSignature + '\n', 'utf8');
    return { sid: sid, file: file };
  }

  // ACA detect: add a value to one ignore list of one detector in zssids-aca.json, which zssids reloads on change
  async applyAcaDetectRule(rule) {
    const detector = rule.detector;
    const field = rule.field;
    const allowedFields = ['ignore_macs'].concat(ACA_IGNORE_FIELDS[detector] || []);
    if (!allowedFields.includes(field)) {
      throw new Error(`detector ${detector} has no ${field}`);
    }

    let value = rule.value;
    if (field === 'ignore_ports') {
      value = Number(value);
      if (!Number.isInteger(value) || value < 1 || value > 65535) {
        throw new Error(`bad port ${rule.value}`);
      }
    } else if (field === 'ignore_macs') {
      value = String(value).toUpperCase();
      if (!MAC_PATTERN.test(value)) {
        throw new Error(`bad MAC ${rule.value}`);
      }
    } else {
      value = String(value).trim().toLowerCase();
      // a suffix, not a pattern: "*.x.com" and "x.com" mean the same to zssids
      value = value.replace(/^\*\./, '');
      if (!value.includes('.')) {
        throw new Error(`too wide a name ${rule.value}`);
      }
    }

    const existed = await this.editAcaConfig(detector, field, value, true);
    return { detector: detector, field: field, value: value, existed: existed };
  }

  // adds or removes one value of a detector's list; returns whether the value was already there
  async editAcaConfig(detector, field, value, add) {
    return lock.acquire(LOCK_ACA_CONFIG, async () => {
      const text = await fsp.readFile(ACA_CONFIG_FILE, 'utf8');
      const config = JSON.parse(text);
      if (!config.detectors || !config.detectors[detector]) {
        throw new Error(`detector ${detector} is not in ${ACA_CONFIG_FILE}`);
      }
      const detectorConfig = config.detectors[detector];
      const list = Array.isArray(detectorConfig[field]) ? detectorConfig[field] : [];
      const existed = list.includes(value);
      if (add && existed) {
        return true;
      }
      if (!add && !existed) {
        return false;
      }
      if (add) {
        list.push(value);
      } else {
        list.splice(list.indexOf(value), 1);
      }
      detectorConfig[field] = list;

      // write then rename, so zssids never reads half a file
      const tmpFile = `${ACA_CONFIG_FILE}.tmp`;
      await fsp.writeFile(tmpFile, JSON.stringify(config, null, 2) + '\n', 'utf8');
      await fsp.rename(tmpFile, ACA_CONFIG_FILE);
      return existed;
    });
  }

  // ACA judge: a match over the finding and the device, read by AcaLogPlugin before its default rules
  async applyAcaJudgeRule(rule, id) {
    const match = rule.match || {};
    if (!match['finding.type']) {
      throw new Error('match must have finding.type');
    }
    for (const path of Object.keys(match)) {
      if (!path.startsWith('finding.') && !path.startsWith('device.')) {
        throw new Error(`path ${path} is not allowed`);
      }
    }
    if (!ACA_JUDGE_ACTIONS.includes(rule.action)) {
      throw new Error(`unknown action ${rule.action}`);
    }
    if (rule.action === 'drop' && !match['device.id']) {
      throw new Error('a drop rule must match device.id');
    }

    const name = `ai_${id}`;
    // ruleId lets AcaLogPlugin report a hit back to the record
    const learnedRule = { name: name, ruleId: id, match: match, action: rule.action, reason: rule.reason };
    await rclient.hsetAsync(ACA_LEARNED_RULES_KEY, name, JSON.stringify(learnedRule));
    return { name: name };
  }

  // Alarm: an exception, the same thing a user's mute creates, so the alarm is not raised again
  async applyAlarmRule(rule, id) {
    const match = rule.match || {};
    if (!match.type) {
      throw new Error('match must have type');
    }
    if (!match['p.device.mac']) {
      throw new Error('match must have p.device.mac');
    }
    for (const key of Object.keys(match)) {
      if (key !== 'type' && !key.startsWith('p.')) {
        throw new Error(`key ${key} is not an alarm field`);
      }
    }

    // an exception expires by itself: matching skips it and ExceptionManager deletes it, the record goes in expireRules
    const now = Date.now() / 1000;
    const json = Object.assign({}, match, {
      timestamp: now,
      expireTs: now + EXPIRY.alarm.maxAge,
      'ai.rule.id': String(id),
      'ai.reason': rule.reason,
    });
    const exception = exceptionManager.jsonToException(json);
    if (!exception) {
      throw new Error('not a valid exception');
    }
    const result = await exceptionManager.checkAndSave(exception);
    return { eid: result.exception.eid, existed: result.alreadyExists === true };
  }
}

module.exports = new AiRuleManager();
