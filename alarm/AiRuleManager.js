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
const _ = require('lodash');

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

// ids: sids of LLM signatures start here, away from ET and Firewalla's own ranges
const IDS_SID_BASE = 9100000;
const IDS_SID_KEY = 'ai:rule:sid';
// quoted option values, which may hold any character, set aside before counting the rule's brackets
const IDS_QUOTED_PATTERN = /"(?:[^"\\]|\\.)*"/g;
// options that change what the IDS does with traffic instead of only alerting on it
const IDS_FORBIDDEN_OPTION_PATTERN = /(^|[(;])\s*(bypass|noalert|drop|reject|pass)\s*(;|$)|flowbits\s*:\s*noalert/i;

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
// an aca_detect name or suffix must be this specific, e.g. alive.github.com
const MIN_NAME_LABELS = 3;

// aca_judge: read by AcaLogPlugin before its default rules
const ACA_LEARNED_RULES_KEY = 'aca:learned:rules';
const ACA_JUDGE_ACTIONS = ['alarm', 'event', 'drop'];

// Validates a rule an LLM wrote and puts it into the layer it names, keeping a record that can take it back
class AiRuleManager {

  // origin says who asked: { source, device }; context is the finding's, given only when the ACA judge asks
  async applyRules(rules, origin, context) {
    const records = [];
    for (const rule of rules || []) {
      try {
        const record = await this.applyRule(rule, origin, context);
        records.push(record);
      } catch (err) {
        log.warn(`Rejected an LLM rule for layer ${rule && rule.layer}: ${err.message}`, rule);
      }
    }
    return records;
  }

  async applyRule(rule, origin, context) {
    if (!rule || !LAYERS.includes(rule.layer)) {
      throw new Error(`unknown layer ${rule && rule.layer}`);
    }
    if (!rule.reason) {
      throw new Error('a rule needs a reason');
    }
    // the LLM does not always know what the box already has, so the same rule can come twice
    const sameRecord = await this.findSameRule(rule);
    if (sameRecord) {
      throw new Error(`the box already has it as rule ${sameRecord.id}`);
    }

    const id = await rclient.incrAsync(RULE_ID_KEY);
    let applied = null;
    if (rule.layer === 'ids') {
      applied = await this.applyIdsRule(rule);
    } else if (rule.layer === 'aca_detect') {
      applied = await this.applyAcaDetectRule(rule);
    } else if (rule.layer === 'aca_judge') {
      applied = await this.applyAcaJudgeRule(rule, id, context);
    } else {
      applied = await this.applyAlarmRule(rule, id);
    }

    const record = {
      id: id,
      layer: rule.layer,
      rule: rule,
      applied: applied,
      reason: rule.reason,
      source: origin && origin.source || null,
      device: origin && origin.device || null,
      createdAt: Date.now() / 1000,
    };
    await rclient.hsetAsync(RULES_KEY, String(id), JSON.stringify(record));
    log.info(`LLM rule ${id} applied to ${rule.layer}: ${rule.reason}`, applied);
    return record;
  }

  isAiSignature(sid) {
    return Number(sid) > IDS_SID_BASE;
  }

  // the record of an earlier rule that does the same thing in the same layer, or null
  async findSameRule(rule) {
    const records = await this.getRules();
    for (const record of records) {
      if (record.layer === rule.layer && this.isSameRule(record.rule, rule)) {
        return record;
      }
    }
    return null;
  }

  // same layer assumed; what counts as the same differs per layer
  isSameRule(oldRule, newRule) {
    if (newRule.layer === 'ids') {
      // the header names who talks to whom; two signatures for the same traffic differ only in their options
      const oldHead = String(oldRule.signature || '').split('(')[0].replace(/\s+/g, ' ').trim();
      const newHead = String(newRule.signature || '').split('(')[0].replace(/\s+/g, ' ').trim();
      return oldHead === newHead;
    }
    if (newRule.layer === 'aca_detect') {
      const oldValue = String(oldRule.value).trim().toLowerCase().replace(/^\*\./, '');
      const newValue = String(newRule.value).trim().toLowerCase().replace(/^\*\./, '');
      return oldRule.detector === newRule.detector && oldRule.field === newRule.field && oldValue === newValue;
    }
    if (newRule.layer === 'aca_judge') {
      return _.isEqual(oldRule.match, newRule.match) && oldRule.action === newRule.action;
    }
    return _.isEqual(oldRule.match, newRule.match);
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
    // one rule only: outside quoted values there is exactly one option list, and nothing after it
    const unquoted = signature.replace(IDS_QUOTED_PATTERN, '""');
    if ((unquoted.match(/\(/g) || []).length !== 1 || (unquoted.match(/\)/g) || []).length !== 1 || !unquoted.endsWith(')')) {
      throw new Error('a signature must be exactly one rule');
    }
    if (IDS_FORBIDDEN_OPTION_PATTERN.test(signature)) {
      throw new Error('a signature may only alert, not bypass or silence traffic');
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
      // it holds for every device, so only a named service like alive.github.com, never a whole site like github.com that anyone can use for check-ins
      const labels = value.split('.').filter((label) => label.length > 0);
      if (labels.length < MIN_NAME_LABELS) {
        throw new Error(`too wide a name ${rule.value}, it needs at least ${MIN_NAME_LABELS} labels`);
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
  async applyAcaJudgeRule(rule, id, context) {
    const match = rule.match || {};
    if (!match['finding.type']) {
      throw new Error('match must have finding.type');
    }
    for (const path of Object.keys(match)) {
      if (!path.startsWith('finding.') && !path.startsWith('device.')) {
        throw new Error(`path ${path} is not allowed`);
      }
    }
    // a rule written for one finding has to match it, or the same finding would ask the LLM again next time
    if (context) {
      for (const path of Object.keys(match)) {
        const expected = match[path];
        const actual = _.get(context, path);
        let holds = false;
        if (Array.isArray(expected)) {
          holds = expected.includes(actual);
        } else {
          holds = expected === actual;
        }
        if (!holds) {
          throw new Error(`path ${path} does not match the finding it was written for`);
        }
      }
    }
    if (!ACA_JUDGE_ACTIONS.includes(rule.action)) {
      throw new Error(`unknown action ${rule.action}`);
    }
    if (rule.action === 'drop' && !match['device.id']) {
      throw new Error('a drop rule must match device.id');
    }

    const name = `ai_${id}`;
    const learnedRule = { name: name, match: match, action: rule.action, reason: rule.reason };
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

    const json = Object.assign({}, match, {
      timestamp: Date.now() / 1000,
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
