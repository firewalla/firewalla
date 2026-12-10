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

// Lists the issues, actions, rules and alarm verdicts an LLM left on this box, and takes one back

const USAGE = 'usage: bin/node scripts/ai_rules.js [list [issues | actions | rules | verdicts | suppressed] | remove-rule <id> | remove-action <id> | forget-verdict <pattern>]';

// keep the output to what this script prints: no node warnings, no info logs from the modules it loads
process.removeAllListeners('warning');
const log = require('../net2/logger.js')(__filename);
log.setGlobalLogLevel('error');

const rclient = require('../util/redis_manager.js').getRedisClient();
const aiRuleManager = require('../alarm/AiRuleManager.js');
const aiActionManager = require('../alarm/AiActionManager.js');

// a short local time such as 12-04 09:30
function formatTime(seconds) {
  if (!seconds) {
    return '-';
  }
  const date = new Date(seconds * 1000);
  const month = String(date.getMonth() + 1).padStart(2, '0');
  const day = String(date.getDate()).padStart(2, '0');
  const hour = String(date.getHours()).padStart(2, '0');
  const minute = String(date.getMinutes()).padStart(2, '0');
  return `${month}-${day} ${hour}:${minute}`;
}

// the device's name as the app shows it, then its MAC
async function describeDevice(mac) {
  if (!mac) {
    return 'unknown device';
  }
  const names = await rclient.hmgetAsync(`host:mac:${mac}`, 'name', 'bname');
  const name = names[0] || names[1];
  if (!name) {
    return mac;
  }
  return `${name} (${mac})`;
}

// what an aca_judge or alarm match is about, e.g. "beacon to 1.2.3.4:443"
function describeMatch(match) {
  let kind = match['finding.type'] || match['p.aca.type'] || match.type || 'finding';
  const target = match['finding.domain'] || match['finding.dst'] || match['p.dest.name'] || match['p.dest.ip'];
  const port = match['finding.dst_p'] || match['p.dest.port'];
  if (target) {
    kind = `${kind} to ${target}`;
  }
  if (port) {
    kind = `${kind}:${port}`;
  }
  return kind;
}

// what the rule makes the box do, in plain words
function describeRule(record) {
  const rule = record.rule || {};
  const applied = record.applied || {};
  if (record.layer === 'ids') {
    return `new IDS signature ${applied.sid}: ${rule.signature}`;
  }
  if (record.layer === 'aca_detect') {
    if (applied.field === 'ignore_macs') {
      return `${applied.detector}: never report this device`;
    }
    if (applied.field === 'ignore_ports') {
      return `${applied.detector}: never report port ${applied.value}`;
    }
    return `${applied.detector}: never report ${applied.value}`;
  }
  if (record.layer === 'aca_judge') {
    const actionWords = { alarm: 'keep alarming', event: 'record only, no alarm', drop: 'ignore' };
    return `${describeMatch(rule.match || {})}: ${actionWords[rule.action] || rule.action}`;
  }
  return `mute ${describeMatch(rule.match || {})}`;
}

// what the action does, in plain words
function describeAction(record) {
  if (record.action === 'pause_device') {
    return `cut this device off the internet for ${record.hours}h`;
  }
  let who = 'this device';
  if (record.scope === 'network') {
    who = 'every device';
  }
  return `block ${record.dest} for ${who}, ${record.hours}h`;
}

async function listIssues() {
  const keys = await rclient.keysAsync('device_review:reported:*');
  const issues = [];
  for (const key of keys) {
    const mac = key.substring('device_review:reported:'.length);
    const entries = await rclient.hgetallAsync(key) || {};
    for (const dest of Object.keys(entries)) {
      const issue = JSON.parse(entries[dest]);
      issue.dest = dest;
      issue.mac = mac;
      issues.push(issue);
    }
  }
  issues.sort((a, b) => a.ts - b.ts);

  console.log(`=== Issues the LLM raised as alarms, last 7 days (${issues.length}) ===`);
  for (const issue of issues) {
    console.log(`${formatTime(issue.ts)}  [${issue.severity}]  ${await describeDevice(issue.mac)}  ->  ${issue.dest}`);
    console.log(`    ${issue.what}`);
  }
  console.log('');
}

async function listActions() {
  const actions = await aiActionManager.getActions();
  actions.sort((a, b) => a.id - b.id);
  console.log(`=== Actions (${actions.length}) ===`);
  for (const record of actions) {
    // the policy is gone when it lifted itself at its time or a user deleted it in the app
    const policyExists = await rclient.existsAsync(`policy:${record.pid}`);
    let policyState = 'already lifted';
    if (policyExists === 1) {
      policyState = `active until ${formatTime(record.expiresAt)}`;
    }
    console.log(`#${record.id}  ${formatTime(record.createdAt)}  ${await describeDevice(record.device)}`);
    console.log(`    ${describeAction(record)}, policy ${record.pid} ${policyState}`);
    console.log(`    why: ${record.reason}`);
  }
  console.log('');
}

async function listRules() {
  const rules = await aiRuleManager.getRules();
  rules.sort((a, b) => a.id - b.id);

  // aca_detect and ids rules apply to every device, the others to the device they were written for
  const everyDevice = [];
  const byDevice = {};
  for (const record of rules) {
    if (record.layer === 'aca_detect' || record.layer === 'ids') {
      everyDevice.push(record);
      continue;
    }
    const mac = record.device || 'unknown';
    if (!byDevice[mac]) {
      byDevice[mac] = [];
    }
    byDevice[mac].push(record);
  }

  console.log(`=== Rules (${rules.length}) ===`);
  console.log(`--- For every device (${everyDevice.length}) ---`);
  for (const record of everyDevice) {
    console.log(`#${record.id}  [${record.layer}]  ${describeRule(record)}`);
    console.log(`    why: ${record.reason}`);
  }
  for (const mac of Object.keys(byDevice)) {
    console.log(`--- ${await describeDevice(mac)} (${byDevice[mac].length}) ---`);
    for (const record of byDevice[mac]) {
      console.log(`#${record.id}  [${record.layer}]  ${describeRule(record)}`);
      console.log(`    why: ${record.reason}`);
    }
  }
}

// the LLM's verdict on each alarm pattern, used for every device until it expires
async function listVerdicts() {
  const keys = await rclient.keysAsync('ai:verdict:*');
  const verdicts = [];
  for (const key of keys) {
    const verdict = await rclient.hgetallAsync(key);
    if (!verdict) {
      continue;
    }
    verdict.pattern = key.substring('ai:verdict:'.length);
    verdict.ttl = await rclient.ttlAsync(key);
    verdicts.push(verdict);
  }
  verdicts.sort((a, b) => Number(a.ts) - Number(b.ts));

  console.log(`=== Alarm verdicts (${verdicts.length}) ===`);
  for (const verdict of verdicts) {
    const daysLeft = Math.round(verdict.ttl / 86400 * 10) / 10;
    console.log(`${formatTime(Number(verdict.ts))}  [${verdict.verdict}]  ${verdict.pattern}  used ${verdict.hits} times, ${daysLeft} days left`);
    console.log(`    why: ${verdict.reason}`);
  }
  console.log('');
}

// the alarms the user did not see because the LLM judged them noise
async function listSuppressed() {
  const entries = await rclient.lrangeAsync('ai:suppressed', 0, -1);
  console.log(`=== Alarms kept from the user, newest first (${entries.length}) ===`);
  for (const raw of entries) {
    const entry = JSON.parse(raw);
    console.log(`${formatTime(entry.ts)}  ${entry.type}  ${await describeDevice(entry.device)}  ->  ${entry.dest}`);
    console.log(`    why: ${entry.reason}`);
  }
  console.log('');
}

// section is one of issues, actions, rules, verdicts or suppressed; without it, all of them
async function list(section) {
  if (!section || section === 'issues') {
    await listIssues();
  }
  if (!section || section === 'actions') {
    await listActions();
  }
  if (!section || section === 'rules') {
    await listRules();
  }
  if (!section || section === 'verdicts') {
    await listVerdicts();
  }
  if (!section || section === 'suppressed') {
    await listSuppressed();
  }
}

async function main() {
  const command = process.argv[2] || 'list';
  const id = process.argv[3];

  if (command === 'list') {
    await list(id);
    return;
  }
  if (command === 'remove-rule' && id) {
    const removed = await aiRuleManager.removeRule(id);
    if (removed) {
      console.log(`Rule ${id} removed`);
    } else {
      console.log(`No rule ${id}`);
    }
    return;
  }
  if (command === 'remove-action' && id) {
    const removed = await aiActionManager.removeAction(id);
    if (removed) {
      console.log(`Action ${id} removed`);
    } else {
      console.log(`No action ${id}`);
    }
    return;
  }
  if (command === 'forget-verdict' && id) {
    // the next alarm of the pattern asks the LLM again
    const removed = await rclient.unlinkAsync(`ai:verdict:${id}`);
    if (removed) {
      console.log(`Verdict on ${id} forgotten`);
    } else {
      console.log(`No verdict on ${id}`);
    }
    return;
  }
  console.log(USAGE);
}

main().then(() => {
  process.exit(0);
}).catch((err) => {
  console.error(err.message);
  process.exit(1);
});
