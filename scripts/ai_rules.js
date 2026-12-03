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

// Lists the rules and actions an LLM left on this box, and takes one back by id

const USAGE = 'usage: bin/node scripts/ai_rules.js [list | remove-rule <id> | remove-action <id>]';

const rclient = require('../util/redis_manager.js').getRedisClient();
const aiRuleManager = require('../alarm/AiRuleManager.js');
const aiActionManager = require('../alarm/AiActionManager.js');

function formatTime(seconds) {
  if (!seconds) {
    return '-';
  }
  return new Date(seconds * 1000).toLocaleString();
}

// what the rule put into its layer, in one line
function describeRule(record) {
  const rule = record.rule || {};
  const applied = record.applied || {};
  if (record.layer === 'ids') {
    return `signature sid ${applied.sid}: ${rule.signature}`;
  }
  if (record.layer === 'aca_detect') {
    let note = '';
    if (applied.existed) {
      note = ' (was already there)';
    }
    return `${applied.detector}.${applied.field} += ${applied.value}${note}`;
  }
  if (record.layer === 'aca_judge') {
    return `${applied.name}: ${JSON.stringify(rule.match)} -> ${rule.action}`;
  }
  return `exception ${applied.eid}: ${JSON.stringify(rule.match)}`;
}

// what the action does, in one line
function describeAction(record) {
  if (record.action === 'pause_device') {
    return `pause ${record.device} for ${record.hours}h`;
  }
  let who = record.device;
  if (record.scope === 'network') {
    who = 'every device';
  }
  return `block ${record.dest} for ${who}, ${record.hours}h`;
}

async function list() {
  const rules = await aiRuleManager.getRules();
  rules.sort((a, b) => a.id - b.id);
  console.log(`Rules (${rules.length}):`);
  for (const record of rules) {
    console.log(`  #${record.id} [${record.layer}] ${describeRule(record)}`);
    console.log(`      from ${record.source || '-'} on ${record.device || '-'} at ${formatTime(record.createdAt)}`);
    console.log(`      why: ${record.reason}`);
  }

  const actions = await aiActionManager.getActions();
  actions.sort((a, b) => a.id - b.id);
  console.log(`Actions (${actions.length}):`);
  for (const record of actions) {
    // the policy is gone when it lifted itself at its time or a user deleted it in the app
    const policyExists = await rclient.existsAsync(`policy:${record.pid}`);
    let policyState = 'gone';
    if (policyExists === 1) {
      policyState = 'active';
    }
    console.log(`  #${record.id} ${describeAction(record)}, policy ${record.pid} ${policyState}, until ${formatTime(record.expiresAt)}`);
    console.log(`      from ${record.source || '-'} at ${formatTime(record.createdAt)}`);
    console.log(`      why: ${record.reason}`);
  }
}

async function main() {
  const command = process.argv[2] || 'list';
  const id = process.argv[3];

  if (command === 'list') {
    await list();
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
  console.log(USAGE);
}

main().then(() => {
  process.exit(0);
}).catch((err) => {
  console.error(err.message);
  process.exit(1);
});
