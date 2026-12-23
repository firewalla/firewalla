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

// Links the action history rows one user action sent (firecommit#3550). A row that joins a group gets
// action.group.anchor, the ts of the row the group is named after; an anchor that rows may come before
// lists them in action.group.followers. Readers join every row linked either way into one group.
// The links are made when a row is saved, from the rows of the same phone before it: rules in
// action_group_rules.json (replaced as a whole by config actionGroupRules), and the rows between the
// App's activity:begin and activity:end.

const _ = require('lodash');
const log = require('../net2/logger.js')(__filename);
const fc = require('../net2/config.js');
const shipped = require('./action_group_rules.json');

const VERSION = 1;
const MAX_ROWS = 500; // per phone, a bulk change is not worth more

// values at a path from the row: `[]` takes every element, `*` every value, `<path>:after(<prefix>)` the
// rest of each string value that starts with prefix
function values(row, path) {
  const after = /^(.*):after\((.*)\)$/.exec(path);
  if (after) return values(row, after[1]).filter(v => _.isString(v) && v.startsWith(after[2])).map(v => v.substring(after[2].length));
  let current = [row];
  for (const seg of path.split('.')) {
    const each = seg.endsWith('[]');
    const key = each ? seg.slice(0, -2) : seg;
    let next = [];
    for (const c of current) {
      if (!_.isObject(c)) continue;
      if (key === '*') next.push(...Object.values(c));
      else if (_.has(c, key)) next.push(c[key]);
    }
    if (each) next = _.flatten(next.filter(Array.isArray));
    current = next;
  }
  return current.filter(v => !_.isNil(v));
}

function checkPath(path) {
  if (!_.isString(path) || !path || (path.includes('(') && !/^[^()]+:after\([^()]*\)$/.test(path)))
    throw new Error(`unsupported path ${path}`);
}

// link values are compared as strings, a device's tags are numbers and objectId.uid a string
const same = (a, b) => !_.isObject(a) && !_.isObject(b) && String(a) === String(b);

const VALUE_OPS = {
  eq: (vs, arg) => vs.some(v => _.isObject(arg) ? _.isEqual(v, arg) : same(v, arg)),
  ne: (vs, arg) => !vs.some(v => _.isObject(arg) ? _.isEqual(v, arg) : same(v, arg)),
  in: (vs, arg) => _.isArray(arg) && vs.some(v => arg.some(a => same(v, a))),
  prefix: (vs, arg) => vs.some(v => _.isString(v) && v.startsWith(arg)),
  exists: (vs, arg) => (vs.length > 0) === Boolean(arg),
  contains: (vs, arg) => vs.some(v => _.isString(v) ? v.includes(arg) : _.isArray(v) && v.some(e => same(e, arg))),
};

// a matcher as a function of a row; an unknown field or operator throws, so the rule is skipped
function matcher(spec) {
  if (!_.isPlainObject(spec)) throw new Error('matcher is not an object');
  const tests = [];
  for (const [field, arg] of Object.entries(spec)) {
    if (field === 'action') {
      for (const key of Object.keys(arg)) if (!['mtype', 'item'].includes(key)) throw new Error(`unsupported action.${key}`);
      const items = _.castArray(arg.item || []);
      // a row saved before the box recorded action.mtype is matched on its item alone
      tests.push(row => (!arg.mtype || !row.action.mtype || row.action.mtype === arg.mtype) && (!items.length || items.includes(row.action.item)));
    } else if (field === 'target') {
      for (const key of Object.keys(arg)) if (!['eq', 'prefix'].includes(key)) throw new Error(`unsupported target.${key}`);
      tests.push(row => (_.isNil(arg.eq) || row.target === arg.eq) && (_.isNil(arg.prefix) || (_.isString(row.target) && row.target.startsWith(arg.prefix))));
    } else if (field === 'value') {
      for (const [path, cond] of Object.entries(arg)) {
        checkPath(path);
        for (const [op, opArg] of Object.entries(cond)) {
          if (!_.has(VALUE_OPS, op)) throw new Error(`unsupported operator ${op}`);
          tests.push(row => VALUE_OPS[op](values(row, path), opArg));
        }
      }
    } else if (field === 'diffHas') {
      const keys = _.castArray(arg);
      // a policy set's diff lists its changed keys, a network save's has its changed sections
      tests.push(row => { const diff = row.diff; const has = _.isArray(diff) ? diff : _.isPlainObject(diff) ? Object.keys(diff) : []; return keys.some(k => has.includes(k)) });
    } else throw new Error(`unsupported matcher ${field}`);
  }
  return row => tests.every(t => t(row));
}

function compileRule(r) {
  if (!_.isPlainObject(r) || !r.id || !_.isArray(r.followers) || !r.followers.length) throw new Error('incomplete rule');
  if (!(Number(r.windowSec) > 0)) throw new Error('no windowSec');
  const link = _.castArray(r.link || []);
  for (const l of link) { checkPath(l.anchor); checkPath(l.follower) }
  // without any tie a rule would join every row in its window
  if (!link.length && !r.sameId && !r.adjacent) throw new Error('no link, sameId or adjacent');
  return { id: String(r.id), anchor: matcher(r.anchor), followers: r.followers.map(matcher), link,
    sameId: Boolean(r.sameId), adjacent: Boolean(r.adjacent), before: Boolean(r.before), windowSec: Number(r.windowSec) };
}

class ActionGrouper {
  constructor() {
    this.phones = new Map();
    this.compiledFrom = null;
    this.conf = null;
  }

  // the rules in use: config actionGroupRules when it is a version this box knows, the shipped file otherwise
  config() {
    const custom = fc.getConfig().actionGroupRules;
    const source = _.isPlainObject(custom) && custom.version === VERSION && _.isArray(custom.rules) ? custom : shipped;
    if (source === this.compiledFrom) return this.conf;
    const rules = [];
    for (const r of source.rules) {
      try { rules.push(compileRule(r)) } catch (err) { log.warn('Skip action group rule', r && r.id, err.message) }
    }
    const automatic = [];
    for (const m of _.castArray(source.automatic || [])) {
      try { automatic.push(matcher(m)) } catch (err) { log.warn('Skip automatic action matcher', err.message) }
    }
    const activity = Object.assign({}, shipped.activity, source.activity);
    this.compiledFrom = source;
    this.conf = { rules, automatic, activity, keepSec: _.max(rules.map(r => r.windowSec)) || 0 };
    log.info(`Action group rules: ${rules.length} of ${source.rules.length}, ${source === shipped ? 'shipped' : 'from config'}`);
    return this.conf;
  }

  // how far back load() has to read to rebuild the open groups and activities after a restart
  lookbackSec() {
    const conf = this.config();
    return Math.max(conf.keepSec, _.max(Object.values(conf.activity.maxSec || {})) || 0);
  }

  // replays saved rows, oldest first, without changing them
  load(rows) {
    for (const row of rows) {
      const copy = _.cloneDeep(row);
      if (_.isPlainObject(copy.action)) { delete copy.action.group; delete copy.action.automatic }
      try { this.group(copy) } catch (err) { }
    }
  }

  phone(eid) {
    if (!this.phones.has(eid)) this.phones.set(eid, { rows: [], activity: null, closed: new Map() });
    return this.phones.get(eid);
  }

  closeActivity(phone) {
    if (!phone.activity) return;
    // an end sent late, after the App restarts, still finds it
    phone.closed.set(phone.activity.activityId, phone.activity);
    phone.activity = null;
  }

  // sets row.action.group (and action.automatic) from the rows of the same phone before it; rows come in ts order
  group(row) {
    const eid = _.get(row, 'appInfo.eid');
    if (!eid || !_.isPlainObject(row.action) || row.action.autoTriggered) return;
    const conf = this.config();
    const ts = Number(row.ts);
    const phone = this.phone(eid);
    const item = row.action.item;

    const forget = ts - Math.max(conf.keepSec, 0);
    while (phone.rows.length && (phone.rows[0].ts < forget || phone.rows.length >= MAX_ROWS)) phone.rows.shift();
    // an end the App sends on its next launch, after the box closed the activity
    for (const [id, a] of phone.closed) if (a.deadline + 3600 < ts) phone.closed.delete(id);
    const act = phone.activity;
    if (act && (ts > act.deadline || ts - act.lastTs > conf.activity.idleSec)) this.closeActivity(phone);

    // the App sends these without a tap, they never join a user's group
    if (conf.automatic.some(m => m(row))) {
      row.action.automatic = true;
      return;
    }

    const entry = { row, ts, id: row.id, root: ts };
    const value = _.isPlainObject(row.action.value) ? row.action.value : {};
    if (item === 'activity:begin') {
      this.closeActivity(phone);
      if (row.success !== false && !_.isNil(value.activityId)) {
        const maxSec = _.get(conf.activity, ['maxSec', value.kind]) || _.get(conf.activity, ['maxSec', 'default']) || 1200;
        phone.activity = { ts, activityId: String(value.activityId), kind: String(value.kind || ''), deadline: ts + maxSec, lastTs: ts };
      }
      phone.rows.push(entry);
      return;
    }
    if (item === 'activity:end') {
      const id = String(value.activityId);
      const a = phone.activity && phone.activity.activityId === id ? phone.activity : phone.closed.get(id);
      // an end without its begin is ignored, it is no part of another flow
      if (!a) return;
      row.action.group = { anchor: a.ts, rule: `activity:${a.kind}` };
      entry.root = a.ts;
      if (a === phone.activity) phone.activity = null;
      phone.closed.delete(id);
      phone.rows.push(entry);
      return;
    }
    if (phone.activity) {
      row.action.group = { anchor: phone.activity.ts, rule: `activity:${phone.activity.kind}` };
      phone.activity.lastTs = ts;
      entry.root = phone.activity.ts;
      phone.rows.push(entry);
      return;
    }

    const rows = phone.rows;
    const prev = _.last(rows);
    const linked = (rule, anchorRow, followerRow) => rule.link.some(l => {
      const anchorValues = values(anchorRow, l.anchor);
      return values(followerRow, l.follower).some(v => anchorValues.some(a => same(a, v)));
    });
    // a rule links rows before this one, after a clock stepped back a cached row can be later; a row of an
    // activity or a marker stays with its activity
    const usable = (r) => r.ts <= ts && !_.startsWith(r.row.action.item, 'activity:') && !_.startsWith(_.get(r.row, 'action.group.rule'), 'activity:');

    // the first rule in file order that links this row, as a follower of an anchor before it, or as an
    // anchor that rows came before
    for (const rule of conf.rules) {
      let anchor = null;
      if (rule.followers.some(m => m(row))) {
        // the newest anchor in the window
        for (let i = rows.length - 1; i >= 0; i--) {
          const a = rows[i];
          if (ts - a.ts > rule.windowSec) break;
          if (!usable(a) || !rule.anchor(a.row)) continue;
          if (rule.sameId && a.id !== row.id) continue;
          // the next row from the phone after the group's last one
          if (rule.adjacent && !(prev && prev.root === a.root)) continue;
          if (rule.link.length && !linked(rule, a.row, row)) continue;
          anchor = a;
          break;
        }
      }
      const followers = [];
      if (rule.before && rule.anchor(row)) {
        for (let i = rows.length - 1; i >= 0; i--) {
          const f = rows[i];
          if (ts - f.ts > rule.windowSec) break;
          const ok = usable(f) && rule.followers.some(m => m(f.row)) && (!rule.sameId || f.id === row.id) &&
            (!rule.link.length || linked(rule, row, f.row));
          // adjacent: only the run of rows right before this one
          if (!ok) { if (rule.adjacent) break; continue; }
          followers.push(f);
        }
      }
      if (!anchor && !followers.length) continue;
      if (anchor) {
        row.action.group = { anchor: anchor.ts, rule: rule.id };
        entry.root = anchor.root;
      }
      if (followers.length) {
        row.action.group = Object.assign({}, row.action.group, { followers: _.sortBy(followers.map(f => ({ ts: f.ts, rule: rule.id })), 'ts') });
        // one group in memory too, as readers join them: a later adjacent row sees it
        const roots = followers.map(f => f.root);
        for (const r of rows) if (roots.includes(r.root)) r.root = entry.root;
      }
      break;
    }
    rows.push(entry);
  }
}

module.exports = ActionGrouper;
module.exports.values = values;
module.exports.compileRule = compileRule;
