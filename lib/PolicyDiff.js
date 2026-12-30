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
const Constants = require('../net2/Constants.js');

// unset, the same as util.js difference() counts it at the top level
const isDefault = v => v === undefined || v === null || v === false || v === '';

// the policy keys whose id lists the set policy handler stores as strings
const TAG_POLICY_KEYS = Object.values(Constants.TAG_TYPE_MAP).map(c => c.policyKey);

// the request as the set policy handler stores it: tag id lists as strings, so [5] and ["5"] are one value
function storedForm(value) {
  if (!_.isPlainObject(value)) return value;
  return _.mapValues(value, (v, k) => TAG_POLICY_KEYS.includes(k) && _.isArray(v) ? v.map(String) : v);
}

// the request's value against the stored one. A top-level key keeps util.js difference(): false, null, "" and
// missing are one value. Inside an object only an equal value is the same: consumers tell a sub-key sent as
// false from a missing one (networkApiAccess, default-on notify types, MonitorablePolicyPlugin), and a policy
// state null is disabled where false is unset (SafeSearchPlugin, DNSCryptPlugin). A sub-key only the stored
// object has is a change, the request dropped it (a speed test back on the automatic server)
function same(sent, stored, nested = false) {
  if (!nested && isDefault(sent) && isDefault(stored)) return true;
  if (_.isPlainObject(sent) && _.isPlainObject(stored))
    return _.union(Object.keys(sent), Object.keys(stored)).every(k => same(sent[k], stored[k], true));
  return _.isEqual(sent, stored);
}

// the keys of a set policy request that change the stored policy (firecommit#3550). A key never stored compares
// against the policy's default (the target's defaultPolicy()), so the App's first full write to a device, group
// or network lists only what it changes, not every key it sends.
// merged: keys whose setter stores Object.assign({}, stored, sent), a sub-key only stored stays as it is and a
// sent value that is no object (null, false, "") leaves the stored object as it was.
// decided: keys a processor stores elsewhere, with whether the request changes them
function policyDifference(value, stored, defaults, { merged = [], decided = {} } = {}) {
  if (!_.isPlainObject(value)) return [];
  const has = (o, k) => _.isPlainObject(o) && Object.prototype.hasOwnProperty.call(o, k);
  return Object.keys(value).filter(k => {
    if (has(decided, k)) return Boolean(decided[k]);
    const before = has(stored, k) ? stored[k] : has(defaults, k) ? defaults[k] : undefined;
    const after = merged.includes(k) && has(stored, k) ? Object.assign({}, stored[k], value[k]) : value[k];
    return !same(after, before);
  });
}

// the forwarder's _scheduleChanged() (extension/portforward/portforward.js): undefined is null, the rest compared raw
function scheduleChanged(oldMap, newMap) {
  const value = (map, key) => (map[key] === undefined ? null : map[key]);
  return ['expireTs', 'idleTs', 'cronTime', 'duration', 'autoDeleteWhenExpires'].some(key => value(oldMap, key) !== value(newMap, key));
}

// what a set policy portforward request does to the stored forwards, as the forwarder's request job applies it
// (extension/portforward/portforward.js applyRequestJob, addPort, removePort): { change, changed }. change is the
// kind of request, "created", "updated" or "deleted"; changed is false when the stored forwards stay as they are.
// maps: the stored forwards; find: the forwarder's own match of the request, the index of the stored forward or -1
function portForwardChange(pf, maps, find) {
  if (!_.isPlainObject(pf)) return null;
  const index = Number(find(pf));
  const found = index >= 0;
  // the request job removes on obj.state == false: false, 0, "0" and "" alike. Removing a forward the
  // forwarder does not have changes nothing
  // eslint-disable-next-line eqeqeq
  if (pf.state == false) return { change: 'deleted', changed: found };
  if (!found) return { change: 'created', changed: true };
  // the job takes a missing enabled as true; addPort() leaves an enabled forward with the same enabled and
  // schedule as it is. A disabled one is removed and stored again
  const old = _.isArray(maps) ? maps[index] : undefined;
  const enabled = Object.prototype.hasOwnProperty.call(pf, 'enabled') ? pf.enabled : true;
  const duplicate = _.isPlainObject(old) && enabled === true && old.enabled === true && !scheduleChanged(old, pf);
  return { change: 'updated', changed: !duplicate };
}

// rule fields the box writes itself, whatever a policy:update sends back from the App's copy:
// - updatedTime: netbot policy:update
// - timestamp: the Policy constructor, when the rule was made
// - activatedTime, lastActivatedTime: PolicyManager2 _refreshActivatedTime, _removeActivatedTime, _enablePolicy
// - hitCount, lastHitTs: PolicyManager2 ADD_HIT_STATS_IF_EXISTS_LUA (alarm/PolicyManager2.js:41)
// - lastHitFlow: sensor/RuleStatsPlugin.js:330; statsResetTs: PolicyManager2 resetStats (alarm/PolicyManager2.js:714)
// - appTimeUsed, disturbTimeUsed: alarm/AppTimeUsageManager.js:454, :460
// - zssidsDeviceIPs: net2/SuricataDetect.js:315
// - dmzModeSuspended: extension/portforward/portforward.js:753, :764 (DMZ allow rules paused outside router mode)
// - affectedPids: PolicyManager2 on a bypass rule when a rule it covers goes (alarm/PolicyManager2.js:781)
// - shouldDelete: PolicyManager2 markAsShouldDelete (alarm/PolicyManager2.js:813), from autoblock revalidation
const RULE_BOX_KEYS = ['pid', 'updatedTime', 'timestamp', 'activatedTime', 'lastActivatedTime', 'hitCount', 'lastHitTs',
  'lastHitFlow', 'statsResetTs', 'appTimeUsed', 'disturbTimeUsed', 'zssidsDeviceIPs', 'dmzModeSuspended', 'affectedPids', 'shouldDelete'];

// stored fields the Policy constructor (alarm/Policy.js) derives from another request field: i.type and i.target
// become type and target, the identities in scope move to guids, and type re-cases target (mac upper, domain lower)
const RULE_DERIVED_KEYS = { 'i.type': ['type', 'target'], 'i.target': ['target'], scope: ['guids'], type: ['target'] };

// the stored fields a policy:update request changed (firecommit#3550). before and after are the rule as
// pm2.getPolicy() reads it before and after the update, so both went through redis and the Policy constructor:
// disabled sent as 0 and stored as "0" is one value, so are guids [] and no guids. Only the fields the request sent,
// or that the constructor derives from them, count
function ruleUpdateDifference(value, before, after) {
  if (!_.isPlainObject(value)) return [];
  const read = (o, k) => _.isObject(o) && Object.prototype.hasOwnProperty.call(o, k) ? o[k] : undefined;
  const derived = k => Object.prototype.hasOwnProperty.call(RULE_DERIVED_KEYS, k) ? RULE_DERIVED_KEYS[k] : [];
  const keys = _.uniq(_.flatMap(Object.keys(value), k => [k].concat(derived(k))));
  return keys.filter(k => !RULE_BOX_KEYS.includes(k) && !same(read(after, k), read(before, k)));
}

module.exports = { policyDifference, storedForm, ruleUpdateDifference, portForwardChange };
