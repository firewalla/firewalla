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

// id of the object a command acted on, recorded in its own field so readers need no per-command parsing (#11834)

// [objectId key, path in the request value]
const FROM_REQUEST = {
  "policy:update": ["pid", "pid"],
  "policy:toggle": ["pid", "pid"],
  "policy:enable": ["pid", "policyID"],
  "policy:disable": ["pid", "policyID"],
  "policy:resetStats": ["pid", "policyIDs"],
  "alarm:unblock": ["aid", "alarmID"],
  "alarm:unallow": ["aid", "alarmID"],
  "alarm:unblock_and_allow": ["aid", "alarmID"],
  "alarm:report": ["aid", "alarmID"],
  "exception:update": ["eid", "eid"],
  "exception:delete": ["eid", "exceptionID"],
  "removeRuleGroup": ["uuid", "uuid"],
  "removeCustomizedCategory": ["category", "category"],
  "deleteCategory": ["category", "category"],
  "reloadCategoryFromBone": ["category", "category"],
  "addIncludeDomain": ["category", "category"],
  "removeIncludeDomain": ["category", "category"],
  "addExcludeDomain": ["category", "category"],
  "removeExcludeDomain": ["category", "category"],
  "updateIncludedElements": ["category", "category"],
  // the box writes a new group's uuid into the request
  "createOrUpdateVirtWanGroup": ["uuid", "uuid"],
  "removeVirtWanGroup": ["uuid", "uuid"],
  "vipProfile:delete": ["uid", "uid"],
  "saveVpnProfile": ["profileId", "profileId"],
  "saveOvpnProfile": ["profileId", "profileId"],
  "deleteVpnProfile": ["profileId", "profileId"],
  "deleteOvpnProfile": ["profileId", "profileId"],
  // create keeps the MAC as sent
  "host:create": ["mac", "host.mac"],
  "host:detect": ["mac", "mac"],
  "host:classifyDetails": ["mac", "mac"],
  // a MAC or an identity GUID
  "host:syncAppTimeUsageToTags": ["mac", "mac"],
  "setManualSpoof": ["mac", "mac"],
  "staBssSteer": ["mac", "staMAC"],
};

// (d: response, v: request value, refs) for an id the box assigns, or one that needs more than a path:
// a copied rule's matchAll wraps the saved object as {policy} / {exception}
const alarmRule = (d, v) => ({ pid: _.get(_.get(v, "matchAll") ? _.get(d, "policy") : d, "pid"), aid: _.get(v, "alarmID") });
// pin, unpin and delete save the MAC upper-cased
const upperMac = (d, v) => ({ mac: _.toUpper(_.get(v, "mac")) });
const COMPUTED = {
  "policy:create": d => ({ pid: _.get(d, "pid") }),
  // a list answers per rule, a rule it did not find is not an object
  "policy:delete": (d, v) => ({ pid: _.get(v, "policyIDs") ? _.keys(_.pickBy(d, _.isObject)) : _.get(v, "policyID") }),
  // rules created, updated and deleted, a rejected one is answered with a string
  "policy:batch": d => ({ pid: _.uniq(_.flatMap(["create", "update", "delete"],
    op => _.map(_.filter(_.get(d, op), _.isObject), "pid")).filter(pid => !_.isNil(pid))) }),
  "alarm:block": alarmRule,
  "alarm:addRule": (d, v) => ({ pid: _.get(d, "policy.pid"), aid: _.get(v, "alarmID") }),
  "alarm:allow": (d, v) => ({ eid: _.get(_.get(v, "matchAll") ? _.get(d, "exception") : d, "eid"), aid: _.get(v, "alarmID") }),
  // with matchAll, every alarm it ignored
  "alarm:ignore": (d, v) => ({ aid: _.get(v, "matchAll") ? _.get(d, "ignoreIds") : _.get(v, "alarmID") }),
  "alarm:delete": (d, v) => ({ aid: _.get(v, "alarmIDs") || _.get(v, "alarmID") }),
  "alarm:archiveByException": (d, v) => ({ eid: _.get(v, "exceptionID"), aid: _.isArray(d) ? _.compact(_.map(d, "aid")) : undefined }),
  "exception:create": d => ({ eid: _.get(d, "eid") }),
  // only when the box resolved `affiliated`, an updated user's affiliatedTag can be the bare uid it saved
  "tag:create": (d, v) => {
    const af = _.get(d, "affiliatedTag");
    return { uid: _.get(d, "uid"), affiliatedUid: _.get(v, "affiliated") ? (_.isObject(af) ? af.uid : af) : undefined };
  },
  // the legacy form names the group, refs has the one it resolved to
  "tag:remove": (d, v, refs) => ({ uid: _.get(v, "uid") || (_.size(_.get(refs, "tag")) === 1 ? _.keys(refs.tag)[0] : undefined) }),
  "createOrUpdateRuleGroup": d => ({ uuid: _.get(d, "uuid") }),
  "createOrUpdateCustomizedCategory": (d, v) => ({ category: _.get(d, "category") || _.get(v, "category") }),
  "vipProfile:create": d => ({ uid: _.get(d, "uid") }),
  "host:pin": upperMac,
  "host:unpin": upperMac,
  "host:delete": upperMac,
  // one MAC or a list; without mac it identifies every device and answers with them
  "host:identify": (d, v) => ({ mac: _.get(v, "mac") || (_.isArray(d) ? _.compact(_.map(d, "mac")) : undefined) }),
};

// the objects a successful command acted on, null when it names none
function of(item, response, value, refs) {
  let ids;
  if (_.has(FROM_REQUEST, item)) {
    const [key, path] = FROM_REQUEST[item];
    ids = { [key]: _.get(value, path) };
  } else if (_.has(COMPUTED, item)) {
    ids = COMPUTED[item](response, value, refs);
  } else return null;
  const objectId = _.pickBy(ids, id => _.isArray(id) ? id.length : !_.isNil(id) && id !== "");
  return _.isEmpty(objectId) ? null : objectId;
}

module.exports = { of };
