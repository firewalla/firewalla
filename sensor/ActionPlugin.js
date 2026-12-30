/*    Copyright 2021-2022 Firewalla Inc.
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

const log = require('../net2/logger.js')(__filename);
const _ = require('lodash');
const ActionOpData = require('../lib/ActionOpData.js');
const { difference, redactLog, redactPair, requestRefIds, getPreferredName, alarmRef } = require('../util/util.js');
const extensionManager = require('../sensor/ExtensionManager.js');
const Sensor = require('./Sensor.js').Sensor;
const key = "action:history";
const rclient = require('../util/redis_manager').getRedisClient();
const sem = require('./SensorEventManager.js').getInstance();
const ActionHistoryOps = require('../lib/ActionHistoryOps.js');

const DEFAULT_RECENT = 24 * 3600; // seconds
// rows one op query reads at most: a few per entry asked for, an op of a long flow has more
const OP_ROWS_PER_ENTRY = 4;
const MIN_OP_ROWS = 200;
const MAX_OP_ROWS = 2000;
const MAX_OPID_ROWS = 5000; // one op's rows and SPAN_SEC around them


// action.autoTriggered
// appInfo.operator.id == 'bg_job'
function hiddenAction(record) {
  const { action, target, ts } = record;
  if (action && action.autoTriggered) return true;
  if (_.get(record, 'appInfo.operator.id') === 'bg_job') return true;
  return false;
}

function matchPlatform(record, platform) {
  const recordPlatform = record.appInfo && record.appInfo.platform;
  if (_.isString(platform)) {
    let pls = platform.split(',');
    return pls.includes(recordPlatform);
  }
  return false;
}

class ActionPlugin extends Sensor {
  constructor() {
    super()
  }
  async apiRun() {
    extensionManager.onGet("actionHistory", async (msg, data) => {
      return this.getActionHistory(data);
    });
    sem.on('RecordAction', async (event) => {
      try {
        const action = event.action;
        const target = event.target;
        const ts = Date.now() / 1000;
        await this.recordAction(Object.assign({ ts, target }, action));
      } catch (e) {
        log.warn('Record action error', ActionOpData.errText(e));
      }
    })
  }

  async getActionHistory(options = {}) {
    try {
      log.info("get action history options", options);
      let { ts, count, ets, target, item, mtype, items, platform, reverse, recent, op, opid } = options;
      const now = Date.now() / 1000;
      // a caller that names a bound (MSP sync starts from ts 0) keeps its range as before; recent narrows it,
      // and a call with no bound gets the last 24 hours
      const bounded = !_.isNil(ts) || !_.isNil(ets);
      if (!ets) ets = now;
      if (!count) count = 200;
      if (Number(recent) > 0) ts = Math.max(Number(ts) || 0, now - Number(recent));
      else if (!bounded) ts = now - DEFAULT_RECENT;
      const keep = (i) => {
        if (hiddenAction(i)) return false; // skip local action
        if (item) if (!i.action || !i.action.item || i.action.item != item) return false;
        if (items) if (!i.action || !i.action.item || !items.includes(i.action.item)) return false;
        if (target) if (!i.target || i.target != target) return false;
        if (mtype) if ((_.get(i, 'action.mtype') || i.mtype) != mtype) return false;
        if (platform) return matchPlatform(i, platform);
        return true
      };
      // the op the App tagged requests with (firecommit#3550): its rows, or one entry per op
      if (!_.isNil(opid)) return await this.getOpRows(String(opid), options, now, keep);
      if (op) return await this.getOps({ ts, ets, count, reverse }, now, keep);
      ts = ts ? `(${ts}` : '-inf';
      let results;
      if (reverse) {
        results = await rclient.zrevrangebyscoreAsync(key, ets, ts, "WITHSCORES", "LIMIT", 0, count);
      } else {
        results = await rclient.zrangebyscoreAsync(key, ts, ets, "WITHSCORES", "LIMIT", 0, count);
      }
      // a page is the rows read, the filters below can drop all of them: paging goes on from the last row
      // read, and ends only when the range had fewer rows than count (firecommit#12283)
      const lastScore = results && results.length ? Number(results[results.length - 1]) : null;
      const readAll = !results || results.length / 2 < Number(count);
      results = (results || []).filter((x, i) => i % 2 == 0);
      if (results.length === 0) {
        return {
          count: 0,
          actions: [],
          nextTs: null
        }
      }
      const actionObjects = results
        .map(str => {
          const obj = this.stringToJSON(str)
          if (!obj) return null;
          return obj;
        })
        .filter(x => !!x).filter(keep);

      const result = {
        count: actionObjects.length,
        actions: actionObjects,
        nextTs: readAll ? null : lastScore
      }
      return result;
    } catch (e) {
      log.warn('Get action history error', ActionOpData.errText(e));
      return null;
    }
  }

  // one entry per op whose newest row is in (ts, ets]. The page's rows are read up to a limit as before, then
  // SPAN_SEC beyond them both ways for the op's other rows: an op whose newest row is past the page is left to
  // that page. Three range reads per call, none per row or per op
  async getOps({ ts, ets, count, reverse }, now, keep) {
    const span = ActionHistoryOps.SPAN_SEC;
    const lo = Number(ts) || -Infinity;
    const hi = Number.isFinite(Number(ets)) ? Number(ets) : now;
    const n = Math.max(1, Math.floor(Number(count)) || 1);
    const limit = Math.min(MAX_OP_ROWS, Math.max(MIN_OP_ROWS, n * OP_ROWS_PER_ENTRY));
    const from = lo === -Infinity ? '-inf' : `(${lo}`;
    const results = (reverse ? await rclient.zrevrangebyscoreAsync(key, hi, from, "WITHSCORES", "LIMIT", 0, limit)
      : await rclient.zrangebyscoreAsync(key, from, hi, "WITHSCORES", "LIMIT", 0, limit)) || [];
    const truncated = results.length / 2 >= limit;
    const edge = results.length ? Number(results[results.length - 1]) : null;
    const { low, high } = ActionHistoryOps.pageBounds({ lo, hi, reverse, truncated, edge });
    // nearest first, so a busy window drops the far end. Above shows which ops end past the page, they are left to
    // it: up to MAX_OP_ROWS rows. Below finds the older rows of the page's ops: up to the page read's limit, an op
    // there may show fewer rows, never another op's. The page read has the row at a cut edge, not the one at lo.
    // An op can still come on two pages, with part of its rows each time, when more than MAX_OP_ROWS rows lie
    // above the page before its newest row, or when its rows are more than SPAN_SEC apart
    const [above, below] = await Promise.all([
      rclient.zrangebyscoreAsync(key, `(${high}`, high + span, "LIMIT", 0, MAX_OP_ROWS),
      low === -Infinity ? [] : rclient.zrevrangebyscoreAsync(key, truncated && reverse ? `(${low}` : low, low - span, "LIMIT", 0, limit),
    ]);
    // a row with no op in its text has none to show, it is not parsed
    const rows = results.filter((x, i) => i % 2 == 0).concat(above || [], below || []).filter(str => str.includes('"op":'))
      .map(str => this.stringToJSON(str)).filter(x => !!x).filter(keep);
    const { entries, nextTs } = ActionHistoryOps.page(rows, { low, high, count: n, reverse, truncated });
    return { count: entries.length, actions: entries, nextTs, opCollapsed: true };
  }

  // the rows of one op, oldest first, never the whole history. An op is its id and name, as in the collapsed
  // entries: the name is that of the oldest named row read. The App sends the entry's firstTs and lastTs as ts
  // and ets: exactly that range is read, so rows before the op cannot use up the limit. Given less, the read goes
  // SPAN_SEC beyond what it has. A range of more than MAX_OPID_ROWS rows is cut: nextTs is then the ts of the last
  // row read, to send as ts with the same ets (inclusive, so that row is read again), else null
  async getOpRows(opid, options, now, keep) {
    const given = (v) => Number.isFinite(Number(v)) && Number(v) > 0;
    let min, max;
    if (given(options.ts) && given(options.ets)) {
      min = Math.min(Number(options.ts), Number(options.ets));
      max = Math.max(Number(options.ts), Number(options.ets));
    } else {
      const span = ActionHistoryOps.SPAN_SEC;
      const hi = given(options.ets) ? Number(options.ets) : now;
      const lo = given(options.ts) ? Math.min(Number(options.ts), hi) : hi;
      min = lo - span;
      max = hi + span;
    }
    const results = await rclient.zrangebyscoreAsync(key, min, max, "WITHSCORES", "LIMIT", 0, MAX_OPID_ROWS) || [];
    const nextTs = results.length / 2 >= MAX_OPID_ROWS ? Number(results[results.length - 1]) : null;
    const actions = results.filter((str, i) => i % 2 == 0 && str.includes(JSON.stringify(opid))).map(str => this.stringToJSON(str)).filter(x => !!x)
      .filter(r => _.get(r, 'action.op.id') === opid).filter(keep);
    const nameOf = (r) => _.get(r, 'action.op.name') || '';
    const name = actions.map(nameOf).find(Boolean) || '';
    const own = actions.filter(r => nameOf(r) === name);
    return { count: own.length, actions: own, nextTs };
  }

  async recordAction(action) {
    if (_.get(action, 'appInfo.operator.id') === 'bg_job') return; // skip bg_job action
    // every record gets its own millisecond: get actionHistory pages on ts, records sharing one fall between pages
    if (!this.lastTsLoaded) this.lastTsLoaded = rclient.zrevrangeAsync(key, 0, 0, 'WITHSCORES').then(r => Number(r && r[1]) || 0).catch(() => 0);
    const loadedTs = await this.lastTsLoaded;
    const lastTs = Math.max(loadedTs, this.lastTs || 0);
    // no await from here to the claim, concurrent saves each get their own
    let ts = Number(action.ts);
    // only a save in the same moment, a clock stepped back keeps its time or new records would sit in the future
    if (ts <= lastTs && lastTs - ts < 1) ts = Math.round(lastTs * 1000 + 1) / 1000;
    this.lastTs = action.ts = ts;
    let newValue = _.get(action, 'action.value');
    if (_.get(action, 'action.item') === 'msp.data' && newValue && newValue.list != null) {
      newValue = newValue.list;
      _.set(action, 'action.value', newValue);
    }
    // msp.data is the whole payload both times, other requests only the fields they share with origin:
    // a feature's on/off, or the object a delete removed, is no change of fields
    if (_.isObject(action.origin) && _.isObject(newValue) && !action.diff) {
      const keys = _.intersection(Object.keys(newValue), Object.keys(action.origin));
      const diff = _.get(action, 'action.item') === 'msp.data' ? difference(newValue, action.origin)
        : difference(_.pick(newValue, keys), _.pick(action.origin, keys));
      if (diff.length) action.diff = diff;
    }
    await this.addRefs([action]).catch(err => log.warn('Failed to read objects of action', action.id, err.message));
    await rclient.zaddAsync(key, ts, JSON.stringify(this.redactRecord(action)))
  }

  // secrets masked only after the diff is taken, before and after together so a changed one still shows as changed
  redactRecord(action) {
    let { origin, diff } = action;
    let value = _.get(action, 'action.value');
    if (_.isPlainObject(diff)) { // a network config save: changed sections, before in origin and after in diff
      [origin, diff] = redactPair(origin, diff);
      value = redactLog(value);
    } else
      [origin, value] = redactPair(origin, value);
    const record = Object.assign({}, action, { origin, diff });
    if (action.action) record.action = Object.assign({}, action.action, { value });
    return record;
  }

  // names of the devices, groups/users, rules, alarms, networks and target lists a record points to, read when it
  // is saved, after the request ran (firecommit#3550): an object it deleted is named from origin
  async addRefs(records) {
    const MAX = 50; // per kind and record, a bulk delete is not worth a huge record
    const Policy = require('../alarm/Policy.js');
    const pm2 = new (require('../alarm/PolicyManager2.js'))();
    const am2 = new (require('../alarm/AlarmManager2.js'))();
    const hostTool = new (require('../net2/HostTool.js'))();
    const tagManager = require('../net2/TagManager.js');
    // the parsers rule enforcement uses
    const parsers = { isMac: mac => hostTool.isMacAddress(mac), tag: str => Policy.parseTagStr(str), devicePort: target => pm2.parseDevicePortRule(target) };
    const ruleIds = (rule) => requestRefIds('policy:update', null, _.pick(rule, ['scope', 'tag', 'type', 'target', 'targets', 'wanUUID']), parsers);
    const merge = (ids, more) => { for (const k of Object.keys(ids)) ids[k] = _.union(ids[k], more[k] || []).slice(0, MAX); };
    let rules = {}; // pid to the rule as saved now, read below
    // a rule command's origin is the rule before it ran, or the rules a bulk delete removed
    const rulesBefore = (r) => _.isString(_.get(r, 'action.item')) && r.action.item.startsWith('policy:') ? _.castArray(r.origin || []).filter(_.isPlainObject) : [];
    const ruleOf = (pid, r) => rules[pid] || _.find(rulesBefore(r), o => String(o.pid) === pid);
    // what a delete removed, saved in origin before it ran
    const removedOf = (r, del) => _.get(r, 'action.item') === del ? _.castArray(r.origin || []).filter(_.isPlainObject) : [];
    // a network settings save keys its sections (dhcp, dns, interface.bridge, ...) by interface name
    const sectionIntfs = (sections) => _.flatMap(_.isPlainObject(sections) ? Object.entries(sections) : [], ([k, sec]) =>
      !_.isPlainObject(sec) ? [] : k === 'interface' ? _.flatMap(_.values(sec), _.keys) : _.keys(sec));
    const intfs = [];

    const all = [];
    for (const r of records) {
      const item = _.get(r, 'action.item');
      const value = _.get(r, 'action.value');
      const objectId = _.get(r, 'action.objectId') || {};
      const ids = _.mapValues(requestRefIds(item, r.target, value, parsers), list => list.slice(0, MAX));
      // a membership change sends the new list, the groups and users it left are in origin
      if (item === 'policy' && _.isPlainObject(r.origin)) merge(ids, requestRefIds(item, null, r.origin, parsers));
      // the device and group a deleted mute was for
      if (item === 'exception:delete' && _.isPlainObject(r.origin)) merge(ids, requestRefIds(item, null, r.origin, parsers));
      intfs.push(item === 'networkConfig' ? _.uniq(sectionIntfs(r.origin).concat(sectionIntfs(r.diff))) : []);
      // a rule as Policy reads it: legacy i.type / i.target, scope and tag sent as JSON strings
      if (item === 'policy:create' && _.isPlainObject(value)) {
        try { merge(ids, ruleIds(new Policy(Object.assign({}, value)))) } catch (err) { }
      }
      // the scope a rule had before an update or delete
      for (const rule of rulesBefore(r)) merge(ids, ruleIds(rule));
      // what the box created or resolved: a new group, a new rule, the group a legacy tag:remove named.
      // Not the alarms a matchAll ignore matched, the request names the one the App sent
      if (_.isString(item) && item.startsWith('tag:')) merge(ids, { tag: _.compact([objectId.uid, objectId.affiliatedUid]).map(String) });
      merge(ids, { policy: _.castArray(objectId.pid || []).map(String) });
      // a port forward may name its device by address only
      const toIP = _.get(value, 'portforward.toIP');
      if (item === 'policy' && toIP && !_.get(value, 'portforward.toMac')) {
        const entry = await hostTool.getMacEntryByIPRecord(toIP).catch(() => null);
        if (entry && entry.mac) merge(ids, { host: [entry.mac.toUpperCase()] });
      }
      all.push(ids);
    }

    // each object is read once for the whole page
    const pids = _.uniq(_.flatMap(all, 'policy'));
    rules = _.zipObject(pids, await Promise.all(pids.map(pid => pm2.getPolicy(pid).catch(() => null))));
    all.forEach((ids, i) => {
      // the rule's own device and group/user, a deleted rule is in the record's origin
      for (const pid of ids.policy) {
        const rule = ruleOf(pid, records[i]);
        if (rule) merge(ids, ruleIds(rule));
      }
    });
    const macs = _.uniq(_.flatMap(all, 'host'));
    const hosts = _.zipObject(macs, await Promise.all(macs.map(mac => hostTool.getMACEntry(mac).catch(() => null))));
    const aids = _.uniq(_.flatMap(all, 'alarm'));
    const alarms = _.keyBy(_.compact(aids.length ? await am2.idsToAlarmsAsync(aids, false, false).catch(() => []) : []), 'aid');
    // a network's name is in the router's config; one a save removed is in that save's origin
    const nets = {};
    if (all.some(ids => ids.network.length) || intfs.some(l => l.length)) {
      const routerConfig = await require('../net2/FireRouter.js').getConfig().catch(() => null);
      for (const config of [routerConfig].concat(records.map(r => _.get(r, 'action.item') === 'networkConfig' ? r.origin : null)))
        for (const list of _.values(_.get(config, 'interface')))
          for (const [intf, conf] of Object.entries(_.isPlainObject(list) ? list : {}))
            if (_.get(conf, 'meta.uuid') && !nets[conf.meta.uuid]) nets[conf.meta.uuid] = _.omitBy({ name: conf.meta.name, type: conf.meta.type, intf }, _.isNil);
    }
    const uuidOfIntf = _.invertBy(_.mapValues(nets, 'intf'));
    all.forEach((ids, i) => merge(ids, { network: _.flatMap(intfs[i], intf => uuidOfIntf[intf] || []) }));
    const categoryUpdater = new (require('../control/CategoryUpdater.js'))();
    const cats = _.uniq(_.flatMap(all, 'category'));
    const categories = _.zipObject(cats, await Promise.all(cats.map(c => rclient.hgetallAsync(categoryUpdater._getCustomizedCategoryKey(c)).catch(() => null))));

    all.forEach((ids, i) => {
      const refs = { host: {}, tag: {}, policy: {}, alarm: {}, network: {}, category: {} };
      for (const pid of ids.policy) {
        const rule = ruleOf(pid, records[i]);
        if (rule) refs.policy[pid] = _.pick(rule, ['action', 'type', 'target', 'scope', 'tag', 'guids', 'direction', 'disabled']);
      }
      const tagRef = (uid) => {
        // a removed one as it was before
        const removed = _.get(records[i], 'action.item') === 'tag:remove' && String(_.get(records[i], 'origin.uid')) === uid;
        const ref = tagManager.getTagRef(uid) || (removed ? _.omit(records[i].origin, 'uid') : null);
        if (ref) refs.tag[uid] = ref;
        return ref;
      };
      // with the user a device group belongs to, and the device group of a user
      for (const uid of ids.tag) {
        const ref = tagRef(uid);
        for (const linked of _.compact([ref && ref.affiliatedTag, ref && ref.user]).map(String))
          if (!refs.tag[linked]) tagRef(linked);
      }
      const deletedHost = _.keyBy(removedOf(records[i], 'host:delete'), 'mac');
      for (const mac of ids.host) {
        const name = hosts[mac] ? getPreferredName(hosts[mac]) : _.get(deletedHost, [mac, 'name']);
        if (hosts[mac] || deletedHost[mac]) refs.host[mac] = _.omitBy({ name }, _.isNil);
      }
      // with the rule or exception it was handled by
      const deletedAlarm = _.keyBy(removedOf(records[i], 'alarm:delete'), 'aid');
      for (const aid of ids.alarm)
        if (alarms[aid] || deletedAlarm[aid]) refs.alarm[aid] = alarms[aid] ? alarmRef(alarms[aid]) : _.omit(deletedAlarm[aid], 'aid');
      for (const uuid of ids.network)
        if (nets[uuid]) refs.network[uuid] = nets[uuid];
      // target lists the App made, a built-in category has no name here
      const deletedCategory = _.keyBy(removedOf(records[i], 'removeCustomizedCategory'), 'category');
      for (const c of ids.category) {
        const cat = categories[c] || deletedCategory[c];
        if (cat && cat.name) refs.category[c] = _.omitBy(_.pick(cat, ['name', 'type', 'app']), _.isNil);
      }
      const found = _.omitBy(refs, _.isEmpty);
      if (!_.isEmpty(found)) records[i].refs = found;
    });
  }

  stringToJSON(string) {
    try {
      return JSON.parse(string);
    } catch (err) {
      log.debug('Failed to parse log', string)
      return null;
    }
  }
}


module.exports = ActionPlugin;