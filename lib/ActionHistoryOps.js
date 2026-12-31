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

// An action history query with op returns one entry per op the App named (firecommit#3550), an op being its id
// and name: the op's oldest
// row, its op data from the first row that carries it (the App sends data once per op), the recorded objectId of
// the first row that has one (absent when none does), and how many rows the op has, how many failed, and the ts
// of its first and last row. A long flow also gets `end`, the result and failed parts of its activity:end marker:
// the marker itself returns 200, so no row counts as failed for a flow that failed. Rows without a named op are left out.

const _ = require('lodash');

// how far apart the rows of one op can be: 40 minutes, the longest adoption flow
const SPAN_SEC = 2400;

const isName = (v) => _.isString(v) && v.length > 0;

// the named op a row belongs to, a row without a usable ts belongs to none
function opOf(row) {
  const op = _.get(row, 'action.op');
  if (!_.isPlainObject(op) || !isName(op.id) || !isName(op.name)) return null;
  return Number.isFinite(row.ts) ? op : null;
}

// the result and failed parts of an accepted activity:end marker, nothing when it was rejected or malformed
function endOf(row) {
  const { item, mtype, value } = row.action;
  if (item !== 'activity:end' || mtype !== 'cmd' || row.success === false || !_.isPlainObject(value)) return null;
  if (!_.isString(value.result) || !value.result) return null;
  const f = value.failed;
  if (f === undefined) return { result: value.result };
  // failed parts that can't be read could hide a part that did not complete
  if (!_.isPlainObject(f) || !Array.isArray(f.items) || !f.items.every(i => _.isString(i) && i)
    || !Number.isInteger(f.total) || f.total < f.items.length) return null;
  return { result: value.result, failed: f };
}

// rows in any order; entries by the ts of the op's newest row, newest first when reverse
function collapse(rows, { reverse } = {}) {
  const ops = new Map();
  for (const row of _.sortBy((rows || []).filter(opOf), 'ts')) {
    const op = opOf(row);
    const key = `${op.id}\n${op.name}`;
    let e = ops.get(key);
    if (!e) ops.set(key, e = { first: row, data: undefined, objectId: undefined, count: 0, failed: 0, firstTs: row.ts, lastTs: row.ts });
    if (e.data === undefined && _.isPlainObject(op.data)) e.data = op.data;
    const objectId = row.action.objectId;
    if (e.objectId === undefined && _.isPlainObject(objectId) && !_.isEmpty(objectId)) e.objectId = objectId;
    e.count++;
    if (row.success === false) e.failed++;
    e.lastTs = row.ts;
    if (op.name.startsWith('activity.')) { const end = endOf(row); if (end) e.end = end; }
  }
  const entries = [...ops.values()].map(e => {
    const op = _.omit(e.first.action.op, 'data');
    if (e.data !== undefined) op.data = e.data;
    return Object.assign({}, e.first, {
      action: Object.assign({}, e.first.action, { op }),
      opCount: e.count, opFailed: e.failed, firstTs: e.firstTs, lastTs: e.lastTs,
    }, e.objectId && { objectId: e.objectId }, !_.isEmpty(e.end) && { end: e.end });
  });
  const sorted = _.sortBy(entries, ['lastTs', 'firstTs']);
  return reverse ? sorted.reverse() : sorted;
}

// a query for (lo, hi] reads its rows up to a limit, then SPAN_SEC beyond the rows read, both ways, for the rest
// of their ops. The page holds the ops whose newest row is in (low, high]: a read cut by its limit at edge (the
// score of the last row read) ends the page there
function pageBounds({ lo, hi, reverse, truncated, edge }) {
  if (!truncated) return { low: lo, high: hi };
  return reverse ? { low: edge, high: hi } : { low: lo, high: edge };
}

// rows: every row read, the page's and the margins', already filtered. nextTs is the next page's ets when
// reverse (inclusive), else its ts (exclusive), so no entry comes twice. That needs each op's lastTs to be its own:
// every record gets its own millisecond (ActionPlugin.recordAction), and ops ending on one ts from older rows are
// kept together on the page that cuts at them
function page(rows, { low, high, count, reverse, truncated }) {
  const all = collapse(rows, { reverse }).filter(e => e.lastTs > low && e.lastTs <= high);
  let n = Math.max(1, Math.floor(Number(count)) || 1);
  while (n < all.length && all[n].lastTs === all[n - 1].lastTs) n++;
  const entries = all.slice(0, n);
  let nextTs = null;
  if (all.length > n) nextTs = reverse ? all[n].lastTs : entries[n - 1].lastTs;
  else if (truncated) nextTs = reverse ? low : high;
  return { entries, nextTs };
}

module.exports = { SPAN_SEC, opOf, collapse, pageBounds, page };
