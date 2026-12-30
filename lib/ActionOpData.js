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

// an op's display data goes into the action history and on to MSP, a bigger one is not kept
const MAX_DATA_BYTES = 4096;

function fits(data) {
  if (!_.isPlainObject(data)) return false;
  try {
    return Buffer.byteLength(JSON.stringify(data)) <= MAX_DATA_BYTES;
  } catch (err) {
    return false;
  }
}

function sanitize(op) {
  if (!_.isPlainObject(op)) return undefined;
  const out = _.pick(op, ['id', 'name']);
  if (Number.isSafeInteger(op.v)) out.v = op.v;
  if (fits(op.data)) out.data = op.data;
  return out;
}

// the same array when fn changes none of it
function mapSame(list, fn) {
  const out = list.map(fn);
  return out.some((v, i) => v !== list[i]) ? out : list;
}

// the same object when value is what it already holds
const withKey = (obj, key, value) => value === obj[key] ? obj : Object.assign({}, obj, { [key]: value });

// an op without its data for a log line or the trace log. The pro API route logs before the op is normalized,
// so it may have any shape: only its plain values are kept, in each element of an array
function bare(op) {
  if (Array.isArray(op)) return mapSame(op, bare);
  if (!_.isObject(op)) return op;
  const out = _.pickBy(op, (v, k) => k !== 'data' && !_.isObject(v));
  return _.size(out) === _.size(op) ? op : out;
}

// Trace.log gets the action without op data, which carries device and user names. A batchAction has an op
// on each child in value
function forTrace(action) {
  if (!_.isPlainObject(action)) return action;
  let out = action;
  if (_.has(out, 'op')) out = withKey(out, 'op', bare(out.op));
  if (Array.isArray(out.value)) out = withKey(out, 'value', mapSame(out.value, forLog));
  return out;
}

// the same for a log line, which prints whole objects: a request msg ({data}), its envelope ({obj}), the
// RecordAction event ({action: record}) or a batch reply, which echoes each child ({data: [{msg}]})
function forLog(msg) {
  if (!_.isPlainObject(msg)) return msg;
  let out = msg;
  if (Array.isArray(out.data)) out = withKey(out, 'data', mapSame(out.data, forLog));
  else if (_.has(out, 'data')) out = withKey(out, 'data', forTrace(out.data));
  for (const key of ['obj', 'msg'])
    if (_.has(out, key)) out = withKey(out, key, forLog(out[key]));
  if (_.has(out, 'action.action')) out = withKey(out, 'action', withKey(out.action, 'action', forTrace(out.action.action)));
  return out;
}

// the log line of a request queued for MSP: no bodies, a batch response echoes its children
function summary(msg) {
  const id = _.get(msg, 'data.op.id');
  return { mtype: _.get(msg, 'mtype'), item: _.get(msg, 'data.item'), op: _.isObject(id) ? undefined : id };
}

// what a catch logs of an error that may come from a request or a history row: node-redis keeps the command
// arguments, the whole serialized row or op, on the error of a failed command. An Error's stack holds only
// its name, message and frames
function errText(err) {
  if (typeof err === 'string') return err;
  if (err instanceof Error && typeof err.stack === 'string') return err.stack;
  return _.get(err, 'message') || _.get(err, 'msg') || _.get(err, 'code') || 'unknown error';
}

// the init feature that tells the App this box keeps op data out of its logs and traces, so it may send it
const APP_FEATURE = 'actionOpData';

module.exports = { sanitize, forTrace, forLog, summary, errText, APP_FEATURE };
