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

'use strict'

// Baseline for a long connection not seen by this process yet. If it started before this process,
// earlier fragments were probably counted before a restart (activeLongConns is in memory only), so take
// what zeek reports now as already counted, otherwise its whole lifetime is counted a second time.
function initialLongConn(obj, startTs) {
  if (obj.ts < startTs)
    return { ts: obj.ts, orig_bytes: obj.orig_bytes, resp_bytes: obj.resp_bytes, duration: obj.duration, lastTick: obj.ts + obj.duration }
  return { ts: obj.ts, orig_bytes: 0, resp_bytes: 0, duration: 0, lastTick: obj.ts }
}

module.exports = { initialLongConn }
