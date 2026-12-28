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

let chai = require('chai');
let expect = chai.expect;
const { initialLongConn } = require('../util/LongConn.js');

describe('initialLongConn (#10653)', () => {
  const start = 1000000;

  it('takes the cumulative bytes of a connection older than the process as already counted', () => {
    const obj = { ts: start - 60000, duration: 61000, orig_bytes: 5e9, resp_bytes: 2e10 };
    const previous = initialLongConn(obj, start);
    expect(obj.orig_bytes - previous.orig_bytes).to.equal(0);
    expect(obj.resp_bytes - previous.resp_bytes).to.equal(0);
  });

  it('counts everything for a connection that started after the process', () => {
    const obj = { ts: start + 10, duration: 3700, orig_bytes: 100, resp_bytes: 200 };
    const previous = initialLongConn(obj, start);
    expect(previous.orig_bytes).to.equal(0);
    expect(previous.resp_bytes).to.equal(0);
    expect(previous.lastTick).to.equal(obj.ts);
  });

  it('treats a connection starting exactly at process start as new (strict <)', () => {
    const obj = { ts: start, duration: 30, orig_bytes: 100, resp_bytes: 200 };
    const previous = initialLongConn(obj, start);
    expect(previous.orig_bytes).to.equal(0);
    expect(previous.resp_bytes).to.equal(0);
    expect(previous.duration).to.equal(0);
    expect(previous.lastTick).to.equal(obj.ts);
  });

  it('replays the first fragment after restart as a zero-length fragment', () => {
    // same computation as net2/BroDetect.js for a long connection not in activeLongConns
    const obj = { ts: start - 60000, duration: 61000, orig_bytes: 5e9, resp_bytes: 2e10 };
    const previous = initialLongConn(obj, start);
    const orig_bytes = obj.orig_bytes - previous.orig_bytes;
    const resp_bytes = obj.resp_bytes - previous.resp_bytes;
    const duration = obj.ts + obj.duration - previous.lastTick;
    expect(orig_bytes).to.equal(0);
    expect(resp_bytes).to.equal(0);
    expect(duration).to.equal(0);
  });
});
