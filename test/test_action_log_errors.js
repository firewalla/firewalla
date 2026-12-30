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

const expect = require('chai').expect;
const fs = require('fs');
const path = require('path');
const util = require('util');
const ActionOpData = require('../lib/ActionOpData.js');

describe('ActionOpData.errText', () => {
  // node-redis puts the command and its arguments on the error of a failed command
  const redisError = () => Object.assign(new Error("OOM command not allowed when used memory > 'maxmemory'."), {
    command: 'ZADD', code: 'OOM',
    args: ['user_action_history', 1, JSON.stringify({ action: { op: { data: { device: { name: 'DYphone' } } } } })],
  });

  it('gives a log line the message without the command arguments', () => {
    const err = redisError();
    expect(util.format('%s', 'Record action error', err)).to.include('DYphone'); // what logging the error prints
    const line = util.format('Record action error', ActionOpData.errText(err));
    expect(line).to.include("Record action error Error: OOM command not allowed when used memory > 'maxmemory'.");
    expect(line).to.not.include('DYphone');
  });

  it('keeps the stack of an Error, which has no command arguments', () => {
    const text = ActionOpData.errText(redisError());
    expect(text).to.match(/\n\s+at /);
    expect(text).to.not.include('DYphone');
  });

  it('falls back to the code, and never gives the object', () => {
    expect(ActionOpData.errText({ code: 400, data: 'DYphone' })).to.equal(400);
    expect(ActionOpData.errText({ code: 400, msg: 'invalid input' })).to.equal('invalid input');
    expect(ActionOpData.errText('timeout')).to.equal('timeout');
    for (const err of [undefined, null, {}, { args: ['DYphone'] }])
      expect(ActionOpData.errText(err)).to.equal('unknown error');
  });
});

// the catches whose error may come from a command or call that was given a request or a history row
describe('error log lines of requests and history rows', () => {
  const sinks = {
    'sensor/ActionPlugin.js': { 'Record action error': 1, 'Get action history error': 1 },
    'sensor/Guardian.js': { 'Failed to sync ops to msp': 1, 'Failed to push ops back': 1 },
    'controllers/netbot.js': { 'Failed to enqueue op to msp': 3, 'Error process message': 1, 'batch handler error': 1 },
    'net2/Monitorable.js': { 'Failed to enqueue op to msp': 1 },
    'extension/ept/eptcloud.js': { 'Failed to enqueue op to msp': 1 },
    'lib/ControllerBot.js': { 'RecordTracelog error': 1 },
  };

  for (const [file, markers] of Object.entries(sinks)) {
    it(`logs only the error text in ${file}`, () => {
      const lines = fs.readFileSync(path.join(__dirname, '..', file), 'utf8').split('\n');
      for (const [marker, count] of Object.entries(markers)) {
        const found = lines.filter(l => l.includes(marker) && /log\.\w+\(/.test(l));
        expect(found.length, marker).to.equal(count);
        for (const line of found) expect(line).to.include('ActionOpData.errText(');
      }
    });
  }
});
