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
const proxyquire = require('proxyquire').noCallThru();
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

describe('ControllerBot.recordTracelog failure', () => {
  const errors = [];
  const nop = () => {};
  const client = { get: nop, getAsync: async () => null, delAsync: async () => {} };
  const ControllerBot = proxyquire('../lib/ControllerBot.js', {
    '../net2/logger.js': () => ({ error: (...args) => errors.push(args), warn: nop, info: nop, debug: nop }),
    '../util/audit.js': nop,
    '../util/redis_manager.js': { getRedisClient: () => client, getPublishClient: () => client },
    '../sensor/SensorEventManager.js': { getInstance: () => ({ emitEvent: () => { throw new Error('emit failed'); } }) },
    '../net2/Firewalla.js': {},
    '../net2/Message.js': {},
    '../net2/Constants.js': {},
    '../util/util.js': {},
    './ActionObjectId.js': { of: nop },
  });

  it('logs only mtype, item and op id of the request', async () => {
    const msg = { id: 'm1', mtype: 'cmd', target: '0.0.0.0', appInfo: { eid: 'e1' },
      data: { item: 'vpnProfile:get', value: { content: 'SECRET' }, op: { id: 'op1', name: 'vpn' } } };
    await Object.create(ControllerBot.prototype).recordTracelog(msg, { code: 200, data: { ovpnfile: 'SECRET' } });
    expect(errors).to.have.lengthOf(1);
    expect(util.inspect(errors, { depth: Infinity })).to.not.include('SECRET');
    expect(errors[0][0]).to.equal('RecordTracelog error');
    expect(errors[0][1]).to.include('emit failed');
    expect(errors[0].slice(2)).to.eql([{ mtype: 'cmd', item: 'vpnProfile:get', op: 'op1' }]);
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

// netbot's `get` case is the only place a get is noted for recording; without the note the
// OpenVPN reset (`get vpnreset`) never reaches action:history. The case is run as netbot has it.
describe('netbot get case', () => {
  const nop = () => {};
  const events = [];
  const client = { get: nop, getAsync: async () => null, delAsync: async () => {} };
  const ControllerBot = proxyquire('../lib/ControllerBot.js', {
    '../net2/logger.js': () => ({ error: nop, warn: nop, info: nop, debug: nop }),
    '../util/audit.js': nop,
    '../util/redis_manager.js': { getRedisClient: () => client, getPublishClient: () => client },
    '../sensor/SensorEventManager.js': { getInstance: () => ({ emitEvent: (e) => events.push(e) }) },
    '../net2/Firewalla.js': { isDevelopmentVersion: () => false },
    '../net2/Message.js': {},
    '../net2/Constants.js': {},
    '../util/util.js': {},
    './ActionObjectId.js': { of: nop },
  });

  // the body of `case "get": {…}` in msgHandler's switch on the request's mtype
  const getCase = () => {
    const source = fs.readFileSync(path.join(__dirname, '..', 'controllers/netbot.js'), 'utf8');
    const handler = source.indexOf('async msgHandler(');
    expect(handler, 'msgHandler').to.be.above(-1);
    const start = source.indexOf('case "get": {', handler);
    expect(start, 'case "get"').to.be.above(-1);
    const open = source.indexOf('{', start);
    let depth = 0;
    for (let i = open; i < source.length; i++) {
      if (source[i] === '{') depth++;
      else if (source[i] === '}' && --depth === 0) return source.slice(open + 1, i);
    }
    throw new Error('case "get" has no end');
  };

  it('notes get vpnreset so its op is recorded after the handler renames the item', async () => {
    const AsyncFunction = Object.getPrototypeOf(async function () {}).constructor;
    const run = new AsyncFunction('gid', 'msg', 'appInfo', 'cloudOptions', getCase());
    const op = { id: 'op1', name: 'vpn.server.reset', v: 1, data: { server: 'openvpn' } };
    const msg = { id: 'm-get', mtype: 'get', target: '0.0.0.0', appInfo: { eid: 'e1', platform: 'ios' },
      data: { item: 'vpnreset', value: {}, op } };
    const bot = Object.create(ControllerBot.prototype);
    bot.getHandler = async (gid, m) => { m.data.item = 'device'; return { ovpnfile: 'profile-text' }; };
    bot.simpleTxData = (m, result) => ({ sent: result });
    expect(await run.call(bot, 'gid1', msg, msg.appInfo, {})).to.eql({ sent: { ovpnfile: 'profile-text' } });

    events.length = 0;
    await bot.recordTracelog(msg, { code: 200, data: { ovpnfile: 'profile-text' } });
    const recorded = events.filter(e => e.type === 'RecordAction');
    expect(recorded).to.have.lengthOf(1);
    expect(recorded[0].action.action).to.eql({ mtype: 'get', item: 'vpnreset', value: {}, op });
    expect(util.inspect(recorded, { depth: Infinity })).to.not.include('profile-text');
  });
});
