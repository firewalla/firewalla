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
const ActionOp = require('../lib/ActionOp.js');
const ActionOpData = require('../lib/ActionOpData.js');

describe('ActionOpData.sanitize', () => {
  const id = 'eid-1';
  const name = 'rules.rule.created';
  const data = { device: { mac: 'AA:BB:CC:00:00:01', name: 'DYphone' }, group: { tag: '1', name: 'Kids' } };

  // {"a":"..."} is 8 bytes around the string
  const sized = (bytes) => ({ a: 'x'.repeat(bytes - 8) });

  it('keeps id name v data', () => {
    expect(ActionOpData.sanitize({ id, name, v: 1, data })).to.eql({ id, name, v: 1, data });
  });

  it('keeps data of 4096 bytes', () => {
    expect(ActionOpData.sanitize({ id, name, data: sized(4096) }).data).to.eql(sized(4096));
  });

  it('drops data over 4096 bytes and keeps name', () => {
    expect(ActionOpData.sanitize({ id, name, v: 1, data: sized(4097) })).to.eql({ id, name, v: 1 });
  });

  it('counts bytes, not characters', () => {
    expect(ActionOpData.sanitize({ id, name, data: { a: '名'.repeat(1400) } })).to.eql({ id, name });
  });

  it('drops non-object data', () => {
    for (const bad of ['s', 5, true, null, [data], new Date()]) {
      expect(ActionOpData.sanitize({ id, name, data: bad })).to.eql({ id, name });
    }
  });

  it('drops data that cannot be serialized, without throwing', () => {
    const cycle = {}; cycle.self = cycle;
    expect(ActionOpData.sanitize({ id, name, data: cycle })).to.eql({ id, name });
  });

  it('drops a v that is not an integer', () => {
    for (const bad of ['1', 1.5, null, { n: 1 }]) {
      expect(ActionOpData.sanitize({ id, name, v: bad })).to.eql({ id, name });
    }
  });

  it('drops unknown op keys', () => {
    expect(ActionOpData.sanitize({ id, name, v: 1, host: 'h', extra: {} })).to.eql({ id, name, v: 1 });
  });

  it('returns nothing for what is no object', () => {
    for (const bad of [undefined, null, 's', 5, [id]]) {
      expect(ActionOpData.sanitize(bad)).to.equal(undefined);
    }
  });

  // netbot normalizes msg.data first; recordTracelog then stores {mtype, ...data} as the row's action
  it('a row recorded with op data stores the sanitized op', () => {
    const sent = { item: 'policy', value: {}, op: { id, name, v: 1, data, host: 'h' } };
    const row = { action: Object.assign({ mtype: 'cmd' }, ActionOp.normalize(sent)) };
    expect(row.action.op).to.eql({ id, name, v: 1, data });
    const big = { item: 'policy', op: { id, name, v: 1, data: sized(4097) } };
    expect(ActionOp.normalize(big).op).to.eql({ id, name, v: 1 });
  });

  it('takes op data off what goes to the trace log, leaving the recorded action', () => {
    const action = { mtype: 'cmd', item: 'policy', op: { id, name, v: 1, data } };
    expect(ActionOpData.forTrace(action)).to.eql({ mtype: 'cmd', item: 'policy', op: { id, name, v: 1 } });
    expect(action.op.data).to.equal(data);
    const plain = { mtype: 'cmd', item: 'policy', op: { id, name } };
    expect(ActionOpData.forTrace(plain)).to.equal(plain);
    expect(ActionOpData.forTrace(null)).to.equal(null);
  });

  // request log lines print whole objects: the request msg, its envelope and the RecordAction event
  it('takes op data off what goes to a log line, keeping id name v and leaving the input', () => {
    const op = { id, name, v: 1, data };
    const bare = { id, name, v: 1 };
    const msg = { id: 'm1', mtype: 'set', data: { item: 'host', value: {}, op } };
    expect(ActionOpData.forLog(msg)).to.eql({ id: 'm1', mtype: 'set', data: { item: 'host', value: {}, op: bare } });
    const message = { suppressLog: false, obj: msg };
    expect(ActionOpData.forLog(message)).to.eql({ suppressLog: false, obj: ActionOpData.forLog(msg) });
    const event = { type: 'RecordAction', action: { id: 'm1', action: { mtype: 'set', item: 'host', op } } };
    expect(ActionOpData.forLog(event)).to.eql({ type: 'RecordAction', action: { id: 'm1', action: { mtype: 'set', item: 'host', op: bare } } });
    expect([msg.data.op, message.obj.data.op, event.action.action.op]).to.eql([op, op, op]);
    expect(op.data).to.equal(data);
  });

  it('gives a log line anything without op data as it is', () => {
    for (const plain of [undefined, null, 's', { data: { op: { id, name } } }, { type: 'DeviceUpdate' }]) {
      expect(ActionOpData.forLog(plain)).to.equal(plain);
    }
  });

  // a batch carries an op per child, and its reply echoes each child
  const child = (op) => ({ mtype: 'set', data: { item: 'host', value: {}, op } });
  const full = { id, name, v: 1, data };
  const bare = { id, name, v: 1 };

  it('takes op data off the children of a batch, leaving the input', () => {
    const plain = child({ id, name });
    const msg = { id: 'm1', data: { item: 'batchAction', value: [child(full), plain] } };
    const out = ActionOpData.forLog(msg);
    expect(out.data).to.eql({ item: 'batchAction', value: [child(bare), plain] });
    expect(out.data.value[1]).to.equal(plain);
    expect(ActionOpData.forTrace(msg.data)).to.eql(out.data);
    expect(ActionOpData.forLog({ obj: msg })).to.eql({ obj: out });
    expect(msg.data.value[0].data.op).to.eql(full);
  });

  it('takes op data off the children a batch reply echoes, leaving the input', () => {
    const reply = { code: 200, data: [{ msg: child(full), result: { code: 200 } }] };
    expect(ActionOpData.forLog(reply)).to.eql({ code: 200, data: [{ msg: child(bare), result: { code: 200 } }] });
    expect(reply.data[0].msg.data.op).to.eql(full);
  });

  it('gives a log line a batch or a reply without op data as it is', () => {
    const msg = { data: { item: 'batchAction', value: [child({ id, name }), null] } };
    const reply = { data: [{ msg: child(bare) }, 's'] };
    for (const plain of [msg, reply, { data: [1, 2] }, { data: { value: 'x' } }, { data: null }]) {
      expect(ActionOpData.forLog(plain)).to.equal(plain);
    }
  });
  // the pro API route logs a request before its op is normalized
  it('takes data off an op of any shape, leaving the input', () => {
    const readable = { id, name };
    const shapes = [
      [[{ id, name, data }], [readable]],
      [[[{ id, name, data }], 's'], [[readable], 's']],
      [{ id, name, nested: { data } }, readable],
      [{ id: { data }, name, data: [data] }, { name }],
    ];
    for (const [op, expected] of shapes) {
      const sent = JSON.stringify(op);
      const msg = { mtype: 'set', data: { item: 'host', op } };
      expect(ActionOpData.forLog(msg).data.op).to.eql(expected);
      expect(ActionOpData.forLog({ data: { item: 'batchAction', value: [msg] } }).data.value[0].data.op).to.eql(expected);
      expect(ActionOpData.forTrace(msg.data).op).to.eql(expected);
      expect(JSON.stringify(op)).to.equal(sent);
    }
  });

  it('sums up no op id that is not a plain value', () => {
    expect(ActionOpData.summary({ data: { op: { id: { data } } } }).op).to.equal(undefined);
  });
});

// the App sends op data only to a box that reports this init feature: an older box writes data.op to Trace.log
// and keeps it in the action history as it came
describe('ActionOpData init feature', () => {
  const fs = require('fs');
  const path = require('path');

  it('is named actionOpData, the key the App reads', () => {
    expect(ActionOpData.APP_FEATURE).to.equal('actionOpData');
  });

  it('is reported among the init features', () => {
    const src = fs.readFileSync(path.join(__dirname, '../net2/HostManager.js'), 'utf8');
    const features = src.match(/json\.features = \{[^}]*\}/);
    expect(features, 'json.features in basicDataForInit').to.not.equal(null);
    expect(features[0]).to.include('[ActionOpData.APP_FEATURE]: true');
    expect(src).to.match(/const ActionOpData = require\('\.\.\/lib\/ActionOpData\.js'\)/);
  });
});

// the log and trace lines a request with an op reaches
describe('ActionOpData at the sync queue, trace publish and group message log lines', () => {
  const fs = require('fs');
  const path = require('path');
  const source = (file) => fs.readFileSync(path.join(__dirname, '..', file), 'utf8');
  const data = { device: { name: 'DYphone' } };
  const op = { id: 'op-1', name: 'rules.rule.created', v: 1, data };

  it('sums up a queued request as mtype, item and op id', () => {
    const msg = { mtype: 'set', data: { item: 'host', value: {}, op }, response: { code: 200, data: [{ msg: { data: { op } } }] } };
    expect(ActionOpData.summary(msg)).to.eql({ mtype: 'set', item: 'host', op: 'op-1' });
    expect(ActionOpData.summary({ mtype: 'cmd', data: { item: 'ping' } })).to.eql({ mtype: 'cmd', item: 'ping', op: undefined });
    expect(ActionOpData.summary(undefined)).to.eql({ mtype: undefined, item: undefined, op: undefined });
  });

  it('logs only that sum when a request is queued for MSP', () => {
    const lines = source('sensor/GuardianSensor.js').split('\n').filter(l => l.includes('admin status is on, enqueue op'));
    expect(lines.map(l => l.trim())).to.eql(['log.debug("enqueueOpToMsp: admin status is on, enqueue op", ActionOpData.summary(op));']);
  });

  it('publishes the trace record without op data', () => {
    const lines = source('lib/ControllerBot.js').split('\n').filter(l => l.includes('publish(Message.MSG_TRACE'));
    expect(lines.map(l => l.trim())).to.eql(['pclient.publish(Message.MSG_TRACE, JSON.stringify(redactLog(Object.assign({}, a, { action: ActionOpData.forTrace(a.action) }))));']);
  });

  it('logs only the mtype of a group message it cannot handle', () => {
    const lines = source('lib/ControllerBot.js').split('\n').filter(l => l.includes('Invalid error message'));
    expect(lines.map(l => l.trim())).to.eql(['log.error("Invalid error message:", ri && ri.mtype);']);
  });
});
