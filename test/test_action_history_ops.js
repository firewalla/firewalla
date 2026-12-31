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
const _ = require('lodash');
const ActionHistoryOps = require('../lib/ActionHistoryOps.js');
const ActionPlugin = require('../sensor/ActionPlugin.js');
const rclient = require('../util/redis_manager').getRedisClient();

const T = 1800000000; // a fixed now, in seconds
const device = { mac: 'AA:BB:CC:00:00:01', name: 'DYphone' };
const group = { tag: '1', name: 'Kids' };

// a saved action history row; op is action.op as ActionOp.normalize keeps it
function row(ts, op, extra = {}) {
  const action = { item: 'policy:create', mtype: 'cmd', value: { target: 'example.com' } };
  if (op) action.op = op;
  return Object.assign({ id: `msg-${ts}`, ts, target: '0', action, appInfo: { eid: 'eid-1', platform: 'ios' }, success: true }, extra);
}
const op1 = (more) => Object.assign({ id: 'op-1', name: 'rules.rule.created', v: 1 }, more);
const op2 = (more) => Object.assign({ id: 'op-2', name: 'rules.rule.paused', v: 1 }, more);
// a row with the id the box recorded for it
const acted = (ts, op, objectId, extra) => {
  const r = row(ts, op, extra);
  r.action.objectId = objectId;
  return r;
};

describe('ActionHistoryOps.collapse', () => {
  it('collapse keeps one entry per opid with first-row data', () => {
    const rows = [
      row(T - 30, op1({ data: { device } })),
      row(T - 20, op2({ data: { group } })),
      row(T - 10, op1()),
    ];
    const entries = ActionHistoryOps.collapse(rows, {});
    expect(entries.map(e => e.action.op.id)).to.eql(['op-2', 'op-1']); // by lastTs, oldest first
    const e1 = entries[1];
    expect(e1.ts).to.equal(T - 30);
    expect(e1.id).to.equal(`msg-${T - 30}`);
    expect(e1.action.op).to.eql(op1({ data: { device } }));
    expect(_.pick(e1, ['opCount', 'opFailed', 'firstTs', 'lastTs'])).to.eql({ opCount: 2, opFailed: 0, firstTs: T - 30, lastTs: T - 10 });

    // newest first when reverse, the rows read newest first too: the body is still the oldest row
    const reversed = ActionHistoryOps.collapse(rows.slice().reverse(), { reverse: true });
    expect(reversed.map(e => e.action.op.id)).to.eql(['op-1', 'op-2']);
    expect(reversed[0].ts).to.equal(T - 30);
    // the rows read are not changed
    expect(rows[2].action.op).to.eql(op1());
  });

  it('collapse takes data from the first row that has it', () => {
    const rows = [row(T - 30, op1()), row(T - 20, op1({ data: { device } })), row(T - 10, op1({ data: { group } }))];
    const [e] = ActionHistoryOps.collapse(rows, {});
    expect(e.ts).to.equal(T - 30);
    expect(e.action.op).to.eql(op1({ data: { device } }));
    expect(e.opCount).to.equal(3);
    expect(rows[0].action.op).to.not.have.property('data');
  });

  it('collapse with no data row gives an entry without data', () => {
    const [e] = ActionHistoryOps.collapse([row(T - 20, op1()), row(T - 10, op1())], {});
    expect(e.action.op).to.eql(op1());
    expect(e.action.op).to.not.have.property('data');
  });

  it('collapse gives the recorded object id of the first row', () => {
    const rows = [acted(T - 30, op1(), { pid: '112' }), acted(T - 20, op1(), { pid: '113' })];
    const [e] = ActionHistoryOps.collapse(rows, {});
    expect(e.objectId).to.eql({ pid: '112' });
    // the rows read newest first give the same
    expect(ActionHistoryOps.collapse(rows.slice().reverse(), { reverse: true })[0].objectId).to.eql({ pid: '112' });
  });

  it('collapse takes the object id from the first row that has one', () => {
    const rows = [
      row(T - 40, op1(), { success: false }),
      acted(T - 30, op1(), {}),
      acted(T - 20, op1(), { uid: '5', affiliatedUid: '6' }),
      acted(T - 10, op1(), { uid: '7' }),
    ];
    const [e] = ActionHistoryOps.collapse(rows, {});
    expect(e.objectId).to.eql({ uid: '5', affiliatedUid: '6' });
    expect(e.ts).to.equal(T - 40);
    expect(e.action).to.not.have.property('objectId');
  });

  it('collapse with no object id row gives an entry without one', () => {
    const [e] = ActionHistoryOps.collapse([row(T - 20, op1()), acted(T - 10, op1(), {})], {});
    expect(e).to.not.have.property('objectId');
  });

  it('collapse counts failed rows', () => {
    const rows = [
      row(T - 40, op1({ data: { device } })),
      row(T - 30, op1(), { success: false, error: 'invalid' }),
      row(T - 20, op1(), { success: false }),
      row(T - 10, op1(), { success: undefined }), // no result is no failure
    ];
    const [e] = ActionHistoryOps.collapse(rows, {});
    expect(e.opCount).to.equal(4);
    expect(e.opFailed).to.equal(2);
  });

  it('collapse gives each name under one op id its own entry', () => {
    const other = op1({ name: 'rules.rule.paused' });
    const rows = [
      row(T - 30, op1({ data: { device } })),
      acted(T - 20, other, { pid: '113' }),
      row(T - 10, op1()),
    ];
    const entries = ActionHistoryOps.collapse(rows, {});
    expect(entries.map(e => [e.action.op.name, e.opCount, e.firstTs, e.lastTs]))
      .to.eql([['rules.rule.paused', 1, T - 20, T - 20], ['rules.rule.created', 2, T - 30, T - 10]]);
    expect(entries[0].action.op).to.not.have.property('data');
    expect(entries[1]).to.not.have.property('objectId');
  });

  // a long flow's marker row
  const marker = (ts, op, item, value) => {
    const r = row(ts, op);
    r.action = { item, mtype: 'cmd', value: Object.assign({ activityId: 'a-1', kind: 'import' }, value), op };
    return r;
  };
  const flow = (more) => Object.assign({ id: 'op-3', name: 'activity.import', v: 1 }, more);

  it('collapse gives a finished flow the result of its end marker', () => {
    const rows = [marker(T - 30, flow(), 'activity:begin'), row(T - 20, flow()), marker(T - 10, flow(), 'activity:end', { result: 'success' })];
    const [e] = ActionHistoryOps.collapse(rows, {});
    expect(e.end).to.eql({ result: 'success' });
    expect(e.action).to.eql(Object.assign({}, rows[0].action, { op: flow() }));
  });

  it('collapse keeps the failed parts of an end marker as stored', () => {
    const failed = { items: ['groups'], total: 1 };
    const rows = [marker(T - 30, flow(), 'activity:begin'), marker(T - 10, flow(), 'activity:end', { result: 'success', failed })];
    expect(ActionHistoryOps.collapse(rows, { reverse: true })[0].end).to.eql({ result: 'success', failed });
  });

  it('collapse takes no end from a failed or non-cmd end marker', () => {
    const failedRow = marker(T - 10, flow(), 'activity:end', { result: 'success' });
    failedRow.success = false;
    const setRow = marker(T - 10, flow(), 'activity:end', { result: 'success' });
    setRow.action.mtype = 'set';
    for (const end of [failedRow, setRow]) {
      const [e] = ActionHistoryOps.collapse([marker(T - 30, flow(), 'activity:begin'), end], {});
      expect(e, JSON.stringify(end)).to.not.have.property('end');
    }
  });

  it('collapse takes no end from a marker whose result is not a string', () => {
    for (const result of [null, '', 3, { a: 1 }, ['success']]) {
      const [e] = ActionHistoryOps.collapse([marker(T - 30, flow(), 'activity:begin'), marker(T - 10, flow(), 'activity:end', { result })], {});
      expect(e, JSON.stringify(result)).to.not.have.property('end');
    }
  });

  it('collapse takes no end from a marker with malformed failed parts', () => {
    for (const failed of [null, 'groups', ['groups'], { items: 'groups', total: 1 }, { items: ['groups', 3], total: 2 }, { items: ['groups'] }, { items: ['groups', 'rules'], total: 1 }]) {
      const [e] = ActionHistoryOps.collapse([marker(T - 30, flow(), 'activity:begin'), marker(T - 10, flow(), 'activity:end', { result: 'success', failed })], {});
      expect(e, JSON.stringify(failed)).to.not.have.property('end');
    }
  });

  it('collapse gives a flow without an end marker no end', () => {
    const [e] = ActionHistoryOps.collapse([marker(T - 30, flow(), 'activity:begin'), row(T - 20, flow())], {});
    expect(e).to.not.have.property('end');
  });

  it('collapse gives an op that is no flow no end', () => {
    const [e] = ActionHistoryOps.collapse([row(T - 20, op1({ data: { device } })), row(T - 10, op1())], {});
    expect(e).to.not.have.property('end');
  });

  it('collapse gives no end to an op that is no flow but holds an activity:end row', () => {
    const rows = [row(T - 20, op1({ data: { device } })), marker(T - 10, op1(), 'activity:end', { result: 'failed' })];
    const [e] = ActionHistoryOps.collapse(rows, {});
    expect(e.opCount).to.equal(2);
    expect(e).to.not.have.property('end');
  });

  it('collapse drops rows without op name', () => {
    const rows = [
      row(T - 50),
      row(T - 40, { id: 'op-unnamed' }),
      row(T - 30, { id: 'op-empty', name: '' }),
      row(T - 25, { name: 'rules.rule.created' }),
      row(T - 20, op1()),
      row(T - 10, op1({ id: 'op-ts' }), { ts: 'x' }),
    ];
    const entries = ActionHistoryOps.collapse(rows, {});
    expect(entries.map(e => e.action.op.id)).to.eql(['op-1']);
    expect(entries[0].opCount).to.equal(1);
  });
});

describe('ActionHistoryOps.SPAN_SEC', () => {
  it('is 40 minutes, the longest adoption flow', () => {
    expect(ActionHistoryOps.SPAN_SEC).to.equal(2400);
  });
});

describe('ActionHistoryOps.page', () => {
  const rows = [
    row(T - 300, op1()), row(T - 250, op1()), // op-1
    row(T - 220, op2()), row(T - 120, op2()), // op-2
  ];

  it('a read cut by its limit ends the page at its last row', () => {
    // newest first, the read stopped at T - 220; the margin below it brought op-1's rows
    expect(ActionHistoryOps.pageBounds({ lo: -Infinity, hi: T, reverse: true, truncated: true, edge: T - 220 })).to.eql({ low: T - 220, high: T });
    const newest = ActionHistoryOps.page(rows, { low: T - 220, high: T, count: 10, reverse: true, truncated: true });
    expect(newest.entries.map(e => [e.action.op.id, e.opCount])).to.eql([['op-2', 2]]);
    expect(newest.nextTs).to.equal(T - 220); // the next ets, inclusive: op-1 comes on it
    // oldest first, the read stopped at T - 250; the margin above it shows op-2 ends after it
    expect(ActionHistoryOps.pageBounds({ lo: T - 1000, hi: T, reverse: false, truncated: true, edge: T - 250 })).to.eql({ low: T - 1000, high: T - 250 });
    const oldest = ActionHistoryOps.page(rows, { low: T - 1000, high: T - 250, count: 10, reverse: false, truncated: true });
    expect(oldest.entries.map(e => [e.action.op.id, e.opCount])).to.eql([['op-1', 2]]);
    expect(oldest.nextTs).to.equal(T - 250); // the next ts, exclusive
    expect(ActionHistoryOps.pageBounds({ lo: T - 1000, hi: T, reverse: true, truncated: false, edge: T - 300 })).to.eql({ low: T - 1000, high: T });
  });

  it('ops ending on the same ts stay on one page', () => {
    // two rows on one ts: only rows saved before every record got its own millisecond
    const tied = [
      row(T - 400, { id: 'op-3', name: 'rules.rule.created' }),
      row(T - 300, op1()), row(T - 100, op1()),
      row(T - 200, op2()), row(T - 100, op2()),
      row(T - 50, { id: 'op-4', name: 'rules.rule.created' }),
    ];
    const newest = ActionHistoryOps.page(tied, { low: -Infinity, high: T, count: 2, reverse: true });
    expect(newest.entries.map(e => e.action.op.id)).to.eql(['op-4', 'op-2', 'op-1']);
    expect(newest.nextTs).to.equal(T - 400);
    const oldest = ActionHistoryOps.page(tied, { low: -Infinity, high: T, count: 2, reverse: false });
    expect(oldest.entries.map(e => e.action.op.id)).to.eql(['op-3', 'op-1', 'op-2']);
    expect(oldest.nextTs).to.equal(T - 100);
  });

  it('count limits entries, the next page starts at the first one left out', () => {
    const newest = ActionHistoryOps.page(rows, { low: -Infinity, high: T, count: 1, reverse: true });
    expect(newest.entries.map(e => e.action.op.id)).to.eql(['op-2']);
    expect(newest.nextTs).to.equal(T - 250); // the App sends it as ets, which is inclusive
    const oldest = ActionHistoryOps.page(rows, { low: -Infinity, high: T, count: 1, reverse: false });
    expect(oldest.entries.map(e => e.action.op.id)).to.eql(['op-1']);
    expect(oldest.nextTs).to.equal(T - 250); // sent as ts, which is exclusive
    const all = ActionHistoryOps.page(rows, { low: -Infinity, high: T, count: 2, reverse: false });
    expect(all.entries.length).to.equal(2);
    expect(all.nextTs).to.equal(null);
  });
});

// an in-memory action:history behind the box's redis client, as zrangebyscore reads it
function fakeHistory(rows) {
  const set = rows.map(r => ({ score: Number(r.ts), member: JSON.stringify(r) })).sort((a, b) => a.score - b.score);
  const bound = (b, lower) => {
    if (b === '-inf') return { v: -Infinity, open: false };
    if (b === '+inf') return { v: Infinity, open: false };
    const s = String(b);
    return s.startsWith('(') ? { v: Number(s.slice(1)), open: true } : { v: Number(s), open: false };
  };
  const inRange = (score, min, max) => (min.open ? score > min.v : score >= min.v) && (max.open ? score < max.v : score <= max.v);
  const read = (list, min, max, args) => {
    let hits = list.filter(e => inRange(e.score, bound(min), bound(max)));
    const li = args.indexOf('LIMIT');
    if (li >= 0) hits = hits.slice(Number(args[li + 1]), Number(args[li + 1]) + Number(args[li + 2]));
    return args.includes('WITHSCORES') ? _.flatMap(hits, e => [e.member, String(e.score)]) : hits.map(e => e.member);
  };
  const calls = [];
  return {
    calls,
    zrangebyscoreAsync: async (key, min, max, ...args) => { calls.push(['zrangebyscore', key, min, max, ...args]); return read(set, min, max, args) },
    zrevrangebyscoreAsync: async (key, max, min, ...args) => { calls.push(['zrevrangebyscore', key, max, min, ...args]); return read(set.slice().reverse(), min, max, args) },
  };
}

describe('ActionPlugin.getActionHistory with op and opid', () => {
  let saved;
  const use = (rows) => {
    const fake = fakeHistory(rows);
    rclient.zrangebyscoreAsync = fake.zrangebyscoreAsync;
    rclient.zrevrangebyscoreAsync = fake.zrevrangebyscoreAsync;
    return fake;
  };
  beforeEach(() => { saved = _.pick(rclient, ['zrangebyscoreAsync', 'zrevrangebyscoreAsync']) });
  afterEach(() => { Object.assign(rclient, saved) });

  it('an op split across the page edge appears once, on the page of its newest row', async () => {
    const plugin = new ActionPlugin({});
    const rows = [
      row(T - 400, op2({ data: { group } })), // op-2: whole in the older page
      row(T - 40, op1({ data: { device } })), // op-1: begins in the older page...
      row(T - 35), // an untagged row
      row(T - 20, op1(), { success: false }), // ...and ends in the newer one
      row(T - 10, { id: 'op-3', name: 'rules.rule.deleted' }),
    ];
    use(rows);
    // newest first: (T - 30, T] then (T - 1000, T - 30]
    const newer = await plugin.getActionHistory({ op: true, reverse: true, count: 10, ts: T - 30, ets: T });
    expect(newer.opCollapsed).to.equal(true);
    expect(newer.actions.map(e => e.action.op.id)).to.eql(['op-3', 'op-1']);
    expect(newer.count).to.equal(2);
    expect(newer.nextTs).to.equal(null);
    const e1 = newer.actions[1];
    expect(e1.ts).to.equal(T - 40);
    expect(e1.action.op.data).to.eql({ device });
    expect(_.pick(e1, ['opCount', 'opFailed', 'firstTs', 'lastTs'])).to.eql({ opCount: 2, opFailed: 1, firstTs: T - 40, lastTs: T - 20 });
    const older = await plugin.getActionHistory({ op: true, reverse: true, count: 10, ts: T - 1000, ets: T - 30 });
    expect(older.actions.map(e => e.action.op.id)).to.eql(['op-2']);

    // oldest first, the same split
    const first = await plugin.getActionHistory({ op: true, count: 10, ts: T - 1000, ets: T - 30 });
    expect(first.actions.map(e => e.action.op.id)).to.eql(['op-2']);
    const second = await plugin.getActionHistory({ op: true, count: 10, ts: T - 30, ets: T });
    expect(second.actions.map(e => e.action.op.id)).to.eql(['op-1', 'op-3']);
    expect(second.actions[0].opCount).to.equal(2);

    // count pages too: the next page starts at the first entry left out
    const p1 = await plugin.getActionHistory({ op: true, reverse: true, count: 1, ts: T - 1000, ets: T });
    expect(p1.actions.map(e => e.action.op.id)).to.eql(['op-3']);
    const p2 = await plugin.getActionHistory({ op: true, reverse: true, count: 1, ts: T - 1000, ets: p1.nextTs });
    expect(p2.actions.map(e => e.action.op.id)).to.eql(['op-1']);
    expect(p2.actions[0].opCount).to.equal(2);
    const p3 = await plugin.getActionHistory({ op: true, reverse: true, count: 1, ts: T - 1000, ets: p2.nextTs });
    expect(p3.actions.map(e => e.action.op.id)).to.eql(['op-2']);
    expect(p3.nextTs).to.equal(null);
  });

  it('each piece of a split op has the object id of its own rows', async () => {
    const plugin = new ActionPlugin({});
    // op-1's rows are more than SPAN_SEC apart, so no page reads both
    const span = ActionHistoryOps.SPAN_SEC;
    const early = T - 3 * span;
    use([acted(early, op1(), { pid: '112' }), row(T - 10, op1())]);
    const newer = await plugin.getActionHistory({ op: true, reverse: true, count: 10, ts: T - span, ets: T });
    expect(newer.actions.map(e => [e.action.op.id, e.opCount])).to.eql([['op-1', 1]]);
    expect(newer.actions[0]).to.not.have.property('objectId');
    const older = await plugin.getActionHistory({ op: true, reverse: true, count: 10, ts: early - 10, ets: early + 10 });
    expect(older.actions.map(e => [e.action.op.id, e.opCount])).to.eql([['op-1', 1]]);
    expect(older.actions[0].objectId).to.eql({ pid: '112' });
  });

  it('pages cut by the read limit still give each op once, whole', async () => {
    const plugin = new ActionPlugin({});
    // 600 rows 5 s apart, ops of 3 rows; every third op leaves a row untagged
    const rows = _.range(600).map(i => row(T - 3000 + i * 5, i % 9 === 8 ? null : { id: `op-${Math.floor(i / 3)}`, name: 'rules.rule.created' }, { success: i % 4 !== 0 }));
    const truth = _.groupBy(rows.filter(r => r.action.op), r => r.action.op.id);
    use(rows);
    for (const reverse of [true, false]) {
      const seen = [];
      let ts = T - 4000, ets = T, pages = 0;
      for (; pages < 50; pages++) {
        const res = await plugin.getActionHistory({ op: true, reverse, count: 30, ts, ets });
        seen.push(...res.actions);
        if (res.nextTs === null) break;
        if (reverse) ets = res.nextTs; else ts = res.nextTs;
      }
      expect(pages).to.be.above(2);
      expect(seen.map(e => e.action.op.id).sort()).to.eql(Object.keys(truth).sort());
      for (const e of seen) {
        const t = truth[e.action.op.id];
        expect([e.opCount, e.opFailed, e.firstTs, e.lastTs]).to.eql([t.length, t.filter(r => !r.success).length, t[0].ts, _.last(t).ts]);
      }
      const order = seen.map(e => e.lastTs);
      expect(order).to.eql(reverse ? _.sortBy(order).reverse() : _.sortBy(order));
    }
  });

  it('the older margin takes the page read\'s limit, the newer one the op row cap', async () => {
    const plugin = new ActionPlugin({});
    for (const [count, limit] of [[10, 200], [100, 400], [1000, 2000]]) for (const reverse of [true, false]) {
      const fake = use([row(T - 50, op1()), row(T - 10, op2())]);
      await plugin.getActionHistory({ op: true, reverse, count, ts: T - 1000, ets: T });
      expect(fake.calls.length).to.equal(3);
      const limitOf = (call) => call.slice(call.indexOf('LIMIT'));
      const [pageRead, above, below] = fake.calls;
      expect(limitOf(pageRead)).to.eql(['LIMIT', 0, limit]);
      expect(above[0]).to.equal('zrangebyscore');
      expect(limitOf(above)).to.eql(['LIMIT', 0, 2000]);
      expect(below[0]).to.equal('zrevrangebyscore');
      expect(limitOf(below)).to.eql(['LIMIT', 0, limit]);
    }
  });

  it('an op with a busy window between its rows comes once', async () => {
    const plugin = new ActionPlugin({});
    // op-long has rows at T - 1000 and T - 100, 500 one-row ops between them
    const rows = [row(T - 1000, { id: 'op-long', name: 'rules.rule.created' }), row(T - 100, { id: 'op-long', name: 'rules.rule.created' })]
      .concat(_.range(500).map(i => row(T - 900 + i, { id: `op-${i}`, name: 'rules.rule.created' })));
    use(rows);
    for (const reverse of [true, false]) {
      const seen = [];
      let ts = T - 4000, ets = T, pages = 0;
      for (; pages < 50; pages++) {
        const res = await plugin.getActionHistory({ op: true, reverse, count: 50, ts, ets });
        seen.push(...res.actions.map(e => e.action.op.id));
        if (res.nextTs === null) break;
        if (reverse) ets = res.nextTs; else ts = res.nextTs;
      }
      expect(pages).to.be.above(5);
      expect(seen.filter(id => id === 'op-long')).to.eql(['op-long']);
      expect(seen.length).to.equal(501);
      expect(_.uniq(seen).length).to.equal(501);
    }
  });

  it('opid returns all rows of one op', async () => {
    const plugin = new ActionPlugin({});
    const span = ActionHistoryOps.SPAN_SEC;
    const rows = [
      row(T - 100000, op1()), // the same id long before, outside the read
      row(T - 100, op1({ data: { device } })),
      row(T - 60, op1(), { success: false }),
      row(T - 50, op2()),
      row(T - 40),
      row(T - 30, op1(), { action: { item: 'policy:create', autoTriggered: true, op: op1() } }), // hidden as before
      row(T - 20, op1()),
    ];
    const fake = use(rows);
    const res = await plugin.getActionHistory({ opid: 'op-1', ts: T - 100, ets: T - 20, reverse: true });
    expect(res.actions.map(r => r.ts)).to.eql([T - 100, T - 60, T - 20]);
    expect(res.actions[1].success).to.equal(false);
    expect(res.count).to.equal(3);
    expect(res).to.not.have.property('opCollapsed');
    // one read, of the op's own time range
    expect(fake.calls.length).to.equal(1);
    const [cmd, , min, max] = fake.calls[0];
    expect(cmd).to.equal('zrangebyscore');
    expect(Number(min)).to.equal(T - 100);
    expect(Number(max)).to.equal(T - 20);
    expect(span).to.be.above(0);
  });

  it('opid returns only the rows with the first name under that id', async () => {
    const plugin = new ActionPlugin({});
    const other = op1({ name: 'rules.rule.paused' });
    use([row(T - 50, { id: 'op-1' }), row(T - 40, op1()), row(T - 30, other), row(T - 20, op1()), row(T - 10, other)]);
    const res = await plugin.getActionHistory({ opid: 'op-1', ts: T - 50, ets: T });
    expect(res.actions.map(r => r.ts)).to.eql([T - 40, T - 20]);
    expect(res.count).to.equal(2);
    // the second entry's own range starts at its own first row
    const second = await plugin.getActionHistory({ opid: 'op-1', ts: T - 30, ets: T - 10 });
    expect(second.actions.map(r => r.ts)).to.eql([T - 30, T - 10]);
  });

  it('opid with no named row in the range returns the rows of that id', async () => {
    const plugin = new ActionPlugin({});
    use([row(T - 20, { id: 'op-1' }), row(T - 10, { id: 'op-1' })]);
    const res = await plugin.getActionHistory({ opid: 'op-1', ts: T - 20, ets: T - 10 });
    expect(res.actions.map(r => r.ts)).to.eql([T - 20, T - 10]);
  });

  it('opid with ts and ets finds the op behind a busy window', async () => {
    const plugin = new ActionPlugin({});
    // 6000 other rows in the 40 minutes before the op, more than one read takes
    const busy = _.range(6000).map(i => row(Math.round((T - 2400 + i * 0.4) * 1000) / 1000, i % 2 ? op2() : null));
    const own = [row(T + 1, op1({ data: { device } })), row(T + 5, op1()), row(T + 9, op1())];
    use(busy.concat(own));
    const res = await plugin.getActionHistory({ opid: 'op-1', ts: T + 1, ets: T + 9 });
    expect(res.actions.map(r => r.ts)).to.eql([T + 1, T + 5, T + 9]);
  });

  it('opid says where to read on when the row limit cuts the range', async () => {
    const plugin = new ActionPlugin({});
    // 5200 other rows between the op's first and last row, more than one read takes
    const busy = _.range(5200).map(i => row(T + 1 + i, i % 2 ? op2() : null));
    use([row(T, op1({ data: { device } })), ...busy, row(T + 6000, op1())]);
    const cut = await plugin.getActionHistory({ opid: 'op-1', ts: T, ets: T + 6000 });
    expect(cut.actions.map(r => r.ts)).to.eql([T]);
    expect(cut.nextTs).to.equal(T + 4999); // the last row read
    const rest = await plugin.getActionHistory({ opid: 'op-1', ts: cut.nextTs, ets: T + 6000 });
    expect(rest.actions.map(r => r.ts)).to.eql([T + 6000]);
    expect(rest.nextTs).to.equal(null);
  });

  it('opid under the row limit gives no nextTs', async () => {
    const plugin = new ActionPlugin({});
    const busy = _.range(4997).map(i => row(T + 1 + i));
    use([row(T, op1()), ...busy, row(T + 6000, op1())]); // 4999 rows
    const res = await plugin.getActionHistory({ opid: 'op-1', ts: T, ets: T + 6000 });
    expect(res.actions.map(r => r.ts)).to.eql([T, T + 6000]);
    expect(res.nextTs).to.equal(null);
  });

  it('opid without ts and ets reads SPAN_SEC around now', async () => {
    const plugin = new ActionPlugin({});
    const span = ActionHistoryOps.SPAN_SEC;
    const now = Math.round(Date.now()) / 1000;
    const fake = use([row(now - span - 100, op1()), row(now - 300, op1()), row(now - 200, op1()), row(now - 100, op2())]);
    const res = await plugin.getActionHistory({ opid: 'op-1' });
    expect(res.actions.map(r => r.ts)).to.eql([now - 300, now - 200]);
    const [, , min, max] = fake.calls[0];
    expect(Number(max) - Number(min)).to.be.closeTo(2 * span, 1);
    expect(Number(min)).to.be.closeTo(now - span, 1);
  });

  it('a query without op is unchanged', async () => {
    const plugin = new ActionPlugin({});
    const rows = [
      row(T - 50, op1({ data: { device } })),
      row(T - 40),
      row(T - 30, op1(), { appInfo: { eid: 'eid-1', platform: 'android' } }),
      row(T - 20, null, { appInfo: { eid: 'eid-1', platform: 'ios', operator: { id: 'bg_job' } } }),
      row(T - 10, op2()),
    ];
    rows[4].action.objectId = { pid: '112' }; // stays in action, the row gets no field of its own
    const parsed = (list) => list.map(r => JSON.parse(JSON.stringify(r)));
    let fake = use(rows);
    let res = await plugin.getActionHistory({ reverse: true, count: 3, ts: T - 1000, ets: T });
    expect(fake.calls).to.eql([['zrevrangebyscore', 'action:history', T, `(${T - 1000}`, 'WITHSCORES', 'LIMIT', 0, 3]]);
    // bg_job is hidden, the page still ends at the last row read
    expect(res).to.eql({ count: 2, actions: parsed([rows[4], rows[2]]), nextTs: T - 30 });

    fake = use(rows);
    res = await plugin.getActionHistory({ count: 10, ts: T - 1000, ets: T, platform: 'ios' });
    expect(fake.calls).to.eql([['zrangebyscore', 'action:history', `(${T - 1000}`, T, 'WITHSCORES', 'LIMIT', 0, 10]]);
    expect(res).to.eql({ count: 3, actions: parsed([rows[0], rows[1], rows[4]]), nextTs: null });
    expect(res).to.not.have.property('opCollapsed');

    fake = use([]);
    res = await plugin.getActionHistory({ ts: T - 1000, ets: T });
    expect(res).to.eql({ count: 0, actions: [], nextTs: null });
  });
});

describe('ActionPlugin.recordAction', () => {
  let saved;
  beforeEach(() => { saved = _.pick(rclient, ['zrevrangeAsync', 'zrevrangebyscoreAsync', 'zaddAsync']) });
  afterEach(() => { Object.assign(rclient, saved) });

  it('stores a row with no group key, also after an earlier row of the same op', async () => {
    const stored = [];
    rclient.zrevrangeAsync = async () => [];
    rclient.zrevrangebyscoreAsync = async () => [];
    rclient.zaddAsync = async (key, ts, str) => { stored.push(JSON.parse(str)) };
    const plugin = new ActionPlugin({});
    plugin.addRefs = async () => {};
    await plugin.recordAction(row(T - 2, op1()));
    await plugin.recordAction(row(T - 1, op1()));
    expect(stored.map(r => r.ts)).to.eql([T - 2, T - 1]);
    for (const r of stored) expect(r.action).to.have.all.keys('item', 'mtype', 'value', 'op');
  });
});

describe('ActionPlugin.getActionHistory with rows stored with a group key', () => {
  let saved;
  beforeEach(() => { saved = _.pick(rclient, ['zrangebyscoreAsync', 'zrevrangebyscoreAsync']) });
  afterEach(() => { Object.assign(rclient, saved) });

  it('returns them unchanged, raw and collapsed by op', async () => {
    const grouped = (ts, op) => {
      const r = row(ts, op);
      r.action.group = { anchor: T - 20, rule: 'op' };
      return r;
    };
    const rows = [grouped(T - 20, op1()), grouped(T - 10, op1())];
    Object.assign(rclient, fakeHistory(rows));
    const plugin = new ActionPlugin({});
    const raw = await plugin.getActionHistory({ ts: T - 100, ets: T });
    expect(raw.actions).to.eql(rows);
    const ops = await plugin.getActionHistory({ op: true, ts: T - 100, ets: T });
    expect(ops.actions.map(e => [e.action.op.id, e.opCount])).to.eql([['op-1', 2]]);
    expect(ops.actions[0].action.group).to.eql({ anchor: T - 20, rule: 'op' });
  });
});
