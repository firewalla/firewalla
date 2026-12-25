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

const chai = require('chai');
const expect = chai.expect;
const fc = require('../net2/config.js');
const ActionGrouper = require('../lib/ActionGrouper.js');
const shipped = require('../lib/action_group_rules.json');

const row = (ts, item, value, more = {}) => Object.assign({ ts, id: `id-${ts}`, target: '0.0.0.0', appInfo: { eid: 'phone-a' },
  action: Object.assign({ mtype: 'cmd', item, value }, more.action) }, _.omit(more, 'action'));
const _ = require('lodash');

describe('ActionGrouper', () => {
  let getConfig;
  let rules;
  const withRules = (list, extra = {}) => { rules = Object.assign({ version: 1, rules: list }, extra) };
  before(() => {
    getConfig = fc.getConfig;
    fc.getConfig = () => Object.assign({}, getConfig(), rules ? { actionGroupRules: rules } : {});
  });
  after(() => { fc.getConfig = getConfig });
  beforeEach(() => { rules = null });

  it('compiles every shipped rule', () => {
    const g = new ActionGrouper();
    expect(g.config().rules.length).to.equal(shipped.rules.length);
  });

  it('joins a device set carrying the new group uid to the group created before it', () => {
    const g = new ActionGrouper();
    const create = row(100, 'tag:create', { name: 'Kids', obj: { type: 'group' } }, { action: { objectId: { uid: '5' } } });
    const add = row(103, 'policy', { tags: [5] }, { target: 'AA:BB:CC:DD:EE:01', action: { mtype: 'set' } });
    const other = row(104, 'policy', { tags: [6] }, { target: 'AA:BB:CC:DD:EE:02', action: { mtype: 'set' } });
    const otherPhone = row(105, 'policy', { tags: [5] }, { target: 'AA:BB:CC:DD:EE:03', action: { mtype: 'set' }, appInfo: { eid: 'phone-b' } });
    [create, add, other, otherPhone].forEach(r => g.group(r));
    expect(create.action).to.not.have.property('group');
    expect(add.action.group).to.eql({ anchor: 100, rule: 'create-group-with-devices' });
    expect(other.action).to.not.have.property('group'); // no common value
    expect(otherPhone.action).to.not.have.property('group'); // another phone
  });

  describe('custom rules', () => {
    const linkRule = { id: 'link', anchor: { action: { item: 'a' } }, followers: [{ action: { item: 'f' } }], link: [{ anchor: 'action.value.k', follower: 'target:after(x:)' }], windowSec: 10 };

    it('replaces the shipped rules with config actionGroupRules, and skips a rule it cannot read', () => {
      withRules([linkRule, { id: 'bad', anchor: { action: { item: 'a' } }, followers: [{ action: { item: 'f' }, value: { 'action.value.k': { near: 1 } } }], sameId: true, windowSec: 10 },
        { id: 'loose', anchor: { action: { item: 'a' } }, followers: [{ action: { item: 'f' } }], windowSec: 10 }]);
      expect(new ActionGrouper().config().rules.map(r => r.id)).to.eql(['link']);
      // a version it does not know falls back to the shipped file
      rules = { version: 2, rules: [linkRule] };
      expect(new ActionGrouper().config().rules.length).to.equal(shipped.rules.length);
    });

    it('links on a common value within the window only', () => {
      withRules([linkRule]);
      const g = new ActionGrouper();
      const a = row(100, 'a', { k: 7 });
      const f1 = row(105, 'f', {}, { target: 'x:7' });
      const f2 = row(111, 'f', {}, { target: 'x:7' });
      [a, f1, f2].forEach(r => g.group(r));
      expect(f1.action.group).to.eql({ anchor: 100, rule: 'link' });
      expect(f2.action).to.not.have.property('group'); // 11 s after the anchor
    });

    it('joins an adjacent follower only right after the group', () => {
      withRules([{ id: 'adj', anchor: { action: { item: 'a' } }, followers: [{ action: { item: 'f' } }], adjacent: true, windowSec: 60 }]);
      const g = new ActionGrouper();
      const rows = [row(100, 'a'), row(101, 'f'), row(102, 'f'), row(103, 'x'), row(104, 'f')];
      rows.forEach(r => g.group(r));
      expect(rows[1].action.group).to.eql({ anchor: 100, rule: 'adj' });
      expect(rows[2].action.group).to.eql({ anchor: 100, rule: 'adj' });
      expect(rows[4].action).to.not.have.property('group'); // another row came in between
    });

    it('lists the rows a before rule lets come first on the anchor', () => {
      withRules([{ id: 'pre', anchor: { action: { item: 'a' } }, followers: [{ action: { item: 'f' } }], sameId: true, before: true, windowSec: 60 }]);
      const g = new ActionGrouper();
      const f = row(100, 'f'); const a = row(101, 'a'); a.id = f.id;
      [f, a].forEach(r => g.group(r));
      expect(a.action.group).to.eql({ followers: [{ ts: 100, rule: 'pre' }] });
    });

    it('takes the first rule in file order, as a follower or as an anchor', () => {
      withRules([{ id: 'first', anchor: { action: { item: 'a' } }, followers: [{ action: { item: 'f' } }], adjacent: true, windowSec: 60 },
        { id: 'second', anchor: { action: { item: 'f' } }, followers: [{ action: { item: 'a' } }], sameId: true, before: true, windowSec: 60 }]);
      const g = new ActionGrouper();
      const rows = [row(100, 'a'), row(101, 'x'), row(102, 'a'), row(103, 'f')];
      rows[3].id = rows[0].id;
      rows.forEach(r => g.group(r));
      expect(rows[3].action.group).to.eql({ anchor: 102, rule: 'first' }); // not also the before link to 100
    });

    it('treats rows a before rule linked as one group for a later adjacent row', () => {
      withRules([{ id: 'pre', anchor: { action: { item: 'b' } }, followers: [{ action: { item: 'a' } }], adjacent: true, before: true, windowSec: 60 },
        { id: 'adj', anchor: { action: { item: 'a' } }, followers: [{ action: { item: 'f' } }], adjacent: true, windowSec: 60 }]);
      const g = new ActionGrouper();
      const rows = [row(100, 'a'), row(101, 'b'), row(102, 'f')];
      rows.forEach(r => g.group(r));
      expect(rows[1].action.group).to.eql({ followers: [{ ts: 100, rule: 'pre' }] });
      expect(rows[2].action.group).to.eql({ anchor: 100, rule: 'adj' }); // b, right before, is in a's group
    });

    it('never links to a row with a later ts', () => {
      withRules([linkRule]);
      const g = new ActionGrouper();
      const a = row(200, 'a', { k: 7 });
      const f = row(150, 'f', {}, { target: 'x:7' }); // the clock stepped back
      [a, f].forEach(r => g.group(r));
      expect(f.action).to.not.have.property('group');
    });

    it('skips a rule with an operator the engine does not define', () => {
      withRules([{ id: 'proto', anchor: { action: { item: 'a' } }, followers: [{ action: { item: 'f' }, value: { 'action.value.k': { toString: 1 } } }], sameId: true, windowSec: 10 }]);
      expect(new ActionGrouper().config().rules).to.eql([]);
    });

    it('marks automatic rows and keeps them out of groups', () => {
      withRules([{ id: 'adj', anchor: { action: { item: 'a' } }, followers: [{ action: { item: 'f' } }], adjacent: true, windowSec: 60 }],
        { automatic: [{ action: { item: 'auto' } }] });
      const g = new ActionGrouper();
      const rows = [row(100, 'a'), row(101, 'auto'), row(102, 'f')];
      rows.forEach(r => g.group(r));
      expect(rows[1].action.automatic).to.equal(true);
      expect(rows[2].action.group).to.eql({ anchor: 100, rule: 'adj' }); // an automatic row does not break adjacency
    });
  });

  describe('activities', () => {
    beforeEach(() => withRules([], { activity: { idleSec: 60, maxSec: { default: 600 } } }));

    it('folds the rows between begin and end under begin', () => {
      const g = new ActionGrouper();
      const rows = [row(100, 'activity:begin', { activityId: 'x1', kind: 'import' }), row(110, 'policy:create', {}),
        row(120, 'activity:end', { activityId: 'x1', result: 'ok' }), row(130, 'policy:create', {})];
      rows.forEach(r => g.group(r));
      expect(rows[1].action.group).to.eql({ anchor: 100, rule: 'activity:import' });
      expect(rows[2].action.group).to.eql({ anchor: 100, rule: 'activity:import' });
      expect(rows[3].action).to.not.have.property('group');
    });

    it('closes an activity left open after idleSec, a late end still finds it', () => {
      const g = new ActionGrouper();
      const rows = [row(100, 'activity:begin', { activityId: 'x2', kind: 'import' }), row(200, 'policy:create', {}),
        row(300, 'activity:end', { activityId: 'x2', result: 'interrupted' })];
      rows.forEach(r => g.group(r));
      expect(rows[1].action).to.not.have.property('group');
      expect(rows[2].action.group).to.eql({ anchor: 100, rule: 'activity:import' });
    });

    it('ends one at the next begin, ignores an end without begin', () => {
      const g = new ActionGrouper();
      const rows = [row(100, 'activity:begin', { activityId: 'x3', kind: 'a' }), row(101, 'activity:begin', { activityId: 'x4', kind: 'b' }),
        row(102, 'policy:create', {}), row(103, 'activity:end', { activityId: 'nope' }), row(104, 'policy:create', {})];
      rows.forEach(r => g.group(r));
      expect(rows[2].action.group).to.eql({ anchor: 101, rule: 'activity:b' });
      expect(rows[3].action).to.not.have.property('group'); // no part of x4
      expect(rows[4].action.group).to.eql({ anchor: 101, rule: 'activity:b' });
    });

    it('does not let a later tap join a row of an ended activity', () => {
      rules = Object.assign({}, rules, { rules: [{ id: 'link', anchor: { action: { item: 'a' } }, followers: [{ action: { item: 'f' } }], link: [{ anchor: 'action.value.k', follower: 'action.value.k' }], windowSec: 60 }] });
      const g = new ActionGrouper();
      const rows = [row(100, 'activity:begin', { activityId: 'x6', kind: 'import' }), row(101, 'a', { k: 1 }),
        row(102, 'activity:end', { activityId: 'x6' }), row(103, 'f', { k: 1 })];
      rows.forEach(r => g.group(r));
      expect(rows[3].action).to.not.have.property('group');
    });

    it('rebuilds an open activity from saved rows', () => {
      const g = new ActionGrouper();
      g.load([row(100, 'activity:begin', { activityId: 'x5', kind: 'import' })]);
      const r = row(110, 'policy:create', {});
      g.group(r);
      expect(r.action.group).to.eql({ anchor: 100, rule: 'activity:import' });
    });
  });

  it('joins a device set to a new user\'s affiliated group', () => {
    const g = new ActionGrouper();
    const create = row(100, 'tag:create', { name: 'Ann', obj: { type: 'user' }, affiliated: { name: 'Ann devices' } }, { action: { objectId: { uid: '8', affiliatedUid: '9' } } });
    const add = row(103, 'policy', { tags: [9] }, { target: 'AA:BB:CC:DD:EE:01', action: { mtype: 'set' } });
    [create, add].forEach(r => g.group(r));
    expect(add.action.group).to.eql({ anchor: 100, rule: 'create-group-with-devices' });
  });

  it('marks a scheduled sampleOnce automatic and groups manual latency target checks', () => {
    const g = new ActionGrouper();
    const auto = row(100, 'sampleOnce', {});
    const checks = [row(110, 'sampleOnce', { save_result: false, target: '1.1.1.1' }), row(111, 'sampleOnce', { save_result: false, target: '8.8.8.8' })];
    checks.forEach(c => { c.id = 'tap-1' });
    [auto, ...checks].forEach(r => g.group(r));
    expect(auto.action.automatic).to.equal(true);
    expect(checks[0].action).to.not.have.property('automatic');
    expect(checks[1].action.group).to.include({ anchor: 110, rule: 'network-monitor-target-check' });
  });

  it('anchors a box policy set on what its diff changed', () => {
    const g = new ActionGrouper();
    const set = row(100, 'policy', { tags: ['9'] }, { target: 'AA:BB:CC:DD:EE:02', action: { mtype: 'set' }, diff: [] });
    expect(g.config().rules.find(r => r.id === 'device-group-membership-batch')).to.exist;
    g.group(set);
    expect(set.action).to.not.have.property('group');
  });

  it('reads [] and * in paths', () => {
    const v = ActionGrouper.values({ a: { n: { x: [{ id: 1 }, { id: 2 }], y: [{ id: 3 }] } } }, 'a.n.*[].id');
    expect(v).to.eql([1, 2, 3]);
  });
});
