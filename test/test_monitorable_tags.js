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

const chai = require('chai');
const expect = chai.expect;

const Monitorable = require('../net2/Monitorable.js');
const Tag = require('../net2/Tag.js');
const TagManager = require('../net2/TagManager.js');

function fakeTarget(applied) {
  const t = Object.create(Monitorable.prototype);
  t.calls = [];
  t.policy = {};
  Object.assign(t, applied);
  t.getGUID = () => 'fake';
  t._tagMembership = async () => ({});
  t._joinTag = async (uid) => { t.calls.push(`join ${uid}`) };
  t._leaveTag = async (uid) => { t.calls.push(`leave ${uid}`) };
  t._tagsApplied = () => {};
  t.setPolicyAsync = async (key, value) => { t.policy[key] = value };
  return t;
}

describe('Monitorable tags of every type', function () {
  let origExists, origEnsure;
  before(() => {
    origExists = TagManager.tagUidExists;
    origEnsure = Tag.ensureCreateEnforcementEnv;
    TagManager.tagUidExists = async () => true;
    Tag.ensureCreateEnforcementEnv = async () => {};
  });
  after(() => {
    TagManager.tagUidExists = origExists;
    Tag.ensureCreateEnforcementEnv = origEnsure;
  });

  it('keeps a uid joined when it moves from one type to another in one update', async () => {
    const t = fakeTarget({ _tags: ['16'] });
    await t.tags({ group: [], user: ['16'] });
    expect(t.calls).to.eql(['join 16']);
    expect(t.policy).to.eql({ tags: [], userTags: ['16'] });
  });

  it('keeps a uid joined that a type left out of the update still holds', async () => {
    const t = fakeTarget({ _tags: ['16'], _userTags: ['16'] });
    await t.tags({ group: [] });
    expect(t.calls).to.eql([]);
    expect(t.policy).to.eql({ tags: [] });
  });

  it('leaves a uid no type holds any more and joins the new ones', async () => {
    const t = fakeTarget({ _tags: ['16', '17'] });
    await t.tags({ group: ['17', '18'] });
    expect(t.calls).to.eql(['leave 16', 'join 17', 'join 18']);
    expect(t.policy).to.eql({ tags: ['17', '18'] });
  });

  it('applies the other types when one is not a list', async () => {
    const t = fakeTarget({ _tags: ['16'] });
    await t.tags({ group: [], user: {} });
    expect(t.calls).to.eql(['leave 16']);
    expect(t.policy).to.eql({ tags: [] });
  });

  it('applies the other types when one fails', async () => {
    const t = fakeTarget({});
    const setPolicy = t.setPolicyAsync;
    t.setPolicyAsync = async (key, value) => { if (key === 'tags') throw new Error('write failed'); await setPolicy(key, value) };
    await t.tags({ group: ['16'], user: ['17'] });
    expect(t.calls).to.eql(['join 16', 'join 17']);
    expect(t.policy).to.eql({ userTags: ['17'] });
  });


  it('clears a type given as a falsy value', async () => {
    const t = fakeTarget({ _tags: ['16'] });
    await t.tags({ group: false });
    expect(t.calls).to.eql(['leave 16']);
    expect(t.policy).to.eql({ tags: [] });
  });

  it('records each applied type in oper as given, whoever calls it', async () => {
    const t = fakeTarget({ oper: { tags: [] } });
    await t.tags({ group: ['16'] });
    expect(t.oper).to.eql({ tags: ['16'] });
  });

  it('lists the joined tags, not the ones the policy lists before the apply', async () => {
    const t = fakeTarget({ _tags: ['16'] });
    t.policy = { tags: [], userTags: ['18'] };
    expect(t.getAppliedTags('group')).to.eql(['16']);
    expect(t.getAllAppliedTags()).to.eql(['16']);
    await t.tags({ group: [], user: ['18'] });
    expect(t.getAppliedTags('group')).to.eql([]);
    expect(t.getAllAppliedTags()).to.eql(['18']);
  });

  it('runs an address move and a membership change of one target one at a time', async () => {
    const t = fakeTarget({ _tags: ['16'] });
    const order = [];
    let release;
    const gate = new Promise(resolve => { release = resolve; });
    // an address move that read the joined tags and is still writing them
    const move = t.withTagMembershipLock(async () => {
      order.push(`move reads ${t.getAllAppliedTags().join(',')}`);
      await gate;
      order.push('move done');
    });
    const leave = t.tags({ group: [] }).then(() => order.push('leave done'));
    await new Promise(resolve => setImmediate(resolve));
    expect(t.calls).to.eql([]); // the leave waits for the move
    release();
    await Promise.all([move, leave]);
    expect(order).to.eql(['move reads 16', 'move done', 'leave done']);
    expect(t.calls).to.eql(['leave 16']);
  });

  it('lists no tags before the first apply', () => {
    expect(fakeTarget({}).getAllAppliedTags()).to.eql([]);
  });

  it('ignores an unknown tag type', async () => {
    const t = fakeTarget({ _tags: ['16'] });
    await t.tags({ nosuch: ['1'] });
    expect(t.calls).to.eql([]);
    expect(t.policy).to.eql({});
  });
});
