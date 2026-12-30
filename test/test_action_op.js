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

describe('ActionOp.normalize', () => {
  const id = '6F1C2A90-3D7E-4B8C-9A51-0C2E7D1F4B36';

  it('keeps id and name', () => {
    const data = { item: 'policy', value: { a: 1 }, op: { id, name: 'qos-rule-edit' } };
    expect(ActionOp.normalize(data)).to.eql({ item: 'policy', value: { a: 1 }, op: { id, name: 'qos-rule-edit' } });
  });

  it('keeps an op without a name', () => {
    expect(ActionOp.normalize({ item: 'x', op: { id } }).op).to.eql({ id });
  });

  it('keeps an activity name with a colon', () => {
    expect(ActionOp.normalize({ item: 'x', op: { id, name: 'activity:import' } }).op).to.eql({ id, name: 'activity:import' });
  });

  it('drops keys other than id and name', () => {
    expect(ActionOp.normalize({ item: 'x', op: { id, name: 'a', host: 'Home Gold' } }).op).to.eql({ id, name: 'a' });
  });

  it('drops an op whose id is too long, has a space, or is not a string', () => {
    for (const bad of ['a'.repeat(65), 'a b', 5, null, ['a']]) {
      expect(ActionOp.normalize({ item: 'x', op: { id: bad } })).to.eql({ item: 'x' });
    }
  });

  it('drops an op that is not an object', () => {
    expect(ActionOp.normalize({ item: 'x', op: 'abc' })).to.eql({ item: 'x' });
    expect(ActionOp.normalize({ item: 'x', op: [id] })).to.eql({ item: 'x' });
  });

  it('drops the whole op when a name is sent and is invalid', () => {
    for (const bad of ['a/b', 'a'.repeat(65), 5, null, ['a']]) {
      expect(ActionOp.normalize({ item: 'x', op: { id, name: bad } })).to.eql({ item: 'x' });
    }
  });

  it('leaves data without op unchanged, and does not change the argument', () => {
    const data = { item: 'x', value: 1 };
    expect(ActionOp.normalize(data)).to.equal(data);
    const tagged = { item: 'x', op: { id, extra: 1 } };
    ActionOp.normalize(tagged);
    expect(tagged.op.extra).to.equal(1);
  });

  it('passes through what is not a plain object', () => {
    expect(ActionOp.normalize(undefined)).to.equal(undefined);
    expect(ActionOp.normalize('s')).to.equal('s');
  });
});
