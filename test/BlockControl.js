/*    Copyright 2016-2026 Firewalla Inc.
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

const { expect } = require('chai');
const blockControl = require('../control/BlockControl.js');
const ModuleControl = require('../control/ModuleControl.js');

describe('BlockControl processing rounds', function () {
  this.timeout(5000);

  const saved = {};
  const received = {};

  // a module whose restore, like ipset's, runs long enough for another enforce to arrive
  class FakeModule extends ModuleControl {
    constructor(name, queue, onProcess) {
      super(name);
      this.queuedRules = queue;
      this.onProcess = onProcess;
    }
    async processRules(batch) {
      received[this.name] = batch;
      if (this.onProcess) await this.onProcess();
    }
    getQueuedRuleCount() {
      return this.queuedRules.length;
    }
  }
  const fakeModule = (name, queue, onProcess) => new FakeModule(name, queue, onProcess);

  before(() => {
    saved.modules = blockControl.modules;
    saved.state = blockControl.state;
    saved.needRefreshConnmark = blockControl.needRefreshConnmark;
    // keep the phase of the services running on the box
    blockControl.broadcastPhase = () => { };
    blockControl.needRefreshConnmark = false;
  });

  after(() => {
    if (blockControl.queuingTimer) {
      clearTimeout(blockControl.queuingTimer);
      blockControl.queuingTimer = null;
    }
    blockControl.modules = saved.modules;
    blockControl.state = saved.state;
    blockControl.needRefreshConnmark = saved.needRefreshConnmark;
    delete blockControl.broadcastPhase;
  });

  it('a rule enqueued while an earlier module processes waits for the next round with its sets', async () => {
    const second = fakeModule('iptables', ['rule queued before the round']);
    const first = fakeModule('ipset', ['create queued before the round'], () => {
      // the enforce of a rule during the first module's restore: its set into the first module's
      // queue, which was already taken, and its rule into the second module's queue
      first.queuedRules.push('create queued during the round');
      second.queuedRules.push('rule queued during the round');
    });
    blockControl.modules = [first, second];
    blockControl.state = 'initializing';

    await blockControl.enterProcessingState();

    expect(received.ipset).to.deep.equal(['create queued before the round']);
    expect(received.iptables).to.deep.equal(['rule queued before the round']);
    expect(first.queuedRules).to.deep.equal(['create queued during the round']);
    expect(second.queuedRules).to.deep.equal(['rule queued during the round']);
    // both halves are still queued, so the round is followed by another instead of autonomous
    expect(blockControl.state).to.equal('queuing');
  });

  it('initialization returns after the first round and the rules queued meanwhile are processed in the background', async () => {
    const processed = [];
    const late = ['rule queued during round 1', 'rule queued during round 2'];
    let release;
    const slowRound = new Promise(resolve => release = resolve);
    const iptables = fakeModule('iptables', ['rule queued before the round'], async () => {
      if (processed.length) await slowRound;
      processed.push(...received.iptables);
      if (late.length) iptables.queuedRules.push(late.shift());
    });
    blockControl.modules = [iptables];
    blockControl.state = 'initializing';

    await blockControl.finishInitialization();
    expect(processed).to.deep.equal(['rule queued before the round']);
    expect(blockControl.state).to.equal('processing'); // already in the next round, not waiting for the timer

    release();
    while (blockControl.state !== 'autonomous') await new Promise(resolve => setImmediate(resolve));
    expect(processed).to.deep.equal(['rule queued before the round', 'rule queued during round 1', 'rule queued during round 2']);
    expect(blockControl.queuingTimer).to.equal(null);
  });

  it('the queues stay in the queuing state on the timer when rules never stop coming', async () => {
    let rounds = 1;
    const ipset = fakeModule('ipset', ['add queued during the first round'], () => {
      rounds++;
      ipset.queuedRules.push(`add queued during round ${rounds}`);
    });
    blockControl.modules = [ipset];
    blockControl.state = 'queuing';

    await blockControl.drainInitialQueue();

    expect(rounds).to.equal(10);
    expect(ipset.queuedRules).to.deep.equal(['add queued during round 10']);
    expect(blockControl.state).to.equal('queuing');
    expect(blockControl.queuingTimer).to.not.equal(null);
  });

  it('rules that keep coming do not push the queuing timer back', () => {
    blockControl.modules = [];
    if (blockControl.queuingTimer) clearTimeout(blockControl.queuingTimer);
    blockControl.queuingTimer = null;
    blockControl.enterQueuingState();
    const timer = blockControl.queuingTimer;
    expect(timer).to.not.equal(null);
    blockControl.refreshQueuingTimer();
    expect(blockControl.queuingTimer).to.equal(timer);
  });
});
