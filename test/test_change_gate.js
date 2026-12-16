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

const { expect } = require('chai');
const { ChangeGate, UpdateJob, delay } = require('../util/scheduler.js');

describe('ChangeGate', function () {
  let inputs, enabled, runs, gate;
  const work = async () => { runs++; };

  beforeEach(() => {
    inputs = { a: 1 };
    enabled = true;
    runs = 0;
    gate = new ChangeGate('test', async () => JSON.parse(JSON.stringify(inputs)), () => enabled);
  });

  it('runs without a baseline, then skips on equal inputs', async () => {
    await gate.run(work);
    expect(await gate.run(work)).to.equal(false);
    expect(runs).to.equal(1);
  });

  it('runs when forced or when the inputs changed', async () => {
    await gate.run(work);
    await gate.run(work, true);
    inputs = { a: 2 };
    await gate.run(work);
    expect(runs).to.equal(3);
  });

  it('keeps no baseline after work that resolves false or throws', async () => {
    await gate.run(async () => { runs++; return false; });
    await gate.run(work);
    await gate.run(async () => { throw new Error('failed'); }, true).catch(() => {});
    await gate.run(work);
    expect(runs).to.equal(3);
    await gate.run(work);
    expect(runs).to.equal(3);
  });

  it('keeps no baseline when the inputs moved or a trigger arrived during the work', async () => {
    await gate.run(async () => { runs++; inputs = { a: 2 }; });
    await gate.run(async () => { runs++; gate.touch(); });
    await gate.run(work);
    expect(runs).to.equal(3);
    await gate.run(work);
    expect(runs).to.equal(3);
  });

  it('keeps no baseline when an older run finishes after a newer one', async () => {
    const slow = gate.run(async () => { runs++; await delay(20); });
    await delay(1);
    await gate.run(work, true);
    await slow;
    await gate.run(work);
    expect(runs).to.equal(3);
  });

  it('keeps no baseline when reset() is called during the work', async () => {
    await gate.run(async () => { runs++; gate.reset(); });
    await gate.run(work);
    expect(runs).to.equal(2);
  });

  it('runs every time while off, and clears the baseline', async () => {
    await gate.run(work);
    enabled = false;
    await gate.run(work);
    await gate.run(work);
    enabled = true;
    await gate.run(work);
    expect(runs).to.equal(4);
    await gate.run(work);
    expect(runs).to.equal(4);
  });

  it('keeps a requested force until the next run reads it', async () => {
    await gate.run(work);
    gate.requestForce();
    await gate.run(work);
    expect(runs).to.equal(2);
    await gate.run(work);
    expect(runs).to.equal(2);
  });

  it('clears a requested force on the gate-off path too', async () => {
    await gate.run(work);
    gate.requestForce();
    enabled = false;
    await gate.run(work);
    enabled = true;
    await gate.run(work);
    await gate.run(work);
    expect(runs).to.equal(3);
  });

  it('keeps a force requested during a run for the next one', async () => {
    await gate.run(async () => { runs++; gate.requestForce(); });
    await gate.run(work);
    expect(runs).to.equal(2);
    await gate.run(work);
    expect(runs).to.equal(2);
  });

  it('runs the work with no baseline when the inputs cannot be read', async () => {
    // the unforced unreadable run logs a warning, which the test logger cannot write off the box
    const { ChangeGate: QuietGate } = require('proxyquire').noPreserveCache()('../util/scheduler.js', {
      '../net2/logger.js': () => ({ info: () => {}, warn: () => {}, error: () => {}, debug: () => {}, verbose: () => {} }),
    });
    let unreadable = true;
    gate = new QuietGate('test', async () => {
      if (unreadable) throw new TypeError("Cannot read properties of undefined (reading 'eth0')");
      return { a: 1 };
    }, () => true);
    expect(await gate.run(async () => { runs++; return 'done'; }, true)).to.equal('done');
    await gate.run(work);
    expect(runs).to.equal(2);
    unreadable = false;
    await gate.run(async () => { runs++; unreadable = true; });
    unreadable = false;
    await gate.run(work);
    expect(runs).to.equal(4);
    await gate.run(work);
    expect(runs).to.equal(4);
  });

  it('reports the time of both input reads in one line per evaluation', async () => {
    const lines = [];
    const { ChangeGate: LoggedGate } = require('proxyquire').noPreserveCache()('../util/scheduler.js', {
      '../net2/logger.js': () => ({ info: () => {}, warn: () => {}, error: () => {}, debug: () => {}, verbose: (line) => lines.push(line) }),
    });
    gate = new LoggedGate('test', async () => { await delay(20); return { a: 1 }; }, () => true);
    await gate.run(work);
    await gate.run(work);
    const evals = lines.filter(line => / \(eval \d+ ms\)/.test(line));
    expect(evals).to.have.length(2);
    expect(evals[0]).to.match(/run done, baseline kept/);
    expect(evals[1]).to.match(/skip, inputs unchanged/);
    const ms = evals.map(line => Number(line.match(/eval (\d+) ms/)[1]));
    expect(ms[0]).to.be.at.least(38);
    expect(ms[1]).to.be.at.least(19).and.below(ms[0]);
  });
});

describe('UpdateJob', function () {
  it('collapses the calls made during a run into one follow-up', async () => {
    let calls = 0;
    const job = new UpdateJob(async () => { calls++; await delay(30); });
    job.exec();
    await delay(1);
    expect(job.isRunning()).to.equal(true);
    for (let i = 0; i < 10; i++)
      job.exec();
    await delay(100);
    expect(calls).to.equal(2);
    expect(job.isRunning()).to.equal(false);
  });
});
