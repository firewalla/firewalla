/*    Copyright 2021 Firewalla INC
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
const log = require('../net2/logger.js')(__filename);
const _ = require('lodash');

function delay(t) {
  return new Promise(function (resolve) {
    setTimeout(resolve, t);
  });
}

// This class wraps an async function/method. Once in execution, if it's executed again in parallel, the wrapped async function will not be run simultaneously. Instead it will be scheduled to run later. This can be useful in multiple successive update operation as it reduce the amount of operation actually run.
class UpdateJob {
  constructor(f, intervalMillis = 0) {
    this.f = f;
    this._running = false;
    this._scheduleArgsList = [];
    this.intervalMillis = intervalMillis;
  }

  async exec(...args) {
    const len = this._scheduleArgsList.length;
    // if the same job has been scheduled to run last. Skip adding it.
    if (len && _.isEqual(args, this._scheduleArgsList[len - 1])) {
      return;
    }
    this._scheduleArgsList.push(args);
    log.debug(`Schedule ${this.f.name} with args: ${args}`);

    if (this._running === true) {
      log.debug(`function ${this.f.name} is running.`);
    } else {
      this._running = true;
      while (true) {
        if (this.intervalMillis !== 0) {
          await delay(this.intervalMillis);
        }
        const nextRunArgs = this._scheduleArgsList.shift();
        try {
          await (this.f)(...nextRunArgs);
        } catch (e) {
          log.error(e);
        }
        if (this._scheduleArgsList.length !== 0) {
          continue;
        } else {
          break;
        }
      }
      this._running = false;
    }

  }

  isRunning() {
    return this._running;
  }

  async clearScheduleAndWaitDone(timeoutMs = 10000) {
    this._scheduleArgsList = [];
    let waitedTime = 0;
    while (this._running && waitedTime < timeoutMs) {
      await delay(100);
      waitedTime += 100;
    }
    if (this._running) {
      log.warn(`clearScheduleAndWaitDone timed out after ${timeoutMs}ms`);
    }
  }

}

// Skips a subscriber's run when the inputs it reads are the same as at its last completed run.
// inputsFn returns an object of plain values; enabledFn is the kill switch, off means always run.
class ChangeGate {
  constructor(name, inputsFn, enabledFn) {
    this.name = name;
    this.inputsFn = inputsFn;
    this.enabledFn = enabledFn;
    this.seq = 0;
    this.baseline = undefined;
    this.forceRequested = false;
  }

  // a trigger arrived: a run in flight must not become the baseline
  touch() {
    this.seq++;
  }

  // the next run executes whatever the inputs say; kept until a run reads it
  requestForce() {
    this.forceRequested = true;
  }

  // also bumps seq, so a run in flight cannot write its baseline back
  reset() {
    this.seq++;
    this.baseline = undefined;
  }

  // resolves to the work's result, or false when skipped. A run that throws or resolves false
  // (deferred, refused, failed) leaves no baseline, so the next one runs
  async run(work, force = false) {
    const seq = ++this.seq;
    force = force || this.forceRequested;
    this.forceRequested = false;
    if (!this.enabledFn()) {
      this.baseline = undefined;
      log.verbose(`ChangeGate ${this.name}: run, gate off`);
      return work();
    }
    // every evaluation ends in one line carrying the time spent reading inputs (eval N ms)
    let evalStart = Date.now();
    let before;
    try {
      before = await this.inputsFn();
    } catch (err) {
      // the gate only ever removes runs: an input it cannot read runs the work, with no baseline.
      // A forced run does not need the inputs, e.g. FireMain's first init before SysManager loaded
      log[force ? 'verbose' : 'warn'](`ChangeGate ${this.name}: run, inputs unreadable, no baseline kept (eval ${Date.now() - evalStart} ms): ${err.message}`);
      this.baseline = undefined;
      return work();
    }
    let evalMs = Date.now() - evalStart;
    if (!force && this.baseline !== undefined && _.isEqual(before, this.baseline)) {
      log.verbose(`ChangeGate ${this.name}: skip, inputs unchanged (eval ${evalMs} ms)`);
      return false;
    }
    let reason = 'no baseline';
    if (force)
      reason = 'forced';
    else if (this.baseline !== undefined)
      reason = `changed ${Object.keys(before).filter(key => !_.isEqual(before[key], this.baseline[key])).join(',')}`;
    log.verbose(`ChangeGate ${this.name}: run, ${reason}`);
    this.baseline = undefined;

    let result;
    try {
      result = await work(before);
    } catch (err) {
      this.baseline = undefined;
      log.verbose(`ChangeGate ${this.name}: run failed, no baseline kept (eval ${evalMs} ms)`);
      throw err;
    }
    if (result === false) {
      this.baseline = undefined;
      log.verbose(`ChangeGate ${this.name}: run did not complete, no baseline kept (eval ${evalMs} ms)`);
      return result;
    }
    // inputs that moved during the work, A to B to A included, leave it to the next run. So does
    // a run that overlapped another, which may have finished first with newer inputs
    evalStart = Date.now();
    const after = await Promise.resolve().then(() => this.inputsFn()).catch(() => undefined);
    evalMs += Date.now() - evalStart;
    if (seq === this.seq && after !== undefined && _.isEqual(before, after)) {
      this.baseline = before;
      log.verbose(`ChangeGate ${this.name}: run done, baseline kept (eval ${evalMs} ms)`);
    } else {
      this.baseline = undefined;
      log.verbose(`ChangeGate ${this.name}: triggered or changed during the run, no baseline kept (eval ${evalMs} ms)`);
    }
    return result;
  }
}

module.exports = {
  UpdateJob,
  ChangeGate,
  delay
};