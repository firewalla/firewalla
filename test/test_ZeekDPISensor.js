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
const fs = require('fs');
const os = require('os');
const path = require('path');
const Promise = require('bluebird');

let mock;
let cacheSnapshot;
let sigDir;
let restartEvents;
let engine;
let sensor;

function setupMocks() {
  mock = require('mock-require');
  cacheSnapshot = new Set(Object.keys(require.cache));

  mock('../net2/logger.js', () => ({
    debug: () => {},
    info: () => {},
    warn: () => {},
    error: () => {}
  }));
  mock('../sensor/Sensor.js', { Sensor: class {} });
  mock('../sensor/SensorEventManager.js', {
    getInstance: () => ({ emitLocalEvent: (event) => restartEvents.push(event) })
  });
  mock('../net2/Firewalla.js', { getRuntimeInfoFolder: () => sigDir });
  mock('../net2/FlowEngine.js', { appliedZeekEngine: () => engine });
  mock('../net2/Message.js', { MSG_PCAP_RESTART_NEEDED: 'PcapRestartNeeded' });
  mock('../util/scheduler.js', { UpdateJob: class {} });
}

function restoreMocks() {
  mock.stopAll();
  // Only drop modules loaded while the mocks were active, other test files keep theirs.
  for (const id of Object.keys(require.cache)) {
    if (!cacheSnapshot.has(id)) {
      delete require.cache[id];
    }
  }
}

describe('ZeekDPISensor signature file watcher', function() {
  let runtimeDir;

  before(function() {
    runtimeDir = fs.mkdtempSync(path.join(os.tmpdir(), 'zeek-dpi-'));
    fs.mkdirSync(path.join(runtimeDir, 'zeek_signatures'));
    // the sensor resolves ZEEK_SIG_DIR once, when the module is loaded
    sigDir = runtimeDir;
    // the sensor uses the *Async methods that other modules add to fs
    Promise.promisifyAll(fs);
    setupMocks();
    const ZeekDPISensor = require('../sensor/ZeekDPISensor.js');
    sensor = new ZeekDPISensor({});
  });

  after(function() {
    restoreMocks();
    // fs.rmSync does not exist before Node 14.14 and most boxes still run Node 12
    const dir = path.join(runtimeDir, 'zeek_signatures');
    for (const file of fs.readdirSync(dir)) fs.unlinkSync(path.join(dir, file));
    fs.rmdirSync(dir);
    fs.rmdirSync(runtimeDir);
  });

  beforeEach(async function() {
    restartEvents = [];
    engine = 'zeek';
    const dir = path.join(runtimeDir, 'zeek_signatures');
    for (const file of fs.readdirSync(dir)) fs.unlinkSync(path.join(dir, file));
    fs.writeFileSync(path.join(dir, 'dpi.sig'), 'signature one');
    sensor.sigSha256s = {};
    sensor.sigSha256s['dpi.sig'] = await sensor.loadSigFileHash('dpi.sig');
  });

  it('does not restart zeek for an event on the watched directory itself', async function() {
    await sensor.onSigFileEvent('zeek_signatures');
    expect(restartEvents).to.have.lengthOf(0);
  });

  it('does not restart zeek when fs.watch reports no filename', async function() {
    await sensor.onSigFileEvent(null);
    await sensor.onSigFileEvent(undefined);
    expect(restartEvents).to.have.lengthOf(0);
  });

  it('does not restart zeek for a repeated event on a file that is not there', async function() {
    await sensor.onSigFileEvent('tmp.sig');
    await sensor.onSigFileEvent('tmp.sig');
    expect(restartEvents).to.have.lengthOf(0);
  });

  it('does not restart zeek when the signature content has not changed', async function() {
    await sensor.onSigFileEvent('dpi.sig');
    expect(restartEvents).to.have.lengthOf(0);
  });

  it('restarts zeek once when the signature content changes', async function() {
    fs.writeFileSync(path.join(runtimeDir, 'zeek_signatures', 'dpi.sig'), 'signature two');
    await sensor.onSigFileEvent('dpi.sig');
    expect(restartEvents).to.deep.equal([{ type: 'PcapRestartNeeded' }]);
    await sensor.onSigFileEvent('dpi.sig');
    expect(restartEvents).to.have.lengthOf(1);
  });

  it('restarts zeek when a known signature file is removed', async function() {
    fs.unlinkSync(path.join(runtimeDir, 'zeek_signatures', 'dpi.sig'));
    await sensor.onSigFileEvent('dpi.sig');
    expect(restartEvents).to.have.lengthOf(1);
  });

  it('restarts zeek when a new signature file appears', async function() {
    fs.writeFileSync(path.join(runtimeDir, 'zeek_signatures', 'extra.sig'), 'extra');
    await sensor.onSigFileEvent('extra.sig');
    expect(restartEvents).to.have.lengthOf(1);
  });

  it('does not restart zeek under zssids, which reloads in place', async function() {
    engine = 'zssids';
    fs.writeFileSync(path.join(runtimeDir, 'zeek_signatures', 'dpi.sig'), 'signature two');
    await sensor.onSigFileEvent('dpi.sig');
    expect(restartEvents).to.have.lengthOf(0);
  });
});
