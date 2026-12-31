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
const EventEmitter = require('events');
const proxyquire = require('proxyquire').noCallThru();

const { UpdateJob, ChangeGate, delay } = require('../util/scheduler.js');
const Message = require('../net2/Message.js');

// the job's 5 seconds and the retry delays are shortened by this factor
const SPEEDUP = 500;
const realSetTimeout = setTimeout;

const log = { info() {}, warn() {}, error() {}, verbose() {}, debug() {} };
const logger = () => log;

describe('Pcap plugin restart', function () {
  this.timeout(10000);
  let sem, monitored, startsOk, duringRestart, calls, retryDelays, plugin;

  // a systemctl that only starts brofish when the last written config has an interface
  function loadBroControl() {
    let written = null;
    const control = proxyquire('../net2/BroControl.js', {
      './logger.js': logger,
      './FlowEngine.js': { applyHeld: () => false },
      '../platform/PlatformLoader.js': { getPlatform: () => ({ getBroProcName: () => 'zeek' }) },
      './Firewalla.js': { getUserConfigFolder: () => '/tmp', getFirewallaHome: () => '/tmp', getRuntimeInfoFolder: () => '/tmp' },
      'child-process-promise': {
        exec: async () => ({ stdout: '' }),
        execFile: async (cmd, args) => {
          const action = args[1];
          if (action !== 'restart' && action !== 'stop')
            return { stdout: '' };
          calls.push(action);
          if (action === 'restart')
            await duringRestart();
          if (action === 'restart' && !(startsOk && written.length))
            throw new Error('Command failed');
        }
      }
    });
    control.writeClusterConfig = async (options) => {
      written = Object.keys(options.listenInterfaces);
      calls.push(`write ${written.join(',')}`);
    };
    control.writeNetworksConfig = async () => {};
    control.addCronJobs = async () => { calls.push('add cron'); };
    control.removeCronJobs = async () => { calls.push('remove cron'); };
    return control;
  }

  function loadPlugin() {
    const platform = { isFireRouterManaged: () => true, isIFBSupported: () => false, getZeekPcapBufsize: () => ({}) };
    const config = { isFeatureOn: () => true, onFeature() {} };
    const flowEngine = { applyHeld: () => false, applyRunning: () => false };
    const sysManager = { isInputGateOn: () => true };
    class Sensor { hookFeature() {} }
    class FastUpdateJob extends UpdateJob {
      constructor(f, intervalMillis) {
        super(f, intervalMillis / SPEEDUP);
      }
    }
    const PcapPlugin = proxyquire('../sensor/PcapPlugin.js', {
      '../net2/logger.js': logger,
      './Sensor.js': { Sensor },
      '../platform/PlatformLoader.js': { getPlatform: () => platform },
      '../sensor/SensorEventManager.js': { getInstance: () => sem },
      '../util/scheduler.js': { UpdateJob: FastUpdateJob, ChangeGate, delay },
      '../net2/FireRouter.js': {},
      '../net2/SysManager.js': sysManager,
      '../net2/config.js': config,
      './ExtensionManager.js': {},
      '../net2/FlowEngine.js': flowEngine
    });
    const PcapZeekPlugin = proxyquire('../sensor/PcapZeekPlugin.js', {
      '../net2/logger.js': logger,
      './PcapPlugin.js': PcapPlugin,
      '../platform/PlatformLoader.js': { getPlatform: () => platform },
      '../net2/BroControl.js': loadBroControl(),
      '../net2/BroDetect.js': { start() {} },
      '../net2/SysManager.js': sysManager,
      '../net2/config.js': config,
      '../net2/Firewalla.js': {},
      '../net2/Conntrack.js': {}
    });
    const instance = new PcapZeekPlugin();
    instance.isSupported = async () => true;
    instance.captureInputs = async () => ({ monitored: monitored.slice() });
    instance.calculateLocalNetworks = () => ({});
    instance.calculateZeekOptions = async () => {
      const listenInterfaces = {};
      for (const name of monitored)
        listenInterfaces[name] = {};
      return { listenInterfaces };
    };
    return instance;
  }

  async function waitFor(condition) {
    for (let i = 0; i < 300 && !condition(); i++)
      await delay(10);
    expect(condition(), `timed out, calls: ${calls.join(' | ')}`).to.equal(true);
  }

  beforeEach(async () => {
    sem = new EventEmitter();
    monitored = ['br0', 'br1'];
    startsOk = true;
    duringRestart = async () => {};
    calls = [];
    retryDelays = [];
    global.setTimeout = (f, ms, ...args) => {
      if (ms < 5000)
        return realSetTimeout(f, ms, ...args);
      retryDelays.push(ms);
      return realSetTimeout(f, ms / SPEEDUP, ...args);
    };
    plugin = loadPlugin();
    await plugin.run();
    plugin.enabled = true;
  });

  afterEach(() => {
    plugin.enabled = false;
    clearTimeout(plugin.failedRestartTask);
    global.setTimeout = realSetTimeout;
  });

  const networkChanged = (reason) => sem.emit(Message.MSG_PCAP_RESTART_NEEDED, { type: Message.MSG_PCAP_RESTART_NEEDED, reason });

  it('stops zeek without interfaces and starts it once they are back', async () => {
    monitored = [];
    networkChanged();
    await waitFor(() => calls.includes('remove cron'));
    expect(calls).to.eql(['stop', 'remove cron']);

    calls = [];
    monitored = ['br0', 'br1'];
    networkChanged();
    await waitFor(() => calls.includes('add cron'));
    expect(calls).to.eql(['write br0,br1', 'restart', 'add cron']);
    expect(retryDelays).to.eql([]);
  });

  it('calculates the config again on a retry', async () => {
    startsOk = false;
    networkChanged();
    await waitFor(() => calls.includes('restart'));
    monitored = ['br1'];
    startsOk = true;
    await waitFor(() => calls.includes('add cron'));
    expect(calls.slice(-3)).to.eql(['write br1', 'restart', 'add cron']);
    expect(plugin.failedRestarts).to.equal(0);
  });

  it('handles a network change while a retry is waiting, and drops that retry', async () => {
    startsOk = false;
    plugin.failedRestarts = 6;
    networkChanged();
    await waitFor(() => retryDelays.length === 1);
    expect(retryDelays).to.eql([300000]);

    calls = [];
    startsOk = true;
    networkChanged(Message.PCAP_RESTART_REASON_IFACE_CHANGE);
    await waitFor(() => calls.includes('add cron'));
    // longer than the shortened retry delay
    await delay(800);
    expect(calls).to.eql(['write br0,br1', 'restart', 'add cron']);
  });

  it('backs off up to 5 minutes while the start keeps failing', async () => {
    startsOk = false;
    networkChanged();
    await waitFor(() => retryDelays.length >= 8);
    expect(retryDelays.slice(0, 8)).to.eql([5000, 10000, 20000, 40000, 80000, 160000, 300000, 300000]);
  });

  it('does not retry once the feature is off', async () => {
    startsOk = false;
    networkChanged();
    await waitFor(() => retryDelays.length === 1);
    await plugin.globalOff();
    calls = [];
    await delay(100);
    expect(calls).to.eql([]);
  });

  it('does not schedule a retry when the feature goes off during a restart', async () => {
    startsOk = false;
    duringRestart = () => plugin.globalOff();
    networkChanged();
    await waitFor(() => !plugin.restartJob.isRunning());
    expect(calls).to.include('restart');
    expect(retryDelays).to.eql([]);
  });

  it('starts over with the shortest delay once the feature is on again', async () => {
    startsOk = false;
    plugin.failedRestarts = 6;
    await plugin.globalOff();
    await plugin.globalOn();
    expect(retryDelays).to.eql([5000]);
  });
});
