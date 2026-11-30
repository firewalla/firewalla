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
const proxyquire = require('proxyquire').noPreserveCache().noCallThru();

const logger = () => ({ info: () => {}, warn: () => {}, error: () => {}, debug: () => {}, verbose: () => {} });
const redisClient = { on: () => {}, subscribe: () => {} };

// FireRouter with every box-facing module stubbed; execFile records each command and fails those
// that failOn picks
function loadFireRouter(failOn, platformOverrides = {}, sysManager = {}) {
  const commands = [];
  const execFile = async (file, args) => {
    const cmd = [file, ...args].join(' ');
    commands.push(cmd);
    if (failOn(cmd))
      throw new Error(`forced failure: ${cmd}`);
    return { stdout: '', stderr: '' };
  };
  const platform = {
    isFireRouterManaged: () => true,
    isIFBSupported: () => true,
    getInterfacesRedirectedToPcapTap: () => ({ eth1: true }),
    ...platformOverrides,
  };
  const fireRouter = proxyquire('../net2/FireRouter.js', {
    './logger.js': logger,
    '../util/Layer2.js': {},
    '../net2/Firewalla.js': { isMain: () => true },
    '../net2/SysTool.js': class {},
    '../platform/PlatformLoader.js': { getPlatform: () => platform },
    './config.js': { getConfig: () => ({}) },
    '../util/redis_manager.js': {
      getRedisClient: () => redisClient,
      getPublishClient: () => redisClient,
      getSubscriptionClient: () => redisClient,
    },
    '../util/util.js': { delay: async () => {} },
    './Mode.js': {},
    '../sensor/SensorEventManager.js': { getInstance: () => ({ on: () => {}, emitLocalEvent: () => {} }) },
    '../control/QoS.js': {},
    '../util/requestWrapper.js': { rrWithErrHandling: async () => ({}) },
    '../event/EventRequestApi.js': {},
    'child-process-promise': { exec: async () => ({ stdout: '' }), execFile },
    './SysManager.js': sysManager,
  });
  return { fireRouter, commands };
}

describe('FireRouter.resetPcapTap', function () {
  it('keeps the tc gate baseline when the redirect filters are added', async () => {
    const { fireRouter, commands } = loadFireRouter(() => false);
    fireRouter.tcGate.baseline = { lan: [] };
    await fireRouter.resetPcapTap();
    expect(commands.some(cmd => cmd.includes('filter add dev eth1 ingress'))).to.equal(true);
    expect(fireRouter.tcGate.baseline).to.deep.equal({ lan: [] });
  });

  it('clears the tc gate baseline when a redirect filter cannot be added', async () => {
    const { fireRouter } = loadFireRouter(cmd => cmd.includes('filter add dev eth1 egress'));
    fireRouter.tcGate.baseline = { lan: [] };
    await fireRouter.resetPcapTap();
    expect(fireRouter.tcGate.baseline).to.equal(undefined);
  });

  it('ignores a failure to delete a qdisc that is not there', async () => {
    const { fireRouter } = loadFireRouter(cmd => cmd.includes('qdisc del'));
    fireRouter.tcGate.baseline = { lan: [] };
    await fireRouter.resetPcapTap();
    expect(fireRouter.tcGate.baseline).to.deep.equal({ lan: [] });
  });
});

describe('FireRouter.tcInputs on Orange', function () {
  // three bridged ethernet LANs, so their wlan ports are redirected to the pcap tap; br2 is new
  const intfNameMap = {
    br0: { config: { intf: ['eth1', 'wlan0'], meta: { type: 'lan' } } },
    br1: { config: { intf: ['eth2', 'wlan1'], meta: { type: 'lan' } } },
    br2: { config: { intf: ['eth3'], meta: { type: 'lan' } } },
  };
  const expected = [
    { name: 'wlan0', ifindex: null, redirected: true },
    { name: 'wlan1', ifindex: null, redirected: true },
  ];

  function tcInputsWith(sysManagerForOrange) {
    const OrangePlatform = proxyquire('../platform/orange/OrangePlatform.js', {
      '../../net2/SysManager.js': sysManagerForOrange,
      '../../net2/logger.js': logger,
    });
    const orange = new OrangePlatform();
    const sysManager = {
      isInputGateOn: () => true,
      interfaceInputs: async (intfs, fields) => intfs.map(intf => ({ name: intf.name, ifindex: null })),
    };
    const { fireRouter } = loadFireRouter(() => false, {
      getInterfacesRedirectedToPcapTap: (...args) => orange.getInterfacesRedirectedToPcapTap(...args),
    }, sysManager);
    fireRouter.getInterfaceAll = async () => JSON.parse(JSON.stringify(intfNameMap));
    fireRouter.getMonitoringIntfNames = () => ['br0', 'br1', 'br2'];
    fireRouter.getMonitoringLanIntfNames = () => ['br0', 'br1', 'br2'];
    return fireRouter.tcInputs();
  }

  it('reads the redirect set before SysManager has loaded its interfaces', async () => {
    const inputs = await tcInputsWith({
      getMonitoringInterfaces: () => { throw new TypeError("Cannot read properties of undefined (reading 'br0')"); },
    });
    expect(inputs.pcapTap).to.deep.equal(expected);
  });

  it('reads the redirect set from the current init, not a stale SysManager list', async () => {
    const inputs = await tcInputsWith({ getMonitoringInterfaces: () => [{ name: 'br0' }, { name: 'br1' }] });
    expect(inputs.pcapTap).to.deep.equal(expected);
  });
});
