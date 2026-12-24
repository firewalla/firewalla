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
const _ = require('lodash');
const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');

const logger = () => ({ info: () => {}, warn: () => {}, error: () => {}, debug: () => {}, verbose: () => {} });

// VpnManager with every box-facing module stubbed. confgen.sh is never run: its flock argv is
// recorded and confgen.ok decides whether it resolves or rejects, like its exit status on a box.
// systemctl is only recorded. With realStart, start() runs as on a box instead of being stubbed
function loadVpnManager(home, confgen, realStart = false) {
  const upnp = {
    generation: 0,
    added: 0,
    addPortMapping(protocol, localPort, externalPort, description, callback) { this.added++; callback(null); },
    removePortMapping(protocol, localPort, externalPort, callback) { callback(null); },
  };
  const sysManager = {
    isInputGateOn: () => true,
    interfaceInputs: async (intfs, fields) => _.sortBy(intfs.filter(Boolean), 'name').map(intf => _.cloneDeep(_.pick(intf, fields))),
    getWanInterfaces: () => [{ name: 'eth0', ip4_addresses: ['192.168.1.10'], gateway: '192.168.1.1' }],
    getLogicInterfaces: () => [{ name: 'br0', ip4_subnets: ['192.168.218.1/24'] }],
    getDefaultWanInterface: () => ({ name: 'eth0', ip_address: '192.168.1.10', gateway: '192.168.1.1', dns: ['192.168.1.1'] }),
    getInterface: () => null,
    myDefaultWanIp: () => '192.168.1.10',
    myResolver: () => null,
    myResolver6: () => null,
    myDefaultDns: () => ['192.168.1.1'],
    myDefaultDns6: () => [],
    inMySubnets4: () => false,
    inMySubnet6: () => false,
  };
  const commands = [];
  const exec = (cmd, callback) => {
    commands.push(cmd);
    if (cmd.includes('systemctl'))
      return callback(null, '', '');
    childProcess.exec(cmd, callback);
  };
  // argv and options are kept apart: a joined string would hide the argument boundaries,
  // which is what running confgen.sh without a shell is about
  const execFileCalls = [];
  const execFile = async (file, args, options) => {
    execFileCalls.push({ file, args: args || [], options });
    commands.push([file, ...(args || [])].join(' '));
    if (file === 'flock' && !confgen.ok)
      throw new Error('confgen.sh failed');
    return { stdout: '' };
  };
  const VpnManager = proxyquire('../vpn/VpnManager.js', {
    '../net2/logger.js': logger,
    '../net2/Iptables': { Rule: class {} },
    '../control/IptablesControl.js': {},
    'child_process': { exec },
    '../net2/SysManager.js': sysManager,
    '../net2/Firewalla.js': { isMain: () => false, getFirewallaHome: () => home },
    '../platform/PlatformLoader.js': { getPlatform: () => ({ getDHKeySize: () => 1024, applyProfile: () => {}, getVPNServerDefaultProtocol: () => 'udp' }) },
    '../util/IPUtil.js': { isPrivate: () => true },
    '../net2/Mode.js': { isRouterModeOn: async () => false, getSetupMode: async () => 'router' },
    '../net2/FireRouter.js': { getWanIntfNames: () => ['eth0'] },
    '../sensor/SensorEventManager.js': { getInstance: () => ({ on: () => {}, sendEventToFireMain: () => {} }) },
    'child-process-promise': { execFile },
    '../extension/common/key.js': {},
    '../util/redis_manager.js': { getPublishClient: () => ({ publishAsync: async () => {} }) },
    '../extension/upnp/upnp.js': class { constructor() { return upnp; } },
    '../util/util.js': { isValidCommonName: () => true },
  });
  const vpn = new VpnManager();
  Object.assign(vpn, {
    started: true,
    serverNetwork: '10.115.0.0',
    netmask: '255.255.255.0',
    serverNetwork6: 'fd00:1234:5678::/64',
    localPort: '1194',
    externalPort: '1194',
    protocol: 'udp',
  });
  if (realStart) {
    vpn.refreshTask = true; // no 10-minute UPnP refresh timer in a test
    vpn.setIp6tables = async () => {};
  } else {
    vpn.start = async () => ({ state: true });
  }
  vpn.setIptables = async () => {};
  vpn.updateOverlayNetworkDNAT = async () => {};
  vpn.updateMultiWanDNAT = async () => {};
  return { vpn, upnp, commands, execFileCalls };
}

describe('VpnManager network reload gate', function () {
  this.timeout(10000);
  let home, confgen;

  before(() => {
    home = fs.mkdtempSync(path.join(os.tmpdir(), 'vpn-reload-'));
    fs.mkdirSync(path.join(home, 'vpn'));
  });

  after(() => {
    fs.rmSync(home, { recursive: true, force: true });
  });

  beforeEach(() => {
    confgen = { ok: true };
  });

  const reload = (vpn) => vpn.reloadGate.run(() => vpn.reload());

  it('skips a reload with unchanged inputs', async () => {
    const { vpn, upnp } = loadVpnManager(home, confgen);
    expect(await reload(vpn)).to.equal(true);
    expect(await reload(vpn)).to.equal(false);
    expect(upnp.added).to.equal(1);
  });

  it('re-adds the UPnP port mapping after the UPnP clients were rebuilt', async () => {
    const { vpn, upnp } = loadVpnManager(home, confgen);
    await reload(vpn);
    upnp.generation++;
    expect(await reload(vpn)).to.equal(true);
    expect(upnp.added).to.equal(2);
  });

  it('runs again when the WANs left out of SNAT change', async () => {
    const { vpn } = loadVpnManager(home, confgen);
    await reload(vpn);
    vpn.noSNATS = ['eth0'];
    expect(await reload(vpn)).to.equal(true);
    expect(await reload(vpn)).to.equal(false);
  });

  it('reports a failed confgen to the gate, so the next reload runs again', async () => {
    const { vpn, commands } = loadVpnManager(home, confgen);
    confgen.ok = false;
    expect(await reload(vpn)).to.equal(false);
    expect(vpn.confgenFailed).to.equal(true);
    expect(commands[0]).to.match(/^flock -n \S+ sudo ENCRYPT=1024 \.\/confgen\.sh server /);
    expect(commands).to.not.include('sync');
    confgen.ok = true;
    expect(await reload(vpn)).to.equal(true);
    expect(vpn.confgenFailed).to.equal(false);
    expect(await reload(vpn)).to.equal(false);
  });

  it('does not restart openvpn while confgen fails, then restarts it once on the regenerated conf', async () => {
    const { vpn, commands } = loadVpnManager(home, confgen, true);
    const restarts = () => commands.filter(cmd => cmd === 'sudo systemctl restart openvpn@server').length;
    confgen.ok = false;
    expect(await reload(vpn)).to.equal(false);
    expect(await reload(vpn)).to.equal(false);
    expect(restarts()).to.equal(0);
    confgen.ok = true;
    expect(await reload(vpn)).to.equal(true);
    expect(restarts()).to.equal(1);
  });

  it('runs the next reload after a confgen failure on the policy path', async () => {
    const { vpn, commands } = loadVpnManager(home, confgen, true);
    expect(await reload(vpn)).to.equal(true);
    expect(await reload(vpn)).to.equal(false);
    // PolicyManager.vpn() configures and starts the server outside the gate
    confgen.ok = false;
    await vpn.configure();
    await vpn.start();
    commands.length = 0;
    confgen.ok = true;
    expect(await reload(vpn)).to.equal(true);
    expect(commands).to.include('sudo systemctl restart openvpn@server');
  });

  const confgenArgv = (execFileCalls) => {
    const call = execFileCalls.find(c => c.file === 'flock');
    expect(call.options).to.have.property('cwd', `${home}/vpn`);
    return call.args;
  };

  it('drops vpn config values that are not an address, a port or a protocol', async () => {
    const { vpn, execFileCalls } = loadVpnManager(home, confgen);
    await vpn.configure({
      serverNetwork: "10.115.0.0';sudo touch /tmp/a6;#",
      netmask: "255.255.255.0';sudo touch /tmp/a6;#",
      localPort: "1194';sudo touch /tmp/a6;#",
      externalPort: "1194';sudo touch /tmp/a6;#",
      protocol: "udp';sudo touch /tmp/a6;#",
      // ip-address takes everything after % as a zone id, with no character restriction
      serverNetwork6: "fd00:1234:5678::/64%;sudo touch /tmp/a6;#",
    });
    for (const arg of confgenArgv(execFileCalls))
      expect(arg).to.not.match(/[;'`$%]|\s/);
    expect(vpn.localPort).to.equal('1194');
    expect(vpn.externalPort).to.equal('1194');
    expect(vpn.protocol).to.equal('udp');
    expect(vpn.netmask).to.equal('255.255.255.0');
    expect(vpn.serverNetwork).to.match(/^\d+\.\d+\.\d+\.\d+$/);
    expect(vpn.serverNetwork6).to.match(/^fd[0-9a-f]{2}:[0-9a-f:]+\/64$/);
  });

  it('passes valid vpn config values to confgen unchanged, one per argument', async () => {
    const { vpn, execFileCalls } = loadVpnManager(home, confgen);
    await vpn.configure({
      serverNetwork: '10.77.88.0',
      netmask: '255.255.255.0',
      localPort: 1195,
      externalPort: '11940',
      protocol: 'tcp',
      serverNetwork6: 'fd11:2233:4455:6677::/64',
    });
    expect(confgenArgv(execFileCalls)).to.deep.equal(['-n', '/dev/shm/vpn_confgen_lock_file',
      'sudo', 'ENCRYPT=1024', './confgen.sh', 'server', '192.168.1.1', '10.77.88.0', '255.255.255.0',
      '1195', 'tcp', '2001:4860:4860::8888', 'fd11:2233:4455:6677::/64']);
    expect(vpn.localPort).to.equal(1195);
    expect(vpn.externalPort).to.equal('11940');
    expect(execFileCalls.map(call => call.file)).to.include('sync');
  });

  it('reinstalls the port mapping refresh when the server is started again after a stop', async () => {
    const { vpn } = loadVpnManager(home, confgen, true);
    Object.assign(vpn, { started: false, refreshTask: null, unsetIptables: async () => {}, unsetIp6tables: async () => {} });
    const { setInterval: realSetInterval, clearInterval: realClearInterval } = global;
    const refreshes = [];
    global.setInterval = (fn, ms) => { refreshes.push(ms); return { ms }; };
    global.clearInterval = () => {};
    try {
      await vpn.start();
      await vpn.stop();
      await vpn.start();
    } finally {
      Object.assign(global, { setInterval: realSetInterval, clearInterval: realClearInterval });
    }
    expect(refreshes).to.deep.equal([600000, 600000]);
  });
});
