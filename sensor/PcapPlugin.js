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

const log = require('../net2/logger.js')(__filename);
const Sensor = require('./Sensor.js').Sensor;
const platformLoader = require('../platform/PlatformLoader.js');
const platform = platformLoader.getPlatform();
const sem = require('../sensor/SensorEventManager.js').getInstance();
const scheduler = require('../util/scheduler.js');
const Message = require('../net2/Message.js');
const FireRouter = require('../net2/FireRouter.js');
const sysManager = require('../net2/SysManager.js');
const Config = require('../net2/config.js');
const extensionManager = require('./ExtensionManager.js');

const { execFile } = require('child-process-promise');
const _ = require('lodash');
const Constants = require('../net2/Constants.js');
const FlowEngine = require('../net2/FlowEngine.js');

const RETRY_DELAY_MIN = 5000;
const RETRY_DELAY_MAX = 300000;

class PcapPlugin extends Sensor {

  async apiRun() {
    extensionManager.onCmd(`${this.getFeatureName()}:restart`, async (msg, data) => {
      const enabled = Config.isFeatureOn(this.getFeatureName());
      try {await extensionManager._precedeRecord(msg.id, {origin: {enabled: enabled}})} catch(err) {};
      if (enabled) {
        await this.restart().catch((err) => {
          log.error(`Failed to restart ${this.getFeatureName()}`, err.message);
          throw {msg: err.message, code: 500};
        });
      } else {
        throw {msg: `Feature ${this.getFeatureName()} is not enabled`, code: 400};
      }
    })
  }

  async run() {
    const supported = await this.isSupported();
    if (!supported) {
      log.warn(`${this.constructor.name} is not supported`);
      return;
    }
    this.enabled = false;
    this.listenInterfaces = [];
    this.failedRestarts = 0;
    this.hookFeature(this.getFeatureName());
    // the job runs with no args, so it keeps at most one run pending; a caller that must restart
    // whatever the inputs say requests a force on the gate, which the next run reads
    this.restartJob = new scheduler.UpdateJob(() => this.runRestart(), 5000);
    this.restartGate = new scheduler.ChangeGate(this.getFeatureName(), () => this.captureInputs(), () => sysManager.isInputGateOn());
    await this.initLogProcessing();
    sem.on(Message.MSG_PCAP_RESTART_NEEDED, (event) => {
      if (this.enabled) {
        const forced = event.reason !== Message.PCAP_RESTART_REASON_IFACE_CHANGE || this.restartOnIfaceChange();
        // on an interface change alone the gate decides, and restart() logs a real restart
        log.info(`Received event ${Message.MSG_PCAP_RESTART_NEEDED}${event.reason ? ` (${event.reason})` : ""}, will ${forced ? "restart" : "check"} pcap tool ${this.constructor.name}`);
        if (forced)
          this.restartGate.requestForce();
        this.restartGate.touch();
        this.restartJob.exec().catch((err) => {
          log.error(`Failed to restart pcap job ${this.constructor.name}`, err.message);
        });
      }
    });

    Config.onFeature(Constants.FEATURE_LOCAL_FLOW, (feature, status) => {
      if (feature !== Constants.FEATURE_LOCAL_FLOW)
        return;
      if (this.enabled) {
        log.info(`Received feature change event ${feature} ${status}, will restart pcap tool ${this.constructor.name}`);
        this.restartGate.requestForce();
        this.restartJob.exec().catch((err) => {
          log.error(`Failed to restart pcap job ${this.constructor.name}`, err.message);
        });
      }
    })
  }

  // this will be invoked only once when the class is loaded
  // the implementation should only create processors for log files from this pcap tool without touching upstream configurations
  async initLogProcessing() {

  }

  isEnabled() {
    return this.enabled;
  }

  // A flow-engine apply in progress holds brofish and suricata for its
  // transaction: BroControl / SuricataControl refuse to start them while its
  // marker exists, so a restart now would be dropped and the service left down.
  // Returns true when that is the case, having scheduled the restart again for
  // once the apply is over. The wait runs in the background: holding up
  // restart() would hold up the first globalOn(), before Sensor.hookFeature
  // has hooked the feature listener.
  deferWhileApplying() {
    if (!(FlowEngine.applyHeld() && FlowEngine.applyRunning()))
      return false;
    this.retryRestart(() => FlowEngine.waitForApply(), 'once it is done');
    return true;
  }

  // BroControl / SuricataControl refused the restart because of the hold. By now
  // the apply may still run (retry after it), be over (retry now) or have failed
  // (its hold stays: refuse, as before). True when a retry was scheduled.
  retryRefusedRestart() {
    if (this.deferWhileApplying())
      return true;
    if (FlowEngine.applyHeld())
      return false;
    this.retryRestart(() => Promise.resolve(), 'now that it is over');
    return true;
  }

  async runRestart() {
    clearTimeout(this.failedRestartTask);
    try {
      await this.restartGate.run(() => this.restart());
      this.failedRestarts = 0;
    } catch (err) {
      // switched off meanwhile, stopping the service may be what failed the restart
      if (!this.roleOn())
        return;
      log.error(`Failed to restart ${this.getFeatureName()}`, err.message);
      this.retryFailedRestart();
    }
  }

  // goes through restartJob so the config is calculated again, and waits outside of it so a
  // network change in the meantime restarts the capture right away
  retryFailedRestart() {
    const retryDelay = Math.min(RETRY_DELAY_MIN * Math.pow(2, this.failedRestarts), RETRY_DELAY_MAX);
    this.failedRestarts++;
    log.info(`Will retry restarting ${this.getFeatureName()} in ${retryDelay / 1000} seconds`);
    clearTimeout(this.failedRestartTask);
    // forced from now on, so a run before the retry is not skipped on unchanged inputs
    this.restartGate.requestForce();
    this.failedRestartTask = setTimeout(() => this.restartJob.exec(), retryDelay);
  }

  // Whether a restart about to run is still wanted. A queued or retried restart
  // can run after the role was switched off, and during the first globalOn()
  // the feature listener is not hooked yet, so `enabled` alone can miss that:
  // the feature is read directly too. `enabled` is never set in the API process,
  // which only runs apiRun().
  roleOn() {
    return this.enabled !== false && Config.isFeatureOn(this.getFeatureName());
  }

  // One retry at a time (and one wait), skipped if the role has been switched
  // off by then.
  retryRestart(wait, when) {
    if (this.retryAfterApply)
      return;
    log.info(`Flow engine apply in progress, restarting ${this.getFeatureName()} ${when}`);
    this.retryAfterApply = wait().then(() => {
      this.retryAfterApply = null;
      if (!this.roleOn())
        return;
      if (this.restartGate)
        this.restartGate.requestForce();
      return this.restartJob ? this.restartJob.exec() : this.restart();
    }).catch((err) => {
      this.retryAfterApply = null;
      log.error(`Failed to restart ${this.getFeatureName()} after the flow engine apply`, err.message);
    });
  }

  async globalOn() {
    this.enabled = true;
    this.failedRestarts = 0;
    log.info(`Pcap plugin ${this.getFeatureName()} is enabled`);
    this.restartGate.requestForce();
    await this.restartJob.exec().catch((err) => {
      log.error(`Failed to start ${this.constructor.name}`, err.message);
    });
  }

  async globalOff() {
    this.enabled = false;
    clearTimeout(this.failedRestartTask);
    log.info(`Pcap plugin ${this.getFeatureName()} is disabled`);
    await this.stop().catch((err) => {
      log.error(`Failed to stop ${this.constructor.name}`, err.message);
    });
  }

  // resolves false when it did not restart: the role is off, or it was deferred or refused.
  // rejects when the service failed to start
  async restart() {

  }

  // whether an interface change alone restarts the capture, whatever its inputs say
  restartOnIfaceChange() {
    return false;
  }

  // what calculateListenInterfaces() and the capture filters are built on, read without side effects
  async captureInputs() {
    if (!platform.isFireRouterManaged())
      return {};
    const intfNameMap = await FireRouter.getInterfaceAll();
    const monitoringIntfNames = FireRouter.getMonitoringIntfNames().sort();
    const pcapTapIntfs = platform.isIFBSupported() ? platform.getInterfacesRedirectedToPcapTap(intfNameMap, true, monitoringIntfNames) : {};
    const rspanIntfNames = platform.isIFBSupported() ? FireRouter.getRspanIntfNames().sort() : [];
    const bridgeMode = !!(await sysManager.isBridgeMode());
    const members = {};
    const gateways = {};
    const devices = new Set(rspanIntfNames.concat(Object.keys(pcapTapIntfs)));
    for (const intfName of monitoringIntfNames) {
      const intf = intfNameMap[intfName];
      // the gateway picks which bridge port calculateListenInterfaces() drops in bridge mode
      if (bridgeMode && this.isGatewayBridge(intfName, intf))
        gateways[intfName] = intf.state.gateway;
      let subIntfs = _.get(intf, "config.intf") || [];
      if (typeof subIntfs === 'string')
        subIntfs = [subIntfs];
      members[intfName] = _.isArray(subIntfs) ? subIntfs.slice().sort() : [];
      for (const subIntf of members[intfName])
        devices.add(subIntf.split('.')[0]);
    }
    return {
      monitored: await sysManager.interfaceInputs(sysManager.getMonitoringInterfaces(), ['name', 'ip4_subnets', 'rt4_subnets', 'ip6_subnets'], true),
      members,
      assetsControllers: monitoringIntfNames.filter(name => _.get(intfNameMap, [name, "config", "assetsController"])),
      pcapTap: _.mapValues(pcapTapIntfs, Boolean),
      rspan: rspanIntfNames,
      // bridge mode drops the gateway-facing port from the listen set
      bridgeMode,
      gateways,
      devices: await sysManager.interfaceInputs(Array.from(devices).map(name => ({name})), ['name'], true)
    };
  }

  async stop() {

  }

  async calculateListenInterfaces() {
    if (platform.isFireRouterManaged()) {
      const intfNameMap = await FireRouter.getInterfaceAll();
      const pcapTapIntfs = platform.isIFBSupported() ? platform.getInterfacesRedirectedToPcapTap(intfNameMap) : {};
      const rspanIntfNames = platform.isIFBSupported() ? FireRouter.getRspanIntfNames() : [];
      const monitoringInterfaces = FireRouter.getMonitoringIntfNames();
      const parentIntfOptions = {};
      const monitoringIntfOptions = {}
      for (const intfName in intfNameMap) {
        if (!monitoringInterfaces.includes(intfName))
          continue;
        if (intfName === Constants.INTF_AP_CTRL)
          continue;
        const intf = intfNameMap[intfName];
        if (intf && intf.config && intf.config.assetsController) // bypass assets controller wireguard interface
          continue;
        const isBond = intfName && intfName.startsWith("bond") && !intfName.includes(".");
        let subIntfs = !isBond && _.get(intf, "config.intf") || [];
        if (typeof subIntfs === 'string') {
          subIntfs = [subIntfs];
        }
        if (!_.isArray(subIntfs) || _.isEmpty(subIntfs)) {
          monitoringIntfOptions[intfName] = parentIntfOptions[intfName] = { pcapBufsize: this.getPcapBufsize(intfName) };
        } else {
          const phyIntfs = subIntfs.map(subIntf => subIntf.split('.')[0]);
          let maxPcapBufsize = 0
          for (const phyIntf of phyIntfs) {
            // if the interface is mirrored to pcap tap, use the pcap tap interface instead
            const pcapIntf = pcapTapIntfs[phyIntf] ? Constants.INTF_PCAP_TAP : phyIntf;
            const pcapBufsize = this.getPcapBufsize(phyIntf);
            if (!parentIntfOptions[pcapIntf]) {
              parentIntfOptions[pcapIntf] = { pcapBufsize };
            } else {
              parentIntfOptions[pcapIntf].pcapBufsize = Math.max(parentIntfOptions[pcapIntf].pcapBufsize, pcapBufsize);
            }
            if (pcapBufsize > maxPcapBufsize)
              maxPcapBufsize = pcapBufsize;
          }
          monitoringIntfOptions[intfName] = { pcapBufsize: maxPcapBufsize };
        }
      }
      // RSPAN VLANs are not part of any monitored bridge, so they must be added explicitly to
      // both option maps before the branch decision so the count comparison accounts for them.
      // - monitoringIntfOptions gets ifb_pcap_rspan (all RSPAN traffic is redirected there via tc)
      // - parentIntfOptions gets the physical parent of each RSPAN VLAN (e.g. eth1 for eth1.100)
      if (!_.isEmpty(rspanIntfNames)) {
        const rspanBufsize = Math.max(0, ...rspanIntfNames.map(n => this.getPcapBufsize(n.split('.')[0]) || 0)) || undefined;
        monitoringIntfOptions[Constants.INTF_PCAP_RSPAN] = { pcapBufsize: rspanBufsize };
        for (const rspanIntf of rspanIntfNames) {
          const phyIntf = rspanIntf.split('.')[0];
          const pcapBufsize = this.getPcapBufsize(phyIntf);
          if (!parentIntfOptions[phyIntf]) {
            parentIntfOptions[phyIntf] = { pcapBufsize };
          } else {
            parentIntfOptions[phyIntf].pcapBufsize = Math.max(parentIntfOptions[phyIntf].pcapBufsize, pcapBufsize);
          }
        }
      }
      log.verbose("parentIntfOptions: ", parentIntfOptions);
      log.verbose("monitoringIntfOptions: ", monitoringIntfOptions);
      if (Object.keys(monitoringIntfOptions).length < Object.keys(parentIntfOptions).length) {
        this.listenInterfaces = Object.keys(monitoringIntfOptions);
        this.listenOnParentIntf = false
        return monitoringIntfOptions;
      } else {
        // remove "WAN" interface so there's less duplication of internet traffic
        // assuming every bridge has gateway on the same parent interface
        if (await sysManager.isBridgeMode()) {
          let gatewayIntf = null
          for (const intfName of monitoringInterfaces) {
            const intf = intfNameMap[intfName];
            if (this.isGatewayBridge(intfName, intf)) {
              const gatewayMac = await sysManager.myGatewayMac(intfName);
              const { stdout } = await execFile("bridge", ["fdb", "show", "br", intfName]);
              const lines = stdout.split('\n');
              for (const line of lines) {
                const [mac, , intf] = line.split(/\s+/)
                if (mac.toUpperCase() == gatewayMac) {
                  gatewayIntf = intf
                  break
                }
              }
              if (gatewayIntf) break
            }
          }
          if (gatewayIntf)
            delete parentIntfOptions[gatewayIntf.split('.')[0]];
        }

        this.listenInterfaces = Object.keys(parentIntfOptions);
        this.listenOnParentIntf = true
        return parentIntfOptions;
      }
    } else {
      const fConfig = await Config.getConfig(true);
      const intf = fConfig.monitoringInterface || "eth0";
      const listenInterfaces = {};
      listenInterfaces[intf] = {pcapBufsize: this.getPcapBufsize(intf)};
      this.listenInterfaces = [intf];
      return listenInterfaces;
    }
  }

  // a bridge whose gateway-facing port is left out of the listen set in bridge mode
  isGatewayBridge(intfName, intf) {
    return intfName.startsWith('br') && Array.isArray(_.get(intf, 'config.intf', null)) && intf.state.gateway;
  }

  getListenInterfaces() {
    return this.listenInterfaces;
  }

  getPcapBufsize(intfName) {
    
  }

  getFeatureName() {
    return "";
  }

  async isSupported() {
    return true;
  }
}

module.exports = PcapPlugin;
