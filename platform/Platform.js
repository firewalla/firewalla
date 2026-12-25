/*    Copyright 2016-2024 Firewalla Inc.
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
const f = require('../net2/Firewalla.js');

const fs = require('fs');
const fsp = fs.promises
const cp = require('child_process');

const { exec, execFile } = require('child-process-promise');
const _ = require('lodash');
const Constants = require('../net2/Constants.js');
const { getIfIndex } = require('../util/linux.js');
let kernelCrashMonitor = null;
let reportUdpTlsDisabled = true;

class Platform {
  getAllNicNames() {
    // for red/blue, there is only one NIC
    return ["eth0"];
  }

  // the box's own ethernet ports, i.e. getAllNicNames() minus the wlan NICs
  getEthernetNicNames() {
    return this.getAllNicNames().filter(nic => /^eth\d+$/.test(nic));
  }

  getSfpNicNames() {
    return [];
  }

  // vendor:product of the devices that belong to the box itself instead of being an accessory,
  // so that they are not reported as a plugged in USB device
  getNativeUsbDeviceIds() {
    return [];
  }

  // whether USB accessories (bluetooth/wifi dongles) are supported, gates the USB listing
  isUsbAccessorySupported() {
    return true;
  }

  async getNicStates() {
    const nics = this.getAllNicNames();
    const result = {};
    await Promise.all(nics.map(async nic => {
      const dirExists = await fsp.access(`/sys/class/net/${nic}`, fs.constants.F_OK).then(() => true).catch(() => false);
      if (!dirExists)
        return
      const address = await fsp.readFile(`/sys/class/net/${nic}/address`, {encoding: 'utf8'}).then(result => result.trim().toUpperCase()).catch(() => "");
      const permAddress = await this.getPermanentMac(nic) || address;
      let speed = await fsp.readFile(`/sys/class/net/${nic}/speed`, {encoding: 'utf8'}).then(result => result.trim()).catch(() => "");
      const carrier = await fsp.readFile(`/sys/class/net/${nic}/carrier`, {encoding: 'utf8'}).then(result => result.trim()).catch(() => "");
      let duplex = await fsp.readFile(`/sys/class/net/${nic}/duplex`, {encoding: 'utf8'}).then(result => result.trim()).catch(() => "");
      if (carrier == "0") {
        duplex = "unknown";
        speed = "-1";
      }
      result[nic] = {address, permAddress, speed, carrier, duplex};
    }))
    return result;
  }

  // Read the hardware permanent MAC of a NIC. Returns "" if unavailable.
  // Cached per-nic keyed on ifindex, not just name, since a USB wlan dongle can be swapped
  // while keeping the same nic name (udev pins name to port); ifindex changes when that happens.
  async getPermanentMac(nic) {
    if (!this._permanentMacCache)
      this._permanentMacCache = {};

    const ifindex = await getIfIndex(nic);
    const cached = this._permanentMacCache[nic];
    if (cached !== undefined && ifindex !== null && cached.ifindex === ifindex)
      return cached.mac;

    const mac = await this.readPermanentMac(nic);
    if (!/^([0-9A-F]{2}:){5}[0-9A-F]{2}$/.test(mac) || mac === "00:00:00:00:00:00" || mac === "FF:FF:FF:FF:FF:FF")
      return "";

    if (ifindex !== null)
      this._permanentMacCache[nic] = {mac, ifindex};
    return mac;
  }

  async readPermanentMac(nic) {
    return execFile('ethtool', ['-P', nic]).then(result => {
      const match = result.stdout.match(/Permanent address:\s*([0-9a-fA-F:]+)/);
      return match ? match[1].trim().toUpperCase() : "";
    }).catch(() => "");
  }

  // Cached per-iface keyed on ifindex, not just name, since a USB wlan dongle can be swapped
  // while keeping the same iface name (udev pins name to port); ifindex changes when that happens.
  async getMaxLinkSpeed(iface) {
    if (!this._maxLinkSpeedCache)
      this._maxLinkSpeedCache = {};

    const ifindex = await getIfIndex(iface);
    const cached = this._maxLinkSpeedCache[iface];
    if (cached !== undefined && ifindex !== null && cached.ifindex === ifindex)
      return cached.max;

    let max = 0;
    await execFile('ethtool', [iface]).then((result) => {
      const flat = result.stdout.replace(/\n/g, '');
      const match = flat.match(/Supported link modes:\s*(.*?)\s*Supported pause.*/);
      const modes = (match ? match[1] : '').split(/\s+/).filter(Boolean);
      for (const mode of modes) {
        const speed = Number(mode.split("base")[0]);
        if (speed > max)
          max = speed;
      }
    }).catch((err) => {
      log.info(`Failed to get supported link modes of ${iface}`, err.message);
    });

    if (max > 0 && ifindex !== null)
      this._maxLinkSpeedCache[iface] = {max, ifindex};
    return max;
  }

  getSignatureMac() {
    if (!this.signatureMac) {
      try {
        const mac = cp.execSync("cat /sys/class/net/eth0/address", {encoding: 'utf8'});
        this.signatureMac = mac && mac.trim().toUpperCase();
      } catch (err) {
        log.error(`Failed to read signature MAC from eth0: ${err.message}`);
      }
    }
    return this.signatureMac;
  }

  getLSBCodeName() {
    try {
      // same value as "lsb_release -cs", without starting a process. /etc/os-release is the
      // local override of the vendor file /usr/lib/os-release
      const file = fs.existsSync("/etc/os-release") ? "/etc/os-release" : "/usr/lib/os-release";
      const match = fs.readFileSync(file, "utf8").match(/^VERSION_CODENAME=(.*)$/m);
      if (!match) throw new Error(`no VERSION_CODENAME in ${file}`);
      return match[1].replace(/["']/g, "").trim();
    } catch (err) {
      log.error("Failed to get codename of OS distribution", err.message);
      return "";
    }
  }

  isUbuntu18() {
    return this.getLSBCodeName() === 'bionic';
  }

  isUbuntu20() {
    return this.getLSBCodeName() === 'focal';
  }

  isUbuntu22() {
    return this.getLSBCodeName() === 'jammy';
  }

  async getNetworkSpeed() {
    try {
      const output = await fsp.readFile(`/sys/class/net/${this.getAllNicNames()[0]}/speed`, {encoding: 'utf8'});
      return output.trim();
    } catch(err) {
      log.debug('Error getting network speed', err)
      return null
    }
  }

  getDHKeySize() {
    return 1024;
  }

  getLedPaths() {
    return []
  }

  getBroProcName() {
    return "zeek";
  }

  async ledReadyForPairing() {
    try {
      for (const path of this.getLedPaths()) {
        const trigger = `${path}/trigger`;
        const brightness = `${path}/brightness`;
        await exec(`sudo bash -c 'echo default-on > ${trigger}'`);
        await exec(`sudo bash -c 'echo 255 > ${brightness}'`);
      }
    } catch(err) {
      log.error("Error set LED as ready for pairing", err)
    }
  }

  async ledPaired() {
    try {
      for (const path of this.getLedPaths()) {
        const trigger = `${path}/trigger`;
        await exec(`sudo bash -c 'echo none > ${trigger}'`);
        const brightness = `${path}/brightness`;
        await exec(`sudo bash -c 'echo 0 > ${brightness}'`);
      }
    } catch(err) {
      log.error("Error set LED as paired", err)
    }
  }

  async ledBooting() {
    try {
      for (const path of this.getLedPaths()) {
        const trigger = `${path}/trigger`;
        await exec(`sudo bash -c 'echo heartbeat > ${trigger}'`);
      }
    } catch(err) {
      log.error("Error set LED as booting", err)
    }
  }

  async replaceQdisc(device, classId, qdisc) {
    classId = Number(classId).toString(16);
    let cmd;
    if (qdisc == "fq_codel") {
      cmd = `sudo tc qdisc replace dev ${device} parent 1:${classId} ${qdisc}`;
    } else if (qdisc == "cake") {
      cmd = `sudo tc qdisc replace dev ${device} parent 1:${classId} ${qdisc} unlimited triple-isolate no-split-gso conservative`;
    } else {
      log.error(`not support qdisc ${qdisc}`);
      return;
    }
    await exec(cmd).catch((err) => {
      log.error(`Failed to set ${qdisc} on ${device} parent 1:${classId}`, err.message);
    });
  }

  async switchQoS(state, qdisc) {
    const ipset = require('../net2/Ipset.js');
    if (state == false) {
      await ipset.add(ipset.CONSTANTS.IPSET_QOS_OFF, ipset.CONSTANTS.IPSET_MATCH_ALL_SET4);
      await ipset.add(ipset.CONSTANTS.IPSET_QOS_OFF, ipset.CONSTANTS.IPSET_MATCH_ALL_SET6);
    } else {
      await ipset.del(ipset.CONSTANTS.IPSET_QOS_OFF, ipset.CONSTANTS.IPSET_MATCH_ALL_SET4);
      await ipset.del(ipset.CONSTANTS.IPSET_QOS_OFF, ipset.CONSTANTS.IPSET_MATCH_ALL_SET6);
    }
    const supported = await execFile("modinfo", [`sch_${qdisc}`]).then(() => true).catch((err) => false);
    if (!supported) {
      log.error(`qdisc ${qdisc} is not supported`);
      return;
    }
    // replace the default tc filter
    const QoS = require('../control/QoS.js');
    const classid = 1;
    await execFile("sudo", ["tc", "filter", "replace", "dev", "ifb0", "parent", `${classid}:`, "handle", "800::0x1", "prio", "1", "u32", "match", "mark", "0x800000", `0x${QoS.QOS_UPLOAD_MASK.toString(16)}`, "flowid", `${classid}:0x1002`]).catch((err) => {
      log.error(`Failed to update tc filter on ifb0`, err.message);
    });
    await execFile("sudo", ["tc", "filter", "replace", "dev", "ifb1", "parent", `${classid}:`, "handle", "800::0x1", "prio", "1", "u32", "match", "mark", "0x10000", `0x${QoS.QOS_DOWNLOAD_MASK.toString(16)}`, "flowid", `${classid}:0x1002`]).catch((err) => {
      log.error(`Failed to update tc filter on ifb1`, err.message);
    });

    let executes = [];
    for (const device of ['ifb0', 'ifb1']) {
      for (const classId of [Constants.NO_LIMIT_HIGH_PRIO_CLASS_ID, Constants.NO_LIMIT_REG_PRIO_CLASS_ID, Constants.NO_LIMIT_LOW_PRIO_CLASS_ID]) {
        executes.push(this.replaceQdisc(device, classId, qdisc));
      }
    }
    await Promise.all(executes);
  }

  async replaceClassRateLimit(device, classId, rateLimit, ceilLimit, burstLimit, cburstLimit, priority, quantum) {
    classId = Number(classId).toString(16);

    let cmd = `sudo tc class replace dev ${device} parent 1: classid 1:${classId} htb rate ${rateLimit} ceil ${ceilLimit}`;

    if (burstLimit) {
      cmd += ` burst ${burstLimit}`;
    }
    if (cburstLimit ) {
      cmd += ` cburst ${cburstLimit}`;
    }

    if (priority) {
      cmd += ` prio ${priority}`;
    }

    if (quantum) {
      cmd += ` quantum ${quantum}`;
    }

    await exec(cmd).catch((err) => {
      log.error(`Failed to set rate limit on ${device} parent 1:${classId}`, err.message);
    });

  }

  async setQoSBandwidth(upload, download) {
    if (upload > 0 && download > 0) {
      let uploadLimit = Math.floor(upload * 0.98); // in Mb, leave some margin
      let downloadLimit = Math.floor(download * 0.98); // in Mb, leave some margin

      const uploadBurst = Math.floor(upload * 1.5); // in KB
      const downloadBurst = Math.floor(download * 1.5); // in KB
      let uploadQuantum = Math.floor(upload * 150) ; // in bytes
      let downloadQuantum = Math.floor(download * 150) ; // in bytes

      let executes = [];

      for (const device of ['ifb0', 'ifb1']) {
        let rateLimit = `${device == 'ifb0' ? uploadLimit : downloadLimit}mbit`;
        let ceilLimit = rateLimit;
        let burstLimit = device == 'ifb0' ? uploadBurst : downloadBurst;
        if (burstLimit < 15) {
          burstLimit = "15kbit";
        } else {
          burstLimit = `${burstLimit}kbit`;
        }
        let cburstLimit = burstLimit;
        let priority = 4; // default priority for regular traffic
        let quantum = device == 'ifb0' ? uploadQuantum : downloadQuantum;
        if (quantum < 1500) {
          quantum = 1500;
        } else if (quantum > 60000) {
          quantum = 60000;
        }

        executes.push(this.replaceClassRateLimit(device, 1, rateLimit, ceilLimit, burstLimit, cburstLimit, null, quantum)); // don't set priority for the root class
        for (const classId of [Constants.NO_LIMIT_HIGH_PRIO_CLASS_ID, Constants.NO_LIMIT_REG_PRIO_CLASS_ID, Constants.NO_LIMIT_LOW_PRIO_CLASS_ID]) {
          rateLimit = "200kbit";

          switch (classId) {
            case Constants.NO_LIMIT_HIGH_PRIO_CLASS_ID:
              priority = 2;
              break;
            case Constants.NO_LIMIT_REG_PRIO_CLASS_ID:
              priority = 4;
              break;
            case Constants.NO_LIMIT_LOW_PRIO_CLASS_ID:
              priority = 6;
              break;
          }
          executes.push(this.replaceClassRateLimit(device, classId, rateLimit, ceilLimit, burstLimit, cburstLimit, priority, quantum));
        }
      }
      await Promise.all(executes);
    }
  }

  // ntpd platforms switch to chrony once scripts/chrony_nts.sh installs its unit, and back when it
  // removes it; platform/platform.sh resolves NTP_SVC with the same test. A masked unit is a symlink
  // to /dev/null, so it must be a regular file
  getNtpServiceName() {
    try {
      return fs.statSync('/etc/systemd/system/chrony.service').isFile() ? "chrony" : "ntp";
    } catch (err) {
      return "ntp";
    }
  }

  getDNSServiceName() {
    return "firemasq";
  }

  getDHCPServiceName() {
    return "firemasq";
  }

  getVPNServerDefaultProtocol() {
    return "udp";
  }

  getName() {}

  getBoardSerial() {}

  getLicenseTypes() {}

  getSubnetCapacity() {}

  async getCpuTemperature() {}

  getPolicyCapacity() {}

  getExceptionCapacity() {}

  getAllowCustomizedProfiles(){}
  getRatelimitConfig(){}

  getDHCPCapacity() {
    return true
  }

  isFireRouterManaged() {
  }

  isWireguardSupported() {
    return false;
  }

  isAmneziaWgSupported() {
    return false;
  }

  getCronTabFile() {
    return `${f.getFirewallaHome()}/etc/crontab`;
  }

  hasMultipleCPUs() {
    return false
  }

  isBonjourBroadcastEnabled() {
    return true;
  }

  defaultPassword() {
    return null;
  }

  isBluetoothAvailable() {
    return true
  }

  isOverlayNetworkAvailable() {
    return true;
  }

  getSystemResetAllOverlayfsScriptName() {
    return "system-reset-all-overlayfs.sh";
  }

  getRetentionTimeMultiplier() {
    return 1;
  }

  getRetentionCountMultiplier() {
    return 1;
  }

  getDNSFlowRetentionTimeMultiplier() {
    return 1;
  }

  getDNSFlowRetentionCountMultiplier() {
    return 1;
  }

  getCompresseCountMultiplier(){
    return 1;
  }

  getCompresseMemMultiplier(){
    return 1;
  }

  isIFBSupported() {
    return false;
  }

  isDockerSupported() {
    return false;
  }

  isAccountingSupported() {
    return false;
  }

  isAdblockCustomizedSupported() {
    return true;
  }

  isEventsSupported() {
    return true;
  }

  isAuditLogSupported() {
    return true;
  }

  async onWanIPChanged(ip) {
    log.info("WanIP is changed to", ip);
  }

  async onVPNPortProtocolChanged() {
    log.info("VPN Port Protocol is changed");
  }

  async applyProfile() {
    log.info("NO need to apply profile");
  }

  getStatsSpecs(){
    return [];
  }

  async getTlsKoPath(module_name) {
    const koPath = `${await this.getKernelModulesPath()}/${module_name}.ko`;
    return koPath;
  }

  async installTLSModule(module_name) {
    if (!module_name) return;
    if (module_name == "xt_tls" && !this.isTLSBlockSupport()) {
      return;
    }
    if (module_name == "xt_udp_tls" && !this.isUdpTLSBlockSupport()) {
      return;
    }
    const installed = await this.isTLSModuleInstalled(module_name);
    if (installed) return;
    const codename = this.getLSBCodeName();
    if (!codename)
      return;
    const koPath = `${await this.getTlsKoPath(module_name)}`
    const koExists = await fsp.access(koPath, fs.constants.F_OK).then(() => true).catch((err) => false);
    if (koExists) {
      await execFile("sudo", ["insmod", koPath, "max_host_sets=1024", `hostset_uid=${process.getuid()}`, `hostset_gid=${process.getgid()}`]).catch((err) => {
        log.error(`Failed to install tls.ko`, err.message);
      });
    } else {
      await execFile("sudo", ["modprobe", module_name, "max_host_sets=1024", `hostset_uid=${process.getuid()}`, `hostset_gid=${process.getgid()}`]).catch((err) => {
        log.error(`Failed to install ${module_name}.ko`, err.message);
      });
    }

    const arch = await execFile("uname", ["-m"]).then((result) => result.stdout.trim()).catch((err) => {
      log.error("Failed to get architecture of OS", err.message);
      return null;
    });
    if (!arch)
      return;

    const soPath = `${await this.getSharedObjectsPath()}/lib${module_name}.so`;
    const soPathAlt = `/usr/lib/${arch}-linux-gnu/xtables/lib${module_name}.so`;
    const soExists = await fsp.access(soPath, fs.constants.F_OK).then(() => true).catch((err) => false);
    if (soExists) {
      await execFile("sudo", ["install", "-D", "-v", "-m", "644", soPath, `/usr/lib/${arch}-linux-gnu/xtables`]).catch((err) => {
        log.error(`Failed to install lib${module_name}.so`, err.message);
      });
    } else {
      const soExistsAlt = await fsp.access(soPathAlt, fs.constants.F_OK).then(() => true).catch((err) => false);
      if (soExistsAlt) {
        await execFile("sudo", ["install", "-D", "-v", "-m", "644", soPathAlt, `/usr/lib/${arch}-linux-gnu/xtables`]).catch((err) => {
          log.error(`Failed to install lib${module_name}.so`, err.message);
        });
      } else {
        log.error(`Failed to install lib${module_name}.so`, `soPath: ${soPath}, soPathAlt: ${soPathAlt}`);
      }
    }
    const installedAfter = await this.isTLSModuleInstalled(module_name);
    if (!installedAfter) {
      log.error(`TLS module ${module_name} is still not installed after installation attempt`);
      return;
    }
    this.installedModules[module_name] = true;
    if (module_name == "xt_udp_tls") {
      if (!kernelCrashMonitor) {
        kernelCrashMonitor = require('../net2/KernelCrashMonitor.js');
      }
      await kernelCrashMonitor.onUdpTlsModuleLoaded('xt_udp_tls', koExists ? koPath : null);
    }
  }
  async installTLSModules() {
    await this.installTLSModule("xt_tls");
    await this.installTLSModule("xt_udp_tls");
  }

  async isTLSModuleInstalled(module_name) {
    if (!this.installedModules) {
      this.installedModules = {};
    }
    if (this.installedModules[module_name]) {
      return this.installedModules[module_name];
    }
    const cmdResult = await exec(`lsmod | grep ${module_name} | awk '{print $1}'`);
    const results = cmdResult.stdout.toString().trim().split('\n');
    for (const result of results) {
      if (result == module_name) {
        this.installedModules[module_name] = true;
        return true;
      }
    }
    return false;
  }

  isTLSBlockSupport() {
    return false;
  }

  isDevMode() {
    return f.getBranch() == "master";
  }

  isUdpTLSBlockSupport() {
    if (!kernelCrashMonitor) {
      kernelCrashMonitor = require('../net2/KernelCrashMonitor.js');
    }
    const disabled = kernelCrashMonitor.shouldDisableUdpTls();
    if (disabled) {
      if (reportUdpTlsDisabled) {
        log.warn("Skipping xt_udp_tls installation: disabled due to prior kernel crash with same module version");
        reportUdpTlsDisabled = false;
      }
      return false;
    }
    return true;
  }

  async getKernelModulesPath() {
    const kernelRelease = await execFile("uname", ["-r"]).then(result => result.stdout.trim());
    return `${this.getPlatformFilesPath()}/kernel_modules/${kernelRelease}`;
  }

  async getSharedObjectsPath() {
    const codename = this.getLSBCodeName();
    return `${this.__dirname}/files/shared_objects/${codename}`;
  }

  getDnsmasqBinaryPath() {
    if(!this.dnsmasqBinary) {
      const bin = `${f.getRuntimeInfoFolder()}/dnsmasq`;
      const exists = fs.existsSync(bin);
      if(exists) {
        this.dnsmasqBinary = bin;
      } else {
        this.dnsmasqBinary = this._getDnsmasqBinaryPath();
      }
    }

    return this.dnsmasqBinary;
  }

  _getDnsmasqBinaryPath() { }

  getDnsproxySOPath() { }

  getPlatformFilesPath() { return `${this.__dirname}/files` }

  // platforms whose image ships iftop can override this to use the system one
  getIftopPath() { return `${this.getPlatformFilesPath()}/iftop` }

  getZeekPcapBufsize() {
    return {
      eth: 32,
      tun_fwvpn: 32,
      wg: 32,
      wlan: 32,
    }
  }

  getSuricataYAMLPath() {
    return `${this.__dirname}/files/suricata.yaml`
  }

  async configFan(policy) {
    log.info("Fan configuration NOT supported");
  }

  async configLEDs(policy) {
    log.info("LED configuration NOT supported");
  }

  async updateLEDDisplay(systemState) {
    log.info("Update LED display based on system state - NOT supported");
    log.info("systemState:",systemState);
  };

  getSpeedtestCliBinPath() {
    
  }

  async getWpaCliBinPath() {
    return null;
  }

  async getWlanVendor() {
    return '';
  }

  async getVariant() {
    return '';
  }

  getDefaultWlanIntfName() {
    return null
  }

  async ledSaving() {
  }

  async ledDoneSaving() {
  }

  async ledStartResetting() {
  }

  async ledNetworkDown() {

  }

  async ledNetworkUp() {

  }

  async getFanSpeed() {
      return "-1"
  }

  supportSSHInNmap() {
    return true;
  }

  getSSHPasswdFilePath() {
    return `${f.getHiddenFolder()}/.sshpassword`;
  }

  hasDefaultSSHPassword() {
    return true;
  }

  openvpnFolder() {
    return "/etc/openvpn";
  }

  getDnsmasqLeaseFilePath() {
    return `${f.getHiddenFolder()}/run/dnsmasq.leases`;
  }

  async reloadActMirredKernelModule() {
    const koPath = `${await this.getKernelModulesPath()}/act_mirred.ko`;
    const koExists = await fsp.access(koPath, fs.constants.F_OK).then(() => true).catch(() => false);
    if (koExists) {
      log.info("Reloading act_mirred.ko...");
      try {
        const loaded = await exec(`sudo lsmod | grep act_mirred`).then(() => true).catch(() => false);
        if (loaded)
          await execFile("sudo", ["rmmod", "act_mirred"]);
        await execFile("sudo", ["insmod", koPath]);
      } catch (err) {
        log.error("Failed to reload act_mirred.ko", err.message);
      }
    }
  }

  isNicCalibrationApplicable() {
    return false;
  }

  async isNicCalibrationHWEnabled() {
    return false;
  }

  async getNicCalibrationHWParams() {
    return null;
  }

  async setNicCalib(param) {

  }

  async resetNicCalib() {

  }

  async getReleaseHash() {
    const result = await exec('cat /etc/firewalla_release | grep HASH | cut -d: -f2 | xargs echo -n')
    return result.stdout
  }

  supportOSI() {
    return true;
  }

  isDNSFlowSupported() { return false }

  async isSuricataFromAssetsSupported() {
    return false;
  }

  // asset path of the suricata tarball, used where isSuricataFromAssetsSupported() holds
  getSuricataAssetPath() {
    return null;
  }

  hasIntegratedFWAPC() {
    return false;
  }

  isPDOSupported() {
    return false;
  }

  async hasIntegratedAPAssets() {
    if (!this.hasIntegratedFWAPC()) {
      return false;
    }
    const firerouter = require('../net2/FireRouter.js');
    // will read cached config instead of reloading from firerouter, low overhead
    const networkConfig = await firerouter.getConfig(false, false);
    const assets = _.get(networkConfig, ["apc", "assets"], {});
    const integratedAssets = _.pickBy(assets, (value, key) => value.integrated === true);
    return !_.isEmpty(integratedAssets);
  }

  getInterfacesRedirectedToPcapTap(intfNameMap, quiet = false, monitoringIntfNames = null) {
    return {};
  }

  getRedisSaveConfig(rdbSize) {
    if (rdbSize > 251658240) {
      // > 240MB: primary save every 80 minutes
      return "14400 80 9600 8000 4800 800000";
    } else if (rdbSize > 125829120) {
      // 120-240MB: primary save every 40 minutes
      return "7200 40 4800 4000 2400 400000";
    } else if (rdbSize > 62914560) {
      // 60-120MB: primary save every 20 minutes
      return "3600 20 2400 2000 1200 200000";
    }
    // <= 60MB: primary save every 10 minutes
    return "1800 10 1200 1000 600 100000";
  }
}

module.exports = Platform;
