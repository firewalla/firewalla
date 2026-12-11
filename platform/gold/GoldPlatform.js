/*    Copyright 2019-2026 Firewalla Inc.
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

const Platform = require('../Platform.js');
const Constants = require('../../net2/Constants.js');
const f = require('../../net2/Firewalla.js')
const { exec, execFile } = require('child-process-promise');
const fs = require('fs').promises; // available after Node 10
const log = require('../../net2/logger.js')(__filename);
const { execSync } = require('child_process');

class GoldPlatform extends Platform {
  constructor() {
    super()
    this.__dirname = __dirname
  }

  getName() {
    return "gold";
  }

  getLicenseTypes() {
    return ["b1", "b2"];
  }

  getAllNicNames() {
    // there are four ethernet NICs and at most two wlan NICs on gold
    return ["eth0", "eth1", "eth2", "eth3", "wlan0", "wlan1"];
  }

  getDHCPServiceName() {
    return "firerouter_dhcp";
  }

  getDHKeySize() {
    if (this.isUbuntu18()) {
      return 1024;
    } else {
      return 2048;
    }
  }

  getDNSServiceName() {
    return "firerouter_dns";
  }

  getBoardSerial() {
    // use mac address as unique serial number
    return this.getSignatureMac();
  }

  getB4Binary() {
    return `${f.getFirewallaHome()}/bin/real.x86_64/bitbridge7`;
  }

  getB6Binary() {
    return `${f.getFirewallaHome()}/bin/real.x86_64/bitbridge6`;
  }

  getGCMemoryForMain() {
    return 200;
  }

  getLedPaths() {
    return [
      // "/sys/devices/platform/leds/leds/nanopi:green:status",
//      "/sys/devices/platform/leds/leds/nanopi:red:pwr"
    ];
  }

  getLSBCodeName() {
    try {
      return execSync("lsb_release -cs", {encoding: 'utf8'}).trim();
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

  async ledReadyForPairing() {
    try {
      for (const path of this.getLedPaths()) {
        const trigger = `${path}/trigger`;
        const brightness = `${path}/brightness`;
        await exec(`sudo bash -c 'echo none > ${trigger}'`);
        await exec(`sudo bash -c 'echo 255 > ${brightness}'`);
      }
    } catch(err) {
      log.error("Error set LED as ready for pairing", err)
    }
  }

  getSubnetCapacity() {
    return 18;
  }

  hasMultipleCPUs() {
    return true
  }

  async getCpuTemperature() {
    try {
      const path = '/sys/class/hwmon/hwmon1/'
      const tempList = []
      const dir = await fs.opendir(path)
      for await (const dirent of dir) {
        if (dirent.name.match(/temp(\d+)_input/)) {
          const input = await fs.readFile(path + dirent.name, 'utf8')
          tempList.push(Number(input) / 1000)
        }
      }
      return tempList
    } catch(err) {
      log.error("Failed to get cpu temperature, use 0 as default, err:", err);
      return 0;
    }
  }

  async getWpaCliBinPath() {
    if (this.isUbuntu22())
      return 'wpa_cli';
    if (this.isUbuntu20())
      return `${f.getFireRouterHome()}/platform/gold/bin/u20/wpa_cli`;
    return `${f.getFireRouterHome()}/platform/gold/bin/wpa_cli`;
  }

  getDefaultWlanIntfName() {
    return 'wlan0'
  }

  getPolicyCapacity() {
    return 3000;
  }

  getExceptionCapacity() {
    return 3000;
  }

  getDHCPCapacity() {
    return false
  }

  isFireRouterManaged() {
    return true;
  }

  isWireguardSupported() {
    return true;
  }

  isAmneziaWgSupported() {
    return true;
  }

  getCronTabFile() {
    return `${f.getFirewallaHome()}/etc/crontab.gold`;
  }
  getAllowCustomizedProfiles(){
    return 10;
  }
  getRatelimitConfig(){
    return {
      "appMax": 240,
      "webMax": 480,
      "streamingMax": 480,
      "duration": 60
    }
  }

  isBonjourBroadcastEnabled() {
    return false;
  }

  isOverlayNetworkAvailable() {
    return false;
  }

  isIFBSupported() {
    return true;
  }

  isDockerSupported() {
    return true;
  }

  getRetentionTimeMultiplier() {
    return 1;
  }

  getRetentionCountMultiplier() {
    return 1;
  }

  getDNSFlowRetentionTimeMultiplier() {
    return 24;
  }

  getDNSFlowRetentionCountMultiplier() {
    return 10;
  }

  getCompresseCountMultiplier(){
    return 1;
  }

  getCompresseMemMultiplier(){
    return 1;
  }

  isAccountingSupported() {
    return true;
  }

  async applyProfile() {
    try {
      log.info("apply profile to optimize performance");
      await execFile("sudo", [`${f.getFirewallaHome()}/scripts/apply_profile.sh`]);
    } catch(err) {
      log.error("Error applying profile", err)
    }
  }

  getStatsSpecs() {
    return [{
      granularities: Constants.TS_GRAN_1HOUR,
      hits: 72,
      stat: '3d'
    }]
  }

  isTLSBlockSupport() {
    return true;
  }

  _getDnsmasqBinaryPath() {
    return `${__dirname}/files/dnsmasq`;
  }

  getDnsproxySOPath() {
    return `${__dirname}/files/libdnsproxy.so`
  }

  getSpeedtestCliBinPath() {
    return `${f.getRuntimeInfoFolder()}/assets/speedtest`
  }

  getSSHPasswdFilePath() {
    // this directory will be flushed over the reboot, which is consistent with /etc/passwd in root partition
    return `/dev/shm/.sshpassword`;
  }

  hasDefaultSSHPassword() {
    return false;
  }

  openvpnFolder() {
    return "/home/pi/openvpn";
  }

  getDnsmasqLeaseFilePath() {
    return `${f.getFireRouterRuntimeInfoFolder()}/dhcp/dnsmasq.leases`;
  }

  isDNSFlowSupported() { return true }

  async isSuricataFromAssetsSupported() {
    try {
      // 6.5 kernel image has built-in suricata directory, but cannot run on gold platform due to unsupported instructions
      const kernelVersion = await execFile("uname", ["-r"]).then(result => result.stdout.trim());
      return kernelVersion === "6.5.0-25-generic";
    } catch(err) {
      log.error("Failed to get kernel version, err:", err);
      return false;
    }
    return false;
  }

  getSuricataAssetPath() {
    return "/gold/assets/u22/6.5.0-25-generic/suricata.tar.gz";
  }

}

module.exports = GoldPlatform;
