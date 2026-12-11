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
const firestatusBaseURL = "http://127.0.0.1:9966";
const f = require('../../net2/Firewalla.js')
const { execFile } = require('child-process-promise');
const fsp = require('fs').promises;
const log = require('../../net2/logger.js')(__filename);
const rp = require('request-promise');
const { execSync } = require('child_process');

class GoldProPlatform extends Platform {
  constructor() {
    super()
    this.__dirname = __dirname
  }

  getName() {
    return "goldpro";
  }

  getLicenseTypes() {
    return ["g1"];
  }

  getAllNicNames() {
    // there are four ethernet NICs and at most two wlan NICs on gold
    return ["eth0", "eth1", "eth2", "eth3", "wlan0", "wlan1"];
  }

  getDHCPServiceName() {
    return "firerouter_dhcp";
  }

  getDHKeySize() {
    return 2048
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
    return 350;
  }

  getLSBCodeName() {
    try {
      return execSync("lsb_release -cs", {encoding: 'utf8'}).trim();
    } catch (err) {
      log.error("Failed to get codename of OS distribution", err.message);
      return "";
    }
  }

  isUbuntu20() {
    return this.getLSBCodeName() === 'focal';
  }

  isUbuntu22() {
    return this.getLSBCodeName() === 'jammy';
  }

  async ledReadyForPairing() {
    await rp(`${firestatusBaseURL}/fire?name=firekick&type=ready_for_pairing`).catch((err) => {
      log.error("Failed to set LED as ready for pairing, err:", err.message);
    });
  }

  async ledPaired() {
    await rp(`${firestatusBaseURL}/resolve?name=firekick&type=ready_for_pairing`).catch((err) => {
      log.error("Failed to set LED as paired, err:", err.message);
    });
  }

  async ledSaving() {
    await rp(`${firestatusBaseURL}/fire?name=nodejs&type=writing_disk`).catch((err) => {
      log.error("Failed to set LED as saving, err:", err.message);
    });
  }

  async ledDoneSaving() {
    await rp(`${firestatusBaseURL}/resolve?name=nodejs&type=writing_disk`).catch((err) => {
      log.error("Failed to set LED as done saving, err:", err.message);
    });
  }

  async ledStartResetting() {
    await rp(`${firestatusBaseURL}/fire?name=nodejs&type=reset`).catch((err) => {
      log.error("Failed to set LED as resetting, err:", err.message);
    });
  }

  async ledNetworkDown() {
    await rp(`${firestatusBaseURL}/fire?name=nodejs&type=network_down`).catch((err) => {
      log.error("Failed to set LED as network down, err:", err.message);
    });
  }

  async ledNetworkUp() {
    await rp(`${firestatusBaseURL}/resolve?name=nodejs&type=network_down`).catch((err) => {
      log.error("Failed to set LED as network up, err:", err.message);
    });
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
      const dir = await fsp.opendir(path)
      for await (const dirent of dir) {
        if (dirent.name.match(/temp(\d+)_input/)) {
          const input = await fsp.readFile(path + dirent.name, 'utf8')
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
      return `${f.getFireRouterHome()}/platform/goldpro/bin/u20/wpa_cli`;
    return `${f.getFireRouterHome()}/platform/goldpro/bin/wpa_cli`;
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
    // the suricata asset is built against the Ubuntu 22.04 image (glibc, /opt/pfring)
    const codename = await execFile("lsb_release", ["-cs"]).then(result => result.stdout.trim()).catch((err) => {
      log.error("Failed to get codename of OS distribution", err.message);
      return null;
    });
    return codename === "jammy";
  }

  getSuricataAssetPath() {
    return "/goldpro/assets/u22/suricata.tar.gz";
  }
}

module.exports = GoldProPlatform;
