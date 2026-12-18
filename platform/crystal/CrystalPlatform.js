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

const Platform = require('../Platform.js');
const Constants = require('../../net2/Constants.js');
const f = require('../../net2/Firewalla.js');
const fs = require('fs');
const log = require('../../net2/logger.js')(__filename);
const { execSync } = require('child_process');
const _ = require('lodash');

const ONBOARD_CONFIG = process.env.FW_ONBOARD_CONFIG || '/home/pi/.firewalla/onboard-config.json';
const SIGNATURE_NIC = 'eth0';

class CrystalPlatform extends Platform {
  constructor() {
    super();
    this.__dirname = __dirname;
  }

  getName() {
    return "crystal";
  }

  getBoardSerial() {
    return this.getSignatureMac();
  }

  getSignatureMac() {
    if (this.signatureMac)
      return this.signatureMac;

    const mac = this.readProvisionedMac(SIGNATURE_NIC);
    if (mac) {
      this.signatureMac = mac.toUpperCase();
      return this.signatureMac;
    }

    log.error(`No ${SIGNATURE_NIC} entry in .provision.ifmap of ${ONBOARD_CONFIG}, falling back to the current ${SIGNATURE_NIC}`);
    return super.getSignatureMac();
  }

  readProvisionedMac(name) {
    try {
      const onboard = JSON.parse(fs.readFileSync(ONBOARD_CONFIG, {encoding: 'utf8'}));
      return _.get(onboard, ['provision', 'ifmap', name], null);
    } catch (err) {
      log.error(`Failed to read ${ONBOARD_CONFIG}: ${err.message}`);
      return null;
    }
  }

  getLicenseTypes() {
    return ["z1"];
  }

  // physical NICs are dynamic on Crystal; enumerate what's actually present
  getAllNicNames() {
    try {
      return fs.readdirSync('/sys/class/net').filter(nic => /^eth\d+$/.test(nic)).sort();
    } catch (err) {
      log.error(`Failed to enumerate NICs from /sys/class/net, falling back to defaults: ${err.message}`);
      return ["eth0", "eth1"];
    }
  }

  // === x86 software capabilities (Referred to goldpro) =====

  isFireRouterManaged() {
    return true;
  }

  getNtpServiceName() {
    return "chrony";
  }

  getDNSServiceName() {
    return "firerouter_dns";
  }

  getDHCPServiceName() {
    return "firerouter_dhcp";
  }

  getDHKeySize() {
    return 2048;
  }

  getB4Binary() {
    return `${f.getFirewallaHome()}/bin/real.x86_64/bitbridge7`;
  }

  getB6Binary() {
    return `${f.getFirewallaHome()}/bin/real.x86_64/bitbridge6`;
  }

  // iftop 1.0pre4 comes with the Crystal image, no need to bundle our own
  getIftopPath() {
    return "/usr/sbin/iftop";
  }

  getGCMemoryForMain() {
    return 350;
  }

  getLSBCodeName() {
    try {
      return execSync("lsb_release -cs", { encoding: 'utf8' }).trim();
    } catch (err) {
      log.error("Failed to get codename of OS distribution", err.message);
      return "";
    }
  }

  getSubnetCapacity() {
    return 18;
  }

  hasMultipleCPUs() {
    return true;
  }

  getPolicyCapacity() {
    return 3000;
  }

  getExceptionCapacity() {
    return 3000;
  }

  getDHCPCapacity() {
    return false;
  }

  isWireguardSupported() {
    return true;
  }

  isAmneziaWgSupported() {
    return true;
  }

  getCronTabFile() {
    return `${f.getFirewallaHome()}/etc/crontab.crystal`;
  }

  getAllowCustomizedProfiles() {
    return 10;
  }

  getRatelimitConfig() {
    return {
      "appMax": 240,
      "webMax": 480,
      "streamingMax": 480,
      "duration": 60
    };
  }

  isBonjourBroadcastEnabled() {
    return false;
  }

  isOverlayNetworkAvailable() {
    return false;
  }

  isBluetoothAvailable() {
    return false;
  }

  isIFBSupported() {
    return true;
  }

  isDockerSupported() {
    return true;
  }

  // the USB bus belongs to the x86 host, e.g. its built-in bluetooth, not to accessories
  isUsbAccessorySupported() {
    return false;
  }

  getDNSFlowRetentionTimeMultiplier() {
    return 24;
  }

  getDNSFlowRetentionCountMultiplier() {
    return 10;
  }

  isAccountingSupported() {
    return true;
  }

  getStatsSpecs() {
    return [{
      granularities: Constants.TS_GRAN_1HOUR,
      hits: 72,
      stat: '3d'
    }];
  }

  isTLSBlockSupport() {
    return true;
  }

  isDNSFlowSupported() {
    return true;
  }

  _getDnsmasqBinaryPath() {
    return `${__dirname}/files/dnsmasq`;
  }

  getDnsproxySOPath() {
    return `${__dirname}/files/libdnsproxy.so`;
  }

  getSpeedtestCliBinPath() {
    return `${f.getRuntimeInfoFolder()}/assets/speedtest`;
  }

  getSSHPasswdFilePath() {
    // flushed over reboot, consistent with /etc/passwd in root partition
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

  // === Intentionally NOT overridden (inherit base no-ops) =====================
  // LED:          getLedPaths()/ledReadyForPairing()/ledPaired()/ledBooting()/...
  // Temperature:  getCpuTemperature()/getFanSpeed()/configFan()
  // WiFi:         getDefaultWlanIntfName() (-> null), getWlanVendor()
  // NIC calib:    isNicCalibrationApplicable()/setNicCalib()/...
  // Crystal has no LEDs, no temperature sensors, no fan, and no guaranteed WiFi,
  // so the base safe defaults are exactly what we want.
}

module.exports = CrystalPlatform;
