/*    Copyright 2016-2023 Firewalla Inc.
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

const util = require('util');

const sem = require('../sensor/SensorEventManager.js').getInstance();

const Sensor = require('./Sensor.js').Sensor;

const Message = require('../net2/Message.js');
const scheduler = require('../util/scheduler.js');
const sysManager = require('../net2/SysManager.js');

class DHCPSensor extends Sensor {
  constructor(config) {
    super(config);
    this.cache = {};
  }

  scheduleReload() {
    if (this.reloadTask)
      clearTimeout(this.reloadTask);
    this.reloadTask = setTimeout(() => {
      this.restartGate.run(() => this.startDhcpDump()).catch((err) => {
        log.error("Failed to start dhcpdump", err.message);
      });
    }, 5000);
  }

  startDhcpDump() {
    return this.dhcpDump.start(false, (obj) => {
      if (obj && obj.mac) {
        // dedup, per network: a request on another network is how a device with no address
        // there is seen to have moved
        const key = `${obj.mac},${obj.intf_uuid}`;
        if (this.cache[key])
          return;

        // only process DHCP packets from the client, so DHCPOFFER and DHCPACK do not count
        if (obj.mtype !== "DHCPDISCOVER" && obj.mtype !== "DHCPREQUEST")
          return;

        this.cache[key] = 1;
        setTimeout(() => {
          delete this.cache[key];
        }, 60 * 1000); // cache for one minute

        log.verbose(util.format("New Device Found: %s (%s)", obj.name, obj.mac));
        let eventMessage = {
          type: "NewDeviceWithMacOnly",
          mac: obj.mac,
          intf_mac: obj.intf_mac,
          intf_uuid: obj.intf_uuid,
          mtype: obj.mtype,
          from: 'dhcp',
          message: "may found a new device by dhcp",
          suppressEventLogging: true,
        }
        if (!obj.ignoreName) {
          eventMessage.name = obj.name;
        }
        sem.emitEvent(eventMessage);
      }
    }, () => {
      // a dhcpdump of the current run that exited is respawned by the next run, whatever the inputs say
      this.restartGate.requestForce();
    });
  }

  run() {
    let DhcpDump = require("../extension/dhcpdump/dhcpdump.js");
    this.dhcpDump = new DhcpDump();
    this.restartGate = new scheduler.ChangeGate("DHCPSensor", () => sysManager.monitoredCaptureInputs(), () => sysManager.isInputGateOn());
    this.dhcpDump.install((obj) => {
      log.info("DHCPDUMP is installed");
      this.scheduleReload();

      sem.on(Message.MSG_SYS_NETWORK_INFO_RELOADED, () => {
        log.info("Schedule reload DHCPSensor since network info is reloaded");
        this.restartGate.touch();
        this.scheduleReload();
      })
    });
  }
}

module.exports = DHCPSensor;

