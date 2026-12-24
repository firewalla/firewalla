/*    Copyright 2016-2025 Firewalla Inc.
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

const sem = require('../sensor/SensorEventManager.js').getInstance();

const SSDPClient = require('node-ssdp').Client

const upnpHttp = require('../extension/upnp/upnpHttp.js')

const xml2json = require('../extension/xml2json/xml2json.js')

const l2 = require('../util/Layer2.js');

const sm = require('../net2/SysManager.js');
const Message = require('../net2/Message.js');
const scheduler = require('../util/scheduler.js');
const os = require('os');

const MAX_FETCHES = 4;

class SSDPSensor extends Sensor {

  onResponse(headers, statusCode, rinfo) {
    log.debug('SSDP:Received:', statusCode, headers, rinfo)
    // only support ipv4 yet
    if(rinfo.family === 'IPv4' && statusCode === 200) {
      const ip = rinfo.address;
      const location = headers.LOCATION;

      // the description must be on the responder, so a reply cannot point the box at another host
      if (!upnpHttp.onResponder(location, ip)) {
        log.verbose(`SSDP location not on the responder ${ip}, dropped: ${upnpHttp.displayUrl(location)}`);
        return;
      }
      // the box names other devices, so a reply from any of its own addresses is dropped: it could point at a box API
      if (sm.getInterfaces(false).some(i => i.ip_address === ip || (i.ip4_addresses || []).includes(ip))) {
        log.verbose(`SSDP responder is the box itself ${ip}, dropped`);
        return;
      }
      if (!sm.inMySubnets4(ip)) {
        log.verbose(`SSDP responder outside of v4 subnets: ${ip}:${rinfo.port}`);
        return;
      }

      const now = new Date() / 1000;
      const lastFoundTimestamp = this.locationCache[ip];
      if (lastFoundTimestamp && lastFoundTimestamp >= now - this.CACHE_INTERVAL)
        return;
      // the cache is left alone, so the device is fetched on a later search
      if (this.fetching >= MAX_FETCHES) {
        log.verbose(`SSDP fetches at the limit of ${MAX_FETCHES}, dropped ${upnpHttp.displayUrl(location)}`);
        return;
      }

      // a failed fetch stays throttled too, so a bad device is not refetched on every search
      this.locationCache[ip] = now;
      this.fetching++;
      this.parseURL(ip, location).finally(() => this.fetching--);
    } else if (statusCode !== 200) {
      log.debug("Got an error ssdp response: ", headers, statusCode, rinfo)
    } else {
      log.warn("Unsupported ssdp response: ", headers, statusCode, rinfo)
    }
  }

  notify(ip, ssdpResult) {
    if (sm.isMyIP(ip)) return

    // node-ssdp defaults v4 only
    l2.getMAC(ip, (err, mac) => {

      if(err) {
        // not found, ignore this host
        log.error("Not able to found mac address for host:", ip, mac, err);
        return;
      }

      let host = {
        ipv4: ip,
        ipv4Addr: ip,
        mac: mac,
        bname: ssdpResult.deviceName,
        modelName: ssdpResult.modelName,
        manufacturer: ssdpResult.manufacturer,
        from: "ssdp"
      }

      log.info(`Found a device via ssdp: ${host.bname} (${ip} - ${host.mac})`)

      sem.emitEvent({
        type: "DeviceUpdate",
        message: `Found a device via ssdp ${ip} ${mac}`,
        host: host
      })

    });
  }

  // never rejects: failures are logged, and the caller only waits for it to finish
  async parseURL(ip, location) {
    const options = {
      uri: location,
      method: 'GET',
      followRedirect: false,
    }
    let body;
    try {
      ({ body } = await upnpHttp.fetch(options));
    } catch (err) {
      log.warn(`Failed to GET ${upnpHttp.displayUrl(location)}:`, err.message);
      return;
    }

    try {
      const rr = this.parseContent(await xml2json.parse(body))
      if(rr && rr.deviceName) {
        this.notify(ip, rr)
      }
    } catch (err) {
      log.warn(`Invalid SSDP XML for location ${upnpHttp.displayUrl(location)}, err: ${err}`)
    }
  }

  getElement(object, element) {
    let value = object[element]

    return Array.isArray(value) ? value[0] : value
  }

  parseContent(content) {
    let root = content && content.root

    if(!root) {
      return
    }

    let firstDevice = this.getElement(root, "device")

    if(!firstDevice)
      return

    let deviceName = this.getElement(firstDevice, "friendlyName")

    let manufacturer = this.getElement(firstDevice, "manufacturer")

    let modelName = this.getElement(firstDevice, "modelName")

    return {
      deviceName: deviceName,
      manufacturer: manufacturer,
      modelName: modelName
    }
  }

  hasIPv4Interface(ifaces) {
    let addresses;
    try {
      addresses = os.networkInterfaces();
    } catch (err) {
      log.warn(`Failed to read network interfaces`, err.message);
      return true;
    }
    return ifaces.some(name => Array.isArray(addresses[name]) && addresses[name].some(a => a.internal == false && a.family == "IPv4"));
  }

  // a forced reload is kept on the gate until the timer below runs, a later call in the same window cannot drop it
  scheduleReload(force = false) {
    if (force)
      this.reloadGate.requestForce();
    if (this.reloadTask)
      clearTimeout(this.reloadTask);
    this.reloadTask = setTimeout(() => {
      this.reloadGate.run(() => this.restartClient()).catch((err) => {
        log.error(`Failed to reload SSDP client`, err.message);
      });
    }, 5000);
  }

  listenIntfNames() {
    return sm.getMonitoringInterfaces().filter(i => i.name && !i.name.endsWith(":0")).map(i => i.name);
  }

  // node-ssdp binds one socket per IPv4 address of the interfaces os.networkInterfaces() returns,
  // which skips those without carrier
  async listenInputs() {
    const osInterfaces = os.networkInterfaces();
    return {
      monitored: await sm.interfaceInputs(sm.getMonitoringInterfaces(), ['name', 'ip4_addresses'], true),
      osInterfaces: this.listenIntfNames().filter(name => osInterfaces[name]).sort()
    };
  }

  restartClient() {
    if (this.ssdpClient)
      this.ssdpClient.stop();
    this.ssdpClient = null;
    const ifaces = this.listenIntfNames();
    if (!this.hasIPv4Interface(ifaces)) {
      if (!this.noIPv4InterfaceLogged) {
        log.info(`No IPv4 address on monitored interfaces [${ifaces.join(",")}], skip SSDP search until one is available`);
        this.noIPv4InterfaceLogged = true;
      }
      return;
    }
    this.noIPv4InterfaceLogged = false;
    this.ssdpClient = new SSDPClient({interfaces: ifaces, explicitSocketBind: true});
    this.ssdpClient.on('response', (header, statusCode, rinfo) => {
      this.onResponse(header, statusCode, rinfo)
    });
    process.nextTick(() => {
      this.ssdpClient.search('ssdp:all').catch((err) => {
        log.error(`Failed to do SSDP search`, err.message);
      });
    });
  }

  run() {
    this.locationCache = {};
    this.fetching = 0;
    this.CACHE_INTERVAL = this.config.cacheTTL || 3600; // one hour
    this.reloadGate = new scheduler.ChangeGate("SSDPSensor", () => this.listenInputs(), () => sm.isInputGateOn());

    sem.once('IPTABLES_READY', () => {
      this.scheduleReload();

      sem.on(Message.MSG_SYS_NETWORK_INFO_RELOADED, () => {
        log.info("Schedule reload SSDPSensor since network info is reloaded");
        this.reloadGate.touch();
        this.scheduleReload();
      })

      setInterval(() => {
        if (this.ssdpClient)
          this.ssdpClient.search('ssdp:all');
      }, this.config.interval * 1000 || 10 * 60 * 1000); // every 10 minutes

      setInterval(() => {
        // there is a bug in os.networkInterfaces() that is used in node-ssdp. It will not return interface without carrier.
        // this is a workaround to refresh the listen instances of ssdp client in case carrier changes.
        this.scheduleReload(true);
      }, 900 * 1000);
    });
  }
}


module.exports = SSDPSensor
