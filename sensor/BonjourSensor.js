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

const net = require('net')
const dgram = require('dgram')
const os = require('os')

const log = require('../net2/logger.js')(__filename);

const Sensor = require('./Sensor.js').Sensor;

const sem = require('./SensorEventManager.js').getInstance();

const Bonjour = require('../vendor_lib/bonjour');
const HostTool = require('../net2/HostTool.js');
const hostTool = new HostTool();
const sysManager = require('../net2/SysManager.js')
const Message = require('../net2/Message.js');
const { modelToType, boardToModel, hapCiToType } = require('../extension/detect/appleModel.js')
const bonjourDetect = require('../extension/detect/bonjour.js')
const HostManager = require("../net2/HostManager.js");
const hostManager = new HostManager();

const _ = require('lodash')
const scheduler = require('../util/scheduler.js');

// mac + service type => last processed time in seconds, entries older than PROCESS_INTERVAL are pruned
const lastProcessTimeMap = new Map();
const PROCESS_INTERVAL = 30;

const MDNS_MULTICAST_ADDR = '224.0.0.251';
// per source address, packets/s and burst
const MDNS_RATE_LIMIT = { rate: 20, burst: 200 };
const MAX_QUERY_QUEUE = 2000;
const OWN_IP_REFRESH_MS = 10 * 1000;

// The box's own IPv4 addresses, all interfaces. The mDNS reflector re-sends every
// packet from these, one copy per network; the originals are heard directly.
let ownIPs = new Set();
let ownIPsAt = 0;
function isOwnIP(address) {
  const now = Date.now();
  if (now - ownIPsAt >= OWN_IP_REFRESH_MS || now < ownIPsAt) {
    ownIPsAt = now;
    try {
      ownIPs = new Set(_.flatten(Object.values(os.networkInterfaces())).filter(a => a.family === 'IPv4' || a.family === 4).map(a => a.address));
    } catch (err) {
      log.warn('Failed to list own IP addresses', err.message);
    }
  }
  return ownIPs.has(address);
}

// BonjourSensor is used to two purposes:
// 1. Discover new device
// 2. Update info for old devices

class BonjourSensor extends Sensor {
  constructor(config) {
    super(config);
    this.bonjourListeners = [];
  }

  scheduleReload() {
    if (this.reloadTask)
      clearTimeout(this.reloadTask);
    this.reloadTask = setTimeout(() => this.reloadGate.run(() => {
      // remove old bonjour listeners
      if (this.startTask)
        clearTimeout(this.startTask);
      if (this.updateTask)
        clearInterval(this.updateTask);

      for (const listener of this.bonjourListeners) {
        if (listener.browser)
          listener.browser.stop();
        if (listener.instance)
          listener.instance.destroy();
      }
      this.bonjourListeners = [];

      // do not initialize bonjour if there is no interface with IP address
      // otherwise dgram.addMembership will emit error and crash the process
      const ifaceIPs = _.uniq(this.listenIntfs().filter(i => i.ip_address).map(i => i.ip_address));
      if (ifaceIPs.length == 0)
        return;

      // One socket bound to 0.0.0.0:5353 serves every monitoring interface. The source
      // port matters: avahi treats a query from any other port as "legacy unicast" and
      // holds one of its 100 reflection slots for it. One instance per interface left
      // all but the first socket unbound, i.e. on an ephemeral port, draining the slots.
      const socket = dgram.createSocket({type: 'udp4', reuseAddr: true});

      // Queries still have to leave on every interface, so IP_MULTICAST_IF is moved
      // before each send. They go one at a time on purpose: dgram.send() only hands the
      // packet to the kernel a tick later, so a plain loop sends them all on the last
      // interface set.
      const queue = [];
      let sending = false;
      let listening = false;
      let query = null;
      const drain = () => {
        if (sending || !query)
          return;
        const job = queue.shift();
        if (!job)
          return;
        sending = true;
        let settled = false;
        const done = () => {
          if (settled)
            return;
          settled = true;
          sending = false;
          drain();
        };
        try {
          socket.setMulticastInterface(job.ip);
          query.call(mdns, job.name, job.type, null, done);
        } catch (err) {
          log.warn(`Failed to send mDNS query for ${job.name} via ${job.ip}`, err.message);
          done();
        }
      };

      socket.on('listening', () => {
        listening = true;
        // multicast-dns only joins the group on opts.interface, join the rest here
        for (const ip of ifaceIPs.slice(1)) {
          try {
            socket.addMembership(MDNS_MULTICAST_ADDR, ip);
          } catch (err) {
            log.warn(`Failed to join ${MDNS_MULTICAST_ADDR} on ${ip}`, err.message);
          }
        }
        drain();
      });

      const instance = Bonjour({socket, bind: "0.0.0.0", interface: ifaceIPs[0], rateLimit: MDNS_RATE_LIMIT, ignoreSource: isOwnIP});
      const mdns = instance._server.mdns;
      mdns.on('warning', (err) => log.warn("Warning from mDNS server", err));
      mdns.on('error', (err) => log.error("Error from mDNS server", err));

      query = mdns.query;
      mdns.query = function (name, type) {
        if (queue.length + ifaceIPs.length > MAX_QUERY_QUEUE) {
          log.warn(`mDNS query queue full, dropping query for ${name}`);
          return;
        }
        for (const ip of ifaceIPs)
          queue.push({ip, name, type});
        if (listening)
          drain();
      };

      const browser = instance.find({}, (service) => this.bonjourParse(service));
      this.bonjourListeners.push({browser, instance});

      this.updateTask = setInterval(() => {
        log.info("Bonjour Watch Updating");
        const now = Date.now() / 1000;
        for (const [key, ts] of lastProcessTimeMap)
          if (now - ts >= PROCESS_INTERVAL) lastProcessTimeMap.delete(key);
        // remove all detected servcies in bonjour browser internally, otherwise BonjourBrowser would do dedup based on service name, and ip changes would be ignored
        for (const listener of this.bonjourListeners) {
          listener.browser.services.slice().forEach(s => listener.browser._removeService(s.fqdn));
          listener.browser.update();
        }
      }, 1000 * 60 * 5);

      this.startTask = setTimeout(() => {
        for (const listener of this.bonjourListeners) {
          listener.browser.start();
        }
      }, 1000 * 10);
    }).catch((err) => {
      log.error("Failed to reload bonjour listeners", err.message);
    }), 5000);
  }

  listenIntfs() {
    return sysManager.getMonitoringInterfaces().filter(i => !['wg', 'awg', 'tun'].some(vpnPrefix => i.name.startsWith(vpnPrefix)));
  }

  // one socket joins the mDNS group on each of these addresses, a recreated device drops the membership
  async listenInputs() {
    return { monitored: await sysManager.interfaceInputs(this.listenIntfs(), ['name', 'ip_address'], true) };
  }

  // asset takes precedence; sensor config is fallback when asset is missing the list
  async isServiceInList(serviceType, listName) {
    if (!serviceType) return false
    const list = await bonjourDetect.getList(listName) || this.config[listName]
    return Array.isArray(list) && list.includes(serviceType)
  }

  run() {
    this.reloadGate = new scheduler.ChangeGate("BonjourSensor", () => this.listenInputs(), () => sysManager.isInputGateOn());
    sem.once('IPTABLES_READY', () => {
      // delay a bit for interface to be ready
      setTimeout(() => {
        log.info("Bonjour Watch Starting");
        this.scheduleReload();
      }, 10000);

      sem.on(Message.MSG_SYS_NETWORK_INFO_RELOADED, () => {
        log.info("Schedule reload BonjourSensor since network info is reloaded");
        this.reloadGate.touch();
        this.scheduleReload();
      })
    });
  }

  async processService(service) {
    const ipv4Addr = service.ipv4Addr;
    const ipv6Addrs = service.ipv6Addrs;

    let mac = null
    if (!mac && ipv4Addr) {
      mac = await hostTool.getMacByIPWithCache(ipv4Addr);
    }
    if (!mac && ipv6Addrs && ipv6Addrs.length !== 0) {
      for (let i in ipv6Addrs) {
        const ipv6Addr = ipv6Addrs[i];
        mac = await hostTool.getMacByIPWithCache(ipv6Addr);
        if (mac)
          break;
      }
    }

    if (!mac)
      return;

    mac = mac.toUpperCase();
    // do not process bonjour from box itself
    if (sysManager.isMyMac(mac))
      return;
    // do not process bonjour messages from same MAC address in the last 30 seconds
    const hashKey = mac + service.type
    const lastProcessTime = lastProcessTimeMap.get(hashKey)
    if (lastProcessTime && Date.now() / 1000 - lastProcessTime < PROCESS_INTERVAL)
      return;

    const hostObj = await hostManager.getHostAsync(mac)
    const detected = _.get(hostObj, 'o.detect.bonjour', {})

    lastProcessTimeMap.set(hashKey, Date.now() / 1000);

    let detect = {}
    const { txt, name, type } = service
    log.verbose("Found a bonjour service from host:", mac, name, type, service.ipv4Addr, service.ipv6Addrs);
    switch (type) {
      // case '_airport':
      //   detect.type = 'router'
      //   detect.brand = 'Apple'
      //   break
      case '_airplay':
        // airplay almost always has a good readable name, let's use it
        if (name) detect.name = name
        // falls through
      case '_rfb':        // apple-screen-share
      case '_sftp-ssh':   // apple-remote-login
      case '_eppc':       // apple-remote-events 
      case '_mediaremotetv': {
        const result = await modelToType(txt && txt.model)
        if (result) {
          detect.type = result
          detect.brand = 'Apple'
          detect.model = txt.model
          detect.name = name
        } else if (type == '_airplay' && txt) {
          // none apple device airplay https://openairplay.github.io/airplay-spec/service_discovery.html
          if (txt.manufacturer) detect.brand = txt.manufacturer
          if (txt.model) detect.model = txt.model
        }

        break
      }
      case '_raop': { // Remote Audio Output Protocol
        const result = await modelToType(txt && txt.am) || await modelToType(txt && txt.model)
        if (result) {
          detect.type = result
          detect.brand = 'Apple'
          const indexAt = name.indexOf('@')
          if (indexAt != -1)
            detect.name = name.substring(indexAt + 1)
        } else
          service.name = this.getHostName(service.hostName)
        break
      }
      case '_sleep-proxy':
      case '_companion-link':
      case '_rdlink': {
        const result = await modelToType(await boardToModel(txt && txt.model))
        if (result) {
          detect.type = result
          detect.brand = 'Apple'
          if (type != '_sleep-proxy') detect.name = name
        }
        break
      }
      case '_hap': // Homekit Accessory Protocol
        if (txt) {
          if (txt.ci) {
            const type = await hapCiToType(txt.ci)
            // lower priority for homekit bridge (2) or sensor (10)
            if (type && !([2, 10].includes(Number(txt.ci)) && detected.type))
              detect.type = type
          }
          if (txt.md) detect.model = txt.md
        }
        break
      case '_ipp':
      case '_ipps':
      case '_ipp-tls':
      case '_printer':
      case '_pdl-datastream':
        // https://developer.apple.com/bonjour/printing-specification/bonjourprinting-1.2.1.pdf
        // printer could be added as service via airprint as well; give _printer
        // a low priority in the bonjour asset so airplay/etc. won't be overwritten.
        detect.type = 'printer'
        if (txt) {
          if (txt.ty) detect.name = txt.ty
          if (txt.usb_MDL) detect.model = txt.usb_MDL
          if (txt.usb_MFG) detect.brand = txt.usb_MFG
        }
        break
      case '_amzn-wplay':
        if (txt && txt.sn == 'DeviceManager') break

        // this is not accurate, TBD: amazon play model to type mapping
        detect.type = 'tv'
        if (txt && txt.n) {
          detect.name = txt.n
          if (txt.n.includes('Echo') || txt.n.includes('echo'))
            detect.type = 'smart speaker'
        }
        break
      case '_tivo-videos':
      case '_tivo-videostream':
        detect.type = 'tv'
        detect.brand = 'TiVo'
        detect.name = name
        if (txt && txt.platform) detect.model = txt.platform
        break
      case '_sonos':
        detect.type = 'smart speaker'
        detect.name = name.includes('@') ? name.substring(name.indexOf('@')+1) : name
        break
      case '_mi-connect':
        try {
          const parsed = JSON.parse(name)
          if (parsed.nm) {
            detect.name = parsed.nm
          }
        } catch(err) { }
        break
      case '_googlecast':
        // googlecast supports both video(TV) and audio(Speaker)
        if (txt) {
          // a standalone service for chromecast group
          if (txt.md == 'Google Cast Group') {
            // this is the group name
            if (txt.fn && !detected.name) detect.name = txt.fn
          } else {
            if (txt.fn) detect.name = txt.fn
            if (txt.md) detect.model = txt.md
          }
        }
        break
      case '_meshcop': // https://www.threadgroup.org/ThreadSpec
        if (txt) {
          if (txt.vn) detect.brand = txt.vn
          if (txt.mn) detect.model = txt.mn
        }
        break
      case '_mqtt':
        if (txt && txt.irobotmcs) {
          let irobotmcs = null
          try {
            irobotmcs = JSON.parse(txt.irobotmcs)
          } catch (err) {
            log.warn("Failed to parse irobotmcs", err.message)
          }
          if (irobotmcs && typeof irobotmcs === 'object') {
            detect.brand = 'iRobot'
            detect.type = 'appliance'
            detect.name = irobotmcs.robotname
            if (irobotmcs.mac) mac = irobotmcs.mac.toUpperCase()
          }
        }
        break
      case '_arduino':
        detect.type = 'iot_default'
        break
      case '_http':
      case '_http-alt':
      case '_https':
        // ignore _http on comprehensive devices even type is not from bonjour
        if (['phone', 'tablet', 'desktop', 'laptop'].includes(_.get(hostObj, 'o.detect.type'))) {
          return
        }
        break
      // case '_psia': // Physical Security Interoperability Alliance
      // case '_CGI':
      //   detect.type = 'camera'
      //   break
      // case '_amzn-alexa':
      //   // detect.type = 'smart speaker'
      //   break
    }

    if (Object.keys(detect).length) {
      log.verbose('Bonjour', mac, detect)
      const source = _.pick(service, ['type', 'name', 'ipv4Addr'])
      source.expire = Date.now() / 1000 + (this.config.expire || 30 * 24 * 3600)
      sem.emitLocalEvent({
        type: 'DetectUpdate',
        from: 'bonjour',
        mac,
        detect,
        source,
        suppressEventLogging: true,
      })
    }

    const host = {
      mac: mac,
      from: "bonjour"
    };

    if (name && name.length && type != '_mi-connect'
      && !(await bonjourDetect.getList('ignoreNames') || []).some(n => name.includes(n)))
      host.bname = name

    if (ipv4Addr) {
      host.ipv4 = ipv4Addr;
      host.ipv4Addr = ipv4Addr;
    }

    if (ipv6Addrs)
      host.ipv6Addr = ipv6Addrs;

    sem.emitEvent({
      type: "DeviceUpdate",
      message: `Found a device via bonjour ${ipv4Addr} ${mac}`,
      host: host,
      suppressEventLogging: true,
    })
  }

  getHostName(host) {
    return host.replace(".local", "")
  }

  async getFriendlyDeviceName(service) {
    // doubt that we are still using this
    let bypassList = [/eph:devhi:netbot/]

    let name

    if (!service.name ||
      service.fqdn && bypassList.some((x) => service.fqdn.match(x)) ||
      await this.isServiceInList(service.type, 'nonReadableNameServices')
    ) {
      name = this.getHostName(service.host)
    } else {
      name = service.name
    }

    name = name.replace(/[ _\-\[\(]*(([0-9a-f]{2}:?){6}|[0-9a-f]{8}-([0-9a-f]{4}-){3}[0-9a-f]{12}|[0-9a-f]{32})[\]\)]?/ig, "") // remove mac & uuid
    return name
  }

  async bonjourParse(service) {
    log.debug("Discover:Bonjour:Parsing:Received", service);
    if (service == null) {
      return;
    }

    const addresses = service.addresses
    if (!addresses.length)
      return;

    // not really helpful on recognizing name & type
    if (await this.isServiceInList(service.type, 'ignoreServices')) {
      return
    }

    let ipv4addr = null;
    let ipv6addr = [];

    for (const addr of addresses) {
      const fam = net.isIP(addr)
      if (fam == 4) {
        if (sysManager.isLocalIP(addr)) {
          ipv4addr = addr;
        } else {
          log.debug("Discover:Bonjour:Parsing:NotLocalV4Adress", addr);
        }
      } else if (fam == 6) {
        ipv6addr.push(addr);
      }
    }

    if (!ipv4addr && !ipv6addr.length) {
      return
    }

    let s = {
      name: await this.getFriendlyDeviceName(service),
      ipv4Addr: ipv4addr,
      ipv6Addrs: ipv6addr,
      hostName: service.host,
      type: service.type,
      txt: service.txt,
    };

    this.processService(s).catch(err => log.error("Failed to process bonjour service", err));
  }
}

module.exports = BonjourSensor;
