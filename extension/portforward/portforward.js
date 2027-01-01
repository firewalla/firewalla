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

'use strict'

let instance = null;
const log = require('../../net2/logger.js')(__filename)
const _ = require('lodash');

const f = require('../../net2/Firewalla.js')

const rclient = require('../../util/redis_manager.js').getRedisClient()
const sem = require('../../sensor/SensorEventManager.js').getInstance();

const sysManager = require('../../net2/SysManager')

const HostTool = require('../../net2/HostTool.js');
const hostTool = new HostTool();
const exec = require('child-process-promise').exec;
const net = require('net');
const {Address4} = require('ip-address');
const { isPlainIP, isRuleIdValid, normalizePortRange } = require('../../util/util.js');

const { Rule } = require("../../net2/Iptables.js");
const iptc = require('../../control/IptablesControl.js');
const Message = require('../../net2/Message.js');
const pl = require('../../platform/PlatformLoader.js');
const platform = pl.getPlatform();

const IdentityManager = require('../../net2/IdentityManager.js');
const VPN_CLIENT_WAN_PREFIX = "VC:";
const VPNClient = require('../../extension/vpnclient/VPNClient.js');
const NetworkProfile = require('../../net2/NetworkProfile.js');
const VirtWanGroup = require('../../net2/VirtWanGroup.js');
const Mode = require('../../net2/Mode.js');

// Configurations
const configKey = 'extension.portforward.config'

const AsyncLock = require('../../vendor_lib/async-lock');
const lock = new AsyncLock();
const LOCK_SHARED = "LOCK_SHARED";
const LOCK_QUEUE = "LOCK_QUEUE";

const scheduler = require('../../util/scheduler.js');
const cronParser = require('cron-parser');

// re-arm the schedule check at least this often, so that a long pending schedule survives
// a timezone change or a suspended box
const MAX_SCHEDULE_DELAY = 6 * 3600 * 1000;
// always evaluate a bit after the boundary, a timer that fires right on it would see the
// previous cron occurrence and miss the window
const SCHEDULE_SKEW = 500;

// Configure Port Forwarding
// Example:
// {
//  maps:
//   [
//      description: "string"
//      protocol: tcp/udp
//      dport: integer
//      toIP: ip address
//      toMac: mac of the destination
//      toPort: ip port
//      enabled: true/false, activate/deactivate port forward, default to true
//      expireTs: optional epoch timestamp in seconds, the port forward expires at this moment
//      autoDeleteWhenExpires: optional, defaults to true, whether the entry is removed when expireTs is reached
//        instead of being kept in a disabled state. Only meaningful together with expireTs
//      idleTs: optional epoch timestamp in seconds, a disabled port forward is turned back on automatically at this moment
//      cronTime: optional cron expression, same as the one in rules, the port forward is only applied in the scheduled window
//      duration: optional length of the scheduled window in seconds, mandatory if cronTime is set
//   ]
// }
//
// expireTs/idleTs/cronTime are evaluated by applySchedules(), which then installs the iptables
// rules the whole list needs. A cron window is gated without touching the user facing enabled
// flag, so manual on/off keeps working on a scheduled entry.

// only supports IPv4 for now
class PortForward {
  constructor() {
    if (!instance) {
      this.config = { maps: [] }
      this.scheduleCheckTimer = null;
      // the rules this process has added, by table and Rule.essential(). empty at start is correct:
      // the iptables batch of FireMain's initialization empties every FW_ chain
      this.installedRules = new Map();
      if (f.isMain()) {
        this.reloadGate = new scheduler.ChangeGate("portforward", () => this.reloadInputs(), () => sysManager.isInputGateOn());
        this.requestQueue = [];
        // this job will be scheduled each time a new portforward request is received, or the firemain is restarted
        this.applyRequestJob = new scheduler.UpdateJob(async () => {
          while (this.requestQueue.length != 0) {
            let obj = null;
            // fetch request object from request queue
            await lock.acquire(LOCK_QUEUE, async () => {
              obj = this.requestQueue.shift();
            }).catch((err) => {});
            if (!obj)
              continue;
            // apply the request object
            await lock.acquire(LOCK_SHARED, async () => {
              log.info('Apply portfoward policy', obj)
              if (obj != null) {
                if (PortForward.isRemoval(obj)) {
                  this.removePort(obj);
                } else {
                  const err = PortForward.validateFields(obj);
                  if (err) {
                    log.error("Invalid port forward request, ignore it:", err);
                    return;
                  }
                  if (!obj.hasOwnProperty("enabled"))
                    obj.enabled = true;
                  if (!this.normalizeSchedule(obj)) {
                    log.error("Invalid schedule in port forward request, ignore it", obj);
                    return;
                  }
                  // the box keeps these two itself, an app sends back what it read earlier. an entry whose
                  // target is not known yet is saved inactive, until refreshConfig() finds the target
                  delete obj.state;
                  delete obj.active;
                  await this.resolveTarget(obj, true);
                  // an app creates an identity and sends the forward to it at once, seconds before the identity is loaded
                  if (!obj.hasOwnProperty("active"))
                    obj.active = Boolean(obj.toIP);
                  this.addPort(obj);
                }
                await this.applySchedules();
                this._scheduleNextCheck();
              }
            }).catch((err) => {
              log.error('Error applying port-forward', obj, err);
            });
          }
        }, 1000);

        this.ready = false;
        let c = require('../../net2/MessageBus.js');
        this.channel = new c('debug');
        this.channel.subscribe("FeaturePolicy", "Extension:PortForwarding", null, async (channel, type, ip, obj) => {
          if (type != "Extension:PortForwarding") return
          await lock.acquire(LOCK_QUEUE, async() => {
            this.requestQueue.push(obj);
          }).catch((err) => {});
          // request objects are held in queue until start() loads the saved list, applying one earlier would save an empty list
          if (this.ready)
            await this.applyRequestJob.exec();
        });


        sem.on('Mode:Applied', async (event) => {
          if (!this._started) return;
          await lock.acquire(LOCK_SHARED, async () => {
            await this._syncDMZAllowRules(event.mode === Mode.MODE_ROUTER);
            await this.applySchedules();
          }).catch((err) => {
            log.error("Failed to sync DMZ rules on mode change", err);
          });
        });

        sem.once('IPTABLES_READY', () => {
          sem.on(Message.MSG_SYS_NETWORK_INFO_RELOADED, async () => {
            if (!this._started)
              return;
            this.reloadGate.touch();
            await lock.acquire(LOCK_SHARED, () => this.reloadGate.run(async () => {
              const myWanIps = sysManager.myWanIps().v4
              if (this._wanIPs && (myWanIps.length !== this._wanIPs.length || myWanIps.some(i => !this._wanIPs.includes(i)))) {
                this._wanIPs = myWanIps;
                if (platform.isOverlayNetworkAvailable()) {
                  const primaryInterface = sysManager.getDefaultWanInterface();
                  if (primaryInterface) {
                    const overlayInterface = sysManager.getInterface(primaryInterface.name + ":0");
                    const overlayIP = overlayInterface && overlayInterface.ip_address;
                    if (overlayIP && sysManager.inMySubnets4(overlayIP, primaryInterface.name)) {
                      if (!this._wanIPs.includes(overlayIP))
                        this._wanIPs.push(overlayIP);
                    }
                  }
                }
                await this.updateExtIPChain(this._wanIPs);
              }
              await this.loadConfig();
              await this.refreshConfig();
              await this.applySchedules();
              this._scheduleNextCheck();
            })).catch((err) => {
              log.error("Failed to refresh port forward rules", err);
            });
          })
        })
      }
      instance = this;
    }

    return instance;
  }

  // the external IPs FW_PREROUTING_EXT_IP matches, and the LAN subnets _isLANInterfaceIP checks
  async reloadInputs() {
    return {
      wanIPs: sysManager.myWanIps().v4.sort(),
      monitored: await sysManager.interfaceInputs(sysManager.getMonitoringInterfaces(), ['name', 'uuid', 'type', 'subnet', 'rt4_subnets'])
    };
  }

  async updateExtIPChain(extIPs) {
    await iptc.addRule(new Rule('nat').chn('FW_PREROUTING_EXT_IP').opr('-F'));
    for (const extIP of extIPs) {
      await iptc.addRule(new Rule('nat').chn('FW_PREROUTING_EXT_IP').dst(extIP).jmp('FW_PRERT_PORT_FORWARD'));
    }
  }

  // look up the current address of the entry's target and keep it in toIP, with active telling if there is one.
  // toIP and active stay as they are for an identity that is not loaded
  async resolveTarget(map, isRequest = false) {
    // an invalid entry is kept as saved until a request removes it, nothing is looked up with its fields
    if (PortForward.validateFields(map))
      return;
    let ipv4Addr;
    if (map.toMac || !map.toGuid) {
      // need to convert toIP to mac address of the internal host. Legacy port forwarding rules only contain IP address.
      // a client may send a MAC address in lower case, host:mac keys are in upper case
      const mac = map.toMac ? _.toUpper(map.toMac) : map.toIP && await hostTool.getMacByIP(map.toIP);
      const macEntry = mac && await hostTool.getMACEntry(mac);
      // the toIP of a legacy entry may be taken over by another device
      if (!macEntry || !map.toMac && macEntry.ipv4Addr !== map.toIP) {
        this.deactivateLostTarget(map);
        return;
      }
      map.toMac = mac;
      ipv4Addr = macEntry.ipv4Addr;
    } else {
      const identity = IdentityManager.getIdentityByGUID(map.toGuid);
      // IdentityManager requests a removal only for an identity it had in memory, one deleted before FireMain started is just absent.
      // the identity of a request may be a new one that is about to load
      if (!identity && IdentityManager.isInitialized() && !isRequest) {
        this.deactivateLostTarget(map);
        return;
      }
      // not loaded does not mean deleted
      if (!identity || !identity.isIPLoaded()) {
        log.debug("Identity or its IP is not loaded, keep the entry: ", map);
        return;
      }
      // ips from identity.getIPs may be cidr with subnet mask length
      ipv4Addr = identity.getIPs().filter(ip => new Address4(ip).isValid()).map(ip => ip.split('/')[0])[0];
    }
    if (map.toIP && ipv4Addr !== map.toIP)
      log.info("IP changed:", map.dport, map.toMac || map.toGuid, map.toIP, "->", ipv4Addr);
    map.toIP = ipv4Addr || null;
    map.active = Boolean(ipv4Addr);
  }

  // the entry stays in the list and toIP stays as it is, for a legacy entry that is its only target
  deactivateLostTarget(map) {
    if (map.active !== false)
      log.warn("Target of port forward is not found, deactivating rule: ", map);
    map.active = false;
  }

  // follow address changes of the targets. an entry leaves the list only through a removal request or its own expiry.
  // only changes the list, applySchedules() should follow this
  async refreshConfig() {
    if (this.config == null || this.config.maps == null)
      return;
    for (const map of this.config.maps) {
      try {
        await this.resolveTarget(map);
      } catch (err) {
        log.error("Failed to look up the target of port forward, keep the entry as it is: ", map, err);
      }
    }
  }

  async saveConfig() {
    if (this.config == null) {
      return;
    }
    let string = JSON.stringify(this.config)
    if (string === await rclient.getAsync(configKey))
      return;
    log.debug("PortForwarder:Saving:", string);
    return rclient.setAsync(configKey, string)
  }

  async loadConfig() {
    let json = await rclient.getAsync(configKey)
    log.debug("PortForwarder:Config:", json);
    if (json) {
      try {
        let config = JSON.parse(json)
        this.config = config
        for (const map of config.maps) {
          const err = PortForward.validateFields(map);
          if (err)
            log.warn("Saved port forward is skipped:", err, _.pick(map, ["_type", "protocol", "dport", "toPort", "toMac", "toGuid", "wanUUID"]));
        }
      } catch (err) {
        log.error("PortForwarder:Failed to parse config:", json, err);
        this.config = { maps: [] };
      }
    } else {
      log.info("PortForwarder:EmptyConfig");
      this.config = { maps: [] };
    }
  }

  setConfig(config) {
    this.config = config
    return this.saveConfig()
  }

  // an unset field may be absent, null, "" or false
  static isSameValue(a, b) {
    // == can throw on an object
    return !a && !b || (_.isObject(a) || _.isObject(b) ? _.isEqual(a, b) : a == b);
  }

  // the WAN side of an entry and its type, "*" in map matches anything
  static isSameSource(saved, map) {
    return ["applyToAll", "wanUUID", "extIP"].every(key => map[key] === "*" || PortForward.isSameValue(saved[key], map[key])) &&
      (map._type === "*" || (saved._type || "port_forward") === (map._type || "port_forward"));
  }

  // toMac and toGuid name the target, whose address in toIP may have changed since
  static isSameTarget(saved, map) {
    const key = ["toMac", "toGuid", "toIP"].find(k => map[k]);
    // the case of a MAC address means nothing, the one of a GUID does
    if (key === "toMac" && _.isString(saved.toMac) && _.isString(map.toMac))
      return saved.toMac.toUpperCase() === map.toMac.toUpperCase();
    return key !== undefined && PortForward.isSameValue(saved[key], map[key]);
  }

  // whether a saved entry and a request are the same port forward
  static isSameEntry(saved, map) {
    return PortForward.isSameSource(saved, map) && PortForward.isSameTarget(saved, map) &&
      ["dport", "toPort", "protocol"].every(key => PortForward.isSameValue(saved[key], map[key]));
  }

  // whether a removal request covers a saved entry. "*" matches anything, and so does a dport, toPort or protocol left out
  static isRemovedBy(saved, map) {
    return PortForward.isSameSource(saved, map) &&
      (map.toMac === "*" || map.toGuid === "*" || PortForward.isSameTarget(saved, map)) &&
      ["dport", "toPort", "protocol"].every(key => !map[key] || map[key] === "*" || PortForward.isSameValue(saved[key], map[key]));
  }

  // return -1 if not found
  //        index if found
  find(map) {
    if (this.config == null || this.config.maps == null)
      return -1;
    return this.config.maps.findIndex(saved => PortForward.isSameEntry(saved, map));
  }

  // only changes the list, applySchedules() should follow this
  addPort(map) {
    const index = this.find(map);
    if (index < 0) {
      this.config.maps.push(map);
      return;
    }
    // the list may hold the same entry more than once, the request takes the place of all of them
    this.config.maps[index] = map;
    this.config.maps = this.config.maps.filter(saved => saved === map || !PortForward.isSameEntry(saved, map));
  }

  // only changes the list, applySchedules() should follow this
  removePort(map) {
    this.config.maps = this.config.maps.filter(saved => !PortForward.isRemovedBy(saved, map));
  }

  async start() {
    log.info("PortForwarder:Starting PortForwarder ...")
    this._wanIPs = sysManager.myWanIps().v4;
    if (platform.isOverlayNetworkAvailable()) {
      const primaryInterface = sysManager.getDefaultWanInterface();
      if (primaryInterface) {
        const overlayInterface = sysManager.getInterface(primaryInterface.name + ":0");
        const overlayIP = overlayInterface && overlayInterface.ip_address;
        if (overlayIP && sysManager.inMySubnets4(overlayIP, primaryInterface.name)) {
          if (!this._wanIPs.includes(overlayIP))
            this._wanIPs.push(overlayIP);
        }
      }
    }
    if (f.isMain()) {
      this.ready = true;
      await lock.acquire(LOCK_SHARED, async () => {
        await this.updateExtIPChain(this._wanIPs);
        await this.loadConfig()
        await this.refreshConfig()
        await this.applySchedules()
        await this._syncDMZAllowRules(await Mode.isRouterModeOn());
      }).catch((err) => {
        log.error(`Failed to initialize PortForwarder`, err);
      });
      await this.applyRequestJob.exec();
      this._scheduleNextCheck();

      setInterval(() => {
        lock.acquire(LOCK_SHARED, async () => {
          await this.refreshConfig();
          await this.applySchedules();
        }).catch((err) => {
          log.error(`Failed to refresh config`, err);
        }).then(() => this._scheduleNextCheck());
      }, 60000); // refresh config once every minute
    }
    this._started = true;
  }

  async stop() {
    log.info("PortForwarder:Stopping PortForwarder ...")
    if (this.scheduleCheckTimer) {
      clearTimeout(this.scheduleCheckTimer);
      this.scheduleCheckTimer = null;
    }
    await this.saveConfig().catch(() => { })
  }

  // the shape each field of an entry must have before anything is built from it or looked up with it,
  // returns an error message that names the field, null otherwise. it changes nothing, so it serves
  // a request and an entry read from the saved list alike
  static validateFields(map) {
    if (!_.isPlainObject(map))
      return "port forward should be an object";
    // these are only compared or turned into a number, and neither is defined for every object
    for (const key of ["state", "applyToAll", "expireTs", "idleTs", "duration"]) {
      if (_.isObject(map[key]))
        return `${key} of port forward should not be an object`;
    }
    if (map.cronTime && !_.isString(map.cronTime))
      return "cronTime of port forward should be a string";
    if (map._type && map._type !== "port_forward" && map._type !== "dmz_host")
      return "_type of port forward should be port_forward or dmz_host";
    const type = map._type || "port_forward";
    if (map.protocol && map.protocol !== "tcp" && map.protocol !== "udp")
      return "protocol of port forward should be tcp or udp";
    for (const [key, separator] of [["dport", ":"], ["toPort", "-"]]) {
      const value = map[key];
      // 0 is held to the port rule like any other number, it does not mean that the port is left out
      if ((value || value === 0) && normalizePortRange(value, separator) === null)
        return `${key} of port forward should be a port from 1 to 65535, or a range written as first${separator}last`;
      if (!value && type === "port_forward")
        return `${key} of port forward is required`;
    }
    // the port match of a rule belongs to its protocol
    if (!map.protocol && (map.dport || type === "port_forward"))
      return "protocol of port forward is required";
    if (map.extIP && !(isPlainIP(map.extIP) && net.isIP(map.extIP) === 4))
      return "extIP of port forward should be an IPv4 address";
    if (map.toMac && !(_.isString(map.toMac) && hostTool.isMacAddress(map.toMac)))
      return "toMac of port forward should be a MAC address";
    if (map.toGuid && !(_.isString(map.toGuid) && isRuleIdValid(map.toGuid, true)))
      return "toGuid of port forward should be the guid of an identity";
    // next to toMac or toGuid, toIP is the box's own record of the target's address and is replaced
    // from there, so it is held to its shape only where it is used
    if (!map.toMac && !map.toGuid && !(isPlainIP(map.toIP) && net.isIP(map.toIP) === 4))
      return "toIP of port forward should be an IPv4 address when neither toMac nor toGuid is set";
    if (map.wanUUID && !(_.isString(map.wanUUID) && (map.wanUUID.startsWith(VPN_CLIENT_WAN_PREFIX)
      ? VPNClient.isProfileIdValid(map.wanUUID.substring(VPN_CLIENT_WAN_PREFIX.length))
      : VirtWanGroup.isUUIDValid(map.wanUUID))))
      return "wanUUID of port forward should be the uuid of a network, or VC: and the id of a VPN client profile";
    return null;
  }

  // whether a request removes entries. nothing is built from a removal, it is only compared with the saved entries
  static isRemoval(map) {
    return _.isPlainObject(map) && !_.isObject(map.state) && map.state == false;
  }

  // normalize the optional scheduling fields of a port forward entry in place,
  // returns an error message if they are invalid, null otherwise
  static validateSchedule(map) {
    if (!_.isObject(map))
      return null;
    for (const key of ["expireTs", "idleTs", "duration"]) {
      // the app clears a schedule by sending 0 as readily as by sending "" or null
      if (map[key] === undefined || map[key] === null || map[key] === "" || Number(map[key]) === 0) {
        delete map[key];
        continue;
      }
      const value = Number(map[key]);
      if (!Number.isFinite(value) || value <= 0)
        return `${key} of port forward should be a positive number`;
      map[key] = value;
    }
    if (map.cronTime === null || map.cronTime === "")
      delete map.cronTime;
    if (map.cronTime) {
      if (!_.isString(map.cronTime))
        return "cronTime of port forward should be a string";
      if (!map.duration)
        return "duration of port forward is required when cronTime is set";
      try {
        cronParser.parseExpression(map.cronTime, { tz: sysManager.getTimezone() });
      } catch (err) {
        return `invalid cronTime of port forward: ${map.cronTime}`;
      }
    } else {
      // duration alone is meaningless
      delete map.duration;
    }
    if (!map.expireTs || map.autoDeleteWhenExpires === undefined || map.autoDeleteWhenExpires === null || map.autoDeleteWhenExpires === "")
      // the flag only makes sense with expireTs, and leaving it out means true
      delete map.autoDeleteWhenExpires;
    else
      map.autoDeleteWhenExpires = ![false, 0, "0", "false"].includes(map.autoDeleteWhenExpires);
    return null;
  }

  // validate an incoming request, returns false if its schedule is invalid
  normalizeSchedule(map) {
    const err = PortForward.validateSchedule(map);
    if (err) {
      log.error("Failed to validate port forward schedule:", err);
      return false;
    }
    return true;
  }

  _hasSchedule(map) {
    return !PortForward.validateFields(map) && Boolean(map.expireTs || map.idleTs || (map.cronTime && map.duration));
  }

  // the most recent occurrence of cronTime at or before now. prev() in cron-parser is strictly
  // before currentDate, so look from 1ms later, otherwise an occurrence exactly at now, which is
  // when the schedule timer fires, is reported as the previous one and the window start is missed
  _cronWindowBegin(map, now) {
    const interval = cronParser.parseExpression(map.cronTime, { tz: sysManager.getTimezone(), currentDate: new Date(now * 1000 + 1) });
    return interval.prev().getTime() / 1000;
  }

  // the first occurrence of cronTime strictly after now
  _cronNextBegin(map, now) {
    const interval = cronParser.parseExpression(map.cronTime, { tz: sysManager.getTimezone(), currentDate: new Date(now * 1000) });
    return interval.next().getTime() / 1000;
  }

  // whether now is inside a window that starts at an occurrence of cronTime and lasts for duration
  _inCronWindow(map, now = Date.now() / 1000) {
    try {
      return now < this._cronWindowBegin(map, now) + Number(map.duration);
    } catch (err) {
      // keep the port closed if the schedule cannot be evaluated
      log.error(`Failed to parse cron expression ${map.cronTime}`, err.message);
      return false;
    }
  }

  _isScheduleSuppressed(map, now = Date.now() / 1000) {
    if (map.idleTs && now < Number(map.idleTs))
      return true;
    if (map.expireTs && now >= Number(map.expireTs))
      return true;
    if (map.cronTime && map.duration && !this._inCronWindow(map, now))
      return true;
    return false;
  }

  // the desired state of an entry: whether its iptables rule should be installed right now
  async _shouldBeApplied(map, now = Date.now() / 1000) {
    if (PortForward.validateFields(map) || !isPlainIP(map.toIP) || net.isIP(map.toIP) !== 4)
      return false;
    if (map.active === false || map.enabled === false)
      return false;
    if (this._isScheduleSuppressed(map, now))
      return false;
    if (!this._isLANInterfaceIP(map.toIP))
      return false;
    if (map._type === "dmz_host" && !(await Mode.isRouterModeOn()))
      return false;
    return true;
  }

  // make the installed rules exactly what the whole list needs. entries can need the same rule, so no path
  // adds or removes the rules of one entry on its own
  async syncRules() {
    const wantedRules = new Map();
    for (const map of this.config.maps) {
      if (!await this._shouldBeApplied(map)) {
        // a saved state of false comes back in an app's request and would be read as a removal
        delete map.state;
        continue;
      }
      try {
        for (const rule of await this.buildRules(map))
          wantedRules.set(`${rule.table} ${rule.essential()}`, rule);
        map.state = true;
        map.active = true;
        map.enabled = true;
      } catch (err) {
        log.error("Failed to build port forward rules", map, err);
      }
    }
    // delete before add: if iptables takes the new text for the rule it replaces, the add still comes last.
    // a rule whose command failed keeps its place in or out of the record, so the next sync tries it again
    for (const [id, rule] of this.installedRules) {
      if (!wantedRules.has(id) && await iptc.addRule(rule.clone().opr('-D')) !== false)
        this.installedRules.delete(id);
    }
    for (const [id, rule] of wantedRules) {
      if (!this.installedRules.has(id) && await iptc.addRule(rule) !== false)
        this.installedRules.set(id, rule);
    }
  }

  // evaluate the schedule of every entry, then install what the list needs and save it. every path ends here.
  // the desired state is recomputed from now rather than driven by a CronJob per entry the way
  // scheduler.js does for rules: a port forward entry has no stable id, so a job registry would
  // leak jobs that re-open a deleted port. recomputing also self-heals after a missed tick, a
  // clock jump, a reload or a timezone change
  async applySchedules() {
    if (!this.config || !_.isArray(this.config.maps))
      return;
    const now = Date.now() / 1000;
    const previously = this.lastScheduleEvalTs;
    this.lastScheduleEvalTs = now;
    const expiredMaps = new Set();
    // iterate a snapshot, an expired entry may be dropped from this.config.maps below
    for (const map of this.config.maps.slice()) {
      if (!this._hasSchedule(map))
        continue;

      if (map.expireTs && now >= Number(map.expireTs)) {
        // an expired entry is finished: idleTs must not resurrect it in this same pass
        delete map.expireTs;
        delete map.idleTs;
        map.enabled = false;
        if (map.autoDeleteWhenExpires !== false) {
          log.info("Port forward is expired, removing it", map);
          expiredMaps.add(map);
        } else {
          log.info("Port forward is expired, turning it off", map);
        }
      } else if (map.idleTs && now >= Number(map.idleTs)) {
        log.info("Port forward pause is over, turning it back on", map);
        delete map.idleTs;
        map.enabled = true;
      } else if (previously && map.cronTime && map.duration
          && this._isScheduleSuppressed(map, previously) !== this._isScheduleSuppressed(map, now)) {
        // logging only, syncRules() is what actually changes anything
        log.info(`Port forward scheduled window ${this._inCronWindow(map, now) ? "opened" : "closed"}`, map);
      }
    }
    if (expiredMaps.size)
      this.config.maps = this.config.maps.filter(map => !expiredMaps.has(map));
    await this.syncRules();
    await this.saveConfig();
  }

  // the nearest moment in the future at which any entry changes its scheduled state
  _getNextScheduleTs(now = Date.now() / 1000) {
    if (!this.config || !_.isArray(this.config.maps))
      return null;
    let next = null;
    const update = (ts) => {
      if (Number.isFinite(ts) && ts > now && (next === null || ts < next))
        next = ts;
    };
    for (const map of this.config.maps) {
      if (!this._hasSchedule(map))
        continue;
      update(Number(map.expireTs));
      update(Number(map.idleTs));
      if (map.cronTime && map.duration) {
        try {
          // end of the current window and beginning of the next one
          update(this._cronWindowBegin(map, now) + Number(map.duration));
          update(this._cronNextBegin(map, now));
        } catch (err) {
          log.error(`Failed to parse cron expression ${map.cronTime}`, err.message);
        }
      }
    }
    return next;
  }

  _scheduleNextCheck() {
    if (this.scheduleCheckTimer) {
      clearTimeout(this.scheduleCheckTimer);
      this.scheduleCheckTimer = null;
    }
    const next = this._getNextScheduleTs();
    if (next === null)
      return;
    const delay = Math.min(Math.max((next - Date.now() / 1000) * 1000 + SCHEDULE_SKEW, SCHEDULE_SKEW), MAX_SCHEDULE_DELAY);
    log.debug(`Next port forward schedule check in ${Math.floor(delay / 1000)} seconds`);
    this.scheduleCheckTimer = setTimeout(() => {
      lock.acquire(LOCK_SHARED, async () => {
        await this.applySchedules();
      }).catch((err) => {
        log.error("Failed to apply port forward schedules", err);
      }).then(() => this._scheduleNextCheck());
    }, delay);
  }

  async _syncDMZAllowRules(routerMode) {
    const PolicyManager2 = require('../../alarm/PolicyManager2.js');
    const Policy = require('../../alarm/Policy.js');
    const pm2 = new PolicyManager2();
    const rules = await pm2.getPurposeRelatedPolicies("dmz");
    log.info(`Syncing ${rules.length} DMZ allow rule(s), routerMode=${routerMode}`);
    for (const rule of rules) {
      const suspendedByThis = rule.dmzModeSuspended === "1";
      const currentlyDisabled = rule.disabled == "1";
      if (routerMode) {
        if (!suspendedByThis || !currentlyDisabled) continue;
        const newRule = new Policy(Object.assign({}, rule, { disabled: "0", dmzModeSuspended: "", updatedTime: Date.now() / 1000 }));
        const oldRule = new Policy(rule);
        try {
          await pm2.updatePolicyAsync(newRule);
        } catch (err) {
          // deleted meanwhile (e.g. from the app), keep syncing the rest
          if (err.message !== "Policy not exist") throw err;
          log.info(`DMZ allow rule ${rule.pid} no longer exists, skip`);
          continue;
        }
        pm2.tryPolicyEnforcement(newRule, "reenforce", oldRule);
      } else {
        if (currentlyDisabled) continue;
        const newRule = new Policy(Object.assign({}, rule, { disabled: "1", dmzModeSuspended: "1", updatedTime: Date.now() / 1000 }));
        const oldRule = new Policy(rule);
        try {
          await pm2.updatePolicyAsync(newRule);
        } catch (err) {
          if (err.message !== "Policy not exist") throw err;
          log.info(`DMZ allow rule ${rule.pid} no longer exists, skip`);
          continue;
        }
        pm2.tryPolicyEnforcement(newRule, "reenforce", oldRule);
      }
    }
  }

  _isLANInterfaceIP(ip) {
    const iface = sysManager.getInterfaceViaIP(ip);
    if (!iface || !iface.name)
      return false;
    if (iface.type === "lan")
      return true;
    if (platform.isOverlayNetworkAvailable()) {
      // on red/blue/navy, if overlay and primary network are in the same subnet, getInterfaceViaIP4 will return primary network, which is LAN
      if (sysManager.inMySubnets4(ip, `${iface.name}:0`))
        return true;
    }
    return false;
  }

  // the iptables rules of one entry
  async buildRules(rule) {
    let protocol = rule.protocol;
    // one spelling per port, so that two entries never need the same rule in two texts
    let dport = rule.dport && normalizePortRange(rule.dport);
    let toIP = rule.toIP;
    let toPort = rule.toPort && normalizePortRange(rule.toPort, '-');
    let extIP = rule.extIP || null;
    let wanUUID = rule.wanUUID || null;
    const applyToAll = rule.applyToAll || null;
    const type = rule._type || "port_forward";
    let chains = [];
    let dstSet = null;
    if (wanUUID) {
      if (wanUUID.startsWith(VPN_CLIENT_WAN_PREFIX)) {
        const profileId = wanUUID.substring(VPN_CLIENT_WAN_PREFIX.length);
        await VPNClient.ensureCreateEnforcementEnv(profileId);
        dstSet = VPNClient.getSelfIpsetName(profileId, 4);
        chains.push("FW_PRERT_VC_PORT_FORWARD");
      } else {
        await NetworkProfile.ensureCreateEnforcementEnv(wanUUID);
        dstSet = NetworkProfile.getSelfIpsetName(wanUUID, 4);
        chains.push("FW_PRERT_PORT_FORWARD");
      }
    }
    if (applyToAll)
      chains = ["FW_PRERT_VC_PORT_FORWARD", "FW_PRERT_PORT_FORWARD"];
    if (_.isEmpty(chains)) // only apply to wans by default
      chains = ["FW_PRERT_PORT_FORWARD"];
    if (type === "dmz_host")
      chains = ["FW_PREROUTING_DMZ_HOST"];

    const operation = type === "port_forward" ? "-I" : "-A";
    const baseRule = new Rule('nat')
    if (protocol) baseRule.pro(protocol);
    if (extIP) baseRule.dst(extIP);
    if (dstSet) baseRule.set(dstSet, 'dst');
    if (dport) baseRule.dport(dport);
    baseRule.opr(operation);

    const hairpinRule = new Rule('nat')
    if (protocol) hairpinRule.pro(protocol);
    hairpinRule.jmp('FW_POSTROUTING_HAIRPIN').opr(operation);
    switch (type) {
      case "port_forward": {
        baseRule.dnat(`${toIP}:${toPort}`)
        hairpinRule.chn('FW_POSTROUTING_PORT_FORWARD').dst(toIP);
        hairpinRule.dport(toPort.toString().replace(/-/, ':'));
        break;
      }
      case "dmz_host": {
        baseRule.dnat(toIP);
        hairpinRule.chn('FW_POSTROUTING_DMZ_HOST').dst(toIP);
        if (dport) hairpinRule.dport(dport);
        break;
      }
      default:
        log.error("Unrecognized port forward type", type);
        return [];
    }
    return chains.map(chain => baseRule.clone().chn(chain)).concat(hairpinRule);
  }
}

module.exports = PortForward;
