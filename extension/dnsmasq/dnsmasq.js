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

let instance = null;
const log = require("../../net2/logger.js")(__filename);

const crypto = require('crypto');
const _ = require('lodash');
const pathModule = require('path');
const util = require('util');
const net = require('net');
const f = require('../../net2/Firewalla.js');
const userID = f.getUserID();
const { execFile } = require('child-process-promise');
const Promise = require('bluebird');
const redis = require('../../util/redis_manager.js').getRedisClient();
const fs = Promise.promisifyAll(require("fs"));
const fsp = require("fs").promises
const validator = require('validator');
const Mode = require('../../net2/Mode.js');
const rclient = require('../../util/redis_manager.js').getRedisClient();
const PlatformLoader = require('../../platform/PlatformLoader.js')
const platform = PlatformLoader.getPlatform()
const DNSTool = require('../../net2/DNSTool.js')
const dnsTool = new DNSTool()
const Message = require('../../net2/Message.js');

const { Rule, getDNSRedirectChain } = require('../../net2/Iptables.js');
const iptc = require('../../control/IptablesControl.js');
const ipset = require('../../net2/Ipset.js');

const FILTER_DIR = f.getUserConfigFolder() + "/dnsmasq";
const LOCAL_FILTER_DIR = f.getUserConfigFolder() + "/dnsmasq_local";
const LEGACY_FILTER_DIR = f.getUserConfigFolder() + "/dns";
const systemLevelMac = "FF:FF:FF:FF:FF:FF";

const UPSTREAM_SERVER_FILE = FILTER_DIR + "/upstream_server.conf";
const { isHashDomain } = require('../../util/util.js');
const dnsHealth = require('../../util/DNSUpstreamHealthCheck.js');

const FILTER_FILE = {
  adblock: FILTER_DIR + "/adblock_filter.conf",
  adblockTmp: FILTER_DIR + "/adblock_filter.conf.tmp",

  family: FILTER_DIR + "/family_filter.conf",
  familyTmp: FILTER_DIR + "/family_filter.conf.tmp",

  policy: FILTER_DIR + "/policy_filter.conf"
}

const policyFilterFile = FILTER_DIR + "/policy_filter.conf";

const sclient = require('../../util/redis_manager.js').getSubscriptionClient();
const sem = require('../../sensor/SensorEventManager.js').getInstance();

const sysManager = require('../../net2/SysManager');

const Config = require('../../net2/config.js');
let fConfig = Config.getConfig();

const bone = require("../../lib/Bone.js");

const startScriptFile = __dirname + "/dnsmasq.sh";

const configFile = __dirname + "/dnsmasq.conf";
const { formulateHostname, isDomainValid, fileRemove } = require('../../util/util.js');

const resolvFile = f.getRuntimeInfoFolder() + "/dnsmasq.resolv.conf";

const interfaceDhcpRange = {};

let defaultNameServers = {};
let interfaceNameServers = {};
let upstreamDNS = null;

const FILTER_EXPIRE_TIME = 86400 * 1000;

const BLACK_HOLE_IP = "" // return NXDOMAIN for blocked domains
const BLUE_HOLE_IP = "198.51.100.100"

const DEFAULT_DNS_SERVER = (fConfig.dns && fConfig.dns.defaultDNSServer) || "8.8.8.8";
const FALLBACK_DNS_SERVERS = (fConfig.dns && fConfig.dns.fallbackDNSServers) || ["8.8.8.8", "1.1.1.1"];
const FALLBACK_DNS6_SERVERS = (fConfig.dns && fConfig.dns.fallbackDNS6Servers) || ["2001:4860:4860::8888"];
const VERIFICATION_DOMAINS = (fConfig.dns && fConfig.dns.verificationDomains) || ["firewalla.encipher.io"];
const VERIFICATION_WHILELIST_PATH = FILTER_DIR + "/verification_whitelist.conf";

function useDnsmasqReloadForRestart() {
  return _.get(Config.getConfig(), "dns.useDnsmasqReloadForRestart", false);
}

const SERVICE_NAME = platform.getDNSServiceName();
const DHCP_SERVICE_NAME = platform.getDHCPServiceName();
const ROUTER_DHCP_PATH = f.getUserHome() + fConfig.firerouter.hiddenFolder + '/config/dhcp'
const DHCP_CONFIG_PATH = ROUTER_DHCP_PATH + '/conf'
const HOSTFILE_PATH = platform.isFireRouterManaged() ?
  ROUTER_DHCP_PATH + '/hosts2/' :
  f.getRuntimeInfoFolder() + "/dnsmasq-hosts-dir/";
const MASQ_PORT = platform.isFireRouterManaged() ? 53 : 8853;
const HOSTS_DIR = f.getRuntimeInfoFolder() + "/hosts";
const {Address4, Address6} = require('ip-address');

const flowUtil = require('../../net2/FlowUtil.js');
const Constants = require('../../net2/Constants.js');
const VirtWanGroup = require("../../net2/VirtWanGroup.js");
const VPNClient = require("../vpnclient/VPNClient.js");

const globalBlockKey = "redis_zset_match:global_block";
const globalBlockHighKey = "redis_zset_match:global_block_high";
const globalAllowKey = "redis_zset_match:global_allow";
const globalAllowHighKey = "redis_zset_match:global_allow_high";

const AsyncLock = require('../../vendor_lib/async-lock');
const scheduler = require('../../util/scheduler.js');
const lock = new AsyncLock();
const LOCK_OPS = "LOCK_DNSMASQ_OPS";
const LOCK_LEASE_FILE = "LOCK_DNSMASQ_LEASE";

const extractPid = /[^\/]*policy_([0-9]+)[^\/]*.conf$/


module.exports = class DNSMASQ {
  constructor() {
    if (instance == null) {
      instance = this;

      this.mode = null;
      this.minReloadTime = new Date() / 1000;
      this.deleteInProgress = false;
      this.updatingLocalDomain = false;
      this.throttleTimer = {};
      this.networkFailCountMap = {};
      this.reservedIPHost = {}
      this.lastHostsFileHash = {}
      // FireMain owns the hosts files; seed their hashes as soon as it starts. writeHostsFile() still
      // awaits the same promise, so a write that comes first waits for the seeding instead of racing it
      if (f.isMain())
        this.loadHostsFileHashes()
      this.writeHostsFileTask = {}
      // start() runs through this job with no args, so it keeps at most one run pending behind the one
      // in progress: a slow start on a busy box no longer queues one more start per reload event
      this.startNeedsIptablesUpdate = false
      this.startJob = new scheduler.UpdateJob(this._startJob.bind(this), 5000)
      // only a start from a network info reload can be skipped, every other caller requests a force
      this.startGate = new scheduler.ChangeGate("dnsmasq", () => this.startInputs(), () => sysManager.isInputGateOn())
      // dnsmasq reads its lease file only at startup, so a lease record deleted from the file takes
      // effect at the next DHCP restart. Starts true, so the first DHCP check after every FireMain start
      // restarts DHCP whatever the hashes say: dnsmasq then reloads everything from disk, and nothing a
      // previous FireMain left half-applied depends on state that only lived in its memory
      this.leaseCleanupPending = true

      this.hashTypes = {
        adblock: 'ads',
        family: 'family'
      };

      this.state = {
        adblock: undefined,
        family: undefined
      };

      this.nextState = {
        adblock: undefined,
        family: undefined
      };

      this.reloadCount = {
        adblock: 0,
        family: 0
      };

      this.nextReloadFilter = {
        adblock: [],
        family: []
      }

      this.counter = {
        reloadDnsmasq: 0,
        reloadConfig: 0,
        writeHostsFile: {},
        restart: 0,
        restartDHCP: 0,
        reloadDHCP: 0
      }
      this.dnsTag = {
        adblock: "$adblock"
      }
      sem.once('IPTABLES_READY', () => {
        if (f.isMain()) {
          setInterval(() => {
            this.dnsStatusCheck()
          }, 1000 * 60 * 1) // check status every minute

          process.on('exit', () => {
            this.stop();
          });

          sem.on(Message.MSG_SYS_NETWORK_INFO_RELOADED, async () => {
            this.startGate.touch();
            const started = await this.isDNSServiceActive();
            if (started) {
              log.info("sys:network:info is reloaded, schedule refreshing dnsmasq and DNS redirect rules ...");
              this.startOnNetworkReload();
            }
          })

          sclient.on("message", (channel, message) => {
            switch (channel) {
              case "System:VPNSubnetChanged":
                (async () => {
                  const newVpnSubnet = message;
                  if (newVpnSubnet)
                    await this.updateVpnIptablesRules(newVpnSubnet, true);
                })();
                break;
              case Message.MSG_WG_SUBNET_CHANGED: {
                const newSubnet = message;
                if (newSubnet)
                  this.updateWGIptablesRules(newSubnet, true);
                break;
              }
              default:
              //log.warn("Unknown message channel: ", channel, message);
            }
          });

          sclient.subscribe("System:VPNSubnetChanged");
          sclient.subscribe(Message.MSG_WG_SUBNET_CHANGED);
        }
      })
    }

    return instance;
  }

  getConfigDirectory() {
    return FILTER_DIR;
  }

  scheduleStart() {
    // raw restart dnsmasq to refresh all confs and iptables
    this.start(false).catch((err) => {
      log.error("Failed to start dnsmasq", err.message);
    });
  }

  // like scheduleStart(), but skipped when nothing the start is built on has changed
  startOnNetworkReload() {
    this._queueStart(false).catch((err) => {
      log.error("Failed to start dnsmasq", err.message);
    });
  }

  async startInputs() {
    const macs = sysManager.getLogicInterfaces().concat(Object.values(sysManager.nicinfo || {}))
      .map(i => i && i.mac_address && i.mac_address.toUpperCase()).filter(Boolean);
    const defaultWan = sysManager.getDefaultWanInterface();
    return {
      mode: this.mode,
      // ip4_subnets: writeHostsFile() keeps a reservation only if it is inside one of them
      monitored: await sysManager.interfaceInputs(sysManager.getMonitoringInterfaces(), ['name', 'uuid', 'ip_address', 'ip4_subnets', 'ip6_addresses', 'resolver', 'mac_address']),
      macs: _.uniq(macs).sort(),
      defaultWan: { name: defaultWan && defaultWan.name, dns: sysManager.myDefaultDns(), dns6: sysManager.myDefaultDns6() },
      nameServers: this.getAllDefaultNameServers(),
      interfaceNameServers: _.cloneDeep(interfaceNameServers)
    };
  }

  async install() {
    try {
      await execFile("bash", ["./install.sh"], { cwd: __dirname });
      log.info("DNSMASQ:INSTALL:Success", "Dnsmasq is installed successfully");
    } catch (err) {
      log.error("DNSMASQ:INSTALL:Error", "Failed to execute script install.sh", err);
      throw err;
    }
  }

  async uninstall() {
    // TODO
  }

  _scheduleWriteHostsFile(host) {
    const hID = host.getGUID()
    log.verbose('Schedule write hosts file', hID)
    if (this.writeHostsFileTask[hID])
      clearTimeout(this.writeHostsFileTask[hID]);
    this.writeHostsFileTask[hID] = setTimeout(async () => {
      await this.writeHostsFile(host).catch(err => {
        log.error("Failed to write hosts file", err.message);
      });
    }, 5000);
  }

  _parsePid(content) {
    const value = Number(String(content || "").trim());
    return Number.isSafeInteger(value) && value > 0 ? value : null;
  }

  async _readPidFile(pidFile) {
    return await fsp.readFile(pidFile, "utf8").then((content) => {
      return this._parsePid(content);
    }).catch(() => null);
  }

  async getFireRouterDNSServicePids() {
    const hiddenFolder = _.get(Config.getConfig(), "firerouter.hiddenFolder", "/.router");
    const pidDir = `${f.getUserHome()}${hiddenFolder}/run/dnsmasq`;
    const pidFiles = await fsp.readdir(pidDir).then((entries) => {
      return entries.filter(entry => entry.startsWith("dnsmasq.") && entry.endsWith(".pid"));
    }).catch(() => []);
    if (!pidFiles.length)
      return [];

    const pids = await Promise.all(pidFiles.map(pidFile => this._readPidFile(`${pidDir}/${pidFile}`)));
    const uniquePids = _.uniq(pids.filter(pid => pid));
    // Guard against stale pid files: SIGRTMIN's default action terminates a process,
    // so verify each PID still belongs to a dnsmasq process before signaling.
    const checked = await Promise.all(uniquePids.map(async (pid) => {
      const cmdline = await fsp.readFile(`/proc/${pid}/cmdline`, "utf8").catch(() => null);
      return (cmdline && cmdline.includes("dnsmasq")) ? pid : null;
    }));
    return checked.filter(pid => pid);
  }

  async reloadFireRouterDNSService() {
    const pids = await this.getFireRouterDNSServicePids();
    if (!pids.length) {
      log.warn(`Failed to reload ${SERVICE_NAME} config, no dnsmasq pid found`);
      return false;
    }

    let reloaded = true;
    for (const pid of pids) {
      const ok = await execFile("sudo", ["kill", "-RTMIN", String(pid)]).then(() => true).catch((err) => {
        // ESRCH means the process already exited — not a failure, the service will restart a fresh instance
        if (err.code === 1 && err.stderr && err.stderr.includes("No such process"))
          return true;
        log.error(`Failed to reload ${SERVICE_NAME} config on pid ${pid}`, err.message);
        return false;
      });
      reloaded = reloaded && ok;
    }

    return reloaded;
  }

  async restartDNSService() {
    await execFile("sudo", ["systemctl", "stop", SERVICE_NAME]).catch((err) => { });
    this.counter.restart++;
    log.info(`Restarting ${SERVICE_NAME}`, this.counter.restart);
    await execFile("sudo", ["systemctl", "restart", SERVICE_NAME]).then(() => {
      log.verbose(`${SERVICE_NAME} has been restarted`, this.counter.restart);
    }).catch((err) => {
      log.error(`Failed to restart ${SERVICE_NAME} service`, err.message);
    });
  }

  scheduleRestartDNSService(ignoreFileCheck = false, forceServiceRestart = false) {
    if (this.reloadDNSTask && forceServiceRestart) {
      clearTimeout(this.reloadDNSTask);
      delete this.reloadDNSTask;
    }
    if (this.restartDNSTask)
      clearTimeout(this.restartDNSTask);
    this.restartDNSIgnoreFileCheck = this.restartDNSIgnoreFileCheck || ignoreFileCheck
    this.forceServiceRestart = this.forceServiceRestart || forceServiceRestart;
    this.restartDNSTask = setTimeout(async () => {
      // checkConfsChange will update md5sum in redis, call it before checking ignoreFileCheck to keep md5sum consistent with config files
      const confChanged = await this.checkConfsChange();
      if (!this.restartDNSIgnoreFileCheck && !confChanged) {
        delete this.restartDNSIgnoreFileCheck;
        delete this.forceServiceRestart;
        delete this.restartDNSTask;
        return;
      }
      delete this.restartDNSIgnoreFileCheck

      if (!this.forceServiceRestart && platform.isFireRouterManaged() && useDnsmasqReloadForRestart()) {
        const reloaded = await this.reloadFireRouterDNSService();
        if (reloaded) {
          this.counter.reloadConfig++;
          log.verbose(`${SERVICE_NAME} config has been reloaded`, this.counter.reloadConfig);
        } else {
          log.warn(`${SERVICE_NAME} config reload failed, falling back to service restart`);
          await this.restartDNSService();
        }
      } else {
        await this.restartDNSService();
      }

      delete this.forceServiceRestart;
      delete this.restartDNSTask
    }, 5000);
  }

  scheduleReloadDNSService() {
    if (this.restartDNSTask && this.forceServiceRestart)
      return
    if (this.reloadDNSTask)
      clearTimeout(this.reloadDNSTask);
    this.reloadDNSTask = setTimeout(async () => {
      const confChanged = await this.checkConfsChange("dnsmasq:hosts", [`${HOSTS_DIR}/*`]);
      if (!confChanged) {
        delete this.reloadDNSTask;
        return;
      }
      this.counter.reloadDnsmasq++;
      log.info(`Reloading ${SERVICE_NAME}`, this.counter.reloadDnsmasq);
      await execFile("sudo", ["systemctl", "reload", SERVICE_NAME]).then(() => {
        log.verbose(`${SERVICE_NAME} has been reloaded`, this.counter.reloadDnsmasq);
      }).catch((err) => {
        log.error(`Failed to reload ${SERVICE_NAME} service`, err.message);
      });
      delete this.reloadDNSTask
    }, 5000);
  }

  scheduleRestartDHCPService(ignoreFileCheck = false) {
    if (this.reloadDHCPTask) {
      clearTimeout(this.reloadDHCPTask);
      delete this.reloadDHCPTask;
    }
    if (this.restartDHCPTask)
      clearTimeout(this.restartDHCPTask);
    this.restartDHCPIgnoreFileCheck = this.restartDHCPIgnoreFileCheck || ignoreFileCheck
    this.restartDHCPTask = setTimeout(async () => {
      // checkConfsChange will update md5sum in redis, call it before checking ignoreFileCheck to keep md5sum consistent with config files
      // dnsmasq:dhcp covers only what a restart alone applies; the reservations are under dnsmasq:dhcphosts,
      // because SIGHUP reloads them but not the conf dir or the lease file
      const confChanged = await this.checkConfsChange('dnsmasq:dhcp', [startScriptFile, configFile, DHCP_CONFIG_PATH]);
      if (!this.restartDHCPIgnoreFileCheck && !confChanged && !this.leaseCleanupPending) {
        delete this.restartDHCPIgnoreFileCheck;
        delete this.restartDHCPTask;
        // a reload applies any reservation change
        this.scheduleReloadDHCPService();
        return;
      }
      // the restart loads the reservations too, so record them as applied
      await this.checkConfsChange('dnsmasq:dhcphosts', [HOSTFILE_PATH]);
      delete this.restartDHCPIgnoreFileCheck
      this.leaseCleanupPending = false
      await execFile("sudo", ["systemctl", "stop", DHCP_SERVICE_NAME]).catch((err) => { });
      this.counter.restartDHCP++;
      log.info(`Restarting ${DHCP_SERVICE_NAME}`, this.counter.restartDHCP);
      await execFile("sudo", ["systemctl", "restart", DHCP_SERVICE_NAME]).then(() => {
        log.verbose(`${DHCP_SERVICE_NAME} has been restarted`, this.counter.restartDHCP);
      }).catch((err) => {
        log.error(`Failed to restart ${DHCP_SERVICE_NAME} service`, err.message);
      });
      delete this.restartDHCPTask
    }, 5000);
  }

  scheduleReloadDHCPService() {
    if (this.restartDHCPTask)
      return
    if (this.reloadDHCPTask)
      clearTimeout(this.reloadDHCPTask);
    this.reloadDHCPTask = setTimeout(async () => {
      const confChanged = await this.checkConfsChange('dnsmasq:dhcphosts', [HOSTFILE_PATH]);
      if (!confChanged) {
        delete this.reloadDHCPTask;
        return;
      }
      this.counter.reloadDHCP++;
      log.info(`Reloading ${DHCP_SERVICE_NAME}`, this.counter.reloadDHCP);
      await execFile("sudo", ["systemctl", "reload", DHCP_SERVICE_NAME]).then(() => {
        log.verbose(`${DHCP_SERVICE_NAME} has been reloaded`, this.counter.reloadDHCP);
      }).catch((err) => {
        log.error(`Failed to reload ${DHCP_SERVICE_NAME} service`, err.message);
      });
      delete this.reloadDHCPTask
    }, 5000);
  }

  // in format 127.0.0.1#5353
  async setUpstreamDNS(dns) {
    if (dns === upstreamDNS) {
      log.info("upstream dns is not changed, ignored. (" + dns + ")");
      return;
    }

    log.info("upstream dns is set to", dns);
    upstreamDNS = dns;

    if (upstreamDNS) {
      log.info("upstream server", upstreamDNS, "is specified");
      // put upstream server config file to config directory
      const dnsmasqEntry = `server=${upstreamDNS}`;
      await this.writeConfig(UPSTREAM_SERVER_FILE, dnsmasqEntry).catch((err) => {
        log.error(`Failed to write upstream server file`, dnsmasqEntry, err.message);
      });
    } else {
      log.info("unset upstream server");
      // remove upstream server config file from config directory anyway
      await fileRemove(UPSTREAM_SERVER_FILE).catch((err) => { });
    }
    this.scheduleRestartDNSService();
  }

  async updateResolvConf() {
    let nameservers = this.getAllDefaultNameServers() || [];
    let secondaryIntfNameServers = interfaceNameServers.secondary || [];
    let alternativeIntfNameServers = interfaceNameServers.alternative || [];

    let effectiveNameServers = nameservers;
    // different interface specific nameservers take effect in different mode
    if (this.mode === Mode.MODE_DHCP) {
      effectiveNameServers = effectiveNameServers.concat(secondaryIntfNameServers); // specified interface dns servers are listed after default name servers, e.g., OpenDNS, upstream DNS
    } else {
      // for simple or dhcp spoof mode
      effectiveNameServers = effectiveNameServers.concat(alternativeIntfNameServers);
    }

    // add local dns as a fallback in dnsmasq's resolv.conf
    sysManager.myDefaultDns().forEach((dns) => {
      if (effectiveNameServers && !effectiveNameServers.includes(dns))
        effectiveNameServers.push(dns);
    })

    // add fallback dns servers in case every previous dns server is broken
    if (FALLBACK_DNS_SERVERS) {
      FALLBACK_DNS_SERVERS.forEach((dns) => {
        if (effectiveNameServers && !effectiveNameServers.includes(dns))
          effectiveNameServers.push(dns);
      })
    }

    if (!effectiveNameServers || effectiveNameServers.length === 0) {
      effectiveNameServers = [DEFAULT_DNS_SERVER];  // use google dns by default, should not reach this code
    }

    let effectiveEntries = effectiveNameServers.map(ip => "nameserver " + ip);

    try {
      await this.writeConfig(resolvFile, effectiveEntries);
    } catch (err) {
      log.error("Error when updating resolv.conf:", resolvFile, "error msg:", err.message);
      throw err;
    }

    this.scheduleRestartDNSService();
  }

  async updateFilter(type, force) {
    let result = await this._updateTmpFilter(type, force);
    if (!result) {
      return;
    }

    // needs update
    const filter = FILTER_FILE[type];
    const filterTmp = FILTER_FILE[type + 'Tmp'];

    log.info(`${type} filter file is `, filter);
    log.info(`${type} tmp filter file is `, filterTmp);
    try {
      await fs.accessAsync(filterTmp, fs.constants.F_OK);
      await fs.renameAsync(filterTmp, filter);
    } catch (err) {
      log.error('Error when updating filter', err);
    }
  }
  _getRuleGroupConfigPath(pid, uuid) {
    return `${FILTER_DIR}/rg_${uuid}_policy_${pid}.conf`;
  }

  _getRuleGroupPolicyTag(uuid) {
    return `rg_${uuid}`;
  }

  _policyDirectiveLine(directive, domain, options, tag) {
    // a device's own upstream goes high to beat doh, unbound and family protect
    const high = options.seq === Constants.RULE_SEQ_HI || options.deviceUpstream;
    const line = (d, value) => `${directive}${high ? "-high" : ""}=/${d}/${value}$${tag}`;
    // an empty domain is dnsmasq's no-dots server, which skips block/allow arbitration for single-label names; "#" matches all names
    const filterDomain = domain === "" ? "#" : domain;
    switch (options.action) {
      case "block":
        return line(filterDomain, BLACK_HOLE_IP);
      case "allow":
        return line(filterDomain, "#");
      case "resolve":
      case "address":
        // reuse "resolver" field to indicate either upstream server for resolve rule or literal address for address rule
        return line(options.deviceUpstream ? filterDomain : domain, options.resolver);
      default:
        return null;
    }
  }

  async cleanUpFilter(type) {
    const file = FILTER_FILE[type];
    log.info("Clean up filter file:", file);
    await fileRemove(file).catch((err) => {
      log.error(`Failed to remove filter file: '${file}'`, err);
    });
  }

  // purpose: a switched purpose, whose rules keep the file in its own directory
  async addIpsetUpdateEntry(domains, ipsets, pid, purpose) {
    await lock.acquire(LOCK_OPS, async () => {
      domains = _.uniq(domains.map(d => d === "" ? "" : formulateHostname(d)).filter(d => d === "" || Boolean(d)).filter(d => d === "" || isDomainValid(d)));
      const entries = [];
      for (const domain of domains) {
        entries.push(`ipset=/${domain}/${ipsets.join(',')}`);
      }
      const filePath = `${purpose ? await this._ensurePurposeFilterDir(purpose) : FILTER_DIR}/policy_${pid}_ipset.conf`;
      await this.writeConfig(filePath, entries);
    }).catch((err) => {
      log.error("Failed to add ipset update entry into config", err);
    });
  }

  async removeIpsetUpdateEntry(pid, purpose) {
    await lock.acquire(LOCK_OPS, async() => {
      const filePath = `${purpose ? this.getPurposeFilterDir(purpose) : FILTER_DIR}/policy_${pid}_ipset.conf`;
      await fileRemove(filePath);
    }).catch((err) => {
      log.error("Failed to remove ipset update entry from config", err);
    });
  }

  async addPolicyFilterEntry(domains, options) {
    return await lock.acquire(LOCK_OPS, async () => {
      log.debug("addPolicyFilterEntry", domains, options)
      options = options || {}
      if (options.action === "route") {
        if (!options.wanUUID)
          return;
        if (options.wanUUID.startsWith(Constants.ACL_VIRT_WAN_GROUP_PREFIX)) {
          const dnsMarkTag = VirtWanGroup.getDnsMarkTag(options.wanUUID.substring(Constants.ACL_VIRT_WAN_GROUP_PREFIX.length));
          const routeConfPath = `${VirtWanGroup.getPBRDNSRouteConfDir(options.wanUUID.substring(Constants.ACL_VIRT_WAN_GROUP_PREFIX.length), options.routeType || "hard")}/policy_${options.pid}.conf`;
          await this.writeConfig(routeConfPath, `tag-tag=$policy_${options.pid}$${dnsMarkTag}$!${Constants.DNS_DEFAULT_WAN_TAG}`).catch((err) => {});
        } else {
          if (options.wanUUID.startsWith(Constants.ACL_VPN_CLIENT_WAN_PREFIX)) {
            const dnsMarkTag = VPNClient.getDnsMarkTag(options.wanUUID.substring(Constants.ACL_VPN_CLIENT_WAN_PREFIX.length));
            const routeConfPath = `${VPNClient.getPBRDNSRouteConfDir(options.wanUUID.substring(Constants.ACL_VPN_CLIENT_WAN_PREFIX.length), options.routeType || "hard")}/policy_${options.pid}.conf`;
            await this.writeConfig(routeConfPath, `tag-tag=$policy_${options.pid}$${dnsMarkTag}$!${Constants.DNS_DEFAULT_WAN_TAG}`).catch((err) => {});
          } else {
            const NetworkProfile = require('../../net2/NetworkProfile.js');
            const dnsMarkTag = NetworkProfile.getDnsMarkTag(options.wanUUID);
            const routeConfPath = `${NetworkProfile.getDNSRouteConfDir(options.wanUUID, options.routeType || "hard")}/policy_${options.pid}.conf`;
            const NetworkProfileManager = require('../../net2/NetworkProfileManager.js');
            const profile = NetworkProfileManager.getNetworkProfile(options.wanUUID);
            await this.writeConfig(routeConfPath, `tag-tag=$policy_${options.pid}$${dnsMarkTag}$${profile && profile.isVPNInterface() ? `!${Constants.DNS_DEFAULT_WAN_TAG}` : Constants.DNS_DEFAULT_WAN_TAG}`).catch((err) => {});
          }
        }
      }
      // empty string matches all domains, usually being used by internet block/allow rule
      if (options.matchType === "re") {
        // do nothing
      } else {
        domains = domains.map(d => d === "" ? "" : formulateHostname(d)).filter(d => d === "" || Boolean(d)).filter(d => d === "" || isDomainValid(d)).filter((v, i, a) => a.indexOf(v) === i);
      }
      let directive;
      switch (options.action) {
        case "block":
          directive = (options.matchType === "re" ? "re-match" : "address");
          break;
        case "allow":
          directive = (options.matchType === "re" ? "re-match" : "server");
          break;
        case "resolve":
          directive = (options.matchType === "re" ? "re-match" : "server");
          break;
        case "address": {
          // re-match does not support literal address
          // Enabled unless the rule explicitly opts out: address-ip-only
          // answers query types other than A/AAAA with NODATA rather than
          // forwarding them upstream, which would leak an internal domain.
          directive = options.ipOnly !== false ? "address-ip-only" : "address";
          break;
        }
      }
      for (const domain of domains) {
        if (!_.isEmpty(options.scope) || !_.isEmpty(options.intfs) || !_.isEmpty(options.tags) || !_.isEmpty(options.guids) || !_.isEmpty(options.parentRgId)) {
          // device rules of a switched purpose go to its own directory
          const deviceDir = options.purpose ? await this._ensurePurposeFilterDir(options.purpose) : FILTER_DIR;
          const commonEntries = [];
          const directiveLine = this._policyDirectiveLine(directive, domain, options, `policy_${options.pid}`);
          if (directiveLine)
            commonEntries.push(directiveLine);
          if (!_.isEmpty(options.scope)) {
            // use single config file for all devices configuration
            const entries = [];
            for (const mac of options.scope) {
              if (options.action === "route") {
                if (_.isEmpty(domain))
                  entries.push(`mac-address-tag=%${mac}$policy_${options.pid}&${options.pid}`);
                else
                  entries.push(`mac-address-tag=/${domain}/%${mac}$policy_${options.pid}&${options.pid}`);
              } else if (options.action === "bypass") {
                entries.push(`mac-address-tag=%${mac}$!policy_${options.aPid}&${options.pid}`);
              } else {
                entries.push(`mac-address-tag=%${mac}$policy_${options.pid}&${options.pid}`);

              }
            }
            Array.prototype.push.apply(entries, commonEntries);
            const filePath = `${deviceDir}/policy_${options.pid}.conf`;
            await this.writeConfig(filePath, entries, options.append);
          }

          if (!_.isEmpty(options.intfs)) {
            const NetworkProfile = require('../../net2/NetworkProfile.js');
            // use separate config file for each network configuration
            for (const intf of options.intfs) {
              const entries = [];
              if (options.action === "route") {
                if (_.isEmpty(domain))
                  entries.push(`mac-address-tag=%00:00:00:00:00:00$policy_${options.pid}&${options.pid}`);
                else
                  entries.push(`mac-address-tag=/${domain}/%00:00:00:00:00:00$policy_${options.pid}&${options.pid}`);
              } else if (options.action === "bypass") {
                entries.push(`mac-address-tag=%00:00:00:00:00:00$!policy_${options.aPid}&${options.pid}`);
              } else {
                entries.push(`mac-address-tag=%00:00:00:00:00:00$policy_${options.pid}&${options.pid}`);
              }
              Array.prototype.push.apply(entries, commonEntries);
              const filePath = `${NetworkProfile.getDnsmasqConfigDirectory(intf)}/policy_${options.pid}.conf`;
              await this.writeConfig(filePath, entries, options.append);
            }
          }

          if (!_.isEmpty(options.tags)) {
            // use separate config file for each tag configuration
            for (const tag of options.tags) {
              const entries = [];
              if (options.action === "route") {
                if (_.isEmpty(domain))
                  entries.push(`group-tag=@${tag}$policy_${options.pid}`);
                else
                  entries.push(`group-tag=/${domain}/@${tag}$policy_${options.pid}`);
              } else if (options.action === "bypass") {
                entries.push(`group-tag=@${tag}$!policy_${options.aPid}&${options.pid}`);
              } else {
                entries.push(`group-tag=@${tag}$policy_${options.pid}&${options.pid}`);
              }
              Array.prototype.push.apply(entries, commonEntries);
              const filePath = `${FILTER_DIR}/tag_${tag}_policy_${options.pid}.conf`;
              await this.writeConfig(filePath, entries, options && options.append);
            }
          }

          if (!_.isEmpty(options.guids)) {
            const IdentityManager = require('../../net2/IdentityManager.js');
            for (const guid of options.guids) {
              const identityClass = IdentityManager.getIdentityClassByGUID(guid);
              if (identityClass) {
                const { ns, uid } = IdentityManager.getNSAndUID(guid);
                const filePath = `${deviceDir}/${identityClass.getDnsmasqConfigFilenamePrefix(uid)}_${options.pid}.conf`;
                const entries = [];
                if (options.action === "route") {
                  if (_.isEmpty(domain))
                    entries.push(`group-tag=@${identityClass.getEnforcementDnsmasqGroupId(uid)}$policy_${options.pid}&${options.pid}`);
                  else
                    entries.push(`group-tag=/${domain}/@${identityClass.getEnforcementDnsmasqGroupId(uid)}$policy_${options.pid}&${options.pid}`);
                } else if (options.action === "bypass") {
                  entries.push(`group-tag=@${identityClass.getEnforcementDnsmasqGroupId(uid)}$!policy_${options.aPid}&${options.pid}`);
                } else {
                  entries.push(`group-tag=@${identityClass.getEnforcementDnsmasqGroupId(uid)}$policy_${options.pid}&${options.pid}`);
                }
                Array.prototype.push.apply(entries, commonEntries);
                await this.writeConfig(filePath, entries, options.append);
              }
            }
          }

          if (!_.isEmpty(options.parentRgId)) {
            const uuid = options.parentRgId;
            const entries = [];
            // TODO: support "route" for rules in rule group in dnsmasq
            const directiveLine = this._policyDirectiveLine(directive, domain, options, this._getRuleGroupPolicyTag(uuid));
            if (directiveLine)
              entries.push(directiveLine);
            const filePath = this._getRuleGroupConfigPath(options.pid, uuid);
            await this.writeConfig(filePath, entries,  options.append);
          }
        } else {
          // global effective policy
          if (options.scheduling || !domain.includes(".") || options.resolver || options.matchType === "re" || options.action === "route") { // do not add no-dot domain to redis set, domains in redis set needs to have at least one dot to be matched against
            const entries = [];
            if (options.action === "route") {
              if (_.isEmpty(domain))
                entries.push(`mac-address-tag=%FF:FF:FF:FF:FF:FF$policy_${options.pid}&${options.pid}`);
              else
                entries.push(`mac-address-tag=/${domain}/%FF:FF:FF:FF:FF:FF$policy_${options.pid}&${options.pid}`);
            } else {
              entries.push(`mac-address-tag=%FF:FF:FF:FF:FF:FF$policy_${options.pid}&${options.pid}`);
            }
            const directiveLine = this._policyDirectiveLine(directive, domain, options, `policy_${options.pid}`);
            if (directiveLine)
              entries.push(directiveLine);
            const filePath = `${FILTER_DIR}/policy_${options.pid}.conf`;
            await this.writeConfig(filePath, entries, options.append);
          } else { // a new way to block without restarting dnsmasq, only for non-scheduling
            await this.addGlobalPolicyFilterEntry(domain, options);
            return "skip_restart"; // tell function caller that no need to restart dnsmasq to take effect
          }
        }
      }
    }).catch((err) => {
      log.error("Failed to add policy filter entry into file:", err);
    });
  }

  _getRedisMatchKey(uid, hash = false) {
    return `redis_${hash ? "hash_" : ""}match:${uid}`;
  }

  // devices a route rule on the category applies to carry this tag, see createCategoryMappingFile
  _getCategoryRouteTag(category) {
    return `${category}_route`;
  }

  // tag conditions use $ separator (not comma); comma would make parse_labels() treat "allow," as the tag name and never match
  _getCategoryRedisIpsetLine(category, ipsets, labels = []) {
    return `redis-ipset=/${this._getRedisMatchKey(category, false)}/${ipsets.join(',')}${labels.map(l => `$${l}`).join('')}`;
  }

  async addPolicyCategoryFilterEntry(options) {
    await lock.acquire(LOCK_OPS, async () => {
      options = options || {};
      let name = options.name;
      if (!name) {
        name = `policy_${options.pid}`;
      }
      // $!tag^pid,... lifts the tag only where these policies set it; dnsmasq rejects a bad pid,
      // and with it the whole config, so only positive integers go in
      const liftPids = (options.affectedPids || []).map(String).filter(p => /^[1-9]\d*$/.test(p));
      const liftSuffix = liftPids.length ? `^${liftPids.join(",")}` : "";
      if (options.action === "route") {
        if (!options.wanUUID)
          return;
      }
      // a port-qualified route only tags its devices for _dm learning, its DNS stays on the default upstream
      if (options.action === "route" && !options.routeLearnOnly) {
        if (options.wanUUID.startsWith(Constants.ACL_VIRT_WAN_GROUP_PREFIX)) {
          const dnsMarkTag = VirtWanGroup.getDnsMarkTag(options.wanUUID.substring(Constants.ACL_VIRT_WAN_GROUP_PREFIX.length));
          const routeConfPath = `${VirtWanGroup.getPBRDNSRouteConfDir(options.wanUUID.substring(Constants.ACL_VIRT_WAN_GROUP_PREFIX.length), options.routeType || "hard")}/policy_${options.pid}.conf`;
          await this.writeConfig(routeConfPath, `tag-tag=$policy_${options.pid}$${dnsMarkTag}$!${Constants.DNS_DEFAULT_WAN_TAG}`).catch((err) => {});
        } else {
          if (options.wanUUID.startsWith(Constants.ACL_VPN_CLIENT_WAN_PREFIX)) {
            const dnsMarkTag = VPNClient.getDnsMarkTag(options.wanUUID.substring(Constants.ACL_VPN_CLIENT_WAN_PREFIX.length));
            const routeConfPath = `${VPNClient.getPBRDNSRouteConfDir(options.wanUUID.substring(Constants.ACL_VPN_CLIENT_WAN_PREFIX.length), options.routeType || "hard")}/policy_${options.pid}.conf`;
            await this.writeConfig(routeConfPath, `tag-tag=$policy_${options.pid}$${dnsMarkTag}$!${Constants.DNS_DEFAULT_WAN_TAG}`).catch((err) => {});
          } else {
            const NetworkProfile = require('../../net2/NetworkProfile.js');
            const dnsMarkTag = NetworkProfile.getDnsMarkTag(options.wanUUID);
            const routeConfPath = `${NetworkProfile.getDNSRouteConfDir(options.wanUUID, options.routeType || "hard")}/policy_${options.pid}.conf`;
            const NetworkProfileManager = require('../../net2/NetworkProfileManager.js');
            const profile = NetworkProfileManager.getNetworkProfile(options.wanUUID);
            await this.writeConfig(routeConfPath, `tag-tag=$policy_${options.pid}$${dnsMarkTag}$${profile && profile.isVPNInterface() ? `!${Constants.DNS_DEFAULT_WAN_TAG}` : Constants.DNS_DEFAULT_WAN_TAG}`).catch((err) => {});
          }
        }
      }
      if (!_.isEmpty(options.scope) || !_.isEmpty(options.intfs) || !_.isEmpty(options.tags) || !_.isEmpty(options.guids) || !_.isEmpty(options.parentRgId)) {
        // device rules of a switched purpose go to its own directory
        const deviceDir = options.purpose ? await this._ensurePurposeFilterDir(options.purpose) : FILTER_DIR;
        if (options.scope && options.scope.length > 0) {
          // use single config for all devices configuration
          const entries = [];
          for (const category of options.categories) {
            for (const mac of options.scope) {
              switch (options.action) {
                case "block": {
                  entries.push(`mac-address-tag=%${mac}$${category}_block${options.seq === Constants.RULE_SEQ_HI ? "_high" : ""}&${options.pid}`);
                  break;
                }
                case "bypass": {
                  entries.push(`mac-address-tag=%${mac}$!${category}_block${options.seq === Constants.RULE_SEQ_HI ? "_high" : ""}${liftSuffix}&${options.pid}`);
                  break;
                }
                case "allow": {
                  entries.push(`mac-address-tag=%${mac}$${category}_allow${options.seq === Constants.RULE_SEQ_HI ? "_high" : ""}&${options.pid}`);
                  break;
                }
                case "route": {
                  if (!options.routeLearnOnly)
                    entries.push(`mac-address-tag=/@${this._getRedisMatchKey(category, false)}/%${mac}$policy_${options.pid}&${options.pid}`);
                  if (!options.dnsmasqOnly)
                    entries.push(`mac-address-tag=%${mac}$${this._getCategoryRouteTag(category)}&${options.pid}`);
                  break;
                }
              }
            }
          }
          const filePath = `${deviceDir}/${name}.conf`;
          await this.writeConfig(filePath, entries, options && options.append);
        }

        if (!_.isEmpty(options.intfs)) {
          const NetworkProfile = require('../../net2/NetworkProfile.js');
          // use separate config file for each network configuration
          for (const intf of options.intfs) {
            const entries = [];
            for (const category of options.categories) {
              switch (options.action) {
                case "block": {
                  entries.push(`mac-address-tag=%00:00:00:00:00:00$${category}_block${options.seq === Constants.RULE_SEQ_HI ? "_high" : ""}&${options.pid}`);
                  break;
                }
                case "bypass": {
                  entries.push(`mac-address-tag=%00:00:00:00:00:00$!${category}_block${options.seq === Constants.RULE_SEQ_HI ? "_high" : ""}${liftSuffix}&${options.pid}`);
                  break;
                }
                case "allow": {
                  entries.push(`mac-address-tag=%00:00:00:00:00:00$${category}_allow${options.seq === Constants.RULE_SEQ_HI ? "_high" : ""}&${options.pid}`);
                  break;
                }
                case "route": {
                  if (!options.routeLearnOnly)
                    entries.push(`mac-address-tag=/@${this._getRedisMatchKey(category, false)}/%00:00:00:00:00:00$policy_${options.pid}&${options.pid}`);
                  if (!options.dnsmasqOnly)
                    entries.push(`mac-address-tag=%00:00:00:00:00:00$${this._getCategoryRouteTag(category)}&${options.pid}`);
                  break;
                }
              }  
            }
            const filePath = `${NetworkProfile.getDnsmasqConfigDirectory(intf)}/${name}.conf`;
            await this.writeConfig(filePath, entries, options && options.append);
          }
        }

        if (!_.isEmpty(options.tags)) {
          // use separate config file for each tag configuration
          for (const tag of options.tags) {
            const entries = [];
            for (const category of options.categories) {
              switch (options.action) {
                case "block": {
                  entries.push(`group-tag=@${tag}$${category}_block${options.seq === Constants.RULE_SEQ_HI ? "_high" : ""}&${options.pid}`);
                  break;
                }
                case "bypass": {
                  entries.push(`group-tag=@${tag}$!${category}_block${options.seq === Constants.RULE_SEQ_HI ? "_high" : ""}${liftSuffix}&${options.pid}`);

                  break;
                }
                case "allow": {
                  entries.push(`group-tag=@${tag}$${category}_allow${options.seq === Constants.RULE_SEQ_HI ? "_high" : ""}&${options.pid}`);
                  break;
                }
                case "route": {
                  if (!options.routeLearnOnly)
                    entries.push(`group-tag=/@${this._getRedisMatchKey(category, false)}/@${tag}$policy_${options.pid}&${options.pid}`);
                  if (!options.dnsmasqOnly)
                    entries.push(`group-tag=@${tag}$${this._getCategoryRouteTag(category)}&${options.pid}`);
                  break;
                }
              }
            }
            const filePath = `${FILTER_DIR}/tag_${tag}_${name}.conf`;
            await this.writeConfig(filePath, entries, options && options.append);
          }
        }

        if (!_.isEmpty(options.guids)) {
          const IdentityManager = require('../../net2/IdentityManager.js');
          for (const guid of options.guids) {
            const identityClass = IdentityManager.getIdentityClassByGUID(guid);
            if (identityClass) {
              const { ns, uid } = IdentityManager.getNSAndUID(guid);
              const filePath = `${deviceDir}/${identityClass.getDnsmasqConfigFilenamePrefix(uid)}_${name}.conf`;
              const entries = [];
              for (const category of options.categories) {
                switch (options.action) {
                  case "block": {
                    entries.push(`group-tag=@${identityClass.getEnforcementDnsmasqGroupId(uid)}$${category}_block${options.seq === Constants.RULE_SEQ_HI ? "_high" : ""}&${options.pid}`);
                    break;
                  }
                  case "bypass": {
                    entries.push(`group-tag=@${identityClass.getEnforcementDnsmasqGroupId(uid)}$!${category}_block${options.seq === Constants.RULE_SEQ_HI ? "_high" : ""}${liftSuffix}&${options.pid}`);
                    break;
                  }
                  case "allow": {
                    entries.push(`group-tag=@${identityClass.getEnforcementDnsmasqGroupId(uid)}$${category}_allow${options.seq === Constants.RULE_SEQ_HI ? "_high" : ""}&${options.pid}`);
                    break;
                  }
                  case "route": {
                    if (!options.routeLearnOnly)
                      entries.push(`group-tag=/@${this._getRedisMatchKey(category, false)}/@${identityClass.getEnforcementDnsmasqGroupId(uid)}$policy_${options.pid}&${options.pid}`);
                    if (!options.dnsmasqOnly)
                      entries.push(`group-tag=@${identityClass.getEnforcementDnsmasqGroupId(uid)}$${this._getCategoryRouteTag(category)}&${options.pid}`);
                    break;
                  }
                }
              }
              await this.writeConfig(filePath, entries, options && options.append);
            }
          }
        }

        if (!_.isEmpty(options.parentRgId)) {
          const uuid = options.parentRgId;
          let path = this._getRuleGroupConfigPath(options.pid, uuid);
          const entries = [];
          for (const category of options.categories) {
            if (!options.routeLearnOnly) {
              entries.push(`redis-match${options.seq === Constants.RULE_SEQ_HI ? "-high" : ""}=/${this._getRedisMatchKey(category, false)}/${options.action === "block" ? "" : "#"}$${this._getRuleGroupPolicyTag(uuid)}`);
              entries.push(`redis-hash-match${options.seq === Constants.RULE_SEQ_HI ? "-high" : ""}=/${this._getRedisMatchKey(category, true)}/${options.action === "block" ? "" : "#"}$${this._getRuleGroupPolicyTag(uuid)}`);
            }
            if (options.action === "route" && !options.dnsmasqOnly)
              entries.push(`tag-tag=$${this._getRuleGroupPolicyTag(uuid)}$${this._getCategoryRouteTag(category)}`);
          }
          // the bf companions are appended, they must not replace the original category's lines
          await this.writeConfig(path, entries, options && options.append);
        }
      } else {
        // global effective policy
        const entries = [];
        for (const category of options.categories) {
          switch (options.action) {
            case "block": {
              entries.push(`mac-address-tag=%${systemLevelMac}$${category}_block${options.seq === Constants.RULE_SEQ_HI ? "_high" : ""}&${options.pid}`);
              break;
            }
            case "bypass": {
              entries.push(`mac-address-tag=%${systemLevelMac}$!${category}_block${options.seq === Constants.RULE_SEQ_HI ? "_high" : ""}${liftSuffix}&${options.pid}`);
              break;
            }
            case "allow": {
              entries.push(`mac-address-tag=%${systemLevelMac}$${category}_allow${options.seq === Constants.RULE_SEQ_HI ? "_high" : ""}&${options.pid}`);
              break;
            }
            case "route": {
              if (!options.routeLearnOnly)
                entries.push(`mac-address-tag=/@${this._getRedisMatchKey(category, false)}/%${systemLevelMac}$policy_${options.pid}&${options.pid}`);
              if (!options.dnsmasqOnly)
                entries.push(`mac-address-tag=%${systemLevelMac}$${this._getCategoryRouteTag(category)}&${options.pid}`);
              break;
            }
          }
        }
        const filePath = `${FILTER_DIR}/${name}.conf`;
        await this.writeConfig(filePath, entries, options && options.append);
      }
    }).catch((err) => {
      log.error("Failed to add category mac set entry into file:", err);
    });
  }

  // dnsmasq config directory of a switched rule purpose (Constants.SWITCHED_RULE_PURPOSES). conf-dir does not
  // descend into it, it is read only while setPurposeConfDir has it on, and FireMain clears its files at start
  // with the rest of FILTER_DIR
  getPurposeFilterDir(purpose) {
    return `${FILTER_DIR}/${purpose}`;
  }

  async _ensurePurposeFilterDir(purpose) {
    const dir = this.getPurposeFilterDir(purpose);
    await fsp.mkdir(dir, { recursive: true });
    return dir;
  }

  // has dnsmasq read a switched purpose's directory, or stop reading it, the way VPNClient switches its route config
  async setPurposeConfDir(purpose, on) {
    const switchFile = `${FILTER_DIR}/${purpose}.conf`;
    if (on)
      await this.writeConfig(switchFile, `conf-dir=${await this._ensurePurposeFilterDir(purpose)}`);
    else
      await fsp.unlink(switchFile).catch(err => { if (err.code !== 'ENOENT') throw err; });
    this.scheduleRestartDNSService();
  }

  async writeConfig(filePath, content, append=false) {
    if (Array.isArray(content))
      content = content.join('\n') + '\n';
    else
      content = content + '\n';

    if (append) {
      return await fs.appendFileAsync(filePath, content);
    }
    return await fsp.writeFile(filePath, content);
  }

  async writeAllocationOption(tagName, policy, known = false) {
    let restartNeeded = false;
    await lock.acquire(LOCK_OPS, async () => {
      log.verbose('Writting allocation file for tag', tagName)
      const filePath = `${DHCP_CONFIG_PATH}/${tagName}_ignore.conf`;
      if (policy.dhcpIgnore) {
        const tags = []
        if (tagName) tags.push(tagName)
        if (!known) tags.push('!known')
        if (tags.length) {
          const entry = `dhcp-ignore=${tags.map(t=>'tag:'+t).join(',')}`
          await fsp.writeFile(filePath, entry)
          restartNeeded = true;
        }
      } else {
        await fileRemove(filePath)
        restartNeeded = true;
      }
    }).catch(err => {
      log.error("Failed to write allocation file:", err);
    });
    if (restartNeeded)
      this.scheduleRestartDHCPService();
  }

  getGlobalRedisMatchKey(options) {
    if (options.action === 'block') {
      return options.seq === Constants.RULE_SEQ_HI ? globalBlockHighKey : globalBlockKey;
    } else {
      return options.seq === Constants.RULE_SEQ_HI ? globalAllowHighKey : globalAllowKey;
    }
  }
  // only for dns block/allow for global scope
  async addGlobalPolicyFilterEntry(domain, options) {
    const redisKey = this.getGlobalRedisMatchKey(options);
    await rclient.zaddAsync(redisKey, options.pid, !options.exactMatch && !domain.startsWith("*.") ? `*.${domain}` : domain);
  }

  // only for dns block/allow for global scope
  async removeGlobalPolicyFilterEntry(domains, options) {
    const redisKey = this.getGlobalRedisMatchKey(options);
    domains = domains.map(domain => !options.exactMatch && !domain.startsWith("*.") ? `*.${domain}` : domain);
    await rclient.zremAsync(redisKey, domains);
  }

  async removePolicyCategoryFilterEntry(options) {
    await lock.acquire(LOCK_OPS, async () => {
      options = options || {};
      if (options.action === "route") {
        if (!options.wanUUID)
          return;
        if (options.wanUUID.startsWith(Constants.ACL_VIRT_WAN_GROUP_PREFIX)) {
          const routeConfPath = `${VirtWanGroup.getPBRDNSRouteConfDir(options.wanUUID.substring(Constants.ACL_VIRT_WAN_GROUP_PREFIX.length), options.routeType || "hard")}/policy_${options.pid}.conf`;
          await fileRemove(routeConfPath).catch((err) => {});
        } else {
          if (options.wanUUID.startsWith(Constants.ACL_VPN_CLIENT_WAN_PREFIX)) {
            const routeConfPath = `${VPNClient.getPBRDNSRouteConfDir(options.wanUUID.substring(Constants.ACL_VPN_CLIENT_WAN_PREFIX.length), options.routeType || "hard")}/policy_${options.pid}.conf`;
            await fileRemove(routeConfPath).catch((err) => {});
          } else {
            const NetworkProfile = require('../../net2/NetworkProfile.js');
            const routeConfPath = `${NetworkProfile.getDNSRouteConfDir(options.wanUUID, options.routeType || "hard")}/policy_${options.pid}.conf`;
            await fileRemove(routeConfPath).catch((err) => {});
          }
        }
      }
      let name = options.name;
      if (!name) {
        name = `policy_${options.pid}`;
      }
      if (!_.isEmpty(options.scope) || !_.isEmpty(options.intfs) || !_.isEmpty(options.tags) || !_.isEmpty(options.guids) || !_.isEmpty(options.parentRgId)) {
        const deviceDir = options.purpose ? this.getPurposeFilterDir(options.purpose) : FILTER_DIR;
        if (options.scope && options.scope.length > 0) {
          const filePath = `${deviceDir}/${name}.conf`;
          await fileRemove(filePath).catch((err) => {
            if (options.muteError) {
              return;
            }
            log.error(`Failed to remove policy config file for ${options.pid}`, err.message);
          });
        }

        if (!_.isEmpty(options.intfs)) {
          const NetworkProfile = require('../../net2/NetworkProfile.js');
          for (const intf of options.intfs) {
            const filePath = `${NetworkProfile.getDnsmasqConfigDirectory(intf)}/${name}.conf`;
            await fileRemove(filePath).catch((err) => {
              if (options.muteError) {
                return;
              }
              log.error(`Failed to remove policy config file for ${options.pid}`, err.message);
            });
          }
        }

        if (!_.isEmpty(options.tags)) {
          for (const tag of options.tags) {
            const filePath = `${FILTER_DIR}/tag_${tag}_${name}.conf`;
            await fileRemove(filePath).catch((err) => {
              if (options.muteError) {
                return;
              }
              log.error(`Failed to remove policy config file for ${options.pid}`, err.message);
            });
          }
        }

        if (!_.isEmpty(options.guids)) {
          const IdentityManager = require('../../net2/IdentityManager.js');
          for (const guid of options.guids) {
            const identityClass = IdentityManager.getIdentityClassByGUID(guid);
            if (identityClass) {
              const { ns, uid } = IdentityManager.getNSAndUID(guid);
              const filePath = `${deviceDir}/${identityClass.getDnsmasqConfigFilenamePrefix(uid)}_${name}.conf`;
              await fileRemove(filePath).catch((err) => {
                if (options.muteError) {
                  return;
                }
                log.error(`Failed to remove policy config file for ${options.pid}`, err.message);
              });
            }
          }
        }

        if (!_.isEmpty(options.parentRgId)) {
          const uuid = options.parentRgId;
          let path = this._getRuleGroupConfigPath(options.pid, uuid);
          await fileRemove(path).catch((err) => {
            if (options.muteError) {
              return;
            }
            log.error(`Failed to remove policy config file for ${options.pid} and gid ${uuid}`, err.message);
          });
        }
      } else {
        const filePath = `${FILTER_DIR}/${name}.conf`;
        await fileRemove(filePath).catch((err) => {
          if (options.muteError) {
            return;
          }
          log.error(`Failed to remove policy config file for ${options.pid}`, err.message);
        });
      }
    }).catch((err) => {
      log.error("Failed to remove policy config file:", err);
    });
  }

  async createGlobalRedisMatchRule() {
    const globalConf = `${FILTER_DIR}/global.conf`;
    await this.writeConfig(globalConf, [
      "mac-address-tag=%FF:FF:FF:FF:FF:FF$global_acl&-1",
      "mac-address-tag=%FF:FF:FF:FF:FF:FF$global_acl_high&-1",
      `redis-zset-match=/${globalBlockKey}/${BLACK_HOLE_IP}$global_acl`,
      `redis-zset-match-high=/${globalBlockHighKey}/${BLACK_HOLE_IP}$global_acl_high`,
      `redis-zset-match=/${globalAllowKey}/#$global_acl`,
      `redis-zset-match-high=/${globalAllowHighKey}/#$global_acl_high`
    ]);
    await rclient.unlinkAsync(globalBlockKey);
    await rclient.unlinkAsync(globalBlockHighKey);
    await rclient.unlinkAsync(globalAllowKey);
    await rclient.unlinkAsync(globalAllowHighKey);
  }

  async createCategoryFilterMappingFile(category, meta) {
    const blackhole = "127.0.0.153#59953";
    const categoryBlockDomainsFile = FILTER_DIR + `/${category}_block.conf`;
    const categoryAllowDomainsFile = FILTER_DIR + `/${category}_allow.conf`;

    const bfLinePrefix = "server-bf=";
    const bfHighLinePrefix = "server-bf-high=";
    const bfBlockLineSuffix = "_block\n";
    const bfBlockHighLineSuffix = "_block_high\n";
    const bfAllowLineSuffix = "_allow\n";
    const bfAllowHighLineSuffix = "_allow_high\n";

    const bfFilePath = "/home/pi/.firewalla/run/category_data/filters";

    const bfEntryItems = Object.entries(meta).map(
      ([part, partMeta]) => `<${bfFilePath}/${part}.data,${partMeta.size},${partMeta.error}>`
    );
    const bfEntriesStr = `[${bfEntryItems.join(",")}]`;

    const blockEntries = [
      bfLinePrefix, bfEntriesStr,
      `<empty><category:${category}:hit:domain><category:${category}:passthrough:domain>${blackhole}$${category}`,
      bfBlockLineSuffix,
      bfHighLinePrefix, bfEntriesStr,
      `<empty><category:${category}:hit:domain><category:${category}:passthrough:domain>${blackhole}$${category}`,
      bfBlockHighLineSuffix
    ];

    const allowEntries = [
      bfLinePrefix, bfEntriesStr,
      `<category:${category}:hit:domain><empty><category:${category}:passthrough:domain>#$${category}`,
      bfAllowLineSuffix,
      bfHighLinePrefix, bfEntriesStr,
      `<category:${category}:hit:domain><empty><category:${category}:passthrough:domain>#$${category}`,
      bfAllowHighLineSuffix
    ];

    await this.writeConfig(categoryBlockDomainsFile, blockEntries.join(""));
    await this.writeConfig(categoryAllowDomainsFile, allowEntries.join(""));
  }

  async createCategoryMappingFile(category, ipsets) {
    const categoryBlockDomainsFile = FILTER_DIR + `/${category}_block.conf`;
    const categoryAllowDomainsFile = FILTER_DIR + `/${category}_allow.conf`;
    const blockEntries = [
      `redis-match=/${this._getRedisMatchKey(category, false)}/$${category}_block`,
      `redis-hash-match=/${this._getRedisMatchKey(category, true)}/$${category}_block`,
      `redis-match-high=/${this._getRedisMatchKey(category, false)}/$${category}_block_high`,
      `redis-hash-match-high=/${this._getRedisMatchKey(category, true)}/$${category}_block_high`,
    ];
    const allowEntries = [
      `redis-match=/${this._getRedisMatchKey(category, false)}/#$${category}_allow`,
      `redis-hash-match=/${this._getRedisMatchKey(category, true)}/#$${category}_allow`,
      `redis-match-high=/${this._getRedisMatchKey(category, false)}/#$${category}_allow_high`,
      `redis-hash-match-high=/${this._getRedisMatchKey(category, true)}/#$${category}_allow_high`,
      // labels on one line are ORed, so a device both allowed and routed adds the set pair once.
      // $@ matches a tag the query carries: a route rule sets no matched label, so its devices are
      // tagged instead (addPolicyCategoryFilterEntry). dnsmasq without ipset-qtag never matches it
      this._getCategoryRedisIpsetLine(category, ipsets, [`${category}_allow`, `${category}_allow_high`, `@${this._getCategoryRouteTag(category)}`])
    ];

    // Append regex members of the target list as dnsmasq re-match directives.
    // They bind to the same ${category}_block / ${category}_allow tags, so all
    // scope/tag/intf/guid plumbing set up by addPolicyCategoryFilterEntry
    // automatically applies, and cleanup piggybacks on
    // deletePolicyCategoryFilterEntry removing these files.
    const CategoryUpdater = require('../../control/CategoryUpdater.js');
    const categoryUpdater = new CategoryUpdater();
    try {
      const regexes = await categoryUpdater.getRegexDomains(category);
      for (const pattern of regexes) {
        blockEntries.push(`re-match=/${pattern}/${BLACK_HOLE_IP}$${category}_block`);
        blockEntries.push(`re-match-high=/${pattern}/${BLACK_HOLE_IP}$${category}_block_high`);
        allowEntries.push(`re-match=/${pattern}/#$${category}_allow`);
        allowEntries.push(`re-match-high=/${pattern}/#$${category}_allow_high`);
      }
    } catch (err) {
      log.error(`Failed to load regex entries for category ${category}`, err.message);
    }

    await this.writeConfig(categoryBlockDomainsFile, blockEntries);
    await this.writeConfig(categoryAllowDomainsFile, allowEntries);
  }

  async deletePolicyCategoryFilterEntry(category) {
    const categoryBlockDomainsFile = FILTER_DIR + `/${category}_block.conf`;
    const categoryAllowDomainsFile = FILTER_DIR + `/${category}_allow.conf`;
    await lock.acquire(LOCK_OPS, async () => {
      await rclient.unlinkAsync(this._getRedisMatchKey(category, false));
      await rclient.unlinkAsync(this._getRedisMatchKey(category, true));
      await fileRemove(categoryBlockDomainsFile);
      await fileRemove(categoryAllowDomainsFile);
    }).catch((err) => {
      log.warn('failed to delete category filter entry', category, err);
    });
  }

  async flushCategoryFilters() {
    await lock.acquire(LOCK_OPS, async () => {
      const redisKeys = (await rclient.scanResults('redis_*match:*')).filter(k => !k.startsWith('redis_match:global_'))
      log.debug('Flushing category redis keys:', JSON.stringify(redisKeys))
      redisKeys.length && await rclient.unlinkAsync(redisKeys);

      const dir = await fsp.opendir(FILTER_DIR);
      for await (const dirent of dir) {
        if (dirent.name.match(/^[^\/]*_(block|allow)\.conf$/)) {
          log.debug('Removing category conf file: ', dirent.name)
          await fileRemove(FILTER_DIR + '/' + dirent.name);
        }
      }
    }).catch((err) => {
      log.warn('failed to flush category filter entries', err);
    });
  }

  async updatePolicyCategoryFilterEntry(domains, options) {
    await lock.acquire(LOCK_OPS, async () => {
      log.debug("updatePolicyCategoryFilterEntry", domains, options);
      options = options || {};
      const category = options.category;
      const hashDomains = domains.filter(d => isHashDomain(d));
      domains = _.uniq(domains.filter(d => !isHashDomain(d)).map(d => formulateHostname(d, false)).filter(Boolean).filter(d => isDomainValid(d.startsWith("*.") ? d.substring(2) : d))).sort();
      await rclient.unlinkAsync(this._getRedisMatchKey(category, false));
      if (domains.length > 0)
        await rclient.saddAsync(this._getRedisMatchKey(category, false), domains);
      if (hashDomains.length > 0)
        await rclient.saddAsync(this._getRedisMatchKey(category, true), hashDomains);
    }).catch((err) => {
      log.error("Failed to update category entry into file:", err);
    });
  }

  async removePolicyFilterEntry(domains, options) {
    return await lock.acquire(LOCK_OPS, async () => {
      options = options || {}
      if (options.action === "route") {
        if (!options.wanUUID)
          return;
        if (options.wanUUID.startsWith(Constants.ACL_VIRT_WAN_GROUP_PREFIX)) {
          const routeConfPath = `${VirtWanGroup.getPBRDNSRouteConfDir(options.wanUUID.substring(Constants.ACL_VIRT_WAN_GROUP_PREFIX.length), options.routeType || "hard")}/policy_${options.pid}.conf`;
          await fileRemove(routeConfPath).catch((err) => {});
        } else {
          if (options.wanUUID.startsWith(Constants.ACL_VPN_CLIENT_WAN_PREFIX)) {
            const routeConfPath = `${VPNClient.getPBRDNSRouteConfDir(options.wanUUID.substring(Constants.ACL_VPN_CLIENT_WAN_PREFIX.length), options.routeType || "hard")}/policy_${options.pid}.conf`;
            await fileRemove(routeConfPath).catch((err) => {});
          } else {
            const NetworkProfile = require('../../net2/NetworkProfile.js');
            const routeConfPath = `${NetworkProfile.getDNSRouteConfDir(options.wanUUID, options.routeType || "hard")}/policy_${options.pid}.conf`;
            await fileRemove(routeConfPath).catch((err) => {});
          }
        }
      }
      if (!_.isEmpty(options.scope) || !_.isEmpty(options.intfs) || !_.isEmpty(options.tags) || !_.isEmpty(options.guids) || !_.isEmpty(options.parentRgId)) {
        const deviceDir = options.purpose ? this.getPurposeFilterDir(options.purpose) : FILTER_DIR;
        if (!_.isEmpty(options.scope)) {
          const filePath = `${deviceDir}/policy_${options.pid}.conf`;
          await fileRemove(filePath).catch((err) => {
            log.error(`Failed to remove policy config file for ${options.pid}`, err.message);
          });
        }

        if (!_.isEmpty(options.intfs)) {
          const NetworkProfile = require('../../net2/NetworkProfile.js');
          for (const intf of options.intfs) {
            const filePath = `${NetworkProfile.getDnsmasqConfigDirectory(intf)}/policy_${options.pid}.conf`;
            await fileRemove(filePath).catch((err) => {
              log.error(`Failed to remove policy config file for ${options.pid}`, err.message);
            });
          }
        }

        if (!_.isEmpty(options.tags)) {
          for (const tag of options.tags) {
            const filePath = `${FILTER_DIR}/tag_${tag}_policy_${options.pid}.conf`;
            await fileRemove(filePath).catch((err) => {
              log.error(`Failed to remove policy config file for ${options.pid}`, err.message);
            });
          }
        }

        if (!_.isEmpty(options.guids)) {
          const IdentityManager = require('../../net2/IdentityManager.js');
          for (const guid of options.guids) {
            const identityClass = IdentityManager.getIdentityClassByGUID(guid);
            if (identityClass) {
              const { ns, uid } = IdentityManager.getNSAndUID(guid);
              const filePath = `${deviceDir}/${identityClass.getDnsmasqConfigFilenamePrefix(uid)}_${options.pid}.conf`;
              await fileRemove(filePath).catch((err) => {
                log.error(`Failed to remove policy config file for ${options.pid}`, err.message);
              });
            }
          }
        }

        if (!_.isEmpty(options.parentRgId)) {
          const uuid = options.parentRgId;
          const filePath = this._getRuleGroupConfigPath(options.pid, uuid);
          await fileRemove(filePath).catch((err) => {
            log.error(`Failed to remove policy config file for ${options.pid} gid ${uuid}`, err.message);
          });
        }
      } else {
        if (options.scheduling || !domains.some(d => d.includes(".")) || options.resolver || options.matchType === "re" || options.action === "route") {
          const filePath = `${FILTER_DIR}/policy_${options.pid}.conf`;
          await fileRemove(filePath).catch((err) => {
            log.error(`Failed to remove policy config file for ${options.pid}`, err.message);
          });
        } else {
          await this.removeGlobalPolicyFilterEntry(domains, options);
          return "skip_restart"; // tell function caller it's not necessary to restart dnsmasq
        }
      }
    }).catch((err) => {
      log.error("Failed to remove policy config file:", err);
    });
  }

  async flushPolicyFilters(pidArray) {
    if (!Array.isArray(pidArray) || !pidArray.length) return

    return lock.acquire(LOCK_OPS, async () => {
      const dir = await fsp.opendir(FILTER_DIR);
      for await (const dirEnt of dir) {
        if (dirEnt.isDirectory()) {
          const subDir = await fsp.opendir(FILTER_DIR + '/' + dirEnt.name);
          for await (const subEnt of subDir) {
            if (subEnt.isFile()) {
              const match = subEnt.name.match(extractPid)
              if (match && pidArray.includes(match[1])) {
                log.info(`Removing policy conf file: ${dirEnt.name}/${subEnt.name}`);
                await fileRemove(`${FILTER_DIR}/${dirEnt.name}/${subEnt.name}`);
              }
            }
          }
        } else if (dirEnt.isFile()) {
          log.verbose('checking', dirEnt.name)
          const match = dirEnt.name.match(extractPid)
          if (match && pidArray.includes(match[1])) {
            log.info(`Removing policy conf file: ${dirEnt.name}`);
            await fileRemove(`${FILTER_DIR}/${dirEnt.name}`);
          }
        }
      }
      this.scheduleReloadDNSService()
    })
  }

  async linkRuleToRuleGroup(options, uuid) {
    await lock.acquire(LOCK_OPS, async () => {
      options = options || {}
      if (!_.isEmpty(options.scope) || !_.isEmpty(options.intfs) || !_.isEmpty(options.tags) || !_.isEmpty(options.guids)) {
        if (!_.isEmpty(options.scope)) {
          const entries = [];
          for (const mac of options.scope) {
            entries.push(`mac-address-tag=%${mac}$${this._getRuleGroupPolicyTag(uuid)}&${options.pid}`);
          }
          const filePath = `${FILTER_DIR}/policy_${options.pid}.conf`;
          await this.writeConfig(filePath, entries);
        }
        if (!_.isEmpty(options.intfs)) {
          const NetworkProfile = require('../../net2/NetworkProfile.js');
          for (const intf of options.intfs) {
            const entries = [`mac-address-tag=%00:00:00:00:00:00$${this._getRuleGroupPolicyTag(uuid)}&${options.pid}`];
            const filePath = `${NetworkProfile.getDnsmasqConfigDirectory(intf)}/policy_${options.pid}.conf`;
            await this.writeConfig(filePath, entries);
          }
        }
        if (!_.isEmpty(options.tags)) {
          for (const tag of options.tags) {
            const entries = [`group-tag=@${tag}$${this._getRuleGroupPolicyTag(uuid)}&${options.pid}`];
            const filePath = `${FILTER_DIR}/tag_${tag}_policy_${options.pid}.conf`;
            await this.writeConfig(filePath, entries);
          }
        }
        if (!_.isEmpty(options.guids)) {
          const IdentityManager = require('../../net2/IdentityManager.js');
          for (const guid of options.guids) {
            const identityClass = IdentityManager.getIdentityClassByGUID(guid);
            if (identityClass) {
              const { ns, uid } = IdentityManager.getNSAndUID(guid);
              const entries = [`group-tag=@${identityClass.getEnforcementDnsmasqGroupId(uid)}$${this._getRuleGroupPolicyTag(uuid)}&${options.pid}`];
              const filePath = `${FILTER_DIR}/${identityClass.getDnsmasqConfigFilenamePrefix(uid)}_${options.pid}.conf`;
              await this.writeConfig(filePath, entries);
            }

          }
        }
      } else {
        const entries = [`mac-address-tag=%${systemLevelMac}$${this._getRuleGroupPolicyTag(uuid)}&${options.pid}`];
        const filePath = `${FILTER_DIR}/policy_${options.pid}.conf`;
        await this.writeConfig(filePath, entries);
      }
    }).catch((err) => {
      log.error(`Failed to add rule group membership to ${uuid}`, options, err.message);
    });
  }

  async unlinkRuleFromRuleGroup(options, uuid) {
    await lock.acquire(LOCK_OPS, async () => {
      options = options || {}
      if (!_.isEmpty(options.scope) || !_.isEmpty(options.intfs) || !_.isEmpty(options.tags) || !_.isEmpty(options.guids)) {
        if (!_.isEmpty(options.scope)) {
          const filePath = `${FILTER_DIR}/policy_${options.pid}.conf`;
          await fileRemove(filePath).catch((err) => { });
        }
        if (!_.isEmpty(options.intfs)) {
          const NetworkProfile = require('../../net2/NetworkProfile.js');
          for (const intf of options.intfs) {
            const filePath = `${NetworkProfile.getDnsmasqConfigDirectory(intf)}/policy_${options.pid}.conf`;
            await fileRemove(filePath).catch((err) => { });
          }
        }
        if (!_.isEmpty(options.tags)) {
          for (const tag of options.tags) {
            const filePath = `${FILTER_DIR}/tag_${tag}_policy_${options.pid}.conf`;
            await fileRemove(filePath).catch((err) => { });
          }
        }
        if (!_.isEmpty(options.guids)) {
          const IdentityManager = require('../../net2/IdentityManager.js');
          for (const guid of options.guids) {
            const identityClass = IdentityManager.getIdentityClassByGUID(guid);
            if (identityClass) {
              const { ns, uid } = IdentityManager.getNSAndUID(guid);
              const filePath = `${FILTER_DIR}/${identityClass.getDnsmasqConfigFilenamePrefix(uid)}_${options.pid}.conf`;
              await fileRemove(filePath).catch((err) => { });
            }
          }
        }
      } else {
        const filePath = `${FILTER_DIR}/policy_${options.pid}.conf`;
        await fileRemove(filePath).catch((err) => { });
      }
    }).catch((err) => {
      log.error(`Failed to remove rule group membership from ${uuid}`, options, err.message);
    });
  }

  // deprecated, this is only used in test cases
  async addPolicyFilterEntries(domains) {
    let entries = domains.map(domain => util.format("address=/%s/%s", domain, BLACK_HOLE_IP));
    let data = entries.join("\n");
    await fs.appendFileAsync(policyFilterFile, data);
  }

  setDefaultNameServers(key, ips) {
    let _ips;
    if (Array.isArray(ips)) {
      _ips = ips.filter(x => validator.isIP(x));
    } else {
      if (!validator.isIP(ips.toString())) {
        return;
      }
      _ips = [ips.toString()];
    }
    defaultNameServers[key] = _ips;
  }

  async keepDomainsLocal(key, policy) {
    const entries = [];
    if (policy) {
      const domains = policy.domains;
      const blackhole = policy.blackhole;
      const filePath = `${FILTER_DIR}/${key}.conf`;
      for (const domain of domains) {
        entries.push(`server-high=/${domain}/${blackhole}`)
      }
      await this.writeConfig(filePath, entries);
      this.scheduleRestartDNSService();
    }
  }

  setInterfaceNameServers(intf, ips) {
    let _ips;
    if (Array.isArray(ips)) {
      _ips = ips.filter(x => validator.isIP(x));
    } else {
      if (!validator.isIP(ips.toString())) {
        return;
      }
      _ips = [ips.toString()];
    }
    interfaceNameServers[intf] = _ips;
  }

  unsetDefaultNameServers(key) {
    delete defaultNameServers[key]
  }

  getAllDefaultNameServers() {
    let list = [];
    Object.keys(defaultNameServers).sort().forEach(key => {
      let ips = defaultNameServers[key]
      if (Array.isArray(ips)) {
        Array.prototype.push.apply(list, ips);
      }
    });
    return list
  }

  async getCurrentNameServerList() {
    // grep fails on no match or a missing file, which the pipeline it replaces turned into empty output
    let { stdout } = await execFile("grep", ["-m", "1", "nameserver", resolvFile]).catch(() => ({ stdout: '' }));
    // cut -d ' ' -f 2: the second field, or the whole line when it has no space
    stdout = stdout.split('\n').map(line => line.includes(' ') ? line.split(' ')[1] : line).join('\n');

    if (!stdout || stdout === '') {
      return [];
    }

    let list = stdout.split('\n');
    return list.filter((x, i) => list.indexOf(x) === i);
  }

  async _updateTmpFilter(type, force) {
    let mkdirp = util.promisify(require('mkdirp'));

    try {
      await mkdirp(FILTER_DIR);
      await mkdirp(LOCAL_FILTER_DIR);
    } catch (err) {
      log.error("Error when mkdir:", FILTER_DIR, err);
      return;
    }

    const filterFile = FILTER_FILE[type];
    const filterFileTmp = FILTER_FILE[type + 'Tmp'];

    // Check if the filter file is older enough that needs to refresh
    let stats, noent;
    try {
      stats = await fs.statAsync(filterFile);
    } catch (err) {
      // no such file, need to crate one
      //log.error("Error when fs.stat", filterFile, err);
      if (err.code !== "ENOENT") {
        throw err;
      }
      noent = true;
    }

    // to update only if filter file has not been updated recently or doesn't exsit
    if (force || noent || (new Date() - stats.mtime) > FILTER_EXPIRE_TIME) {
      await fileRemove(filterFileTmp);

      let hashes = null;
      try {
        hashes = await this._loadFilterFromBone(type);
      } catch (err) {
        log.error("Error when load filter from bone", err);
        return;
      }

      try {
        await this._writeHashFilterFile(type, hashes, filterFileTmp);
      } catch (err) {
        log.error("Error when writing hashes into filter file", err);
        return;
      }

      try {
        await this._writeHashIntoRedis(type, hashes);
      } catch (err) {
        log.error("Error when writing hashes into filter redis", err);
        return;
      }

      return true; // successfully updated hash filter files
    }
  }

  async _loadFilterFromBone(type) {
    const name = f.isProduction() ? this.hashTypes[type] : this.hashTypes[type] + '-dev';

    log.info(`Load data set from bone: ${name}`);

    let data = await bone.hashsetAsync(name);
    return JSON.parse(data);
  }

  async updateWGIptablesRules(newSubnet, force) {
    return this.updateIptablesRules(newSubnet, force, 'wireguard');
  }

  async updateVpnIptablesRules(newVpnSubnet, force) {
    return this.updateIptablesRules(newVpnSubnet, force, 'vpn');
  }

  async updateIptablesRules(newSubnet, force, srcType) {
    const subnetKey = srcType === 'vpn' ? 'vpnSubnet' : 'wgSubnet';
    const oldSubnet = this[subnetKey];
    // TODO: to another dnsmasq instance
    const dns = `127.0.0.1:${MASQ_PORT}`;
    const started = await this.isDNSServiceActive();
    if (!started)
      return;
    if (oldSubnet != newSubnet || force === true) {
      // remove iptables rule for old vpn subnet
      await iptc.addRule(new Rule('nat').chn(getDNSRedirectChain(srcType)).opr('-F'));
    }
    // then add new iptables rule for new vpn subnet. If newVpnSubnet is null, no new rule is added
    if (newSubnet) {
      // newVpnSubnet is null means to delete previous nat rule. The previous vpn subnet should be kept in case of dnsmasq reloading
      if (!platform.isFireRouterManaged()) {
        // vpn network is a monitoring interface on firerouter managed platform
        const dnsRule = new Rule('nat').chn(getDNSRedirectChain(srcType))
          .set(ipset.CONSTANTS.IPSET_NO_DNS_BOOST, 'src,src', true).dport(53).dnat(dns);
        if (!newSubnet.includes("0.0.0.0"))
          dnsRule.src(newSubnet);
        await iptc.addRule(dnsRule.pro('tcp'));
        await iptc.addRule(dnsRule.pro('udp'));
      }
      this[subnetKey] = newSubnet;
    }
  }

  async _update_dns_firewalla_rules() {
    await iptc.addRule(new Rule('nat').chn('FW_PREROUTING_DNS_FIRE_WALLA').opr('-F'));
    await iptc.addRule(new Rule('nat').fam(6).chn('FW_PREROUTING_DNS_FIRE_WALLA').opr('-F'));
    const interfaces = sysManager.getMonitoringInterfaces();
    const NetworkProfile = require('../../net2/NetworkProfile.js');
    for (const intf of interfaces) {
      const uuid = intf.uuid;
      if (!uuid) {
        log.error(`uuid is not defined for ${intf.name}`);
        continue;
      }
      const myIp4 = sysManager.myIp(intf.name);
      const myIp6 = sysManager.myIp6(intf.name);
      await NetworkProfile.ensureCreateEnforcementEnv(uuid);
      if (myIp4) {
        const netSet4 = NetworkProfile.getNetIpsetName(uuid, 4);
        const rule4 = new Rule('nat').chn('FW_PREROUTING_DNS_FIRE_WALLA')
          .set(netSet4, 'src,src')
          .dport(53)
          .mdl('string', '--hex-string "|04|fire|05|walla" --algo bm --icase')
          .jmp(`DNAT --to-destination ${myIp4}:${MASQ_PORT}`);
        await iptc.addRule(rule4.pro('udp'));
        await iptc.addRule(rule4.pro('tcp'));
      }
      if (!_.isEmpty(myIp6)) {
        const netSet6 = NetworkProfile.getNetIpsetName(uuid, 6);
        const ip6 = myIp6.find(i => i.startsWith('fe80')) || myIp6[0];
        const rule6 = new Rule('nat').fam(6).chn('FW_PREROUTING_DNS_FIRE_WALLA')
          .set(netSet6, 'src,src')
          .dport(53)
          .mdl('string', '--hex-string "|04|fire|05|walla" --algo bm --icase')
          .jmp(`DNAT --to-destination [${ip6}]:${MASQ_PORT}`);
        await iptc.addRule(rule6.pro('udp'));
        await iptc.addRule(rule6.pro('tcp'));
      }
    }
  }

  async _update_dns_fallback_rules() {
    await iptc.addRule(new Rule('nat').chn('FW_PREROUTING_DNS_FALLBACK').opr('-F'));
    await iptc.addRule(new Rule('nat').fam(6).chn('FW_PREROUTING_DNS_FALLBACK').opr('-F'));
    const interfaces = sysManager.getMonitoringInterfaces();
    const NetworkProfile = require('../../net2/NetworkProfile.js');
    for (const intf of interfaces) {
      const uuid = intf.uuid;
      if (!uuid) {
        log.error(`uuid is not defined for ${intf.name}`);
        continue;
      }
      const resolver4 = sysManager.myResolver(intf.name);
      const resolver6 = sysManager.myResolver6(intf.name);
      const myIp4 = sysManager.myIp(intf.name);
      const myIp6 = sysManager.myIp6(intf.name);
      await NetworkProfile.ensureCreateEnforcementEnv(uuid);
      const netSet = ipset.CONSTANTS.IPSET_MONITORED_NET;
      if (myIp4 && resolver4 && resolver4.length > 0) {
        // redirect dns request that is originally sent to box itself to the upstream resolver
        for (const i in resolver4) {
          const redirectRule = new Rule('nat').chn('FW_PREROUTING_DNS_FALLBACK')
            .set(netSet, 'src,src').dst(myIp4).dport(53)
            .mdl("statistic", `--mode nth --every ${resolver4.length - i} --packet 0`)
            .jmp(`DNAT --to-destination ${resolver4[i]}:53`);
          await iptc.addRule(redirectRule.pro('tcp'));
          await iptc.addRule(redirectRule.pro('udp'));
        }
      }
      const routableResolver6 = (resolver6 || []).filter(r => !new Address6(r).isLinkLocal());
      if (!_.isEmpty(myIp6) && routableResolver6.length > 0) {
        for (const i in routableResolver6) {
          const redirectRule = new Rule('nat').fam(6).chn('FW_PREROUTING_DNS_FALLBACK')
            .set(netSet, 'src,src').dst(myIp6.join(",")).dport(53)
            .mdl("statistic", `--mode nth --every ${routableResolver6.length - i} --packet 0`)
            .jmp(`DNAT --to-destination [${routableResolver6[i].split('%')[0]}]:53`);
          await iptc.addRule(redirectRule.pro('tcp'));
          await iptc.addRule(redirectRule.pro('udp'));
        }
      }
    }
    for (const dns6_server of FALLBACK_DNS6_SERVERS) {
      const dns6Rule = new Rule('nat').fam(6).chn('FW_PREROUTING_DNS_FALLBACK')
        .pro('tcp').dport(53).dnat(`[${dns6_server}]:53`);
      await iptc.addRule(dns6Rule);
      await iptc.addRule(dns6Rule.pro('udp'));
    }
    const acceptRule4 = new Rule('nat').chn('FW_PREROUTING_DNS_FALLBACK')
      .pro('tcp').dport(53).jmp('ACCEPT');
    await iptc.addRule(acceptRule4);
    await iptc.addRule(acceptRule4.pro('udp'));
    const acceptRule6 = acceptRule4.fam(6);
    await iptc.addRule(acceptRule6);
    await iptc.addRule(acceptRule6.pro('udp'));
  }

  async _add_all_iptables_rules() {
    if (this.vpnSubnet) {
      await this.updateVpnIptablesRules(this.vpnSubnet, true);
    }
    if (this.wgSubnet) {
      await this.updateWGIptablesRules(this.wgSubnet, true);
    }
    await this._add_iptables_rules();
    await this._add_ip6tables_rules();
  }

  async _add_iptables_rules() {
    const interfaces = sysManager.getMonitoringInterfaces();
    for (const intf of interfaces) {
      const uuid = intf.uuid;
      if (!uuid) {
        log.error(`uuid is not defined for ${intf.name}`);
        return;
      }
      await this._manipulate_ipv4_iptables_rule(intf, '-A');
      this.networkFailCountMap[uuid] = 0;
      await this._remove_conntrack_entries(intf, 4);
    }
  }

  async _add_ip6tables_rules() {
    const interfaces = sysManager.getMonitoringInterfaces();
    for (const intf of interfaces) {
      const uuid = intf.uuid;
      if (!uuid) {
        log.error(`uuid is not defined for ${intf.name}`);
        return;
      }
      await this._manipulate_ipv6_iptables_rule(intf, '-A');
      await this._remove_conntrack_entries(intf, 6);
    }
  }
 // remove existing conntrack so everything onward should be redirected to dnsmasq
  async _remove_conntrack_entries(intf, fam = 4) {
    log.verbose(`Removing conntrack entries for ${intf.name} family ${fam}`);
    // remove existing conntrack so everything onward should be redirected to dnsmasq
    const keys = [`ip${fam}_addresses`, `ip${fam}_masks`]
    if (intf[keys[0]])
      await Promise.all(intf[keys[0]].map(async (ip, i) => {
        return execFile("sudo", ["conntrack", "-D", "-f", `ipv${fam}`, "-p", "udp", "--dport", "53", "--src", ip, "--mask-src", intf[keys[1]][i]]).catch(err => {
          log.debug(`Failed to remove conntrack entry for ${intf.name}`, err.message)
        })
      }))
  }

  async _manipulate_ipv4_iptables_rule(intf, action) {
    const NetworkProfile = require('../../net2/NetworkProfile.js');
    const uuid = intf.uuid;
    if (!intf.ip_address) {
      log.error(`No ipv4 address is found on ${intf.name}`);
      return;
    }
    await NetworkProfile.ensureCreateEnforcementEnv(uuid);
    const netSet = NetworkProfile.getNetListIpsetName(uuid);
    const redirectRule = new Rule('nat').chn('FW_PREROUTING_DNS_DEFAULT')
      .set(netSet, 'src,src')
      .set(ipset.CONSTANTS.IPSET_NO_DNS_BOOST, 'src,src', true)
      .dport(53)
      .jmp(`DNAT --to-destination ${intf.ip_address}:${MASQ_PORT}`)
    await iptc.addRule(redirectRule.pro('tcp').opr(action));
    await iptc.addRule(redirectRule.pro('udp').opr(action));
  }

  async _manipulate_ipv6_iptables_rule(intf, action) {
    const NetworkProfile = require('../../net2/NetworkProfile.js');
    const uuid = intf.uuid;
    const ip6Addrs = intf.ip6_addresses;
    if (!ip6Addrs || ip6Addrs.length == 0) {
      log.info(`No ipv6 address is found on ${intf.name}`);
      return;
    }
    await NetworkProfile.ensureCreateEnforcementEnv(uuid);
    const netSet = NetworkProfile.getNetListIpsetName(uuid);
    const ip6 = ip6Addrs.find(i => i.startsWith("fe80")) || ip6Addrs[0]; // prefer to use link local address as DNAT address
    const redirectRule = new Rule('nat').fam(6).chn('FW_PREROUTING_DNS_DEFAULT')
      .set(netSet, 'src,src')
      .set(ipset.CONSTANTS.IPSET_NO_DNS_BOOST, 'src,src', true)
      .dport(53)
      .jmp(`DNAT --to-destination [${ip6}]:${MASQ_PORT}`);
    await iptc.addRule(redirectRule.pro('tcp').opr(action));
    await iptc.addRule(redirectRule.pro('udp').opr(action));
  }

  async _remove_all_iptables_rules() {
    if (this.vpnSubnet) {
      await this.updateVpnIptablesRules(null, true);
    }
    if (this.wgSubnet) {
      await this.updateWGIptablesRules(null, true);
    }
    await this._remove_iptables_rules();
    await this._remove_ip6tables_rules();
    this.networkFailCountMap = {};
  }

  async _remove_iptables_rules() {
    await iptc.addRule(new Rule('nat').chn('FW_PREROUTING_DNS_DEFAULT').opr('-F'));
    await iptc.addRule(new Rule('nat').chn('FW_PREROUTING_DNS_FIRE_WALLA').opr('-F'));
  }

  async _remove_ip6tables_rules() {
    await iptc.addRule(new Rule('nat').fam(6).chn('FW_PREROUTING_DNS_DEFAULT').opr('-F'));
    await iptc.addRule(new Rule('nat').fam(6).chn('FW_PREROUTING_DNS_FIRE_WALLA').opr('-F'));
  }

  async _writeHashIntoRedis(type, hashes) {
    log.info(`Writing hash into redis for type: ${type}`);
    let key = `dns:hashset:${type}`;
    await Promise.map(hashes, async hash => redis.saddAsync(key, hash));
    let count = await redis.scardAsync(key);
    log.info(`Finished writing hash into redis for type: ${type}, count: ${count}`);
  }

  async _writeHashFilterFile(type, hashes, file) {
    return new Promise((resolve, reject) => {
      log.info("Writing hash filter file:", file);

      let writer = fs.createWriteStream(file);

      writer.on('finish', () => {
        log.info("Finished writing hash filter file", file);
        resolve();
      });

      writer.on('error', err => {
        reject(err);
      });

      let targetIP = BLACK_HOLE_IP

      if (type === "family") {
        targetIP = BLUE_HOLE_IP
      }
      const tag = this.dnsTag[type] ? this.dnsTag[type] : "";
      hashes.forEach((hash) => {
        let line = util.format("hash-address=/%s/%s%s\n", hash.replace(/\//g, '.'), targetIP, tag)
        writer.write(line);
      });

      writer.end();
    });
  }

  async isDNSServiceActive() {
    const result = await execFile("systemctl", ["-q", "is-active", SERVICE_NAME]).then(() => true).catch(() => false);
    return result;
  }

  async isDHCPServiceActive() {
    const result = await execFile("systemctl", ["-q", "is-active", DHCP_SERVICE_NAME]).then(() => true).catch(() => false);
    return result;
  }

  onDHCPReservationChanged(host) {
    this._scheduleWriteHostsFile(host);
    log.debug("DHCP reservation changed, set needWriteHostsFile file to true");
  }

  onSpoofChanged(host) {
    if (this.mode === Mode.MODE_DHCP || this.mode === Mode.MODE_DHCP_SPOOF) {
      this._scheduleWriteHostsFile(host);
      log.debug("Spoof status changed, set needWriteHostsFile to true");
    }
  }


  computeHash(content) {
    return crypto.createHash('md5').update(content).digest("hex");
  }

  // lastHostsFileHash is kept in memory only. Seeding it once from the files on disk keeps a FireMain
  // restart from making every unchanged reservation look new, which would rewrite the file and clean
  // up its leases. Only FireMain writes HOSTFILE_PATH, so after that the in-memory hashes stay accurate
  loadHostsFileHashes() {
    if (!this.hostsFileHashesLoaded)
      this.hostsFileHashesLoaded = (async () => {
        const files = await fsp.readdir(HOSTFILE_PATH).catch(() => []);
        for (const mac of files) {
          const content = await fsp.readFile(HOSTFILE_PATH + mac, 'utf8').catch(() => null);
          if (content !== null && !_.has(this.lastHostsFileHash, mac))
            this.lastHostsFileHash[mac] = this.computeHash(content);
        }
      })();
    return this.hostsFileHashesLoaded;
  }

  async writeAllHostsFiles() {
    log.info("start to generate hosts files for dnsmasq...");
    // the stale-file removal below must not race the startup read of the hashes either
    await this.loadHostsFileHashes()

    const HostManager = require('../../net2/HostManager.js');
    const hostManager = new HostManager();

    // all device with dhcp policy should be returned here by default
    const hosts = (await hostManager.getHostsAsync())
      .filter(h => !sysManager.isMyMac(h.o.mac))

    // a DHCP reload or restart still pending would act on a half-written set if it fired during the
    // loop. The DHCP action after the loop covers both: it compares against what dnsmasq last loaded,
    // and a pending restart's intent stays in restartDHCPIgnoreFileCheck and leaseCleanupPending
    if (this.reloadDHCPTask) {
      clearTimeout(this.reloadDHCPTask);
      delete this.reloadDHCPTask;
    }
    if (this.restartDHCPTask) {
      clearTimeout(this.restartDHCPTask);
      delete this.restartDHCPTask;
    }

    await execFile("mkdir", ["-p", HOSTFILE_PATH])
    const staleFiles = new Set(await fsp.readdir(HOSTFILE_PATH).catch(err => { log.error('Error listing', HOSTFILE_PATH, err.message); return []; }))
    // read once for the loop, not per reservation. A cleanup in the loop only deletes lines, so this copy
    // going stale can at most repeat a cleanup
    const leases = _.groupBy((await this.readLeaseFileLines()).map(line => line.split(' ')), column => column[2])

    for (const h of hosts) try {
      staleFiles.delete(h.o.mac)
      await this.writeHostsFile(h, true, leases)
    } catch(err) {
      log.error('Error write hosts file for', h.o.mac, err)
    }

    for (const mac of staleFiles) {
      const staleFile = pathModule.join(HOSTFILE_PATH, mac)
      delete this.lastHostsFileHash[mac]
      await fileRemove(staleFile).catch((err) => log.error('Error removing stale hosts file', staleFile, err.message));
    }
  }

  // bulk: called from writeAllHostsFiles(), whose caller applies the whole set with one DHCP action,
  // with the lease file it read once for the loop
  async writeHostsFile(host, bulk = false, leases) {
    await this.loadHostsFileHashes()
    const mac = host.o.mac
    const p = host.policy.ipAllocation || {}
    const monitor = !(host.policy.monitor == false) // monitor default value is true

    const tags = platform.isFireRouterManaged() ? [] : [monitor ? 'monitor' : 'unmonitor'];

    const lines = []
    const reservedIPs = []
    const previousIPs = []
    if (!_.isEmpty(tags))
      lines.push(mac + ',' + tags.map(t => 'set:'+t).join(','))

    if (p.dhcpIgnore === true) { // ignore dhcp requests from this MAC
      lines.push(`${mac},ignore`);
      for (const ip of Object.keys(this.reservedIPHost)) {
        if (this.reservedIPHost[ip] === host) {
          previousIPs.push(ip)
          delete this.reservedIPHost[ip];
        }
      }
    } else for (const intf of sysManager.getMonitoringInterfaces()) { // set reserved IP on different networks for this MAC
      let reservedIp = null;
      const intfAlloc = _.get(p, ['allocations', intf.uuid], {})
      if (intfAlloc.dhcpIgnore) {
        lines.push(`${mac},tag:${intf.name.endsWith(":0") ? intf.name.substring(0, intf.name.length - 2) : intf.name},ignore`);
      } else if (intfAlloc.ipv4 && intfAlloc.type == 'static') {
        reservedIp = intfAlloc.ipv4
      } else if (p.alternativeIp && p.type == 'static' && (!monitor || this.mode == Mode.MODE_DHCP_SPOOF)
        && intf.uuid == "00000000-0000-0000-0000-000000000000"
      ) {
        reservedIp = p.alternativeIp
      } else if (p.secondaryIp && p.type == 'static' && monitor && this.mode == Mode.MODE_DHCP
        && intf.uuid == "11111111-1111-1111-1111-111111111111"
      ) {
        reservedIp = p.secondaryIp
      }

      for (const ip of Object.keys(this.reservedIPHost)) {
        if (ip != reservedIp && this.reservedIPHost[ip] === host && sysManager.inMySubnets4(ip, intf.name)) {
          previousIPs.push(ip)
          delete this.reservedIPHost[ip];
        }
      }

      if (!reservedIp || !sysManager.inMySubnets4(reservedIp, intf.name)) {
        // no reserved IP on this network
        continue
      }

      // app will take care of reserved IP conflict since 1.60. Box will no longer take care of reserved IP conflict
      this.reservedIPHost[reservedIp] = host;
      reservedIPs.push(reservedIp)
      lines.push(`${mac},tag:${intf.name.endsWith(":0") ? intf.name.substring(0, intf.name.length - 2) : intf.name},${reservedIp}`)
    }

    if (_.isEmpty(lines)) {
      if (!_.has(this.lastHostsFileHash, mac)) {
        log.verbose("No need to update hosts file, skipped", mac);
        return
      }
      // the hash goes only once the file is gone, so a failed removal is tried again next time
      await fileRemove(HOSTFILE_PATH + mac).then(() => { delete this.lastHostsFileHash[mac] }).catch((err) => {});
    } else {
      const content = lines.join('\n') + '\n'

      const _hostsHash = this.computeHash(content);

      // an unchanged reservation keeps its file and its leases, except that writeAllHostsFiles() still
      // frees a reserved IP that another MAC holds in the lease file
      if (this.lastHostsFileHash[mac] == _hostsHash && !(bulk && this.leaseHeldByOtherMac(mac, reservedIPs, leases))) {
        log.verbose("No need to update hosts file, skipped", mac);
        return
      }

      log.debug("HostsFile:", util.inspect(lines));

      await fsp.writeFile(HOSTFILE_PATH + mac, content);
      // recorded only after the write succeeds, so a failed write is tried again next time
      this.lastHostsFileHash[mac] = _hostsHash;
    }
    // delete lesase entry in case other device occupies the IP, also deletes for itself but that's fine
    // dnsmasq seems to be able to handle IP conflict if misconfigured, so we are good here
    const deleted = []
    if (reservedIPs.length)
      deleted.push(... await this.deleteLeaseRecord(null, reservedIPs))
    if (previousIPs.length)
      deleted.push(... await this.deleteLeaseRecord(mac, previousIPs))
    for (const entry of deleted) {
      sem.emitEvent({
        type: Message.MSG_MAPPING_IP_MAC_DELETED,
        message: `Deleted DHCP lease record of ${entry.mac} - ${entry.ip}`,
        mac: entry.mac,
        fam: net.isIP(entry.ip),
        ip: entry.ip,
      })
    }
    if (!this.counter.writeHostsFile[mac]) this.counter.writeHostsFile[mac] = 0
    log.verbose("Hosts file has been updated:", mac, ++this.counter.writeHostsFile[mac], 'times')

    if (bulk)
      return

    // a reload does not re-read the lease file, so a pending lease cleanup needs the restart
    if (platform.isFireRouterManaged() && !this.leaseCleanupPending)
      this.scheduleReloadDHCPService()
    else
      this.scheduleRestartDHCPService()
  }

  async removeHostsFile(host) {
    // like a write, a removal waits for the startup read of the hashes, which would otherwise put back
    // the hash of a file removed while it ran
    await this.loadHostsFileHashes()
    await fileRemove(HOSTFILE_PATH + host.o.mac);
    log.info("Hosts file has been removed:", host.o.mac)

    const hID = host.getGUID()
    if (this.writeHostsFileTask[hID])
      clearTimeout(this.writeHostsFileTask[hID]);

    delete this.lastHostsFileHash[hID]

    for (const ip in this.reservedIPHost) {
      if (this.reservedIPHost[ip] == host) {
        log.verbose('delete reserved entry', host.getGUID())
        delete this.reservedIPHost[ip]
      }
    }

    if (platform.isFireRouterManaged())
      this.scheduleReloadDHCPService()
    else
      this.scheduleRestartDHCPService(true)
  }

  async removeIPFromHost(host, ip) {
    const path = HOSTFILE_PATH + host.o.mac
    try {
      const file = await fsp.readFile(path, 'utf8')
      const lines = file.split('\n').filter(line => !line.includes(ip))
      await fsp.writeFile(path, lines.join('\n')+'\n');
    } catch(err) {
      if (err.code == 'ENOENT') return
      else log.error(err)
    }
  }

  async rawStart() {
    if (!platform.isFireRouterManaged()) try {
      // use restart to ensure the latest configuration is loaded
      let cmd = `DP_SO_PATH=${platform.getDnsproxySOPath()} ${platform.getDnsmasqBinaryPath()} -k --clear-on-reload -u ${userID} -C ${configFile} -r ${resolvFile}`;
      cmd = await this.prepareDnsmasqCmd(cmd);
      await this.writeStartScript(cmd);
    } catch (err) {
      log.error('Error adding DHCP arguments', err)
    }

    await this.writeAllHostsFiles().catch(err => {
      log.error('Error writing hosts files', err)
    })

    // reload DNS only when its config changed, because a reload empties the DNS cache of every instance.
    // cleanUpLeftoverConfig() deletes the config hash when FireMain starts, so the first refresh still reloads
    this.scheduleRestartDNSService();
    // the only DHCP action for the hosts files written above: a restart if a conf file changed or a lease
    // cleanup is pending, otherwise a reload if only the reservations changed
    if (DHCP_SERVICE_NAME !== SERVICE_NAME)
      this.scheduleRestartDHCPService();
  }

  async writeStartScript(cmd) {
    log.info("Command to start dnsmasq: ", cmd);

    let content = ['#!/bin/bash'];

    if (!platform.isFireRouterManaged()) {
      content.push(`diff ${f.getFirewallaHome()}/etc/rsyslog.d/13-dnsmasq.conf /etc/rsyslog.d/13-dnsmasq.conf &>/dev/null || (sudo cp ${f.getFirewallaHome()}/etc/rsyslog.d/13-dnsmasq.conf /etc/rsyslog.d/; sudo systemctl restart rsyslog)`);
    }

    content = content.concat([
      'redis-cli HINCRBY "stats:systemd:restart" firemasq 1',
      cmd + " &",
      'trap "trap - SIGTERM && kill -- -$$" SIGINT SIGTERM EXIT',
      'for job in `jobs -p`; do wait $job; echo "$job exited"; done',
      ''
    ]);

    await fsp.writeFile(startScriptFile, content.join('\n')+'\n');
  }

  setDhcpRange(network, begin, end) {
    interfaceDhcpRange[network] = {
      begin: begin,
      end: end
    };
  }

  async getDhcpRange(network) {
    let range = interfaceDhcpRange[network];
    if (!range) {
      range = await dnsTool.getDefaultDhcpRange(network);
    }
    return range;
  }

  async prepareDnsmasqCmd(cmd) {
    fConfig = await Config.getConfig(true);
    const secondaryRange = await this.getDhcpRange("secondary");
    const secondaryRouterIp = sysManager.myIp2();
    const secondaryMask = sysManager.myIpMask2();
    let secondaryDnsServers = sysManager.myDefaultDns().join(',');
    if (interfaceNameServers.secondary && interfaceNameServers.secondary.length != 0) {
      // if secondary dns server is set, use specified dns servers in dhcp response
      secondaryDnsServers = interfaceNameServers.secondary.join(',');
    }

    const alternativeRange = await this.getDhcpRange("alternative");
    const alternativeRouterIp = sysManager.myDefaultGateway();
    const alternativeMask = sysManager.myIpMask();
    let alternativeDnsServers = sysManager.myDefaultDns().join(',');
    if (interfaceNameServers.alternative && interfaceNameServers.alternative.length != 0) {
      // if alternative dns server is set, use specified dns servers in dhcp response
      alternativeDnsServers = interfaceNameServers.alternative.join(',');
    }

    let secondaryLeaseTime = (fConfig.dhcpLeaseTime && fConfig.dhcpLeaseTime.secondary) || (fConfig.dhcp && fConfig.dhcp.leaseTime) || "24h";
    let alternativeLeaseTime = (fConfig.dhcpLeaseTime && fConfig.dhcpLeaseTime.alternative) || (fConfig.dhcp && fConfig.dhcp.leaseTime) || "24h";
    const monitoringInterface = fConfig.monitoringInterface || "eth0";

    if (this.mode === Mode.MODE_DHCP) {
      log.info("DHCP feature is enabled");
      // allocate secondary interface ip to monitored hosts and new hosts
      cmd = util.format("%s --dhcp-range=tag:%s,tag:!unmonitor,%s,%s,%s,%s",
        cmd,
        monitoringInterface,
        secondaryRange.begin,
        secondaryRange.end,
        secondaryMask,
        secondaryLeaseTime
      );

      // allocate primary(alternative) interface ip to unmonitored hosts
      cmd = util.format("%s --dhcp-range=tag:%s,tag:unmonitor,%s,%s,%s,%s",
        cmd,
        monitoringInterface,
        alternativeRange.begin,
        alternativeRange.end,
        alternativeMask,
        alternativeLeaseTime
      );

      // secondary interface ip as router for monitored hosts and new hosts
      cmd = util.format("%s --dhcp-option=tag:%s,tag:!unmonitor,3,%s", cmd, monitoringInterface, secondaryRouterIp);

      // gateway ip as router for unmonitored hosts
      if (alternativeRouterIp) {
        cmd = util.format("%s --dhcp-option=tag:%s,tag:unmonitor,3,%s", cmd, monitoringInterface, alternativeRouterIp);
      }

      cmd = util.format("%s --dhcp-option=tag:%s,tag:!unmonitor,6,%s", cmd, monitoringInterface, secondaryDnsServers);
      cmd = util.format("%s --dhcp-option=tag:%s,tag:unmonitor,6,%s", cmd, monitoringInterface, alternativeDnsServers);
    }

    if (this.mode === Mode.MODE_ROUTER) {
      log.info("Router mode is enabled, firerouter will provide dhcp service.");
    }

    if (this.mode === Mode.MODE_DHCP_SPOOF) {
      log.info("DHCP spoof feature is enabled");
      // allocate primary(alternative) interface ip to all hosts from monitoring interface, no matter it is monitored, unmonitored or new hosts
      cmd = util.format("%s --dhcp-range=tag:%s,%s,%s,%s,%s",
        cmd,
        monitoringInterface,
        alternativeRange.begin,
        alternativeRange.end,
        alternativeMask,
        alternativeLeaseTime
      );

      // Firewalla's ip as router for monitored hosts and new hosts. In case Firewalla's ip is changed, a thorough restart is required
      cmd = util.format("%s --dhcp-option=tag:%s,tag:!unmonitor,3,%s", cmd, monitoringInterface, sysManager.myDefaultWanIp());

      // gateway ip as router for unmonitored hosts
      cmd = util.format("%s --dhcp-option=tag:%s,tag:unmonitor,3,%s", cmd, monitoringInterface, alternativeRouterIp);

      cmd = util.format("%s --dhcp-option=tag:%s,6,%s", cmd, monitoringInterface, alternativeDnsServers);
    }

    return cmd;
  }

  async rawStop() {
    let cmd = null;
    // do not stop dnsmasq if it is managed by firerouter
    if (platform.isFireRouterManaged())
      return;

    cmd = `sudo systemctl stop ${SERVICE_NAME}`;

    log.info(`Command to stop ${SERVICE_NAME}: ${cmd}`);

    try {
      await execFile("sudo", ["systemctl", "stop", SERVICE_NAME]);
    } catch (err) {
      log.error(`Failed to stop ${SERVICE_NAME}`, err);
    }
  }

  // a call that finds a run already pending is merged into it and returns without waiting for it
  async start(skipIptablesUpdate) {
    this.startGate.requestForce();
    await this._queueStart(skipIptablesUpdate);
  }

  _queueStart(skipIptablesUpdate) {
    if (!skipIptablesUpdate)
      this.startNeedsIptablesUpdate = true;
    return this.startJob.exec();
  }

  async _startJob() {
    // read and cleared before the run, so a request that comes in during it is kept for the next one
    const skipIptablesUpdate = !this.startNeedsIptablesUpdate;
    this.startNeedsIptablesUpdate = false;
    return this.startGate.run(() => this._start(skipIptablesUpdate));
  }

  // resolves false when the start failed, or left the iptables rules built on older inputs
  async _start(skipIptablesUpdate) {
    const ok = await lock.acquire("LOCK_DNSMASQ_START", async () => {
      // 0. update resolv.conf
      // 1. update filter (by default only update filter once per configured interval, unless force is true)
      // 2. start dnsmasq service
      // 3. update iptables rule
      log.info("Starting DNSMASQ...");

      await this.updateResolvConf();
      try {
        await this.rawStart();
      } catch (err) {
        log.error('Error when raw start dnsmasq', err);
        return false;
      }

      if (!skipIptablesUpdate) {
        try {
          await this._remove_all_iptables_rules();
          await this._add_all_iptables_rules();
          await this._update_dns_firewalla_rules();
          await this._update_dns_fallback_rules();
        } catch (err) {
          log.error('Error when add iptables rules', err);
          await this._remove_all_iptables_rules();
          log.error("Dnsmasq start is aborted due to failed to add iptables rules");
          return false;
        }
      }

      log.info("DNSMASQ is started successfully");
      return true;
    }).catch((err) => {
      log.error(`Failed to start dnsmasq`, err.message);
      return false;
    });
    return ok && !skipIptablesUpdate;
  }

  async stop() {
    // 1. remove iptables rules
    // 2. stop service
    // optional to remove filter file

    log.info("Stopping DNSMASQ:");
    await this._remove_all_iptables_rules();
    await this.rawStop();
  }

  async applyMode(mode) {
    if (this.mode === mode) {
      log.info("Mode is not changed: " + mode);
      return;
    }
    log.info(`Mode is changed from ${this.mode} to ${mode}`);
    this.mode = mode;
    try {
      await this.start(true); // restart firemasq service, no need to update iptables
    } catch (err) {
      log.error("Failed to restart dnsmasq while enabling " + mode, err);
    }
  }

  // set mode but not apply it, this is invoked before dnsmasq is started
  async setMode(mode) {
    this.mode = mode;
  }

  async verifyDNSConnectivity() {
    const interfaces = sysManager.getMonitoringInterfaces();

    const verificationResults = await Promise.all(interfaces.map(async (intf) => {
      if (!intf || !intf.ip_address || !intf.uuid)
        return { uuid: intf.uuid || '', resolved: false };
      const intfIP = intf.ip_address;
      const uuid = intf.uuid;
      // if there are 3 verification domains and each takes at most 6 seconds to fail the test, it will take 18 seconds to fail the test on one network interface
      const result = await dnsHealth.probeServerOverUDP(intfIP, MASQ_PORT, { srcIP: intfIP, domains: VERIFICATION_DOMAINS });
      if (!result.healthy)
        log.error(`Failed to resolve all domains on ${intfIP}.`, result.error);
      else
        log.debug(`DNS resolution succeeds to ${result.domain} on ${intfIP}`);
      return { uuid, resolved: result.healthy };
    }));

    const result = {};
    for (const { uuid, resolved } of verificationResults) {
      if (!uuid) continue; // skip invalid results
      result[uuid] = resolved;
    }
    return result;
  }

  // check upstream dns connectivity, up status returns true, down returns false.
  async dnsUpstreamConnectivity(intf) {
    for (const domain of VERIFICATION_DOMAINS) {
      const resolver4 = sysManager.myResolver(intf.name);
      const resolver6 = sysManager.myResolver6(intf.name);
      let cmds = [];
      // check all dns servers, if any works normal, return up status
      for (const dnsServer of resolver4) {
        const args = ['-4', 'A', '+short', '+time=3', '+tries=2', `@${dnsServer}`, domain];
        cmds.push({dnsServer, args});
      }
      for (const dnsServer of resolver6) {
        cmds.push({dnsServer, args: ['-6', 'A', '+short', '+time=3', '+tries=2', `@${dnsServer}`, domain]});
      }

      for (const {dnsServer, args} of cmds) {
        log.debug(`DNS upstream check, verifying DNS resolution to ${domain} on ${dnsServer} ...`);
        try {
          let { stdout, stderr } = await execFile('dig', args);
          if (!stdout || !stdout.trim().split('\n').some(line => new Address4(line).isValid())) {
            log.warn(`DNS upstream check, error verifying dns resolution to ${domain} on ${dnsServer}`, stderr, stdout);
          } else {
            // normal dns answer, quick return
            log.info(`DNS upstream check, succeeded to resolve ${domain} on ${dnsServer} to`, stdout && stdout.trim().replace(/\n/g, ','));
            return true;
          }
        } catch (err) {
          // usually fall into catch clause if dns resolution is failed
          log.error(`DNS upstream check, failed to resolve ${domain} on ${dnsServer}`, err.message);
        }
      }
    }
    // no domain resolved, return upstream dns down
    return false;
  }


  async dnsStatusCheck() {
    log.debug("Keep-alive checking dnsmasq status")
    let checkResult = await this.verifyDNSConnectivity() || {};
    let needRestart = false;

    for (const uuid in checkResult) {
      // use lock to prevent concurrent changes to neworkFailCountMap and iptables operations on the same network
      await lock.acquire(`LOCK_DNS_CHECK_${uuid}`, async () => {
        const intf = sysManager.getInterfaceViaUUID(uuid);
        if (this.networkFailCountMap[uuid] === undefined || !intf) {
          log.warn(`Network uuid ${uuid} in dns status check result is not found`);
          return;
        }
        if (checkResult[uuid] === true) {
          if (this.networkFailCountMap[uuid] > 2) {
            log.info(`DNS of network ${intf.name} is restored, add back DNS redirect rules ...`);
            await this._manipulate_ipv4_iptables_rule(intf, '-A');
            await this._remove_conntrack_entries(intf, 4);
            await this._manipulate_ipv6_iptables_rule(intf, '-A');
            await this._remove_conntrack_entries(intf, 6);
          }
          this.networkFailCountMap[uuid] = 0;
        } else {
          // check upstream dns status, if down then DO NOT restart dnsmasq
          const upstreamDNSUP = await this.dnsUpstreamConnectivity(intf);
          if (!upstreamDNSUP){
            log.info(`${intf.name}: Upstream DNS status down(status up=${upstreamDNSUP}). NOT removing redirect rules` );
            return;
          }

          this.networkFailCountMap[uuid]++;
          if (this.networkFailCountMap[uuid] > 2) {
            needRestart = true;
            log.warn(`DNS of network ${intf.name} is unreachable, remove DNS redirect rules ...`);
            await this._manipulate_ipv4_iptables_rule(intf, '-D');
            // only remove conntrack entries once on status change
            if (this.networkFailCountMap[uuid] == 3)
              await this._remove_conntrack_entries(intf, 4);
            await this._manipulate_ipv6_iptables_rule(intf, '-D');
            if (this.networkFailCountMap[uuid] == 3)
              await this._remove_conntrack_entries(intf, 6);
          }
        }
      }).catch((err) => {
        log.error(`Failed to apply DNS redirect rules based on status check result on network ${uuid}`, err.message);
      });
    }

    if (needRestart) {
      this.scheduleRestartDNSService(true, true);
    }
  }

  async cleanUpLeftoverConfig() {
    try {
      await execFile("mkdir", ["-p", FILTER_DIR]).catch((err) => {
        log.error(`Failed to create ${FILTER_DIR}`, err);
      });
      const dirs = [FILTER_DIR, LEGACY_FILTER_DIR, HOSTS_DIR];

      const cleanDir = (async (dir) => {
        const dirExists = await fs.accessAsync(dir, fs.constants.F_OK).then(() => true).catch(() => false);
        if (!dirExists)
          return;

        const files = await fs.readdirAsync(dir);
        await Promise.all(files.map(async (filename) => {
          const filePath = `${dir}/${filename}`;

          try {
            const fileStat = await fs.statAsync(filePath);
            if (fileStat.isFile()) {
              await fileRemove(filePath).catch((err) => {
                log.error(`Failed to remove ${filePath}, err:`, err);
              });
            }
            if (fileStat.isDirectory()) {
              await cleanDir(filePath);
            }
          } catch (err) {
            log.info(`File ${filePath} not exist`);
          }
        }));
      });

      for (let dir of dirs) {
        await cleanDir(dir);
      }
      // remove legacy hosts folder/file
      if (platform.isFireRouterManaged()) {
        await fsp.rmdir(ROUTER_DHCP_PATH + '/hosts/', { recursive: true }).catch(err => {
          if (err.code == 'ENOENT') return
          else log.error(err)
        })
      } else {
        await fileRemove(f.getRuntimeInfoFolder() + "/dnsmasq-hosts").catch(err => {
          log.error(err)
        })
      }

      log.info("clean up cleanUpLeftoverConfig");
      await rclient.unlinkAsync('dnsmasq:conf');
      // always allow verification domains in case they are accidentally blocked and cause self check failure
      await this.writeConfig(VERIFICATION_WHILELIST_PATH, VERIFICATION_DOMAINS.map(d => `server-high=/${d}/#`)).catch((err) => {
        log.error(`Failed to generate verification domains whitelist config`, err.message);
      });
      // add default wan tag on all devices, which is a necessary condition in dns features, i.e. unbound, doh, family-protect, it can be denied in vpn client routes
      await this.writeConfig(`${FILTER_DIR}/default_wan.conf`, `mac-address-tag=%FF:FF:FF:FF:FF:FF$${Constants.DNS_DEFAULT_WAN_TAG}`).catch((err) => {});
    } catch (err) {
      log.error("Failed to clean up leftover config", err);
    }
  }

  async throttleUpdatingConf(filePath, data) {
    const cooldown = 5 * 1000;
    if (this.throttleTimer[filePath]) {
      clearTimeout(this.throttleTimer[filePath])
    }
    this.throttleTimer[filePath] = setTimeout(async () => {
      log.info(`Going to update ${filePath}`)
      await this.writeConfig(filePath, data);
      this.scheduleRestartDNSService();
    }, cooldown)
  }

  // `find <path>` (no -L) never follows symlinks, including on the starting
  // path itself, so any fs errno here (ENOENT, EACCES, ELOOP, ...) is treated
  // like "find" hitting nothing it can traverse: contribute no files rather
  // than aborting the whole checkConfsChange() call.
  _isRecoverableFsError(err) {
    return err && typeof err.code === 'string';
  }

  async _expandCheckConfsRoots(pathSpec) {
    if (!pathSpec.includes('*'))
      return [pathSpec];

    if (pathSpec.endsWith('/*')) {
      const parentDir = pathSpec.slice(0, -2);
      try {
        // matches dnsmasq's own conf-dir/addn-hosts directory scan, which
        // skips dotfile entries (option.c) rather than loading them
        return (await fsp.readdir(parentDir))
          .filter(entry => !entry.startsWith('.'))
          .map(entry => pathModule.join(parentDir, entry));
      } catch (err) {
        if (this._isRecoverableFsError(err))
          return [];
        throw err;
      }
    }

    if (pathSpec.endsWith('*')) {
      const prefixPath = pathSpec.slice(0, -1);
      const parentDir = pathModule.dirname(prefixPath);
      const prefix = pathModule.basename(prefixPath);
      try {
        return (await fsp.readdir(parentDir))
          .filter(entry => entry.startsWith(prefix))
          .map(entry => pathModule.join(parentDir, entry));
      } catch (err) {
        if (this._isRecoverableFsError(err))
          return [];
        throw err;
      }
    }

    throw new Error(`Unsupported checkConfsChange path pattern: ${pathSpec}`);
  }

  async _collectCheckConfsFiles(rootPath, files) {
    let stat;
    try {
      stat = await fsp.lstat(rootPath);
    } catch (err) {
      if (this._isRecoverableFsError(err))
        return;
      throw err;
    }

    // matches `find <path> -type f` (default -P mode): symlinks are type
    // 'l', never 'f', and are not followed into even as the starting path
    if (stat.isSymbolicLink())
      return;

    if (stat.isFile()) {
      files.push(rootPath);
      return;
    }

    if (!stat.isDirectory())
      return;

    await this._walkCheckConfsDir(rootPath, files);
  }

  async _walkCheckConfsDir(dirPath, files) {
    let entries;
    try {
      entries = await fsp.readdir(dirPath, { withFileTypes: true });
    } catch (err) {
      if (this._isRecoverableFsError(err))
        return;
      throw err;
    }

    for (const entry of entries) {
      // matches dnsmasq's own conf-dir/addn-hosts directory scan, which
      // skips dotfile entries (option.c) rather than loading them
      if (entry.name.startsWith('.'))
        continue;

      // dirent type comes from the directory entry itself (no extra stat
      // syscall) and, like `find` without -L, never follows symlinks
      if (entry.isSymbolicLink())
        continue;

      const entryPath = pathModule.join(dirPath, entry.name);
      if (entry.isDirectory())
        await this._walkCheckConfsDir(entryPath, files);
      else if (entry.isFile())
        files.push(entryPath);
      else
        log.warn(`Skipping non-file, non-directory entry in ${dirPath}: ${entry.name}`);
    }
  }

  async _hashCheckConfsGroup(pathSpec) {
    const roots = await this._expandCheckConfsRoots(pathSpec);
    const files = [];
    for (const rootPath of roots)
      await this._collectCheckConfsFiles(rootPath, files);

    files.sort();

    const hash = crypto.createHash('md5');
    for (const file of files) {
      hash.update(file);
      hash.update('\n');
      try {
        // a failed read (file deleted mid-scan, permission error, ...) maps
        // to `cat` failing silently to stdout in the old shell pipeline:
        // the path + empty content + trailing separator are still hashed
        hash.update(await fsp.readFile(file));
      } catch (err) {
        if (!this._isRecoverableFsError(err))
          throw err;
      }
      hash.update('\n');
    }

    return hash.digest('hex');
  }

  async checkConfsChange(dnsmasqConfKey = "dnsmasq:conf", paths = [`${FILTER_DIR}*`, resolvFile, startScriptFile, configFile]) {
    try {
      let md5sumNow = '';
      for (const confs of paths)
        md5sumNow += await this._hashCheckConfsGroup(confs);
      const md5sumBefore = await rclient.getAsync(dnsmasqConfKey);
      if (md5sumNow != md5sumBefore) {
        log.verbose(`dnsmasq confs ${dnsmasqConfKey} md5sum, before: ${md5sumBefore} now: ${md5sumNow}`)
        await rclient.setAsync(dnsmasqConfKey, md5sumNow);
        return true;
      }
      return false;
    } catch (error) {
      log.info(`Get dnsmasq confs md5summ error`, error)
      return true;
    }
  }

  // mac and ip could each be a string or an array
  // return deleted lines
  async deleteLeaseRecord(mac, ip) {
    if ((!mac || !mac.length) && (!ip || !ip.length))
      return [];
    const leaseFile = platform.getDnsmasqLeaseFilePath();
    const macRegex = !mac || !mac.length ? '[0-9a-f:]{17}'
      : Array.isArray(mac) ? `(${mac.map(m => m.toLowerCase()).join('|')})` : mac.toLowerCase()
    // dots escaped and the space after the address required, so 192.0.2.1 cannot match 192.0.2.10
    const ipRegex = !ip || !ip.length ? '' : `(${[].concat(ip).map(i => i.replace(/\./g, '\\.')).join('|')}) `
    const regex = `^[0-9]+ ${macRegex} ${ipRegex}`
    log.debug('lease file sed regex', regex)
    return await lock.acquire(LOCK_LEASE_FILE, async () => {
      // https://unix.stackexchange.com/questions/108335/printing-and-deleting-the-first-line-of-a-file-using-sed#comment1121396_442370
      // delete and write to stdout at the same time
      const result = await execFile("sudo", ["sed", "-i", "-r", "-e", `/${regex}/{w /dev/stdout`, "-e", "d}", leaseFile]).catch(err => {
        log.error(`Failed to remove lease record of ${mac} from ${leaseFile}`, err.message);
      })
      // set after the sed, so a restart that started before it cannot clear the flag. An empty result
      // still counts: after an earlier `sed -i` dnsmasq may hold records the file no longer has
      this.leaseCleanupPending = true
      return _.get(result, 'stdout', '').split('\n').filter(line => line.length).map(line => {
        const column = line.split(' ')
        return {
          ts: Number(column[0]),
          mac: column[1].toUpperCase(),
          ip: column[2],
          name: column.slice(3, -1).join(' ')
        }
      })
    })
  }

  // whether the lease file, as columns grouped by IP, gives any of these IPs to a MAC other than this one
  leaseHeldByOtherMac(mac, ips, leases) {
    return ips.some(ip => (leases[ip] || []).some(column => column[1].toUpperCase() !== mac.toUpperCase()))
  }

  async readLeaseFileLines() {
    const leaseFilePath = platform.getDnsmasqLeaseFilePath();

    return lock.acquire(LOCK_LEASE_FILE, async () => {
      return fsp.readFile(leaseFilePath, {encoding: "utf8"})
        .then(content => content.trim().split('\n'))
        .catch((err) => {
          log.error(`Failed to read DHCP lease file ${leaseFilePath}`, err.message);
          return []
        })
    })
  }

  async getCounterInfo() {
    return this.counter;
  }

  async searchDnsmasq(target) {
    let matchedDnsmasqs = [];
    const addrPort = target.split(":");
    const domain = addrPort[0];
    let waitSearch = [];
    const splited = domain.split(".");
    for (let i = splited.length; i--; i > 0) {
      waitSearch.push(splited.join("."));
      splited.shift();
    }
    const hashedDomains = flowUtil.hashHost(target, { keepOriginal: true });

    const dirs = [FILTER_DIR, ...Constants.SWITCHED_RULE_PURPOSES.map(p => this.getPurposeFilterDir(p)), LOCAL_FILTER_DIR];
    for (let dir of dirs) {
      const dirExists = await fs.accessAsync(dir, fs.constants.F_OK).then(() => true).catch(() => false);
      if (!dirExists)
        continue;

      const files = await fs.readdirAsync(dir);
      await Promise.all(files.map(async (filename) => {
        const filePath = `${dir}/${filename}`;
        try {
          const fileStat = await fs.statAsync(filePath);
          if (fileStat.isFile()) {
            let match = false;
            let content = await fs.readFileAsync(filePath, { encoding: 'utf8' });
            if (content.indexOf("hash-address=/") > -1) {
              for (const hdn of hashedDomains) {
                if (content.indexOf("hash-address=/" + hdn[2] + "/") > -1) {
                  match = true;
                  break;
                }
              }
            } else {
              for (const currentTxt of waitSearch) {
                // matches every literal-address directive, not just plain
                // address=: address-high=, address-uhigh= and address-ip-only=
                // do not contain "address=/" as a substring
                if (new RegExp(`^\\s*address[a-z-]*=/${_.escapeRegExp(currentTxt)}/`, "m").test(content)) {
                  match = true;
                  break;
                }
              }
            }

            if (match) {
              let featureName = filename;
              if (filename.startsWith("adblock_")) {
                featureName = 'adblock';
              } else if (filename.startsWith("safe_search")) {
                featureName = 'safe_search';
              } else if (filename.startsWith("box_alias")) {
                featureName = 'box_alias';
              } else if (filename.startsWith("policy_")) {
                featureName = 'policy';
              } else if (filename.indexOf("_block.conf") > -1) {
                featureName = 'policy';
              }
              matchedDnsmasqs.push(featureName);
            }
          }
        } catch (err) {
          log.info(`File ${filePath} not exist`);
        }
      }));
    }

    return _.uniqWith(matchedDnsmasqs, _.isEqual);
  }

  // TODO: hosts files are built with host policies, see writeHostsFile()
  // this should be re-implemented without reading hosts files
  async getDhcpPoolUsage() {
    if (!platform.isFireRouterManaged())
      return null;
    const stats = {};
    // first extract dhcp range of networks that have dhcp enabled
    const FireRouter = require('../../net2/FireRouter.js');
    const routerConfig = await FireRouter.getConfig(false);
    const dhcpConfig = routerConfig && routerConfig.dhcp;
    if (_.isEmpty(dhcpConfig))
      return stats;
    for (const intf of sysManager.getMonitoringInterfaces()) {
      if (dhcpConfig[intf] && !_.isEmpty(dhcpConfig[intf].range))
        stats[intf] = {
          from: dhcpConfig[intf].range.from,
          to: dhcpConfig[intf].range.to,
          reservedIPsInRange: 0,
          reservedIPsOutOfRange: 0,
          dynamicIPs: 0
        };
    }
    // then extract reserved IPs, they cannot be dynamically allocated to other devices
    const files = await fsp.readdir(HOSTFILE_PATH).catch(err => {
      if (err.code == 'ENOENT') return
      else log.error('Error reading DHCP hosts folder:', err)
      return []
    })

    const reservedIPs = []
    for (const file of files) try {
      let lines = await fsp.readFile(HOSTFILE_PATH + file, {encoding: "utf8"})
      lines = lines.trim().split('\n')
      const ipSegments = lines.map(line => line.split(',')[2]).filter(ip => !_.isEmpty(ip));
      for (const reservedIP of ipSegments) {
        const addr4 = new Address4(reservedIP);
        if (addr4.isValid()) {
          reservedIPs.push(reservedIP)
          const iface = sysManager.getInterfaceViaIP4(reservedIP);
          if (iface && iface.name) {
            const intf = iface.name;
            if (!stats[intf]) {
              continue;
            }
            const addr4bn = addr4.bigInteger();
            const from = stats[intf].from;
            const to = stats[intf].to;
            if (addr4bn.compareTo(new Address4(from).bigInteger()) >= 0 && addr4bn.compareTo(new Address4(to).bigInteger()) <= 0)
              stats[intf].reservedIPsInRange++;
            else
              stats[intf].reservedIPsOutOfRange++;
          }
        }
      }
    } catch(err) {
      log.error(`Failed to read DHCP hosts file ${file}`, err.message);
    }
    // then extract dynamic IPs, and put them together with reserved IPs in stats
    const lines = await this.readLeaseFileLines();
    for (const line of lines) {
      const phrases = line.split(' ');
      if (!_.isEmpty(phrases)) {
        const ip4 = phrases[2];
        if (net.isIPv4(ip4)) {
          const iface = sysManager.getInterfaceViaIP4(ip4);
          if (iface && iface.name) {
            const intf = iface.name;
            if (!stats[intf]) {
              continue;
            }
            if (!reservedIPs.includes(ip4))
              stats[intf].dynamicIPs++;
          }
        }
      }
    }
    return stats;
  }
};
