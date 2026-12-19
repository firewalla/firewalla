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
const { exec, execFile } = require('child-process-promise');
const log = require('../../net2/logger.js')(__filename);
const fc = require('../../net2/config.js');
const f = require('../../net2/Firewalla.js');
const fs = require('fs');
const Promise = require('bluebird');
Promise.promisifyAll(fs);
const sem = require('../../sensor/SensorEventManager.js').getInstance();
const _ = require('lodash');
const sclient = require('../../util/redis_manager.js').getSubscriptionClient();
const vpnClientEnforcer = require('./VPNClientEnforcer.js');
const routing = require('../routing/routing.js');
const { Rule } = require('../../net2/Iptables.js');
const iptc = require('../../control/IptablesControl.js');
const { Address4, Address6 } = require('ip-address');
const validator = require('validator');
const { buildDigArgs, DEFAULT_TIMEOUT: DIG_TIMEOUT, DEFAULT_TRIES: DIG_TRIES } = require('../../util/DNSUpstreamHealthCheck.js');
const sysManager = require('../../net2/SysManager');
const ipTool = require('ip');
const Ipset = require('../../net2/Ipset.js');
const PlatformLoader = require('../../platform/PlatformLoader.js');
const { rclient } = require('../../util/redis_manager.js');
const Constants = require('../../net2/Constants.js');
const AsyncLock = require('../../vendor_lib/async-lock');
const lock = new AsyncLock();
const platform = PlatformLoader.getPlatform()
const fireRouter = require('../../net2/FireRouter.js');
const scheduler = require('../../util/scheduler.js');
const envCreatedMap = {};
const INTERNET_ON_OFF_THRESHOLD = 2; // consecutive failed checks to take the internet as down
const INTERNET_OFF_ON_THRESHOLD = 2; // consecutive good checks to take it as up again
const INTERNET_UNKNOWN_THRESHOLD = 5; // consecutive checks that could not tell, before the link alone is taken as the verdict
const INTERNET_TEST_IPS = ["1.1.1.1", "8.8.8.8", "9.9.9.9"];
const PING_TEST_MAX_COUNT = 8;
const DEFAULT_PING_LOSS_RATE = 50;
const START_PING_TEST_COUNT = 3; // the check after a start only has to tell a tunnel that works from one that does not
const PING_TEST_TIMEOUT = 12000;
// curl gives up after -m 5 itself, this only ends a wrapper that hangs
const CURL_TEST_TIMEOUT = 10000;
// a dig that gets no reply ends by itself after DIG_TRIES x DIG_TIMEOUT seconds with exit 9, the kill only has to come after that
const DNS_TEST_TIMEOUT = (DIG_TIMEOUT * DIG_TRIES + 4) * 1000;
const DEFAULT_DNS_TEST_DOMAIN = "github.com";

const instances = {};

class VPNClient {
  constructor(options) {
    const profileId = options.profileId;
    this.isFirstLaunch = true; // should be only true when first created
    if (!profileId)
      return null;
    if (!instances[profileId]) {
      instances[profileId] = this;
      this.profileId = profileId;
      if (f.isMain()) {
        this._preferredRoutesSuspended = false;
        this._resetProbeCounters();
        this.hookLinkStateChange();
        this.hookSettingsChange();

        setInterval(() => {
          this._checkConnectivity().catch((err) => {
            log.error(`Failed to check connectivity on VPN client ${this.profileId}`, err.message);
          });
        }, 30000);

        if (this._getRedisRouteUpdateMessageChannel()) {
          const channel = this._getRedisRouteUpdateMessageChannel();
          sclient.on("message", (c, message) => {
            if (c === channel && message === this.profileId) {
              this._handleRouteUpdated().catch((err) => {
                log.error(`Failed to handle route update of VPN client ${this.profileId}`, err.message);
              });
            }
          });
          sclient.subscribe(channel);
        }
      }
    }
    return instances[profileId];
  }

  // a route update only says the tunnel is back (openvpn reconnected by itself), so the internet keeps its last verdict until the next check
  async _handleRouteUpdated() {
    log.info(`VPN client ${this.profileId} route is updated, will refresh routes ...`);
    this._scheduleRefreshRoutes();
    if (!this._started)
      return;
    let internet = true;
    if (this._isInternetProbed()) {
      const lastInternet = await this._getCachedInternetState();
      if (lastInternet !== null)
        internet = lastInternet;
    }
    // stop() may have run while the cache was read
    if (!this._started)
      return;
    sem.emitEvent({
      type: "link_state_change",
      profileId: this.profileId,
      link: true,
      internet,
      routeUpdated: true,
      suppressEventLogging: true,
    });
  }

  // Explicit routes and groups can send traffic through a Direct client.
  _isInternetProbed() {
    const VirtWanGroup = require('../../net2/VirtWanGroup.js');
    return Boolean(this.settings.overrideDefaultRoute) || this.settings.autoFallbackOnInternetLoss === true ||
      VirtWanGroup.hasMember(this.profileId);
  }

  // A group member is no exception: a rule aimed at the member itself is not covered by the group. An unknown verdict keeps the link usable.
  async isPreferredRouteAvailable(internet) {
    if (this.settings.autoFallbackOnInternetLoss !== true)
      return true;
    if (internet === undefined)
      internet = await this._getCachedInternetState();
    return internet !== false;
  }

  static getInstance(profileId) {
    if (instances.hasOwnProperty(profileId))
      return instances[profileId];
    else
      return null;
  }

  static async getVPNProfilesForInit() {
    const types = ["openvpn", "wireguard", "amneziawg", "ssl", "zerotier", "nebula", "trojan", "clash", "hysteria", "gost", "ipsec", "ts"];
    const results = {}
    await Promise.all(types.map(async (type) => {
      const c = this.getClass(type);
      if (c) {
        let profiles = [];
        const profileIds = await c.listProfileIds();
        Array.prototype.push.apply(profiles, await Promise.all(profileIds.map(profileId => new c({ profileId: profileId }).getAttributes())));
        results[c.getKeyNameForInit()] = profiles;
      }
    }));
    return results
  }

  static getClass(type) {
    if (!type) {
      throw new Error("type should be specified");
    }
    switch (type) {
      case "openvpn": {
        return require('./OpenVPNClient.js');
      }
      case "wireguard": {
        return require('./WGVPNClient.js');
      }
      case "amneziawg": {
        return require('./AmneziaWGVPNClient.js');
      }
      case "ssl": {
        if (platform.isDockerSupported()) {
          return require('./docker/OCDockerClient.js');
        } else {
          return require('./OCVPNClient.js');
        }
      }
      //case "ssl": {
      //  return require('./OCVPNClient.js');
      //}
      case "zerotier": {
        return require('./docker/ZTDockerClient.js');
      }
      case "trojan": {
        return require('./docker/TrojanDockerClient.js');
      }
      case "nebula": {
        return require('./docker/NebulaDockerClient.js');
      }
      case "ipsec": {
        return require('./docker/IPSecDockerClient.js');
      }
      case "clash": {
        return require('./docker/ClashDockerClient.js');
      }
      case "hysteria": {
        return require('./docker/HysteriaDockerClient.js');
      }
      case "gost": {
        return require('./docker/GostDockerClient.js');
      }
      case "ts": {
        return require('./docker/TSDockerClient.js');
      }
      default:
        throw new Error(`Unrecognized VPN client type: ${type}`);
    }
  }

  _getRedisRouteUpdateMessageChannel() {
    return null;
  }

  static getProtocol() {
    return null;
  }

  static getKeyNameForInit() {
    return "";
  }

  static getDnsMarkTag(profileId) {
    return `vc_${profileId}`;
  }

  async getVpnIP4s() {
    return null;
  }

  async getVpnIP6s() {
    return null;
  }

  _getDnsmasqConfigPath() {
    return `${f.getUserConfigFolder()}/dnsmasq/vc_${this.profileId}.conf`;
  }

  _getDnsmasqRouteConfigPath(routeType = "hard") {
    return `${f.getUserConfigFolder()}/dnsmasq/vc_${this.profileId}_${routeType}.conf`;
  }

  _getDnsmasqPBRRouteConfigPath(routeType = "hard") {
    return `${f.getUserConfigFolder()}/dnsmasq/vc_pbr_${this.profileId}_${routeType}.conf`;
  }

  _scheduleRefreshRoutes() {
    if (this.refreshRoutesTask)
      clearTimeout(this.refreshRoutesTask);
    this.refreshRoutesTask = setTimeout(() => {
      this._refreshRoutes().catch((err) => {
        log.error(`Failed to refresh routes on VPN client ${this.profileId}`, err.message, err.stack);
      });
    }, 3000);
  }

  async _bypassDNSRedirect() {
    const chain = VPNClient.getDNSRedirectChainName(this.profileId);
    const rtId = await vpnClientEnforcer.getRtId(this.getInterfaceName());
    await iptc.addRule(new Rule('nat').chn(chain).opr('-F'));
    await iptc.addRule(new Rule('nat').fam(6).chn(chain).opr('-F'));

    for (const fam of [4, 6]) {
      const tcpCmd = new Rule('nat').fam(fam).chn(chain).mark(rtId, routing.MASK_VC).pro('tcp').dport('53').jmp('ACCEPT').opr('-I');
      await iptc.addRule(tcpCmd);
      await iptc.addRule(tcpCmd.pro('udp'));
    }
  }

  async _updateDNSRedirectChain() {
    const dnsServers = await this._getDNSServers() || [];
    log.verbose("Updating dns redirect chain on servers:", dnsServers);

    const chain = VPNClient.getDNSRedirectChainName(this.profileId);
    const rtId = await vpnClientEnforcer.getRtId(this.getInterfaceName());
    await iptc.addRule(new Rule('nat').chn(chain).opr('-F'));
    await iptc.addRule(new Rule('nat').fam(6).chn(chain).opr('-F'));
    
    for (let i in dnsServers) {
      const dnsServer = dnsServers[i];
      const fam = net.isIP(dnsServer);
      if (!fam) continue
      // round robin rule for multiple dns servers
      const tcpRule = new Rule('nat').fam(fam).chn(chain).mark(rtId, routing.MASK_VC).pro('tcp').dport('53').dnat(dnsServer).opr('-I');
      // no need to use statistic module for the first rule
      if (Number(i) != 0)
        tcpRule.mdl('statistic', `--mode nth --every ${Number(i) + 1} --packet 0`);
      await iptc.addRule(tcpRule);
      await iptc.addRule(tcpRule.pro('udp'));
    }
  }

  async isSNATNeeded() {
    return true;
  }

  async _populatePBRRouteIpset(hard, rtIdHex) {
    const name = VPNClient.getPBRRouteIpsetName(this.profileId, hard);
    const options = { skbmark: `0x${rtIdHex}/${routing.MASK_ALL}` };
    await Ipset.add(name, Ipset.CONSTANTS.IPSET_MATCH_ALL_SET4, options);
    await Ipset.add(name, Ipset.CONSTANTS.IPSET_MATCH_ALL_SET6, options);
  }

  // Suspend only the match-all and DNS entries of the hard set, never flush it: it also holds the VPN subnets.
  // A strict client keeps the set as its kill switch, and a Direct client has nothing to suspend.
  async _syncApplyToRoutes(rtId, suspend) {
    if (this.settings.strictVPN)
      return;
    const override = Boolean(this.settings.overrideDefaultRoute);
    const suspended = suspend && override;
    if (!rtId && !suspended)
      return;
    const name = VPNClient.getRouteIpsetName(this.profileId);
    const options = { skbmark: `0x${Number(rtId).toString(16)}/${routing.MASK_ALL}` };
    const dns = Boolean(rtId) && !suspended && Boolean(this.settings.routeDNS);
    const all = Boolean(rtId) && !suspended && override;
    const entries = [[Ipset.CONSTANTS.IPSET_MATCH_DNS_PORT_SET, dns], [Ipset.CONSTANTS.IPSET_MATCH_ALL_SET4, all], [Ipset.CONSTANTS.IPSET_MATCH_ALL_SET6, all]];
    for (const [entry, add] of entries)
      await (add ? Ipset.add(name, entry, options) : Ipset.del(name, entry));
    await (dns ? this._enableDNSRoute("hard") : this._disableDNSRoute("hard"));
  }

  // A reconnect or settings refresh must not repopulate a suspended Preferred route.
  async _syncPreferredRoutes({ internet, refresh = false, rtId }) {
    await lock.acquire(`VC_PREFERRED_${this.profileId}`, async () => {
      const suspend = !await this.isPreferredRouteAvailable(internet);
      if (!this._started || (!refresh && suspend === this._preferredRoutesSuspended))
        return;
      if (!suspend && !refresh)
        return this._scheduleRefreshRoutes();

      // Retry a partial update on the next settled verdict, even if the verdict changes.
      this._preferredRoutesSuspended = null;
      await this._syncApplyToRoutes(rtId, suspend);
      if (suspend) {
        await this._clearSoftRoutes(true);
      } else if (rtId) {
        // PBR DNS is independent of routeDNS. Hard PBR belongs to _prepareRoutes.
        await this._populatePBRRouteIpset(false, Number(rtId).toString(16));
        await this._enablePBRDNSRoute("soft");
      } else {
        await this._disablePBRDNSRoute("soft");
      }
      this._preferredRoutesSuspended = suspend;
    });
  }

  async _refreshRoutes() {
    if (!this._started)
      return;
    const settings = await this.loadSettings();
    const isUp = await this._isLinkUp();
    if (!isUp) {
      if (!settings.strictVPN) {
        await this._resetRouteMarkInRedis();
      }
      log.error(`VPN client ${this.profileId} is not up, skip refreshing routes`);
      return;
    }
    const remoteIP = await this._getRemoteIP();
    const remoteIP6 = await this._getRemoteIP6();
    const localIP6 = await this._getLocalIP6();
    const intf = this.getInterfaceName();
    const snatNeeded = await this.isSNATNeeded();
    let baseRule = new Rule('nat').chn('FW_VC_SNAT').jmp('RETURN')
    if (settings.c2sSNATDisabled) {
      await iptc.addRule(baseRule.clone().set(VPNClient.getNetIpsetName(this.profileId, 4), 'dst').opr('-I'))
      await iptc.addRule(baseRule.clone().fam(6).set(VPNClient.getNetIpsetName(this.profileId, 6), 'dst').opr('-I'))
    } else {
      await iptc.addRule(baseRule.clone().set(VPNClient.getNetIpsetName(this.profileId, 4), 'dst').opr('-D'))
      await iptc.addRule(baseRule.clone().fam(6).set(VPNClient.getNetIpsetName(this.profileId, 6), 'dst').opr('-D'))
    }
    if (snatNeeded) {
      baseRule = new Rule('nat').chn('FW_VC_SNAT').oif(intf).jmp('MASQUERADE')
      await iptc.addRule(baseRule)
      await iptc.addRule(baseRule.fam(6))
    }
    log.verbose(`Refresh VPN client routes for ${this.profileId}, remote: ${remoteIP}, intf: ${intf}`);
    // remove routes from main table which is inserted by VPN client automatically,
    // otherwise tunnel will be enabled globally
    await routing.removeRouteFromTable("0.0.0.0/1", remoteIP, intf, "main").catch((err) => { log.verbose("No need to remove 0.0.0.0/1 for " + this.profileId) });
    await routing.removeRouteFromTable("128.0.0.0/1", remoteIP, intf, "main").catch((err) => { log.verbose("No need to remove 128.0.0.0/1 for " + this.profileId) });
    await routing.removeRouteFromTable("default", remoteIP, intf, "main").catch((err) => { log.verbose("No need to remove default route for " + this.profileId) });
    if (localIP6) {
      await routing.flushRoutingTable("main", intf, "boot", 6).catch((err) => { log.verbose("No need to remove IPv6 routes for " + this.profileId) });
      await routing.removeRouteFromTable("default", remoteIP, intf, "main", null, 6).catch((err) => { log.verbose("No need to remove IPv6 default route for " + this.profileId) });
    }
    const routedSubnets = await this.getEffectiveRoutedSubnets();
    const bypassSubnets = await this.getBypassSubnets();
    const dnsServers = await this._getDNSServers() || [];

    if (routedSubnets.length)
      log.info(`Adding routes for vpn ${this.profileId}`, routedSubnets);
    if (bypassSubnets.length)
      log.info(`Adding throw routes for vpn ${this.profileId}`, bypassSubnets);
    // always add default route into VPN client's routing table, the switch is implemented in ipset, so no need to implement it in routing tables
    await vpnClientEnforcer.enforceVPNClientRoutes(remoteIP, remoteIP6, intf, routedSubnets, bypassSubnets, dnsServers, true, Boolean(localIP6));
    // loosen reverse path filter
    await execFile("sudo", ["sysctl", "-w", `net.ipv4.conf.${intf}.rp_filter=2`]).catch((err) => { });
    const rtId = await vpnClientEnforcer.getRtId(this.getInterfaceName());
    const rtIdHex = rtId && Number(rtId).toString(16);
    await VPNClient.ensureCreateEnforcementEnv(this.profileId);

    await this._setRouteMarkInRedis();

    if (settings.noDNSBooster === true) {
      await this._bypassDNSRedirect();
    } else {
      await this._updateDNSRedirectChain();
    }

    const DNSMASQ = require('../dnsmasq/dnsmasq.js');
    const dnsmasq = new DNSMASQ();
    const dnsRedirectChain = VPNClient.getDNSRedirectChainName(this.profileId);
    // enforce vpn client config in dnsmasq
    const dnsmasqEntries = [`mark=${rtId}$${VPNClient.getDnsMarkTag(this.profileId)}$*!${Constants.DNS_DEFAULT_WAN_TAG}`];
    if (dnsServers.length > 0)
      dnsmasqEntries.push(`server=${dnsServers[0]}$${VPNClient.getDnsMarkTag(this.profileId)}$*!${Constants.DNS_DEFAULT_WAN_TAG}`);
    await dnsmasq.writeConfig(this._getDnsmasqConfigPath(), dnsmasqEntries).catch((err) => { });
    // redirect dns to vpn channel
    if (settings.routeDNS) {
      if (rtId) {
        await Ipset.add(VPNClient.getRouteIpsetName(this.profileId, false), Ipset.CONSTANTS.IPSET_MATCH_DNS_PORT_SET, { skbmark: `0x${rtIdHex}/${routing.MASK_ALL}` })
        await this._enableDNSRoute("soft");
      }
      if (dnsServers.length > 0) {
        await vpnClientEnforcer.enforceDNSRedirect(this.getInterfaceName(), dnsServers, dnsRedirectChain);
      }
      dnsmasq.scheduleRestartDNSService();
    } else {
      await Ipset.del(VPNClient.getRouteIpsetName(this.profileId, false), Ipset.CONSTANTS.IPSET_MATCH_DNS_PORT_SET)
      if (dnsServers.length > 0)
        await vpnClientEnforcer.unenforceDNSRedirect(this.getInterfaceName(), dnsServers, dnsRedirectChain);
      await this._disableDNSRoute("soft");
      if (settings.strictVPN)
        await this._disableDNSRoute("hard");
      dnsmasq.scheduleRestartDNSService();
    }
    if (settings.overrideDefaultRoute) {
      if (rtId) {
        await Ipset.add(VPNClient.getRouteIpsetName(this.profileId, false), Ipset.CONSTANTS.IPSET_MATCH_ALL_SET4, { skbmark: `0x${rtIdHex}/${routing.MASK_ALL}` })
        await Ipset.add(VPNClient.getRouteIpsetName(this.profileId, false), Ipset.CONSTANTS.IPSET_MATCH_ALL_SET6, { skbmark: `0x${rtIdHex}/${routing.MASK_ALL}` })
      }
    } else {
      await Ipset.del(VPNClient.getRouteIpsetName(this.profileId, false), Ipset.CONSTANTS.IPSET_MATCH_ALL_SET4)
      await Ipset.del(VPNClient.getRouteIpsetName(this.profileId, false), Ipset.CONSTANTS.IPSET_MATCH_ALL_SET6)
      if (settings.strictVPN) {
        await Ipset.del(VPNClient.getRouteIpsetName(this.profileId), Ipset.CONSTANTS.IPSET_MATCH_ALL_SET4)
        await Ipset.del(VPNClient.getRouteIpsetName(this.profileId), Ipset.CONSTANTS.IPSET_MATCH_ALL_SET6)
      }
    }
    // the hard set entries of a client without strictVPN are written in _syncPreferredRoutes, with the fallback applied
    await this._syncPreferredRoutes({ refresh: true, rtId }).catch(err => {
      log.error(`Failed to refresh Preferred routes for VPN client ${this.profileId}`, err.message);
    });

    if (rtId) {
      await Ipset.add(VPNClient.getRouteIpsetName(this.profileId), VPNClient.getNetIpsetName(this.profileId), { skbmark: `0x${rtIdHex}/${routing.MASK_ALL}` })
      await Ipset.add(VPNClient.getRouteIpsetName(this.profileId), VPNClient.getNetIpsetName(this.profileId, 6), { skbmark: `0x${rtIdHex}/${routing.MASK_ALL}` })
      await Ipset.add(VPNClient.getRouteIpsetName(this.profileId, false), VPNClient.getNetIpsetName(this.profileId), { skbmark: `0x${rtIdHex}/${routing.MASK_ALL}` })
      await Ipset.add(VPNClient.getRouteIpsetName(this.profileId, false), VPNClient.getNetIpsetName(this.profileId, 6), { skbmark: `0x${rtIdHex}/${routing.MASK_ALL}` })
    }
    await Ipset.flush(VPNClient.getNetIpsetName(this.profileId))
    await Ipset.flush(VPNClient.getNetIpsetName(this.profileId, 6))
    for (const routedSubnet of routedSubnets) {
      const fam = net.isIP(routedSubnet && routedSubnet.split('/')[0]);
      if (!fam) continue
      await Ipset.add(VPNClient.getNetIpsetName(this.profileId, fam), routedSubnet)
    }
    const ip4s = await this.getVpnIP4s();
    await Ipset.flush(VPNClient.getSelfIpsetName(this.profileId, 4))
    if (_.isArray(ip4s)) {
      for (const ip4 of ip4s) {
        await Ipset.add(VPNClient.getSelfIpsetName(this.profileId, 4), ip4)
      }
    }
    // port forward on VPN client will be enabled by default, the port forward rule will decide if it takes effect on specific VPN client
    baseRule = new Rule('nat').chn('FW_PREROUTING_VC_EXT_IP').set(VPNClient.getSelfIpsetName(this.profileId, 4), 'dst').iif(intf).jmp('FW_PRERT_VC_PORT_FORWARD')
    if (!settings.hasOwnProperty("enablePortforward") || settings.enablePortforward) {
      await iptc.addRule(baseRule.opr('-A'))
    } else {
      await iptc.addRule(baseRule.opr('-D'))
    }
  }

  async _checkConnectivity(force = false) {
    if (!this._started) {
      await this._setCachedState(false);
      await this._setCachedInternetState(null);
      return;
    }
    if (this._restarting)
      return;
    if (this._lastStartTime && Date.now() - this._lastStartTime < 70000 && !force)
      return;
    const link = await this._isLinkUp();
    // Unprobed clients follow the link.
    let internet = link;
    if (link === false) {
      log.error(`VPN client ${this.profileId} underlying link is down.`);
    } else {
      log.debug(`VPN client ${this.profileId} underlying link is up.`);
      if (this._isInternetProbed()) {
        const internetAvailability = await this._isInternetAvailable(force);
        if (internetAvailability === null) {
          // could not tell: neither counter moves. a probe that stays blind falls back to the link-only verdict,
          // so it cannot keep a client demoted
          if (++this.internetUnknownCount >= INTERNET_UNKNOWN_THRESHOLD) {
            this.internetFailureCount = 0;
            this.internetSuccessCount = INTERNET_OFF_ON_THRESHOLD;
          }
        } else {
          this.internetUnknownCount = 0;
          if (!internetAvailability) {
            this.internetFailureCount++;
            this.internetSuccessCount = 0;
            // only the check that turns the verdict to down is logged as an error
            if (this.internetFailureCount === INTERNET_ON_OFF_THRESHOLD)
              log.error(`Internet is unavailable via VPN client ${this.profileId}`);
            else
              log.verbose(`Internet is unavailable via VPN client ${this.profileId}`);
          } else {
            log.debug(`Internet is available via VPN client ${this.profileId}`);
            this.internetFailureCount = 0;
            this.internetSuccessCount++;
          }
        }
        // update result if consecutive internet connectivity tests return same results
        if (this.internetSuccessCount >= INTERNET_OFF_ON_THRESHOLD)
          internet = true;
        else if (this.internetFailureCount >= INTERNET_ON_OFF_THRESHOLD)
          internet = false;
        else // internet success/failure count is within switching threshold, pending another consecutive result to decide
          internet = null;
      } else {
        // An unprobed period must not leave old evidence behind for when probing resumes.
        this._resetProbeCounters();
      }
    }
    // Re-check after async tests so a stale successful check cannot override stop().
    if (!this._started) {
      await this._setCachedState(false);
      await this._setCachedInternetState(null);
      return;
    }
    if (this._restarting)
      return;
    // internet is null means internet connectivity is still pending another consecutive result to decide, do not emit event in this round
    if (internet === null)
      return;
    // status is the link alone, the internet is a state of its own
    await this._setCachedState(link);
    await this._setCachedInternetState(internet);
    sem.emitEvent({
      type: "link_state_change",
      profileId: this.profileId,
      link,
      internet,
      routeUpdated: force,
      suppressEventLogging: true,
    });
  }

  // a start needs 2 failed checks to be taken as down, and the first good check to be taken as up
  // The Preferred routes of an opted-in or suspended client are unknown until the next refresh: the next verdict reconciles them.
  _resetInternetCounters() {
    if (this._routesNeedSync())
      this._preferredRoutesSuspended = null;
    this._resetProbeCounters();
  }

  _routesNeedSync() {
    return Boolean(this.settings && this.settings.autoFallbackOnInternetLoss === true) || this._preferredRoutesSuspended !== false;
  }

  _resetProbeCounters() {
    this.internetFailureCount = 0;
    this.internetSuccessCount = INTERNET_OFF_ON_THRESHOLD - 1;
    this.internetUnknownCount = 0;
  }

  async getEffectiveRoutedSubnets() {
    const settings = await this.loadSettings();
    const subnets = {};
    const serverSubnets = _.get(settings, "serverSubnets");
    if (!_.isEmpty(serverSubnets)) {
      for (const s of serverSubnets) {
        let addr = new Address4(s);
        if (!addr.isValid()) {
          addr = new Address6(s);
          if (!addr.isValid())
            continue;
        }
        // convert to network address and subnet mask length, it is required before being added to routing table
        subnets[`${addr.startAddress().correctForm()}/${addr.subnetMask}`] = 1;
      }
    }
    const routedSubnets = await this.getRoutedSubnets();
    if (!_.isEmpty(routedSubnets)) {
      for (const s of routedSubnets) {
        subnets[s] = 1;
      }
    }
    return this.getSubnetsWithoutConflict(Object.keys(subnets));
  }

  async getRoutedSubnets() {
    return null;
  }

  // returns subnets that should bypass the VPN tunnel (go through ISP)
  // subclasses override this when the VPN protocol provides bypass route info
  async getBypassSubnets() {
    return [];
  }

  async _isLinkUp() {
    return true;
  }

  async _autoReconnectNeeded() {
    if (this.settings && this.settings.hasOwnProperty("autoReconnect"))
      return this.settings.autoReconnect;
    return true;
  }

  async _clearSoftRoutes(pbrOnly = false) {
    await VPNClient.ensureCreateEnforcementEnv(this.profileId);
    if (!pbrOnly)
      await Ipset.flush(VPNClient.getRouteIpsetName(this.profileId, false));
    await Ipset.flush(VPNClient.getPBRRouteIpsetName(this.profileId, false));
    if (!pbrOnly)
      await this._disableDNSRoute("soft");
    await this._disablePBRDNSRoute("soft", pbrOnly);
  }

  async _clearLinkRoutes() {
    await lock.acquire(`VC_PREFERRED_${this.profileId}`, () => this._clearSoftRoutes());
    // Hard PBR keeps its kill switch independently of the device-level strictVPN setting.
    if (!this.settings.strictVPN) {
      await Ipset.flush(VPNClient.getRouteIpsetName(this.profileId));
      await this._disableDNSRoute("hard");
      await this._resetRouteMarkInRedis();
    }
  }

  async _raiseVpnAlarm(restore) {
    if (!fc.isFeatureOn(restore ? Constants.FEATURE_VPN_RESTORE : Constants.FEATURE_VPN_DISCONNECT))
      return;
    try {
      const Alarm = require('../../alarm/Alarm.js');
      const AlarmManager2 = require('../../alarm/AlarmManager2.js');
      const HostManager = require('../../net2/HostManager.js');
      const deviceCount = await new HostManager().getVpnActiveDeviceCount(this.profileId);
      const alarm = new (restore ? Alarm.VPNRestoreAlarm : Alarm.VPNDisconnectAlarm)(new Date() / 1000, null, {
        'p.vpn.profileid': this.profileId,
        'p.vpn.subtype': this.settings && this.settings.subtype,
        'p.vpn.devicecount': deviceCount,
        'p.vpn.displayname': this.getDisplayName(),
        'p.vpn.overrideDefaultRoute': this.settings && this.settings.overrideDefaultRoute,
        'p.vpn.strictvpn': this.settings && this.settings.strictVPN || false,
        'p.vpn.protocol': this.constructor.getProtocol()
      });
      new AlarmManager2().enqueueAlarm(alarm);
    } catch (err) {
      log.error(`Failed to raise the ${restore ? "restore" : "disconnect"} alarm of VPN client ${this.profileId}`, err.message);
    }
  }

  // the alarms for an internet loss exist for the fallback: a strictVPN client keeps its kill switch and never falls back
  _alarmsInternetLoss() {
    return this.settings.autoFallbackOnInternetLoss === true && !this.settings.strictVPN;
  }

  // A tunnel that is up but has lost its internet alarms like a disconnect, once, and again when the internet is back. Routes and the tunnel are not touched.
  async _alarmInternetState(internet) {
    if (internet === false && this._alarmsInternetLoss() && !this._alarmedDown) {
      this._alarmedDown = true;
      await this._raiseVpnAlarm(false);
    } else if (internet === true && this._alarmedDown) {
      this._alarmedDown = false;
      await this._raiseVpnAlarm(true);
    }
  }

  hookLinkStateChange() {
    const onLinkBroken = async (event) => {
      if (this._started === true && this.profileId === event.profileId) {
        if (this._currentState !== false) {
          await this._clearLinkRoutes();
          // an internet loss that was alarmed already is the same outage
          if (!this._alarmedDown) {
            this._alarmedDown = true;
            await this._raiseVpnAlarm(false);
          }
        }
        const autoReconnectNeeded = await this._autoReconnectNeeded();
        if (autoReconnectNeeded)
          this.scheduleRestart();
        this._currentState = false;
      }
    };

    const onLinkEstablished = async (event) => {
      if (this._started === true && this._currentState === false && this.profileId === event.profileId) {
        // populate soft route ipset
        this._scheduleRefreshRoutes();
        // the link is back but the internet is still lost: the outage goes on, until the internet is back
        if (!(this._alarmsInternetLoss() && event.internet === false)) {
          this._alarmedDown = false;
          await this._raiseVpnAlarm(true);
        }
        this._currentState = true;
      }
    };

    sem.on('link_state_change', async (event) => {
      if (!this._started || this.profileId !== event.profileId)
        return;
      try {
        if (event.link === false)
          await onLinkBroken(event);
        else if (this._currentState === false)
          await onLinkEstablished(event);
        else {
          await this._alarmInternetState(event.internet);
          if (this._routesNeedSync())
            await this._syncPreferredRoutes({ internet: event.internet });
        }
      } catch (err) {
        log.error(`Failed to handle link state for VPN client ${this.profileId}`, err.message);
      }
    });

    sem.on('link_wan_switched', async (event) => {
      if (this._started === true && this.profileId === event.profileId) {
        if (this._currentState !== false) {
          await this._clearLinkRoutes();
        }
        this.scheduleRestart();
        this._currentState = false;
      }
    });

  }

  hookSettingsChange() {
    sem.on("VPNClient:SettingsChanged", async (event) => {
      const profileId = event.profileId;
      const settings = event.settings;
      if (profileId === this.profileId) {
        if (!this._isSettingsChanged(this.settings, settings))
          return;
        await this.loadSettings();
        if (this._started) {
          log.info(`Settings of VPN Client ${this.profileId} is changed, schedule prepare and refresh routes ...`, this.settings);
          await this._prepareRoutes();
          this._scheduleRefreshRoutes();
        }
      }
    });

    sem.on("VPNClient:Stopped", async (event) => {
      const profileId = event.profileId;
      if (profileId === this.profileId) {
        this._started = false;
        // stop() ran in FireApi when the App stopped the client, so FireMain resets its own alarm state
        this._alarmedDown = false;
      }
    })

    sem.on("VPNClient:Started", async (event) => {
      const profileId = event.profileId;
      if (profileId === this.profileId) {
        this._started = true;
        this._lastStartTime = Date.now();
        // FireApi kept the cached verdict and the routes it suspended: refresh them from the cached verdict
        const needsSync = this._routesNeedSync();
        this._resetInternetCounters();
        if (needsSync)
          this._scheduleRefreshRoutes();
        // the tunnel is started in FireApi, which arms no check of its own: FireMain checks 20 s after the start, as a start done here does
        if (f.isMain()) {
          clearTimeout(this.startCheckTask);
          this.startCheckTask = setTimeout(() => {
            this._checkConnectivity(true).catch((err) => {
              log.error(`Failed to check connectivity on VPN client ${this.profileId}`, err.message);
            });
          }, 20000);
        }
      }
    })
  }

  _isSettingsChanged(c1, c2) {
    const c1Copy = JSON.parse(JSON.stringify(c1));
    const c2Copy = JSON.parse(JSON.stringify(c2));
    for (const key of Object.keys(c1Copy)) {
      if (_.isArray(c1Copy[key]))
        c1Copy[key] = c1Copy[key].sort();
    }
    for (const key of Object.keys(c2Copy)) {
      if (_.isArray(c2Copy[key]))
        c2Copy[key] = c2Copy[key].sort();
    }
    return !_.isEqual(c1Copy, c2Copy);
  }

  scheduleRestart() {
    if (this.restartTask)
      clearTimeout(this.restartTask)
    this.restartTask = setTimeout(async () => {
      if (!this._started)
        return;
      // if fireRouter is reloading, repeate to check until it is finished and then restart
      let count = 0;
      while (fireRouter.reloadTaskOngoing){
        log.info(`FireRouter is reloading, waiting for it to finish...`);
        await scheduler.delay(1000);
        count++;
        if (count > 20){
          log.warn(`FireRouter is reloading, but it is taking too long, force restarting ${this.constructor.getProtocol()} vpn client ${this.profileId}`);
          break;
        }
      }
      // use _stop instead of stop() here, this will only re-establish connection, but will not remove other settings, e.g., kill-switch
      this._restarting = true;
      this.setup().then(() => this._stop()).then(() => this.start()).catch((err) => {
        log.error(`Failed to restart ${this.constructor.getProtocol()} vpn client ${this.profileId}`, err.message);
      }).finally(() => {
        log.info(`Restart ${this.constructor.getProtocol()} vpn client ${this.profileId} complete`);
        this._restarting = false;
      });
    }, 5000);
  }

  getDisplayName() {
    return (this.settings && (this.settings.displayName || this.settings.serverBoxName)) || this.profileId;
  }

  getFwMark() {
    if (this.settings && this.settings.wanUUID) {
      const intf = sysManager.getWanInterfaces().find(iface => iface && iface.uuid === this.settings.wanUUID);
      if (intf) {
        return intf.rtid;
      }
    }
    return null;
  }

  getWanInterface() {
    if (this.settings && this.settings.wanUUID) {
      const intf = sysManager.getWanInterfaces().find(iface => iface && iface.uuid === this.settings.wanUUID);
      if (intf) {
        return intf;
      }
    }
    return sysManager.getDefaultWanInterface();
  }

  async getRemoteEndpoints() {
    return [];
  }

  async addRemoteEndpointRoutes() {
    const rtId = await vpnClientEnforcer.getRtId(this.getInterfaceName());
    const remoteEndpoints = await this.getRemoteEndpoints();
    const routes = [];
    if (_.isArray(remoteEndpoints) && !_.isEmpty(remoteEndpoints)) {
      for (const endpoint of remoteEndpoints) {
        if (endpoint.ip && new Address4(endpoint.ip).isValid()) {
          const wanIntf = this.getWanInterface();
          await routing.addRouteToTable(endpoint.ip, wanIntf && wanIntf.gateway, wanIntf && wanIntf.name, "main", rtId, 4).catch((err) => { });
          routes.push({ ip: endpoint.ip, gw: wanIntf && wanIntf.gateway, dev: wanIntf && wanIntf.name, pref: rtId });
        }
      }
      await fs.writeFileAsync(this._getEndpointRoutesPath(), JSON.stringify(routes), { encoding: "utf8" }).catch((err) => { }); // save remote endpoints to file to guarantee it survives over the service restart
    }
  }

  async flushRemoteEndpointRoutes() {
    const routes = await fs.readFileAsync(this._getEndpointRoutesPath(), { encoding: "utf8" }).then((content) => JSON.parse(content)).catch((err) => null);
    if (_.isArray(routes) && !_.isEmpty(routes)) {
      for (const route of routes) {
        await routing.removeRouteFromTable(route.ip, route.gw, route.dev, "main", route.pref, 4).catch((err) => { });
      }
    }
    await fs.unlinkAsync(this._getEndpointRoutesPath()).catch((err) => { });
  }

  _getEndpointRoutesPath() {
    return `${this.constructor.getConfigDirectory()}/${this.profileId}.endpoint_routes`;
  }

  // this is generic settings across different kinds of vpn clients
  _getSettingsPath() {
    return `${this.constructor.getConfigDirectory()}/${this.profileId}.settings`;
  }

  // this is dedicated configurations of different kinds of vpn clients
  _getJSONConfigPath() {
    return `${this.constructor.getConfigDirectory()}/${this.profileId}.json`;
  }

  async _start() {

  }

  async _stop() {

  }

  async _getDNSServers() {
    return [];
  }

  // applicable to pointtopoint interfaces
  async _getRemoteIP() {
    return null;
  }

  async _getRemoteIP6() {
    return null;
  }

  async _getLocalIP() {
    const intf = this.getInterfaceName();
    return exec(`ip addr show dev ${intf} | awk '/inet /' | awk '{print $2}' | head -n 1`).then(result => result.stdout.trim().split('/')[0]).catch((err) => null);
  }

  async _getLocalIP6() {
    const intf = this.getInterfaceName();
    return exec(`ip addr show dev ${intf} | awk '/inet6 /' | awk '{print $2}' | head -n 1`).then(result => result.stdout.trim().split('/')[0]).catch((err) => null);
  }

  async checkAndSaveProfile(value) {
    const protocol = this.constructor.getProtocol();
    const config = value && value.config || {};
    log.info(`vpn client [${protocol}][${this.profileId}] saving JSON config ...`);
    await this.saveJSONConfig(config);
  }

  async saveJSONConfig(config) {
    const configPath = this._getJSONConfigPath();
    await fs.writeFileAsync(configPath, JSON.stringify(config), { encoding: "utf8" });
  }

  async loadJSONConfig() {
    const configPath = this._getJSONConfigPath();
    return fs.readFileAsync(configPath, { encoding: "utf8" }).then(content => JSON.parse(content)).catch((err) => {
      log.error(`Failed to read JSON config of ${this.constructor.getProtocol()} vpn client ${this.profileId}`, err.message);
      return null;
    });
  }

  static _defaultSettings() {
    return {
      pingTestLossRate: DEFAULT_PING_LOSS_RATE,
      autoFallbackOnInternetLoss: false,
      serverSubnets: [],
      overrideDefaultRoute: true,
      c2sSNATDisabled: false,
      routeDNS: true,
      strictVPN: false
    };
  }

  async saveSettings(settings) {
    const settingsPath = this._getSettingsPath();
    const mergedSettings = Object.assign(VPNClient._defaultSettings(), settings);
    this.settings = mergedSettings;
    await fs.writeFileAsync(settingsPath, JSON.stringify(mergedSettings), { encoding: 'utf8' });
    sem.emitEvent({
      type: "VPNClient:SettingsChanged",
      profileId: this.profileId,
      settings: this.settings,
      toProcess: "FireMain"
    });
  }

  async loadSettings() {
    const settingsPath = this._getSettingsPath();
    let settings = VPNClient._defaultSettings();
    if (await fs.accessAsync(settingsPath, fs.constants.R_OK).then(() => { return true; }).catch(() => { return false; })) {
      const settingsContent = await fs.readFileAsync(settingsPath, { encoding: 'utf8' });
      settings = Object.assign({}, settings, JSON.parse(settingsContent));
    }
    this.settings = settings;
    return settings;
  }

  isConflictSubnet6(subnetStr1, subnetStr2) {
    const subnet1= {}, subnet2={};
    subnet1.addr = new Address6(subnetStr1);
    subnet2.addr = new Address6(subnetStr2);

    if (!subnet1.addr.isValid() || !subnet2.addr.isValid()) {
      return false;
    }
    subnet1.firstAddress = subnet1.addr.startAddress().bigInteger();
    subnet2.firstAddress = subnet2.addr.startAddress().bigInteger();
    subnet1.lastAddress = subnet1.addr.endAddress().bigInteger();
    subnet2.lastAddress = subnet2.addr.endAddress().bigInteger();

    if ( (subnet1.firstAddress.compareTo(subnet2.firstAddress) <= 0 && subnet1.lastAddress.compareTo(subnet2.firstAddress) >= 0) ||
        (subnet2.firstAddress.compareTo(subnet1.firstAddress) <= 0 && subnet2.lastAddress.compareTo(subnet1.firstAddress) >= 0))  {
      return true;
    }
    return false;
  }

  getSubnetsWithoutConflict(subnets) {
    const validSubnets = [];
    if (subnets && Array.isArray(subnets)) {
      for (let subnet of subnets) {
        const ipSubnets = subnet.split('/');
        if (ipSubnets.length != 2 && ipSubnets.length != 3) {
          continue;
        }
        const ipAddr = ipSubnets[0];
        const maskLength = ipSubnets[1];
        if (isNaN(maskLength) || !Number.isInteger(Number(maskLength))) {
          continue;
        }
        let maskLenNum = Number(maskLength);
        // only check conflict of IPv4 addresses here
        if (ipTool.isV4Format(ipAddr)) {

          if (maskLenNum > 32 || maskLenNum < 0) {
            continue;
          }
          const serverSubnetCidr = ipTool.cidrSubnet(subnet);
          const conflict = sysManager.getLogicInterfaces().some((iface) => {
            const mySubnetCidr = iface.subnet && ipTool.cidrSubnet(iface.subnet);
            return mySubnetCidr && (mySubnetCidr.contains(serverSubnetCidr.firstAddress) || serverSubnetCidr.contains(mySubnetCidr.firstAddress)) || false;
          });
          if (!conflict) {
            validSubnets.push(subnet);
          }
        } else if (ipTool.isV6Format(ipAddr)) {
          // Handle IPv6 subnets
          if (maskLenNum > 128 || maskLenNum < 0) {
            continue;
          }

          const conflict = sysManager.getLogicInterfaces().some((iface) => {
            if (iface.ip6_subnets && _.isArray(iface.ip6_subnets)) {
              for (const s of iface.ip6_subnets) {
                if (this.isConflictSubnet6(subnet, s)) {
                  log.info(`Conflict found between IPv6 subnets: ${subnet} and ${s}`);
                  return true;
                }
              }
            }
            return false;
          });
          if (!conflict) {
            validSubnets.push(subnet);
          }
        }
      }
    }
    return validSubnets;
  }

  static getDNSRouteConfDir(profileId, routeType = "hard") {
    return `${f.getUserConfigFolder()}/dnsmasq/VC:${profileId}_${routeType}`;
  }

  static getPBRDNSRouteConfDir(profileId, routeType = "hard") {
    return `${f.getUserConfigFolder()}/dnsmasq/VC_PBR:${profileId}_${routeType}`;
  }

  async _enableDNSRoute(routeType = "hard") {
    const DNSMASQ = require('../dnsmasq/dnsmasq.js');
    const dnsmasq = new DNSMASQ();
    await dnsmasq.writeConfig(this._getDnsmasqRouteConfigPath(routeType), `conf-dir=${VPNClient.getDNSRouteConfDir(this.profileId, routeType)}`).catch((err) => { });
    dnsmasq.scheduleRestartDNSService();
  }

  async _disableDNSRoute(routeType = "hard") {
    const DNSMASQ = require('../dnsmasq/dnsmasq.js');
    const dnsmasq = new DNSMASQ();
    await fs.unlinkAsync(this._getDnsmasqRouteConfigPath(routeType)).catch((err) => { });
    dnsmasq.scheduleRestartDNSService();
  }

  async _enablePBRDNSRoute(routeType = "hard") {
    const DNSMASQ = require('../dnsmasq/dnsmasq.js');
    const dnsmasq = new DNSMASQ();
    await dnsmasq.writeConfig(this._getDnsmasqPBRRouteConfigPath(routeType), `conf-dir=${VPNClient.getPBRDNSRouteConfDir(this.profileId, routeType)}`).catch(err => {
      if (routeType === "soft")
        throw err;
      log.error(`Failed to enable PBR DNS for VPN client ${this.profileId}`, err.message);
    });
    dnsmasq.scheduleRestartDNSService();
  }

  async _disablePBRDNSRoute(routeType = "hard", retryOnFailure = false) {
    const DNSMASQ = require('../dnsmasq/dnsmasq.js');
    const dnsmasq = new DNSMASQ();
    await fs.unlinkAsync(this._getDnsmasqPBRRouteConfigPath(routeType)).catch(err => {
      if (err.code === "ENOENT")
        return;
      if (retryOnFailure)
        throw err;
      log.error(`Failed to disable PBR DNS for VPN client ${this.profileId}`, err.message);
    });
    dnsmasq.scheduleRestartDNSService();
  }

  async setup() {
    const settings = await this.loadSettings();
    // check settings
    if (settings.serverSubnets && Array.isArray(settings.serverSubnets)) {
      for (let serverSubnet of settings.serverSubnets) {
        const ipSubnets = serverSubnet.split('/');
        if (ipSubnets.length != 2)
          throw new Error(`${serverSubnet} is not a valid CIDR subnet`);
        const ipAddr = ipSubnets[0];
        const maskLength = ipSubnets[1];
        // only check conflict of IPv4 addresses here
        if (!ipTool.isV4Format(ipAddr))
          continue;
        if (isNaN(maskLength) || !Number.isInteger(Number(maskLength)) || Number(maskLength) > 32 || Number(maskLength) < 0)
          throw new Error(`${serverSubnet} is not a valid CIDR subnet`);
        const serverSubnetCidr = ipTool.cidrSubnet(serverSubnet);
        for (const iface of sysManager.getLogicInterfaces()) {
          const mySubnetCidr = iface.subnet && ipTool.cidrSubnet(iface.subnet);
          if (!mySubnetCidr)
            continue;
          if (mySubnetCidr.contains(serverSubnetCidr.firstAddress) || serverSubnetCidr.contains(mySubnetCidr.firstAddress))
            log.error(`${serverSubnet} conflicts with subnet of ${iface.name} ${iface.subnet}`);
        }
      }
    }
  }

  async _prepareRoutes() {
    // populate skbmark ipsets and enforce kill switch first
    const settings = await this.loadSettings();
    const rtId = await vpnClientEnforcer.getRtId(this.getInterfaceName());
    const rtIdHex = rtId && Number(rtId).toString(16);
    await VPNClient.ensureCreateEnforcementEnv(this.profileId);
    const oifIpsetName = VPNClient.getOifIpsetName(this.profileId);
    const oifIpsetName4 = `${oifIpsetName}4`;
    const oifIpsetName6 = `${oifIpsetName}6`;
    await Ipset.add(oifIpsetName4, `0.0.0.0/1,${this.getInterfaceName()}`);
    await Ipset.add(oifIpsetName4, `128.0.0.0/1,${this.getInterfaceName()}`);
    await Ipset.add(oifIpsetName6, `::/1,${this.getInterfaceName()}`);
    await Ipset.add(oifIpsetName6, `8000::/1,${this.getInterfaceName()}`);
    // Device-level VPN assignment uses the regular route ipset (hard). Its kill-switch behavior is governed by
    // the VPN client's strictVPN setting: under strictVPN the hard set is pre-populated here (before the link is
    // up) and kept on disconnect; otherwise it is populated later in _refreshRoutes and flushed on disconnect.
    if (settings.strictVPN) {
      if (settings.overrideDefaultRoute && rtId) {
        await Ipset.add(VPNClient.getRouteIpsetName(this.profileId), Ipset.CONSTANTS.IPSET_MATCH_ALL_SET4, { skbmark: `0x${rtIdHex}/${routing.MASK_ALL}` });
        await Ipset.add(VPNClient.getRouteIpsetName(this.profileId), Ipset.CONSTANTS.IPSET_MATCH_ALL_SET6, { skbmark: `0x${rtIdHex}/${routing.MASK_ALL}` });
      } else {
        await Ipset.flush(VPNClient.getRouteIpsetName(this.profileId));
        await Ipset.flush(VPNClient.getRouteIpsetName(this.profileId, false));
      }
      await this._setRouteMarkInRedis();
    } else {
      await Ipset.flush(VPNClient.getRouteIpsetName(this.profileId));
      await Ipset.flush(VPNClient.getRouteIpsetName(this.profileId, false));
      await this._resetRouteMarkInRedis();
    }
    // PBR hard ipset is the kill-switch bucket for route rules with routeType=hard. It is decoupled from the VPN
    // client's strictVPN setting: always populated here (independent of overrideDefaultRoute), never flushed on
    // disconnect, so a hard route rule keeps blocking when the tunnel is down
    // regardless of strictVPN. It is cleared only in stop(). PBR soft ipset is (re)populated in _refreshRoutes
    // once the link is up, so clear it here for a clean slate.
    if (rtId) {
      await this._populatePBRRouteIpset(true, rtIdHex);
    } else {
      await Ipset.flush(VPNClient.getPBRRouteIpsetName(this.profileId));
    }
    await Ipset.flush(VPNClient.getPBRRouteIpsetName(this.profileId, false));
    // The unreachable default route in the VPN routing table drops any traffic that is still marked when the
    // tunnel is down. It must exist whenever the client is enabled (not only under strictVPN) so that hard route
    // rules actually drop instead of leaking to the default WAN. It is removed only in stop().
    await vpnClientEnforcer.enforceStrictVPN(this.getInterfaceName());
    const dnsServers = await this._getDNSServers() || [];
    const DNSMASQ = require('../dnsmasq/dnsmasq.js');
    const dnsmasq = new DNSMASQ();
    const dnsmasqEntries = [`mark=${rtId}$${VPNClient.getDnsMarkTag(this.profileId)}$*!${Constants.DNS_DEFAULT_WAN_TAG}`];
    if (_.isEmpty(dnsServers)) {
      dnsmasqEntries.push(`server=//$${VPNClient.getDnsMarkTag(this.profileId)}$*!${Constants.DNS_DEFAULT_WAN_TAG}`); // block all marked DNS requests if DNS server list is unavailable
    } else {
      dnsmasqEntries.push(`server=${dnsServers[0]}$${VPNClient.getDnsMarkTag(this.profileId)}$*!${Constants.DNS_DEFAULT_WAN_TAG}`);
    }
    await dnsmasq.writeConfig(this._getDnsmasqConfigPath(), dnsmasqEntries).catch((err) => { });
    // PBR DNS route is independent of routeDNS; enable hard PBR DNS route so kill-switch covers PBR-routed DNS too.
    if (rtId) {
      await this._enablePBRDNSRoute("hard");
    } else {
      await this._disablePBRDNSRoute("hard");
    }
    if (settings.routeDNS && settings.strictVPN) {
      if (rtId) {
        await Ipset.add(VPNClient.getRouteIpsetName(this.profileId), Ipset.CONSTANTS.IPSET_MATCH_DNS_PORT_SET, { skbmark: `0x${rtIdHex}/${routing.MASK_ALL}` });
        await this._enableDNSRoute("hard"); // enable hard route PBR rules, they will take effect immediately
      }
    } else {
      await Ipset.del(VPNClient.getRouteIpsetName(this.profileId), Ipset.CONSTANTS.IPSET_MATCH_DNS_PORT_SET);
      await Ipset.del(VPNClient.getRouteIpsetName(this.profileId, false), Ipset.CONSTANTS.IPSET_MATCH_DNS_PORT_SET);
      await this._disableDNSRoute("hard");
    }
    dnsmasq.scheduleRestartDNSService();
    if (rtId) {
      await Ipset.add(VPNClient.getRouteIpsetName(this.profileId), VPNClient.getNetIpsetName(this.profileId, 4), { skbmark: `0x${rtIdHex}/${routing.MASK_ALL}` });
      await Ipset.add(VPNClient.getRouteIpsetName(this.profileId), VPNClient.getNetIpsetName(this.profileId, 6), { skbmark: `0x${rtIdHex}/${routing.MASK_ALL}` });
      await Ipset.add(VPNClient.getRouteIpsetName(this.profileId, false), VPNClient.getNetIpsetName(this.profileId, 4), { skbmark: `0x${rtIdHex}/${routing.MASK_ALL}` });
      await Ipset.add(VPNClient.getRouteIpsetName(this.profileId, false), VPNClient.getNetIpsetName(this.profileId, 6), { skbmark: `0x${rtIdHex}/${routing.MASK_ALL}` });
    }
    await vpnClientEnforcer.addVPNClientIPRules(this.getInterfaceName());
  }


  async start() {
    const wasStarted = this._started;
    if (!this._started) {
      this._started = true;
      sem.emitEvent({
        type: "VPNClient:Started",
        profileId: this.profileId,
        toProcess: "FireMain"
      });
    }

    this._lastStartTime = Date.now();
    this._resetInternetCounters();
    await this._prepareRoutes();
    await this.flushRemoteEndpointRoutes().catch((err) => { });
    await this._start().catch((err) => {
      log.error(`Failed to exec _start of VPN client ${this.profileId}`, err.message);
    });
    this.isFirstLaunch = false;

    return new Promise((resolve, reject) => {
      let establishmentTask = null;
      // function to handle successful tunnel establishment
      const handleSuccessfulEstablishment = async () => {
        if (establishmentTask) {
          clearInterval(establishmentTask);
          establishmentTask = null;
        }
        await this._setCachedState(true);
        await this._resetCachedInternetState(wasStarted);
        this._scheduleRefreshRoutes();
        await this.addRemoteEndpointRoutes().catch((err) => { });
        if (f.isMain()) {
          // check connectivity and emit link_state_change later, before which routes are already added and ping test using fwmark will work properly
          setTimeout(() => {
            this._checkConnectivity(true).catch((err) => {
              log.error(`Failed to check connectivity on VPN client ${this.profileId}`, err.message);
            });
          }, 20000);
        }
        if (!f.isMain()) {
          sem.emitEvent({
            type: "VPNClient:Started",
            profileId: this.profileId,
            toProcess: "FireMain"
          });
        }
        const timeElapsed = (Date.now() - this._lastStartTime) / 1000;
        log.info(`Time elapsed to start ${this.constructor.getProtocol()} client ${this.profileId}: ${timeElapsed} seconds`);
        resolve({ result: true });
      };

      // function to handle failed tunnel establishment
      const handleFailedEstablishment = async (reason) => {
        if (establishmentTask) {
          clearInterval(establishmentTask);
          establishmentTask = null;
        }
        const errMsg = await this.getMessage();
        log.error(`Failed to establish tunnel for VPN client ${this.profileId}. Reason: ${reason || 'Unknown error'}`, errMsg ? `Details: ${errMsg}` : '');
        resolve({ result: false, errMsg: errMsg });
      };

      setTimeout(async () => {
        try {
          const isUpInitial = await this._isLinkUp();
          if (isUpInitial) {
            await handleSuccessfulEstablishment();
            return;
          }
        } catch (err) {
          await handleFailedEstablishment(`Initial link check failed: ${err.message}`);
          return;
        }

        const startTime = Date.now();
        establishmentTask = setInterval(async () => {
          try {
            const isUp = await this._isLinkUp();
            if (isUp) {
              await handleSuccessfulEstablishment();
            } else {
              const now = Date.now();
              if (now - startTime > 60000) { // 60 seconds timeout
                await handleFailedEstablishment(`Timed out after 60 seconds`);
              }
            }
          } catch (err) {
            await handleFailedEstablishment(`Link check during interval failed: ${err.message}`);
          }
        }, 2000);
      }, 500);
    });
  }

  // Unknown until the first check. A running client that is started again keeps a lost internet until a probe passes,
  // or its soft routes would refill for the first probe window.
  async _resetCachedInternetState(wasStarted) {
    if (!wasStarted || await this._getCachedInternetState() !== false)
      await this._setCachedInternetState(null);
  }

  async stop() {
    // flush routes before stop vpn client to ensure smooth switch of traffic routing
    const intf = this.getInterfaceName();
    this._started = false;
    this._alarmedDown = false;
    await this._resetRouteMarkInRedis();
    await VPNClient.ensureCreateEnforcementEnv(this.profileId);
    await vpnClientEnforcer.flushVPNClientRoutes(intf);
    await vpnClientEnforcer.removeVPNClientIPRules(intf);

    await iptc.addRule(new Rule('nat').chn('FW_VC_SNAT').set(VPNClient.getNetIpsetName(this.profileId, 4), 'dst').jmp('RETURN').opr('-D'));
    await iptc.addRule(new Rule('nat').fam(6).chn('FW_VC_SNAT').set(VPNClient.getNetIpsetName(this.profileId, 6), 'dst').jmp('RETURN').opr('-D'));

    await iptc.addRule(new Rule('nat').chn('FW_VC_SNAT').oif(intf).jmp('MASQUERADE').opr('-D'));
    await iptc.addRule(new Rule('nat').fam(6).chn('FW_VC_SNAT').oif(intf).jmp('MASQUERADE').opr('-D'));
    await this.loadSettings();
    const dnsServers = await this._getDNSServers() || [];
    if (dnsServers.length > 0) {
      // always attempt to remove dns redirect rule, no matter whether 'routeDNS' in set in settings
      await vpnClientEnforcer.unenforceDNSRedirect(this.getInterfaceName(), dnsServers, VPNClient.getDNSRedirectChainName(this.profileId));
    }
    await this.flushRemoteEndpointRoutes().catch((err) => { });
    await this._stop().catch((err) => {
      log.error(`Failed to exec _stop of VPN client ${this.profileId}`, err.message);
    });
    await vpnClientEnforcer.unenforceStrictVPN(this.getInterfaceName());
    await Ipset.flush(VPNClient.getRouteIpsetName(this.profileId));
    await Ipset.flush(VPNClient.getPBRRouteIpsetName(this.profileId));
    await lock.acquire(`VC_PREFERRED_${this.profileId}`, () => this._clearSoftRoutes());
    await Ipset.flush(VPNClient.getSelfIpsetName(this.profileId, 4));
    await iptc.addRule(new Rule('nat').chn('FW_PREROUTING_EXT_IP').set(VPNClient.getSelfIpsetName(this.profileId, 4), 'dst').iif(this.getInterfaceName()).jmp('FW_PRERT_PORT_FORWARD').opr('-D'));
    await fs.unlinkAsync(this._getDnsmasqConfigPath()).catch((err) => { });
    await this._disableDNSRoute("hard");
    await this._disablePBRDNSRoute("hard");
    const DNSMASQ = require('../dnsmasq/dnsmasq.js');
    const dnsmasq = new DNSMASQ();
    dnsmasq.scheduleRestartDNSService();
    await this._setCachedState(false);
    await this._setCachedInternetState(null);

    if (!f.isMain()) {
      sem.emitEvent({
        type: "VPNClient:Stopped",
        profileId: this.profileId,
        toProcess: "FireMain"
      });
    }
  }

  isStarted() {
    return this._started;
  }

  isIPv6Enabled() {
    return false;
  }

  async status() {
    // cached state is usually set by checkConnectivity in firemain process
    let status = await this._getCachedState();
    // if not set, it is not managed by firemain, and fireapi will populate the cached state
    if (status === null) {
      status = await this._isLinkUp();
      await this._setCachedState(status);
      return status;
    } else
      return status;
  }

  async getStatistics() {
    const status = await this.status();
    if (!status)
      return {};

    const intf = this.getInterfaceName();
    const rxBytes = await fs.readFileAsync(`/sys/class/net/${intf}/statistics/rx_bytes`, 'utf8').then(r => Number(r.trim())).catch(() => 0);
    const txBytes = await fs.readFileAsync(`/sys/class/net/${intf}/statistics/tx_bytes`, 'utf8').then(r => Number(r.trim())).catch(() => 0);
    return { bytesIn: rxBytes, bytesOut: txBytes };
  }

  async destroy() {
    await vpnClientEnforcer.destroyRtId(this.getInterfaceName());
    await fs.unlinkAsync(this._getSettingsPath()).catch((err) => { });
    await fs.unlinkAsync(this._getJSONConfigPath()).catch((err) => { });
    await this._deleteCachedState();
    delete instances[this.profileId];
  }

  getInterfaceName() {
    if (!this.profileId) {
      throw new Error("profile id is not defined");
    }
    return `${Constants.VC_INTF_PREFIX}${this.profileId}`
  }

  static getOifIpsetName(uid) {
    if (uid) {
      return `c_oif_${uid.substring(0, 13)}_set`;
    } else
      return null;
  }

  static getRouteIpsetName(uid, hard = true) {
    if (uid) {
      return `c_rt_${hard ? "hard" : "soft"}_${uid.substring(0, 13)}_set`;
    } else
      return null;
  }

  // Explicit routes must work even when Apply To devices use Internet: Direct.
  static getPBRRouteIpsetName(uid, hard = true) {
    if (uid) {
      return `c_rt_pbr_${hard ? "hard" : "soft"}_${uid.substring(0, 13)}_set`;
    } else
      return null;
  }

  static getNetIpsetName(uid, af = 4) {
    if (uid) {
      return `c_net_${uid.substring(0, 13)}_set${af}`;
    } else
      return null;
  }

  static getSelfIpsetName(uid, af = 4) {
    if (uid) {
      return `c_ip_${uid.substring(0, 13)}_set${af}`;
    } else
      return null;
  }

  static getDNSRedirectChainName(uid) {
    return `FW_PR_VC_DNS_${uid.substring(0, 13)}`;
  }

  static async ensureCreateEnforcementEnv(uid) {
    await lock.acquire(`VC_ENFORCE_${uid}`, async () => {
      if (!uid)
        return;
      if (envCreatedMap[uid])
        return;
      const hardRouteIpsetName = VPNClient.getRouteIpsetName(uid);
      await Ipset.create(hardRouteIpsetName, 'list:set', false, { skbinfo: true });

      const softRouteIpsetName = VPNClient.getRouteIpsetName(uid, false);
      await Ipset.create(softRouteIpsetName, 'list:set', false, { skbinfo: true });

      const hardPBRRouteIpsetName = VPNClient.getPBRRouteIpsetName(uid);
      await Ipset.create(hardPBRRouteIpsetName, 'list:set', false, { skbinfo: true });

      const softPBRRouteIpsetName = VPNClient.getPBRRouteIpsetName(uid, false);
      await Ipset.create(softPBRRouteIpsetName, 'list:set', false, { skbinfo: true });

      const selfIpsetName = VPNClient.getSelfIpsetName(uid, 4);
      await Ipset.create(selfIpsetName, 'hash:ip', false, { hashsize: 1024 });

      // routed subnets can come from external config (WireGuard peers' allowedIPs, Tailscale subnet routers), so leave enough headroom
      await Ipset.create(VPNClient.getNetIpsetName(uid, 4), 'hash:net', false, { hashsize: 1024, maxelem: 256 });
      await Ipset.create(VPNClient.getNetIpsetName(uid, 6), 'hash:net', true, { hashsize: 1024, maxelem: 256 });

      const oifIpsetName = VPNClient.getOifIpsetName(uid);
      const oifIpsetName4 = `${oifIpsetName}4`;
      const oifIpsetName6 = `${oifIpsetName}6`;
      await Ipset.create(oifIpsetName, 'list:set');
      // vpn interface name is unique and will not conflict with others, so ipset can be populated here and leave it unchanged in start/stop
      await Ipset.create(oifIpsetName4, 'hash:net,iface', false, { hashsize: 1024, maxelem: 10 });
      await Ipset.create(oifIpsetName6, 'hash:net,iface', true, { hashsize: 1024, maxelem: 10 });
      await Ipset.add(oifIpsetName, oifIpsetName4);
      await Ipset.add(oifIpsetName, oifIpsetName6);

      const dnsRedirectChain = VPNClient.getDNSRedirectChainName(uid);
      await iptc.addRule(new Rule('nat').chn(dnsRedirectChain).opr('-N'));
      await iptc.addRule(new Rule('nat').fam(6).chn(dnsRedirectChain).opr('-N'));

      await fs.mkdirAsync(VPNClient.getDNSRouteConfDir(uid, "hard")).catch((err) => { });
      await fs.mkdirAsync(VPNClient.getDNSRouteConfDir(uid, "soft")).catch((err) => { });
      await fs.mkdirAsync(VPNClient.getPBRDNSRouteConfDir(uid, "hard")).catch((err) => { });
      await fs.mkdirAsync(VPNClient.getPBRDNSRouteConfDir(uid, "soft")).catch((err) => { });
      envCreatedMap[uid] = 1;
    }).catch((err) => {
      log.error(`Failed to create enforcement env for VPN client ${uid}`, err.message);
    });
  }

  static async profileExists(profileId) {
    const profileIds = await this.listProfileIds();
    return profileIds && profileIds.includes(profileId);
  }

  static getConfigDirectory() {

  }

  static async listProfileIds() {
    const dirPath = this.getConfigDirectory();
    const files = await fs.readdirAsync(dirPath).catch(() => []);
    const profileIds = files.filter(filename => filename.endsWith('.settings')).map(filename => filename.slice(0, filename.length - ".settings".length));
    return profileIds;
  }

  // a generic api to get verbose status/error message from vpn client
  async getMessage() {
    return "";
  }

  async getAttributes(includeContent = false) {
    const promises = [];
    const result = { profileId: this.profileId };
    promises.push((async () => {
      const settings = await this.loadSettings();
      result.settings = settings;
      const routedSubnets = await this.getEffectiveRoutedSubnets();
      result.routedSubnets = routedSubnets;
    })());
    promises.push((async () => {
      result.status = await this.status();
    })());
    promises.push((async () => {
      result.internet = await this._getCachedInternetState();
    })());
    promises.push((async () => {
      result.stats = await this.getStatistics();
    })());
    promises.push((async () => {
      result.message = await this.getMessage();
    })());
    promises.push((async () => {
      result.type = await this.constructor.getProtocol();
    })());
    promises.push((async () => {
      result.config = await this.loadJSONConfig() || {};
    })());
    promises.push((async () => {
      result.remoteIP = await this._getRemoteIP();
    })());
    promises.push((async () => {
      result.remoteIP6 = await this._getRemoteIP6();
    })());
    promises.push((async () => {
      result.localIP = await this._getLocalIP();
    })());
    promises.push((async () => {
      result.rtId = await vpnClientEnforcer.getRtId(this.getInterfaceName());
    })());
    promises.push((async () => {
      result.dnsServers = await this._getDNSServers() || [];
    })());
    promises.push((async () => {
      result.sessionLog = includeContent ? await this.getLatestSessionLog() : null;
    })());
    await Promise.all(promises).catch((err) => {
      log.error(`Failed to get attributes of VPN Client ${this.profileId}`, err.message);
    });
    return result;
  }

  async resolveFirewallaDDNS(domain) {
    if (!domain.endsWith("firewalla.org") && !domain.endsWith("firewalla.com"))
      return;
    // first, find DNS zone from AUTHORITY SECTION
    const zone = await execFile("dig", ["+noall", "+authority", "+time=3", "+tries=2", "SOA", domain]).then(result => {
      // owner name of the first authority record
      const record = result.stdout.split('\n').map(line => line.trim()).find(line => line.length > 0);
      return record ? record.split(/\s+/)[0] : null;
    }).catch((err) => {
      log.error(`Failed to find zone of ${domain}`, err.message);
      return null;
    });
    if (!zone)
      return;
    // then, find authoritative DNS server on zone
    const servers = await execFile("dig", ["+time=3", "+tries=2", "+short", "NS", zone]).then(result => result.stdout.trim().split('\n').filter(line => !line.startsWith(";;"))).catch((err) => {
      log.error(`Failed to get servers of zone ${zone}`, err.message);
      return [];
    });
    // finally, send DNS query to authoritative DNS server
    for (const server of servers) {
      const ip = await execFile("dig", ["+short", "+time=3", "+tries=1", `@${server}`, "A", domain]).then(result => result.stdout.trim().split('\n').find(line => new Address4(line).isValid())).catch((err) => {
        log.error(`Failed to resolve ${domain} using ${server}`, err.message);
        return null;
      });
      if (ip && ip !== "0.0.0.0") // 0.0.0.0 is a placeholder if IPv4 is disabled in DDNS
        return ip;
    }
    return null;
  }

  // true, false, or null when it could not be told. clients with a check of their own override this.
  // quick is the check right after a start, which pings less
  async _checkInternetAvailability(quick = false) {
    const ping = await this._runPingTests(quick);
    if (ping === false)
      return false;
    // an inconclusive DNS test counts like a skipped one
    if (await this._runDnsTest() === false)
      return false;
    return ping;
  }

  // runs a command with this client's own mark, so it takes the tunnel the way routed traffic does
  async _execWithClientMark(args, options = {}) {
    return execFile('sudo', [`${f.getFirewallaHome()}/scripts/test_wan.sh`, this.getInterfaceName(), ...args], options);
  }

  async _checkInternetByCurl() {
    for (const ip of INTERNET_TEST_IPS) {
      const result = await this._execWithClientMark(['curl', '-m', '5', '-s', '-o', '/dev/null', `https://${ip}`], { timeout: CURL_TEST_TIMEOUT, killSignal: 'SIGKILL' }).then(() => true).catch((err) => false);
      if (result)
        return true;
    }
    return false;
  }

  // true or false for whether the tunnel reaches the internet, null when that could not be told
  async _isInternetAvailable(quick = false) {
    if (!this._started)
      return null;
    if (!await this._isLinkUp())
      return null;
    const result = await this._checkInternetAvailability(quick);
    log.verbose(`VPN client ${this.profileId} internet availability: ${result}`);
    return result;
  }

  async _runPingTests(quick = false) {
    const configured = this.settings.pingTestTargets;
    const targets = (_.isEmpty(configured) ? INTERNET_TEST_IPS : configured).slice(0, 3);
    const count = this.settings.pingTestCount || PING_TEST_MAX_COUNT;
    const results = await Promise.all(targets.map(target => this._runPingTest(target, quick ? Math.min(count, START_PING_TEST_COUNT) : count)));
    const lossRate = VPNClient.normalizePingLossRate(this.settings.pingTestLossRate);
    const verdict = VPNClient._pingVerdict(results, lossRate);
    log.verbose(`VPN client ${this.profileId} ping tests [${results.map(r => `${r.target} ${r.successCount}/${r.totalCount}`)}] max loss ${lossRate}% verdict ${verdict}`);
    return verdict;
  }

  async _runPingTest(target, count = PING_TEST_MAX_COUNT) {
    // a round has to end inside the 30s check interval
    count = Number.isInteger(count) && count > 0 ? Math.min(count, PING_TEST_MAX_COUNT) : PING_TEST_MAX_COUNT;
    // successCount stays null when ping printed no statistics, then the target says nothing
    const result = { target, totalCount: count, successCount: null };
    // Validate target: must be a real IPv4 or IPv6 address
    const isV4 = new Address4(target).isValid();
    const isV6 = !isV4 && new Address6(target).isValid();
    if (!isV4 && !isV6) {
      log.warn(`VPN ${this.profileId} ping test: invalid target address: ${target}`);
      return result;
    }
    const ping = isV4 ? "ping" : "ping6";
    const rtId = await vpnClientEnforcer.getRtId(this.getInterfaceName()); // rt id will be used as mark of ping packets
    const ips = isV4 ? await this.getVpnIP4s() : await this.getVpnIP6s();
    const args = [ping, '-n', '-q', '-m', String(rtId), '-c', String(count)];
    if (_.isArray(ips) && ips.length > 0) {
      const srcIp = isV4 ? new Address4(ips[0]) : new Address6(ips[0]);
      args.push('-I', srcIp.addressMinusSuffix);
    }
    args.push('-W', '1', '-i', '1', target);
    // ping exits 1 on total loss and still prints the statistics
    const stdout = await execFile('sudo', args, { timeout: PING_TEST_TIMEOUT, killSignal: 'SIGKILL' }).then(output => output.stdout).catch(err => err.stdout);
    result.successCount = VPNClient._parsePingReceived(stdout);
    log.debug(`Ping test result on VPN client ${this.profileId}`, result);
    return result;
  }

  // parse "N received" or "N packets received" from ping statistics line, null if there is none
  static _parsePingReceived(stdout) {
    const match = (stdout || "").match(/(\d+)\s+(?:packets\s+)?received/);
    return match ? Number(match[1]) : null;
  }

  static normalizePingLossRate(value) {
    // At 100% even a completely unreachable target would pass.
    return Number.isFinite(value) ? _.clamp(value, 0, 99) : DEFAULT_PING_LOSS_RATE;
  }

  static _pingVerdict(results, lossRate = DEFAULT_PING_LOSS_RATE) {
    return VPNClient._anyVerdict(results.map(r => r.successCount === null ? null :
      (r.totalCount - r.successCount) * 100 <= r.totalCount * lossRate));
  }

  // true if any probe passed, false if all of them failed, null if none passed and some could not tell
  static _anyVerdict(verdicts) {
    if (verdicts.includes(true))
      return true;
    return verdicts.includes(null) ? null : false;
  }

  // test_wan.sh marks the command through the platform's cgroup_sock_mark, the net_cls fallback of the others is not relied on
  _isDnsTestSupported() {
    return fs.existsSync(`${platform.getPlatformFilesPath()}/cgroup_sock_mark`);
  }

  async _runDnsTest() {
    if (!this.settings.routeDNS || !this._isDnsTestSupported())
      return true;
    const servers = (await this._getDNSServers() || []).filter(server => net.isIPv4(server)).slice(0, 3);
    if (_.isEmpty(servers))
      return true;
    const domain = this.settings.dnsTestDomain || DEFAULT_DNS_TEST_DOMAIN;
    // the domain ends up in a root shell line of test_wan.sh, and settings can also be saved without the API check
    if (!_.isString(domain) || !validator.isFQDN(domain)) {
      log.warn(`VPN client ${this.profileId} DNS test: invalid domain ${domain}`);
      return null;
    }
    const verdicts = await Promise.all(servers.map(server =>
      this._execWithClientMark(['dig', ...buildDigArgs({ host: server, domain })], { timeout: DNS_TEST_TIMEOUT, killSignal: 'SIGKILL' })
        .then(() => 0).catch(err => err.code).then(code => VPNClient._digVerdict(code))
    ));
    log.verbose(`VPN client ${this.profileId} DNS tests [${servers}] verdicts [${verdicts}]`);
    return VPNClient._anyVerdict(verdicts);
  }

  // dig exits 0 on any reply (NXDOMAIN and SERVFAIL included) and 9 on none. any other code (dig missing,
  // killed, test_wan.sh failing to set up) says nothing about the internet
  static _digVerdict(code) {
    if (code === 0)
      return true;
    return code === 9 ? false : null;
  }

  async _setRouteMarkInRedis() {
    const rtId = await vpnClientEnforcer.getRtId(this.getInterfaceName());
    await rclient.setAsync(VPNClient.getRouteMarkKey(this.profileId), rtId);
  }

  async _resetRouteMarkInRedis() {
    await rclient.unlinkAsync(VPNClient.getRouteMarkKey(this.profileId));
  }

  static getRouteMarkKey(profileId) {
    return `${Constants.VPN_ROUTE_MARK_KEY_PREFIX}:${profileId}`;
  }

  async getLatestSessionLog() {
    return null;
  }

  static getStateCacheKey(profileId) {
    return `VC:${profileId}:connState`;
  }

  static getInternetStateCacheKey(profileId) {
    return `VC:${profileId}:internetState`;
  }

  async _setCachedState(state) {
    await rclient.setAsync(VPNClient.getStateCacheKey(this.profileId), state);
    await rclient.expireAsync(VPNClient.getStateCacheKey(this.profileId), 86400 * 7);
  }

  // true or false while the internet behind the tunnel is judged, null when it is not (stopped, just started)
  async _setCachedInternetState(state) {
    const key = VPNClient.getInternetStateCacheKey(this.profileId);
    if (_.isNil(state))
      return rclient.delAsync(key);
    await rclient.setAsync(key, state);
    await rclient.expireAsync(key, 86400 * 7);
  }

  async _getCachedInternetState() {
    return VPNClient._getCachedBoolean(VPNClient.getInternetStateCacheKey(this.profileId));
  }

  async _getCachedState() {
    return VPNClient._getCachedBoolean(VPNClient.getStateCacheKey(this.profileId));
  }

  static async _getCachedBoolean(key) {
    const state = await rclient.getAsync(key);
    switch (state) {
      case "true":
        return true;
      case "false":
        return false;
      default:
        return null;
    }
  }

  async _deleteCachedState() {
    await rclient.delAsync(VPNClient.getStateCacheKey(this.profileId), VPNClient.getInternetStateCacheKey(this.profileId));
  }

  static async notifyWanSwitched() {
    const profileIds = Object.keys(instances);
    profileIds.forEach(id => {
      log.info(`VPN client ${id} need to execute lan switched ...`);
      sem.emitEvent({
        type: "link_wan_switched",
        profileId: id,
        suppressEventLogging: true,
      });
    });
  }
}

module.exports = VPNClient;
