/*    Copyright 2020-2026 Firewalla Inc.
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

const log = require('./logger.js')(__filename);

const net = require('net');
const { execFile } = require('child-process-promise');
const VPNClient = require('../extension/vpnclient/VPNClient.js');
const fs = require('fs');
const Promise = require('bluebird');
const routing = require('../extension/routing/routing.js');
const { Rule } = require('./Iptables');
const ipset = require('./Ipset.js');
const iptc = require('../control/IptablesControl.js');
Promise.promisifyAll(fs);
const f = require('./Firewalla.js');
const sem = require('../sensor/SensorEventManager.js').getInstance();
const _ = require('lodash');
const AsyncLock = require('../vendor_lib/async-lock');
const lock = new AsyncLock();
const LOCK_REFRESH = "LOCK_REFRESH_RT";
const ipTool = require('ip');
const Constants = require('./Constants.js');
const rclient = require('../util/redis_manager.js').getRedisClient();
const Config = require('./config.js')
const envCreatedMap = {};

const instances = {};

class VirtWanGroup {
  constructor(o) {
    const uuid = o.uuid;
    if (!uuid)
      return null;
    if (!VirtWanGroup.isUUIDValid(uuid)) {
      log.error(`VirtWanGroup: invalid uuid format: ${uuid}`);
      return null;
    }
    if (!instances[uuid]) {
      this.uuid = uuid;
      this.name = o.name;
      this.wans = o.wans;
      this.type = o.type;
      this.strictVPN = o.strictVPN || false;
      if (this.type === "primary_standby")
        this.failback = o.failback || false;

      this.connState = {};
      this.applyConfig();
      instances[uuid] = this;
      if (f.isMain()) {
        this._linkStateEventListener = async (event) => {
          if (this._hasMember(event.profileId)) {
            await this.processLinkStateEvent(event);
          }
        };
        sem.on("link_state_change", this._linkStateEventListener);
        this._refreshRTListener = async (event) => {
          if (this._hasMember(event.profileId)) {
            await this.refreshRT().catch((err) => {
              log.error(`Failed to refresh routing table of virtual wan group ${this.uuid}`, err.message);
            });
          }
        }
        sem.on("VPNClient:Started", this._refreshRTListener);
        this._memberEstablishedListener = async (event) => {
          if (this._hasMember(event.profileId)) {
            await this.processMemberEstablished(event.profileId);
          }
        };
        sem.on("VPNClient:Established", this._memberEstablishedListener);
        sem.on("VPNClient:Stopped", this._refreshRTListener);
        sem.on("VPNClient:SettingsChanged", this._refreshRTListener);
      }
    } else
      instances[uuid].update(o);
    return instances[uuid];
  }

  update(o) {
    let refreshNeeded = false;
    if (!_.isEqual(this.wans, o.wans) || !_.isEqual(this.type, o.type) || !_.isEqual(this.failback, o.failback) || !_.isEqual(this.strictVPN, o.strictVPN))
      refreshNeeded = true;
    this.name = o.name;
    this.wans = o.wans;
    this.type = o.type;
    this.strictVPN = o.strictVPN || false;
    if (this.type === "primary_standby")
      this.failback = o.failback || false;
    else
      delete this.failback;
    this.applyConfig();
    return refreshNeeded;
  }

  static isUUIDValid(uuid) {
    return /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(uuid);
  }

  static hasMember(profileId) {
    return Object.values(instances).some(group => group._hasMember(profileId));
  }

  _hasMember(profileId) {
    return this.wans.some(wan => wan.profileId === profileId);
  }

  static getRedisKeyName(uuid) {
    return `virt_wan_group:${uuid}`;
  }

  static getRouteIpsetName(uid, hard = true) {
    if (uid) {
      return `c_rt_vwg_${hard ? "hard" : "soft"}_${uid.substring(0, 13)}_set`;
    } else
      return null;
  }

  // PBR ipset, decoupled from the group's strictVPN and members' Internet toggle: hard kept on disconnect
  // (kill-switch), soft falls back. uid truncated to 9 chars to keep the ipset name within the 31-char limit.
  static getPBRRouteIpsetName(uid, hard = true) {
    if (uid) {
      return `c_rt_vwg_pbr_${hard ? "hard" : "soft"}_${uid.substring(0, 9)}_set`;
    } else
      return null;
  }

  static getDNSRedirectChainName(uid) {
    return `FW_PR_VWG_DNS_${uid.substring(0, 13)}`;
  }

  static async ensureCreateEnforcementEnv(uid) {
    await lock.acquire(`VWG_ENFORCE_${uid}`, async () => {
      if (!uid)
        return;
      if (envCreatedMap[uid])
        return;
      const hardRouteIpsetName = VirtWanGroup.getRouteIpsetName(uid);
      await ipset.create(hardRouteIpsetName, 'list:set', false, { skbinfo: true });

      const softRouteIpsetName = VirtWanGroup.getRouteIpsetName(uid, false);
      await ipset.create(softRouteIpsetName, 'list:set', false, { skbinfo: true });

      const hardPBRRouteIpsetName = VirtWanGroup.getPBRRouteIpsetName(uid);
      await ipset.create(hardPBRRouteIpsetName, 'list:set', false, { skbinfo: true });

      const softPBRRouteIpsetName = VirtWanGroup.getPBRRouteIpsetName(uid, false);
      await ipset.create(softPBRRouteIpsetName, 'list:set', false, { skbinfo: true });

      const dnsRedirectChain = VirtWanGroup.getDNSRedirectChainName(uid);
      await iptc.addRule(new Rule('nat').chn(dnsRedirectChain).opr('-N'));
      await iptc.addRule(new Rule('nat').fam(6).chn(dnsRedirectChain).opr('-N'));

      await fs.promises.mkdir(VirtWanGroup.getDNSRouteConfDir(uid, "hard")).catch((err) => { });
      await fs.promises.mkdir(VirtWanGroup.getDNSRouteConfDir(uid, "soft")).catch((err) => { });
      await fs.promises.mkdir(VirtWanGroup.getPBRDNSRouteConfDir(uid, "hard")).catch((err) => { });
      await fs.promises.mkdir(VirtWanGroup.getPBRDNSRouteConfDir(uid, "soft")).catch((err) => { });
      envCreatedMap[uid] = 1;
    }).catch((err) => {
      log.error(`Failed to create enforcement env for VWG ${uid}`, err.message);
    });
  }

  // one refresh at a time per group: refreshes started by events close together (two members stopped by one
  // policy apply) could otherwise finish out of order and leave the state an earlier one read
  // condition is checked under the lock, so a rebuild that just ran is not repeated
  async refreshRT(condition) {
    await lock.acquire(`VWG_REFRESH_RT_${this.uuid}`, async () => {
      if (!condition || await condition())
        await this._refreshRT();
    });
  }

  async _refreshRT() {
    // queued behind the teardown of this group, it would create its routing table and dnsmasq config again
    if (this._destroyed) {
      log.info(`Virtual wan group ${this.uuid} is removed, skip refreshing its routing table`);
      return;
    }
    // the unreachable defaults stay, so marked traffic can't leak to the WAN while the table is rebuilt;
    // throw routes go too, a reused table may still hold a deleted VPN client's
    for (const type of ["unicast", "throw"])
      await routing.flushRoutingTable(this._getRTName(), null, null, null, type).catch((err) => { });
    // Unreachable default (lowest priority) drops VWG-marked traffic when no member is up. Added regardless of
    // strictVPN so a hard (Static) PBR rule keeps blocking on disconnect instead of leaking to the default WAN.
    await routing.addRouteToTable("default", null, null, this._getRTName(), 65536, 4, "unreachable").catch((err) => { });
    await routing.addRouteToTable("default", null, null, this._getRTName(), 65536, 6, "unreachable").catch((err) => { });
    let anyWanEnabled = false;
    let anyWanReady = false;
    const routedDnsServers = [];
    switch (this.type) {
      case "single":
      case "primary_standby": {
        const wans = Object.values(this.connState).sort((w1, w2) => w1.seq - w2.seq);
        let activeWanFound = false;
        for (const wan of wans) {
          const profileId = wan.profileId
          const c = VPNClient.getInstance(profileId);
          if (!c || !c.isStarted()) {
            log.warn(`VPN client ${profileId} is not found or is not started in virtual wan group ${this.uuid}, skip it in refreshRT`);
            delete wan.ready;
            wan.active = false;
            wan.enabled = false;
            continue;
          }
          if (wan.ready)
            anyWanReady = true;
          anyWanEnabled = true;
          wan.enabled = true;
          if (!activeWanFound && wan.ready === true) {
            wan.active = true;
            activeWanFound = true;
          } else
            wan.active = false;
          const metric = wan.seq + 1 + (wan.ready ? 0 : 100);
          const gw = await c._getRemoteIP();
          const gw6 = await c._getRemoteIP6();
          const localIP6 = await c._getLocalIP6();
          await routing.addRouteToTable("default", gw, c.getInterfaceName(), this._getRTName(), metric, 4).catch((err) => { });
          if (localIP6)
            await routing.addRouteToTable("default", gw6, c.getInterfaceName(), this._getRTName(), metric, 6).catch((err) => { });
          const dnsServers = await c.getDNSServers();
          for (const dnsServer of dnsServers) {
            let af = 4;
            if (!ipTool.isV4Format(dnsServer) && ipTool.isV6Format(dnsServer)) {
              af = 6;
            }
            if (af == 4)
              await routing.addRouteToTable(dnsServer, gw, c.getInterfaceName(), this._getRTName(), metric, af).catch((err) => { });
            else {
              if (localIP6)
                await routing.addRouteToTable(dnsServer, gw6, c.getInterfaceName(), this._getRTName(), metric, af).catch((err) => { });
            }
          }
          const vpnSubnets = await c.getEffectiveRoutedSubnets();
          if (_.isArray(vpnSubnets)) {
            for (const vpnSubnet of vpnSubnets) {
              const ipSubnets = vpnSubnet.split('/');
              if (ipSubnets.length < 1) {
                continue;
              }
              const ip = ipSubnets[0];
              let af = 4;
              if (!ipTool.isV4Format(ip) && ipTool.isV6Format(ip))
                af = 6;
              if (af == 4)
                await routing.addRouteToTable(vpnSubnet, gw, c.getInterfaceName(), this._getRTName(), metric, af).catch((err) => { });
              else {
                if (localIP6) {
                  await routing.addRouteToTable(vpnSubnet, gw6, c.getInterfaceName(), this._getRTName(), metric, af).catch((err) => { });
                }
              }
            }
          }
          const settings = await c.loadSettings();
          if (wan.ready && settings.routeDNS)
            Array.prototype.push.apply(routedDnsServers, dnsServers);
        }
        break;
      }
      case "load_balance": {
        let seq = 0;
        const wans = Object.values(this.connState);
        const multiPathDesc = [];
        const multiPathDesc6 = [];
        for (const wan of wans) {
          const profileId = wan.profileId
          const c = VPNClient.getInstance(profileId);
          if (!c || !c.isStarted()) {
            log.warn(`VPN client ${profileId} is not found or is not started in virtual wan group ${this.uuid}, skip it in refreshRT`);
            delete wan.ready;
            wan.active = false;
            wan.enabled = false;
            continue;
          }
          if (wan.ready)
            anyWanReady = true;
          anyWanEnabled = true;
          wan.enabled = true;
          wan.active = wan.ready;
          let metric = seq + 1;
          const gw = await c._getRemoteIP();
          const gw6 = await c._getRemoteIP6();
          const localIP6 = await c._getLocalIP6();
          if (wan.ready) {
            multiPathDesc.push({ nextHop: gw, dev: c.getInterfaceName(), weight: wan.weight });
            if (localIP6)
              multiPathDesc6.push({ nextHop: gw6, dev: c.getInterfaceName(), weight: wan.weight });
          } else {
            metric = seq + 1 + 100;
            await routing.addRouteToTable("default", gw, c.getInterfaceName(), this._getRTName(), metric, 4).catch((err) => { });
            if (localIP6)
              await routing.addRouteToTable("default", gw6, c.getInterfaceName(), this._getRTName(), metric, 6).catch((err) => { });
          }
          const dnsServers = await c.getDNSServers();
          for (const dnsServer of dnsServers) {
            let af = 4;
            if (!ipTool.isV4Format(dnsServer) && ipTool.isV6Format(dnsServer)) {
              af = 6;
            }
            if (af == 4)
              await routing.addRouteToTable(dnsServer, gw, c.getInterfaceName(), this._getRTName(), metric, af).catch((err) => { });
            else {
              if (localIP6)
                await routing.addRouteToTable(dnsServer, gw6, c.getInterfaceName(), this._getRTName(), metric, af).catch((err) => { });
            }
          }
          const vpnSubnets = await c.getEffectiveRoutedSubnets();
          if (_.isArray(vpnSubnets)) {
            for (const vpnSubnet of vpnSubnets) {
              const ipSubnets = vpnSubnet.split('/');
              if (ipSubnets.length < 1) {
                continue;
              }
              const ip = ipSubnets[0];
              let af = 4;
              if (!ipTool.isV4Format(ip) && ipTool.isV6Format(ip))
                af = 6;
              if (af == 4)
                await routing.addRouteToTable(vpnSubnet, gw, c.getInterfaceName(), this._getRTName(), metric, af).catch((err) => { });
              else {
                if (localIP6)
                  await routing.addRouteToTable(vpnSubnet, gw6, c.getInterfaceName(), this._getRTName(), metric, af).catch((err) => { });
              }
            }
          }
          const settings = await c.loadSettings();
          if (wan.ready && settings.routeDNS)
            Array.prototype.push.apply(routedDnsServers, dnsServers);
          seq++;
        }
        if (multiPathDesc.length > 0)
          await routing.addMultiPathRouteToTable("default", this._getRTName(), 4, 1, ...multiPathDesc).catch((err) => { });
        if (multiPathDesc6.length > 0)
          await routing.addMultiPathRouteToTable("default", this._getRTName(), 6, 1, ...multiPathDesc6).catch((err) => { });
        break;
      }
      default:
    }
    log.info(`Routing table of virtual wan group ${this.uuid} is refreshed, final state: `, this.connState);
    const rtId = await routing.createCustomizedRoutingTable(this._getRTName(), routing.RT_TYPE_VC);
    if (!rtId)
      return;
    const rtIdHex = Number(rtId).toString(16);
    if (anyWanEnabled && this.strictVPN || anyWanReady) {
      // populate hard route ipset with skbmark
      const hardRouteIpsetName = VirtWanGroup.getRouteIpsetName(this.uuid);
      await ipset.add(hardRouteIpsetName, ipset.CONSTANTS.IPSET_MATCH_ALL_SET4, { skbmark: `0x${rtIdHex}/${routing.MASK_ALL}` });
      await ipset.add(hardRouteIpsetName, ipset.CONSTANTS.IPSET_MATCH_ALL_SET6, { skbmark: `0x${rtIdHex}/${routing.MASK_ALL}` });
      if (!_.isEmpty(routedDnsServers)) {
        await ipset.add(hardRouteIpsetName, ipset.CONSTANTS.IPSET_MATCH_DNS_PORT_SET, { skbmark: `0x${rtIdHex}/${routing.MASK_ALL}` });
        await this._enableDNSRoute("hard");
      } else {
        await ipset.del(hardRouteIpsetName, ipset.CONSTANTS.IPSET_MATCH_DNS_PORT_SET);
        await this._disableDNSRoute("hard");
      }
      await this._setRouteMarkInRedis(rtId);
    } else {
      await ipset.flush(VirtWanGroup.getRouteIpsetName(this.uuid));
      await this._disableDNSRoute("hard");
      await this._resetRouteMarkInRedis();
    }
    if (anyWanReady) {
      // populate soft route ipset with skbmark
      const softRouteIpsetName = VirtWanGroup.getRouteIpsetName(this.uuid, false);
      await ipset.add(softRouteIpsetName, ipset.CONSTANTS.IPSET_MATCH_ALL_SET4, { skbmark: `0x${rtIdHex}/${routing.MASK_ALL}` });
      await ipset.add(softRouteIpsetName, ipset.CONSTANTS.IPSET_MATCH_ALL_SET6, { skbmark: `0x${rtIdHex}/${routing.MASK_ALL}` });
      if (!_.isEmpty(routedDnsServers)) {
        await ipset.add(softRouteIpsetName, ipset.CONSTANTS.IPSET_MATCH_DNS_PORT_SET, { skbmark: `0x${rtIdHex}/${routing.MASK_ALL}` });
        await this._enableDNSRoute("soft");
      } else {
        await ipset.del(softRouteIpsetName, ipset.CONSTANTS.IPSET_MATCH_DNS_PORT_SET);
        await this._disableDNSRoute("soft");
      }
    } else {
      await ipset.flush(VirtWanGroup.getRouteIpsetName(this.uuid, false));
      await this._disableDNSRoute("soft");
    }
    // PBR ipsets / DNS routes, decoupled from strictVPN and routeDNS.
    // hard: always populated, kept on disconnect (Static kill-switch).
    const hardPBRRouteIpsetName = VirtWanGroup.getPBRRouteIpsetName(this.uuid);
    await ipset.add(hardPBRRouteIpsetName, ipset.CONSTANTS.IPSET_MATCH_ALL_SET4, { skbmark: `0x${rtIdHex}/${routing.MASK_ALL}` });
    await ipset.add(hardPBRRouteIpsetName, ipset.CONSTANTS.IPSET_MATCH_ALL_SET6, { skbmark: `0x${rtIdHex}/${routing.MASK_ALL}` });
    await this._enablePBRDNSRoute("hard");
    // soft: populated only while a member is ready, flushed otherwise (Preferred fallback).
    const softPBRRouteIpsetName = VirtWanGroup.getPBRRouteIpsetName(this.uuid, false);
    if (anyWanReady) {
      await ipset.add(softPBRRouteIpsetName, ipset.CONSTANTS.IPSET_MATCH_ALL_SET4, { skbmark: `0x${rtIdHex}/${routing.MASK_ALL}` });
      await ipset.add(softPBRRouteIpsetName, ipset.CONSTANTS.IPSET_MATCH_ALL_SET6, { skbmark: `0x${rtIdHex}/${routing.MASK_ALL}` });
      await this._enablePBRDNSRoute("soft");
    } else {
      await ipset.flush(softPBRRouteIpsetName);
      await this._disablePBRDNSRoute("soft");
    }
    // Upstream for PBR DNS: a ready member's DNS (reachable through its own tunnel), so it works even with
    // routeDNS off. Prefer a routeDNS-enabled member to keep device-level behavior unchanged; none ready => blocked.
    const readyDnsServers = [];
    for (const wan of Object.values(this.connState)) {
      if (!wan.ready) {
        continue;
      }
      const client = VPNClient.getInstance(wan.profileId);
      if (client) {
        Array.prototype.push.apply(readyDnsServers, await client.getDNSServers());
      }
    }
    const markDnsServer = (!_.isEmpty(routedDnsServers) && routedDnsServers[0]) || (!_.isEmpty(readyDnsServers) && readyDnsServers[0]);
    const DNSMASQ = require('../extension/dnsmasq/dnsmasq.js');
    const dnsmasq = new DNSMASQ();
    // mark=/server= bridge always written so PBR DNS routes tagged queries through the VWG; block when no upstream.
    const dnsmasqEntries = [`mark=${rtId}$${VirtWanGroup.getDnsMarkTag(this.uuid)}$*!${Constants.DNS_DEFAULT_WAN_TAG}`];
    if (markDnsServer) {
      dnsmasqEntries.push(`server=${markDnsServer}$${VirtWanGroup.getDnsMarkTag(this.uuid)}$*!${Constants.DNS_DEFAULT_WAN_TAG}`);
    } else {
      dnsmasqEntries.push(`server=//$${VirtWanGroup.getDnsMarkTag(this.uuid)}$*!${Constants.DNS_DEFAULT_WAN_TAG}`);
    }
    await dnsmasq.writeConfig(this._getDnsmasqConfigPath(), dnsmasqEntries).catch((err) => { });
    dnsmasq.scheduleRestartDNSService();
    await this._updateDNSRedirectChain(routedDnsServers);
  }

  static getDnsMarkTag(uuid) {
    return `vwg_${uuid.substring(0, 13)}`;
  }

  async _updateDNSRedirectChain(dnsServers) {
    log.info(`Updating dns redirect chain for virtual wan group ${this.uuid}`, dnsServers);

    const chain = VirtWanGroup.getDNSRedirectChainName(this.uuid);
    const rtId = await routing.createCustomizedRoutingTable(this._getRTName(), routing.RT_TYPE_VC);
    await iptc.addRule(new Rule('nat').chn(chain).opr('-F'));
    await iptc.addRule(new Rule('nat').fam(6).chn(chain).opr('-F'));
    for (let i in dnsServers) {
      const dnsServer = dnsServers[i];
      const fam = net.isIP(dnsServer)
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

  _hasValidDefaultForDev(routeOutput, intf) {
    const lines = routeOutput.trim().split('\n');
    let inDefaultRoute = false;
    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed)
        continue;
      // a non-indented line starts a route, an indented one is a nexthop of a multipath default; ip ends each line with a space
      if (!/^\s/.test(line))
        inDefaultRoute = trimmed.startsWith('default ') && !trimmed.includes(' unreachable ');
      if (inDefaultRoute && ` ${trimmed} `.includes(` dev ${intf} `))
        return true;
    }
    return false;
  }

  async _memberRoutesMissing(profileId) {
    const c = VPNClient.getInstance(profileId);
    if (!c || !c.isStarted())
      return false;
    // Only check shortly after (re)start just happened.
    if (c._lastStartTime && Date.now() - c._lastStartTime > 120000)
      return false;
    const intf = c.getInterfaceName();
    if (!intf)
      return false;
    const tableName = this._getRTName();
    try {
      // IPv4 alone: refreshRT adds an IPv4 default for every member, an IPv6 one only for some,
      // so a leftover IPv6 route must not count
      const { stdout } = await execFile("ip", ["-4", "route", "show", "table", tableName]);
      return !this._hasValidDefaultForDev(stdout, intf);
    } catch (err) {
      log.error(`Failed to check routing table of virtual wan group ${this.uuid} for ${profileId}`, err.message);
      return false;
    }
  }

  // a (re)built tunnel interface takes the member's routes out of this table, a start while it stays ready brings no other event
  async processMemberEstablished(profileId) {
    await lock.acquire(`${LOCK_REFRESH}_${this.uuid}`, async () => {
      // a member that is not ready gets its routes back when it turns ready
      if (_.get(this.connState, [profileId, "ready"]) === true)
        await this.refreshRT(() => this._memberRoutesMissing(profileId));
    }).catch((err) => {
      log.error(`Failed to refresh routing table of virtual wan group ${this.uuid} after ${profileId} established`, err.message);
    });
  }

  async processLinkStateEvent(e) {
    let refreshRTNeeded = false;
    let generateAlarmNeeded = false;
    let wanSwitched = false;
    await lock.acquire(`${LOCK_REFRESH}_${this.uuid}`, async () => {
      const profileId = e.profileId;
      // a member is ready when its tunnel is up and the internet works behind it
      if (e.link === true && e.internet === true) {
        if (this.connState[profileId] && this.connState[profileId].ready !== true) {
          if (this.type === "primary_standby" && (this.connState[profileId].seq < _.get(Object.values(this.connState).find(o => o.active), "seq", 100) && this.failback === true || !Object.values(this.connState).some(wan => wan.ready === true))
            || this.type === "load_balance"
            || this.connState[profileId].enabled === false) {
            wanSwitched = true;
            refreshRTNeeded = true;
          }
          if (this.connState[profileId].enabled && this.connState[profileId].ready === false)
            generateAlarmNeeded = true;
          this.connState[profileId].ready = true;
        }
        // routeUpdated will be set if the event is trigger by route update message from underlying vpn client
        // this may imply the VPN client has been reset and reconnected immediately and is not detected by periodical connectivity test, this usually happens on openvpn
        // so always refresh routing table in this case as previous routes may be removed when openvpn is reset
        if (e.routeUpdated === true || await this._memberRoutesMissing(profileId))
          refreshRTNeeded = true;
      } else if (this.connState[profileId] && this.connState[profileId].ready !== false) {
        if (this.connState[profileId].active === true && this.type !== "single") {
          wanSwitched = true;
          refreshRTNeeded = true;
        }
        this.connState[profileId].ready = false;
        generateAlarmNeeded = true;
      }
      if (refreshRTNeeded) {
        await this.refreshRT().catch((err) => {
          log.error(`Failed to refresh routing table of virtual wan group ${this.uuid}`, err.message);
        });
      }
      // save connState to redis
      if (await rclient.existsAsync(VirtWanGroup.getRedisKeyName(this.uuid))) { // in case the group is deleted concurrently in fireapi
        await rclient.hsetAsync(VirtWanGroup.getRedisKeyName(this.uuid), "connState", JSON.stringify(this.connState));
        if (generateAlarmNeeded) {
          await this.generateConnChangeAlarm(e, wanSwitched).catch((err) => {
            log.error(`Failed to generate connectivity change alarm`, err.message);
          });
        }
      }
    }).catch((err) => {
      log.error(`Failed to process link state event of virtual wan group ${this.uuid}`, e, err.message);
    });
  }

  async generateConnChangeAlarm(e, wanSwitched) {
    const vpnClient = VPNClient.getInstance(e.profileId);
    if (!vpnClient)
      return;
    const name = vpnClient.getDisplayName();
    const protocol = vpnClient.constructor.getProtocol();
    const subtype = _.get(vpnClient, ["settings", "subtype"]);
    // the members in use now, active is not refreshed when the member of a single group goes down or up
    const activeVPNs = Object.values(this.connState).filter(v => v.ready === true && (v.active || this.type === "single")).map(v => {
      const vc = VPNClient.getInstance(v.profileId)
      return vc && vc.getDisplayName();
    }).filter(n => !_.isEmpty(n));
    const total = Object.keys(this.connState).filter(profileId => VPNClient.getInstance(profileId)).length;
    // read once, connState can change during the usage read below
    const ready = _.get(this.connState, [e.profileId, "ready"]);
    const alarmFeatureName = ready ? Constants.FEATURE_VPN_RESTORE : Constants.FEATURE_VPN_DISCONNECT;
    if (Config.isFeatureOn(alarmFeatureName)) {
      const HostManager = require('./HostManager.js');
      const hostManager = new HostManager();
      // read in the routing lock, so alarms of one group keep the transition order
      const usage = await hostManager.getVpnUsage(`${Constants.ACL_VIRT_WAN_GROUP_PREFIX}${this.uuid}`);
      const Alarm = require('../alarm/Alarm.js');
      const AM2 = require('../alarm/AlarmManager2.js');
      const am2 = new AM2();
      const alarm = new Alarm.VWGConnAlarm(
        Date.now() / 1000,
        name,
        Object.assign(Alarm.vpnUsageFields('vwg', usage), {
          "p.iface.name": name,
          "p.active.wans": activeVPNs,
          "p.wan.switched": wanSwitched,
          "p.wan.type": this.type,
          "p.ready": ready,
          "p.vwg.name": this.name,
          "p.vwg.uuid": this.uuid,
          "p.vwg.strictvpn": this.strictVPN,
          "p.wan.total": total,
          "p.vpn.protocol": protocol,
          "p.vpn.subtype": subtype,
          "p.vpn.profileid": e.profileId,
          "p.vpn.displayname": vpnClient.getDisplayName(),
        })
      );
      am2.enqueueAlarm(alarm);
    }
  }

  _getRTName() {
    return `vwg_${this.uuid.substring(0, 13)}`;
  }

  _getDnsmasqConfigPath() {
    return `${f.getUserConfigFolder()}/dnsmasq/vwg_${this.uuid}.conf`;
  }

  _getDnsmasqRouteConfigPath(routeType = "hard") {
    return `${f.getUserConfigFolder()}/dnsmasq/vwg_${this.uuid}_${routeType}.conf`;
  }

  _getDnsmasqPBRRouteConfigPath(routeType = "hard") {
    return `${f.getUserConfigFolder()}/dnsmasq/vwg_pbr_${this.uuid}_${routeType}.conf`;
  }

  static getDNSRouteConfDir(uuid, routeType = "hard") {
    return `${f.getUserConfigFolder()}/dnsmasq/VWG:${uuid}_${routeType}`;
  }

  static getPBRDNSRouteConfDir(uuid, routeType = "hard") {
    return `${f.getUserConfigFolder()}/dnsmasq/VWG_PBR:${uuid}_${routeType}`;
  }

  async _enableDNSRoute(routeType = "hard") {
    const DNSMASQ = require('../extension/dnsmasq/dnsmasq.js');
    const dnsmasq = new DNSMASQ();
    await dnsmasq.writeConfig(this._getDnsmasqRouteConfigPath(routeType), `conf-dir=${VirtWanGroup.getDNSRouteConfDir(this.uuid, routeType)}`).catch((err) => { });
    dnsmasq.scheduleRestartDNSService();
  }

  async _disableDNSRoute(routeType = "hard") {
    const DNSMASQ = require('../extension/dnsmasq/dnsmasq.js');
    const dnsmasq = new DNSMASQ();
    await fs.promises.unlink(this._getDnsmasqRouteConfigPath(routeType)).catch((err) => { });
    dnsmasq.scheduleRestartDNSService();
  }

  async _enablePBRDNSRoute(routeType = "hard") {
    const DNSMASQ = require('../extension/dnsmasq/dnsmasq.js');
    const dnsmasq = new DNSMASQ();
    await dnsmasq.writeConfig(this._getDnsmasqPBRRouteConfigPath(routeType), `conf-dir=${VirtWanGroup.getPBRDNSRouteConfDir(this.uuid, routeType)}`).catch((err) => { });
    dnsmasq.scheduleRestartDNSService();
  }

  async _disablePBRDNSRoute(routeType = "hard") {
    const DNSMASQ = require('../extension/dnsmasq/dnsmasq.js');
    const dnsmasq = new DNSMASQ();
    await fs.promises.unlink(this._getDnsmasqPBRRouteConfigPath(routeType)).catch((err) => { });
    dnsmasq.scheduleRestartDNSService();
  }

  applyConfig() {
    const previousState = JSON.parse(JSON.stringify(this.connState));
    this.connState = {};
    for (const wan of this.wans) {
      const profileId = wan.profileId;
      switch (this.type) {
        case "single":
        case "primary_standby": {
          this.connState[profileId] = {
            profileId: profileId,
            seq: wan.seq,
            ready: previousState.hasOwnProperty(profileId) ? previousState[profileId].ready : true,
            active: previousState.hasOwnProperty(profileId) ? previousState[profileId].active : false
          };
          break;
        }
        case "load_balance": {
          this.connState[profileId] = {
            profileId: profileId,
            weight: wan.weight,
            ready: previousState.hasOwnProperty(profileId) ? previousState[profileId].ready : true,
            active: previousState.hasOwnProperty(profileId) ? previousState[profileId].active : false
          };
          break;
        }
        default:
      }
    }
  }

  // this function is invoked when the virtual wan group is created or initialized in a process's lifecycle
  async createEnv() {
    await VirtWanGroup.ensureCreateEnforcementEnv(this.uuid);
    const rtId = await routing.createCustomizedRoutingTable(this._getRTName(), routing.RT_TYPE_VC);
    if (!rtId)
      return;
    if (!["single", "primary_standby", "load_balance"].includes(this.type)) {
      log.error(`Unsupported routing type for virtual wan group ${this.uuid}: ${this.type}`);
      return;
    }
    const rule4 = new Rule('nat').chn('FW_PREROUTING_DNS_VPN_CLIENT').jmp(VirtWanGroup.getDNSRedirectChainName(this.uuid)).opr('-A');
    await iptc.addRule(rule4);
    await iptc.addRule(rule4.fam(6));
    // create ip rule
    await routing.createPolicyRoutingRule("all", null, this._getRTName(), 6000, `${rtId}/${routing.MASK_VC}`);
    await routing.createPolicyRoutingRule("all", null, this._getRTName(), 6000, `${rtId}/${routing.MASK_VC}`, 6);
  }

  // this function is invoked when the virtual wan group is removed. under the refresh lock, after a refresh that is
  // running, and every refresh queued for this instance then finds it destroyed
  async destroyEnv() {
    this._destroyed = true;
    await lock.acquire(`VWG_REFRESH_RT_${this.uuid}`, () => this._destroyEnv());
  }

  async _destroyEnv() {
    await VirtWanGroup.ensureCreateEnforcementEnv(this.uuid);
    const rtId = await routing.createCustomizedRoutingTable(this._getRTName(), routing.RT_TYPE_VC);
    if (!rtId)
      return;
    const rule4 = new Rule('nat').chn('FW_PREROUTING_DNS_VPN_CLIENT').jmp(VirtWanGroup.getDNSRedirectChainName(this.uuid)).opr('-D');
    await iptc.addRule(rule4);
    await iptc.addRule(rule4.fam(6));
    // flush ipset with skbmark
    await ipset.flush(VirtWanGroup.getRouteIpsetName(this.uuid));
    await ipset.flush(VirtWanGroup.getRouteIpsetName(this.uuid, false));
    await ipset.flush(VirtWanGroup.getPBRRouteIpsetName(this.uuid));
    await ipset.flush(VirtWanGroup.getPBRRouteIpsetName(this.uuid, false));
    // remove ip rule
    await routing.removePolicyRoutingRule("all", null, this._getRTName(), 6000, `${rtId}/${routing.MASK_VC}`).catch((err) => { });
    await routing.removePolicyRoutingRule("all", null, this._getRTName(), 6000, `${rtId}/${routing.MASK_VC}`, 6).catch((err) => { });
    // flush routing table
    await routing.flushRoutingTable(this._getRTName()).catch((err) => { });
    // remove customized routing table
    await routing.removeCustomizedRoutingTable(this._getRTName());
    // remove event listener
    if (this._linkStateEventListener) {
      sem.removeListener("link_state_change", this._linkStateEventListener);
      this._linkStateEventListener = null;
    }
    if (this._refreshRTListener) {
      sem.removeListener("VPNClient:Started", this._refreshRTListener);
      sem.removeListener("VPNClient:Stopped", this._refreshRTListener);
      sem.removeListener("VPNClient:SettingsChanged", this._refreshRTListener);
      this._refreshRTListener = null;
    }
    if (this._memberEstablishedListener) {
      sem.removeListener("VPNClient:Established", this._memberEstablishedListener);
      this._memberEstablishedListener = null;
    }
    await this._disableDNSRoute("hard");
    await this._disableDNSRoute("soft");
    await this._disablePBRDNSRoute("hard");
    await this._disablePBRDNSRoute("soft");
    await this._resetRouteMarkInRedis();
    await fs.promises.unlink(this._getDnsmasqConfigPath()).catch((err) => { });
    await execFile('rm', ['-rf', VirtWanGroup.getDNSRouteConfDir(this.uuid, "hard")]).catch((err) => { });
    await execFile('rm', ['-rf', VirtWanGroup.getDNSRouteConfDir(this.uuid, "soft")]).catch((err) => { });
    await execFile('rm', ['-rf', VirtWanGroup.getPBRDNSRouteConfDir(this.uuid, "hard")]).catch((err) => { });
    await execFile('rm', ['-rf', VirtWanGroup.getPBRDNSRouteConfDir(this.uuid, "soft")]).catch((err) => { });
    if (instances[this.uuid] === this) {
      delete envCreatedMap[this.uuid];
      delete instances[this.uuid];
    }
  }

  async toJson() {
    const json = {};
    json.uuid = this.uuid;
    json.name = this.name;
    json.type = this.type;
    json.wans = this.wans;
    json.strictVPN = this.strictVPN || false;
    if (this.type === "primary_standby")
      json.failback = this.failback || false;
    // read connState from redis, which is available in all processes
    const connState = await rclient.hgetAsync(VirtWanGroup.getRedisKeyName(this.uuid), "connState").then(result => JSON.parse(result)).catch((err) => null);
    if (connState)
      json.connState = connState;
    return json;
  }

  async _setRouteMarkInRedis(rtId) {
    await rclient.setAsync(VirtWanGroup.getRouteMarkKey(this.uuid), rtId);
  }

  async _resetRouteMarkInRedis() {
    await rclient.unlinkAsync(VirtWanGroup.getRouteMarkKey(this.uuid));
  }

  static getRouteMarkKey(uuid) {
    return `${Constants.VPN_ROUTE_MARK_KEY_PREFIX}:${uuid}`;
  }
}

module.exports = VirtWanGroup;