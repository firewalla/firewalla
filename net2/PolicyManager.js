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

const log = require("./logger.js")(__filename);
const sysManager = require('./SysManager.js');
const rclient = require('../util/redis_manager.js').getRedisClient()
const pclient = require('../util/redis_manager.js').getPublishClient()
const Message = require('./Message.js');
const fc = require('../net2/config.js');
const f = require('./Firewalla.js');
const _ = require('lodash');

const VpnManager = require('../vpn/VpnManager.js');

const extensionManager = require('../sensor/ExtensionManager.js')

const UPNP = require('../extension/upnp/upnp');
const upnp = new UPNP();

const DNSMASQ = require('../extension/dnsmasq/dnsmasq.js');
const dnsmasq = new DNSMASQ();

let externalAccessFlag = false;

const localPort = 8833;
const externalPort = 8833;
const UPNP_INTERVAL = 3600;  // re-send upnp port request every hour

const sem = require('../sensor/SensorEventManager.js').getInstance();
const platformLoader = require('../platform/PlatformLoader.js');
const platform = platformLoader.getPlatform();
const blockControl = require('../control/BlockControl.js');
const iptc = require('../control/IptablesControl.js');

const { Rule } = require('../net2/Iptables.js');

const { exec } = require('child-process-promise');
const Constants = require("./Constants.js");
const { hasControlChar } = require('../util/util.js');

class PolicyManager {

  // this should flush ip6tables as well
  async flush() {
    if (require('./UpgradeManager.js').isUpgrading() == true) {
      return;
    }

    await this.prepareOsiIpset();
    await blockControl.callInitScript();

    // In case diag service is running, immediate adds redirection back to prevent pairing failure
    sem.emitEvent({
      type: 'DiagRedirectionRenew',
      toProcess: 'FireKick',
      message: 'Iptables flushed by FireMain'
    })

    // ======= default iptables =======

    const secondarySubnet = sysManager.mySubnet2();
    if (platform.getDHCPCapacity() && secondarySubnet) {
      const overlayMasquerade = new Rule('nat').chn('FW_POSTROUTING').src(secondarySubnet).jmp('MASQUERADE');
      await iptc.addRule(overlayMasquerade);
    }
    // lives in FW_OUTPUT rather than OUTPUT itself so that iptables-restore --noflush
    // never has to rewrite a builtin chain shared with firerouter
    const icmpv6Redirect = new Rule().fam(6).chn('FW_OUTPUT').icmp6('redirect').jmp('DROP');
    await iptc.addRule(icmpv6Redirect);

    // setup global blocking redis match rule
    await dnsmasq.createGlobalRedisMatchRule();

    // device ipsets are created on creation of Host(), mostly happens on the first call of HostManager.getHostsAsync()
    // PolicyManager2 will ensure device sets are created before policy enforcement. nothing needs to be done here

    // only FireMain should be listening on this
    sem.emitLocalEvent({
      type: 'IPTABLES_READY',
      message: '--==<>==--==<>==--==<>==--==<>==--',
    });
  }

  async upstreamDns(policy) {

    log.info("PolicyManager:UpstreamDns:Dnsmasq", policy);
    const ips = policy.ips;
    const state = policy.state;
    const featureName = "upstream_dns";
    if (state === true) {
      await fc.enableDynamicFeature(featureName);
      dnsmasq.setDefaultNameServers("00-upstream", ips);
      await dnsmasq.updateResolvConf();
    } else {
      await fc.disableDynamicFeature(featureName);
      dnsmasq.unsetDefaultNameServers("00-upstream"); // reset dns name servers to null no matter whether iptables dns change is failed or successful
      await dnsmasq.updateResolvConf();
    }
  }

  async getUpstreamDns() {
    log.info("PolicyManager:UpstreamDns:getUpstreamDns");
    let value = await rclient.hgetAsync('sys:features', 'upstream_dns');

    let resp = {};
    if (value === "1") { // enabled
      resp.enabled = true;
      let ips = await dnsmasq.getCurrentNameServerList();
      resp.ip = ips[0];
    } else {
      resp.enabled = false;
    }
    return resp;
  }

  async vpnClient(target, policy) {
    if (!target)
      return;
    switch (target.constructor.name) {
      case "HostManager": {
        await target.vpnClient(policy);
        break;
      }
      default: {
        await target.vpnClient(policy);
        // if vpn client is not enabled, not need to send verified event to OSI
        if(! policy.state || !policy.profileId) {
          break;
        }
        sem.sendEventToFireMain({
          type: Message.MSG_OSI_VERIFIED,
          message: "",
          uid: target.getUniqueId(),
          targetType: target.constructor.name
        });

        break;
      }
    }
    sem.sendEventToFireMain({
      type: Message.MSG_OSI_UPDATE_NOW,
      message: ""
    });

  }

  async ipAllocation(target, policy) {
    if (!target) return;
    await target.ipAllocation(policy);
  }

  async enhancedSpoof(host, state) {
    if (host.constructor.name !== 'HostManager') {
      log.error("enhancedSpoof doesn't support per device policy", host);
      return;
    }
    host.enhancedSpoof(state);
  }

  async broute(host, policy) {
    if (policy && policy.state === true) {
      await exec(`(sudo ebtables -t nat --concurrent -Lx FW_PREROUTING | grep "-p IPv4 -d ! Multicast -j redirect") || sudo ebtables -t nat --concurrent -A FW_PREROUTING -p IPv4 -d ! Multicast -j redirect`).catch((err) => {
        log.error("Failed to add redirect ebtables rule for ipv4", err.message);
      });
      await exec(`(sudo ebtables -t nat --concurrent -Lx FW_PREROUTING | grep "-p IPv6 -d ! Multicast -j redirect") || sudo ebtables -t nat --concurrent -A FW_PREROUTING -p IPv6 -d ! Multicast -j redirect`).catch((err) => {
        log.error("Failed to add redirect ebtables rule for ipv6", err.message);
      });
    } else {
      await exec(`sudo ebtables -t nat --concurrent -D FW_PREROUTING -p IPv4 -d ! Multicast -j redirect || true`).catch((err) => {
        log.error("Failed to remove redirect ebtables rule for ipv4", err.message);
      });
      await exec(`sudo ebtables -t nat --concurrent -D FW_PREROUTING -p IPv6 -d ! Multicast -j redirect || true`).catch((err) => {
        log.error("Failed to remove redirect ebtables rule for ipv6", err.message);
      });
    }
  }

  async vpn(host, config, policies) {
    if (host.constructor.name !== 'HostManager') {
      log.error("vpn doesn't support per device policy", host);
      return; // doesn't support per-device policy
    }

    let vpnManager = new VpnManager();
    let conf = await vpnManager.configure(config);
    if (conf == null) {
      log.error("PolicyManager:VPN", "Failed to configure vpn");
      return;
    }

    if (policies.vpnAvaliable == null || policies.vpnAvaliable == false) {
      conf = await vpnManager.stop();
      log.error("PolicyManager:VPN", "VPN Not avaliable");
      const updatedConfig = Object.assign({}, config, conf);
      await host.setPolicyAsync("vpn", updatedConfig);
      return;
    }
    if (config.state == true) {
      conf = await vpnManager.start();
    } else {
      conf = await vpnManager.stop();
    }
    // vpnManager.start() will return latest status of VPN server, which needs to be updated and re-enforced in system policy
    const updatedConfig = Object.assign({}, config, conf);
    await host.setPolicyAsync("vpn", updatedConfig)
    await host.setPolicyAsync("vpnPortmapped", updatedConfig.portmapped);
  }

  async whitelist(host, config) {
  }

  async shadowsocks(host, config) {
    if (host.constructor.name !== 'HostManager') {
      log.error("shadowsocks doesn't support per device policy", host);
      return; // doesn't support per-device policy
    }

    let shadowsocks = require('../extension/shadowsocks/shadowsocks.js');
    let ss = new shadowsocks('info');

    // ss.refreshConfig();
    if (!await ss.configExists()) {
      log.info("Generating shadowsocks config");
      await ss.refreshConfig();
    }

    if (config.state == true) {
      ss.start((err) => {
        if (err == null) {
          log.info("Shadowsocks service is started successfully");
        } else {
          log.error("Failed to start shadowsocks: " + err);
        }
      })
    } else {
      ss.stop((err) => {
        if (err == null) {
          log.info("Shadowsocks service is stopped successfully");
        } else {
          log.error("Failed to stop shadowsocks: " + err);
        }
      })
    }
  }

  async dnsmasq(host, config) {
    if (host.constructor.name !== 'HostManager') {
      // per-device or per-network dnsmasq policy
      await host._dnsmasq(config);
      return;
    }
    let needUpdate = false;
    let needRestart = false;
    for (const [field, servers] of Object.entries(host.constructor.dnsServerFields())) {
      if (Array.isArray(config[field])) {
        dnsmasq.setInterfaceNameServers(servers, config[field]);
        needUpdate = true;
      }
    }
    if (config.secondaryDhcpRange) {
      dnsmasq.setDhcpRange("secondary", config.secondaryDhcpRange.begin, config.secondaryDhcpRange.end);
      needRestart = true;
    }
    if (config.alternativeDhcpRange) {
      dnsmasq.setDhcpRange("alternative", config.alternativeDhcpRange.begin, config.alternativeDhcpRange.end);
      needRestart = true;
    }
    if (needUpdate)
      await dnsmasq.updateResolvConf();
    if (needRestart)
      await dnsmasq.start(true);
  }

  addAPIPortMapping(time) {
    time = time || 1;
    setTimeout(() => {
      if (!externalAccessFlag) {
        log.info("Cancel addAPIPortMapping scheduler since externalAccessFlag is now off");
        return; // exit if the flag is still off
      }

      upnp.addPortMapping("tcp", localPort, externalPort, "Firewalla API");
      this.addAPIPortMapping(UPNP_INTERVAL * 1000); // add port every hour
    }, time)
  }

  removeAPIPortMapping(time) {
    time = time || 1;

    setTimeout(() => {
      if (externalAccessFlag) {
        log.info("Cancel removeAPIPortMapping scheduler since externalAccessFlag is now on");
        return; // exit if the flag is still on
      }

      upnp.removePortMapping("tcp", localPort, externalPort);
      this.removeAPIPortMapping(UPNP_INTERVAL * 1000); // remove port every hour
    }, time)

  }

  externalAccess(host, config) {
    if (host.constructor.name !== 'HostManager') {
      log.error("externalAccess doesn't support per device policy", host);
      return; // doesn't support per-device policy
    }

    if (config.state == true) {
      externalAccessFlag = true;
      this.addAPIPortMapping();
    } else {
      externalAccessFlag = false;
      this.removeAPIPortMapping();
    }
  }

  async apiInterface(host, config) {
    if (host.constructor.name !== 'HostManager') {
      log.error("apiInterface doesn't support per device policy", host);
      return;
    }

    await pclient.publishAsync(Message.MSG_SYS_API_INTERFACE_CHANGED, JSON.stringify(config))
  }

  // tagsByType: { [tag type]: [uid] }, see Monitorable.tags()
  async tags(target, tagsByType) {
    if (!target)
      return;
    if (target.constructor.name === 'HostManager') {
      log.error("tags doesn't support system policy");
      return;
    }

    try {
      await target.tags(tagsByType);
    } catch (err) {
      log.error("Got error when applying tags for ", target, err);
    }
    // established connections skip the block chains via the connmark fast path, clear it so the new group's rules apply to them
    blockControl.scheduleRefreshConnmark();

    // also when the last group is left: the members OSI holds at the next startup have to be listed again
    sem.sendEventToFireMain({
      type: Message.MSG_OSI_UPDATE_NOW,
      message: "",
      suppressEventLogging: true
    });

    // one event per type, as OSIPlugin takes one already applied tag of an event as enough
    for (const config of Object.values(tagsByType || {})) {
      const tags = (_.isArray(config) ? config : []).map(String);
      if (!_.isEmpty(tags)) { // ignore if no tags added to this target
        sem.sendEventToFireMain({
          type: Message.MSG_OSI_TARGET_TAGS_APPLIED,
          message: "",
          tags,
          uid: target.getUniqueId(),
          targetType: target.constructor.name
        });
      }
    }

  }

  // full: policy is the target's whole policy, so a key applied before and missing now was removed
  async execute(target, ip, policy, { full = false } = {}) {
    // `target.oper` is this function's own cache of what it last applied, keyed by policy name, so an
    // unchanged policy is not re-applied on every round.
    if (target.oper == null) {
      target.oper = {};
    }
    // a key reconciledPolicy extended is recorded as the policy holds it, the addition is applied once
    const recordAs = full && policy ? this._resetRemovedPolicies(target, policy) : new Map();

    if (policy == null || Object.keys(policy).length == 0) {
      log.debug("Execute:NoPolicy", target.constructor.name, ip, policy);
      await target.spoof(true);
      target.oper['monitor'] = true;
      if (ip === "0.0.0.0" && target.constructor.name === "HostManager") {
        await target.qos(false);
        target.oper['qos'] = false;
      }
      await target.ipAllocation({});
      target.oper['ipAllocation'] = {};
      return;
    }
    log.verbose("Execute:", target.constructor.name, ip, policy);

    if (ip === '0.0.0.0' && target.constructor.name === "HostManager" && !policy.hasOwnProperty('qos')) {
      policy['qos'] = false;
    }
    if (!policy.hasOwnProperty('ipAllocation'))
      policy['ipAllocation'] = {};

    const policyKeys = Object.keys(policy);

    const invalidPolicyKeys = new Set();
    const tagPolicyKeys = Object.keys(Constants.TAG_TYPE_MAP).map(type => Constants.TAG_TYPE_MAP[type].policyKey);
    const tagTypeOf = _.invert(_.mapValues(Constants.TAG_TYPE_MAP, 'policyKey'));
    // the changed tag type keys are collected as the loop meets them and applied together right after the last
    // of them, which are next to each other in the order, so tags() sees every type's membership
    let pendingTags = {};
    const applyPendingTags = async () => {
      if (_.isEmpty(pendingTags)) return;
      const tagsByType = pendingTags;
      pendingTags = {};
      await this.tags(target, tagsByType);
    };
    // vpnClient and tag policy enforcement may affect OSI verification, so they should be applied first, check OSIPlugin.js for more details.
    const prioritizedPolicyKeys = ["vpnClient", ...tagPolicyKeys, "dnsmasq", "acl", "aclTimer"].filter(p => policyKeys.includes(p));
    const otherPolicyKeys = policyKeys.filter(p => !prioritizedPolicyKeys.includes(p));
    const sortedPolicyKeys = [...prioritizedPolicyKeys, ...otherPolicyKeys];

    let t1;
    // apply policy in prioritized order
    for (const p of sortedPolicyKeys) try {
      if (!tagPolicyKeys.includes(p))
        await applyPendingTags();
      // keep a clone of the policy object to make sure the original policy data is not changed
      // the original data will be used for comparison to know if configured policy is updated,
      // if not updated, the applyPolicy below will not be changed
      t1 = Date.now() / 1000;

      // policy content might end up in command line or config file, filtering it here as a safety
      // guard. wrap in an object so the walk sees the policy name as the key, which decides whether
      // a line break is allowed
      if (hasControlChar({ [p]: policy[p] })) {
        log.error(`Invalid control character in policy of ${target.constructor.name} ${ip}, skip applying ${p}`);
        invalidPolicyKeys.add(p);
        continue;
      }

      const policyDataClone = JSON.parse(JSON.stringify(policy[p]));

      if (target.oper[p] !== undefined && JSON.stringify(target.oper[p]) === JSON.stringify(policy[p])) {
        log.debug("AlreadyApplied", p, target.oper[p]);
        if (p === "monitor") {
          await target.spoof(policy[p]);
        }
        continue;
      }
      // If any extension support this 'applyPolicy' hook, call it
      if (extensionManager.hasExtension(p)) {
        let hook = extensionManager.getHook(p, "applyPolicy")
        if (hook) {
          await hook(target, ip, policyDataClone)
        }
      }
      if (p === "domains_keep_local") {
        await dnsmasq.keepDomainsLocal(p, policyDataClone)
      } else if (p === "upstreamDns") {
        await this.upstreamDns(policyDataClone);
      } else if (p === "monitor") {
        await target.spoof(policyDataClone);
      } else if (p === "qos") {
        await target.qos(policyDataClone);
      } else if (p === "qosTimer") {
        await target.qosTimer(policyDataClone);
      } else if (p === "acl") {
        await target.acl(policyDataClone);
      } else if (p === "aclTimer") {
        await target.aclTimer(policyDataClone);
      } else if (p === "vpnClient") {
        await this.vpnClient(target, policyDataClone);
      } else if (p === "vpn") {
        await this.vpn(target, policyDataClone, policy);
      } else if (p === "shadowsocks") {
        await this.shadowsocks(target, policyDataClone);
      } else if (p === "whitelist") {
        await this.whitelist(target, policyDataClone);
      } else if (p === "shield") {
        await target.shield(policyDataClone);
      } else if (p === "enhancedSpoof") {
        await this.enhancedSpoof(target, policyDataClone);
      } else if (p === "broute") {
        await this.broute(target, policyDataClone);
      } else if (p === "externalAccess") {
        this.externalAccess(target, policyDataClone);
      } else if (p === "apiInterface") {
        await this.apiInterface(target, policyDataClone);
      } else if (p === "ipAllocation") {
        await this.ipAllocation(target, policyDataClone);
      } else if (p === "dnsmasq") {
        // do nothing here, will handle dnsmasq at the end
      } else if (p === "app") {
        await target.app(policyDataClone);
      } else {
        if (tagTypeOf[p])
          pendingTags[tagTypeOf[p]] = policyDataClone;
      }

      // reached only when the handler above did not throw. dnsmasq is excluded because it has not
      // run yet -- it is applied after this loop and records its own entry there
      if (p !== "dnsmasq") {
        target.oper[p] = recordAs.has(p) ? recordAs.get(p) : policy[p]; // use original policy data instead of the possible-changed clone
      }

    } catch (err) {
      log.error('Error executing policy on', target.constructor.getClassName(), target.getReadableName(), p, policy[p], err)
    } finally {
      const t2 = Date.now() / 1000;
      log.verbose(`Time taken to apply policy ${p} on ${target.getReadableName()}: ${(t2 - t1).toFixed(2)}s`);
    }

    await applyPendingTags(); // tag type keys were the last ones

    // put dnsmasq logic at the end, as it is foundation feature

    if (policy["dnsmasq"] && !invalidPolicyKeys.has("dnsmasq")) {
      if (target.oper["dnsmasq"] != null &&
        JSON.stringify(target.oper["dnsmasq"]) === JSON.stringify(policy["dnsmasq"])) {
        // do nothing
      } else {
        await this.dnsmasq(target, policy["dnsmasq"]);
        target.oper["dnsmasq"] = recordAs.has("dnsmasq") ? recordAs.get("dnsmasq") : policy["dnsmasq"];
      }
    }


    if (policy['monitor'] == null) {
      log.debug("ApplyingMonitor", ip);
      await target.spoof(true);
      log.debug("ApplyingMonitorDone", ip);
      target.oper['monitor'] = true;
    }

    // still send vpn client done message if vpnClient is not defined in policy:system
    if (target.constructor.name === "HostManager" && !policy.hasOwnProperty("vpnClient")) {
      sem.sendEventToFireMain({
        type: Message.MSG_OSI_GLOBAL_VPN_CLIENT_POLICY_DONE,
        message: ""
      });
    }
  }

  // applying a policy acts only on the keys it holds, so a removed key would stay in effect, and a handler that
  // acts only on what its value names (system vpnClient) would leave the rest; reconciledPolicy adds that. a key in oper and
  // missing from the policy gets the value that undoes it (removedPolicy, the default); one with none is
  // forgotten and stays in effect, as before. keys execute fills in itself are left to it. oper is cleared to
  // force a re-apply (network rebuild, spoof mode), a key removed in that window is not reset
  // returns the policy value of each key it extended
  _resetRemovedPolicies(target, policy) {
    const recordAs = new Map();
    const cls = target.constructor;
    const selfFilled = ['monitor', 'ipAllocation'];
    if (cls.name === 'HostManager')
      selfFilled.push('qos');
    for (const key of Object.keys(target.oper)) {
      if (selfFilled.includes(key))
        continue;
      if (key in policy) {
        const value = typeof cls.reconciledPolicy === 'function' ? cls.reconciledPolicy(key, policy[key], target.oper[key]) : policy[key];
        if (value !== policy[key]) {
          log.info(`Policy ${key} of ${cls.name} ${target.getUniqueId()} no longer holds part of what was applied, undoing it`);
          recordAs.set(key, policy[key]);
          policy[key] = value;
        }
        continue;
      }
      const value = typeof cls.removedPolicy === 'function' ? cls.removedPolicy(key, target.oper[key]) : undefined;
      if (value === undefined) {
        log.info(`Policy ${key} is removed from ${cls.name} ${target.getUniqueId()}, it has no default to apply`);
        delete target.oper[key];
      } else if (!_.isEqual(target.oper[key], value)) { // equal: reset in an earlier round
        log.info(`Policy ${key} is removed from ${cls.name} ${target.getUniqueId()}, applying its default`);
        policy[key] = value;
      }
    }
    return recordAs;
  }

  async prepareOsiIpset() {
    const osiInitDone = await rclient.getAsync("osi:init:done").catch((err) => { })
    if (!osiInitDone) {
      log.info("OSI ipset is not initialized, begin to prepareOsiIpset...");
      const homePath = f.getFirewallaHome();
      let cmdline = `${homePath}/scripts/fullfil_osi_ipset.sh`;
      await exec(cmdline).catch(err => {
        log.error("failed to prepare osi ipset", err.message);
      })
    }
    await rclient.delAsync("osi:init:done").catch((err) => { });
    return;
  }
}

module.exports = new PolicyManager()
