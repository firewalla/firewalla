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

const log = require('../../net2/logger.js')(__filename);
const fs = require('fs');
const util = require('util');
const f = require('../../net2/Firewalla.js');
const _ = require('lodash');

const Message = require('../../net2/Message.js');
const VPNClient = require('./VPNClient.js');
const OvpnConfig = require('./OvpnConfig.js');
const Promise = require('bluebird');
Promise.promisifyAll(fs);
const { exec, execFile } = require('child-process-promise');
const iptool = require('ip');
const crypto = require('crypto');
const Address6 = require('ip-address').Address6;
const sysManager = require('../../net2/SysManager');

const SERVICE_NAME = "openvpn_client";

class OpenVPNClient extends VPNClient {
  static getProtocol() {
    return "openvpn";
  }

  static getKeyNameForInit() {
    return "ovpnClientProfiles";
  }

  static getConfigDirectory() {
    return `${f.getHiddenFolder()}/run/ovpn_profile`;
  }

  async getVpnIP4s() {
    const ip4File = this._getIP4FilePath();
    const ips = await fs.readFileAsync(ip4File, "utf8").then((content) => content.trim().split('\n')).catch((err) => {
      log.error(`Failed to read IPv4 address file of vpn ${this.profileId}`, err.message);
      return null;
    });
    return ips;
  }

  async getVpnIP6s() {
    const ip6File = this._getIP6FilePath();
    const ips = await fs.readFileAsync(ip6File, "utf8").then((content) => content.trim().split('\n')).catch((err) => {
      log.error(`Failed to read IPv6 address file of vpn ${this.profileId}`, err.message);
      return null;
    });
    return ips;
  }

  _getRedisRouteUpdateMessageChannel() {
    return Message.MSG_OVPN_CLIENT_ROUTE_UP;
  }

  _isWanBindable() {
    return true;
  }

  _getProfilePath() {
    const path = f.getHiddenFolder() + "/run/ovpn_profile/" + this.profileId + ".ovpn";
    return path;
  }

  _getRuntimeProfilePath() {
    const path = `${f.getHiddenFolder()}/run/ovpn_profile/${this.profileId}.conf`;
    return path;
  }

  _getPasswordPath() {
    const path = f.getHiddenFolder() + "/run/ovpn_profile/" + this.profileId + ".password";
    return path;
  }

  // written by service_start.sh when this profile has to run on the distro openvpn
  _getUseSystemPath() {
    return `${f.getHiddenFolder()}/run/ovpn_profile/${this.profileId}.use_system`;
  }

  // the pin written by service_start.sh or support: "<profile sha256> <reason> [detail]", valid
  // only for the profile with that sha256, the same rule service_start.sh applies
  async _getOpenvpnStartState(ovpnSha256) {
    const pin = await fs.readFileAsync(this._getUseSystemPath(), "utf8").catch(() => "");
    const [sha256, reason, ...detail] = pin.trim().split(/\s+/);
    if (!ovpnSha256 || sha256 !== ovpnSha256)
      return null;
    // service_start.sh only checks the sha256, so a pin without a reason is in effect too
    if (!reason)
      return { reason: "manual" };
    return detail.length ? { reason, detail: detail.join(" ") } : { reason };
  }

  _getUserPassPath() {
    const path = f.getHiddenFolder() + "/run/ovpn_profile/" + this.profileId + ".userpass";
    return path;
  }

  _getPushOptionsPath() {
    return `${f.getHiddenFolder()}/run/ovpn_profile/${this.profileId}.push_options`;
  }

  _getGatewayFilePath(ipFamily=4) {
    return `${f.getHiddenFolder()}/run/ovpn_profile/${this.profileId}.gateway${ipFamily === 6 ? '6' : ''}`;
  }

  _getSubnetFilePath(ipFamily=4) {
    return `${f.getHiddenFolder()}/run/ovpn_profile/${this.profileId}.subnet${ipFamily === 6 ? '6' : ''}`;
  }

  _getBypassSubnetFilePath(ipFamily=4) {
    return `${f.getHiddenFolder()}/run/ovpn_profile/${this.profileId}.subnet${ipFamily === 6 ? '6' : ''}_bypass`;
  }

  _getLocalIPFilePath(ipFamily=4) {
    return `${f.getHiddenFolder()}/run/ovpn_profile/${this.profileId}.ip${ipFamily === 6 ? '6' : '4'}`;
  }

  _getIP4FilePath() {
    return this._getLocalIPFilePath(4);
  }

  _getIP6FilePath() {
    return this._getLocalIPFilePath(6);
  }

  async _getRemoteIP6() {
    const gw6File = this._getGatewayFilePath(6);
    const gw6 = await fs.readFileAsync(gw6File, "utf8").then((content) => content.trim().split('\n')).catch((err) => {
      log.error(`Failed to read Gateway6 address file of vpn ${this.profileId}`, err.message);
      return null;
    });
    return gw6;
  }

  async _cleanupLogFiles() {
    await exec(`sudo rm /var/log/openvpn_client-status-${this.profileId}.log*`).catch((err) => {});
    await exec(`sudo rm /var/log/openvpn_client-${this.profileId}.log*`).catch((err) => {});
  }

  _parseProfile(entries) {
    this._intfType = "tun";
    for (const entry of entries) {
      if (entry.kind !== "option")
        continue;
      switch (entry.name) {
        case "dev":
        case "dev-type":
          const value = entry.args.length > 0 ? entry.args[0] : "";
          if (value.startsWith("tun"))
            this._intfType = "tun";
          if (value.startsWith("tap"))
            this._intfType = "tap";
          break;
        default:
      }
    }
  }

  // stops the unit as well, so Restart=always cannot keep relaunching a .conf written earlier
  async _refuseRuntimeProfile(reason) {
    log.warn(`Refused openvpn profile ${this.profileId}: ${reason}`);
    await exec(util.format("sudo systemctl stop \"%s@%s\"", SERVICE_NAME, this.profileId)).catch((err) => {
      log.error(`Failed to stop openvpn client ${this.profileId}`, err.message);
    });
    await fs.unlinkAsync(this._getRuntimeProfilePath()).catch((err) => {
      if (err.code !== "ENOENT")
        throw err;
    });
    throw new Error(`openvpn profile ${this.profileId} is refused: ${reason}`);
  }

  // fails closed: any error refuses the profile, and the reason logged is an error kind, never profile text
  async _generateRuntimeProfile() {
    let result;
    try {
      result = await this._writeRuntimeProfile();
    } catch (err) {
      result = {reason: `error ${err.code || err.name}`};
    }
    if (result.reason)
      await this._refuseRuntimeProfile(result.reason);
    return result.markChanged;
  }

  // the .conf is re-serialized from parsed directives, never copied, so openvpn runs only what passed the filter;
  // returns {reason} to refuse, or {markChanged} once the .conf is written
  async _writeRuntimeProfile() {
    const ovpnPath = this._getProfilePath();
    if (await fs.accessAsync(ovpnPath, fs.constants.R_OK).then(() => true).catch((err) => false) === false)
      return {reason: "profile-not-found"};
    const cmd = "openvpn --version | head -n 1 | awk '{print $2}'";
    const result = await exec(cmd);
    const version = result.stdout;
    const content = await fs.readFileAsync(ovpnPath, {encoding: 'utf8'});
    const parsed = OvpnConfig.parse(content);
    if (parsed.errors.length > 0) {
      // a few errors are enough to locate the problem and keep the log line short
      const shown = parsed.errors.slice(0, 5).map(e => `${e.kind} at line ${e.line}`);
      if (parsed.errors.length > shown.length)
        shown.push(`+${parsed.errors.length - shown.length} more`);
      return {reason: shown.join(", ")};
    }
    const {entries, removed} = OvpnConfig.filterUnsafe(parsed.entries);
    if (removed.length > 0)
      log.warn(`Removed unsafe directives from openvpn profile ${this.profileId}: ${_.uniq(removed).join(", ")}`);

    const options = (name) => entries.filter(e => e.kind === "option" && e.name === name);
    const intf = this.getInterfaceName();
    this._parseProfile(entries);
    // used customized interface name; every dev line is rewritten since openvpn takes the last one
    options("dev").forEach(e => { e.args = [intf]; });
    // specify interface type with 'dev-type'
    if (!options("dev-type").some(e => e.args.length > 0 && e.args[0].startsWith(this._intfType)))
      entries.unshift({kind: "option", name: "dev-type", args: [this._intfType]});
    for (const e of options("verb")) {
      const level = e.args.length > 0 && e.args[0].match(/^\d+/);
      if (level && Number(level[0]) > 6)
        e.args[0] = `6${e.args[0].slice(level[0].length)}`;
    }
    // add private key password file, then user/pass file, to profile if present
    for (const [name, path] of [["askpass", this._getPasswordPath()], ["auth-user-pass", this._getUserPassPath()]]) {
      if (await fs.accessAsync(path, fs.constants.R_OK).then(() => true).catch(() => false)) {
        if (!options(name).some(e => e.args[0] === path)) {
          if (options(name).length === 0)
            entries.unshift({kind: "option", name, args: [path]});
          else
            options(name).forEach(e => { e.args = [path]; });
        }
      }
    }
    // resolve remote domain to IP if it ends with firewalla.org to prevent ddns propagation delay
    const remotes = [];
    const collectRemotes = (list) => list.forEach(e => {
      if (e.kind === "connection")
        collectRemotes(e.children);
      else if (e.kind === "option" && e.name === "remote" && e.args.length === 2 && /^[0-9]+$/.test(e.args[1]))
        remotes.push(e);
    });
    collectRemotes(entries);
    if (remotes.length > 0) {
      const [host, port] = remotes[0].args;
      if (host.includes("firewalla.org") || host.includes("firewalla.com")) {
        const ip = await this.resolveFirewallaDDNS(host);
        // backup remotes on other hosts keep their own address
        if (ip)
          remotes.filter(e => e.args[0] === host).forEach(e => { e.args = [ip, port]; });
      }
    }

    if (version.startsWith("2.3.")) {
      for (const e of options("compress")) {
        // OpenVPN 2.3.x does not support 'compress' option
        if (e.args.length > 0) {
          if (e.args[0] !== "lzo")
            return {reason: `unsupported compress algorithm for OpenVPN 2.3 at line ${e.line}`};
          Object.assign(e, {name: "comp-lzo", args: e.args.slice(1)});
        } else {
          // turn off compression, set 'comp-lzo' to no
          Object.assign(e, {name: "comp-lzo", args: ["no"]});
        }
      }
    }
    /* comp-lzo is still compatible in 2.4.x. Need to check the value of comp-lzo for proper convertion, e.g. comp-lzo (yes)-> compress lzo, comp-lzo no -> compress ...
    if (version.startsWith("2.4.")) {
      // 'comp-lzo' is deprecated in 2.4.x
      revisedContent = revisedContent.replace(/comp\-lzo/g, "compress lzo");
    }
    */
    // add management socket, any management directive from the profile was filtered out
    entries.push({kind: "option", name: "management", args: [`/dev/${intf}`, "unix"]});

    const fwMark = this.getFwMark();
    if (fwMark) {
      entries.push({kind: "option", name: "mark", args: [String(fwMark)]});
    }

    const revisedContent = OvpnConfig.serialize(entries);
    if (!OvpnConfig.roundTrips(entries, revisedContent))
      return {reason: "round-trip mismatch"};
    // lets service_start.sh tie its use_system pin to the profile this config comes from
    const runtimeContent = `${revisedContent}# fw-profile-sha256 ${crypto.createHash('sha256').update(content).digest('hex')}\n`;
    const runtimeOvpnPath = this._getRuntimeProfilePath();
    // the profile on disk is what a running daemon loaded, and systemctl start keeps that daemon on its old mark
    const lastMark = await fs.readFileAsync(runtimeOvpnPath, {encoding: 'utf8'}).then((c) => this._getLastMark(c)).catch((err) => null);
    await fs.writeFileAsync(runtimeOvpnPath, runtimeContent, {encoding: 'utf8'});
    return {markChanged: lastMark !== this._getLastMark(revisedContent)};
  }

  _getLastMark(content) {
    const marks = content.match(/^\s*mark\s+\S+/gm);
    return marks ? marks[marks.length - 1].trim().split(/\s+/)[1] : null;
  }

  async _getDNSServers() {
    const pushOptionsFile = this._getPushOptionsPath();
    const dnsServers = [];
    if (await fs.accessAsync(pushOptionsFile, fs.constants.R_OK).then(() => {return true;}).catch(() => {return false;})) {
      const content = await fs.readFileAsync(pushOptionsFile, {encoding: "utf8"});
      if (!content)
        return;
      // parse pushed DNS servers
      for (let line of content.split("\n")) {
        if (line && line.length != 0) {
          log.info(`Parsing push options from ${this.profileId}: ${line}`);
          const options = line.split(/\s+/);
          switch (options[0]) {
            case "dhcp-option":
              if (options[1] === "DNS") {
                dnsServers.push(options[2]);
              }
              break;
            default:
          }
        }
      }
    }
    return dnsServers;
  }

  async start() {
    // started by FireMain or the app rather than a reconnect, which keeps _started
    this._retryNewOpenvpn = !this._started;
    return super.start();
  }

  async _start() {
    const profileId = this.profileId;
    if (!profileId)
      throw new Error("profileId is not set");
    const markChanged = await this._generateRuntimeProfile();
    let cmd;
    let retried = false;
    if (this._retryNewOpenvpn) {
      // a fallback may come from a one-off failure: try the static openvpn again when FireMain or the
      // app starts the client, not on a reconnect; a manual pin stays
      const pin = await fs.readFileAsync(this._getUseSystemPath(), "utf8").catch(() => "");
      if (pin.trim().split(/\s+/)[1] === "new_openvpn_start_failed")
        retried = await fs.unlinkAsync(this._getUseSystemPath()).then(() => true).catch(() => false);
    }
    // a running daemon is still on the distro openvpn
    if (this.isFirstLaunch || markChanged || retried) {
      //Use `restart` to force the OpenVPN client to reconnect to the server, 
      //thus enabling it to fetch the new configuration from the server again after an upgrade.
      log.debug("first launch or WAN binding change, using restart instead of start.");
      cmd = util.format("sudo systemctl restart \"%s@%s\"", SERVICE_NAME, this.profileId);
    } else {
      cmd = util.format("sudo systemctl start \"%s@%s\"", SERVICE_NAME, this.profileId);
    }
    // a unit that hit StartLimitBurst refuses start until its counter is reset
    await exec(util.format("sudo systemctl reset-failed \"%s@%s\"", SERVICE_NAME, this.profileId)).catch((err) => {});
    await exec(cmd);
  }

  async _stop() {
    let cmd = util.format("sudo systemctl stop \"%s@%s\"", SERVICE_NAME, this.profileId);
    await exec(cmd).catch((err) => {
      log.error(`Failed to stop openvpn client ${this.profileId}`, err.message);
    });
    // disable reloads systemd even on a unit that is not enabled, which nothing does now
    cmd = util.format("systemctl is-enabled --quiet \"%s@%s\" && sudo systemctl disable \"%s@%s\"", SERVICE_NAME, this.profileId, SERVICE_NAME, this.profileId);
    await exec(cmd).catch((err) => {});
  }

  async loadJSONConfig() { return {} }

  async checkAndSaveProfile(value) {
    const content = value.content;
    const password = value.password;
    const user = value.user;
    const pass = value.pass;
    if (!content) {
      log.error("'content' should be specified");
      return;
    }
    if (content.match(/^auth-user-pass\s*/gm)) {
      // username password is required for this profile
      if (!user || !pass) {
        throw new Error("'user' and 'pass' should be specified for this profile");
      }
    }
    const profilePath = this._getProfilePath();
    await fs.writeFileAsync(profilePath, content, 'utf8');
    // a save, even of the same content, asks for the binary to be chosen again
    await fs.unlinkAsync(this._getUseSystemPath()).catch(() => {});
    if (password) {
      const passwordPath = this._getPasswordPath();
      await fs.writeFileAsync(passwordPath, password, 'utf8');
    }
    if (user && pass) {
      const userPassPath = this._getUserPassPath();
      await fs.writeFileAsync(userPassPath, `${user}\n${pass}`, 'utf8');
    }
  }

  isIpv6RouteEverything(subnet) {
    // check subnet prefix length, if it is less than or equal to 8, it is route everything
    const [network, mask] = subnet.split("/", 2);
    if (!network || !mask)
      return false;
    const prefix = parseInt(mask);
    if (prefix <= 8 && prefix >= 0)
      return true;
    return false;
  }

  async getRoutedSubnets() {
    const intf = this.getInterfaceName();
    const cmd = util.format(`ip link show dev ${intf}`);
    const subnets = await exec(cmd).then(() => {
      const subnetFile = this._getSubnetFilePath();
      return fs.readFileAsync(subnetFile, "utf8").then((content) => content.trim().split("\n"));
    }).catch((err) =>{
      return null;
    });
    let results = []
    // subnet is like xx.xx.xx.xx/255.255.255.0
    if (subnets) {
      for (const subnet of subnets) {
        const [network, mask] = subnet.split("/", 2);
        if (!network || !mask)
          continue;
        try {
          const ipSubnet = iptool.subnet(network, mask);
          results.push(`${ipSubnet.networkAddress}/${ipSubnet.subnetMaskLength}`);
        } catch (err) {
          log.error(`Failed to parse cidr subnet ${subnet} for profile ${this.profileId}`, err.message);
        }
      }
    }

    const subnet6s = await fs.readFileAsync(this._getSubnetFilePath(6), "utf8").then((content) => content.trim().split("\n")).catch((err) => {
      log.error(`Failed to read IPv6 subnet file of vpn ${this.profileId}`, err.message);
      return null;
    });
    log.info("subnet6s:", subnet6s);

    if (subnet6s) {
      for (const subnet of subnet6s) {
        // avoid route everything
        if (this.isIpv6RouteEverything(subnet))
          continue;
        const [network, mask] = subnet.split("/", 2);
        if (!network || !mask)
          continue;
        try {
          const addr = new Address6(network);
          if (addr.isValid()) {
            const prefix = parseInt(mask);
            if (prefix >= 0 && prefix <= 128) {
              results.push(`${addr.correctForm()}/${prefix}`);
            }
          }
        } catch (err) {
          log.error(`Failed to parse cidr subnet ${subnet} for profile ${this.profileId}`, err.message);
        }
      }
    }

    return results;
  }

  async getBypassSubnets() {
    const results = [];
    // IPv4 bypass subnets (xx.xx.xx.xx/255.255.255.0 format)
    const subnets = await fs.readFileAsync(this._getBypassSubnetFilePath(), "utf8")
      .then((content) => content.trim().split("\n"))
      .catch(() => []);
    for (const subnet of subnets) {
      const [network, mask] = subnet.split("/", 2);
      if (!network || !mask)
        continue;
      try {
        const ipSubnet = iptool.subnet(network, mask);
        results.push(`${ipSubnet.networkAddress}/${ipSubnet.subnetMaskLength}`);
      } catch (err) {
        log.error(`Failed to parse bypass cidr subnet ${subnet} for profile ${this.profileId}`, err.message);
      }
    }
    // IPv6 bypass subnets (CIDR format)
    const subnet6s = await fs.readFileAsync(this._getBypassSubnetFilePath(6), "utf8")
      .then((content) => content.trim().split("\n"))
      .catch(() => []);
    for (const subnet of subnet6s) {
      const [network, mask] = subnet.split("/", 2);
      if (!network || !mask)
        continue;
      try {
        const addr = new Address6(network);
        if (addr.isValid()) {
          const prefix = parseInt(mask);
          if (prefix >= 0 && prefix <= 128)
            results.push(`${addr.correctForm()}/${prefix}`);
        }
      } catch (err) {
        log.error(`Failed to parse bypass IPv6 subnet ${subnet} for profile ${this.profileId}`, err.message);
      }
    }
    return results;
  }

  async _isLinkUp() {
    const remoteIP = await this._getRemoteIP();
    if (remoteIP) {
      const connected = await exec(`echo "state" | nc -U /dev/${this.getInterfaceName()} -q 0 -w 5 | tail -n +2 | head -n 1 | awk -F, '{print $2}'`).then((result) => result.stdout.trim() === "CONNECTED").catch((err) => {
        log.error(`Failed to get state of vpn client ${this.profileId} from socket /dev/${this.getInterfaceName()}`, err.message);
        // conservatively return true in case the unix domain socket file does not exist because openvpn_client service is not restarted after upgrade
        return true;
      });
      return connected;
    }
    else
      return false;
  }

  async _getRemoteIP() {
    const intf = this.getInterfaceName();
    const cmd = util.format(`ip link show dev ${intf}`);
    const ip = await exec(cmd).then(() => {
      const gatewayFile = this._getGatewayFilePath();
      return fs.readFileAsync(gatewayFile, "utf8").then((content) => content.trim());
    }).catch((err) =>{
      return null;
    });
    return ip;
  }

  async destroy() {
    await super.destroy();
    const filesToDelete = [
      this._getProfilePath(), this._getRuntimeProfilePath(), this._getUserPassPath(), this._getPasswordPath(), 
      this._getGatewayFilePath(), this._getPushOptionsPath(), this._getSubnetFilePath(), this._getIP4FilePath(),
      this._getGatewayFilePath(6), this._getSubnetFilePath(6), this._getIP6FilePath(),
      this._getBypassSubnetFilePath(), this._getBypassSubnetFilePath(6), this._getUseSystemPath()
    ];
    for (const file of filesToDelete)
      await fs.unlinkAsync(file).catch((err) => {});
    await this._cleanupLogFiles();
  }

  static async listProfileIds() {
    const dirPath = f.getHiddenFolder() + "/run/ovpn_profile";
    const files = await fs.readdirAsync(dirPath);
    const profileIds = files.filter(filename => filename.endsWith('.ovpn')).map(filename => filename.slice(0, filename.length - 5));
    return profileIds;
  }

  async getAttributes(includeContent = false) {
    const attributes = await super.getAttributes(includeContent);
    const passwordPath = this._getPasswordPath();
    let password = "";
    if (await fs.accessAsync(passwordPath, fs.constants.R_OK).then(() => true).catch(() => false)) {
      password = await fs.readFileAsync(passwordPath, "utf8");
      if (password === "dummy_ovpn_password")
        password = ""; // not a real password, just a placeholder
    }
    const userPassPath = this._getUserPassPath();
    let user = "";
    let pass = "";
    if (await fs.accessAsync(userPassPath, fs.constants.R_OK).then(() => true).catch(() => false)) {
      const userPass = await fs.readFileAsync(userPassPath, "utf8");
      const lines = userPass.split("\n", 2);
      if (lines.length == 2) {
        user = lines[0];
        pass = lines[1];
      }
    }
    const profilePath = this._getProfilePath();
    const content = await fs.readFileAsync(profilePath, "utf8").catch((err) => {
      log.error(`Failed to read profile content of ${this.profileId}`, err.message);
      return null;
    });
    if (content) {
      attributes.ovpnSha256 = crypto.createHash('sha256').update(content).digest('hex');
    }
    if (includeContent) {
      attributes.content = content;
    }
    attributes.user = user;
    attributes.pass = pass;
    attributes.password = password;
    attributes.type = "openvpn";
    // lets the app tell the user this profile runs on the old openvpn and should be updated
    const openvpnStartState = await this._getOpenvpnStartState(attributes.ovpnSha256);
    if (openvpnStartState)
      attributes.openvpnStartState = openvpnStartState;
    return attributes;
  }

  async getLatestSessionLog() {
    const logPath = `/var/log/openvpn_client-${this.profileId}.log`;
    const content = await execFile("sudo", ["tail", "-n", "100", logPath]).then(result => result.stdout.trim()).catch((err) => null);
    if (content) {
      const pattern = "the current --script-security setting may allow this configuration to call user-defined scripts";
      const lines = content.split('\n');
      const patternLines = [];
      let beginLine = 0;
      for (let i = 0; i != lines.length; i++) {
        const line = lines[i];
        if (line.includes(pattern))
          patternLines.push(i);
      }
      // return at most last 3 sessions
      if (patternLines.length > 0)
        beginLine = patternLines[Math.max(0, patternLines.length - 3)];
      return lines.slice(beginLine).join("\n");
    }
    return null;
  }

  async getRemoteEndpoints() {
    const endpoints = [];
    const result = await exec(`echo "state" | nc -U /dev/${this.getInterfaceName()} -q 0 -w 5 | tail -n +2 | head -n 1 | awk -F, '{print $5","$6}'`).then((result) => result.stdout.trim().split(",")).catch((err) => null);
    if (_.isArray(result) && result.length == 2)
      endpoints.push({ip: result[0], port: result[1]});
    return endpoints;
  }

}

module.exports = OpenVPNClient;
