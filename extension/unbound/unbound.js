/*    Copyright 2022-2023 Firewalla Inc.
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

const log = require('../../net2/logger')(__filename);

const fs = require('fs');
const fsp = require('fs').promises
const util = require('util');
const existsAsync = util.promisify(fs.exists);
const firewalla = require('../../net2/Firewalla.js');
const { fileRemove } = require('../../util/util.js')

const rclient = require('../../util/redis_manager').getRedisClient();

const { execFile } = require('child-process-promise');
const { createCacheFlusher } = require('../../util/DNSUpstreamHealthCheck.js');

const configKey = "ext.unbound";

const templateConfPath = `${firewalla.getFirewallaHome()}/extension/unbound/unbound.template.conf`;
const runtimeConfPath = `${firewalla.getRuntimeInfoFolder()}/unbound/unbound.conf`;

const mustache = require("mustache");
const VPNClient = require('../vpnclient/VPNClient');
const VirtWanGroup = require('../../net2/VirtWanGroup.js');
const Constants = require('../../net2/Constants.js');
const UNBOUND_FWMARK_KEY = "unbound:markkey";
// remote-control in unbound.template.conf, no certificate
const flushUnboundCache = createCacheFlusher({
  connect: { host: Constants.LOCALHOST, port: 9053 }, prefix: 'UBCT1 ', skipCode: 'ECONNREFUSED', label: 'unbound'
});

class Unbound {
  constructor() {
    if (instance === null) {
      instance = this;
      this.config = {};
      this._restartTask = null;
    }

    return instance;
  }

  getLocalPort() {
    return this.config.localPort || 8953;
  }

  getLocalServer() {
    return `127.0.0.1#${this.config.localPort || 8953}`;
  }

  // Drops names from unbound's cache, see createCacheFlusher. With serve-expired
  // on, a cached probe name keeps being answered after the upstream is gone.
  async flushCache(names) {
    return flushUnboundCache(names);
  }

  getDefaultConfig() {
    return {
      upstream: "udp",
      dnssec: true,
      killSwitch: true
    };
  }

  async getUserConfig() {
    const config = await rclient.hgetallAsync(configKey) || {};
    const parsedConfig = {};
    Object.keys(config).forEach((key) => {
      try {
        parsedConfig[key] = JSON.parse(config[key]);
      } catch (err) {
        log.error(`Failed to parse unbound config key ${key}`, err);
      }
    });
    return parsedConfig;
  }

  async getConfig() {
    return Object.assign({}, this.getDefaultConfig(), await this.getUserConfig());
  }

  async updateUserConfig(newConfig) {
    const currentConfig = await this.getUserConfig();
    const nextConfig = Object.assign({}, currentConfig, newConfig || {});
    for (const key of Object.keys(nextConfig)) {
      if (typeof nextConfig[key] === 'undefined') {
        delete nextConfig[key];
      }
    }

    let multi = rclient.multi();
    multi.unlink(configKey);
    for (const key in nextConfig) {
      multi.hset(configKey, key, JSON.stringify(nextConfig[key]));
    }
    await multi.execAsync();
  }

  async prepareConfigFile(reCheckConfig = false) {
    const configFileTemplate = await fsp.readFile(templateConfPath, { encoding: 'utf8' });
    const unboundConfig = await this.getConfig();
    log.info("Use unbound config:", unboundConfig);

    // update fw markkey
    const vpnClientConfig = unboundConfig.vpnClient
    if (vpnClientConfig && vpnClientConfig.state && vpnClientConfig.profileId) {
      const markKey = vpnClientConfig.profileId.startsWith(Constants.ACL_VIRT_WAN_GROUP_PREFIX) 
        ? VirtWanGroup.getRouteMarkKey(vpnClientConfig.profileId.substring(Constants.ACL_VIRT_WAN_GROUP_PREFIX.length))
        : VPNClient.getRouteMarkKey(vpnClientConfig.profileId);
      log.info("Set markkey to", markKey);
      await rclient.setAsync(UNBOUND_FWMARK_KEY, markKey);
    } else {
      log.info("Reset markkey");
      await rclient.unlinkAsync(UNBOUND_FWMARK_KEY);
    }

    // update unbound conf file
    const view = {
      useTcpUpstream: (unboundConfig.upstream === "tcp" ? true : false),
      useVpnClient: (vpnClientConfig && vpnClientConfig.state && vpnClientConfig.profileId),
      useDnssec: unboundConfig.dnssec
    };
    const configFileContent = mustache.render(configFileTemplate, view);

    if (reCheckConfig) {
      const fileExists = await existsAsync(runtimeConfPath);
      if (fileExists) {
        const oldContent = await fsp.readFile(runtimeConfPath, { encoding: 'utf8' });
        if (oldContent === configFileContent)
          return false;
      }
    }

    await fsp.writeFile(runtimeConfPath, configFileContent);
    return true;
  }

  async start() {
    await execFile("sudo", ["systemctl", "start", "unbound"]);
    return;
  }

  restart() {
    if (this._restartTask) {
      clearTimeout(this._restartTask);
    }
    this._restartTask = setTimeout(() => {
      execFile("sudo", ["systemctl", "restart", "unbound"]).catch((err) => {
        log.error("Failed to restart unbound", err.message);
      });
    }, 3000);
  }

  async stop() {
    if (this._restartTask) {
      clearTimeout(this._restartTask);
    }
    await execFile("sudo", ["systemctl", "stop", "unbound"]);
    return;
  }

  async reset() {
    await this.stop()
    await rclient.unlinkAsync(configKey, UNBOUND_FWMARK_KEY)
    await fileRemove(runtimeConfPath)
  }
}

module.exports = new Unbound();
