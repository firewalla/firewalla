/*    Copyright 2022 Firewalla Inc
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


const log = require('../../../net2/logger.js')(__filename);
const fs = require('fs');
const Promise = require('bluebird');
Promise.promisifyAll(fs);
const { exec, execFile } = require('child-process-promise');
const DockerBaseVPNClient = require('./DockerBaseVPNClient.js');
const _ = require('lodash');
const f = require('../../../net2/Firewalla.js');
const PATH = require('path');

class IPSecDockerClient extends DockerBaseVPNClient {

  async _getDNSServers() {
    const config = await this.loadJSONConfig().catch((err) => null);
    if (config && _.isArray(config.dns) && !_.isEmpty(config.dns))
      return config.dns;
    return ["1.1.1.1"];
  }

  _getFilesDir() {
    return `${this.constructor.getConfigDirectory()}/${this.profileId}/files`;
  }

  // files come from the app and may be prepared by someone else, returns the entries that are safe to write
  _validateFiles(files) {
    if (!_.isArray(files))
      throw { code: 400, msg: "'files' should be an array" };

    const filesDir = this._getFilesDir();
    return files.map((file) => {
      const { path, content } = file || {};
      // the path is also used in a docker compose volume, where ":" and "$" have a special meaning
      if (!_.isString(path) || /[\x00-\x1f\x7f:$]/.test(path))
        throw { code: 400, msg: "invalid path in 'files'" };
      const filename = PATH.join(filesDir, path);
      if (!filename.startsWith(`${filesDir}/`) || filename.endsWith("/"))
        throw { code: 400, msg: "invalid path in 'files'" };
      if (!_.isString(content))
        throw { code: 400, msg: "invalid content in 'files'" };
      const permission = String(file.permission || "644");
      if (!/^0?[0-7]{3}$/.test(permission))
        throw { code: 400, msg: "invalid permission in 'files'" };
      return { filename, content, permission };
    });
  }

  async checkAndSaveProfile(value) {
    // validate everything first, so that a rejected profile does not affect the existing one
    const files = this._validateFiles(value.files || []);
    await super.checkAndSaveProfile(value);
    // copy the file content to the same relative path under docker config directory, which will be mapped as volume into container
    await execFile("sudo", ["rm", "-rf", this._getFilesDir()]).catch((err) => {});
    for (const { filename, content, permission } of files) {
      await fs.mkdirAsync(PATH.dirname(filename), {recursive: true, mode: 0o755});
      await fs.writeFileAsync(filename, content, {encoding: "utf8"});
      await execFile("chmod", [permission, filename]);
    }
  }

  async isSNATNeeded() {
    const config = await this.loadJSONConfig();
    if (_.isEmpty(config))
      return true;
    if (config.hasOwnProperty("snatNeeded"))
      return config["snatNeeded"];
    switch (config.type) {
      case "ikev2-p12":
      case "ikev2-userpasscert":
        return true;
      case "ikev2-generic":
        return false;
      default:
        return true;
    }
  }

  async __prepareAssets() {
    const config = await this.loadJSONConfig();

    if(_.isEmpty(config)) return;

    const composeObj = {
      version: "3",
      services: {
        vpn: {
          privileged: true,
          cap_add: [
            "NET_ADMIN"
          ]
        }
      }
    };

    // default is p12 certificate
    const type = config.type || "ikev2-p12";
    switch(type) {
      case "ikev2-p12":
        await this.prepareP12(config);
        composeObj.services.vpn.image = `public.ecr.aws/a0j1s2e9/strongswan-client:${f.isDevelopmentVersion() ? "dev" : "latest"}`;
        composeObj.services.vpn.volumes = ["./:/data", "./out:/output"];
        break;
      case "ikev2-userpasscert":
        await this.prepareUserPassCert(config);
        composeObj.services.vpn.image = `public.ecr.aws/a0j1s2e9/strongswan-client:${f.isDevelopmentVersion() ? "dev" : "latest"}`;
        composeObj.services.vpn.volumes = ["./:/data", "./out:/output"];
        break;
      case "ikev2-generic":
        // classic ipsec.conf ipsec.secrets and other dependent scripts/certificates if necessary
        composeObj.services.vpn.image = `public.ecr.aws/a0j1s2e9/strongswan-clientv2:${f.isDevelopmentVersion() ? "dev" : "latest"}`;
        // add files under ${this._getDockerConfigDirectory()}/files into volumes
        await execFile("sudo", ["rm", "-rf", `${this._getDockerConfigDirectory()}/files`]).catch((err) => {});
        await execFile("cp", ["-rf", this._getFilesDir(), this._getDockerConfigDirectory()]).catch((err) => {
          log.error(`Failed to copy files to ${this._getDockerConfigDirectory()}`, err.message);
        });
        const files = await execFile("find", [`${this._getDockerConfigDirectory()}/files`, "-type", "f"]).then(result => result.stdout.trim().split('\n').map(line => line.substring(`${this._getDockerConfigDirectory()}/files/`.length)));
        composeObj.services.vpn.volumes = files.map(file => `./files/${file}:/${file}`); // map relative path to the absolute path in container
        break;
    }
    const ipsec_logpath = `/var/log/docker_ipsec_vpn_${this.profileId}.log`;
    await this._checkAndCreateLogFile(ipsec_logpath);
    composeObj.services.vpn.volumes.push(`${ipsec_logpath}:/var/log/ipsec.log`);
    await this._prepareDockerCompose(composeObj);
  }

  async prepareP12(config) {
    const envConfig = `
FW_TYPE="ikev2-p12"
FW_PASSWORD="${config.password}"
FW_IDENTITY="${config.identity}"
FW_SERVER="${config.server}"`;

    const filename = "env";
    log.info(`Preparing ${filename} file for ${this.profileId}...`);
    const dst = `${this._getDockerConfigDirectory()}/${filename}`;
    await fs.writeFileAsync(dst, envConfig);
    await this._prepareBase64File(config, "client.p12", "client.p12");
  }

  async prepareUserPassCert(config) {
    const envConfig = `
FW_TYPE="ikev2-userpasscert"
FW_PASSWORD="${config.password}"
FW_IDENTITY="${config.identity}"
FW_SERVER="${config.server}"`;

    const filename = "env";
    log.info(`Preparing ${filename} file for ${this.profileId}...`);
    const dst = `${this._getDockerConfigDirectory()}/${filename}`;
    await fs.writeFileAsync(dst, envConfig);

    await this._prepareFile(config, "cert", "cert");
  }

  async __isLinkUpInsideContainer() {
    const result = await execFile("sudo", ["docker", "exec", this.getContainerName(), "ipsec", "status"]).then(output => output.stdout.trim()).catch((err) => {
      log.error(`Failed to check ipsec status on ${this.profileId}`, err.message);
      return null;
    });
    if (!result)
      return false;
    const regexp = /Security Associations \(\d+ up, \d+ connecting\)/;
    const matches = result.match(regexp);
    if (!_.isEmpty(matches)) {
      const match = matches[0];
      const upNumber = match.split(" ")[2].substring(1);
      if (!isNaN(upNumber) && Number(upNumber) > 0)
        return true;
    }
    return false;
  }

  static getProtocol() {
    return "ipsec";
  }

  getEffectiveInterface() {
    return "ipsec0";
  }

  static getConfigDirectory() {
    return `${f.getHiddenFolder()}/run/ipsec_profile`;
  }

  static getKeyNameForInit() {
    return "ipsecvpnClientProfiles";
  }

  async _prepareBase64File(config = {}, key, filename) {
    log.info(`Preparing file ${filename} for ${this.profileId}...`);
    const dst = `${this._getDockerConfigDirectory()}/${filename}`;
    const data = config[key];
    if(!data) {
      log.error("Missing data for key", key);
      return;
    }
    const buf = Buffer.from(data, 'base64');
    await fs.writeFileAsync(dst, buf);
  }

  async _prepareFile(config = {}, key, filename) {
    log.info(`Preparing file ${filename} for ${this.profileId}...`);
    const dst = `${this._getDockerConfigDirectory()}/${filename}`;
    const data = config[key];
    if (data === undefined || data === null) {
      // key removed from the profile: drop a certificate left by a previous config
      log.error("Missing data for key", key);
      await fs.unlinkAsync(dst).catch(err => {});
      return;
    }
    await fs.writeFileAsync(dst, data, {encoding: 'utf8'});
  }

  async getStatistics() {
    const config = await this.loadJSONConfig().catch((err) => null) || {};
    switch (config.type) {
      case "ikev2-generic": {
        const result = await execFile("sudo", ["docker", "exec", this.getContainerName(), "ipsec", "statusall"]).then(output => output.stdout.trim()).catch((err) => {
          log.error(`Failed to check ipsec statusall on ${this.profileId}`, err.message);
          return null;
        });
        if (!result)
          return {bytesIn: 0, bytesOut: 0};
        let rxBytes = 0;
        let txBytes = 0;
        const regexp = /\d+ bytes_i, \d+ bytes_o/g;
        const matches = result.match(regexp);
        if (!_.isEmpty(matches)) {
          for (const match of matches) {
            const words = match.split(" ");
            rxBytes += Number(words[0]);
            txBytes += Number(words[2]);
          }
        }
        return {bytesIn: rxBytes, bytesOut: txBytes};
        break;
      }
      default:
        return super.getStatistics();
    }
  }

  async destroy() {
    await super.destroy();
    await execFile("sudo", ["rm", "-rf", `${this.constructor.getConfigDirectory()}/${this.profileId}`]).catch((err) => {});
  }

  async getAttributes(includeContent = false) {
    const attributes = await super.getAttributes(includeContent);
    if (includeContent) {
      const files = await execFile("find", [`${this._getFilesDir()}/`, "-type", "f"]).then(result => result.stdout.trim().split('\n').map(line => line.substring(`${this._getFilesDir()}/`.length)));
      const fileEntries = await Promise.all(files.map(async (file) => {
        const filename = `/${file}`;
        const content = await fs.readFileAsync(`${this._getFilesDir()}/${file}`, {encoding: "utf8"});
        const permission = await execFile("stat", ["-c", "%a", `${this._getFilesDir()}/${file}`]).then(output => output.stdout.trim()).catch((err) => {
          log.error(`Failed to read file permission of ${this._getFilesDir()}/${file}`, err.message);
          return "644"
        });
        return {path: filename, content: content, permission: permission};
      }));
      attributes.files = fileEntries;
    }
    return attributes;
  }

  async getLatestSessionLog() {
    const logPath = `/var/log/docker_ipsec_vpn_${this.profileId}.log`;
    const content = await execFile("sudo", ["tail", "-n", "200", logPath]).then(result => result.stdout.trim()).catch((err) => null);
    return content;
  }

  async _checkAndCreateLogFile(LogFileName) {
    if (!LogFileName)
      return;
    await exec(`[ -f ${LogFileName} ] || sudo touch ${LogFileName}`).catch((err) => {});
    await execFile("sudo", ["chmod", "644", LogFileName]).catch((err) => {});
  }

}

module.exports = IPSecDockerClient;
