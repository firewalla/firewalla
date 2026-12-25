/*    Copyright 2024-2026 Firewalla Inc.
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

const path = require('path');
const { exec, execFile } = require('child-process-promise');
const _ = require('lodash');
const fs = require('fs');
const crypto = require('crypto');
const Promise = require('bluebird');
Promise.promisifyAll(fs);
const yaml = require('../../api/dist/lib/js-yaml.min.js');
const PlatformLoader = require('../../platform/PlatformLoader.js');
const platform = PlatformLoader.getPlatform()

const f = require('../../net2/Firewalla.js');
const fr = require('../../net2/FireRouter.js');
const log = require('../../net2/logger.js')(__filename);
const rclient = require('../../util/redis_manager.js').getRedisClient();
const util = require('../../util/util.js');
const { Rule } = require('../../net2/Iptables.js');
const iptc = require('../../control/IptablesControl.js');
const Ipset = require('../../net2/Ipset.js');
const openssl = require('../../util/openssl.js');

const dockerDir = `${f.getRuntimeInfoFolder()}/docker/freeradius`
// freeradius-server writes the result of applying generated config here
const applyStatusFile = `${dockerDir}/config/.apply_status`;
const configDir = `${f.getUserConfigFolder()}/freeradius`
const logDir = `${f.getUserHome()}/.forever/freeradius`
const certsDir = `${f.getHiddenFolder()}/certs/freeradius`
const fwrcFile = `${f.getUserHome()}/.fwrc`
// the policy may only pick an image of these: the container runs as root with host networking
const IMAGE_REPO = "public.ecr.aws/a0j1s2e9/freeradius";
const DEV_IMAGE_REPO = "public.ecr.aws/a0j1s2e9/freeradius-dev";
const IMAGE_TAG_RE = /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$/;
// .fwrc is sourced by bash, so the last assignment wins
function parseFwrc(lines, name) {
  const re = new RegExp(`^\\s*(?:export\\s+)?${name}=(.*)$`);
  let value;
  for (const line of lines) {
    const m = line.trimEnd().match(re);
    if (m) value = m[1].split(/\s+#/, 1)[0].trimEnd().replace(/^(['"])(.*)\1$/, '$2');
  }
  return value;
}

// shared with scripts/update_freeradius.sh so cron and firemain honor the same backoff window
const PULL_BACKOFF_KEY = "freeradius:image:pull:backoff";
// local disk / overlayfs faults: back off
const DISK_FAULT_RE = /(failed to extract layer|failed to convert whiteout|failed to register layer|operation not permitted|no space left on device|input\/output error|read-only file system)/i;

const sleep = (ms) => new Promise(resolve => setTimeout(resolve, ms));

let instance = null;

class FreeRadius {
  constructor(config) {
    if (instance === null) {
      instance = this;
      this.config = config || {};
      this.running = false;
      this.watcher = null;
      this.watching = false;
      this.pid = null;
      this.featureOn = false;
      this.pullBackoff = null; // in-memory backoff, survives redis/disk failure within this process
    }
    return instance;
  }

  async cleanUp() {
    this.pid = null;
    this.running = false;
    if (this.watcher) {
      clearInterval(this.watcher);
      this.watcher = null;
    }
  }

  async prepare(options = {}) {
    try {
      await this._prepare(options);
    } catch (err) {
      log.warn(`failed to prepare freeradius`, err.message);
    }
  }

  async getFreeRadiusDataForInit(options = {}) {
    const [certHash, image] = await Promise.all([
      this.getCertsHash(false),
      this.getImageInfo().catch((e) => {
        log.warn("Failed to get freeradius image info,", e.message);
        return null;
      }),
    ]);
    const data = { certHash };
    if (image) data.image = image;
    return data;
  }

  async _prepare(options = {}) {
    await this.watchContainer(60, false);
    await this.startDockerDaemon(options);
    await this.generateDockerCompose(options);
    await this.prepareImage(options);
    await this.generateOptions(options);
    await this.prepareIptables(options);
  }

  async ready() {
    if (!await fs.accessAsync(`${dockerDir}/docker-compose.yml`, fs.constants.F_OK).then(() => true).catch(_err => false)) {
      return false;
    }
    return true;
  }

  async _watchStatus() {
    await exec("sudo netstat -tulpn | egrep -qw '1812'").then(() => { this.running = true }).catch((err) => { this.running = false });
  }

  // check the status directly instead of waiting for the next watcher round
  async _waitRunning(expected, timeout) {
    const deadline = Date.now() + timeout;
    while (true) {
      await this._watchStatus();
      if (this.running === expected)
        return true;
      if (Date.now() >= deadline)
        return false;
      await sleep(1000);
    }
  }

  async _watch(container = false) {
    if (this.watching) {
      log.debug("previous freeradius watch still running, skip this round");
      return;
    }
    this.watching = true;
    try {
      await this._doWatch(container);
    } finally {
      this.watching = false;
    }
  }

  async _doWatch(container = false) {
    await this._watchStatus();
    if (this.running && container) {
      await sleep(1000);
      if (!await fs.accessAsync(`${dockerDir}/docker-compose.yml`, fs.constants.F_OK).then(() => true).catch(_err => false)) {
        log.debug("freeradius docker compose file not exist, skip checking status of container freeradius-server");
        return;
      }
      const cmd = `sudo docker-compose -f ${dockerDir}/docker-compose.yml exec -T freeradius pidof freeradius`
      await exec(cmd).then((r) => { this.pid = r.stdout.trim() }).catch((e) => { this.pid = null; });
    }
    await this.saveIpset("ap_ip_list");
  }

  async saveIpset(name = "ap_ip_list") {
    try {
      const data = await this.getIpset(name);
      if (!await fs.accessAsync(`${dockerDir}/config`).then(() => true).catch(() => false)) {
        await execFile("mkdir", ["-p", `${dockerDir}/config`]).catch((e) => {
          log.warn(`Failed to create directory ${dockerDir}/config,`, e.message);
        });
      }
      await fs.writeFileAsync(`${dockerDir}/config/${name}`, data.join("\n"), 'utf8');
    } catch (err) {
      log.warn(`Failed to save ipset ${name},`, err.message);
    }
  }

  async watchContainer(interval, force = false) {
    if (this.watcher) {
      clearInterval(this.watcher);
      this.watcher = null;
    }
    this.watcher = setInterval(() => {
      this._watch(force).catch((err) => {
        log.warn("freeradius watch failed", err.message);
      });
    }, interval * 1000 || 60000);
    await this._watch(force);
  }

  async startDockerDaemon(options = {}) {
    let dockerRunning = false;
    if (await execFile("sudo", ["systemctl", "-q", "is-active", "docker"]).then(() => true).catch((err) => false)) {
      dockerRunning = true;
      return true;
    }
    log.info("Starting docker service...")
    const watcher = setInterval(() => {
      execFile("sudo", ["systemctl", "-q", "is-active", "docker"]).then(() => { dockerRunning = true }).catch((err) => { dockerRunning = false });
    }, 10000);
    await execFile("sudo", ["systemctl", "start", "docker"]).catch((err) => { });
    await util.waitFor(_ => dockerRunning === true, 60000).then(() => true).catch((err) => false);
    clearInterval(watcher);
    return dockerRunning
  }

  async startServer(options = {}) {
    this.watchContainer(5, true);
    await this._startServer(options);
    this.watchContainer(60, false);
  }

  async _startServer(options = {}) {
    await this._watchStatus();
    if (this.running) {
      log.warn("Abort starting radius-server, server is already running.")
      return false;
    }
    if (!await this._checkImage(options)) {
      log.warn("Abort starting radius-server, image not present (pull failed or backed off).");
      return false;
    }
    log.info("Starting container freeradius-server...");
    try {
      // compose may still name the previous image if the selected one changed since it was written
      await this.generateDockerCompose(options);
      await this.generateOptions(options);
      if (!await this._start()) {
        return false;
      }
      await this._waitRunning(true, options.timeout * 1000 || 120000);
      if (!this.running && !await this.isListening()) {
        log.warn("Container freeradius-server is not started.")
        return false;
      }
      log.info("Container freeradius-server is started.");
      return true;
    } catch (err) {
      log.warn("Failed to start radius-server,", err.message);
    }
    return false;
  }

  async _start() {
    if (!await this.startDockerDaemon()) {
      log.error("Docker daemon is not running.");
      return false;
    }
    await execFile("sudo", ["systemctl", "start", "docker-compose@freeradius"]).catch((e) => {
      log.warn("Cannot start freeradius,", e.message);
      return false;
    });
    return true;
  }

  async _getCertsFile(filePath) {
    try {
      const stats = await fs.statAsync(filePath);
      if (stats.isFile()) {
        return await fs.readFileAsync(filePath, 'utf8');
      }
      return null;
    } catch (e) {
      log.warn(`Failed to get certs file ${filePath},`, e.message);
      return null;
    }
  }

  async getCertsHash(default_only = false) {

    let checkSum = "";
    const certs = await this._getCerts(certsDir, true);
    if (!certs || !certs.hash) {
      log.warn("Failed to get default certs hash");
      return null;
    }
    checkSum += certs.hash;

    if (!default_only) {
      const customCerts = await this._getCerts(`${configDir}/certs`, true);
      if (customCerts && customCerts.hash) {
        checkSum += ":" + customCerts.hash;
      }
    }

    return checkSum;
  }

  async _getCerts(path = null, hash_only = false) {
    const targetPath = path || certsDir;
    if (!await fs.accessAsync(targetPath, fs.constants.F_OK).then(() => true).catch(() => false)) {
      return null;
    }
    // keypass
    const keypass = await this._getCertsFile(`${targetPath}/.keypass`);
    const ca = await this._getCertsFile(`${targetPath}/ca.pem`);
    const serverCA = await this._getCertsFile(`${targetPath}/server.pem`);
    const serverKey = await this._getCertsFile(`${targetPath}/server.key`);

    const hash = crypto.createHash('sha256');
    for (const content of [keypass, ca, serverCA, serverKey]) {
      const value = content == null ? '' : content;
      hash.update(`${Buffer.byteLength(value)}:`);
      hash.update(value);
    }
    const digest = hash.digest('hex');

    const certs = {
      hash: digest,
    };
    if (!hash_only) {
      certs.keypass = keypass;
      certs.ca = ca;
      certs.serverCA = serverCA;
      certs.serverKey = serverKey;
    }
    return certs;
  }

  async getCerts() {
    await this.checkCertsPermission();
    // default certs are required
    const certs = await this._getCerts(certsDir).catch((e) => { return null });
    if (!certs) {
      return {
        ok: false,
        error: "Failed to get certs",
      };
    }
    // custom certs are optional: absent (null) must not fail the export
    const customCerts = await this._getCerts(`${configDir}/certs`).catch((e) => { return null });
    return {
      ok: true,
      certs: certs,
      customCerts: customCerts || null,
    };
  }

  async _getLegacyKepass() {
    const eid = await execFile("redis-cli", ["hget", "sys:ept", "eid"]).then(r => r.stdout.trim()).catch((err) => {
      log.warn(`legacy keypass: failed to get seed,`, err.message);
      return;
    });

    if (!eid || eid === '') {
      log.warn(`legacy keypass: no eid found`);
      return;
    }

    // 8 alphanumerics of base64(sha256(eid)), hashed in process so the eid stays off command lines and logs
    return crypto.createHash('sha256').update(eid).digest('base64').replace(/[^a-zA-Z0-9]/g, '').slice(0, 8);
  }

  async _verifyCerts(path = null) {
    const targetPath = path || certsDir;

    const certPath = `${targetPath}/server.pem`;
    const keyPath = `${targetPath}/server.key`;
    const caPath = `${targetPath}/ca.pem`;
    const keypassFile = await this._getCertsFile(`${targetPath}/.keypass`).catch((err) => { return null });
    const keypass = (keypassFile && keypassFile.trim()) || await this._getLegacyKepass().catch((err) => { return null }) || null;

    const keyType = await openssl.getKeyType(keyPath, keypass).catch((err) => {
      log.warn("Failed to get key type,", err.message);
      return null;
    });

    if (keyType !== 'rsa' && keyType !== 'ec') {
      log.warn(`Unsupported or invalid key type for ${keyPath}`);
      return false;
    }

    const signedByCA = await openssl.isSignedByRootCA(caPath, certPath).catch((err) => {
      log.warn("Failed to verify cert is signed by ca,", err.message);
      return false;
    });
    if (!signedByCA) {
      return false;
    }

    const keyMatchesCert = await openssl.isKeyMatchCert(certPath, keyPath, keyType, keypass).catch((err) => {
      log.warn("Failed to verify key matches cert,", err.message);
      return false;
    });
    if (!keyMatchesCert) {
      log.warn(`Private key ${keyPath} does not match certificate ${certPath}`);
      return false;
    }
    return true;
  }

  // copy to /tmp and move to target path if verified
  async _saveCerts(certs, path = null) {
    if (!certs || !_.isObject(certs)) {
      return false;
    }

    log.info(`Start to save certs to path ${path}...`);

    let tmpPath;
    try {
      tmpPath = await fs.mkdtempAsync('/tmp/radius_certs_');
      if (certs.keypass) { await this.saveFile(`${tmpPath}/.keypass`, certs.keypass, true, 0o600); }
      if (certs.ca) { await this.saveFile(`${tmpPath}/ca.pem`, certs.ca, true, 0o644); }
      if (certs.serverCA) { await this.saveFile(`${tmpPath}/server.pem`, certs.serverCA, true, 0o644); }
      if (certs.serverKey) { await this.saveFile(`${tmpPath}/server.key`, certs.serverKey, true, 0o600); }

      const verified = await this._verifyCerts(tmpPath);
      if (!verified) {
        log.warn("Failed to verify certs, stop migrating certificates");
        return false;
      }

      const targetPath = path || certsDir;
      log.info(`Moving certs to target path ${targetPath}...`);

      // ensure old stale files are deleted
      await execFile("sudo", ["find", targetPath, "-mindepth", "1", "-delete"]).catch((err) => {
        log.warn(`Failed to delete stale certs in ${targetPath},`, err.message);
      });

      // ensure target dir exists, then move all files from tmpPath into it
      await fs.mkdirAsync(targetPath, { recursive: true }).catch(() => { });
      const moved = await execFile("find", [tmpPath, "-mindepth", "1", "-maxdepth", "1", "-exec", "mv", "-f", "{}", `${targetPath}/`, ";"]).then(() => true).catch((e) => {
        log.warn("Failed to move certs to target path,", e.message);
        return false;
      });
      if (!moved) {
        log.warn(`Failed to move certs to ${targetPath}`);
        return false;
      }
      return true;
    } catch (err) {
      log.warn("Failed to save certs,", err.message);
      return false;
    } finally {
      if (tmpPath) {
        log.info("Removing temp directory...", tmpPath);
        await execFile("rm", ["-rf", tmpPath]).catch(() => { });
      }
    }
  }

  async saveCerts(data) {
    if (!data || !_.isObject(data)) {
      return {
        ok: false,
        error: "Invalid certs data",
      };
    }
    if (!data.certs && !data.customCerts) {
      return {
        ok: false,
        error: "No certs to save",
      };
    }

    const msgs = [];
    if (data.certs && _.isObject(data.certs)) {
      log.info("Saving default certs...");
      const result = await this._saveCerts(data.certs, certsDir).then(r => r).catch((e) => {
        log.warn("Failed to migrate default certs", e.message);
        return false;
      });
      if (!result) { msgs.push("Failed to save default certs"); }
    }

    if (data.customCerts && _.isObject(data.customCerts)) {
      log.info("Saving custom certs...");
      const result = await this._saveCerts(data.customCerts, `${f.getUserConfigFolder()}/freeradius/certs`).then(r => r).catch((e) => {
        log.warn("Failed to migrate custom certs", e.message);
        return false;
      });
      if (!result) { msgs.push("Failed to save custom certs"); }
    } else {
      // delete custom certs files
      await execFile("sudo", ["find", `${f.getUserConfigFolder()}/freeradius/certs`, "-mindepth", "1", "-delete"]).catch((err) => {
        log.warn(`Failed to delete custom certs files,`, err.message);
      });
    }

    return {
      ok: msgs.length == 0,
      error: msgs.join(";"),
    };
  }

  // fallback for old iamge
  async _rotate(logPath, maxSize = 256 * 1024) {
    const stats = await fs.statAsync(logPath).catch(() => null);
    if (stats && stats.size > maxSize) {
      await execFile("mv", [logPath, `${logPath}.1`]).catch(() => null).catch((e) => {
        log.warn("Failed to rotate freeradius log,", e.message);
        return false;
      });
    }
  }

  // fallback for old iamge
  async _getNodePath() {
    try {
      const result = await exec(`sudo -u pi bash -c "source ~/.nvm/nvm.sh && which node"`).then(r => r.stdout.trim());
      if (result) return result;
    } catch (err) {
      log.warn("Cannot get node path via nvm as pi user,", err.message);
    }
  }

  // fallback for old iamge
  async _generateRadiusConfig(options = {}) {
    log.info("Generating radius config from config scripts...");
    try {
      const configPath = `${configDir}/freeradius.js`;
      if (!await fs.accessAsync(configPath, fs.constants.F_OK).then(() => true).catch(_err => false)) {
        log.warn("freeradius config scripts not exist");
        return false;
      }

      const nodePath = await this._getNodePath();
      if (!nodePath) {
        log.warn("Cannot get generate radius config, node binary not found")
        return "";
      }

      await this._rotate(`${f.getUserHome()}/logs/freeradius.log`);
      await this._rotate(`${f.getUserHome()}/.forever/freeradius/service.log`);
      await exec(`NODE_PATH="${f.getUserHome()}/.node_modules/node_modules" ${nodePath} ${configPath} generate >> ${f.getUserHome()}/logs/freeradius.log 2>&1`).catch((e) => {
        log.warn("Failed to generate radius config,", e.message);
        return false;
      });

      return true;
    } catch (err) {
      log.warn("Failed to generate radius config,", err.message);
      return false;
    }
  }

  async generateOptions(options = {}) {
    const configPath = `${dockerDir}/config/.env`;
    // remove existing file
    if (await fs.accessAsync(configPath, fs.constants.F_OK).then(() => true).catch(_err => false)) {
      await fs.unlinkAsync(configPath);
    }
    if (!await fs.accessAsync(`${dockerDir}/config`).then(() => true).catch(() => false)) {
      await execFile("mkdir", ["-p", `${dockerDir}/config`]).catch((e) => {
        log.warn("Failed to create config directory,", e.message);
      });
    }
    // generate new file
    // fwrc_* are local overrides from ~/.fwrc, keep them out of .env so removing them from ~/.fwrc undoes them
    const lines = Object.entries(options).filter(([key, _value]) => key !== 'secret' && !key.startsWith('fwrc_')).map(([key, value]) => `${key}=${value}`);
    const content = lines.join("\n");
    await fs.writeFileAsync(configPath, content, 'utf8');
    return true;
  }

  async generateRadiusConfig(options = {}) {
    try {
      await execFile("mkdir", ["-p", `${dockerDir}/config`]).catch((e) => {
        log.warn("Failed to create config directory,", e.message);
      });
      await this.prepareIptables().catch((e) => {
        log.warn("Failed to prepare ap ipset iptables,", e.message);
      });

      await this.generateDockerCompose(options);

      // check if container is up
      if (!await this._isContainerRunning(options)) {
        log.info("container freeradius-server is not running, fallback to generate radius config from old version");
        return await this._generateRadiusConfig(options);
      }

      log.info("container freeradius-server is running, generating radius config...");
      return await execFile("sudo", ["docker-compose", "-f", `${dockerDir}/docker-compose.yml`, "exec", "-T", "freeradius", "bash", "-c", "bash /root/freeradius/freeradius.sh generate"])
        .then((r) => { return true })
        .catch(async (e) => {
          log.warn("Failed to generate radius config,", e.message);
          // fallback to generate config from old version
          return await this._generateRadiusConfig(options);
        });
    } catch (err) {
      log.warn("Failed to generate radius config,", err.message);
      return false;
    }
  }

  async loadOptionsAsync() {
    const options = {};
    // Load environment file if .env` exists in working directory
    try {
      // ~/.firewalla/run/docker/freeradius/config/.env
      if (await fs.accessAsync(`${dockerDir}/config/.env`).then(() => true).catch(() => false)) {
        const envContent = await fs.readFileAsync(`${dockerDir}/config/.env`, 'utf8');
        const envLines = envContent.split('\n').filter(line =>
          line.trim() && !line.trim().startsWith('#')
        );
        for (const line of envLines) {
          const [key, value] = line.split('=');
          // an image_repo here is a RADIUS_REPO saved by older versions, it would never go away;
          // fwrc_* come only from ~/.fwrc below, a policy key can put such a line here
          if (key && value && key !== 'image_repo' && !key.startsWith('fwrc_')) options[key] = value;
        }
      }

      // ~/.fwrc
      if (await fs.accessAsync(fwrcFile, fs.constants.F_OK).then(() => true).catch(() => false)) {
        const content = await fs.readFileAsync(fwrcFile, 'utf8');
        const envLines = content.split('\n').filter(line =>
          line.trim() && !line.trim().startsWith('#')
        );
        // test/debug overrides only
        const imageRepo = parseFwrc(envLines, "RADIUS_REPO");
        const imageTag = parseFwrc(envLines, "RADIUS_TAG");
        if (imageRepo) {
          options.fwrc_image_repo = imageRepo;
        }
        if (IMAGE_TAG_RE.test(imageTag || "")) {
          options.fwrc_image_tag = imageTag;
        } else if (imageTag) {
          log.warn("Ignoring invalid RADIUS_TAG in ~/.fwrc");
        }
      }
    } catch (error) {
      log.warn(`Warning: Could not read environment file: ${error.message}`);
    }
    return options;
  }

  // policy in format: { "0.0.0.0": { "options": {}, "radius": {} }, "tag":{"radius":{"users":[]}} }
  async processCommand(script, cmd, options) {
    log.info(`Processing ${script} with command ${cmd}`);
    if (!script || !/^[A-Za-z0-9_.-]+$/.test(script)) {
      log.warn("Invalid script name:", script);
      return false;
    }
    try {
      // check if container is running
      if (!await this._isContainerRunning(options)) {
        log.warn("container freeradius-server is not running, cannot process radius command");
        return false;
      }
      const cmdArgs = cmd ? String(cmd).split(/\s+/).filter(Boolean) : [];
      return await execFile('sudo', ['docker-compose', '-f', `${dockerDir}/docker-compose.yml`, 'exec', '-T', 'freeradius', '/usr/bin/node', `/root/freeradius/${script}`, ...cmdArgs]).then((r) => {
        return r.stdout.trim()
      }).catch((e) => { return e.message });
    } catch (err) {
      log.warn("Failed to process script,", script, cmd, err.message);
    }
  }

  // AD commands of the container CLI (ad-test, ad-join, ad-leave, ad-status). A password goes on stdin,
  // never into args or logs; the result is the last stdout line, JSON
  async adCommand(args, input, options = {}, timeout = 120000) {
    if (!await this._isContainerRunning(options))
      return { ok: false, error: "freeradius server is not running" };
    const r = await new Promise((resolve) => {
      const child = require('child_process').spawn('sudo', ['docker-compose', '-f', `${dockerDir}/docker-compose.yml`, 'exec', '-T', 'freeradius',
        '/usr/bin/node', '/root/freeradius/freeradius.js', ...args]);
      let stdout = "", stderr = "";
      // whole characters only: a group name may be non-ASCII and split across chunks
      child.stdout.setEncoding('utf8');
      child.stderr.setEncoding('utf8');
      const timer = setTimeout(() => child.kill('SIGKILL'), timeout);
      child.stdout.on('data', (d) => { stdout += d; });
      child.stderr.on('data', (d) => { stderr += d; });
      child.stdin.on('error', () => { });
      child.on('error', (err) => { clearTimeout(timer); resolve({ code: 1, stdout, stderr: err.message }); });
      child.on('close', (code) => { clearTimeout(timer); resolve({ code, stdout, stderr }); });
      child.stdin.end(input || "");
    });
    const last = (text) => String(text).trim().split("\n").pop() || "";
    let data = null;
    try { data = JSON.parse(last(r.stdout).replace(/^\[[^\]]*\]\s*/, "")); } catch (err) { }
    if (r.code === 0 && data) return { ok: true, data };
    const error = last(r.stderr) || last(r.stdout) || `${args[0]} exited with ${r.code}`;
    return { ok: false, error: error.replace(/^\[[^\]]*\]\s*(Error:\s*)?/, "") };
  }

  // skip configDir check if force is true
  async saveFile(filepath, content, force = false, mode = 0o644) {
    if (!filepath || typeof filepath !== 'string') {
      return { ok: false, error: "Invalid filepath: must be a non-empty string" };
    }
    if (!force)
      filepath = filepath.replace(/^\//, ''); // treat user input as relative to configDir

    // Validate: only allow safe path characters
    if (!filepath || !/^[A-Za-z0-9_./-]+$/.test(filepath)) {
      return { ok: false, error: "Invalid filepath: contains disallowed characters" };
    }

    // Prevent directory traversal: resolved path must stay within configDir
    const resolvedPath = force ? path.resolve(filepath) : path.resolve(configDir, filepath);
    if (!force && !resolvedPath.startsWith(configDir + path.sep)) {
      return { ok: false, error: "Invalid filepath: directory traversal not allowed" };
    }

    const baseFolder = path.dirname(resolvedPath);

    if (!force) {
      // Ensure base configDir exists with proper permissions
      await fs.mkdirAsync(configDir, { recursive: true }).catch((e) => {
        log.warn(`Failed to create config directory ${configDir}`, e.message);
      });
      await fs.chmodAsync(configDir, 0o755).catch((e) => {
        log.warn(`Failed to set permissions on ${configDir}`, e.message);
      });
    }

    // Create subdirectory if needed
    if (force || baseFolder !== configDir) {
      await fs.mkdirAsync(baseFolder, { recursive: true }).catch((e) => {
        log.warn(`Failed to create directory ${baseFolder}`, e.message);
      });
      await fs.chmodAsync(baseFolder, 0o755).catch((e) => {
        log.warn(`Failed to set permissions on ${baseFolder}`, e.message);
      });
    }

    log.info(`Saving file to ${resolvedPath}...`);
    return await fs.writeFileAsync(resolvedPath, content, 'utf8').then(async () => {
      await fs.chmodAsync(resolvedPath, mode).catch((e) => {
        log.warn(`Failed to set permissions on ${resolvedPath}`, e.message);
      });
      log.info(`File ${resolvedPath} saved successfully.`);
      return { ok: true };
    }).catch((e) => {
      log.warn(`Failed to save file to ${resolvedPath},`, e.message);
      return { ok: false, error: e.message };
    });
  }

  async generateDockerCompose(options = {}) {
    await execFile("mkdir", ["-p", configDir]).catch((e) => {
      log.warn("Failed to create config directory,", e.message);
    });
    await execFile("chmod", ["755", configDir]).catch((e) => {
      log.warn(`Failed to set permissions on ${configDir}`, e.message);
    });

    await execFile("mkdir", ["-p", `${dockerDir}/config`]).catch((e) => {
      log.warn("Failed to create config directory,", e.message);
    });

    await execFile("mkdir", ["-p", `${logDir}/`]).catch((e) => {
      log.warn("Failed to create log directory,", e.message);
    });

    const content = await fs.readFileAsync(`${__dirname}/docker-compose.yml`, 'utf8');
    const yamlContent = yaml.load(content);
    const image = this.getImage(options);
    yamlContent.services.freeradius.image = image;
    if (options.hostname) {
      yamlContent.services.freeradius.hostname = options.hostname;
    }
    // if u18, need to specify --security-opt seccomp=unconfined
    if (platform && typeof platform.isUbuntu18 === 'function' && platform.isUbuntu18()) {
      yamlContent.services.freeradius.security_opt = ["seccomp=unconfined"];
    } else if (await this.checkCgroupVersion() != "cgroup2") { // for u20
      yamlContent.services.freeradius.security_opt = ["seccomp=unconfined"];
      // yamlContent.services.freeradius.cgroup = "host"; // not supported in docker-compose v1
    }

    await fs.writeFileAsync(`${dockerDir}/docker-compose.yml`, yaml.dump(yamlContent), 'utf8');
  }

  async checkCgroupVersion() {
    try {
      const result = await execFile("stat", ["-fc", "%T", "/sys/fs/cgroup/"]).then(r => r.stdout.trim()).catch((e) => {
        log.warn("Failed to check cgroup version,", e.message);
        return "";
      })
      if (result == "cgroup2fs") {
        return "cgroup2";
      }
      return "cgroup1";
    } catch (err) {
      log.warn("Failed to check docker runtime,", err.message);
    }
    return "cgroup1";
  }

  async _disableComposeService() {
    // stop then disable to prevent image pull loop
    await execFile("sudo", ["systemctl", "stop", "docker-compose@freeradius"]).catch((e) => {
      log.warn("Failed to stop docker-compose@freeradius,", e.message);
    });
    await execFile("sudo", ["systemctl", "disable", "docker-compose@freeradius"]).catch((e) => {
      log.warn("Failed to disable docker-compose@freeradius,", e.message);
    });
  }

  async _enableComposeService() {
    await execFile("sudo", ["systemctl", "enable", "docker-compose@freeradius"]).catch((e) => {
      log.warn("Failed to enable docker-compose@freeradius,", e.message);
    });
  }

  async _isContainerRunning(options = {}) {
    return !!await this._getContainerImage(options);
  }

  // in-memory backoff state: {attempts: number, diskFault: boolean, nextTs: number}
  async _inPullBackoff() {
    const now = Date.now();
    if (this.pullBackoff && now < this.pullBackoff.nextTs) return true;
    const raw = await rclient.getAsync(PULL_BACKOFF_KEY).catch(() => null);
    if (!raw) return false;
    try {
      const nextTs = JSON.parse(raw).nextTs || 0;
      // protect, fix corrupted nextTs
      if (nextTs > now + 7 * 24 * 3600 * 1000) {
        log.warn("Ignoring corrupt freeradius pull backoff nextTs (not epoch-ms?):", nextTs);
        await rclient.delAsync(PULL_BACKOFF_KEY).catch(() => { });
        return false;
      }
      return now < nextTs;
    } catch (err) {
      return false;
    }
  }

  // backoff state: {"attempts": number, "diskFault": boolean, "nextTs": number, "lastError": string}
  async _recordPullFailure(stderr = "") {
    const diskFault = DISK_FAULT_RE.test(stderr);
    const attempts = ((this.pullBackoff && this.pullBackoff.attempts) || 0) + 1;
    const base = diskFault ? 3600000 : 300000;   // 1h vs 5m
    const cap = diskFault ? 86400000 : 3600000;  // 24h vs 1h
    const delay = Math.min(base * (2 ** (attempts - 1)), cap);
    const nextTs = Date.now() + delay;
    this.pullBackoff = { attempts, diskFault, nextTs };
    // best-effort persist for cron/cross-process; may itself fail when disk is the culprit
    await rclient.setAsync(PULL_BACKOFF_KEY, JSON.stringify({ attempts, diskFault, nextTs, lastError: stderr.slice(0, 500) })).catch((e) => {
      log.warn("Failed to persist image pull backoff state (redis/disk?),", e.message);
    });
    log.warn(`freeradius image pull failed (${diskFault ? "disk fault" : "transient"}), backing off ${Math.round(delay / 60000)}min`, stderr.slice(0, 200));

    if (!await this._isContainerRunning()) {
      await this._disableComposeService();
    }
  }

  async _clearPullBackoff() {
    this.pullBackoff = null;
    await rclient.delAsync(PULL_BACKOFF_KEY).catch(() => { });
    // re-enable only if the feature wants the service; don't force-enable when it's off
    if (this.featureOn) {
      await this._enableComposeService();
    }
  }

  // wraps docker pull with a shared backoff so a failing disk stops re-downloading the image
  async _dockerPull(cmd) {
    if (await this._inPullBackoff()) {
      log.warn("Skip freeradius image pull, in backoff window.");
      // keep unit disabled during backoff unless a container is running
      if (!await this._isContainerRunning()) {
        await this._disableComposeService();
      }
      return { ok: false, skipped: true };
    }
    return await exec(cmd).then(async () => {
      await this._clearPullBackoff();
      return { ok: true };
    }).catch(async (e) => {
      const stderr = e.stderr || e.message || "";
      await this._recordPullFailure(stderr);
      return { ok: false, stderr };
    });
  }

  async prepareImage(options = {}) {
    try {
      if (await this._checkImage(options) && !await this.upgradeImage(options)) {
        log.info("Image freeradius-server is pulled and up to date.");
        return;
      }

      log.info("Pull image freeradius-server...");
      if (!await fs.accessAsync(`${dockerDir}/docker-compose.yml`, fs.constants.F_OK).then(() => true).catch(_err => false)) {
        log.info("freeradius docker compose file not exist, skip pulling image freeradius-server");
        return;
      }
      const pull = await this._dockerPull(`sudo docker-compose -f ${dockerDir}/docker-compose.yml pull`);
      if (!pull.ok) {
        log.warn("Failed to pull image freeradius.");
        return false;
      }
      if (await this._checkImage(options)) {
        log.info("Image freeradius-server is pulled.");
        return;
      }
      log.warn("Image freeradius-server is not pulled.");
      return false;
    } catch (err) {
      log.warn("Failed to pull image freeradius,", err.message);
      return false;
    }
  }

  async upgradeImage(options = {}) {
    try {
      log.debug("Checking for new image freeradius-server...");
      const image = this.getImage(options);
      log.info(`Checking for new image ${image}`);
      // get current image digest using docker images (works even when container not running)
      const currentImage = await execFile("sudo", ["docker", "images", "--format", "{{.ID}}", "--filter", `reference=${image}`]).then(r => r.stdout.trim()).catch(() => null);
      if (!currentImage) {
        log.info("No freeradius image found, need to pull");
      }

      // pull latest image
      const pull = await this._dockerPull(`sudo docker pull ${image}`);
      if (!pull.ok) {
        if (!pull.skipped) log.warn("Failed to pull image for comparison.");
        return false;
      }

      await sleep(2000);

      // get new image digest using docker images
      const newImage = await execFile("sudo", ["docker", "images", "--format", "{{.ID}}", "--filter", `reference=${image}`]).then(r => r.stdout.trim()).catch(() => null);
      if (!newImage) {
        log.warn("Failed to get new image digest");
        return false;
      }

      // Check if image has changed
      if (currentImage === newImage) {
        log.info("Current image is latest", currentImage);
        return false;
      }

      log.info("new image detected and pulled", newImage);
      // remove old image
      if (currentImage) {
        // stop container first
        await this._stopServer(options);

        await execFile("sudo", ["docker", "rmi", currentImage]).catch((e) => {
          log.warn("Failed to remove old image,", e.message);
        });
        log.info("outdated image removed", currentImage);
      }

      await this.cleanupOldImages();
      return true;

    } catch (err) {
      log.error("Failed to check for new image,", err.message);
      return false;
    }
  }

  async cleanupImages() {
    log.info("Cleaning up all freeradius images...");
    await exec(`sudo docker images --filter "reference=public.ecr.aws/a0j1s2e9/freeradius*" --format "{{.Repository}}:{{.Tag}}" | xargs -r -I % sudo docker rmi %`).then(r => r.stdout.trim()).catch((e) => {
      log.warn("Failed to remove freeradius all images,", e.message);
    });
    log.info("All freeradius images cleaned up");
  }

  async cleanupOldImages() {
    // remove dangling images
    log.info("Cleaning up dangling images...");
    const data = await execFile("sudo", ["docker", "images", "--filter", "reference=public.ecr.aws/a0j1s2e9/freeradius*", "-f", "dangling=true", "-q"]).then(r => r.stdout.trim()).catch((e) => {
      log.warn("Failed to get dangling images,", e.message);
      return "";
    });
    const danglingImages = data.split("\n").map(i => i.trim()).filter(i => i && i !== "");
    if (danglingImages.length > 0) {
      await execFile("sudo", ["docker", "rmi", ...danglingImages]).catch((e) => {
        log.warn("Failed to remove dangling images,", e.message);
      });
    }
    log.info("dangling images removed", danglingImages.join(" "));
  }

  // get clients from frcc
  async _getFrccClients() {
    const frcc = await fr.getConfig();
    const assets = _.get(frcc, "apc.assets", {});
    const wifis = _.get(frcc, "apc.assets_template.ap_default.wifiNetworks", {});
    const interfaces = _.get(frcc, "interface", {});
    const wifi_intfs = _.isObject(wifis) && Object.values(wifis).map(v => v.intf).filter(i => i) || [];
    const subnets = Object.values(interfaces).flatMap(intf => wifi_intfs.filter(name => intf[name] && intf[name].ipv4).map(name => intf[name].ipv4));
    const macs = _.isObject(assets) && Object.keys(assets).filter(i => i) || [];
    return { macs, subnets }
  }

  async getClients() {
    const { macs, subnets } = await this._getFrccClients();
    log.debug(`get clients from frcc`, { macs, subnets });

    return {
      macs: macs,
      subnets: subnets
    };
  }

  async getIpset(name = "ap_ip_list", number = 1000) {
    const data = await exec(`sudo ipset list ${name} | grep -A ${number} "Members:" | grep -v "^Members:$" | awk '{print $1}'| sort`).then(r => r.stdout.trim()).catch((err) => {
      log.warn(`failed to get ipset clients`, err.message);
      return "";
    });
    return data.split("\n").map(i => i.trim()).filter(i => i);
  }

  async prepareIptables() {
    try {
      await this._prepareIptables();
    } catch (err) {
      log.warn(`failed to prepare iptables`, err.message);
    }
  }

  async _prepareIptables() {
    const { macs, subnets } = await this.getClients();
    await this.setupIptables(macs, subnets);
    await this.saveIpset("ap_ip_list");
  }

  async setupIptables(macs = [], subnets = []) {
    log.debug(`setting up iptables rules...`);
    try {
      await iptc.addRule(new Rule().chn('INPUT').set('ap_subnet_list', 'src').set('ap_mac_list', 'src').jmp('SET --add-set ap_ip_list src').opr('-D'));
      await Ipset.destroy('ap_mac_list')
      await Ipset.destroy('ap_subnet_list')
    } catch (error) {
      log.warn(`failed to remove iptables rules`, error.message);
    }

    await Ipset.create('ap_mac_list', 'hash:mac');
    await Ipset.create('ap_subnet_list', 'hash:net');
    // create ap_ip_list if not exists
    await Ipset.create('ap_ip_list', 'hash:ip', false, { timeout: 86400 });

    for (const mac of macs) {
      await Ipset.add('ap_mac_list', mac);
    }
    for (const subnet of subnets) {
      await Ipset.add('ap_subnet_list', subnet);
    }

    // Check if rule exists by trying to add it (IptablesControl will deduplicate)
    log.debug(`inserting iptables ap_ip_list rule...`);
    await iptc.addRule(new Rule().chn('INPUT').set('ap_subnet_list', 'src').set('ap_mac_list', 'src').jmp('SET --add-set ap_ip_list src').opr('-I'));
  }

  _getImageTag(options = {}) {
    if (options.fwrc_image_tag) {
      return options.fwrc_image_tag;
    }
    if (options.image_tag) {
      if (IMAGE_TAG_RE.test(String(options.image_tag)))
        return options.image_tag;
      log.warn("Ignoring invalid image_tag in the policy");
    }
    const release = f.getReleaseType();
    if (release === "dev" || release === "unknown") {
      return "dev";
    }
    return release;
  }

  getImage(options = {}) {
    const tag = this._getImageTag(options);
    if (tag === "dev" || tag === "test") {
      return `${DEV_IMAGE_REPO}:${tag}`;
    }

    // a policy repo, even an empty one, overrides the local one, as before; ~/.fwrc's is a local
    // test override and is taken as it is
    let repo = _.has(options, "image_repo") ? options.image_repo : options.fwrc_image_repo;
    if (_.has(options, "image_repo") && repo && ![IMAGE_REPO, DEV_IMAGE_REPO].includes(repo)) {
      log.warn("Ignoring image_repo in the policy, not a Firewalla image:", repo);
      repo = null;
    }
    if (repo) {
      return `${repo}:${tag}`;
    }
    return `${IMAGE_REPO}:${tag}`;
  }

  async _checkImage(options) {
    const image = this.getImage(options);
    const result = await execFile("sudo", ["docker", "images", "--filter", `reference=${image}`, "--format", "{{.Repository}}:{{.Tag}} {{.ID}}"]).then(r => r.stdout.trim()).catch((e) => {
      log.warn("Failed to check image freeradius,", e.message)
      return false;
    });
    log.info("Image freeradius-server:", result);
    return result && result.includes(image);
  }

  // image present locally; false when pull failed or is in backoff window
  async isImageReady(options = {}) {
    return await this._checkImage(options);
  }

  // running and on the expected image; use _isContainerRunning when any image will do
  async _checkContainer(options = {}) {
    const image = this.getImage(options);
    const current = await this._getContainerImage(options);
    log.info(`Container freeradius-server image: ${current}, expected ${image}`);
    return current === image;
  }

  // running freeradius container {id, image} by compose service label, or null
  async _getContainer() {
    const raw = await execFile("sudo", ["docker", "ps", "--filter", "label=com.docker.compose.service=freeradius", "--format", "{{.ID}} {{.Image}}"]).then(r => r.stdout.trim()).catch((e) => {
      log.warn("Failed to get freeradius container,", e.message);
      return "";
    });
    const line = raw.split("\n").map(i => i.trim()).find(Boolean);
    if (!line) return null;
    const [id, image] = line.split(" ");
    return { id, image };
  }

  // running image (repo:tag) of the freeradius container, or null
  async _getContainerImage(options = {}) {
    const container = await this._getContainer();
    return container ? container.image : null;
  }

  // image info of the running container, cached per container id since init data is polled often
  async getImageInfo() {
    if (!await this.ready()) return null;
    const container = await this._getContainer();
    if (!container) return null;
    if (this.imageInfo && this.imageInfo.containerId === container.id) return this.imageInfo.info;

    // inspect the container's image id, the tag may already point to a newer pulled image
    const inspect = await execFile("sudo", ["docker", "inspect", "--format", "{{.Image}}", container.id])
      .then(r => execFile("sudo", ["docker", "image", "inspect", r.stdout.trim(), "--format", "{{json .}}"]))
      .then(r => JSON.parse(r.stdout)).catch((e) => {
        log.warn(`Failed to inspect freeradius image ${container.image},`, e.message);
        return null;
      });
    if (!inspect) return null;
    const labels = (inspect.Config && inspect.Config.Labels) || {};
    const repoDigest = (inspect.RepoDigests || [])[0];
    // OCI labels are set by the image build; older images only carry the VERSION file
    let version = labels["org.opencontainers.image.version"];
    if (!version) {
      version = await execFile("sudo", ["docker", "exec", container.id, "cat", "/root/freeradius/VERSION"])
        .then(r => r.stdout.trim()).catch((e) => {
          log.warn("Failed to read freeradius VERSION,", e.message);
          return null;
        });
      if (!version) return null; // e.g. container restarting, retry on next init
    }
    const info = {
      name: container.image,
      digest: repoDigest ? repoDigest.split("@")[1] : undefined,
      created: inspect.Created,
      version,
      branch: labels["org.opencontainers.image.ref.name"],
      revision: labels["org.opencontainers.image.revision"],
    };
    this.imageInfo = { containerId: container.id, info };
    return info;
  }

  async recoverImageMismatch(options = {}) {
    const current = await this._getContainerImage(options);
    if (!current) return false; // no container running, nothing to recover
    const expected = this.getImage(options);
    log.info(`recoverImageMismatch, expected ${expected}, current ${current}`);
    if (current === expected) return false;
    if (!await this._checkImage(options)) {
      log.warn(`freeradius image ${expected} not ready, keep current container ${current} running to avoid outage.`);
      return false;
    }
    log.warn(`freeradius container image ${current} != expected ${expected}, restarting docker-compose@freeradius to recover`);
    const restarted = await execFile("sudo", ["systemctl", "restart", "docker-compose@freeradius"]).then(() => true).catch((e) => {
      log.warn("Failed to restart docker-compose@freeradius,", e.message);
      return false;
    });
    return restarted;
  }

  async _terminateServer(options = {}) {
    log.info("Fallback to terminate container freeradius-server...");
    await execFile("sudo", ["docker-compose", "-f", `${dockerDir}/docker-compose.yml`, "down"]).catch((e) => {
      log.warn("Failed to stop docker freeradius,", e.message)
      return;
    });
    await sleep(3000);
    if (!await this._waitRunning(false, options.timeout * 1000 || 120000))
      log.warn("Container freeradius-server timeout to terminate");

    if (await this.isListening()) {
      log.warn("Container freeradius-server is not terminated.")
      return;
    }
    log.info("Container freeradius-server is terminated.");
    return;
  }

  // written by freeradius-server after each check round, missing in images before 1.1.5
  async _readApplyStatus() {
    try {
      return JSON.parse(await fs.readFileAsync(applyStatusFile, 'utf8'));
    } catch (err) {
      return null;
    }
  }

  // pid of the serving daemon, skipping the "freeradius -C" config check that service.sh runs before a reload
  async _getFreeradiusPid() {
    const script = 'for p in $(pidof freeradius); do c=$(tr "\\0" " " < /proc/$p/cmdline 2>/dev/null); [ -n "$c" ] || continue; '
      + 'case " $c " in *" -C "*) ;; *) echo $p;; esac; done';
    const pids = await execFile("sudo", ["docker-compose", "-f", `${dockerDir}/docker-compose.yml`, "exec", "-T", "freeradius", "sh", "-c", script])
      .then(r => r.stdout.trim().split(/\s+/).filter(Boolean)).catch(() => []);
    return pids.length > 0 ? String(Math.min(...pids.map(Number))) : null;
  }

  // "applied" or "failed" for the config generated since startTs, null if not confirmed before timeout.
  // 1.1.5+ reports it in the status file, which may appear late on a fresh container; a pid change means
  // freeradius restarted with the new config (older images restart on every change, 1.1.5+ only after the check passed)
  async _waitConfigApplied(startTs, pid, timeout = 120000) {
    const deadline = Date.now() + timeout;
    while (Date.now() < deadline) {
      const status = await this._readApplyStatus();
      if (status && status.generating_ts >= startTs)
        return status.result;
      const currentPid = await this._getFreeradiusPid();
      if (currentPid && currentPid !== pid) {
        log.info(`freeradius pid changed from ${pid} to ${currentPid}`);
        return "applied";
      }
      await sleep(2000);
    }
    return null;
  }

  // TODO: will not reload clients, need to check changes
  async _reloadServer(options = {}) {
    if (!this.featureOn) return false;

    try {
      await this._statusServer(options);
      const pid = await this._getFreeradiusPid();
      const startTs = Math.floor(Date.now() / 1000);

      if (!await this.generateRadiusConfig(options)) {
        log.warn("Abort starting radius-server, configuration not ready");
        return false;
      }

      // freeradius-server reloads (same pid) or restarts by itself, and keeps the running config if the new one fails
      const result = await this._waitConfigApplied(startTs, pid);
      if (result === "applied") {
        log.info("freeradius-server applied new config");
        return true;
      }
      if (result === "failed") {
        log.warn("freeradius-server failed to apply new config, keep the running config");
        return false;
      }
      log.warn(`freeradius-server did not confirm new config (pid ${pid}), restart container`);

      await execFile("sudo", ["systemctl", "restart", "docker-compose@freeradius"]).catch((e) => {
        log.warn("Cannot restart freeradius,", e.message)
        return false;
      });
      await sleep(3000);
      if (!await this._waitRunning(true, options.timeout * 1000 || 120000))
        log.warn("Container freeradius-server timeout to reload");
      if (this.running) {
        log.info("Container freeradius-server is reloaded successfully.");
      }
      return this.running === true;
    } catch (err) {
      log.warn("Failed to reload radius-server,", err.message);
    }
    return false;
  }

  async _statusServer(options = {}) {
    try {
      this.pid = null;
      if (!await fs.accessAsync(`${dockerDir}/docker-compose.yml`, fs.constants.F_OK).then(() => true).catch(_err => false)) {
        log.debug("freeradius docker compose file not exist, skip checking status of container freeradius-server");
        return false;
      }

      log.debug("Checking status of container freeradius-server...");
      await execFile("sudo", ["docker-compose", "-f", `${dockerDir}/docker-compose.yml`, "ps"]).catch((e) => {
        log.warn("Cannot get container status of freeradius by docker-compose,", e.message)
      });

      const result = await execFile("sudo", ["docker-compose", "-f", `${dockerDir}/docker-compose.yml`, "exec", "-T", "freeradius", "pidof", "freeradius"]).then(r => r.stdout.trim()).catch(async (e) => {
        log.warn("Cannot get freeradius pid from container,", e.message)
        if (!await this._isContainerRunning(options)) {
          this.running = false;
          log.info("Container freeradius-server is not running");
          return;
        }
        return;
      });
      if (result) {
        log.info("Container freeradius-server is running, pid:", result);
        this.pid = result;
        this.running = true;
        return;
      }
      log.info("Container freeradius-server is not running.");
    } catch (err) {
      log.warn("Failed to check status of radius-server,", err.message);
    }
  }

  async globalOn() {
    this.featureOn = true;
  }

  async globalOff() {
    this.featureOn = false;
  }

  async stopServer(options = {}) {
    this.watchContainer(5, true);
    await this._stopServer(options);
    this.watchContainer(60, false);
  }

  async _stopServer(options = {}) {
    try {
      await this._watchStatus();
      log.info("Stopping container freeradius-server...");
      await execFile("sudo", ["systemctl", "stop", "docker-compose@freeradius"]).catch((e) => {
        log.warn("Cannot stop freeradius,", e.message)
      });
      if (!await this._waitRunning(false, options.timeout * 1000 || 120000))
        log.warn("Container freeradius-server timeout to stop");
      if (this.running || await this.isListening()) {
        log.warn("Container freeradius-server is not stopped.")
        await this._terminateServer(options);
        return
      }
      log.info("Container freeradius-server is stopped.");
    } catch (err) {
      log.warn("Failed to stop radius-server,", err.message);
    }
  }

  async resetServer(options = {}) {
    // stop server
    log.info("Resetting freeradius server...");
    await this.stopServer(options);

    await this.cleanupConfig(options);
    await this.cleanupOldImages();

    if (this.featureOn) {
      await this.upgradeImage(options);
      await this.generateRadiusConfig(options);
      await this.startServer(options);
    } else {
      await this.cleanupImages();
    }
    log.info("Freeradius server is reset successfully.");
    return true;
  }

  async cleanupConfig(options = {}) {
    log.info("Cleaning up freeradius certificates...");
    await execFile("sudo", ["find", certsDir, "-mindepth", "1", "-maxdepth", "1", "-exec", "rm", "-rf", "{}", "+"]).catch((e) => {
      log.warn("Failed to cleanup certificates,", e.message);
    });

    // cleanup config
    log.info("Cleaning up freeradius config...");
    await execFile("sudo", ["find", configDir, "-mindepth", "1", "-maxdepth", "1", "-exec", "rm", "-rf", "{}", "+"]).catch((e) => {
      log.warn("Failed to cleanup freeradius config,", e.message);
    });

    // cleanup docker compose folder
    log.info("Cleaning up freeradius docker files...");
    await execFile("sudo", ["find", dockerDir, "-mindepth", "1", "-maxdepth", "1", "-exec", "rm", "-rf", "{}", "+"]).catch((e) => {
      log.warn("Failed to cleanup docker compose folder,", e.message);
    });
    log.info("Finished to cleanup freeradius server.");
  }

  async _reconfigServer(target, options = {}) {
    if (!this.featureOn) return false;

    // check certificate permission
    await this.checkCertsPermission();

    // if new image detected, update image first
    const imageUpdated = await this.upgradeImage(options);
    const isRunning = await this._checkContainer(options);
    log.debug(`reconfigure freeradius, imageUpdated ${imageUpdated}, target ${target}, isRunning ${isRunning}, force_restart ${options.force_restart}`);
    if (!imageUpdated && isRunning && !options.force_restart) {
      log.info("reloading freeradius server to apply new config...");
      return await this._reloadServer(options);
    } else {
      // skip stop/restart when image fails (e.g. disk issue / backoff skip pull)
      // avoids container churn and a compose-triggered re-pull
      if (!await this._checkImage(options)) {
        log.warn("freeradius image not pulled (disk issue / backoff skip pull), skip restart.");
        return false;
      }
      log.info("restarting freeradius container to apply new config...");
      await this._stopServer(options);
      if (!await this._startServer(options)) {
        return false;
      }
    }
  }

  // set proper permission for certificates
  async checkCertsPermission() {
    await execFile("sudo", ["chown", "-R", "pi:pi", certsDir]).catch(() => { });
    await execFile("sudo", ["find", certsDir, "-maxdepth", "2", "-name", "*.key", "-exec", "chmod", "600", "{}", "+"]).catch(() => { });
    await execFile("sudo", ["find", certsDir, "-maxdepth", "2", "-name", ".keypass", "-exec", "chmod", "600", "{}", "+"]).catch(() => { });
    await execFile("sudo", ["find", certsDir, "-maxdepth", "2", "-name", "*.pem", "-exec", "chmod", "644", "{}", "+"]).catch(() => { });
  }

  async reconfigServer(target = "0.0.0.0", options = {}) {
    if (!this.featureOn) {
      log.error(`feature is disabled`);
      return false;
    }

    let result = false;
    try {
      this.watchContainer(5, true);
      result = await this._reconfigServer(target, options);
    } catch (err) {
      log.warn("Failed to reconfig freeradius,", target, options, err.message);
    } finally {
      await this.checkCertsPermission();
      this.watchContainer(60, false);
    }

    // the restart path returns undefined on success
    return result !== false && this.running;
  }

  // radius listens on 1812-1813
  async isListening() {
    return await exec("sudo netstat -tulpn | egrep -qw '1812'").then(() => true).catch((err) => false);
  }

  async getStatus(options = {}) {
    await this._statusServer(options);
    return { running: this.running, pid: this.pid };
  }

  // redact secret values in a JSON string, values may contain escaped quotes
  mask(jsonStr) {
    return jsonStr.replace(/"(secret|passwd|password|passhash|psk|private_key_pass)"\s*:\s*"(?:[^"\\]|\\.)*"/g, '"$1":"*** redacted ***"');
  }

  maskLog(jsonStr) {
    return this.mask(jsonStr).replace(/"(username|user_name)"\s*:\s*"(?:[^"\\]|\\.)*"/g, '"$1":"*** redacted ***"');
  }
}

module.exports = new FreeRadius();
