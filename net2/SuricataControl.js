/*    Copyright 2019-2021 Firewalla Inc.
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
const f = require('./Firewalla.js')

const { exec, execFile } = require('child-process-promise');
const fs = require('fs');
const fsp = require('fs').promises;
const _ = require('lodash');
const YAML = require('../vendor_lib/yaml');
const delay = require('../util/util.js').delay;
const BASIC_RULES_DIR = `${f.getRuntimeInfoFolder()}/suricata_basic_rules`;
const BASIC_RULES_ASSETS_DIR = `${f.getRuntimeInfoFolder()}/assets/suricata_basic_rules`;
const MSP_RULES_DIR = `${f.getRuntimeInfoFolder()}/suricata_msp_rules`;
const MSP_RULES_ASSETS_DIR = `${f.getRuntimeInfoFolder()}/assets/suricata_msp_rules`;
// the extra assets dir holds one list file per rule set, named <prefix><id><suffix>
const RULE_SET_ASSETS_PREFIX = "sc_rule_";
const RULE_SET_ASSETS_SUFFIX = ".lst";
const platform = require('../platform/PlatformLoader.js').getPlatform();
const FlowEngine = require('./FlowEngine.js');
const fc = require('./config.js');
const Constants = require('./Constants.js');

class SuricataControl {
  constructor() {
    this.restarting = false;
    this.rulesDirWatched = false;
  }

  watchRulesDir(callback) {
    if (this.rulesDirWatched)
      return;
    this.rulesDirWatched = true;
    fs.watch(BASIC_RULES_DIR, (eventType, filename) => {
      if (callback)
        callback(eventType, filename);
    });
    fs.watch(MSP_RULES_DIR, (eventType, filename) => {
      if (callback)
        callback(eventType, filename);
    })
  }

  async reloadSuricataRules() {
    await execFile("sudo", ["systemctl", "reload", "suricata"]).catch((err) => {});
  }

  async addCronJobs() {
    await execFile("sudo", ["cp", `${f.getFirewallaHome()}/etc/logrotate.d/suricata.logrotate`, "/etc/logrotate.d/suricata"]).catch((err) => {
      log.error(`Failed to copy suricata logrotate config file to /etc/logrotate.d`, err.message);
    });
    log.info("Adding suricata related cron jobs");
    await fsp.unlink(`${f.getUserConfigFolder()}/suricata_crontab`).catch((err) => {});
    // zssids runs the IDS under this unit only when it does not already run it
    // inside the brofish process; with one process for both roles that unit is
    // held off and crontab.zssids's watchdog covers the IDS too
    const idsOnlyZssids = FlowEngine.appliedSuricataEngine() === 'zssids'
      && !(FlowEngine.appliedZeekEngine() === 'zssids' && fc.isFeatureOn(Constants.FEATURE_PCAP_ZEEK));
    const crontab = idsOnlyZssids ? 'crontab.zssids-ids' : 'crontab';
    await fsp.symlink(`${f.getFirewallaHome()}/etc/suricata/${crontab}`, `${f.getUserConfigFolder()}/suricata_crontab`).catch((err) => {});
    await execFile(`${f.getFirewallaHome()}/scripts/update_crontab.sh`, []).catch((err) => {
      log.error(`Failed to invoke update_crontab.sh`, err.message);
    })
  }

  async removeCronJobs() {
    await execFile("sudo", ["rm", "-f", "/etc/logrotate.d/suricata"]).catch((err) => {
      log.error(`Failed to remove suricata logrotate config file from /etc/logrotate.d`, err.message);
    });
    log.info("Removing suricata related cron jobs");
    await fsp.unlink(`${f.getUserConfigFolder()}/suricata_crontab`).catch((err) => {});
    await execFile(`${f.getFirewallaHome()}/scripts/update_crontab.sh`, []).catch((err) => {
      log.error(`Failed to invoke update_crontab.sh in removeCronJobs`, err.message);
    });
  }

  async cleanupRuntimeConfig() {
    await execFile("mkdir", ["-p", `${f.getRuntimeInfoFolder()}/suricata`]).then(() => exec(`rm -rf ${f.getRuntimeInfoFolder()}/suricata/*`)).catch((err) => {
      log.error(`Failed to cleanup suricata runtime config directory`, err.message);
    });
  }

  async writeSuricataYAML(config) {
    await fsp.writeFile(`${f.getRuntimeInfoFolder()}/suricata/suricata.yaml`, "%YAML 1.1\n---\n" + YAML.stringify(config), {encoding: "utf8"}).catch((err) => {
      log.error(`Failed to write suricata.yaml to ${f.getRuntimeInfoFolder()}/suricata/suricata.yaml`, err.message);
    });
  }

  async tryUpdateSuricataBinary() {
    try {
      if (FlowEngine.appliedSuricataEngine() === 'zssids') {
        log.info("Suricata rules are evaluated by zssids, not updating the suricata binary");
        return;
      }
      // Check if the current platform supports suricata from assets
      
      const isSupported = await platform.isSuricataFromAssetsSupported();
      if (!isSupported) {
        log.info("Suricata from assets not supported on this platform");
        return;
      }

      // Create suricata binary lst file for assets
      const suricataBinaryTarPath = `${f.getRuntimeInfoFolder()}/assets/suricata.tar.gz`;
      // suricata-run unpacks and validates the tarball when it launches suricata, so the
      // hook only restarts a running instance onto the new binary; an inactive one picks
      // it up whenever the feature next starts it
      const assetsConf = `${suricataBinaryTarPath} ${platform.getSuricataAssetPath()} 644 ":" "if systemctl is-active suricata; then sudo systemctl restart suricata; fi"`;
      const assetsConfPath = `${f.getExtraAssetsDir()}/assets_suricata.lst`;
      
      await fsp.writeFile(assetsConfPath, assetsConf, {encoding: "utf8"});
      log.info(`Created suricata binary assets config at ${assetsConfPath}`);
      
      // Update assets using the update_assets.sh script
      await exec(`ASSETSD_PATH=${f.getExtraAssetsDir()} ${f.getFirewallaHome()}/scripts/update_assets.sh`);
      log.info("Updated suricata binary assets");
    } catch(err) {
      log.error("Failed to update suricata binary", err);
    }
  }

  async prepareAssets() {
    await fsp.mkdir(BASIC_RULES_DIR, {recursive: true}).catch((err) => {});
    await fsp.mkdir(MSP_RULES_DIR, {recursive: true}).catch((err) => {});
    await fsp.mkdir(BASIC_RULES_ASSETS_DIR, {recursive: true}).catch((err) => {});
    await fsp.mkdir(MSP_RULES_ASSETS_DIR, {recursive: true}).catch((err) => {});
    await fsp.mkdir(`${f.getRuntimeInfoFolder()}/suricata`, {recursive: true}).catch((err) => {});
    // copy other .config files to runtime folder
    await exec(`cp -r ${f.getFirewallaHome()}/etc/suricata/*.config ${f.getRuntimeInfoFolder()}/suricata`).catch((err) => {
      log.error(`Failed to copy .config files`, err.message);
    });
  }

  async addRulesFromAssets(id) {
    const ruleFilePath = `${BASIC_RULES_DIR}/${id}.rules`;
    const ruleFilePathAssets = `${BASIC_RULES_ASSETS_DIR}/${id}.rules`;
    const assetsConf = `${ruleFilePathAssets} /all/suricata_rules/${id}.rules 644 ":" "cp ${ruleFilePathAssets} ${ruleFilePath}"`;
    const assetsConfPath = `${f.getExtraAssetsDir()}/${RULE_SET_ASSETS_PREFIX}${id}${RULE_SET_ASSETS_SUFFIX}`;
    await fsp.writeFile(assetsConfPath, assetsConf, {encoding: "utf8"}).catch((err) => {
      log.error(`Failed to write ${assetsConfPath}`, err.message);
    });
    await exec(`ASSETSD_PATH=${f.getExtraAssetsDir()} ${f.getFirewallaHome()}/scripts/update_assets.sh`).catch((err) => {
      log.error(`Failed to invoke update_assets.sh`, err.message);
    });
    await fsp.copyFile(ruleFilePathAssets, ruleFilePath).catch((err) => {
      log.error(`Failed to copy ${ruleFilePathAssets} to ${ruleFilePath}`, err.message);
    });
  }

  // ids of the sc_rule_<id>.lst files currently in the extra assets dir. update_assets.sh evals
  // every line of every file there, on each asset update and on the daily assets_extra cron
  async getRuleSetIdsFromAssets() {
    const filenames = await fsp.readdir(f.getExtraAssetsDir()).catch((err) => []);
    return filenames.filter(filename => filename.startsWith(RULE_SET_ASSETS_PREFIX) && filename.endsWith(RULE_SET_ASSETS_SUFFIX))
      .map(filename => filename.substring(RULE_SET_ASSETS_PREFIX.length, filename.length - RULE_SET_ASSETS_SUFFIX.length));
  }

  async deleteRulesFromAssets(id) {
    const assetsConfPath = `${f.getExtraAssetsDir()}/${RULE_SET_ASSETS_PREFIX}${id}${RULE_SET_ASSETS_SUFFIX}`;
    await fsp.unlink(assetsConfPath).catch((err) => {});
    const ruleFilePath = `${BASIC_RULES_DIR}/${id}.rules`;
    await fsp.unlink(ruleFilePath).catch((err) => {});
    const ruleFilePathAssets = `${BASIC_RULES_ASSETS_DIR}/${id}.rules`;
    await fsp.unlink(ruleFilePathAssets).catch((err) => {});
  }

  async getRuleFiles(source) {
    const ruleFiles = [];
    if (!source || source === "basic") {
      const basicRuleFiles = await fsp.readdir(BASIC_RULES_DIR).catch((err) => []);
      ruleFiles.push(...basicRuleFiles.map(filename => `${BASIC_RULES_DIR}/${filename}`));
    }
    if (!source || source === "msp") {
      const mspRuleFiles = await fsp.readdir(MSP_RULES_DIR).catch((err) => []);
      ruleFiles.push(...mspRuleFiles.map(filename => `${MSP_RULES_DIR}/${filename}`));
    }
    return ruleFiles;
  }

  async restart() {
    if (FlowEngine.applyHeld()) {
      log.warn('Flow engine configuration is not applied, not starting suricata');
      // false: refused because of the hold, so the caller can try again once
      // an apply in progress is over (the retry below returns this too)
      return false;
    }
    if (this.restarting) {
      // restart should be invoked at least once later if it is currently being invoked in case config is changed in the progress of current invocation
      if (!this.pendingRestart) {
        this.pendingRestart = true;
        while (this.restarting) {
          await delay(5000);
        }
        this.pendingRestart = false;
      } else {
        return;
      }
    }

    try {
      this.restarting = true
      log.info('Restarting suricate ...')
      await execFile("sudo", ["systemctl", "restart", "suricata"])
      this.restarting = false
      log.info('Restart suricata complete')
    } catch (err) {
      log.error('Failed to restart suricata, will try again', err.message)
      this.restarting = false;
      await delay(5000)
      return this.restart()
    }
  }

  async stop() {
    await execFile("sudo", ["systemctl", "stop", "suricata"]).catch((err) => {
      log.error(`Failed to stop suricata`, err.message);
    });
  }

  async saveRules(rules, filename, source = 'msp') {
    const rulesDir = source === 'basic' ? BASIC_RULES_DIR : MSP_RULES_DIR;
    const path = `${rulesDir}/${filename}`;
    await fsp.writeFile(path, rules.join("\n"));
  }

  async deleteRules(filename, source = 'msp') {
    const rulesDir = source === 'basic' ? BASIC_RULES_DIR : MSP_RULES_DIR;
    const path = `${rulesDir}/${filename}`;
    await fsp.unlink(path).catch((err) => {})
  }

  async cleanupRules(source = 'msp') {
    const ruleFiles = await this.getRuleFiles(source);
    for (const ruleFile of ruleFiles) {
      await fsp.unlink(ruleFile);
    }
  }
}

module.exports = new SuricataControl();
