const log = require('../net2/logger.js')(__filename);
const platformLoader = require('../platform/PlatformLoader.js');
const platform = platformLoader.getPlatform();
const f = require('../net2/Firewalla.js');
const PcapPlugin = require('./PcapPlugin.js');
const _ = require('lodash');
const fs = require('fs');
const Promise = require('bluebird');
Promise.promisifyAll(fs);
const mkdirp = Promise.promisify(require('mkdirp'));
const YAML = require('../vendor_lib/yaml');
const suricataControl = require('../net2/SuricataControl.js');
const sysManager = require('../net2/SysManager.js');

// _restart() prepared the assets, but SuricataControl refused to start suricata
const RESTART_REFUSED = 'refused';

class PcapSuricataPlugin extends PcapPlugin {

  async initLogProcessing() {
    // not implemented yet
    const sd = require('../net2/SuricataDetect.js');
    await sd.initWatchers();
  }

  async restart() {
    // a restart queued or retried after the role was switched off
    if (!this.roleOn())
      return false;
    // before the binary update and the rule watchers too: the rule directories
    // may not exist until the deferred restart prepares the assets
    if (this.deferWhileApplying())
      return false;
    // it downloads from the cloud, so not again on every retry of a failed restart
    if (!this.failedRestarts)
      await suricataControl.tryUpdateSuricataBinary();
    // the role switched off or an apply started during the binary update: the
    // watchers wait for a restart that prepares the assets
    const result = await this._restart();
    if (result === false)
      return false;
    suricataControl.watchRulesDir((eventType, filename) => {
      if (!this.isEnabled())
        return;
      // ignore files that may be created by update_assets.sh temporarily, or created by other tools like vim
      if (!filename || !filename.endsWith(".rules"))
        return;
      log.info(`${filename} under rules directory is ${eventType}, schedule restarting suricata`);
      if (this.restartTask)
        clearTimeout(this.restartTask);
      this.restartTask = setTimeout(async () => {
        await this._restart().catch((err) => {
          log.error(`Failed to restart suricata`, err.message);
          this.retryFailedRestart();
        });
      }, 5000);
    });
    return result !== RESTART_REFUSED;
  }

  // resolves false when it did not get to prepare the assets (the role is off,
  // or the restart is deferred to after a flow-engine apply), so restart() does
  // not set up the rule watchers either; RESTART_REFUSED when the start was refused
  async _restart() {
    // the rule watchers call this directly, from a timer
    if (!this.roleOn())
      return false;
    if (this.deferWhileApplying())
      return false;
    const yaml = await this.generateSuricataYAML();
    await suricataControl.cleanupRuntimeConfig();
    await suricataControl.writeSuricataYAML(yaml);
    await suricataControl.prepareAssets();
    const listenInterfaces = await this.calculateListenInterfaces();
    await fs.writeFileAsync(`${f.getRuntimeInfoFolder()}/suricata/listen_interfaces.rc`, `LISTEN_INTERFACES="${Object.keys(listenInterfaces).join(" ")}"`, {encoding: "utf8"});
    const ruleFiles = await suricataControl.getRuleFiles();
    if (_.isEmpty(ruleFiles)) {
      log.info("No rule file is found, stopping suricata ...");
      await suricataControl.stop();
      await suricataControl.removeCronJobs();
      return;
    }
    // an apply that started while the assets above were prepared makes
    // SuricataControl refuse: retry after it (or now, if it is already over)
    const started = await suricataControl.restart();
    if (!(started === false && this.retryRefusedRestart()))
      await suricataControl.addCronJobs();
    log.info("Suricata restarted");
    return started === false ? RESTART_REFUSED : true;
  }

  async stop() {
    await suricataControl.stop();
    await suricataControl.removeCronJobs();
  }

  getLocalSubnets() {
    const subnets = ["224.0.0.0/4", "ff00::/8"];
    const monitoringIntfs = sysManager.getMonitoringInterfaces();
    for (const intf of monitoringIntfs) {
      if (_.isArray(intf.ip4_subnets))
        Array.prototype.push.apply(subnets, intf.ip4_subnets);
      if (_.isArray(intf.ip6_subnets))
        Array.prototype.push.apply(subnets, intf.ip6_subnets);
    }
    return subnets;
  }

  async generateSuricataYAML() {
    const commonConfig = await fs.readFileAsync(`${f.getFirewallaHome()}/etc/suricata/suricata.yaml`, {encoding: "utf8"}).then(content => YAML.parse(content)).catch((err) => {
      log.error("Failed to read common suricata yaml config", err.message);
      return null;
    });
    if (!commonConfig)
      return;
    const platformConfig = await fs.readFileAsync(platform.getSuricataYAMLPath(), {encoding: "utf8"}).then(content => YAML.parse(content)).catch((err) => {
      log.error("Failed to read platform-specific suricata yaml config", err.message);
      return null;
    });
    if (!platformConfig)
      return;
    await mkdirp(`${f.getUserConfigFolder()}/suricata/`).catch((err) => {});
    const userConfig = await fs.readFileAsync(`${f.getUserConfigFolder()}/suricata/suricata.yaml`, {encoding: "utf8"}).then(content => YAML.parse(content)).catch((err) => {return {}});
    const finalConfig = Object.assign({}, commonConfig, platformConfig, userConfig);
    if (finalConfig && finalConfig["vars"] && finalConfig["vars"]["address-groups"] && finalConfig["vars"]["address-groups"]["HOME_NET"]) {
      const localSubnets = this.getLocalSubnets();
      finalConfig["vars"]["address-groups"]["HOME_NET"] = localSubnets.join(",")
    }
    const listenInterfaces = await this.calculateListenInterfaces();
    const afpacketConfigs = [];
    const pfringConfigs = [];
    const intfs = Object.keys(listenInterfaces);
    for (let i in intfs) {
      const intf = intfs[i];
      afpacketConfigs.push({
        "interface": intf,
        "cluster-id": 99 - i,
        "cluster-type": "cluster_flow",
        "defrag": true,
        "use-mmap": true,
        "tpacket-v3": true,
        "ring-size": 128,
        "bpf-filter": "not port 5353"
      });
      pfringConfigs.push({
        "interface": intf,
        "threads": "auto",
        "cluster-id": 99 - i,
        "cluster-type": "cluster_flow",
        "bpf-filter": "not port 5353"
      });
    }
    if (finalConfig && finalConfig["af-packet"] && _.isArray(finalConfig["af-packet"]))
      Array.prototype.push.apply(finalConfig["af-packet"], afpacketConfigs);
    if (finalConfig && finalConfig["pfring"] && _.isArray(finalConfig["pfring"]))
      Array.prototype.push.apply(finalConfig["pfring"], pfringConfigs);
    const ruleFiles = await suricataControl.getRuleFiles();
    if (!finalConfig["rule-files"])
      finalConfig["rule-files"] = [];
    Array.prototype.push.apply(finalConfig["rule-files"], ruleFiles);
    return finalConfig;
  }

  async isSupported() {
    return await fs.accessAsync(`/usr/bin/suricata`, fs.constants.F_OK).then(() => true).catch((err) => false) || await platform.isSuricataFromAssetsSupported();
  }

  getFeatureName() {
    return "pcap_suricata";
  }
}

module.exports = PcapSuricataPlugin;