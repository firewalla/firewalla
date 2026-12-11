/*    Copyright 2026 Firewalla Inc.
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

const _ = require('lodash');
const net = require('net');

const log = require('../net2/logger.js')(__filename);
const Sensor = require('./Sensor.js').Sensor;
const rclient = require('../util/redis_manager.js').getRedisClient();
const sclient = require('../util/redis_manager.js').getSubscriptionClient();
const country = require('../extension/country/country.js');
const AsyncLock = require('../vendor_lib/async-lock');
const lock = new AsyncLock();
const Alarm = require('../alarm/Alarm.js');
const AM2 = require('../alarm/AlarmManager2.js');
const am2 = new AM2();
const HostManager = require('../net2/HostManager.js');
const hostManager = new HostManager();
const aiAdvisor = require('../alarm/AiAdvisor.js');
const aiRuleManager = require('../alarm/AiRuleManager.js');
const aiActionManager = require('../alarm/AiActionManager.js');
const sysManager = require('../net2/SysManager.js');
const FireRouter = require('../net2/FireRouter.js');
const platform = require('../platform/PlatformLoader.js').getPlatform();

// publish a MAC to review that device now, or anything else to run a round now
const RUN_CHANNEL = 'device_review:run';
const LAST_REVIEW_KEY_PREFIX = 'device_review:last:';
// issues raised for a device, one field per destination, kept as history for later reviews
const REPORTED_KEY_PREFIX = 'device_review:reported:';
const RECENT_FINDINGS_KEY_PREFIX = 'aca:findings:';
// the summary names the router's own public address or DDNS name only by this, so neither leaves the box
const OWN_ROUTER = 'own-router';
// a finding's own fields the review does not need: the device's local address and MAC, and the connection id
const FINDING_FIELDS_NOT_SENT = ['src', 'src_l2_addr', 'uid'];
const ALARM_TYPE = 'ai_review';
// ends every action alarm
const UNDO_SENTENCE = 'Delete the rule in the app to undo it.';
const LOCK_ROUND = 'device_review_round';
const SAMPLE_IP_COUNT = 10;
const HELD_BACK_MAX = 20;

const COMMON_PORTS = [53, 80, 123, 443, 853, 993, 5223, 5228];
const IOT_TYPES = ['camera', 'tv', 'printer', 'smart speaker', 'appliance', 'iot_default'];
const MAC_PATTERN = /^([0-9A-F]{2}:){5}[0-9A-F]{2}$/;

const DEFAULTS = {
  interval: 3600,
  minDevicesPerRound: 3,
  // caps the LLM calls of one round on a network with many devices
  maxDevicesPerRound: 20,
  windowHours: 6,
  topCount: 20,
  reviewCooldown: 86400,
  // a device reviewed lately is reviewed again this soon at the earliest, once it has new signals
  minReviewGap: 3600,
  // finding kinds that count as a new signal; alarms of any security kind count too
  recheckFindingTypes: ['exec_download', 'c2_destination', 'dns_dga', 'dns_tunnel'],
  // finding kinds that rarely happen and matter when they do: all of them go into the summary, up to keyFindingsMax
  keyFindingTypes: ['exec_download', 'c2_destination', 'dns_dga', 'dns_tunnel', 'brute_force', 'fan_out', 'arp_spoof', 'rogue_dhcp', 'rogue_dns'],
  keyFindingsMax: 20,
  // every other kind, like tls_fingerprint or beacon, only shows its newest few and a count
  otherFindingsPerType: 3,
  reportedTtl: 604800,
};

// Every hour, picks a few devices, sums up what each did lately and asks an LLM whether anything looks wrong
class DeviceReviewPlugin extends Sensor {
  getSettings() {
    return Object.assign({}, DEFAULTS, this.config);
  }

  async run() {
    const settings = this.getSettings();
    setInterval(() => {
      this.runRound().catch((err) => {
        log.error('Device review round failed', err);
      });
    }, settings.interval * 1000);

    // for easy test
    sclient.on('message', (channel, message) => {
      if (channel !== RUN_CHANNEL) {
        return;
      }
      const mac = (message || '').toUpperCase();
      let job = null;
      if (MAC_PATTERN.test(mac)) {
        job = this.reviewDevice(mac);
      } else {
        job = this.runRound();
      }
      job.catch((err) => {
        log.error('Device review on request failed', err);
      });
    });
    sclient.subscribe(RUN_CHANNEL);
  }

  async runRound() {
    // a round can take minutes; one asked for meanwhile is skipped, not queued, so rounds never pile up
    if (lock.isBusy(LOCK_ROUND)) {
      log.info('Skip a device review round, the last one is still running');
      return;
    }
    await lock.acquire(LOCK_ROUND, async () => {
      const macs = await this.pickDevices();
      log.info(`Device review round on ${macs.length} devices: ${macs.join(', ')}`);
      for (const mac of macs) {
        await this.reviewDevice(mac).catch((err) => {
          log.warn(`Failed to review ${mac}`, err.message);
        });
      }
    });
  }

  // devices not reviewed lately, and devices reviewed lately that show new signals since; new signals first, then recent findings, then IoT
  async pickDevices() {
    const settings = this.getSettings();
    const now = Date.now() / 1000;
    // getActiveHosts covers 7 days, but a review only reads the last windowHours, so a device quiet since then would only take a slot
    const windowStart = now - settings.windowHours * 3600;
    const activeHosts = [];
    for (const host of hostManager.getActiveHosts()) {
      if (Number(host.o.lastActiveTimestamp) < windowStart) {
        continue;
      }
      // the box itself is in the host table too, but a review reads the traffic the box forwards for a device, never the box's own
      if (sysManager.isMyMac(host.o.mac)) {
        continue;
      }
      activeHosts.push(host);
    }
    const newestAlarmTimes = await this.getNewestSecurityAlarmTimes(settings.reviewCooldown);
    const candidates = [];
    let recheckCount = 0;
    for (const host of activeHosts) {
      const mac = host.o.mac;
      let score = 0;
      const lastReview = await rclient.getAsync(`${LAST_REVIEW_KEY_PREFIX}${mac}`);
      if (lastReview) {
        const lastReviewTime = Number(lastReview);
        if (now - lastReviewTime < settings.minReviewGap) {
          continue;
        }
        const newestAlarmTime = newestAlarmTimes.get(mac) || 0;
        const newestFindingTime = await this.getNewestFindingTime(mac, settings.recheckFindingTypes);
        if (newestAlarmTime <= lastReviewTime && newestFindingTime <= lastReviewTime) {
          continue;
        }
        // something new happened on a device already reviewed, it goes before the ones waiting for their daily turn
        score += 4;
        recheckCount++;
      }
      const findingCount = await rclient.llenAsync(`${RECENT_FINDINGS_KEY_PREFIX}${mac}`);
      if (findingCount > 0) {
        score += 2;
      }
      if (IOT_TYPES.includes(aiAdvisor.getDeviceType(host))) {
        score += 1;
      }
      candidates.push({ mac: mac, score: score });
    }
    candidates.sort((a, b) => b.score - a.score);

    // enough devices per round to review every active device once within the review cooldown
    const roundsPerCooldown = settings.reviewCooldown / settings.interval;
    let perRound = Math.ceil(activeHosts.length / roundsPerCooldown);
    perRound = Math.max(perRound, settings.minDevicesPerRound);
    perRound = Math.min(perRound, settings.maxDevicesPerRound);
    log.info(`${activeHosts.length} active devices, ${candidates.length} to review (${recheckCount} with new signals), ${perRound} per round`);
    return candidates.slice(0, perRound).map((candidate) => candidate.mac);
  }

  // the time of each device's newest security alarm, leaving out the alarms reviews raise themselves
  async getNewestSecurityAlarmTimes(seconds) {
    const alarms = await am2.loadRecentAlarmsAsync(seconds);
    const newestTimes = new Map();
    for (const alarm of alarms) {
      if (!alarm || !alarm.isSecurityAlarm()) {
        continue;
      }
      if (alarm['p.aca.type'] === ALARM_TYPE) {
        continue;
      }
      const mac = alarm['p.device.mac'];
      const time = Number(alarm.timestamp);
      if (!mac || !time) {
        continue;
      }
      if (time > (newestTimes.get(mac) || 0)) {
        newestTimes.set(mac, time);
      }
    }
    return newestTimes;
  }

  // the time of the device's newest finding of one of the given kinds, 0 when there is none
  async getNewestFindingTime(mac, types) {
    // newest first, as AcaLogPlugin pushes them
    const rawFindings = await rclient.lrangeAsync(`${RECENT_FINDINGS_KEY_PREFIX}${mac}`, 0, -1);
    for (const raw of rawFindings) {
      let finding = null;
      try {
        finding = JSON.parse(raw);
      } catch (err) {
        continue;
      }
      if (types.includes(finding.type)) {
        return Number(finding.ts) || 0;
      }
    }
    return 0;
  }

  async reviewDevice(mac) {
    // without it the device would be marked reviewed without being asked about
    if (!aiAdvisor.isReady()) {
      log.verbose(`Skip review of ${mac}, the LLM advisor is off or the box has no cloud token`);
      return;
    }
    const settings = this.getSettings();
    const host = await hostManager.getIdentityOrHost(mac);
    if (!host) {
      log.info(`Skip review of ${mac}, unknown device`);
      return;
    }

    const summary = await this.buildSummary(host);
    // set before asking, so a slow or failed answer does not make the next round pick it again
    await rclient.setAsync(`${LAST_REVIEW_KEY_PREFIX}${mac}`, String(Date.now() / 1000), 'EX', settings.reviewCooldown);
    if (summary.traffic.totals.conns === 0) {
      log.info(`Skip review of ${mac}, no connections in the last ${settings.windowHours} hours`);
      return;
    }
    // nothing tagged and no detector finding: almost always a normal device, not worth an LLM call
    if (summary.traffic.flaggedCount === 0 && summary.signals.aca.length === 0) {
      log.info(`Skip review of ${mac}, nothing flagged among ${summary.traffic.totals.destinations} destinations`);
      return;
    }

    // the advisor asks the LLM and writes its rules; the issues are this plugin's to raise
    const answer = await aiAdvisor.adviseOnReview(summary);
    if (!answer || answer.verdict !== 'suspicious') {
      return;
    }
    // each issue gets its own alarm in the LLM's words; the alarm dedup drops the same issue again within the hour
    const reportedKey = `${REPORTED_KEY_PREFIX}${mac}`;
    for (const issue of answer.issues) {
      // the router itself is never an issue, whatever the LLM thought
      if (issue.dest === OWN_ROUTER) {
        continue;
      }
      const dedup = `device_review:${mac}:${issue.dest}`;
      const sent = await this.sendAlarm(host, issue.dest, issue.what, issue.severity, dedup);
      if (!sent) {
        continue;
      }
      const record = { what: issue.what, severity: issue.severity, ts: Date.now() / 1000 };
      await rclient.hsetAsync(reportedKey, issue.dest, JSON.stringify(record));
      await rclient.expireAsync(reportedKey, settings.reportedTtl);
    }

    // each action Firewalla took gets its own alarm, so the user knows what changed and how to undo it
    const takenActions = answer.takenActions || [];
    for (const action of takenActions) {
      const message = `${this.describeAction(action)} ${UNDO_SENTENCE}`;
      await this.sendAlarm(host, action.dest, message, 'high', `device_review:action:${action.id}`);
    }
  }

  // one sentence for the user on what Firewalla did
  describeAction(action) {
    if (action.action === 'block_destination' && action.scope === 'network') {
      return `Firewalla blocked every device from reaching ${action.dest} for ${action.hours} hours.`;
    }
    if (action.action === 'block_destination') {
      return `Firewalla blocked this device from reaching ${action.dest} for ${action.hours} hours.`;
    }
    return `Firewalla paused this device's internet access for ${action.hours} hours.`;
  }

  // every destination the findings and alarms name, with its IP when one is given
  collectNamedDestinations(findings, alarms) {
    const mentions = [];
    for (const finding of findings) {
      mentions.push({ dest: finding.domain || finding.dst, ip: finding.dst });
    }
    for (const alarm of alarms) {
      mentions.push({ dest: alarm['p.dest.name'] || alarm['p.dest.ip'], ip: alarm['p.dest.ip'] });
    }

    const ipByDest = new Map();
    for (const mention of mentions) {
      if (!mention.dest) {
        continue;
      }
      // one destination may be named several times; keep the first IP any of them gives
      if (!ipByDest.get(mention.dest)) {
        ipByDest.set(mention.dest, mention.ip || null);
      }
    }

    const named = [];
    for (const [dest, ip] of ipByDest) {
      named.push({ dest: dest, ip: ip });
    }
    return named;
  }

  // the findings in the window worth showing: every key finding, and only the newest few of each noisy kind, with how many of each kind there were
  async pickFindings(mac, since, settings) {
    // newest first, as AcaLogPlugin pushes them
    const rawFindings = await rclient.lrangeAsync(`${RECENT_FINDINGS_KEY_PREFIX}${mac}`, 0, -1);
    const findings = [];
    const counts = {};
    let keyCount = 0;
    for (const raw of rawFindings) {
      let finding = null;
      try {
        finding = JSON.parse(raw);
      } catch (err) {
        continue;
      }
      // the list keeps a day of findings, the summary only covers its window
      if (Number(finding.ts) < since) {
        continue;
      }
      const seenOfType = counts[finding.type] || 0;
      counts[finding.type] = seenOfType + 1;

      const summaryFinding = _.omit(finding, FINDING_FIELDS_NOT_SENT);
      if (settings.keyFindingTypes.includes(finding.type)) {
        if (keyCount < settings.keyFindingsMax) {
          findings.push(summaryFinding);
          keyCount++;
        }
      } else if (seenOfType < settings.otherFindingsPerType) {
        findings.push(summaryFinding);
      }
    }
    return { findings: findings, counts: counts };
  }

  // the router's public addresses and DDNS name, lower case; they identify the home, so the summary only marks destinations that are one of them
  getOwnAddresses() {
    const addresses = [];
    const publicIpsByWan = sysManager.getPublicIPs() || {};
    for (const ip of Object.values(publicIpsByWan)) {
      if (ip) {
        addresses.push(String(ip).toLowerCase());
      }
    }
    if (sysManager.publicIp) {
      addresses.push(String(sysManager.publicIp).toLowerCase());
    }
    const ddns = sysManager.myDDNS();
    if (ddns) {
      addresses.push(String(ddns).toLowerCase());
    }
    return addresses;
  }

  // what the router itself runs and which networks are local, so traffic from a device to its own router is not taken for an outside server
  async getBoxInfo() {
    const vpnServers = [];
    try {
      const openvpn = JSON.parse(await rclient.hgetAsync('policy:system', 'vpn') || 'null');
      if (openvpn && openvpn.state === true && openvpn.localPort) {
        vpnServers.push({ type: 'openvpn', protocol: openvpn.protocol || 'udp', port: Number(openvpn.externalPort || openvpn.localPort) });
      }
    } catch (err) {
      log.warn('Failed to read the OpenVPN server settings', err.message);
    }
    if (platform.isFireRouterManaged()) {
      const networkConfig = await FireRouter.getConfig();
      for (const type of ['wireguard', 'amneziawg']) {
        const interfaces = _.get(networkConfig, ['interface', type], {});
        for (const intf of Object.values(interfaces)) {
          // the AP controller's tunnels are the box's own plumbing, not a server for devices
          if (!intf.enabled || !intf.listenPort || intf.assetsController || intf.fwapc) {
            continue;
          }
          vpnServers.push({ type: type, protocol: 'udp', port: Number(intf.listenPort) });
        }
      }
    }

    // the subnets say what is local; the names are the user's own and stay on the box
    const localNetworks = [];
    for (const intf of sysManager.getMonitoringInterfaces()) {
      for (const subnet of intf.ip4_subnets || []) {
        localNetworks.push({ subnet: subnet });
      }
    }

    return {
      vpnServers: vpnServers,
      localNetworks: localNetworks,
    };
  }

  // what Firewalla did about the device before, and whether each block still holds
  async getPastActions(mac) {
    const records = await aiActionManager.getActions();
    const actions = [];
    for (const record of records) {
      if (record.device !== mac) {
        continue;
      }
      // the policy is gone once it lifted itself at its time or a user deleted it in the app
      const policyExists = await rclient.existsAsync(`policy:${record.pid}`);
      let state = 'lifted';
      if (policyExists === 1) {
        state = 'active';
      }
      actions.push({
        action: record.action,
        dest: record.dest || null,
        scope: record.scope,
        hours: record.hours,
        reason: record.reason,
        takenAt: new Date(record.createdAt * 1000).toISOString(),
        until: new Date(record.expiresAt * 1000).toISOString(),
        state: state,
      });
    }
    return actions;
  }

  // what earlier reviews raised for the device, given to the next review as history
  async getReportedIssues(mac) {
    const rawIssues = await rclient.hgetallAsync(`${REPORTED_KEY_PREFIX}${mac}`);
    const issues = [];
    if (!rawIssues) {
      return issues;
    }
    for (const dest of Object.keys(rawIssues)) {
      try {
        const record = JSON.parse(rawIssues[dest]);
        issues.push({
          dest: dest,
          what: record.what,
          severity: record.severity,
          raisedAt: new Date(record.ts * 1000).toISOString(),
        });
      } catch (err) {
        // a broken record only drops out of the summary
      }
    }
    return issues;
  }

  async buildSummary(host) {
    const settings = this.getSettings();
    const mac = host.o.mac;
    const now = Date.now() / 1000;
    const since = now - settings.windowHours * 3600;

    // flow:conn:in holds the connections the device opened
    const rawFlows = await rclient.zrangebyscoreAsync(`flow:conn:in:${mac}`, since, '+inf');
    const groups = new Map();
    let totalConns = 0;
    let totalUp = 0;
    let totalDown = 0;
    for (const raw of rawFlows) {
      let flow = null;
      try {
        flow = JSON.parse(raw);
      } catch (err) {
        continue;
      }
      const domains = Object.keys(flow.af || {});
      let dest = flow.dh;
      if (domains.length > 0) {
        dest = domains[0];
      }
      if (!dest) {
        continue;
      }

      let group = groups.get(dest);
      if (!group) {
        group = { dest: dest, hasDomain: domains.length > 0, ips: new Set(), ports: new Set(), conns: 0, up: 0, down: 0, times: [] };
        groups.set(dest, group);
      }
      const conns = flow.ct || 1;
      group.ips.add(flow.dh);
      group.ports.add(flow.dp);
      group.conns += conns;
      group.up += flow.ob || 0;
      group.down += flow.rb || 0;
      group.times.push(flow.ts);

      totalConns += conns;
      totalUp += flow.ob || 0;
      totalDown += flow.rb || 0;
    }

    const dap = await this.getDapInfo(mac);
    const rows = [];
    for (const group of groups.values()) {
      rows.push(this.describeGroup(group, dap));
    }

    const flagged = [];
    const unflagged = [];
    for (const row of rows) {
      if (row.tags.length > 0) {
        flagged.push(row);
      } else {
        unflagged.push(row);
      }
    }
    unflagged.sort((a, b) => (b.up + b.down) - (a.up + a.down));
    const top = unflagged.slice(0, settings.topCount);
    const rest = unflagged.slice(settings.topCount);

    const findingPick = await this.pickFindings(mac, since, settings);
    const recentAlarms = await this.getRecentAlarms(mac, host.getReadableName(), settings.windowHours * 3600);
    const heldBack = await this.getHeldBack(mac, since);
    this.numberSignals(findingPick.findings, recentAlarms, heldBack);

    let firstSeen = null;
    if (host.o.firstFoundTimestamp) {
      firstSeen = new Date(Number(host.o.firstFoundTimestamp) * 1000).toISOString();
    }

    // the busiest untagged destinations follow the tagged ones, each saying why it is listed
    const destinations = [];
    for (const row of flagged) {
      row.why = 'flagged';
      destinations.push(row);
    }
    for (const row of top) {
      row.why = 'busiest';
      destinations.push(row);
    }
    // a destination a finding or an alarm names is listed too, so the review can raise an issue about it
    const listedDests = new Set();
    for (const row of destinations) {
      listedDests.add(row.dest);
    }
    for (const named of this.collectNamedDestinations(findingPick.findings, recentAlarms)) {
      if (listedDests.has(named.dest) || listedDests.has(named.ip)) {
        continue;
      }
      // the device may have had a little traffic there, too little to make the list above
      let row = null;
      for (const restRow of rest) {
        if (restRow.dest === named.dest || restRow.dest === named.ip || restRow.sampleIps.includes(named.ip)) {
          row = restRow;
          break;
        }
      }
      // no traffic at all, like a lookup or a check-in that never got an answer
      if (!row) {
        row = { dest: named.dest };
      }
      row.why = 'signal';
      listedDests.add(row.dest);
      destinations.push(row);
    }

    // the router's own public address or DDNS name goes out only as a placeholder with a tag
    const ownAddresses = this.getOwnAddresses();
    for (const row of destinations) {
      let own = ownAddresses.includes(String(row.dest).toLowerCase());
      for (const ip of row.sampleIps || []) {
        if (ownAddresses.includes(String(ip).toLowerCase())) {
          own = true;
        }
      }
      if (own) {
        row.dest = OWN_ROUTER;
        delete row.sampleIps;
        row.tags = (row.tags || []).concat(['ownRouter']);
      }
    }

    let dapSummary = null;
    if (dap) {
      dapSummary = { state: dap.state, usualDestinationCount: dap.usual.length };
    }

    return {
      box: await this.getBoxInfo(),
      device: {
        mac: mac,
        type: aiAdvisor.getDeviceType(host),
        vendor: host.o.macVendor || null,
        firstSeen: firstSeen,
        dap: dapSummary,
      },
      traffic: {
        window: `last ${settings.windowHours} hours`,
        totals: { conns: totalConns, destinations: groups.size, up: totalUp, down: totalDown },
        flaggedCount: flagged.length,
        destinations: destinations,
      },
      signals: {
        aca: findingPick.findings,
        acaCounts: findingPick.counts,
        alarms: recentAlarms,
        heldBack: heldBack,
      },
      history: {
        issues: await this.getReportedIssues(mac),
        actions: await this.getPastActions(mac),
      },
      existingRules: await this.getExistingRules(mac, destinations),
    };
  }

  // what the LLM kept from the owner for this device in the window, one line per pattern, so the review can overrule it
  async getHeldBack(mac, since) {
    const entries = await aiAdvisor.getSuppressed(mac, since);
    const rows = [];
    const seenPatterns = new Set();
    for (const entry of entries) {
      if (seenPatterns.has(entry.pattern)) {
        continue;
      }
      seenPatterns.add(entry.pattern);
      rows.push({ pattern: entry.pattern, reason: entry.reason, ts: new Date(entry.ts * 1000).toISOString() });
      if (rows.length >= HELD_BACK_MAX) {
        break;
      }
    }
    return rows;
  }

  // gives every signal an id the LLM answers by; the box alone turns an id back into a pattern
  numberSignals(findings, alarms, heldBack) {
    let count = 0;
    for (const finding of findings) {
      count++;
      finding.id = `s${count}`;
    }
    for (const alarm of alarms) {
      // an ACA alarm is one of the findings above, which already has an id
      if (alarm.type === 'ALARM_ACA') {
        continue;
      }
      count++;
      alarm.id = `s${count}`;
    }
    for (const row of heldBack) {
      count++;
      row.id = `s${count}`;
    }
  }

  // LLM rules the box already has about this device's destinations, so they are not written again
  async getExistingRules(mac, rows) {
    const destinations = [];
    for (const row of rows) {
      destinations.push(row.dest);
      // a signal line with no traffic has no addresses
      for (const ip of row.sampleIps || []) {
        destinations.push(ip);
      }
    }

    const existing = [];
    const records = await aiRuleManager.getRules();
    for (const record of records) {
      // rules of the retired aca_judge layer and ignore_macs name one device, which the LLM no longer does
      if (!['ids', 'aca_detect'].includes(record.layer) || record.rule.field === 'ignore_macs') {
        continue;
      }
      // written while looking at this device
      let related = record.device === mac;

      // a signature is about the device when it names one of the addresses the device reached
      if (!related && record.layer === 'ids') {
        const signature = String(record.rule.signature || '');
        for (const destination of destinations) {
          if (signature.includes(destination)) {
            related = true;
            break;
          }
        }
      }

      // an ignore list holds suffixes, so "github.com" is about "api.github.com"
      if (!related && record.layer === 'aca_detect') {
        const value = String(record.rule.value).toLowerCase().replace(/^\*\./, '');
        for (const destination of destinations) {
          const name = String(destination).toLowerCase();
          if (name === value || name.endsWith(`.${value}`)) {
            related = true;
            break;
          }
        }
      }

      if (related) {
        existing.push(_.omit(record.rule, ['reason']));
      }
    }
    return existing;
  }

  // the device's alarms in the window, with the fields an alarm rule can match on
  async getRecentAlarms(mac, deviceName, seconds) {
    const alarms = await am2.loadRecentAlarmsAsync(seconds);
    const recent = [];
    for (const alarm of alarms) {
      if (!alarm || alarm['p.device.mac'] !== mac) {
        continue;
      }
      // what the detector said: the IDS signature, the Zeek notice or the ACA message; a field the alarm lacks drops out
      const row = {
        type: alarm.type,
        'p.aca.type': alarm['p.aca.type'],
        'p.dest.name': alarm['p.dest.name'],
        'p.dest.ip': alarm['p.dest.ip'],
        'p.dest.port': alarm['p.dest.port'],
        message: alarm['p.aca.message'],
        'p.suricata.signatureId': alarm['p.suricata.signatureId'],
        'p.suricata.extra.cause': alarm['p.suricata.extra.cause'],
        'p.suricata.category': alarm['p.suricata.category'],
        'p.suricata.metadata.signature_severity': alarm['p.suricata.metadata.signature_severity'],
        'p.suricata.metadata.confidence': alarm['p.suricata.metadata.confidence'],
        'p.noticeType': alarm['p.noticeType'],
        ts: new Date(Number(alarm.timestamp) * 1000).toISOString(),
      };
      // the ACA message already says it; for the others p.message is the detector's own sentence, which names the device
      if (alarm.type !== 'ALARM_ACA' && typeof alarm['p.message'] === 'string') {
        let message = alarm['p.message'];
        if (deviceName) {
          message = message.split(deviceName).join('The device');
        }
        row['p.message'] = message;
      }
      recent.push(_.omitBy(row, _.isNil));
      if (recent.length >= 20) {
        break;
      }
    }
    return recent;
  }

  // one line per destination, with tags computed here so the LLM does not have to work them out
  describeGroup(group, dap) {
    const tags = [];
    const ports = Array.from(group.ports).filter((port) => port !== undefined).sort((a, b) => a - b);

    if (!group.hasDomain) {
      tags.push('bareIp');
    }
    for (const port of ports) {
      if (!COMMON_PORTS.includes(port)) {
        tags.push('oddPort');
        break;
      }
    }
    const interval = this.findRegularInterval(group.times);
    if (interval) {
      tags.push(`regular:${interval}s`);
    }
    if (dap && !this.isUsual(group, dap.usual)) {
      tags.push('newVsUsual');
    }
    if (group.up > 1024 * 1024 && group.up > group.down * 2) {
      tags.push('bigUpload');
    }

    // a CDN domain can use dozens of addresses; a sample and the total tell the LLM as much
    const allIps = Array.from(group.ips);
    const sampleIps = allIps.slice(0, SAMPLE_IP_COUNT);
    let destCountry = null;
    if (sampleIps.length > 0 && net.isIP(sampleIps[0])) {
      destCountry = country.getCountry(sampleIps[0]);
    }
    const times = group.times.slice().sort((a, b) => a - b);

    return {
      dest: group.dest,
      sampleIps: sampleIps,
      ipTotalCount: allIps.length,
      country: destCountry,
      ports: ports,
      conns: group.conns,
      up: group.up,
      down: group.down,
      first: new Date(times[0] * 1000).toISOString(),
      last: new Date(times[times.length - 1] * 1000).toISOString(),
      tags: tags,
    };
  }

  // the typical gap in seconds when at least 80% of the gaps are within 20% of it, null otherwise
  findRegularInterval(times) {
    if (times.length < 6) {
      return null;
    }
    const sorted = times.slice().sort((a, b) => a - b);
    const gaps = [];
    for (let i = 1; i < sorted.length; i++) {
      gaps.push(sorted[i] - sorted[i - 1]);
    }
    const sortedGaps = gaps.slice().sort((a, b) => a - b);
    const median = sortedGaps[Math.floor(sortedGaps.length / 2)];
    // gaps under 5 seconds are bursts of one session, not a rhythm
    if (median < 5) {
      return null;
    }
    let close = 0;
    for (const gap of gaps) {
      if (Math.abs(gap - median) <= median * 0.2) {
        close++;
      }
    }
    if (close < gaps.length * 0.8) {
      return null;
    }
    return Math.round(median);
  }

  // DAP's learned destinations for the device count as where it usually goes
  isUsual(group, usual) {
    for (const entry of usual) {
      if (group.dest === entry || group.dest.endsWith(`.${entry}`)) {
        return true;
      }
      if (group.ips.has(entry)) {
        return true;
      }
    }
    return false;
  }

  // the device's DAP state and what DAP learned it usually reaches, null when DAP has nothing on it
  async getDapInfo(mac) {
    const raw = await rclient.hgetAsync(`policy:mac:${mac}`, 'dap');
    if (!raw) {
      return null;
    }
    let dap = null;
    try {
      dap = JSON.parse(raw);
    } catch (err) {
      return null;
    }
    const ruleSet = dap.finalRuleSet || {};
    const usual = [].concat(ruleSet.allowedDomains || [], ruleSet.allowedIPs || []);
    if (usual.length === 0) {
      return null;
    }
    return { state: dap.state || null, usual: usual };
  }

  // dest is where the device went, or null; message is what the user reads; dedup keeps one alarm per subject
  async sendAlarm(host, dest, message, severity, dedup) {
    if (!am2.isCyberSecurityEnabled()) {
      return false;
    }
    const mac = host.o.mac;
    const deviceFields = await am2.getDeviceAlarmFields({ ip: host.o.ipv4Addr, mac: mac, withIntf: true });
    if (!deviceFields) {
      log.info(`Skip the review alarm of ${mac}, no device fields`);
      return false;
    }

    const payload = Object.assign({}, deviceFields, {
      'p.aca.type': ALARM_TYPE,
      'p.aca.message': message,
      'p.aca.rule': 'device_review',
      'p.aca.evidence': JSON.stringify({ severity: severity, dest: dest }),
      'p.aca.dedup': dedup,
      // the device may already be blocked from the destination, by an action of this same review
      'p.aca.skipPolicyMatch': true,
    });
    if (net.isIP(dest)) {
      payload['p.dest.ip'] = dest;
    } else if (dest) {
      payload['p.dest.name'] = dest;
    }

    const alarm = new Alarm.AcaAlarm(Date.now() / 1000, deviceFields['p.device.ip'], payload);
    const saved = await am2.enqueueAlarm(alarm);
    if (!saved) {
      log.warn(`Failed to enqueue the review alarm of ${mac} about ${dest}`);
      return false;
    }
    log.info(`Alarm ${ALARM_TYPE} of ${mac} about ${dest}: ${message}`);
    return true;
  }
}

module.exports = DeviceReviewPlugin;
