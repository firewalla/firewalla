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

const rclient = require('../util/redis_manager.js').getRedisClient();
const country = require('../extension/country/country.js');
const AM2 = require('../alarm/AlarmManager2.js');
const am2 = new AM2();
const aiAdvisor = require('../alarm/AiAdvisor.js');
const aiVerdictStore = require('../alarm/AiVerdictStore.js');
const aiRuleManager = require('../alarm/AiRuleManager.js');
const aiActionManager = require('../alarm/AiActionManager.js');
const sysManager = require('../net2/SysManager.js');
const FireRouter = require('../net2/FireRouter.js');
const platform = require('../platform/PlatformLoader.js').getPlatform();

// written by DeviceReviewPlugin: what reviews called real and showed the owner for a device, one field per destination
const REPORTED_KEY_PREFIX = 'device_review:reported:';
// written by AcaLogPlugin: every finding of a device, newest first
const RECENT_FINDINGS_KEY_PREFIX = 'aca:findings:';
// the summary names the router's own public address or DDNS name only by this, so neither leaves the box
const OWN_ROUTER = 'own-router';
// a finding's own fields the review does not need: the device's local address and MAC, and the connection id
const FINDING_FIELDS_NOT_SENT = ['src', 'src_l2_addr', 'uid'];
const SAMPLE_IP_COUNT = 10;
const HELD_BACK_MAX = 20;
const COMMON_PORTS = [53, 80, 123, 443, 853, 993, 5223, 5228];

// Sums up what one device did lately for a device review: its traffic, the signals about it, and what earlier reviews did
class DeviceReviewSummary {

  // returns the summary to send, and for each signal id in it what only the box knows: { pattern, kind, dest }
  async build(host, settings) {
    const mac = host.o.mac;
    const deviceType = aiAdvisor.getDeviceType(host);
    const since = Date.now() / 1000 - settings.windowHours * 3600;

    // 1. Traffic: one line per destination, tagged
    const traffic = await this.loadTraffic(mac, since);
    const dap = await this.getDapInfo(mac);
    const rows = [];
    for (const group of traffic.groups.values()) {
      rows.push(this.describeGroup(group, dap));
    }

    // 2. What was said about the device: findings, alarms and what the LLM held back
    const findingPick = await this.pickFindings(mac, since, settings);
    const alarms = await this.getRecentAlarms(mac, host.getReadableName(), settings.windowHours * 3600);
    const heldBack = await this.getHeldBackRows(mac, since);

    // 3. Destinations worth listing: tagged, busiest, and named by a finding or an alarm
    const namedDestinations = this.collectNamedDestinations(findingPick.findings, alarms);
    const listed = this.pickDestinations(rows, namedDestinations, settings.topCount);
    this.hideOwnRouter(listed.destinations);

    // 4. Every line the LLM may give a verdict on gets an id; the rest is context
    const signals = await this.numberSignals(findingPick.findings, alarms, heldBack, listed.destinations, deviceType);

    let firstSeen = null;
    if (host.o.firstFoundTimestamp) {
      firstSeen = new Date(Number(host.o.firstFoundTimestamp) * 1000).toISOString();
    }
    let dapSummary = null;
    if (dap) {
      dapSummary = { state: dap.state, usualDestinationCount: dap.usual.length };
    }

    const summary = {
      box: await this.getBoxInfo(),
      device: {
        mac: mac,
        type: deviceType,
        vendor: host.o.macVendor || null,
        firstSeen: firstSeen,
        dap: dapSummary,
      },
      traffic: {
        window: `last ${settings.windowHours} hours`,
        totals: { conns: traffic.conns, destinations: traffic.groups.size, up: traffic.up, down: traffic.down },
        flaggedCount: listed.flaggedCount,
        destinations: listed.destinations,
      },
      signals: {
        aca: findingPick.findings,
        acaCounts: findingPick.counts,
        alarms: alarms,
        heldBack: heldBack,
      },
      history: {
        raised: await this.getRaisedBefore(mac),
        actions: await this.getPastActions(mac),
      },
      existingRules: await this.getExistingRules(mac, listed.destinations),
    };
    return { summary: summary, signals: signals };
  }

  // the connections the device opened since a time, grouped by destination, with their totals
  async loadTraffic(mac, since) {
    const rawFlows = await rclient.zrangebyscoreAsync(`flow:conn:in:${mac}`, since, '+inf');
    const groups = new Map();
    let totalConns = 0;
    let totalUp = 0;
    let totalDown = 0;
    for (const raw of rawFlows) {
      const flow = JSON.parse(raw);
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
    return { groups: groups, conns: totalConns, up: totalUp, down: totalDown };
  }

  // the tagged destinations, then the busiest untagged ones, then any a signal names, each saying why it is listed
  pickDestinations(rows, namedDestinations, topCount) {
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
    const top = unflagged.slice(0, topCount);
    const rest = unflagged.slice(topCount);

    const destinations = [];
    const listedDests = new Set();
    for (const row of flagged) {
      row.why = 'flagged';
      destinations.push(row);
      listedDests.add(row.dest);
    }
    for (const row of top) {
      row.why = 'busiest';
      destinations.push(row);
      listedDests.add(row.dest);
    }
    // a destination a finding or an alarm names is listed too, so the review can raise an issue about it
    for (const named of namedDestinations) {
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
    return { destinations: destinations, flaggedCount: flagged.length };
  }

  // the router's own public address or DDNS name goes out only as a placeholder with a tag
  hideOwnRouter(destinations) {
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
  }

  // what the LLM kept from the owner for this device in the window, one line per pattern, so the review can overrule it
  async getHeldBackRows(mac, since) {
    const entries = await aiVerdictStore.getHeldBack(mac, since);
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

  // gives an id to every line the LLM may give a verdict on, and returns what the box knows behind each id:
  // the pattern its verdict is kept under, what kind of line it is, and the destination it is about, if any.
  // A finding or an alarm without an id is only context for the LLM.
  async numberSignals(findings, alarms, heldBack, destinations, deviceType) {
    const signals = new Map();
    let count = 0;
    for (const finding of findings) {
      const pattern = aiVerdictStore.patternOfFinding(finding, deviceType);
      const judged = await aiVerdictStore.peek(pattern);
      if (judged) {
        finding.judged = judged;
      }
      // a verdict is only looked up before an alarm, so one on a finding the rules record or drop would never be used;
      // and a real verdict stands, noise cannot replace it
      if (finding.action !== 'alarm' || judged === 'real') {
        continue;
      }
      count++;
      finding.id = `s${count}`;
      signals.set(finding.id, { kind: 'finding', pattern: pattern, dest: finding.domain || finding.dst || null });
    }
    for (const alarm of alarms) {
      // an ACA alarm is one of the findings above
      if (alarm.type === 'ALARM_ACA') {
        continue;
      }
      const pattern = aiVerdictStore.patternOfAlarm(alarm, deviceType);
      const judged = await aiVerdictStore.peek(pattern);
      if (judged) {
        alarm.judged = judged;
      }
      if (judged === 'real') {
        continue;
      }
      count++;
      alarm.id = `s${count}`;
      signals.set(alarm.id, { kind: 'alarm', pattern: pattern, dest: alarm['p.dest.name'] || alarm['p.dest.ip'] || null });
    }
    for (const row of heldBack) {
      count++;
      row.id = `s${count}`;
      signals.set(row.id, { kind: 'heldBack', pattern: row.pattern, dest: row.pattern.split('|')[2] || null });
    }
    for (const row of destinations) {
      // the router itself is never a problem, so the LLM gets no id to call it one by
      if (row.dest === OWN_ROUTER) {
        continue;
      }
      count++;
      row.id = `s${count}`;
      // what the review saw in the traffic itself, with no detector behind it
      signals.set(row.id, { kind: 'destination', pattern: aiVerdictStore.buildPattern('REVIEW', '', row.dest, '', deviceType), dest: row.dest });
    }
    return signals;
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
      const finding = JSON.parse(raw);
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
    const openvpn = JSON.parse(await rclient.hgetAsync('policy:system', 'vpn') || 'null');
    if (openvpn && openvpn.state === true && openvpn.localPort) {
      vpnServers.push({ type: 'openvpn', protocol: openvpn.protocol || 'udp', port: Number(openvpn.externalPort || openvpn.localPort) });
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

  // what earlier reviews called real and showed the owner for the device, given to the next review as history
  async getRaisedBefore(mac) {
    const rawRecords = await rclient.hgetallAsync(`${REPORTED_KEY_PREFIX}${mac}`);
    const raised = [];
    if (!rawRecords) {
      return raised;
    }
    for (const dest of Object.keys(rawRecords)) {
      const record = JSON.parse(rawRecords[dest]);
      raised.push({
        dest: dest,
        what: record.what,
        severity: record.severity,
        raisedAt: new Date(record.ts * 1000).toISOString(),
      });
    }
    return raised;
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
      // video, games and large uploads say how the device is used, not that something is wrong with it
      if (!alarm.isSecurityAlarm()) {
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
}

module.exports = new DeviceReviewSummary();
