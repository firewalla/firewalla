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

'use strict'

const chai = require('chai');
const expect = chai.expect;

const bone = require('../lib/Bone.js');
const rclient = require('../util/redis_manager.js').getRedisClient();
const aiAdvisor = require('../alarm/AiAdvisor.js');
const aiCloud = require('../alarm/AiCloud.js');
const aiVerdictStore = require('../alarm/AiVerdictStore.js');
const deviceReviewSummary = require('../sensor/DeviceReviewSummary.js');
const aiRuleManager = require('../alarm/AiRuleManager.js');
const HostManager = require('../net2/HostManager.js');
const AM2 = require('../alarm/AlarmManager2.js');
const DeviceReviewPlugin = require('../sensor/DeviceReviewPlugin.js');
const sysManager = require('../net2/SysManager.js');

const MAC = 'AA:BB:CC:00:00:01';
const COOLDOWN_MS = 200;

function alarmInput() {
  return {
    alarm: {
      type: 'ALARM_BRO_NOTICE',
      'p.device.mac': MAC,
      'p.device.name': "Wei's iPhone",
      'p.device.ip': '192.168.1.10',
      'p.device.latitude': 31.2,
      'p.intf.name': 'LAN',
      'p.tag.names': ['kids'],
      'p.message': "Wei's iPhone was scanning ports of 1.2.3.4",
      'p.dest.ip': '1.2.3.4',
      'p.dest.name': 'example.com',
    },
  };
}

// the verdicts and the kept-back list live in memory while a test runs, never in the box's redis
const memoryStore = { hashes: new Map(), suppressed: [], originals: {} };
const memoryMethods = {
  hgetallAsync: async (key) => memoryStore.hashes.get(key) || null,
  hgetAsync: async (key, field) => {
    const hash = memoryStore.hashes.get(key);
    return hash && hash[field] !== undefined ? hash[field] : null;
  },
  hmsetAsync: async (key, ...pairs) => {
    const hash = memoryStore.hashes.get(key) || {};
    for (let i = 0; i < pairs.length; i += 2) {
      hash[pairs[i]] = pairs[i + 1];
    }
    memoryStore.hashes.set(key, hash);
  },
  hincrbyAsync: async (key, field, amount) => {
    const hash = memoryStore.hashes.get(key);
    hash[field] = String(Number(hash[field] || 0) + amount);
    return Number(hash[field]);
  },
  expireAsync: async () => 1,
  hsetAsync: async (key, field, value) => {
    const hash = memoryStore.hashes.get(key) || {};
    hash[field] = value;
    memoryStore.hashes.set(key, hash);
  },
  lpushAsync: async (key, value) => {
    memoryStore.suppressed.unshift(value);
  },
  ltrimAsync: async () => 'OK',
  lrangeAsync: async () => memoryStore.suppressed.slice(),
};

function useMemoryStore() {
  for (const name of Object.keys(memoryMethods)) {
    memoryStore.originals[name] = rclient[name];
    rclient[name] = memoryMethods[name];
  }
}

function restoreRedis() {
  for (const name of Object.keys(memoryMethods)) {
    rclient[name] = memoryStore.originals[name];
  }
}

function clearMemoryStore() {
  memoryStore.hashes.clear();
  memoryStore.suppressed.length = 0;
}

function savedVerdict(pattern) {
  return memoryStore.hashes.get(`ai:verdict:${pattern}`);
}

function suppressedEntries() {
  return memoryStore.suppressed.map((raw) => JSON.parse(raw));
}

function busy(cooldown) {
  return { busy: true, cooldown: cooldown };
}

describe('AiAdvisor', function () {
  this.timeout(10000);

  const originals = {};
  let answers, calls;

  before(() => {
    originals.fingerReason = bone.fingerReason;
    originals.getSettings = aiCloud.getSettings;
    aiCloud.getSettings = () => ({ timeoutSeconds: 55, cooldownMs: COOLDOWN_MS });
    bone.fingerReason = async (questionType, cloudMeta) => {
      const call = { questionType: questionType, cloudMeta: cloudMeta, start: Date.now() };
      calls.push(call);
      await new Promise((resolve) => setTimeout(resolve, 20));
      call.end = Date.now();
      return answers.length > 0 ? answers.shift() : { verdict: 'real', rules: [] };
    };
  });

  after(() => {
    bone.fingerReason = originals.fingerReason;
    aiCloud.getSettings = originals.getSettings;
  });

  beforeEach(async () => {
    answers = [];
    calls = [];
    // the cooldown left by the test before
    await new Promise((resolve) => setTimeout(resolve, COOLDOWN_MS));
  });

  describe('cloud cooldown', () => {
    it('asks again after a cooldown busy and returns the answer', async () => {
      answers = [busy(true), { verdict: 'noise', rules: [] }];
      const answer = await aiCloud.ask('alarm_judge', MAC, alarmInput());
      expect(answer.verdict).to.equal('noise');
      expect(calls).to.have.lengthOf(2);
      expect(calls[1].start - calls[0].end).to.be.at.least(COOLDOWN_MS - 5);
    });

    it('gives up at once on a busy answer without a cooldown, the quota is used up', async () => {
      answers = [busy(false), { verdict: 'noise', rules: [] }];
      const answer = await aiCloud.ask('alarm_judge', MAC, alarmInput());
      expect(answer).to.be.null;
      expect(calls).to.have.lengthOf(1);
    });

    it('gives up after three cooldown answers in a row', async () => {
      answers = [busy(true), busy(true), busy(true), { verdict: 'noise', rules: [] }];
      const answer = await aiCloud.ask('alarm_judge', MAC, alarmInput());
      expect(answer).to.be.null;
      expect(calls).to.have.lengthOf(3);
    });

    it('sends questions of any type one at a time, a cooldown apart', async () => {
      await Promise.all([
        aiCloud.ask('alarm_judge', MAC, alarmInput()),
        aiCloud.ask('alarm_judge', MAC, alarmInput()),
        aiCloud.ask('device_review', MAC, { summary: { device: { mac: MAC }, existingRules: [] } }),
      ]);
      expect(calls.map((call) => call.questionType)).to.have.members(['alarm_judge', 'alarm_judge', 'device_review']);
      for (let i = 1; i < calls.length; i++) {
        expect(calls[i].start - calls[i - 1].end).to.be.at.least(COOLDOWN_MS - 5);
      }
    });

    it('returns null for an answer the cloud reports as an error', async () => {
      answers = [{ error: 'the model gave no readable answer' }];
      const answer = await aiCloud.ask('alarm_judge', MAC, alarmInput());
      expect(answer).to.be.null;
    });
  });

  describe('what goes to the cloud', () => {
    it('leaves out who and where the device is, and hashes its MAC', async () => {
      await aiCloud.ask('alarm_judge', MAC, alarmInput());
      const sent = calls[0].cloudMeta;
      const hashedMac = aiCloud.hashMac(MAC);
      expect(sent.mac).to.equal(hashedMac);
      expect(sent.alarm['p.device.mac']).to.equal(hashedMac);
      for (const key of ['p.device.name', 'p.device.ip', 'p.device.latitude', 'p.intf.name', 'p.tag.names']) {
        expect(sent.alarm).to.not.have.property(key);
      }
      expect(sent.alarm['p.message']).to.equal('The device was scanning ports of 1.2.3.4');
      expect(sent.alarm['p.dest.name']).to.equal('example.com');
      expect(JSON.stringify(sent)).to.not.include(MAC);
    });

    it('tells the LLM the device type its verdict will be reused for', async () => {
      await aiCloud.ask('alarm_judge', MAC, Object.assign(alarmInput(), { deviceType: 'phone' }));
      expect(calls[0].cloudMeta.alarm['p.device.type']).to.equal('phone');
    });

    it('does not change the input the caller passed in', async () => {
      const input = alarmInput();
      await aiCloud.ask('alarm_judge', MAC, input);
      expect(input.alarm['p.device.name']).to.equal("Wei's iPhone");
      expect(input.alarm['p.device.mac']).to.equal(MAC);
    });
  });

  describe('judging an alarm before it is shown', () => {
    // a destination of its own per test, so verdicts saved by one test are not reused by the next
    let dest;

    function securityAlarm(mac, fields) {
      return Object.assign({
        isSecurityAlarm: () => true,
        type: 'ALARM_BRO_NOTICE',
        'p.device.mac': mac,
        'p.noticeType': 'SSL::Invalid_Server_Cert',
        'p.dest.name': dest,
        'p.dest.port': 443,
      }, fields);
    }

    before(() => {
      originals.isReady = aiAdvisor.isReady;
      originals.getDeviceTypeByMac = aiAdvisor.getDeviceTypeByMac;
      aiAdvisor.isReady = () => true;
      aiAdvisor.getDeviceTypeByMac = async () => 'phone';
      useMemoryStore();
    });

    after(() => {
      aiAdvisor.isReady = originals.isReady;
      aiAdvisor.getDeviceTypeByMac = originals.getDeviceTypeByMac;
      restoreRedis();
    });

    beforeEach(() => {
      dest = `ai-advisor-test-${Date.now()}-${Math.floor(Math.random() * 1000)}.example.com`;
      clearMemoryStore();
    });

    it('gives a real verdict with its reason', async () => {
      answers = [{ verdict: 'real', reason: 'the certificate is expired on a public site' }];
      const verdict = await aiAdvisor.judgeAlarm(securityAlarm(MAC));
      expect(verdict).to.eql({ value: 'real', reason: 'the certificate is expired on a public site' });
    });

    it('keeps a noise alarm from the user and records it on the box', async () => {
      answers = [{ verdict: 'noise', reason: 'a printer on the LAN with its own certificate' }];
      const verdict = await aiAdvisor.judgeAlarm(securityAlarm(MAC));
      expect(verdict.value).to.equal('noise');
      const entries = suppressedEntries();
      expect(entries).to.have.lengthOf(1);
      expect(entries[0].device).to.equal(MAC);
      expect(entries[0].reason).to.equal('a printer on the LAN with its own certificate');
    });

    it('reuses the verdict for the same pattern on another device without asking again', async () => {
      answers = [{ verdict: 'noise', reason: 'harmless' }];
      await aiAdvisor.judgeAlarm(securityAlarm(MAC));
      const verdict = await aiAdvisor.judgeAlarm(securityAlarm('AA:BB:CC:00:00:09'));
      expect(verdict.value).to.equal('noise');
      expect(calls).to.have.lengthOf(1);
      expect(savedVerdict(aiVerdictStore.patternOfAlarm(securityAlarm(MAC), 'phone')).hits).to.equal('1');
    });

    it('names the alarm pattern in the shape every source shares, without the device MAC', () => {
      const pattern = aiVerdictStore.patternOfAlarm(securityAlarm(MAC), 'phone');
      expect(pattern).to.equal(`ALARM_BRO_NOTICE|SSL::Invalid_Server_Cert|${dest}|443|phone`);
      expect(aiVerdictStore.patternOfAlarm({ type: 'ALARM_INTEL', 'p.dest.name': 'Evil.Example.com' }, null)).to.equal('ALARM_INTEL||evil.example.com||unknown');
    });

    it('asks again for a device of another type', async () => {
      answers = [{ verdict: 'noise', reason: 'harmless' }, { verdict: 'real', reason: 'a camera should not' }];
      await aiAdvisor.judgeAlarm(securityAlarm(MAC));
      aiAdvisor.getDeviceTypeByMac = async () => 'camera';
      try {
        const verdict = await aiAdvisor.judgeAlarm(securityAlarm('AA:BB:CC:00:00:09'));
        expect(verdict.value).to.equal('real');
      } finally {
        aiAdvisor.getDeviceTypeByMac = async () => 'phone';
      }
      expect(calls).to.have.lengthOf(2);
    });

    it('does not remember noise about an alarm that names no public destination', async () => {
      answers = [{ verdict: 'noise', reason: 'harmless' }, { verdict: 'noise', reason: 'harmless' }];
      const localAlarm = securityAlarm(MAC, { 'p.dest.name': undefined, 'p.dest.ip': '192.168.1.20' });
      await aiAdvisor.judgeAlarm(localAlarm);
      const verdict = await aiAdvisor.judgeAlarm(localAlarm);
      expect(verdict.value).to.equal('noise');
      expect(calls).to.have.lengthOf(2);
      expect(memoryStore.hashes.size).to.equal(0);
    });

    it('asks again for another destination', async () => {
      answers = [{ verdict: 'noise', reason: 'harmless' }, { verdict: 'real', reason: 'bad' }];
      await aiAdvisor.judgeAlarm(securityAlarm(MAC));
      const verdict = await aiAdvisor.judgeAlarm(securityAlarm(MAC, { 'p.dest.name': `other-${dest}` }));
      expect(verdict.value).to.equal('real');
      expect(calls).to.have.lengthOf(2);
    });

    it('asks once for alarms of one pattern that come together', async () => {
      answers = [{ verdict: 'real', reason: 'scan' }];
      const verdicts = await Promise.all([
        aiAdvisor.judgeAlarm(securityAlarm(MAC)),
        aiAdvisor.judgeAlarm(securityAlarm(MAC)),
        aiAdvisor.judgeAlarm(securityAlarm('AA:BB:CC:00:00:09')),
      ]);
      expect(calls).to.have.lengthOf(1);
      for (const verdict of verdicts) {
        expect(verdict.value).to.equal('real');
      }
    });

    it('raises the alarm as it is when the LLM gives no answer', async () => {
      answers = [busy(false)];
      const verdict = await aiAdvisor.judgeAlarm(securityAlarm(MAC));
      expect(verdict.value).to.equal('unanswered');
      expect(memoryStore.hashes.size).to.equal(0);
    });

    it('answers unanswered instead of throwing when the verdict store fails', async () => {
      const get = aiVerdictStore.get;
      aiVerdictStore.get = async () => {
        throw new Error('redis down');
      };
      try {
        const verdict = await aiAdvisor.judgeAlarm(securityAlarm(MAC));
        expect(verdict.value).to.equal('unanswered');
      } finally {
        aiVerdictStore.get = get;
      }
    });

    it('judges each security alarm once, and leaves ACA alarms to the ACA judge', () => {
      expect(aiAdvisor.shouldJudgeAlarm(securityAlarm(MAC))).to.be.true;
      expect(aiAdvisor.shouldJudgeAlarm(securityAlarm(MAC, { 'p.ai.verdict': 'real' }))).to.be.false;
      expect(aiAdvisor.shouldJudgeAlarm(securityAlarm(MAC, { type: 'ALARM_ACA' }))).to.be.false;
      expect(aiAdvisor.shouldJudgeAlarm(securityAlarm(MAC, { isSecurityAlarm: () => false }))).to.be.false;
    });

    it('no longer lets an LLM write a rule about one device', async () => {
      const mute = { layer: 'alarm', reason: 'x', match: { type: 'ALARM_BRO_NOTICE', 'p.device.mac': MAC } };
      const drop = { layer: 'aca_judge', reason: 'x', match: { 'finding.type': 'beacon', 'device.id': MAC }, action: 'drop' };
      const ignoreMac = { layer: 'aca_detect', reason: 'x', detector: 'beacon', field: 'ignore_macs', value: MAC };
      const records = await aiRuleManager.applyRules([mute, drop, ignoreMac], { source: 'device_review', device: MAC });
      expect(records).to.have.lengthOf(0);
    });
  });

  describe('judging a finding before it is alarmed on', () => {
    function findingContext(mac, deviceType, fields) {
      return {
        finding: Object.assign({ type: 'exec_download', dst: '45.89.230.17', dst_p: 80, domain: 'files.example.net' }, fields),
        device: { id: mac, type: deviceType, name: 'camera', alarmFields: { 'p.device.ip': '192.168.1.12' } },
        learned: {}, cloud: {}, summary: {},
      };
    }

    before(() => {
      useMemoryStore();
    });

    after(() => {
      restoreRedis();
    });

    beforeEach(() => {
      clearMemoryStore();
    });

    it('asks once and reuses the verdict for another device of the same type', async () => {
      answers = [{ verdict: 'real', reason: 'a camera fetching a program' }];
      const first = await aiAdvisor.judgeFinding(findingContext(MAC, 'camera'), { name: 'exec_download' });
      const second = await aiAdvisor.judgeFinding(findingContext('AA:BB:CC:00:00:09', 'camera'), { name: 'exec_download' });
      expect(first.value).to.equal('real');
      expect(second.value).to.equal('real');
      expect(calls).to.have.lengthOf(1);
      expect(calls[0].questionType).to.equal('aca_judge');
    });

    it('asks again for a device of another type', async () => {
      answers = [{ verdict: 'real', reason: 'x' }, { verdict: 'noise', reason: 'a computer updating itself' }];
      await aiAdvisor.judgeFinding(findingContext(MAC, 'camera'), { name: 'exec_download' });
      const computer = await aiAdvisor.judgeFinding(findingContext('AA:BB:CC:00:00:09', 'laptop'), { name: 'exec_download' });
      expect(computer.value).to.equal('noise');
      expect(calls).to.have.lengthOf(2);
      const entries = suppressedEntries();
      expect(entries).to.have.lengthOf(1);
      expect(entries[0].reason).to.equal('a computer updating itself');
    });

    it('answers unanswered and saves nothing when the LLM gives no answer', async () => {
      answers = [busy(false)];
      const verdict = await aiAdvisor.judgeFinding(findingContext(MAC, 'camera'), { name: 'exec_download' });
      expect(verdict.value).to.equal('unanswered');
      expect(memoryStore.hashes.size).to.equal(0);
    });

    it('names the finding pattern without the device MAC', () => {
      const context = findingContext(MAC, 'camera');
      const pattern = aiVerdictStore.patternOfFinding(context.finding, context.device.type);
      expect(pattern).to.equal('ALARM_ACA|exec_download|files.example.net|80|camera');
      expect(pattern).to.not.include(MAC);
    });

    it('remembers real but not noise for a finding with no destination, and asks again', async () => {
      const sweep = { type: 'fan_out', dst: undefined, dst_p: undefined, domain: undefined };
      answers = [{ verdict: 'noise', reason: 'a scanner app' }, { verdict: 'real', reason: 'a camera sweeping the LAN' }];
      const first = await aiAdvisor.judgeFinding(findingContext(MAC, 'camera', sweep), { name: 'fan_out_subnet_sweep' });
      const second = await aiAdvisor.judgeFinding(findingContext(MAC, 'camera', sweep), { name: 'fan_out_subnet_sweep' });
      const third = await aiAdvisor.judgeFinding(findingContext(MAC, 'camera', sweep), { name: 'fan_out_subnet_sweep' });
      expect(first.value).to.equal('noise');
      expect(second.value).to.equal('real');
      expect(third.value).to.equal('real');
      expect(calls).to.have.lengthOf(2);
    });

    it('does not remember noise about a destination on the local network', async () => {
      const local = { dst: '192.168.1.30', domain: undefined };
      answers = [{ verdict: 'noise', reason: 'the NAS' }, { verdict: 'noise', reason: 'the NAS' }];
      const first = await aiAdvisor.judgeFinding(findingContext(MAC, 'laptop', local), { name: 'exec_download' });
      const second = await aiAdvisor.judgeFinding(findingContext(MAC, 'laptop', local), { name: 'exec_download' });
      expect(first.value).to.equal('noise');
      expect(second.value).to.equal('noise');
      expect(calls).to.have.lengthOf(2);
      expect(memoryStore.hashes.size).to.equal(0);
    });

    it('never lets noise replace a saved real verdict', async () => {
      const pattern = 'ALARM_ACA|exec_download|files.example.net|80|camera';
      await aiVerdictStore.save(pattern, { value: 'real', reason: 'part of an infection' }, 'device_review');
      const standing = await aiVerdictStore.save(pattern, { value: 'noise', reason: 'looks like an update' }, 'aca_judge');
      expect(standing).to.eql({ value: 'real', reason: 'part of an infection' });
      expect(savedVerdict(pattern).verdict).to.equal('real');
      expect(savedVerdict(pattern).by).to.equal('device_review');

      const overruled = await aiVerdictStore.save('ALARM_INTEL||cdn.example.org|443|nas', { value: 'noise', reason: 'x' }, 'device_review');
      expect(overruled.value).to.equal('noise');
      await aiVerdictStore.save('ALARM_INTEL||cdn.example.org|443|nas', { value: 'real', reason: 'it serves malware' }, 'device_review');
      expect(savedVerdict('ALARM_INTEL||cdn.example.org|443|nas').verdict).to.equal('real');
    });
  });

  describe('acting on what a device review concluded about its signals', () => {
    const plugin = new DeviceReviewPlugin({});
    const host = { o: { mac: MAC } };
    const settings = { reportedTtl: 600 };
    const heldBackPattern = 'ALARM_BRO_NOTICE|SSL::Invalid_Server_Cert|old.example.com|443|nas';
    // the alarms the plugin would have raised
    let shown;

    // what the box knows behind the ids of one NAS's signals, as the summary builder numbers them
    function reviewSignals() {
      const findings = [
        { type: 'c2_destination', action: 'alarm', domain: 'relay.example.net', dst: '203.0.113.5', dst_p: 443 },
        { type: 'fan_out', action: 'alarm' },
      ];
      const alarms = [
        { type: 'ALARM_INTEL', 'p.dest.name': 'cdn.example.org', 'p.dest.ip': '198.51.100.7', 'p.dest.port': 443 },
        { type: 'ALARM_ACA', 'p.dest.name': 'relay.example.net' },
      ];
      const heldBack = [{ pattern: heldBackPattern, reason: 'looked harmless' }];
      const destinations = [{ dest: '198.51.100.9' }, { dest: 'own-router' }];
      return deviceReviewSummary.numberSignals(findings, alarms, heldBack, destinations, 'nas');
    }

    before(() => {
      originals.getDeviceTypeByMac2 = aiAdvisor.getDeviceTypeByMac;
      originals.sendAlarm = plugin.sendAlarm;
      aiAdvisor.getDeviceTypeByMac = async () => 'nas';
      plugin.sendAlarm = async (alarmHost, dest, message, severity, dedup, pattern) => {
        shown.push({ dest, message, severity, dedup, pattern });
        return true;
      };
      useMemoryStore();
    });

    after(() => {
      aiAdvisor.getDeviceTypeByMac = originals.getDeviceTypeByMac2;
      plugin.sendAlarm = originals.sendAlarm;
      restoreRedis();
    });

    beforeEach(() => {
      clearMemoryStore();
      shown = [];
    });

    it('keeps each verdict under the pattern the judges look up, and skips what it cannot place', async () => {
      const counts = await plugin.applySignalVerdicts(host, [
        { id: 's1', verdict: 'noise', reason: "the vendor's relay" },
        { id: 's2', verdict: 'noise', reason: 'a backup job' },
        { id: 's3', verdict: 'real', reason: 'it serves malware', severity: 'high' },
        { id: 's9', verdict: 'real', reason: 'no such signal' },
        { id: 's1', verdict: 'harmless' },
        'nonsense',
      ], await reviewSignals(), settings);
      expect(counts).to.eql({ kept: 2, shown: 0 });
      expect(savedVerdict('ALARM_ACA|c2_destination|relay.example.net|443|nas').verdict).to.equal('noise');
      expect(savedVerdict('ALARM_ACA|c2_destination|relay.example.net|443|nas').by).to.equal('device_review');
      expect(savedVerdict('ALARM_INTEL||cdn.example.org|443|nas').verdict).to.equal('real');
      // noise on a sweep names no destination, so it is not kept; the real one is about an alarm the owner has seen, so none is raised
      expect(memoryStore.hashes.size).to.equal(2);
      expect(shown).to.have.lengthOf(0);
    });

    it('shows the owner every real verdict that is not about an alarm already raised, and keeps it as history', async () => {
      const counts = await plugin.applySignalVerdicts(host, [
        { id: 's1', verdict: 'real', reason: 'a NAS reaching a tunnel service', severity: 'high' },
        { id: 's2', verdict: 'real', reason: 'the NAS swept the LAN' },
        { id: 's5', verdict: 'real', reason: 'steady uploads to an address nobody can name', severity: 'medium' },
      ], await reviewSignals(), settings);
      expect(counts).to.eql({ kept: 3, shown: 3 });
      expect(shown[0]).to.eql({
        dest: 'relay.example.net', message: 'a NAS reaching a tunnel service', severity: 'high',
        dedup: `device_review:${MAC}:relay.example.net`, pattern: 'ALARM_ACA|c2_destination|relay.example.net|443|nas',
      });
      // a finding with no destination is told apart by its pattern, and a real verdict without a severity is medium
      expect(shown[1].dest).to.be.null;
      expect(shown[1].severity).to.equal('medium');
      expect(shown[1].dedup).to.equal(`device_review:${MAC}:ALARM_ACA|fan_out|||nas`);
      // what the review saw in the traffic alone has a pattern of its own
      expect(shown[2].pattern).to.equal('REVIEW||198.51.100.9||nas');
      expect(savedVerdict('REVIEW||198.51.100.9||nas').verdict).to.equal('real');
      const history = memoryStore.hashes.get(`device_review:reported:${MAC}`);
      expect(Object.keys(history)).to.have.members(['relay.example.net', 'ALARM_ACA|fan_out|||nas', '198.51.100.9']);
      expect(JSON.parse(history['198.51.100.9']).what).to.equal('steady uploads to an address nobody can name');
    });

    it('gives the router itself no id to be called real by', async () => {
      const signals = await reviewSignals();
      expect(Array.from(signals.keys())).to.eql(['s1', 's2', 's3', 's4', 's5']);
      expect(signals.get('s5')).to.eql({ kind: 'destination', pattern: 'REVIEW||198.51.100.9||nas', dest: '198.51.100.9' });
    });

    it('gives an id only where a verdict would be used, and shows what was judged before', async () => {
      await aiVerdictStore.save('ALARM_ACA|exec_download|203.0.113.80|80|nas', { value: 'real', reason: 'x' }, 'aca_judge');
      await aiVerdictStore.save('ALARM_ACA|dns_bypass|dns.example.com|443|nas', { value: 'noise', reason: 'x' }, 'aca_judge');
      await aiVerdictStore.save('ALARM_INTEL||cdn.example.org|443|nas', { value: 'real', reason: 'x' }, 'alarm_judge');
      const findings = [
        // the rules only record or drop these, so nothing would ever look a verdict on them up
        { type: 'beacon', action: 'event', dst: '198.51.100.7', dst_p: 8443 },
        { type: 'tls_fingerprint', action: 'drop', domain: 'edge.example.com', dst_p: 443 },
        // judged real before: it stands, so there is nothing left to say
        { type: 'exec_download', action: 'alarm', dst: '203.0.113.80', dst_p: 80 },
        // judged noise before: the review may overrule it
        { type: 'dns_bypass', action: 'alarm', domain: 'dns.example.com', dst_p: 443 },
        // never judged, and the rules alarm on it
        { type: 'c2_destination', action: 'alarm', domain: 'relay.example.net', dst_p: 443 },
      ];
      const alarms = [
        { type: 'ALARM_INTEL', 'p.dest.name': 'cdn.example.org', 'p.dest.port': 443 },
        { type: 'ALARM_INTEL', 'p.dest.name': 'new.example.org', 'p.dest.port': 443 },
      ];
      const signals = await deviceReviewSummary.numberSignals(findings, alarms, [], [], 'nas');
      expect(findings.map((finding) => finding.id)).to.eql([undefined, undefined, undefined, 's1', 's2']);
      expect(findings.map((finding) => finding.judged)).to.eql([undefined, undefined, 'real', 'noise', undefined]);
      expect(alarms.map((alarm) => alarm.id)).to.eql([undefined, 's3']);
      expect(alarms[0].judged).to.equal('real');
      expect(signals.size).to.equal(3);
    });

    it('lets the ACA judge and the alarm judge reuse the review verdicts without asking', async () => {
      await plugin.applySignalVerdicts(host, [
        { id: 's1', verdict: 'noise', reason: "the vendor's relay" },
        { id: 's3', verdict: 'real', reason: 'it serves malware' },
      ], await reviewSignals(), settings);
      const otherNas = {
        finding: { type: 'c2_destination', domain: 'relay.example.net', dst: '203.0.113.9', dst_p: 443 },
        device: { id: 'AA:BB:CC:00:00:09', type: 'nas', alarmFields: {} },
      };
      const finding = await aiAdvisor.judgeFinding(otherNas, { name: 'c2_tunnel_or_mining' });
      const alarm = await aiAdvisor.judgeAlarm({
        type: 'ALARM_INTEL', 'p.device.mac': 'AA:BB:CC:00:00:09', 'p.dest.name': 'cdn.example.org', 'p.dest.port': 443,
      });
      expect(finding.value).to.equal('noise');
      expect(alarm.value).to.equal('real');
      expect(alarm.reason).to.equal('it serves malware');
      expect(calls).to.have.lengthOf(0);
    });

    it('overrules what an earlier judge held back, and shows the owner what was kept from them', async () => {
      await aiVerdictStore.save(heldBackPattern, { value: 'noise', reason: 'looked harmless' }, 'alarm_judge');
      await plugin.applySignalVerdicts(host, [{ id: 's4', verdict: 'real', reason: 'it is where the program came from' }], await reviewSignals(), settings);
      expect(savedVerdict(heldBackPattern).verdict).to.equal('real');
      expect(shown).to.have.lengthOf(1);
      expect(shown[0].dest).to.equal('old.example.com');
    });

    it('lists what was held back for one device since a time', async () => {
      await aiVerdictStore.recordHeldBack('ALARM_INTEL||a.example.com|443|nas', MAC, 'x');
      await aiVerdictStore.recordHeldBack('ALARM_INTEL||b.example.com|443|nas', 'AA:BB:CC:00:00:09', 'y');
      const entries = await aiVerdictStore.getHeldBack(MAC, Date.now() / 1000 - 60);
      expect(entries).to.have.lengthOf(1);
      expect(entries[0].pattern).to.equal('ALARM_INTEL||a.example.com|443|nas');
      expect(await aiVerdictStore.getHeldBack(MAC, Date.now() / 1000 + 60)).to.have.lengthOf(0);
    });
  });
});

describe('DeviceReviewPlugin picking devices', function () {
  this.timeout(10000);

  const hostManager = new HostManager();
  const am2 = new AM2();
  const originals = {};
  const BOX_MAC = '20:6D:31:B0:00:3D';

  before(() => {
    originals.getActiveHosts = hostManager.getActiveHosts;
    originals.loadRecentAlarmsAsync = am2.loadRecentAlarmsAsync;
    originals.getAsync = rclient.getAsync;
    originals.llenAsync = rclient.llenAsync;
    originals.lrangeAsync = rclient.lrangeAsync;
    originals.isMyMac = sysManager.isMyMac;
    sysManager.isMyMac = (mac) => mac === BOX_MAC;
    am2.loadRecentAlarmsAsync = async () => [];
    rclient.getAsync = async () => null;
    rclient.llenAsync = async () => 0;
    rclient.lrangeAsync = async () => [];
  });

  after(() => {
    hostManager.getActiveHosts = originals.getActiveHosts;
    am2.loadRecentAlarmsAsync = originals.loadRecentAlarmsAsync;
    rclient.getAsync = originals.getAsync;
    rclient.llenAsync = originals.llenAsync;
    rclient.lrangeAsync = originals.lrangeAsync;
    sysManager.isMyMac = originals.isMyMac;
  });

  it('skips the box itself, whose own traffic a review never sees', async () => {
    const now = Date.now() / 1000;
    hostManager.getActiveHosts = () => [
      { o: { mac: 'AA:BB:CC:00:00:01', lastActiveTimestamp: String(now - 600) } },
      { o: { mac: BOX_MAC, lastActiveTimestamp: String(now - 60) } },
    ];
    const plugin = new DeviceReviewPlugin({ windowHours: 6 });
    const macs = await plugin.pickDevices();
    expect(macs).to.have.members(['AA:BB:CC:00:00:01']);
  });

  it('skips devices quiet for longer than the review window', async () => {
    const now = Date.now() / 1000;
    hostManager.getActiveHosts = () => [
      { o: { mac: 'AA:BB:CC:00:00:01', lastActiveTimestamp: String(now - 600) } },
      { o: { mac: 'AA:BB:CC:00:00:02', lastActiveTimestamp: String(now - 3 * 86400) } },
      { o: { mac: 'AA:BB:CC:00:00:03', lastActiveTimestamp: now - 5 * 3600 } },
    ];
    const plugin = new DeviceReviewPlugin({ windowHours: 6 });
    const macs = await plugin.pickDevices();
    expect(macs).to.have.members(['AA:BB:CC:00:00:01', 'AA:BB:CC:00:00:03']);
  });
});

describe('DeviceReviewSummary signals', function () {
  const originals = {};

  before(() => {
    originals.getHeldBack = aiVerdictStore.getHeldBack;
  });

  after(() => {
    aiVerdictStore.getHeldBack = originals.getHeldBack;
  });

  it('gives every finding the rules alarm on, alarm, held-back signal and destination its own id, except an ACA alarm', async () => {
    const findings = [{ type: 'beacon', action: 'alarm' }, { type: 'exec_download', action: 'alarm' }];
    const alarms = [{ type: 'ALARM_ACA' }, { type: 'ALARM_INTEL' }];
    const heldBack = [{ pattern: 'ALARM_INTEL||a.example.com|443|nas' }];
    const destinations = [{ dest: 'cdn.example.org' }];
    const hgetAsync = rclient.hgetAsync;
    // no verdict on the box for any of them
    rclient.hgetAsync = async () => null;
    let signals = null;
    try {
      signals = await deviceReviewSummary.numberSignals(findings, alarms, heldBack, destinations, 'nas');
    } finally {
      rclient.hgetAsync = hgetAsync;
    }
    expect(findings.map((finding) => finding.id)).to.eql(['s1', 's2']);
    expect(alarms[0]).to.not.have.property('id');
    expect(alarms[1].id).to.equal('s3');
    expect(heldBack[0].id).to.equal('s4');
    expect(destinations[0].id).to.equal('s5');
    expect(signals.get('s1')).to.eql({ kind: 'finding', pattern: 'ALARM_ACA|beacon|||nas', dest: null });
    expect(signals.get('s3')).to.eql({ kind: 'alarm', pattern: 'ALARM_INTEL||||nas', dest: null });
    expect(signals.get('s4')).to.eql({ kind: 'heldBack', pattern: 'ALARM_INTEL||a.example.com|443|nas', dest: 'a.example.com' });
    expect(signals.size).to.equal(5);
  });

  it('lists only the security alarms of the device', async () => {
    const am2 = new AM2();
    const loadRecentAlarmsAsync = am2.loadRecentAlarmsAsync;
    const now = Date.now() / 1000;
    am2.loadRecentAlarmsAsync = async () => [
      { type: 'ALARM_VIDEO', 'p.device.mac': MAC, 'p.dest.name': 'youtube.com', timestamp: now, isSecurityAlarm: () => false },
      { type: 'ALARM_INTEL', 'p.device.mac': MAC, 'p.dest.name': 'evil.example.com', timestamp: now, isSecurityAlarm: () => true },
      { type: 'ALARM_LARGE_UPLOAD_2', 'p.device.mac': MAC, 'p.dest.name': 'api.example.com', timestamp: now, isSecurityAlarm: () => false },
      { type: 'ALARM_INTEL', 'p.device.mac': 'AA:BB:CC:00:00:09', 'p.dest.name': 'other.example.com', timestamp: now, isSecurityAlarm: () => true },
    ];
    try {
      const alarms = await deviceReviewSummary.getRecentAlarms(MAC, 'test device', 3600);
      expect(alarms.map((alarm) => alarm['p.dest.name'])).to.eql(['evil.example.com']);
    } finally {
      am2.loadRecentAlarmsAsync = loadRecentAlarmsAsync;
    }
  });

  it('lists what was held back once per pattern, newest first', async () => {
    const now = Date.now() / 1000;
    aiVerdictStore.getHeldBack = async () => [
      { ts: now - 10, device: MAC, pattern: 'ALARM_INTEL||a.example.com|443|nas', reason: 'newest' },
      { ts: now - 20, device: MAC, pattern: 'ALARM_INTEL||a.example.com|443|nas', reason: 'older' },
      { ts: now - 30, device: MAC, pattern: 'ALARM_ACA|beacon|b.example.com|443|nas', reason: 'other' },
    ];
    const rows = await deviceReviewSummary.getHeldBackRows(MAC, now - 3600);
    expect(rows.map((row) => row.reason)).to.eql(['newest', 'other']);
    expect(rows[0].pattern).to.equal('ALARM_INTEL||a.example.com|443|nas');
  });
});
