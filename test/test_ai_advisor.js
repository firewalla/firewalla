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

function busy(cooldown) {
  return { busy: true, cooldown: cooldown };
}

describe('AiAdvisor', function () {
  this.timeout(10000);

  const originals = {};
  let answers, calls;

  before(() => {
    originals.fingerReason = bone.fingerReason;
    originals.getSettings = aiAdvisor.getSettings;
    aiAdvisor.getSettings = () => ({ timeoutSeconds: 55, cooldownMs: COOLDOWN_MS, verdictTtl: 600 });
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
    aiAdvisor.getSettings = originals.getSettings;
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
      const answer = await aiAdvisor.ask('alarm_judge', MAC, alarmInput());
      expect(answer.verdict).to.equal('noise');
      expect(calls).to.have.lengthOf(2);
      expect(calls[1].start - calls[0].end).to.be.at.least(COOLDOWN_MS - 5);
    });

    it('gives up at once on a busy answer without a cooldown, the quota is used up', async () => {
      answers = [busy(false), { verdict: 'noise', rules: [] }];
      const answer = await aiAdvisor.ask('alarm_judge', MAC, alarmInput());
      expect(answer).to.be.null;
      expect(calls).to.have.lengthOf(1);
    });

    it('gives up after three cooldown answers in a row', async () => {
      answers = [busy(true), busy(true), busy(true), { verdict: 'noise', rules: [] }];
      const answer = await aiAdvisor.ask('alarm_judge', MAC, alarmInput());
      expect(answer).to.be.null;
      expect(calls).to.have.lengthOf(3);
    });

    it('sends questions of any type one at a time, a cooldown apart', async () => {
      await Promise.all([
        aiAdvisor.ask('alarm_judge', MAC, alarmInput()),
        aiAdvisor.ask('alarm_judge', MAC, alarmInput()),
        aiAdvisor.ask('device_review', MAC, { summary: { device: { mac: MAC }, existingRules: [] } }),
      ]);
      expect(calls.map((call) => call.questionType)).to.have.members(['alarm_judge', 'alarm_judge', 'device_review']);
      for (let i = 1; i < calls.length; i++) {
        expect(calls[i].start - calls[i - 1].end).to.be.at.least(COOLDOWN_MS - 5);
      }
    });

    it('returns null for an answer the cloud reports as an error', async () => {
      answers = [{ error: 'the model gave no readable answer' }];
      const answer = await aiAdvisor.ask('alarm_judge', MAC, alarmInput());
      expect(answer).to.be.null;
    });
  });

  describe('what goes to the cloud', () => {
    it('leaves out who and where the device is, and hashes its MAC', async () => {
      await aiAdvisor.ask('alarm_judge', MAC, alarmInput());
      const sent = calls[0].cloudMeta;
      const hashedMac = aiAdvisor.hashMac(MAC);
      expect(sent.mac).to.equal(hashedMac);
      expect(sent.alarm['p.device.mac']).to.equal(hashedMac);
      for (const key of ['p.device.name', 'p.device.ip', 'p.device.latitude', 'p.intf.name', 'p.tag.names']) {
        expect(sent.alarm).to.not.have.property(key);
      }
      expect(sent.alarm['p.message']).to.equal('The device was scanning ports of 1.2.3.4');
      expect(sent.alarm['p.dest.name']).to.equal('example.com');
      expect(JSON.stringify(sent)).to.not.include(MAC);
    });

    it('puts the real MAC back into the rules of the answer', async () => {
      const hashedMac = aiAdvisor.hashMac(MAC);
      answers = [{
        verdict: 'noise',
        rules: [{ layer: 'alarm', match: { type: 'ALARM_BRO_NOTICE', 'p.device.mac': hashedMac, 'p.dest.name': 'example.com' } }],
      }];
      const answer = await aiAdvisor.ask('alarm_judge', MAC, alarmInput());
      expect(answer.rules[0].match['p.device.mac']).to.equal(MAC);
    });

    it('does not change the input the caller passed in', async () => {
      const input = alarmInput();
      await aiAdvisor.ask('alarm_judge', MAC, input);
      expect(input.alarm['p.device.name']).to.equal("Wei's iPhone");
      expect(input.alarm['p.device.mac']).to.equal(MAC);
    });
  });

  describe('judging an alarm before it is shown', () => {
    // a destination of its own per test, so verdicts saved by one test are not reused by the next
    let dest;
    const suppressedEntries = [];

    function securityAlarm(mac, fields) {
      return Object.assign({
        isSecurityAlarm: () => true,
        type: 'ALARM_BRO_NOTICE',
        'p.device.mac': mac,
        'p.noticeType': 'SSL::Invalid_Server_Cert',
        'p.dest.name': dest,
      }, fields);
    }

    // the verdicts live in memory here, never in the box's redis
    let savedVerdicts;

    before(() => {
      originals.isReady = aiAdvisor.isReady;
      originals.recordSuppressed = aiAdvisor.recordSuppressed;
      originals.getSavedJudgement = aiAdvisor.getSavedJudgement;
      originals.saveJudgement = aiAdvisor.saveJudgement;
      aiAdvisor.isReady = () => true;
      aiAdvisor.recordSuppressed = async (pattern, mac, reason) => {
        suppressedEntries.push({ pattern, mac, reason });
      };
      aiAdvisor.getSavedJudgement = async (pattern) => {
        const saved = savedVerdicts.get(pattern);
        if (!saved) {
          return null;
        }
        saved.hits++;
        return saved;
      };
      aiAdvisor.saveJudgement = async (questionType, pattern, judgement) => {
        savedVerdicts.set(pattern, Object.assign({ hits: 0 }, judgement));
      };
    });

    after(() => {
      aiAdvisor.isReady = originals.isReady;
      aiAdvisor.recordSuppressed = originals.recordSuppressed;
      aiAdvisor.getSavedJudgement = originals.getSavedJudgement;
      aiAdvisor.saveJudgement = originals.saveJudgement;
    });

    beforeEach(() => {
      dest = `ai-advisor-test-${Date.now()}-${Math.floor(Math.random() * 1000)}.example.com`;
      suppressedEntries.length = 0;
      savedVerdicts = new Map();
    });

    it('gives a real verdict with its reason', async () => {
      answers = [{ verdict: 'real', reason: 'the certificate is expired on a public site' }];
      const judgement = await aiAdvisor.judgeAlarm(securityAlarm(MAC));
      expect(judgement).to.eql({ verdict: 'real', reason: 'the certificate is expired on a public site' });
    });

    it('keeps a noise alarm from the user and records it on the box', async () => {
      answers = [{ verdict: 'noise', reason: 'a printer on the LAN with its own certificate' }];
      const judgement = await aiAdvisor.judgeAlarm(securityAlarm(MAC));
      expect(judgement.verdict).to.equal('noise');
      expect(suppressedEntries).to.have.lengthOf(1);
      expect(suppressedEntries[0].mac).to.equal(MAC);
      expect(suppressedEntries[0].reason).to.equal('a printer on the LAN with its own certificate');
    });

    it('reuses the verdict for the same pattern on another device without asking again', async () => {
      answers = [{ verdict: 'noise', reason: 'harmless' }];
      await aiAdvisor.judgeAlarm(securityAlarm(MAC));
      const judgement = await aiAdvisor.judgeAlarm(securityAlarm('AA:BB:CC:00:00:09'));
      expect(judgement.verdict).to.equal('noise');
      expect(calls).to.have.lengthOf(1);
      expect(savedVerdicts.get(aiAdvisor.getAlarmPattern(securityAlarm(MAC))).hits).to.equal(1);
    });

    it('asks again for another destination', async () => {
      answers = [{ verdict: 'noise', reason: 'harmless' }, { verdict: 'real', reason: 'bad' }];
      await aiAdvisor.judgeAlarm(securityAlarm(MAC));
      const judgement = await aiAdvisor.judgeAlarm(securityAlarm(MAC, { 'p.dest.name': `other-${dest}` }));
      expect(judgement.verdict).to.equal('real');
      expect(calls).to.have.lengthOf(2);
    });

    it('asks once for alarms of one pattern that come together', async () => {
      answers = [{ verdict: 'real', reason: 'scan' }];
      const judgements = await Promise.all([
        aiAdvisor.judgeAlarm(securityAlarm(MAC)),
        aiAdvisor.judgeAlarm(securityAlarm(MAC)),
        aiAdvisor.judgeAlarm(securityAlarm('AA:BB:CC:00:00:09')),
      ]);
      expect(calls).to.have.lengthOf(1);
      for (const judgement of judgements) {
        expect(judgement.verdict).to.equal('real');
      }
    });

    it('raises the alarm as it is when the LLM gives no answer', async () => {
      answers = [busy(false)];
      const judgement = await aiAdvisor.judgeAlarm(securityAlarm(MAC));
      expect(judgement.verdict).to.equal('unanswered');
      expect(savedVerdicts.size).to.equal(0);
    });

    it('answers unanswered instead of throwing when the verdict store fails', async () => {
      const getSavedJudgement = aiAdvisor.getSavedJudgement;
      aiAdvisor.getSavedJudgement = async () => {
        throw new Error('redis down');
      };
      try {
        const judgement = await aiAdvisor.judgeAlarm(securityAlarm(MAC));
        expect(judgement.verdict).to.equal('unanswered');
      } finally {
        aiAdvisor.getSavedJudgement = getSavedJudgement;
      }
    });

    it('judges each security alarm once, and leaves ACA alarms to the ACA judge', () => {
      expect(aiAdvisor.shouldJudgeAlarm(securityAlarm(MAC))).to.be.true;
      expect(aiAdvisor.shouldJudgeAlarm(securityAlarm(MAC, { 'p.ai.verdict': 'real' }))).to.be.false;
      expect(aiAdvisor.shouldJudgeAlarm(securityAlarm(MAC, { type: 'ALARM_ACA' }))).to.be.false;
      expect(aiAdvisor.shouldJudgeAlarm(securityAlarm(MAC, { isSecurityAlarm: () => false }))).to.be.false;
    });

    it('no longer lets an LLM write an alarm exception', async () => {
      const mute = { layer: 'alarm', reason: 'x', match: { type: 'ALARM_BRO_NOTICE', 'p.device.mac': MAC } };
      const records = await aiRuleManager.applyRules([mute], { source: 'device_review', device: MAC });
      expect(records).to.have.lengthOf(0);
    });
  });

  describe('judging a finding before it is alarmed on', () => {
    // the verdicts and the kept-back findings live in memory here, never in the box's redis
    let savedVerdicts, suppressed;

    function findingContext(mac, deviceType, fields) {
      return {
        finding: Object.assign({ type: 'exec_download', dst: '45.89.230.17', dst_p: 80, domain: 'files.example.net' }, fields),
        device: { id: mac, type: deviceType, name: 'camera', alarmFields: { 'p.device.ip': '192.168.1.12' } },
        learned: {}, cloud: {}, summary: {},
      };
    }

    before(() => {
      originals.getSavedJudgement = aiAdvisor.getSavedJudgement;
      originals.saveJudgement = aiAdvisor.saveJudgement;
      originals.recordSuppressed2 = aiAdvisor.recordSuppressed;
      aiAdvisor.getSavedJudgement = async (pattern) => savedVerdicts.get(pattern) || null;
      aiAdvisor.saveJudgement = async (questionType, pattern, judgement) => {
        savedVerdicts.set(pattern, Object.assign({ hits: 0 }, judgement));
      };
      aiAdvisor.recordSuppressed = async (pattern, mac, reason) => {
        suppressed.push({ pattern, mac, reason });
      };
    });

    after(() => {
      aiAdvisor.getSavedJudgement = originals.getSavedJudgement;
      aiAdvisor.saveJudgement = originals.saveJudgement;
      aiAdvisor.recordSuppressed = originals.recordSuppressed2;
    });

    beforeEach(() => {
      savedVerdicts = new Map();
      suppressed = [];
    });

    it('asks once and reuses the verdict for another device of the same type', async () => {
      answers = [{ verdict: 'real', reason: 'a camera fetching a program' }];
      const first = await aiAdvisor.judgeFinding(findingContext(MAC, 'camera'), { name: 'exec_download' });
      const second = await aiAdvisor.judgeFinding(findingContext('AA:BB:CC:00:00:09', 'camera'), { name: 'exec_download' });
      expect(first.verdict).to.equal('real');
      expect(second.verdict).to.equal('real');
      expect(calls).to.have.lengthOf(1);
      expect(calls[0].questionType).to.equal('aca_judge');
    });

    it('asks again for a device of another type', async () => {
      answers = [{ verdict: 'real', reason: 'x' }, { verdict: 'noise', reason: 'a computer updating itself' }];
      await aiAdvisor.judgeFinding(findingContext(MAC, 'camera'), { name: 'exec_download' });
      const computer = await aiAdvisor.judgeFinding(findingContext('AA:BB:CC:00:00:09', 'laptop'), { name: 'exec_download' });
      expect(computer.verdict).to.equal('noise');
      expect(calls).to.have.lengthOf(2);
      expect(suppressed).to.have.lengthOf(1);
      expect(suppressed[0].reason).to.equal('a computer updating itself');
    });

    it('answers unanswered and saves nothing when the LLM gives no answer', async () => {
      answers = [busy(false)];
      const judgement = await aiAdvisor.judgeFinding(findingContext(MAC, 'camera'), { name: 'exec_download' });
      expect(judgement.verdict).to.equal('unanswered');
      expect(savedVerdicts.size).to.equal(0);
    });

    it('names the finding pattern without the device MAC', () => {
      const pattern = aiAdvisor.getFindingPattern(findingContext(MAC, 'camera'));
      expect(pattern).to.equal('ALARM_ACA|exec_download|files.example.net|80|camera');
      expect(pattern).to.not.include(MAC);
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
