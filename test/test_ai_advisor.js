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
const HostManager = require('../net2/HostManager.js');
const AM2 = require('../alarm/AlarmManager2.js');
const DeviceReviewPlugin = require('../sensor/DeviceReviewPlugin.js');

const MAC = 'AA:BB:CC:00:00:01';
const COOLDOWN_MS = 200;

function alarmMeta() {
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
    aiAdvisor.getSettings = () => ({ timeout: 55, cooldownMs: COOLDOWN_MS });
    bone.fingerReason = async (type, meta) => {
      const call = { type: type, meta: meta, start: Date.now() };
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
      const answer = await aiAdvisor.ask('alarm_judge', alarmMeta(), MAC, 55);
      expect(answer.verdict).to.equal('noise');
      expect(calls).to.have.lengthOf(2);
      expect(calls[1].start - calls[0].end).to.be.at.least(COOLDOWN_MS - 5);
    });

    it('gives up at once on a busy answer without a cooldown, the quota is used up', async () => {
      answers = [busy(false), { verdict: 'noise', rules: [] }];
      const answer = await aiAdvisor.ask('alarm_judge', alarmMeta(), MAC, 55);
      expect(answer).to.be.null;
      expect(calls).to.have.lengthOf(1);
    });

    it('gives up after three cooldown answers in a row', async () => {
      answers = [busy(true), busy(true), busy(true), { verdict: 'noise', rules: [] }];
      const answer = await aiAdvisor.ask('alarm_judge', alarmMeta(), MAC, 55);
      expect(answer).to.be.null;
      expect(calls).to.have.lengthOf(3);
    });

    it('sends questions of any type one at a time, a cooldown apart', async () => {
      await Promise.all([
        aiAdvisor.ask('alarm_judge', alarmMeta(), MAC, 55),
        aiAdvisor.ask('alarm_judge', alarmMeta(), MAC, 55),
        aiAdvisor.ask('device_review', { summary: { device: { mac: MAC }, existingRules: [] } }, MAC, 55),
      ]);
      expect(calls.map((call) => call.type)).to.have.members(['alarm_judge', 'alarm_judge', 'device_review']);
      for (let i = 1; i < calls.length; i++) {
        expect(calls[i].start - calls[i - 1].end).to.be.at.least(COOLDOWN_MS - 5);
      }
    });

    it('returns null for an answer the cloud reports as an error', async () => {
      answers = [{ error: 'the model gave no readable answer' }];
      const answer = await aiAdvisor.ask('alarm_judge', alarmMeta(), MAC, 55);
      expect(answer).to.be.null;
    });
  });

  describe('what goes to the cloud', () => {
    it('leaves out who and where the device is, and hashes its MAC', async () => {
      await aiAdvisor.ask('alarm_judge', alarmMeta(), MAC, 55);
      const sent = calls[0].meta;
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
      const answer = await aiAdvisor.ask('alarm_judge', alarmMeta(), MAC, 55);
      expect(answer.rules[0].match['p.device.mac']).to.equal(MAC);
    });

    it('does not change the meta the caller passed in', async () => {
      const meta = alarmMeta();
      await aiAdvisor.ask('alarm_judge', meta, MAC, 55);
      expect(meta.alarm['p.device.name']).to.equal("Wei's iPhone");
      expect(meta.alarm['p.device.mac']).to.equal(MAC);
    });
  });
});

describe('DeviceReviewPlugin picking devices', function () {
  this.timeout(10000);

  const hostManager = new HostManager();
  const am2 = new AM2();
  const originals = {};

  before(() => {
    originals.getActiveHosts = hostManager.getActiveHosts;
    originals.loadRecentAlarmsAsync = am2.loadRecentAlarmsAsync;
    originals.getAsync = rclient.getAsync;
    originals.llenAsync = rclient.llenAsync;
    originals.lrangeAsync = rclient.lrangeAsync;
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
