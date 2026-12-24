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

const chai = require('chai');
const expect = chai.expect;

const AlarmSensor = require('../sensor/AlarmSensor.js');
const AlarmManager2 = require('../alarm/AlarmManager2.js');
const pclient = require('../util/redis_manager.js').getPublishClient();

describe('AlarmSensor alarm:create', function () {
  const am2 = new AlarmManager2();
  const sensor = new AlarmSensor({});
  let published, syncOn, origSync, origPublish;

  // nothing reaches redis: no feature flag is written and no alarm is created
  beforeEach(() => {
    published = [];
    origSync = am2.isAlarmSyncMspEnabled;
    origPublish = pclient.publishAsync;
    am2.isAlarmSyncMspEnabled = () => syncOn;
    pclient.publishAsync = async (channel, message) => { published.push([channel, JSON.parse(message)]); };
  });

  afterEach(() => {
    am2.isAlarmSyncMspEnabled = origSync;
    pclient.publishAsync = origPublish;
  });

  // what the MSP sends for a daily report: every key the alarm requires
  const mspAlarm = {
    type: 'customized_msp', 'p.notif.title': '2 things to look at', 'p.notif.message': 'Unknown device hit a trojan site',
    'p.msp.ext.type': 'daily_report', 'p.msp.ext.id': 'edaa5e71-f227-4ab0-bfb1-0d869fd99939',
  };

  it('passes an MSP alarm on to be created with MSP alarm sync off', async () => {
    syncOn = false;
    const data = { ...mspAlarm };
    expect(await sensor.createAlarm(data)).to.eql({ ok: true });
    expect(published).to.eql([['alarm:create', data]]);
  });

  it('still refuses any other alarm with MSP alarm sync off', async () => {
    syncOn = false;
    for (const data of [{ type: 'weak_password' }, { type: 'customized_security' }, { type: 'ALARM_CUSTOMIZED_MSP' }, { type: 1 }, {}, undefined]) {
      expect(await sensor.createAlarm(data)).to.eql({ err: 'alarm sync msp disabled' });
    }
    expect(published).to.eql([]);
  });

  it('drops an aid sent in the message', async () => {
    syncOn = true;
    expect(await sensor.createAlarm({ type: 'weak_password', aid: '1;touch /tmp/x', 'p.device.mac': 'AA:BB:CC:DD:EE:FF' })).to.eql({ ok: true });
    expect(published).to.eql([['alarm:create', { type: 'weak_password', 'p.device.mac': 'AA:BB:CC:DD:EE:FF' }]]);
  });

  it('passes any typed alarm on to be created with MSP alarm sync on', async () => {
    syncOn = true;
    expect(await sensor.createAlarm({ type: 'weak_password' })).to.eql({ ok: true });
    expect(await sensor.createAlarm({ ...mspAlarm })).to.eql({ ok: true });
    expect(await sensor.createAlarm({})).to.eql({ err: 'must specify alarm type' });
    expect(published.map(p => p[1].type)).to.eql(['weak_password', 'customized_msp']);
  });
});

describe('Alarm onGenerated', function () {
  const fs = require('fs');
  const os = require('os');
  const path = require('path');
  const f = require('../net2/Firewalla.js');
  const Alarm = require('../alarm/Alarm.js');
  let dir, getUserConfigFolder;

  beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'alarm-hook-'));
    fs.mkdirSync(path.join(dir, 'post_alarm_generated.d'));
    const hook = path.join(dir, 'post_alarm_generated.d', 'record');
    fs.writeFileSync(hook, `#!/bin/sh\nprintf '%s' "$ALARM_ID" > ${dir}/seen\n`);
    fs.chmodSync(hook, 0o755);
    getUserConfigFolder = f.getUserConfigFolder;
    f.getUserConfigFolder = () => dir;
  });

  afterEach(() => {
    f.getUserConfigFolder = getUserConfigFolder;
    fs.rmSync ? fs.rmSync(dir, { recursive: true, force: true }) : require('child_process').execFileSync('rm', ['-rf', dir]);
  });

  it('passes the aid to the hooks as ALARM_ID and runs nothing in it', async () => {
    const alarm = new Alarm.Alarm('ALARM_WEAK_PASSWORD', Date.now() / 1000, 'device', {});
    alarm.aid = `1; touch ${dir}/pwned`;
    await alarm.onGenerated();
    expect(fs.readFileSync(path.join(dir, 'seen'), 'utf8')).to.equal(alarm.aid);
    expect(fs.existsSync(path.join(dir, 'pwned'))).to.equal(false);
  });
});
