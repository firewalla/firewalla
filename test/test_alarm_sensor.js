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
