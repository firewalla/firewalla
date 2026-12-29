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

const { expect } = require('chai');
const rclient = require('../util/redis_manager.js').getRedisClient();
const AlarmManager2 = require('../alarm/AlarmManager2.js');

describe('AlarmManager2 idsToAlarmsAsync', function () {
  this.timeout(10000);
  const am2 = new AlarmManager2();
  const aid = '99990777';
  const key = `_alarm:${aid}`;
  // a blocked alarm whose rule no longer exists
  const seed = () => rclient.hmsetAsync(key, { aid, type: 'ALARM_NEW_DEVICE', timestamp: '1', alarmTimestamp: '1', state: 'active',
    'p.device.mac': '02:00:00:C0:DE:77', result: 'block', result_method: 'manual', result_policy: '99990777' });

  beforeEach(seed);
  after(() => rclient.unlinkAsync(key));

  it('should leave a stale result in place when asked to read only', async () => {
    const [alarm] = await am2.idsToAlarmsAsync([aid], false, false);
    expect(alarm.aid).to.equal(aid);
    expect(await rclient.hgetAsync(key, 'result_policy')).to.equal('99990777');
  });

  it('should still clear a stale result by default', async () => {
    await am2.idsToAlarmsAsync([aid]);
    expect(await rclient.hgetAsync(key, 'result_policy')).to.equal(null);
  });
});
