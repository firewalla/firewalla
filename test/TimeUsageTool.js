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

const { expect } = require('chai');
const _ = require('lodash');
const proxyquire = require('proxyquire');

// keeps redis keys in memory and records every key that is read through a pipeline
class FakeRedis {
  constructor() {
    this.data = {};
    this.reads = [];
    this.batchSizes = [];
    this.failOn = null;
  }

  async hgetAsync() { return null; }

  async pipelineAndLog(commands) {
    this.batchSizes.push(commands.length);
    return commands.map(([command, key]) => {
      this.reads.push(key);
      if (key === this.failOn) return new Error('WRONGTYPE');
      return this.data[key] || (command === 'smembers' ? [] : null);
    });
  }
}

const redis = new FakeRedis();
const TimeUsageTool = proxyquire('../flow/TimeUsageTool.js', {
  '../util/redis_manager.js': { getRedisClient: () => redis, '@noCallThru': true },
  '../net2/Firewalla.js': { isMain: () => false, isApi: () => false, '@noCallThru': true },
  '../net2/SysManager.js': { getTimezone: () => 'UTC', '@noCallThru': true },
});

describe('TimeUsageTool.getAppTimeUsageStats', () => {
  const mac1 = '00:00:5E:00:53:01';
  const mac2 = '00:00:5E:00:53:02';
  const tag = 'tag:9999';
  const begin = 1767225600; // 2026-01-01 00:00:00 UTC
  const end = begin + 86400;
  const hour = h => begin + h * 3600;
  const apps = ['appA', 'appB'];

  const use = (mac, app, h, min) => {
    const assocKey = `assoc:${tag}:${hour(h)}`;
    const deviceKey = `timeUsage:${mac}@${tag}:app:${app}:${hour(h)}`;
    const tagKey = `timeUsage:${tag}:app:${app}:${hour(h)}`;
    redis.data[assocKey] = _.union(redis.data[assocKey], [mac]);
    redis.data[deviceKey] = Object.assign({}, redis.data[deviceKey], { [min]: '1' });
    redis.data[tagKey] = Object.assign({}, redis.data[tagKey], { [min]: String(Number(_.get(redis.data, [tagKey, min], 0)) + 1) });
  };

  beforeEach(() => {
    redis.data = {};
    redis.reads = [];
    redis.batchSizes = [];
    redis.failOn = null;
  });

  it('reads no usage of a tag without associated devices, and still returns every app and slot', async () => {
    const stats = await TimeUsageTool.getAppTimeUsageStats(tag, null, apps, begin, end, 'hour');
    expect(redis.reads.filter(k => k.startsWith('timeUsage:'))).to.deep.equal([]);
    expect(Object.keys(stats.appTimeUsage)).to.have.members(apps);
    for (const app of apps) {
      expect(Object.keys(stats.appTimeUsage[app].slots)).to.have.lengthOf(24);
      expect(stats.appTimeUsage[app]).to.include({ category: 'none', totalMins: 0, uniqueMins: 0 });
      expect(stats.appTimeUsage[app].devices).to.deep.equal({});
    }
  });

  it('reads usage of associated hours and devices only', async () => {
    use(mac1, 'appA', 3, 10);
    use(mac1, 'appA', 3, 11);
    use(mac2, 'appA', 3, 11);
    use(mac2, 'appB', 5, 0);
    const stats = await TimeUsageTool.getAppTimeUsageStats(tag, null, apps, begin, end, 'hour');

    expect(redis.reads.filter(k => k.startsWith('timeUsage:'))).to.have.members([
      `timeUsage:${tag}:app:appA:${hour(3)}`,
      `timeUsage:${tag}:app:appB:${hour(3)}`,
      `timeUsage:${tag}:app:appA:${hour(5)}`,
      `timeUsage:${tag}:app:appB:${hour(5)}`,
      `timeUsage:${mac1}@${tag}:app:appA:${hour(3)}`,
      `timeUsage:${mac2}@${tag}:app:appA:${hour(3)}`,
      `timeUsage:${mac2}@${tag}:app:appB:${hour(5)}`,
    ]);

    const min = hour(3) + 600;
    expect(stats.appTimeUsage.appA).to.include({ totalMins: 3, uniqueMins: 2 });
    expect(stats.appTimeUsage.appA.slots[hour(3)]).to.deep.equal({ totalMins: 3, uniqueMins: 2 });
    expect(stats.appTimeUsage.appA.devices).to.deep.equal({
      [mac1]: { intervals: [{ begin: min, end: min + 60 }], totalMins: 2, uniqueMins: 2 },
      [mac2]: { intervals: [{ begin: min + 60, end: min + 60 }], totalMins: 1, uniqueMins: 1 },
    });
    expect(Object.keys(stats.appTimeUsage.appB.devices)).to.deep.equal([mac2]);
    expect(stats.appTimeUsageTotal).to.include({ totalMins: 4, uniqueMins: 3 });
  });

  it('reads the keys of a device once, in every hour', async () => {
    redis.data[`timeUsage:${mac1}@${tag}:app:appA:${hour(3)}`] = { 10: '1', 11: '0' };
    const stats = await TimeUsageTool.getAppTimeUsageStats(mac1, tag, apps, begin, end, 'hour', true);
    expect(redis.reads).to.have.lengthOf(48);
    expect(_.uniq(redis.reads)).to.have.lengthOf(48);
    expect(stats.appTimeUsage.appA.devices).to.deep.equal({
      [mac1]: { intervals: [{ begin: hour(3) + 600, end: hour(3) + 600 }], totalMins: 1, uniqueMins: 1 },
    });
  });

  it('does not read device usage when intervals are not requested', async () => {
    use(mac1, 'appA', 3, 10);
    const stats = await TimeUsageTool.getAppTimeUsageStats(tag, null, apps, begin, end, 'hour', false, true, false);
    expect(redis.reads.filter(k => k.includes(mac1))).to.deep.equal([]);
    expect(stats.appTimeUsage.appA).to.include({ totalMins: 1, uniqueMins: 1 });
    expect(stats.appTimeUsage.appA.devices).to.deep.equal({});
  });

  it('sends at most 500 reads in one pipeline', async () => {
    const manyApps = _.range(30).map(i => `app${i}`);
    await TimeUsageTool.getAppTimeUsageStats(mac1, null, manyApps, begin, end, 'hour', true);
    expect(redis.batchSizes).to.deep.equal([500, 220]);
  });

  it('rejects when a read fails', async () => {
    redis.failOn = `timeUsage:${mac1}:app:appA:${hour(0)}`;
    const err = await TimeUsageTool.getAppTimeUsageStats(mac1, null, apps, begin, end, 'hour', true).then(() => null, e => e);
    expect(err).to.be.an('error');
  });
});
