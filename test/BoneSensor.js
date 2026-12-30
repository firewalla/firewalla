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

const loggerManager = require('../net2/LoggerManager.js');
const Bone = require('../lib/Bone.js');
const BoneSensor = require('../sensor/BoneSensor.js');
const rclient = require('../util/redis_manager.js').getRedisClient();
const pclient = require('../util/redis_manager.js').getPublishClient();

const KEY = 'sys:bone:config:features';
const CHANNEL = 'config:hashset:updated';

describe('BoneSensor loadHashsetConfig', () => {
  const config = JSON.stringify({ example_feature: { enabled: true } });
  const sensor = new BoneSensor();

  let saved, answer, sets, published;

  before(() => {
    saved = {
      hashsetAsync: Bone.hashsetAsync,
      setAsync: rclient.setAsync,
      publishAsync: pclient.publishAsync,
      level: loggerManager.loggers['BoneSensor'].effectiveLogLevel,
    };
    Bone.hashsetAsync = async () => answer;
    // every process on a box reads this key and this channel, so the test records the writes and sends nothing
    rclient.setAsync = async (key, ...args) =>
      key === KEY ? sets.push(args) : saved.setAsync.call(rclient, key, ...args);
    pclient.publishAsync = async (channel, ...args) =>
      channel === CHANNEL ? published.push(args) : saved.publishAsync.call(pclient, channel, ...args);
    loggerManager.setLogLevel('BoneSensor', 'none');
  });

  after(() => {
    Bone.hashsetAsync = saved.hashsetAsync;
    rclient.setAsync = saved.setAsync;
    pclient.publishAsync = saved.publishAsync;
    loggerManager.loggers['BoneSensor'].effectiveLogLevel = saved.level;
  });

  beforeEach(() => {
    sets = [];
    published = [];
  });

  it('should not store or publish a config that does not parse', async () => {
    answer = config.slice(0, config.length / 2);
    await sensor.loadHashsetConfig();
    expect(sets).to.deep.equal([]);
    expect(published).to.deep.equal([]);
  });

  it('should store and publish a config that parses, once', async () => {
    answer = config;
    await sensor.loadHashsetConfig();
    expect(sets).to.deep.equal([[config]]);
    expect(published).to.deep.equal([[config]]);
  });
});
