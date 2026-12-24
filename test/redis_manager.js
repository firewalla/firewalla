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
const redis = require('redis');
require('../util/redis_manager.js');

// needs a redis server on the default port
describe('RedisClient.pipelineAndLog', function () {
  this.timeout(5000);

  const key = 'test:pipelineAndLog';
  let client;

  beforeEach(async () => {
    client = redis.createClient();
    client.on('error', () => {});
    await client.delAsync(key);
  });

  afterEach(async () => {
    await client.delAsync(key);
    client.quit();
  });

  const reject = promise => promise.then(() => { throw new Error('should have been rejected'); }, err => err);

  for (const transaction of [false, true]) {
    describe(`transaction = ${transaction}`, () => {
      it('returns results in the order of commands', async () => {
        const results = await client.pipelineAndLog([['hset', key, 'a', '1'], ['hgetall', key], ['hgetall', `${key}:none`]], transaction);
        expect(results).to.deep.equal([1, { a: '1' }, null]);
      });

      it('accepts an empty list', async () => {
        expect(await client.pipelineAndLog([], transaction)).to.deep.equal([]);
      });

      it('leaves a run-time error in its slot and runs the other commands', async () => {
        const results = await client.pipelineAndLog([['set', key, '1'], ['hgetall', key], ['incr', key]], transaction);
        expect(results[0]).to.equal('OK');
        expect(results[1]).to.be.an.instanceof(Error);
        expect(results[2]).to.equal(2);
      });

      it('rejects when the connection is lost', async () => {
        const pending = reject(client.pipelineAndLog([['get', key], ['get', key]], transaction));
        client.stream.destroy();
        expect(await pending).to.be.an.instanceof(redis.AbortError);
      });
    });
  }

  // redis refuses a wrong argument count before it runs the command
  it('runs the other commands when one is refused', async () => {
    const results = await client.pipelineAndLog([['set', key, '1'], ['hget', key]]);
    expect(results[0]).to.equal('OK');
    expect(results[1]).to.be.an.instanceof(Error);
  });

  it('runs nothing in a transaction when one command is refused', async () => {
    const err = await reject(client.pipelineAndLog([['set', key, '1'], ['hget', key]], true));
    expect(err.code).to.equal('EXECABORT');
    expect(await client.getAsync(key)).to.equal(null);
  });
});
