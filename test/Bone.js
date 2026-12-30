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
const http = require('http');
const zlib = require('zlib');

const tokenManager = require('../util/FWTokenManager.js');
const boneAPITimeSeries = require('../util/TimeSeries.js').getBoneAPITimeSeries();

const bonePath = require.resolve('../lib/Bone.js');

describe('Bone hashsetAsync with a compressed answer', function () {
  this.timeout(10000);

  const text = JSON.stringify(Array.from({ length: 2000 }, (v, i) => `2001:db8:${i.toString(16)}::/48`));
  const half = content => content.slice(0, Math.floor(content.length / 2));

  let Bone, cached, savedRecordHit, server, requests;

  before(async () => {
    // a copy of the module for this file only, so the endpoint and the token set here reach no other test file
    cached = require.cache[bonePath];
    delete require.cache[bonePath];
    Bone = require(bonePath);
    // the module reads its endpoint from redis when it loads; that read has to finish before setEndpoint()
    await Bone.checkCloud();

    // hashsetAsync does nothing without a cloud token, and only a box has one
    const verify = tokenManager.verify;
    tokenManager.verify = () => ({ exp: Math.floor(Date.now() / 1000) + 3600 });
    Bone.setToken('test-token');
    tokenManager.verify = verify;

    // keep these downloads out of the cloud API usage counters in redis
    savedRecordHit = boneAPITimeSeries.recordHit;
    boneAPITimeSeries.recordHit = () => { };

    // the hashset id picks the answer: "gzip" in it compresses the body, "test:cut" sends half of it
    server = http.createServer((req, res) => {
      const id = req.url.slice(req.url.lastIndexOf('/') + 1);
      requests.push({ id, acceptEncoding: req.headers['accept-encoding'] });
      const compressed = id.includes('gzip');
      const body = compressed ? zlib.gzipSync(text) : Buffer.from(text);
      const headers = { 'Content-Length': body.length };
      if (compressed) headers['Content-Encoding'] = 'gzip';
      res.writeHead(200, headers);
      if (!id.startsWith('test:cut')) return res.end(body);
      res.write(half(body));
      setTimeout(() => res.socket.destroy(), 50);
    });
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    Bone.setEndpoint(`http://127.0.0.1:${server.address().port}`);
  });

  after(() => {
    server.close();
    boneAPITimeSeries.recordHit = savedRecordHit;
    if (cached) require.cache[bonePath] = cached;
    else delete require.cache[bonePath];
  });

  beforeEach(() => {
    requests = [];
  });

  it('should ask for a compressed answer and return the full text of a gzip answer', async () => {
    expect(await Bone.hashsetAsync('test:gzip')).to.equal(text);
    expect(requests).to.have.lengthOf(1);
    expect(requests[0].acceptEncoding).to.equal('gzip, deflate');
  });

  it('should return the same text from a plain answer', async () => {
    expect(await Bone.hashsetAsync('test:plain')).to.equal(text);
    expect(requests).to.have.lengthOf(1);
  });

  it('should reject a gzip answer that is cut half way, after one try', async () => {
    let error;
    try {
      await Bone.hashsetAsync('test:cut-gzip');
    } catch (err) {
      error = err;
    }
    expect(error).to.be.an.instanceof(Error);
    // the hashset id and nothing else: the URL of a download can be a signed one
    expect(error.message).to.equal('incomplete compressed answer for hashset test:cut-gzip');
    expect(requests).to.have.lengthOf(1);
  });

  it('should leave a plain answer that is cut half way to the request library', async () => {
    // Node 12 hands out the part that arrived, Node 24 fails the request before the check is reached
    let body, error;
    try {
      body = await Bone.hashsetAsync('test:cut-plain', { maxAttempts: 1 });
    } catch (err) {
      error = err;
    }
    if (error) expect(error.message).to.not.include('incomplete compressed answer');
    else expect(body).to.equal(half(text));
    expect(requests).to.have.lengthOf(1);
  });
});
