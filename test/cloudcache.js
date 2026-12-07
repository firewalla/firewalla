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
const fs = require('fs');
const zlib = require('zlib');
const crypto = require('crypto');

const loggerManager = require('../net2/LoggerManager.js');
const bone = require('../lib/Bone.js');
const cc = require('../extension/cloudcache/cloudcache.js');

const sha256 = content => crypto.createHash('sha256').update(content).digest('hex');
const NAME = 'test:cloudcache:unzip';

describe('cloudcache download integrity and unzip', function () {
  this.timeout(30000);

  let savedHashset, savedLevel, cloud, calls;

  // what the cloud serves for the test key: its body and its metadata
  function serve(body, metadata) {
    cloud = { body, metadata: Object.assign({ updated: Math.floor(Date.now() / 1000), sha256sum: sha256(body) }, metadata) };
  }

  const onUpdate = (content, metadata) => calls.push({ content, metadata });
  const item = () => cc.getCacheItem(NAME);
  const stored = () => fs.existsSync(item().localCachePath) ? fs.readFileSync(item().localCachePath, 'utf8') : null;

  before(() => {
    savedHashset = bone.hashsetAsync;
    bone.hashsetAsync = async (id) => {
      if (id === `metadata:${NAME}`) return JSON.stringify(cloud.metadata);
      if (id === NAME) return cloud.body;
      return savedHashset(id);
    };
    savedLevel = loggerManager.loggers['Cloudcache'].effectiveLogLevel;
    loggerManager.setLogLevel('Cloudcache', 'none');
  });

  after(() => {
    bone.hashsetAsync = savedHashset;
    loggerManager.loggers['Cloudcache'].effectiveLogLevel = savedLevel;
  });

  beforeEach(() => {
    calls = [];
  });

  afterEach(async () => {
    const cacheItem = item();
    if (cacheItem) await cacheItem.cleanUp();
    await cc.disableCache(NAME);
  });

  describe('download', () => {
    it('should store and hand out a body that matches its metadata', async () => {
      serve('some text content');
      await cc.enableCache(NAME, onUpdate);
      expect(stored()).to.equal('some text content');
      expect(calls).to.have.lengthOf(1);
      expect(calls[0].content).to.equal('some text content');
      expect(calls[0].metadata.sha256sum).to.equal(sha256('some text content'));
    });

    it('should not store a first body that does not match its metadata', async () => {
      serve('some text content', { sha256sum: sha256('something else') });
      await cc.enableCache(NAME, onUpdate);
      expect(stored()).to.equal(null);
      expect(fs.existsSync(item().localMetadataPath)).to.equal(false);
      expect(calls.filter(c => c.content)).to.have.lengthOf(0);
    });

    it('should keep the stored copy when a newer body does not match its metadata', async () => {
      serve('version one');
      await cc.enableCache(NAME, onUpdate);
      serve('version two, damaged on the way', { updated: Math.floor(Date.now() / 1000) + 10, sha256sum: sha256('version two') });
      await item().download();
      expect(stored()).to.equal('version one');
      expect(calls).to.have.lengthOf(1);

      // a restart with the same bad download still starts from the stored copy
      calls = [];
      await cc.enableCache(NAME, onUpdate);
      expect(calls).to.have.lengthOf(1);
      expect(calls[0].content).to.equal('version one');
      expect(calls[0].metadata.sha256sum).to.equal(sha256('version one'));

      // and the good body is taken once the cloud serves it
      calls = [];
      serve('version two', { updated: Math.floor(Date.now() / 1000) + 10 });
      await item().download();
      expect(stored()).to.equal('version two');
      expect(calls).to.have.lengthOf(1);
      expect(calls[0].content).to.equal('version two');
    });
  });

  describe('unzip', () => {
    const data = Buffer.from('binary \u0000\u0001\u0002 data that is compressed in the cloud '.repeat(50), 'latin1');
    const gzipBody = zlib.gzipSync(data).toString('base64');
    const zlibBody = zlib.deflateSync(data).toString('base64');

    it('should hand out the unzipped data of a gzip body', async () => {
      serve(gzipBody);
      await cc.enableCache(NAME, onUpdate, { unzip: 'gzip' });
      expect(calls).to.have.lengthOf(1);
      expect(Buffer.isBuffer(calls[0].content)).to.equal(true);
      expect(calls[0].content.equals(data)).to.equal(true);
      expect(stored()).to.equal(gzipBody); // the cache file keeps the body as served
    });

    it('should hand out the unzipped data of a zlib body', async () => {
      serve(zlibBody);
      await cc.enableCache(NAME, onUpdate, { unzip: 'zlib' });
      expect(calls).to.have.lengthOf(1);
      expect(calls[0].content.equals(data)).to.equal(true);
    });

    it('should hand out nothing when the body is in the other format', async () => {
      serve(zlibBody);
      await cc.enableCache(NAME, onUpdate, { unzip: 'gzip' });
      expect(calls).to.have.lengthOf(0);
      await item().cleanUp();
      serve(gzipBody);
      await cc.enableCache(NAME, onUpdate, { unzip: 'zlib' });
      expect(calls).to.have.lengthOf(0);
    });

    it('should refuse a format it does not know', async () => {
      serve(gzipBody);
      let error = null;
      await cc.enableCache(NAME, onUpdate, { unzip: 'brotli' }).catch(err => { error = err; });
      expect(error).to.be.an('error');
      expect(cc.getCacheItem(NAME)).to.equal(undefined);
    });

    it('should hand out the body as served without the option', async () => {
      serve(gzipBody);
      await cc.enableCache(NAME, onUpdate);
      expect(calls).to.have.lengthOf(1);
      expect(calls[0].content).to.equal(gzipBody);
    });

    it('should accept unzipped data that matches sha256sumOrigin', async () => {
      serve(gzipBody, { sha256sumOrigin: sha256(data) });
      await cc.enableCache(NAME, onUpdate, { unzip: 'gzip' });
      expect(calls).to.have.lengthOf(1);
      expect(calls[0].content.equals(data)).to.equal(true);
      expect(calls[0].metadata.sha256sumOrigin).to.equal(sha256(data));
    });

    it('should hand out nothing when the unzipped data does not match sha256sumOrigin', async () => {
      serve(gzipBody, { sha256sumOrigin: sha256('other data') });
      await cc.enableCache(NAME, onUpdate, { unzip: 'gzip' });
      expect(calls).to.have.lengthOf(0);
      let error = null;
      await item().download(true).catch(err => { error = err; });
      expect(error).to.be.an('error');
      expect(error.message).to.include('sha256sumOrigin');
      expect(calls).to.have.lengthOf(0);
    });

    it('should hand out nothing when the body cannot be unzipped', async () => {
      for (const body of ['plain text, not compressed', Buffer.from('not zipped bytes').toString('base64'),
        gzipBody.slice(0, gzipBody.length - 12)]) {
        serve(body, { updated: Math.floor(Date.now() / 1000) + calls.length });
        await cc.enableCache(NAME, onUpdate, { unzip: 'gzip' });
        expect(calls, body.slice(0, 16)).to.have.lengthOf(0);
        await item().cleanUp();
      }
    });

    it('should hand out an update on a later run when its unzip failed the first time', async () => {
      serve(gzipBody);
      await cc.enableCache(NAME, onUpdate, { unzip: 'gzip' });
      expect(calls).to.have.lengthOf(1);

      const newer = Buffer.from('a newer version of the data');
      const newerBody = zlib.gzipSync(newer).toString('base64');
      serve(newerBody, { updated: Math.floor(Date.now() / 1000) + 10 });
      const unzipContent = item().unzipContent;
      item().unzipContent = async () => { throw new Error('out of memory'); };
      let error = null;
      await item().download().catch(err => { error = err; });
      expect(error).to.be.an('error');
      expect(stored()).to.equal(newerBody); // downloaded and stored, only not handed out
      expect(calls).to.have.lengthOf(1);

      // nothing new in the cloud on the next run: the stored content is unzipped again
      item().unzipContent = unzipContent;
      await item().download();
      expect(calls).to.have.lengthOf(2);
      expect(calls[1].content.equals(newer)).to.equal(true);

      // and only once
      await item().download();
      expect(calls).to.have.lengthOf(2);
    });

    it('should keep trying on every run while the unzip keeps failing', async () => {
      serve(gzipBody, { sha256sumOrigin: sha256('other data') });
      await cc.enableCache(NAME, onUpdate, { unzip: 'gzip' });
      for (let run = 0; run < 3; run++) {
        let error = null;
        await item().download().catch(err => { error = err; });
        expect(error, `run ${run}`).to.be.an('error');
      }
      expect(calls).to.have.lengthOf(0);
    });

    it('should unzip again for every later update', async () => {
      serve(gzipBody);
      await cc.enableCache(NAME, onUpdate, { unzip: 'gzip' });
      const newer = Buffer.from('a newer version of the data');
      serve(zlib.gzipSync(newer).toString('base64'), { updated: Math.floor(Date.now() / 1000) + 10, sha256sumOrigin: sha256(newer) });
      await item().download();
      expect(calls).to.have.lengthOf(2);
      expect(calls[1].content.equals(newer)).to.equal(true);
    });
  });
});
