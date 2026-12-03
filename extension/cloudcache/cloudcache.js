/*    Copyright 2021 Firewalla INC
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

const fs = require('fs');
const Promise = require('bluebird');
Promise.promisifyAll(fs);

const jsonfile = require('jsonfile');
const jsonReadFileAsync = Promise.promisify(jsonfile.readFile);
const jsonWriteFileAsync = Promise.promisify(jsonfile.writeFile);

const f = require('../../net2/Firewalla.js');
const cacheFolder = `${f.getRuntimeInfoFolder()}/cache`;
const log = require('../../net2/logger.js')(__filename);
const bone = require("../../lib/Bone.js");
const rclient = require('../../util/redis_manager.js').getRedisClient();
const sclient = require('../../util/redis_manager.js').getSubscriptionClient();
const config = require('../../net2/config.js').getConfig();
const crypto = require('crypto');
const uuid = require('uuid');
const zlib = require('zlib');
const { promisify } = require('util');
// by the format the cloud compressed the content with
const unzipFunctions = { gzip: promisify(zlib.gunzip), zlib: promisify(zlib.inflate) };

const expirationDays = (config.cloudcache && config.cloudcache.expirationDays) || 30;
const _ = require('lodash');

const LOCK_TTL_SEC = 5;
const LOCK_RETRY_COUNT = 5;

let instance = null;

function getDownloadLockKey(name) {
  return `cloudcache:lock:${name}`;
}

function sha256(content) {
  return crypto.createHash('sha256').update(content).digest('hex');
}

class CloudCacheItem {
  constructor(name, unzip = null) {
    this.localCachePath = `${cacheFolder}/${name}`;
    this.localMetadataPath = `${this.localCachePath}.metadata`;
    this.cloudHashKey = name;
    this.cloudMetadataHashKey = `metadata:${name}`;
    this.name = name;
    this.unzip = unzip;
    this.updatePending = false;
  }

  async getLocalCacheContent() {
    try {
      const content = await fs.readFileAsync(this.localCachePath, 'utf8');
      return content;
    } catch (e) {
      return null;
    }
  }

  async getLocalMetadata() {
    try {
      const data = await jsonReadFileAsync(this.localMetadataPath);
      return data;
    } catch (err) {
      log.debug("Failed to load local matadata:", this.localMetadataPath);
      return null;
    }
  }

  async checkLocalCacheIntegrity(expectedSha256) {
    const content = await fs.readFileAsync(this.localCachePath).catch(err => null);
    if (!content)
      return false;
    try {
      const actualSha256 = crypto.createHash('sha256').update(content).digest('hex');
      return actualSha256 == expectedSha256;
    } catch (err) {
      log.error(`Failed to calculate local content hash for ${this.name}`, err.message);
      return false;
    }
  }

  async tryAcquireDownloadLock() {
    const lockKey = getDownloadLockKey(this.name);
    const token = uuid.v4();
    let acquired = await this.setDownloadLock(lockKey, token);

    for (let i = 0; i < LOCK_RETRY_COUNT && !acquired; i++) {
      await Promise.delay(1000);
      acquired = await this.setDownloadLock(lockKey, token);
    }

    if (!acquired) {
      log.warn(`Force releasing stale cloudcache lock for ${this.name}`);
      await rclient.delAsync(lockKey);
      acquired = await this.setDownloadLock(lockKey, token);
    }

    return { acquired, token, lockKey };
  }

  async setDownloadLock(lockKey, token) {
    const result = await rclient.setAsync(lockKey, token, 'NX', 'EX', LOCK_TTL_SEC);
    return result === 'OK';
  }

  async releaseDownloadLock(lockKey, token) {
    // await rclient.delAsync(lockKey);
    const releaseLockLua = `
      if redis.call("get", KEYS[1]) == ARGV[1] then
        return redis.call("del", KEYS[1])
      else
        return 0
      end
    `;
    try {
      await rclient.evalAsync(releaseLockLua, 1, lockKey, token);
    } catch (err) {
      log.warn(`Not released cloudcache lock ${lockKey}:`, err.message);
    }
  }

  async writeLocalCacheContent(data) {
    const tmpPath = `${this.localCachePath}.tmp.${process.pid}`;
    try {
      await fs.writeFileAsync(tmpPath, data);
      await fs.renameAsync(tmpPath, this.localCachePath);
    } catch (err) {
      await fs.unlinkAsync(tmpPath).catch(() => undefined);
      throw err;
    }
  }

  async writeLocalMetadata(metadata) {
    metadata.branch = f.getBranch();
    return jsonWriteFileAsync(this.localMetadataPath, metadata);
  }

  async getCloudMetadata() {
    try {
      const jsonString = await bone.hashsetAsync(this.cloudMetadataHashKey);
      return JSON.parse(jsonString);
    } catch (err) {
      log.error("Failed to load cloud metadata, err:", err);
      return null;
    }
  }

  async getCloudData() {
    return bone.hashsetAsync(this.cloudHashKey);
  }

  isExpired(currentTime, lastUpdateTime, expireTime) {
    if (!currentTime || !lastUpdateTime) {
      return false;
    }
    if (_.isNumber(expireTime)) {
      // never expire if expireTime is 0
      if (expireTime === 0)
        return false;
      return currentTime > expireTime;
    }
    const ageInDays = (currentTime - lastUpdateTime) / 86400;
    if (ageInDays > expirationDays) {
      return true;
    }
    return false;
  }

  async cleanUp() {
    try {
      await fs.unlinkAsync(this.localCachePath);
      await fs.unlinkAsync(this.localMetadataPath);
    } catch (e) {
      //
    }
  }

  async download(alwaysOnUpdate = false) {
    const { acquired, token, lockKey } = await this.tryAcquireDownloadLock();
    if (!acquired) {
      log.warn(`Failed to acquire cloudcache lock for ${this.name}, skip download`);
      return true;
    }

    try {
      return await this._downloadWithLock(alwaysOnUpdate);
    } finally {
      await this.releaseDownloadLock(lockKey, token);
    }
  }

  async _downloadWithLock(alwaysOnUpdate = false) {
    // return true if cache is supported on this key
    // return false if cache is not supported on this key

    let localMetadata = await this.getLocalMetadata();
    const cloudMetadata = await this.getCloudMetadata();

    // return false if cloud cache is not supported for this key.
    if (!localMetadata && (!cloudMetadata || _.isEmpty(cloudMetadata))) {
      if (this.onUpdateCallback) {
        this.onUpdateCallback(null);
      }
      return false;
    }

    const currentTime = new Date().getTime() / 1000;
    let needDownload = true;

    let localIntegrity = false;
    if (localMetadata && localMetadata.sha256sum) {
      localIntegrity = await this.checkLocalCacheIntegrity(localMetadata.sha256sum);
    }

    // cloud metadata doesn't exist.
    if (localMetadata && _.isEmpty(cloudMetadata) || !cloudMetadata.updated || !cloudMetadata.sha256sum) {
      log.info(`Invalid file ${this.name} from cloud, ignored`);
      needDownload = false;
    }

    // protect from server time screw
    if (cloudMetadata && currentTime < cloudMetadata.updated) {
      cloudMetadata.updated = currentTime;
    }

    // cloud metadata has same checksum as local one. update timestamp
    if (localMetadata && cloudMetadata &&
      localMetadata.sha256sum && cloudMetadata.sha256sum &&
      localMetadata.sha256sum === cloudMetadata.sha256sum) {
      if (localMetadata.updated < cloudMetadata.updated) {
        // localMetadata.updated will be checked later to determine if it is expired
        // in case local metadata file is updated more than 30 days ago and sha256 is still unchanged
        // need to update this variable to prevent it from being expired
        localMetadata.updated = cloudMetadata.updated;
        if (!localMetadata.sha256sumOrigin && cloudMetadata.sha256sumOrigin)
          localMetadata.sha256sumOrigin = cloudMetadata.sha256sumOrigin
        await this.writeLocalMetadata(cloudMetadata);
      }
      if (localIntegrity) {
        log.info(`skip updating, cache ${this.name} is already up to date`);
        needDownload = false;
      } else {
        log.warn(`local cache content sha256 of ${this.name} mismatches with that in local metadata, need to download from cloud`);
      }
    }

    // cloud metadata has different checksum but with older timestamp than current one.
    // Just ignore remote one. This is unlikely to occur.
    // after switching branch, an earlier ts might prevent cache from updating
    if (localMetadata && cloudMetadata &&
      localIntegrity && localMetadata.sha256sum && cloudMetadata.sha256sum &&
      localMetadata.sha256sum !== cloudMetadata.sha256sum &&
      cloudMetadata.updated < localMetadata.updated &&
      (!localMetadata.branch || localMetadata.branch == f.getBranch())
    ) {
      log.info(`cloud metadata for ${this.name} is older than local one. skip updating`);
      needDownload = false;
    }

    let localContent = null;
    let hasNewData = false;

    // download cloud data if needed.
    let cloudContent = null;
    if (needDownload && !this.isExpired(currentTime, cloudMetadata.updated, cloudMetadata.expired)) {
      log.info(`Downloading ${this.cloudHashKey}...`);
      cloudContent = await this.getCloudData();
      log.info(`Download Complete for ${this.cloudHashKey}!`);
      if (sha256(cloudContent) !== cloudMetadata.sha256sum) {
        // not stored and not handed out: the local copy stays in use and the next run downloads again
        log.error(`sha256 of ${this.name} from cloud mismatches with that in cloud metadata, ignored`);
        cloudContent = null;
      }
    }
    if (cloudContent) {
      await this.writeLocalCacheContent(cloudContent);
      await this.writeLocalMetadata(cloudMetadata);
      localContent = cloudContent;
      localMetadata = cloudMetadata;

      let updatedTime = "unknown";
      if (cloudMetadata.updated) {
        updatedTime = new Date(cloudMetadata.updated * 1000);
      }
      hasNewData = true;
      log.info(`Updating cache file ${this.name}, updated at ${updatedTime}`);
    }

    // check local data and update
    if (!localContent) {
      localContent = await this.getLocalCacheContent();
    }

    if (localMetadata && this.isExpired(currentTime, localMetadata.updated, localMetadata.expired)) {
      log.error(`Cloud cache item ${this.cloudHashKey} is obsolete. Delete cache data`);
      await this.cleanUp();
      if (this.onUpdateCallback) {
        this.onUpdateCallback(null);
      }
    } else {
      if ((alwaysOnUpdate || hasNewData || this.updatePending) && this.onUpdateCallback) {
        // stays set when the unzip throws, so the next run hands the stored content out again
        this.updatePending = true;
        if (this.unzip && localContent) localContent = await this.unzipContent(localContent, localMetadata);
        this.onUpdateCallback(localContent, localMetadata);
        this.updatePending = false;
      }
    }

    return true;
  }

  // content: base64 text of data in the format this.unzip names. Throws when it cannot be unzipped, or
  // when the result is not the data the cloud built, so a caller is never handed something else as its data.
  async unzipContent(content, metadata) {
    const data = await unzipFunctions[this.unzip](Buffer.from(content, 'base64'));
    if (metadata && metadata.sha256sumOrigin && sha256(data) !== metadata.sha256sumOrigin)
      throw new Error(`sha256 of unzipped ${this.name} mismatches with sha256sumOrigin in metadata`);
    return data;
  }

  onUpdate(callback) {
    this.onUpdateCallback = callback;
  }
}

class CloudCache {
  constructor() {
    log.info(`Cloud cache expiration is set to ${expirationDays} day(s)`);
    if (instance === null) {
      instance = this;
      this.items = {};

      setInterval(() => {
        this.job();
      }, 10800 * 1000); // every 3 hours

      const eventType = "CLOUDCACHE_FORCE_REFRESH";
      sclient.subscribe(eventType);
      sclient.on("message", (channel, message) => {
        if (channel === eventType) {
          this.job();
        }
      });
    }

    return instance;
  }

  // unzip: 'gzip' or 'zlib', the format of the data the content is base64 text of.
  // onUpdateCallback then gets the unzipped Buffer
  async enableCache(name, onUpdateCallback, { unzip = null } = {}) {
    if (unzip && !unzipFunctions[unzip]) throw new Error(`Unknown unzip format ${unzip} for ${name}`);
    this.items[name] = new CloudCacheItem(name, unzip);
    if (onUpdateCallback) {
      this.items[name].onUpdate(onUpdateCallback);
    }
    try {
      // always call onUpdateCallback for the first time
      return (await this.items[name].download(true));
    } catch (err) {
      log.error("Failed to enable cache", name, "err:", err);
      return null;
    }
  }

  async disableCache(name) {
    delete this.items[name];
    // do not remove the local cache file just in case it will be enabled again in the near future
  }

  async job() {
    for (const name in this.items) {
      const item = this.items[name];
      try {
        await item.download();
      } catch (err) {
        log.error("Failed to processs cache", name, "err:", err);
      }
    }
  }

  async forceLoad(name) {
    const item = this.items[name];
    if (!item) {
      return;
    }

    return item.download();
  }

  async getCache(name) {
    const item = this.items[name];
    if (!item) {
      return;
    }

    return item.getCloudData().catch((err) => {
      log.error("Failed to load cloud data for", name, "err:", err);
      return null;
    });
  }

  getCacheItem(name) {
    return this.items[name];
  }
}

module.exports = new CloudCache();
