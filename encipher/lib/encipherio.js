/*    Copyright 2016-2026 Firewalla Inc.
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

let ursa = null
const crypto = require('crypto');
const fs = require('fs');
const request = require('../../vendor_lib/requestretry');
const uuid = require("uuid");
const io2 = require('socket.io-client');

const f = require('../../net2/Firewalla.js');
const log = require('../../net2/logger')(__filename);
const Constants = require('../../net2/Constants.js');

const zlib = require('zlib');
const License = require('../../util/license.js');

const config = require('../../net2/config.js');

const fConfig = require('../../net2/config.js').getConfig();
const { delay } = require('../../util/util.js')
const { rrWithErrHandling } = require('../../util/requestWrapper.js')
const rclient = require('../../util/redis_manager.js').getRedisClient()
// const sem = require('../../sensor/SensorEventManager.js').getInstance();
const era = require('../../event/EventRequestApi.js')
const platform = require('../../platform/PlatformLoader.js').getPlatform();

const { execFile } = require('child-process-promise');

const rp = require('request-promise');

const NODE_VERSION_SUPPORTS_RSA = 12
const LOGIN_SIG_VERSION = 1
// const NOTIF_ONLINE_INTERVAL = fConfig.timing['notification.box_onlin.cooldown'] || 900
const NOTIF_OFFLINE_THRESHOLD = fConfig.timing['notification.box_offline.threshold'] || 900
const NOTIF_WAN_DOWN_THRESHOLD = fConfig.timing['notification.wan_down.threshold'] || 15
const LED_NETWORK_DOWN_THRESHOLD = fConfig.timing['led.network_down.threshold'] || 10

const util = require('util')

const _ = require('lodash')

let instance = {};

const notificationResendKey = "notification:resend";
const notificationResendDuration = fConfig.timing['notification.resend.duration'] || 86400
const notificationResendMaxCount = fConfig.timing['notification.resend.maxcount'] || 50

// pre-decryption cap on unauthenticated encrypted-message input (chars of
// base64); the API body parser allows 5mb, this bounds crypto/parse work.
const MAX_ENCRYPTED_MSG_LEN = 5 * 1024 * 1024;

function getUserHome() {
  return process.env[(process.platform == 'win32') ? 'USERPROFILE' : 'HOME'];
}

let legoEptCloud = class {

  constructor(name, pathname) {
    if (pathname == null) {
      pathname = getUserHome() + "/.encipher/";
      if (!fs.existsSync(pathname)) {
        fs.mkdirSync(pathname);
      }
    }
    this.keyPath = pathname;

    if (!instance[name]) {
      instance[name] = this;
      this.myPublicKey = null;
      this.myPrivateKey = null;
      this.appId = null;
      this.aid = null; // aid is the system wide unique application id (UID of application)
      this.appSecret = null;
      this.info = null; // to be encrypted
      this.signature = "";
      this.endpoint = fConfig.firewallaGroupServerURL || "https://firewalla.encipher.io/iot/api/v2";
      this.sioURL = fConfig.firewallaSocketIOURL || "https://firewalla.encipher.io";
      this.sioPath = fConfig.SocketIOPath;
      if(f.isAlpha()) {
        this.endpoint = fConfig.firewallaGroupServerAlphaURL || "https://firewalla.encipher.io/iot/api/dv2";
        this.sioPath = fConfig.SocketIOAlphaPath;
      } else if(f.isDevelopmentVersion()) {
        this.endpoint = fConfig.firewallaGroupServerDevURL || "https://firewalla.encipher.io/iot/api/dv0";
        this.sioPath = fConfig.SocketIODevPath;
      }
      this.token = null;
      rclient.hgetAsync('sys:ept:me', 'eid').then(eid => this.eid = eid)
      // cache the box's own group id locally; used as the GCM AAD so it doesn't
      // depend on the (client-supplied) gid in the request URL.
      rclient.hgetAsync('sys:ept', 'gid').then(gid => this.gid = gid).catch(() => {})
      this.groupCache = {};
      this.cryptoalgorithem = 'aes-256-cbc';
      this.name = name;
      this.errTtl = 2; // only retry x times for bad requests
      this.notifyGids = [];

      this.nodeRSASupport =
        Number.parseFloat(process.versions.node) > NODE_VERSION_SUPPORTS_RSA
      if (!this.nodeRSASupport) {
        ursa = require('ursa');
      }

      this.offlineEventJob = null;
      this.offlineEventFired = false;

      this.disconnectCloud = true;
      this.ledUpdateChain = Promise.resolve();
    }
    return instance[name];
    // NO LONGER create keypair in sync node during constructor
  }

  async keyReady() {
    log.forceInfo("Checking whether key pair:", this.name);

    try {
      await fs.promises.access(this.getPublicKeyPath())
      await fs.promises.access(this.getPrivateKeyPath())
    } catch(err) {
      if(err) {
        log.warn('Fail on reading key files', err)
        return null;
      }
    }

    let pubFile = await fs.promises.readFile(this.getPublicKeyPath())
    let priFile = await fs.promises.readFile(this.getPrivateKeyPath())
    if(pubFile.length < 10 || priFile.length < 10) {
      log.error("ENCIPHER.IO Unable to read keys, keylength error", pubFile.length, priFile.length);
      await this.cleanupKeys()
      return null;
    } else {
      log.forceInfo("Key pair exists");
      return {pub: pubFile, pri: priFile};
    }

  }

  async untilKeyReady() {
    log.forceInfo('Wait until keys ready ...')
    let result = await this.keyReady()
    if (!result) {
      log.info("Keys not ready, wait ...");
      await delay(3000); // wait for three seconds
      return this.untilKeyReady()
    }
    return true;
  }

  mypubkey() {
    return this.mypubkeyfile && this.mypubkeyfile.toString('ascii');
  }

  async cleanupKeys(pathname) {
    log.info("Cleaning up key pairs");

    this.myprivkeyfile = null;
    this.mypubkeyfile = null;
    this.myPublicKey = null;
    this.myPrivateKey = null;

    await execFile("sudo", ["rm", "-f", pathname + "/db/groupId"])
    await execFile("sync", [])
  }

  getPrivateKeyPath() {
    return this.keyPath + this.name + ".privkey.pem";
  }

  getPublicKeyPath() {
    return this.keyPath + this.name + ".pubkey.pem";
  }

  async loadKeys() {
    if (this.myPublicKey && this.myPrivateKey) {
      return
    }

    log.info("Loading keys...");

    if (!this.myprivkeyfile || !this.mypubkeyfile) {
      const keys = await this.keyReady()
      if (keys) {
        this.mypubkeyfile = keys.pub;
        this.myprivkeyfile = keys.pri;
      } else {
        log.info("Keys not exist, creating...");
        await this.createKeyPair();
        return
      }
    }

    if (this.nodeRSASupport) {
      this.myPublicKey = crypto.createPublicKey(this.mypubkeyfile);
      this.myPrivateKey = crypto.createPrivateKey(this.myprivkeyfile);
    } else {
      this.myPublicKey = ursa.createPublicKey(this.mypubkeyfile);
      this.myPrivateKey = ursa.createPrivateKey(this.myprivkeyfile);
    }
    return
  }


  async createKeyPair() {
    if (this.nodeRSASupport) {
      const generateKeyPair = util.promisify(crypto.generateKeyPair)
      const { privateKey, publicKey } = await generateKeyPair(
        'rsa', {modulusLength:2048, publicExponent:65537}
      );
      this.myPrivateKey = privateKey
      this.myPublicKey = publicKey
      this.myprivkeyfile = privateKey.export({type:'pkcs1', format:'pem'})
      this.mypubkeyfile = publicKey.export({type:'spki', format:'pem'})
    } else {
      const key = ursa.generatePrivateKey(2048, 65537);
      this.mypubkeyfile = key.toPublicPem();
      this.myprivkeyfile = key.toPrivatePem();
      this.myPublicKey = ursa.createPublicKey(this.mypubkeyfile);
      this.myPrivateKey = key
    }

    await fs.promises.writeFile(this.getPrivateKeyPath(), this.myprivkeyfile, 'ascii')
    await fs.promises.writeFile(this.getPublicKeyPath(), this.mypubkeyfile, 'ascii')
    await execFile("sync", [])
  }

  publicEncrypt(key, utf8String) {
    if (this.nodeRSASupport) {
      const buffer = Buffer.from(utf8String)
      return crypto.publicEncrypt(key, buffer).toString('base64')
    } else {
      return key.encrypt(utf8String, 'utf8', 'base64');
    }
  }

  privateDecrypt(key, base64String) {
    if (this.nodeRSASupport) {
      const buffer = Buffer.from(base64String, 'base64')
      return crypto.privateDecrypt(key, buffer).toString('utf8')
    } else {
      return key.decrypt(base64String, 'base64', 'utf8');
    }
  }

  async loginRequest(path, json) {
    const response = await rrWithErrHandling({
      uri: this.endpoint + path,
      family: 4,
      method: 'POST',
      json,
      maxAttempts: 1, // eptLogin retries, as a nonce works only once
    })
    return response.body
  }

  // the assertion fields that prove possession of the private key
  async signLogin() {
    const { nonce } = await this.loginRequest('/login/challenge', {})
    const version = Buffer.alloc(8)
    version[7] = LOGIN_SIG_VERSION
    // not from the file: early node 12 releases saved it as pkcs1
    const publicKeyDer = this.myPublicKey.export({type:'spki', format:'der'})

    const sign = crypto.createSign('RSA-SHA256')
    for (const field of [
      'fw-ept-login',
      version,
      this.endpoint.split('/').pop(),
      this.appId,
      crypto.createHash('sha256').update(publicKeyDer).digest(),
      Buffer.from(nonce, 'base64'),
    ]) {
      const bytes = Buffer.from(field)
      const length = Buffer.alloc(4)
      length.writeUInt32BE(bytes.length, 0)
      sign.update(length)
      sign.update(bytes)
    }
    return { sigVersion: LOGIN_SIG_VERSION, nonce, signature: sign.sign(this.myprivkeyfile, 'base64') }
  }

  // Info is not encrypted
  async eptLogin(appId, appSecret, eptInfo, tag, retry) {
    await this.loadKeys()
    this.appId = appId;
    this.appSecret = appSecret;
    this.eptInfo = eptInfo;
    this.tag = tag;
    this.info = eptInfo;
    const assertion = {
      'assertion': {
        'name': this.tag,
        'publicKey': this.mypubkeyfile.toString('utf8'),
        'appId': this.appId,
        'appSecret': this.appSecret,
        'signature': this.signature,
        'license': License.getLicense()
      }
    };
    if (this.info) {
      assertion.assertion.info = this.info;
    }

    if (!retry)
      log.info("Encipher URL:", this.endpoint);

    const maxAttempts = retry || 5
    let signed = true
    let locked = false // the server accepts only signed logins
    let body
    for (let attempt = 1; ; attempt++) {
      try {
        const proof = signed ? await this.signLogin() : {}
        body = await this.loginRequest('/login/eptoken', { assertion: Object.assign({}, assertion.assertion, proof) })
        break
      } catch (err) {
        const status = err.statusCode
        const code = _.get(err, 'body.code', '')
        const refused = status >= 400 && status < 500 && status != 429 && code != 'NONCE_INVALID'
        locked = locked || code == 'ENDPOINT_LOCKED'
        if (attempt >= maxAttempts || refused && !signed && !locked) throw err

        // servers without signed logins refuse the challenge. It can also fail or be throttled while the
        // login works, so the last two attempts are unsigned in any case
        const sign = locked || signed && !refused && status != 429 && attempt < maxAttempts - 2
        if (sign != signed) log.info('Login failed, go on', sign ? 'with' : 'without', 'signature', status || err.message, code)
        signed = sign
        if (!refused) {
          // rrWithErrHandling blocks requests for 10 seconds after a 429
          const wait = status == 429 ? 20000 : 1000 * 2 ** (attempt - 1)
          await delay(wait * (0.5 + Math.random()))
        }
      }
    }
    log.info('Logged in, signature sent:', signed)

    this.token = body.access_token;
    this.eid = body.eid;
    this.groups = body.groups;
    this.aid = body.aid;

    return this.eid
  }

  async eptRelogin() {
    // one login for all requests that fail at the same time
    if (!this.relogin) {
      const done = () => { this.relogin = null }
      this.relogin = this.eptLogin(this.appId, this.appSecret, this.eptInfo, this.tag)
      this.relogin.then(done, done)
    }
    return this.relogin
  }

  eptHandleError(code, callback) {
    if (code == '401' || code == 401) {
      this.eptRelogin().then(() => {
        if (callback)
          callback(202, null);
      }).catch((err) => {
        if (callback)
          callback(code, null);
      });
    } else {
      if (callback) {
        callback(code, null);
      }
    }
  }

  async rrWithEptRelogin(options) {
    options.auth = { bearer: this.token }
    try {
      // await so the catch can handle 401 (a bare return bypasses this try/catch)
      return await rrWithErrHandling(options)
    } catch(err) {
      if (err && err.statusCode == 401) {
        log.verbose('401, re-login')
        await this.eptRelogin();
        // persist so redis-backed consumers (e.g. Bone checkin) heal, not just this instance
        try {
          await rclient.hmsetAsync("sys:ept", { eid: this.eid, token: this.token });
        } catch (e) {
          log.error("Failed to persist refreshed ept token to sys:ept", e);
        }
        return rrWithErrHandling(Object.assign({}, options, { auth: { bearer: this.token } }));
      } else
        throw err;
    }
  }

  async rename(gid, name) {
    if(!gid || !name) {
      return new Error("parameter errors");
    }

    const uri = `${this.endpoint}/group/${this.appId}/${gid}`;
    const key = await this.getLegacyKeyAsync(gid);
    if(!key) {
      log.error("Unable to get key");
      return;
    }

    const cryptedXNAME = this.encrypt(name, key);

    const body = {
      name: crypto.createHash('md5').update(name).digest('hex'),
      xname: cryptedXNAME
    };

    const options = {
      uri: uri,
      family: 4,
      method: 'POST',
      json: body,
      maxAttempts: 2
    }

    log.info("Setting box name to", name);
    await this.rrWithEptRelogin(options);

    this.groupCache[gid].xname = cryptedXNAME;
    this.groupCache[gid].updatedAt = new Date().toISOString()
    this.groupCache[gid].name = name;

    await rclient.setAsync(Constants.REDIS_KEY_GROUP_NAME, name);

    return name
  }

  async eptCreateGroup(name, info, alias) {
    let symmetricKey = this.keygen();
    let group = {};
    let encryptedSymmetricKey = this.publicEncrypt(this.myPublicKey, symmetricKey);

    if (info) {
      group.info = this.encrypt(info, symmetricKey);
    }

    group.xname = this.encrypt(name, symmetricKey);
    group.name = crypto.createHash('md5').update(name).digest('hex');
    group.symmetricKey = {
      'eid': this.eid,
      'key': encryptedSymmetricKey,
      'effective': 0,
      'expires': 0,
    };

    if (alias) {
      group.symmetricKey.name = this.encrypt(alias, symmetricKey);
    }

    let options = {
      uri: this.endpoint + '/group/' + this.appId,
      family: 4,
      method: 'POST',
      json: group,
      maxAttempts: 3
    };

    const response = await this.rrWithEptRelogin(options)

    return _.get(response, 'body.gid', null)
  }

  async eptFind(eid) {
    const options = {
      uri: this.endpoint + '/ept/' + encodeURIComponent(eid),
      family: 4,
      method: 'GET',
      json: true,
      maxAttempts: 2
    };

    const resp = await this.rrWithEptRelogin(options)

    return resp.body
  }

  async reloadGroupInfoFromRedis(options = {}) {
    try {
      let gid = options.gid;

      if (!gid) {
        log.info("Reading gid from redis sys:ept ...");
        gid = await rclient.hgetAsync("sys:ept", "gid");
      }

      if (!gid) {
        log.warn("GID not found");
        return;
      }

      if(options.onlyWhenEmpty && this.groupCache[gid]) {
        log.info("Skip reloading group from redis because group cache is already there for gid", gid);
        return;
      }

      let groupString = await rclient.hgetAsync('sys:ept:me', 'group');
      if (!groupString) {
        log.warn("sys:ept:me Group info not found in redis");
        return;
      }

      const redisCache = JSON.parse(groupString);
      const group = this.parseGroup(redisCache);

      log.info("Using group info cache from sys:ept:me", gid);
      this.groupCache[gid] = group;
    } catch(err) {
      log.error("Got error when reloading group info from redis", err);
    }
  }

  async eptGroupList() {
    if (!this.eid) throw new Error('Invalid Instance Eid')

    let options = {
      uri: this.endpoint + '/ept/' + encodeURIComponent(this.eid) + '/groups',
      family: 4,
      method: 'GET',
      json: true,
      maxAttempts: 2
    };

    log.debug("Group search ", options.uri);

    const resp = await this.rrWithEptRelogin(options)

    if (!resp.body)
      throw new Error("Malformed JSON")

    for (const group of resp.body.groups) {
      group.gid = group._id;
      if (group["xname"]) {
        this.groupCache[group._id] = this.parseGroup(group);
      }
    }
    return resp.body.groups; // "groups":groups
  }


  async rendezvousMap(rid) {
    const options = {
      uri: this.endpoint + '/ept/rendezvous/' + rid,
      family: 4,
      method: 'GET',
      json: true,
      maxAttempts: 1
    };

    const resp = await this.rrWithEptRelogin(options)

    return resp.body
  }

  async deleteEidFromGroup(gid, eid) {
    if (!gid || !eid) {
      throw new Error("require gid and eid when deleting eid from group");
    }

    const options = {
      uri: `${this.endpoint}/group/${gid}/${eid}`,
      family: 4,
      method: 'DELETE',
      auth: {
        bearer: this.token
      }
    }

    log.info(`deleting eid ${eid} from group ${gid}`);
    const result = await rp(options);
    log.info(`deleted eid ${eid} from group ${gid}`);
    return result;
  }

  async deleteGroup(gid) {
    if (gid === undefined) {
      throw new Error("parameter error")
    }
    let options = {
      uri: this.endpoint + '/group/' + gid,
      family: 4,
      method: 'DELETE',
      maxAttempts: 3
    }

    log.debug("group delete ", options);

    await this.rrWithEptRelogin(options)
  }

  async groupFind(gid) {

    if (this.appId === undefined || gid === undefined) {
      throw new Error("parameter error");
    }

    const options = {
      uri: this.endpoint + '/group/' + this.appId + "/" + gid,
      family: 4,
      method: 'GET',
      json: true,
      maxAttempts: 2
    };

    log.debug("group find ", options);

    const resp = await this.rrWithEptRelogin(options)

    if(!resp.body) {
      throw new Error("invalid group id " + gid);
    }

    if (_.isString(resp.body)) {
      return null
    }

    // save for offline, only cache info before decryption
    await rclient.hsetAsync('sys:ept:me', 'group', JSON.stringify(resp.body))
    this.groupCache[gid] = this.parseGroup(resp.body);

    return this.groupCache[gid]
  }

  parseGroup(group) {
    if (group == null) {
      return null;
    }

    const sk = group.symmetricKeys.find(skey => skey.eid == this.eid)
    if (!sk) {
      return null;
    }

    let symmetricKey = this.privateDecrypt(this.myPrivateKey, sk.key);
    const result = {
      'group': group,
      'symmetricKey': sk,
      'key': symmetricKey,
      'lastfetch': 0,
      'pullIntervalInSeconds': 0,
    };

    if(sk.rkey) {
      try {
        const {ts, ttl, key, sign, nkey, nsign} = JSON.parse(sk.rkey);
        const decryptedKey = this.privateDecrypt(this.myPrivateKey, key);
        const payload = {ts, ttl, key: decryptedKey, sign};

        if(nkey && nsign) {
          const decryptedNKey = this.privateDecrypt(this.myPrivateKey, nkey);
          payload.nkey = decryptedNKey;
          payload.nsign = nsign;
        }
        result.rkey = payload;
      } catch(err) {
        log.error("Got error parsing rkey, err:", err);
      }
    }

    for (const skey of group.symmetricKeys) {
      if (skey.name) {
        skey.displayName = this.decrypt(skey.name, symmetricKey);
      } else if (skey.uid) {
        skey.displayName = skey.uid;
      }
      if (skey.eid == this.eid) {
        group.me = skey;
      }
    }
    if (group.xname) {
      group.name = this.decrypt(group.xname, symmetricKey);
    }

    return result;
  }

  getRKeyTimestamp(gid) {
    const rkey = this.getMaskedRKey(gid);
    return rkey && rkey.ts;
  }

  getMaskedRKey(gid) {
    const group = this.groupCache[gid];
    if(group && group.rkey) {
      const rkeyCopy = JSON.parse(JSON.stringify(group.rkey));
      delete rkeyCopy.key;
      delete rkeyCopy.sign;
      delete rkeyCopy.nkey;
      delete rkeyCopy.nsign;
      return rkeyCopy;
    }

    return {};
  }

  getKey(gid, forceCloudCheck, callback) {
    return util.callbackify(this.getKeyAsync).bind(this)(gid, forceCloudCheck, callback || function(){})
  }

  async getLegacyKeyAsync(gid, forceCloudCheck) {
    try {
      let group = this.groupCache[gid];

      // querying cloud for key when offline create a huge delay on api response.
      // disable this helps most when FireApi started in an offline environment
      if (!group && (!this.disconnectCloud || forceCloudCheck)) {
        group = await this.groupFind(gid);
      }

      if (group && group.key) {
        return group.key;
      }

    } catch(err) {
      log.error('Error getting group', err.message)
    }

    if (forceCloudCheck) return null

    // network error, using redis cache.
    try {
      const key = await rclient.hgetAsync('sys:ept:me', 'key')
      const symmetricKey = this.privateDecrypt(this.myPrivateKey, key);
      return symmetricKey
    } catch(err) {
      log.error("Error getting local cache", err)
    }

    return null;
  }

  async getKeyAsync(gid, forceCloudCheck) {
    try {
      let group = this.groupCache[gid];

      // querying cloud for key when offline create a huge delay on api response.
      // disable this helps most when FireApi started in an offline environment
      if (!group && (!this.disconnectCloud || forceCloudCheck)) {
        try {
          group = await this.groupFind(gid);
        } catch(err) {
          if (forceCloudCheck) throw err
          log.warn('Failed to get group from cloud', err.message)
        }
      }

      if (!group && !forceCloudCheck) {
        await this.reloadGroupInfoFromRedis({gid});
      }

      if(config.isFeatureOn("rekey") &&
         group &&
         group.rkey &&
         group.rkey.key) {
        return group.rkey.key;
      }

      if (group && group.key) {
        return group.key;
      }

    } catch(err) {
      log.error('Error getting group', err.message)
    }

    return null;
  }

  getGroupFromCache(gid) {
    return this.groupCache[gid];
  }

  // Normalize an optional IV argument to a 16-byte Buffer. Accepts a Buffer or
  // a base64 string; when none is given, returns the legacy fixed all-zero IV so
  // existing callers keep their current behavior. Throws if a provided IV is not
  // 16 bytes.
  _normalizeIV(iv) {
    if (iv == null) {
      const zero = Buffer.alloc(16);
      zero.fill(0);
      return zero;
    }
    if (Buffer.isBuffer(iv)) {
      if (iv.length !== 16) {
        throw new Error(`Invalid IV length ${iv.length}, expected 16 bytes`);
      }
      return iv;
    }
    // A 16-byte IV is exactly 24 canonical base64 chars ("...=="). Validate the
    // shape explicitly since Buffer.from(.,'base64') silently ignores invalid
    // characters, and require a byte-exact round-trip so malformed client input
    // is rejected rather than quietly reinterpreted.
    if (typeof iv !== 'string' || !/^[A-Za-z0-9+/]{22}==$/.test(iv)) {
      throw new Error('Invalid IV: expected base64 of 16 bytes');
    }
    const ivBuf = Buffer.from(iv, 'base64');
    if (ivBuf.length !== 16 || ivBuf.toString('base64') !== iv) {
      throw new Error('Invalid IV: expected base64 of 16 bytes');
    }
    return ivBuf;
  }

  // Parse the on-the-wire message value into { iv, ct, invalid }.
  // The value is one of:
  //   - a raw base64 ciphertext string (not JSON)     -> legacy, zero IV
  //   - a JSON-encoded string "<base64>"              -> legacy, zero IV
  //   - a JSON object { message, iv }                 -> use iv
  //   - a JSON object { message } (no iv)             -> legacy fallback, zero IV
  //   - a JSON object without message                 -> invalid
  // The base64 alphabet has no '{' or '"', so a legacy bare-base64 string never
  // collides with the JSON forms. Keeping iv inside the message keeps the
  // envelope extensible (e.g. a future auth tag can be added as another field).
  _parseEnvelope(text) {
    let parsed;
    if (text !== null && typeof text === 'object' && !Buffer.isBuffer(text)) {
      // Already-parsed envelope object (a client that put `message` as a nested
      // JSON object rather than a JSON string). Accept it directly.
      parsed = text;
    } else if (typeof text === 'string' && (text[0] === '{' || text[0] === '"')) {
      // Only the JSON envelope forms start with '{' or '"'. A legacy bare-base64
      // string never does (base64 alphabet), so skip JSON.parse and its
      // exception entirely for the common legacy case.
      try {
        parsed = JSON.parse(text);
      } catch (e) {
        return { iv: null, ct: text }; // malformed JSON -> treat as legacy base64
      }
    } else {
      return { iv: null, ct: text }; // bare base64 (legacy) or non-string
    }
    if (typeof parsed === 'string') {
      return { iv: null, ct: parsed }; // JSON-encoded string (legacy)
    }
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      if (parsed.message != null) {
        return {
          alg: parsed.alg,                              // "gcm" or undefined (CBC)
          iv: parsed.iv != null ? parsed.iv : null,     // CBC IV or GCM nonce (base64)
          ct: parsed.message,
          tag: parsed.tag != null ? parsed.tag : null   // GCM auth tag (base64)
        };
      }
      return { invalid: true }; // object without a message field
    }
    return { iv: null, ct: text }; // number/boolean/array/null -> treat as legacy base64
  }

  // The scheme a parsed envelope represents: 'gcm' | 'cbc-iv' | 'legacy'.
  _schemeOf(env) {
    if (env.alg === 'gcm') return 'gcm';
    if (env.iv != null) return 'cbc-iv';
    return 'legacy';
  }

  // Normalize a GCM nonce to a 12-byte Buffer (canonical base64 = 16 chars).
  _normalizeNonce(nonce) {
    if (Buffer.isBuffer(nonce)) {
      if (nonce.length !== 12) throw new Error(`Invalid GCM nonce length ${nonce.length}, expected 12 bytes`);
      return nonce;
    }
    if (typeof nonce !== 'string' || !/^[A-Za-z0-9+/]{16}$/.test(nonce)) {
      throw new Error('Invalid GCM nonce: expected base64 of 12 bytes');
    }
    const b = Buffer.from(nonce, 'base64');
    if (b.length !== 12 || b.toString('base64') !== nonce) {
      throw new Error('Invalid GCM nonce: expected base64 of 12 bytes');
    }
    return b;
  }

  // Normalize a GCM auth tag to a 16-byte Buffer (canonical base64 = "...==").
  _normalizeTag(tag) {
    if (typeof tag !== 'string' || !/^[A-Za-z0-9+/]{22}==$/.test(tag)) {
      throw new Error('Invalid GCM tag: expected base64 of 16 bytes');
    }
    const b = Buffer.from(tag, 'base64');
    if (b.length !== 16 || b.toString('base64') !== tag) {
      throw new Error('Invalid GCM tag: expected base64 of 16 bytes');
    }
    return b;
  }

  // Encrypt utf8 text. When iv is provided, returns a JSON envelope string
  // { iv, message } (both base64) so the IV travels with the ciphertext; when
  // iv is absent, returns the legacy bare base64 ciphertext (zero IV).
  encrypt(text, key, iv) {
    const ivBuf = this._normalizeIV(iv);
    let bkey = Buffer.from(key.substring(0, 32), "utf8");
    let cipher = crypto.createCipheriv(this.cryptoalgorithem, bkey, ivBuf);
    let crypted = cipher.update(text, 'utf8', 'base64');
    crypted += cipher.final('base64');
    if (iv == null) {
      return crypted; // legacy: bare base64
    }
    return JSON.stringify({ iv: ivBuf.toString('base64'), message: crypted });
  }

  // Decrypt a parsed envelope { iv, ct }. Throws on bad IV/padding; callers that
  // want null-on-error (decrypt) wrap this in try/catch.
  // The box's own group id (loaded locally, not from the request). Used as the
  // GCM AAD so authentication binds to the box's group, independent of the
  // client-supplied URL gid.
  _localGid() {
    if (!this.gid) throw new Error('local gid not available for GCM AAD');
    return Buffer.from(this.gid, 'utf8');
  }

  _decryptWithEnvelope(env, key) {
    const bkey = Buffer.from(key.substring(0, 32), "utf8");
    if (env.alg === 'gcm') {
      // GCM: authenticated. AAD = the box's local gid; final() throws on mismatch.
      const decipher = crypto.createDecipheriv('aes-256-gcm', bkey, this._normalizeNonce(env.iv));
      decipher.setAAD(this._localGid());
      decipher.setAuthTag(this._normalizeTag(env.tag));
      let dec = decipher.update(env.ct, 'base64', 'utf8');
      dec += decipher.final('utf8');
      return dec;
    }
    const decipher = crypto.createDecipheriv(this.cryptoalgorithem, bkey, this._normalizeIV(env.iv));
    let dec = decipher.update(env.ct, 'base64', 'utf8');
    dec += decipher.final('utf8');
    return dec;
  }

  // Encrypt with AES-256-GCM into a { alg:"gcm", iv, message, tag } envelope.
  // A fresh 12-byte nonce is generated per call; the box's local gid is AAD.
  _encryptGcm(text, key) {
    const bkey = Buffer.from(key.substring(0, 32), "utf8");
    const nonce = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', bkey, nonce);
    cipher.setAAD(this._localGid());
    let ct = cipher.update(text, 'utf8', 'base64');
    ct += cipher.final('base64');
    const tag = cipher.getAuthTag();
    return JSON.stringify({ alg: 'gcm', iv: nonce.toString('base64'), message: ct, tag: tag.toString('base64') });
  }

  // Decrypt a message value. The IV (if any) is carried inside the value via
  // the { iv, message } envelope; see _parseEnvelope for the accepted forms.
  decrypt(text, key) {
    try {
      const env = this._parseEnvelope(text);
      if (env.invalid) {
        log.error("Failed to decrypt message: invalid envelope (no message field)");
        return null;
      }
      return this._decryptWithEnvelope(env, key);
    } catch(err) {
      log.error("Failed to decrypt message, err:", err);
      return null;
    }
  }

  // Whether this group has ever completed a successful GCM request on the
  // unauthenticated API path. Once true, unauthenticated CBC envelopes for the
  // group are rejected (trust-on-first-use anti-downgrade). Cached in memory,
  // persisted in redis so it survives restarts. Clear with:
  //   redis-cli hdel sys:ept:gcmGids <gid>
  async isGcmMigrated(gid) {
    if (this._gcmGids && this._gcmGids[gid]) return true;
    const ts = await rclient.hgetAsync(Constants.REDIS_KEY_EPT_GCM_GIDS, gid).catch(() => null);
    if (ts) {
      this._gcmGids = this._gcmGids || {};
      this._gcmGids[gid] = true;
      return true;
    }
    return false;
  }

  // Persist-then-cache: the in-memory flag is only set after the redis write
  // succeeds, so a persistence failure is visible to the caller (throws) and a
  // later call retries the write instead of silently running memory-only,
  // which would lose the migration state on restart.
  async markGcmMigrated(gid) {
    this._gcmGids = this._gcmGids || {};
    if (this._gcmGids[gid]) return;
    await rclient.hsetAsync(Constants.REDIS_KEY_EPT_GCM_GIDS, gid, Math.floor(Date.now() / 1000));
    this._gcmGids[gid] = true;
    log.info(`Group ${gid} migrated to GCM, unauthenticated CBC requests will be rejected for it`);
  }

  // Request decryption for the netbot req/response path. Parses the envelope
  // once and resolves { decrypted, scheme } — scheme tells the caller how the
  // request was encrypted so the reply can mirror it (avoids re-parsing).
  //
  // Every failure after key lookup rejects with the same opaque "decrypt_error":
  // bad envelope, bad padding, GCM auth failure, oversized input and
  // post-decrypt JSON parse failure are externally indistinguishable, so the
  // endpoint cannot be used as a CBC padding oracle (invalid padding vs valid
  // padding + garbage plaintext must not be observable). Details are logged
  // locally only.
  //
  // opts.enforceGcmPolicy: set by the unauthenticated local API path. Applies
  // the trust-on-first-use downgrade protection: after the first successful GCM
  // request for a gid, CBC/legacy envelopes for that gid are rejected. Paths
  // with an authenticated transport (e.g. Guardian over TLS to MSP) leave it
  // off, since other legitimate clients of the same group may still be on CBC.
  decryptRequest(gid, msg, opts = {}) {
    return new Promise((resolve, reject) => {
      this.getKey(gid, false, async (err, key) => {
        try {
          if (key == null) {
            reject(err || new Error("key not found, invalid group?"));
            return;
          }
          // pre-decryption resource limit: bound work done on unauthenticated
          // input before any crypto/parse. The API body parser allows 5mb.
          const approxLen = typeof msg === 'string' ? msg.length :
            (msg && typeof msg.message === 'string' ? msg.message.length : 0);
          if (approxLen > MAX_ENCRYPTED_MSG_LEN) {
            log.error(`Rejecting oversized encrypted message (${approxLen} chars) for group ${gid}`);
            reject(new Error("decrypt_error"));
            return;
          }
          const env = this._parseEnvelope(msg);
          if (env.invalid) {
            reject(new Error("decrypt_error"));
            return;
          }
          // bound every accepted envelope field before any crypto work. The
          // string-input length check above cannot see inside an already-parsed
          // object envelope, whose individual fields could be oversized while
          // the ciphertext alone stays under the cap. (iv is 24 chars base64
          // for CBC, 16 for a GCM nonce; tag 24; alg is "gcm".)
          if (typeof env.ct !== 'string' || env.ct.length > MAX_ENCRYPTED_MSG_LEN ||
            (env.iv != null && !Buffer.isBuffer(env.iv) && (typeof env.iv !== 'string' || env.iv.length > 64)) ||
            (env.tag != null && (typeof env.tag !== 'string' || env.tag.length > 64)) ||
            (env.alg != null && (typeof env.alg !== 'string' || env.alg.length > 16))) {
            log.error(`Rejecting envelope with out-of-bounds field for group ${gid}`);
            reject(new Error("decrypt_error"));
            return;
          }
          const scheme = this._schemeOf(env);
          if (opts.enforceGcmPolicy && scheme !== 'gcm' && await this.isGcmMigrated(gid)) {
            // gcm_downgrade_protection gates enforcement: off (default) is
            // monitor-only — log the would-be rejection but accept the request,
            // so mixed groups (an updated GCM app alongside an older CBC-only
            // app) keep working while the fleet migrates. Turn the feature on
            // to enforce and actually reject the downgrade.
            if (config.isFeatureOn("gcm_downgrade_protection")) {
              log.error(`Rejecting ${scheme} request for GCM-migrated group ${gid}`);
              reject(new Error("decrypt_error"));
              return;
            } else {
              log.warn(`Monitor: ${scheme} request for GCM-migrated group ${gid} would be rejected if gcm_downgrade_protection were enforced`);
            }
          }
          let decrypted;
          try {
            decrypted = this._decryptWithEnvelope(env, key);
          } catch (e) {
            log.error("Failed to decrypt message, err:", e.message);
            reject(new Error("decrypt_error"));
            return;
          }
          const msgJson = this._parseJsonSafe(decrypted);
          if (msgJson == null) {
            // decrypted but not JSON: externally identical to a decrypt failure
            log.error("Decrypted message is not valid JSON");
            reject(new Error("decrypt_error"));
            return;
          }
          if (opts.enforceGcmPolicy && scheme === 'gcm') {
            try {
              await this.markGcmMigrated(gid);
            } catch (e) {
              log.error("Failed to persist GCM migration flag for group", gid, e.message);
              if (config.isFeatureOn("gcm_downgrade_protection")) {
                // fail closed under enforcement: without durable migration
                // state, accepting this request would let a restart re-enable
                // the CBC downgrade window.
                reject(new Error("decrypt_error"));
                return;
              }
              // monitor mode: accept the request; the next GCM request retries
              // the write since the in-memory flag was not set.
            }
          }
          resolve({ decrypted: msgJson, scheme });
        } catch (e) {
          log.error("Unexpected error decrypting request", e.message);
          reject(new Error("decrypt_error"));
        }
      });
    });
  }

  // IV-aware response encryption for the netbot req/response path. Encrypts body
  // with the given IV (Buffer or base64) and returns a promise of the base64
  // ciphertext. When iv is absent, the legacy zero IV is used.
  // Encrypt a reply in the given scheme so it mirrors the request:
  //   'gcm'     -> { alg:"gcm", iv, message, tag } (AAD=gid)
  //   'cbc-iv'  -> { iv, message } with a fresh random IV
  //   'legacy'  -> bare base64 (zero IV)
  encryptResponse(gid, body, scheme) {
    return new Promise((resolve, reject) => {
      this.getKey(gid, false, (err, key) => {
        if (key == null) {
          reject(err || new Error("key not found, invalid group?"));
          return;
        }
        try {
          if (scheme === 'gcm')
            resolve(this._encryptGcm(body, key));
          else if (scheme === 'cbc-iv')
            resolve(this.encrypt(body, key, crypto.randomBytes(16)));
          else
            resolve(this.encrypt(body, key)); // legacy zero IV
        } catch (e) {
          reject(e);
        }
      });
    });
  }

  keygen() {
    // 24 CSPRNG bytes -> exactly 32 base64 chars (192 bits of entropy). The 32-char
    // ASCII string keeps the wire contract (bkey = utf8(key.substring(0,32))) while
    // replacing the old uuid.v4() source, which only had ~112-122 bits of real entropy.
    return crypto.randomBytes(24).toString('base64');
  }

  // This is to encrypt message for direct communication between app and pi.
  // The message will not be transferred via cloud
  // just encrypt and send via callback
  encryptMessage(gid, msg, callback) {
    this.getKey(gid, false, (err, key) => {
      if (err != null && key == null) {
        callback(err, null)
        return;
      }
      let crypted = this.encrypt(msg, key);
      //log.info('encrypted text ', crypted);
      callback(null, crypted);
    });
  }
  /*
   * beep is the structure to send a apn notification
   *    - beep content is not encrypted
   */

  /* _beep
       cmd: 'notify','silent',
       msg: 'message',  // the visible alert, not encrypted
     sound: 'sound to play'
       eid: 'eid'
      data: 'data'  // not encrypted data
      encrypted: encrypted data
      */

  // VALID MTYPE:  jsondata


  _send(gid, msgstr, _beep, mtype, fid, mid, ttl, callback) {

    if(typeof ttl == 'function') {
      callback = ttl
      ttl = 1
    }

    if(ttl <= 0) {
      callback(new Error("ttl expired"), null)
      return
    }

    let self = this;

    log.debug("encipher unencrypted message size: ", msgstr.length, "ttl:", ttl);

    this.getKey(gid, true, async (err, key) => {
      if (err != null && key == null) {
        callback(err, null)
        return;
      }
      log.debug('tag is', self.tag);
      let crypted = self.encrypt(msgstr, key);

      if (_beep && 'encrypted' in _beep) {
        _beep.encrypted = self.encrypt(JSON.stringify(_beep.encrypted), key);
        // _beep.encrypted = self.encrypt((_beep.encrypted),key);
      }

      // log.info('encrypted text ', crypted);
      if (!this.disconnectCloud) {
        const options = {
          uri: self.endpoint + '/service/message/' + self.appId + '/' + gid + '/eptgroup/' + gid,
          family: 4,
          method: 'POST',
          auth: {
            bearer: self.token
          },
          json: {
            'timestamp': Math.floor(Date.now() / 1000),
            'message': crypted,
            'beep': _beep,
            'mtype': mtype,
            'fid': fid,
            'mid': mid,
          },
          maxAttempts: 5,   // (default) try 5 times
          retryDelay: 1000,  // (default) wait for 1s before trying again
        };

        request(options, (err2, httpResponse, body) => {
          if (err2 != null) {
            let stack = new Error().stack;
            log.error("Error while requesting ", err2, stack);
            if(ttl > 1) {
              this._send(gid, msgstr, _beep, mtype, fid, mid, ttl - 1, callback)
            } else {
              callback(err2, null);
            }

            return;
          }
          if (httpResponse.statusCode < 200 ||
            httpResponse.statusCode > 299) {
            this.eptHandleError(httpResponse.statusCode, (code, p) => {
              callback(httpResponse.statusCode, null);
            });
          } else {
            log.debug("send message to group ", body);
            log.debug(body);
            callback(null, body);
          }
        });
      } else {
        const jsonObj = {
          gid: gid,
          msgstr: msgstr,
          _beep: _beep,
          mtype: mtype,
          fid: fid,
          mid: mid
        }
        const jsonStr = JSON.stringify(jsonObj);
        const now = Math.floor(new Date() / 1000)
        await rclient.zaddAsync(notificationResendKey, now, jsonStr);
      }

    });
  }

  sendMsgToGroup(gid, msg, _beep, mtype, fid, mid, callback) {
    log.debug(msg);
    let mpackage = {
      'random': this.keygen(),
      'message': msg,
    };
    if (fid === null) {
      fid = undefined;
    }
    if (mid === null) {
      mid = undefined;
    }
    let msgstr = JSON.stringify(mpackage);

    log.info("message size before compression:", msgstr.length);

    if(msg.data && msg.data.compressMode) {
      // compress before encrypt
      let input = Buffer.from(msgstr, 'utf8');
      zlib.deflate(input, (err, output) => {
        if(err) {
          log.error("Failed to compress payload:", err);
          callback(err);
          return;
        }

        let payload = {
          compressMode: true,
          data: output.toString('base64')
        };

        const compressedPayload = JSON.stringify(payload);

        const before = msgstr.length;
        const after = compressedPayload.length;

        if(before !== 0) {
          const compressRatio = ((before - after) / before * 100).toFixed(1);
          log.debug(`Compression enabled, size is reduced by ${compressRatio}%`);
        }

        this._send(gid, compressedPayload, _beep, mtype, fid, mid, 5, callback)
      })
    } else {
      this._send(gid, msgstr, _beep, mtype, fid, mid, 5, callback)
    }

  }

  // Direct one-to-one message handling
  receiveMessage(gid, msg, callback) {
    log.debug("Got encrypted message from group", gid);

    this.getKey(gid, false, (err, key) => {
      if (err != null && key == null) {
        log.error("Got error when fetching key:", err);
        callback(err, null);
        return;
      }

      if(key == null) {
        log.error("encryption key is not found for group:", gid);
        callback("key not found, invalid group?", null);
        return;
      }

      const decryptedMsg = this.decrypt(msg, key);
      if(decryptedMsg === null) {

        if(f.isDevelopmentVersion()) {
          log.error("Decryption error, obj:", gid, msg);
        }

        callback(new Error("decrypt_error"), null);
        return;
      }

      let msgJson = this._parseJsonSafe(decryptedMsg);
      if (msgJson != null) {
        callback(null, msgJson);
      } else {
        callback(new Error("Malformed JSON"), null);
      }
    });
  }

  getMsgFromGroup(gid, timestamp, count, callback) {
    let self = this;
    this.getKey(gid, true, (err, key) => {
      if (err != null && key == null) {
        callback(err, null);
        return;
      }

      let options = {
        uri: self.endpoint + '/service/message/' + self.appId + "/" + gid + '/eptgroup/' + encodeURIComponent(self.eid) + '?count=' + count + '&peerId=' + gid + '&since=' + timestamp,
        family: 4,
        method: 'GET',
        auth: {
          bearer: self.token
        }
      };

      //log('getmsg from group ',gid,' url ',options.uri);

      request(options, (err2, httpResponse, body) => {
        if (err2 != null) {
          let stack = new Error().stack;
          log.error("Error while requesting ", err2, stack);
          callback(err2, null);
          return;
        }
        if (httpResponse.statusCode < 200 ||
          httpResponse.statusCode > 299) {
          log.error('get msg from group error ', httpResponse.statusCode);
          this.eptHandleError(httpResponse.statusCode, (code, p) => {
            callback(httpResponse.statusCode, null);
          });
          return;
        }

        let bodyJson = this._parseJsonSafe(body);
        if (bodyJson == null) {
          callback(new Error("Malformed JSON"), null);
          return;
        }
        let data = bodyJson.data;
        let messages = [];
        for (let m in data) {
          const obj = data[m];

          if(!obj) {
            continue;
          }

          if (self.eid === obj.fromUid) {
            continue;
          }

          const decrypted = self.decrypt(obj.message, key);
          if (decrypted === null) {
            if(f.isDevelopmentVersion()) {
              log.error("Decryption error, obj:", obj);
            }
            messages.push({err: "decrypt_error"});
            continue;
          }

          const message = this._parseJsonSafe(decrypted);
          if (message == null) {
            continue;
          }

          messages.push({
            'id': obj.id, // id
            'timestamp': obj.timestamp,
            'mtype': obj.mtype,
            'from': obj.fromName,
            'message': message.message, // text message within the message
            'obj': message, // decoded message
            'fromEid': obj.fromUid,
          });
        }
        callback(err, messages);
      });

    });
  }

  // This will pull messags from now ...
  //
  // if 0 is passed in intervalInSeconds, pulling will stop

  pullMsgFromGroup(gid, intervalInSeconds, callback, boneCallback) {
    log.info('pullMsgFromGroup', gid, intervalInSeconds)
    let self = this;
    let inactivityTimeout = 5 * 60; //5 min
    this.getKey(gid, true, (err, key) => {
      const group = this.groupCache[gid]
      if (err) log.error('Failed to get key', err)
      if (this.socket == null) {
        this.notifyGids.push(gid);
        log.debug(this.sioURL, this.sioPath)
        this.socket = io2(this.sioURL, {path: this.sioPath, transports: ['websocket'], 'upgrade': false});
        this.socket.on('connect_error', err => {
          this.disconnectCloud = true;
          // only log error the first time to prevent flooding log
          if (!this.offlineEventFired && !this.offlineEventJob) {
            log.error('Failed to connect cloud', err)
            this.offlineEventJob = setTimeout(
              async () => {
                await era.addStateEvent("box_state", "websocket", 1);
                this.offlineEventFired = true;
                this.offlineEventJob = null
              },
              NOTIF_OFFLINE_THRESHOLD * 1000);
          }
        })
        this.socket.on('disconnect', reason => {
          this.disconnectCloud = true;
          log.error('Cloud disconnected:', reason);
          // send a box disconnect event if NOT reconnect after some time
          this.offlineEventJob = this.offlineEventJob || setTimeout(
            async () => {
              await era.addStateEvent("box_state","websocket",1);
              this.offlineEventFired = true;
              this.offlineEventJob = null
            },
            NOTIF_OFFLINE_THRESHOLD*1000);
          if (!platform.isFireRouterManaged()) {
            this.wanDownEventJob = setTimeout(async () => {
              const sysManager = require('../../net2/SysManager.js');
              const wanIntf = sysManager.getDefaultWanInterface();
              const intfName = wanIntf.name;
              const uuid = wanIntf.uuid;
              const ip4s = wanIntf.ip4_addresses;
              const wanStatus = {};
              wanStatus[intfName] = {
                "wan_intf_name": "WAN",
                "wan_intf_uuid": uuid,
                "ready": false,
                "active": false,
                "ip4s": ip4s
              };
              await era.addStateEvent("overall_wan_state", "overall_wan_state", 1, {wanStatus}).catch((err) => {
                log.error(`Failed to create overall_wan_state event`, err.message);
              });;

            }, NOTIF_WAN_DOWN_THRESHOLD * 1000);
          }

          if(!this.ledNetworkDownJob) {
            this.ledNetworkDownJob = setTimeout(() => {
              this.ledNetworkDownJob = null;
              // cloud already reconnected; skip stale network_down
              if (!this.disconnectCloud) return;
              this.ledUpdateChain = this.ledUpdateChain
                .then(() => platform.ledNetworkDown())
                .catch(err => log.error('ledNetworkDown failed:', err && err.message));
            }, LED_NETWORK_DOWN_THRESHOLD * 1000);
          }

        });
        this.socket.on("glisten200",(data)=>{
          log.forceInfo(this.name, "SOCKET Glisten 200 group indicator");
        });
        this.socket.on("newMsg",(data)=>{
          this.getMsgFromGroup(gid, data.ts, 100, (err, messages) => {
            group.lastfetch = Date.now() / 1000;
            callback(err,messages);
          });
        });
        this.socket.on("boneMsg",(data)=> {
          console.log("SOCKET boneMsg ");
          if (boneCallback && data) {
            boneCallback(null,data);
          }
        });
        this.socket.on('reconnect', async ()=>{
          log.info('--== Cloud reconnected ==--')
          // flip state synchronously so any pending ledNetworkDown timer bails out
          this.disconnectCloud = false;
          // if (this.lastDisconnection
          //   && Date.now() / 1000 - this.lastDisconnection > NOTIF_OFFLINE_THRESHOLD
          //   && Date.now() / 1000 - this.lastReconnection > NOTIF_ONLINE_INTERVAL
          // ) {
          //   this.lastReconnection = Date.now() / 1000
          //   sem.sendEventToFireApi({
          //     type: 'FW_NOTIFICATION',
          //     titleKey: 'NOTIF_BOX_ONLINE_TITLE',
          //     bodyKey: 'NOTIF_BOX_ONLINE_BODY',
          //     titleLocalKey: 'BOX_ONLINE',
          //     bodyLocalKey: 'BOX_ONLINE',
          //     payload: {}
          //   });
          // }

          // cancel box offline event
          if ( this.offlineEventJob ) {
            clearTimeout(this.offlineEventJob);
          }

          // clear led job if exists
          if(this.ledNetworkDownJob) {
            clearTimeout(this.ledNetworkDownJob);
            this.ledNetworkDownJob = null;
          }
          // always reset led; chained so firestatus receives it after any in-flight network_down
          this.ledUpdateChain = this.ledUpdateChain
            .then(() => platform.ledNetworkUp())
            .catch(err => log.error('ledNetworkUp failed:', err && err.message));

          // fire box re-connect event ONLY when previously fired an offline event
          if ( this.offlineEventFired ) {
            await era.addStateEvent("box_state","websocket",0);
            this.offlineEventFired = false;
          }
          const now = Math.floor(new Date() / 1000)
          const ts = now - notificationResendDuration;
          const results = await rclient.zrangebyscoreAsync(notificationResendKey, '(' + ts, '+inf', 'limit', 0, notificationResendMaxCount);
          for (const result of results) {
            if (result) {
              try {
                const jsonObj = JSON.parse(result)
                const gid = jsonObj.gid;
                const msgstr = jsonObj.msgstr;
                const _beep = jsonObj._beep;
                const mtype = jsonObj.mtype;
                const fid = jsonObj.fid;
                const mid = jsonObj.mid;
                const callback = function(e, r) {}
                this._send(gid, msgstr, _beep, mtype, fid, mid, 5, callback)
              } catch (error) {
                log.error("resend notification error", error)
              }
            }
          }
          await rclient.zremrangebyscoreAsync(notificationResendKey, '-inf', '+inf')
        })

        // this event fires on reconnect as well
        this.socket.on('connect', async ()=>{
          // flip state synchronously so any pending ledNetworkDown timer bails out
          this.disconnectCloud = false;
          // always reset led on connect; chained so firestatus receives it after any in-flight network_down
          this.ledUpdateChain = this.ledUpdateChain
            .then(() => platform.ledNetworkUp())
            .catch(err => log.error('ledNetworkUp failed:', err && err.message));

          if (!platform.isFireRouterManaged()) {
            if (this.wanDownEventJob)
              clearTimeout(this.wanDownEventJob);
            const sysManager = require('../../net2/SysManager.js');
            const wanIntf = sysManager.getDefaultWanInterface();
            const intfName = wanIntf.name;
            const uuid = wanIntf.uuid;
            const ip4s = wanIntf.ip4_addresses;
            const wanStatus = {};
            wanStatus[intfName] = {
              "wan_intf_name": "WAN",
              "wan_intf_uuid": uuid,
              "ready": true,
              "active": true,
              "ip4s": ip4s
            };
            await era.addStateEvent("overall_wan_state", "overall_wan_state", 0, { wanStatus }).catch((err) => {
              log.error(`Failed to create overall_wan_state event`, err.message);
            });
          }

          if (this.offlineEventJob) {
            clearTimeout(this.offlineEventJob);
          }
          if (this.offlineEventFired) {
            await era.addStateEvent("box_state", "websocket", 0);
            this.offlineEventFired = false;
          }
          // this.lastReconnection = this.lastReconnection || Date.now() / 1000
          log.info("[Web Socket] Connected to Firewalla Cloud: ",group.group.name, this.sioURL);
          if (this.notifyGids.length>0) {
            this.socket.emit('glisten',{'gids':this.notifyGids,'eid':this.eid,'jwt':this.token, 'name':group.group.name});
          }
        });
        group.lastfetch = Date.now() / 1000;
        group.lastMsgs = {};
        return;
      } else {
        this.socket.emit('glisten',{'gids':this.notifyGids,'eid':this.eid,'jwt':this.token});
      }
      if (key === null) {
        callback(404, null);
        return;
      } else {
        if (intervalInSeconds === 0) {
          if (group.timer) {
            clearInterval(group.timer);
            group.timer = null;
            group.lastfetch = 0;
          }
          return;
        }
        if (group.pullIntervalInSeconds > 0) {
          group.pullIntervalInSeconds = intervalInSeconds;
          group.configuredPullIntervalInSeconds = intervalInSeconds;
          if (group.timer) {
            clearInterval(group.timer);
          }
          group.timer = setInterval(group.func, group.pullIntervalInSeconds * 1000);
          callback(200, null);
          return;
        }
        group.pullIntervalInSeconds = intervalInSeconds;
        group.configuredPullIntervalInSeconds = intervalInSeconds;
        group.lastfetch = Date.now() / 1000;
        group.lastMsgs = {};
        group.lastMsgReceivedTime = 0;
        // attention is used to indicate the bot is interacting with something ... and need pull faster
        group.attention = false;
        group.func = function () {
          //log("pulling gid ",gid," time ", group.lastfetch, " interval ",group.pullIntervalInSeconds);
          self.getMsgFromGroup(gid, group.lastfetch, 100, (err, messages) => {
            //log("received messages ", messages.length);
            group.lastfetch = Date.now() / 1000 - intervalInSeconds / 2; // put a 10 second buffer
            let msgs = [];
            let msgcount = 0;
            if (err == null) {
              for (let i = 0; i < messages.length; i++) {
                if (group.lastMsgs[messages[i].id] == null) {
                  if (group.attention == false) {
                    clearInterval(group.timer);
                    group.timer = setInterval(group.func, 1 * 1000);
                    group.attention = true;
                    group.lastMsgReceivedTime = Date.now() / 1000;
                  }
                  if (messages[i].mtype == 'attn') { // no need do anything, the msg itself will trigger attention
                    continue;
                  }
                  if (messages[i].mtype == 'relax' && group.attention == true) {
                    clearInterval(group.timer);
                    group.timer = setInterval(group.func, group.configuredPullIntervalInSeconds * 1000);
                    group.attention = false;
                    continue;
                  }
                  msgcount = msgcount + 1;
                  msgs.push(messages[i]);
                  group.lastMsgs[messages[i].id] = messages[i];
                }
              }
              if (messages.length == 0) {
                group.lastMsgs = {};
              }
              if (msgcount == 0 && group.attention == true) {
                if ((Date.now() / 1000 - group.lastMsgReceivedTime) > inactivityTimeout) {
                  clearInterval(group.timer);
                  group.timer = setInterval(group.func, group.configuredPullIntervalInSeconds * 1000);
                  group.attention = false;
                }
              }
            }
            // in case things are out of wack ...
            callback(err, msgs);
          });
        };
        group.timer = setInterval(group.func, group.pullIntervalInSeconds * 1000);

      }
    });
  }

  sendHtmlToGroup(gid, _msg, beepmsg, from, callback) {
    let msg = {
      msg: _msg,
      type: 'htmlmsg',
      from: from
    };
    let beep = null;
    if (beepmsg != null) {
      beep = {
        cmd: 'apn',
        msg: beepmsg
      };
    }
    this.sendMsgToGroup(gid, msg, beep, "msg", null, null, (e, r) => {
      log.debug("sending logs ", e, r);
      if (callback) {
        callback(e);
      }
    });
  }

  sendTextToGroup2(gid, _msg, beepmsg, beepdata, from, callback) {
    let msg = {
      msg: _msg,
      type: 'msg',
      from: from
    };
    let beep = null;
    if (beepmsg != null) {
      beep = {
        cmd: 'apn',
        msg: beepmsg
      };
      if (beepdata) beep.data = beepdata
      log.verbose("APN notification payload: ", beep);
    }
    this.sendMsgToGroup(gid, msg, beep, "msg", null, null, (e, r) => {
      log.debug("sending logs ", e, r);
      if (callback) {
        callback(e);
      }
    });
  }

  sendDataToGroup(gid, _msg, obj, type, from, beepmsg, whisper, callback) {
    let msg = {
      msg: _msg,
      type: type,
      data: obj,
      whisper: whisper,
      from: from
    };

    let beep = null;
    if (beepmsg != null) {
      beep = {
        cmd: 'apn',
        msg: beepmsg
      };
    }
    this.sendMsgToGroup(gid, msg, beep, "msg", null, null, (e, r) => {
      log.debug("sending logs ", e, r);
      if (callback) {
        callback(e);
      }
    });
  }

  reKeyForEpt(skey, eid, ept, gid) {
    const publicKey = ept.publicKey;

    log.debug("rekeying with symmetriKey for ept", eid);
    const symmetricKey = this.privateDecrypt(this.myPrivateKey, skey.key);
    log.info("Creating peer publicKey: ", publicKey);
    const peerPublicKey = this.nodeRSASupport
      ? crypto.createPublicKey(publicKey)
      : ursa.createPublicKey(publicKey);
    const encryptedSymmetricKey = this.publicEncrypt(peerPublicKey, symmetricKey);
    const keyforept = {
      eid: eid,
      key: encryptedSymmetricKey,
      effective: skey.effective,
      expires: skey.expires,
    }

    if (ept['name']) {
      keyforept.name = this.encrypt(ept['name'], symmetricKey);
    }


    const group = this.getGroupFromCache(gid);

    if(config.isFeatureOn("rekey") &&
       group &&
       group.rkey &&
       group.rkey.key) {

      log.info("Creating rkey for eid", eid);
      const {ts, ttl, key, nkey} = group.rkey;

      const keyObj = this.encryptedAndSign(ts, ttl, key, publicKey);
      const nKeyObj = this.encryptedAndSign(ts, ttl, nkey, publicKey);

      const obj = {
        ts,
        ttl,
        key: keyObj.key,
        sign: keyObj.sign,
        nkey: nKeyObj.key,
        nsign: nKeyObj.sign
      };

      keyforept.rkey = JSON.stringify(obj);
      log.info("Rkey for eid is created:", eid);
    }

    log.info("new key created for ept", eid);
    return keyforept;
  }

  async syncLegacyKeyToNewKey(gid) {
    const group = this.getGroupFromCache(gid);
    if(group.key) {
      await this.reKeyForAll(gid, {key: group.key});
    }
  }

  encryptedAndSign(ts, ttl, keyToBeEncrypted, pubkey) {
    const peerPublicKey = this.nodeRSASupport
      ? crypto.createPublicKey(pubkey)
      : ursa.createPublicKey(pubkey);

    const key = this.publicEncrypt(peerPublicKey, keyToBeEncrypted);

    const signTool = crypto.createSign('RSA-SHA256');
    const signPayload = JSON.stringify({ ts, ttl, key });
    signTool.update(signPayload);
    const sign = signTool.sign(this.myprivkeyfile, 'base64');

    return {key, sign};
  }


  async reKeyForAll(gid, options = {}) {
    log.info('reKeysForAll', gid, options)
    const group = this.getGroupFromCache(gid);
    const nkey = group && group.rkey && group.rkey.nkey;

    const newKey = options.key || nkey || this.keygen();
    const nextKey = this.keygen();
    const ts = new Date() / 1;
    const ttl = options.ttl || 3600 * 24 * 7;

    const pubkeys = await this.getPublicKeys(gid);

    const rkeyPayload = {};

    for(const eid in pubkeys) {
      const pubkey = pubkeys[eid];

      const {key, sign} = this.encryptedAndSign(ts, ttl, newKey, pubkey);

      const nKeyAndSign = this.encryptedAndSign(ts, ttl, nextKey, pubkey);

      const obj = {ts, ttl, key, sign, nkey: nKeyAndSign.key, nsign: nKeyAndSign.sign};

      rkeyPayload[eid] = JSON.stringify(obj);
    }

    const rpOptions = {
      uri: `${this.endpoint}/group/rekey/${this.appId}/${gid}`,
      family: 4,
      method: 'POST',
      json: rkeyPayload,
      maxAttempts: 3
    };

    await this.rrWithEptRelogin(rpOptions);

    // force reload group information
    await this.groupFind(gid);
  }

  async getPublicKeys(gid) {
    log.info("Getting public keys for gid:", gid);

    const options = {
      uri: `${this.endpoint}/group/pubkeys/${this.appId}/${gid}`,
      family: 4,
      method: 'GET',
      json: true,
      maxAttempts: 3
    };

    const resp = await this.rrWithEptRelogin(options);

    return resp.body;
  }

  async eptInviteGroup(gid, eid) {
    log.info("eptinviteGroup:  Inviting ", eid, " to ", gid);
    const ept = await this.eptFind(eid)
    log.debug("found ept for", eid);

    if (ept.publicKey == null) return

    const result = await this.groupFind(gid)
    if (result == null) {
      throw new Error("Failed to invite: group not found");
    }
    log.debug("finding group my eid", this.eid, " inviting ", eid, "grp", result.group._id);

    const peerKey = this.reKeyForEpt(result.symmetricKey, eid, ept, gid);
    if (peerKey == null) return

    const options = {
      uri: this.endpoint + '/group/' + this.appId + "/" + result.group._id + "/" + encodeURIComponent(eid),
      family: 4,
      method: 'POST',
      json: {
        'symmetricKey': peerKey,
      },
      maxAttempts: 3
    };

    const resp = await this.rrWithEptRelogin(options)

    return resp.body
  }

  async eptinviteGroupByRid(gid, rid) {
    // log.info("inviting ", rid, " to ", gid);
    const rinfo = await this.rendezvousMap(rid)
    log.info("found rinfo for", rinfo && rinfo.value, "license:", Boolean(rinfo && rinfo.evalue));
    return rinfo
  }


  eptGenerateInvite() {
    let k = uuid.v4();
    return {
      'r': k,
      'e': this.eid
    };
  }

  getStorage(gid, size, expires, callback) {
    let options = {
      uri: this.endpoint + '/service/message/storage/' + gid + '?size=' + size + '&expires=' + expires,
      family: 4,
      method: 'GET',
      auth: {
        bearer: this.token
      }
    };

    log.info("group find ", options.uri);

    request(options, (err, httpResponse, body) => {
      if (err != null) {
        let stack = new Error().stack;
        log.error("Error while requesting ", err, stack);
        callback(err, null);
        return;
      }
      if (httpResponse.statusCode < 200 ||
        httpResponse.statusCode > 299) {
        this.eptHandleError(httpResponse.statusCode, (code, p) => {
          callback(httpResponse.statusCode, null);
        });
      } else {
        let bodyJson = this._parseJsonSafe(body);
        if (bodyJson != null) {
          callback(err, bodyJson);
        } else {
          callback(new Error("Malformed JSON"), null);
        }
      }
    });
  }

  _parseJsonSafe(jsonData) {
    if(!jsonData) {
      return null;
    }

    try {
      let json = JSON.parse(jsonData);
      return json;
    } catch (err) {
      log.warn("Failed to parse json: " + jsonData);
      return null;
    }
  }

};

module.exports = legoEptCloud;
