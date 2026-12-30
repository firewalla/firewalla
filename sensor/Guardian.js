/*    Copyright 2019-2025 Firewalla Inc.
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

const log = require('../net2/logger.js')(__filename)

const fc = require('../net2/config.js')

const util = require('util')

const rclient = require('../util/redis_manager.js').getRedisClient();
const license = require('../util/license.js')
const delay = require('../util/util.js').delay;
const io = require('socket.io-client');

const EncipherTool = require('../net2/EncipherTool.js');
const et = new EncipherTool();
const upgradeManager = require('../net2/UpgradeManager.js');
const CloudWrapper = require('../api/lib/CloudWrapper.js');
const cw = new CloudWrapper();

const zlib = require('zlib');
const deflateAsync = util.promisify(zlib.deflate);
const rp = require('request-promise');

const PolicyManager2 = require('../alarm/PolicyManager2.js');
const LiveTransport = require('./LiveTransport.js');
const pm2 = new PolicyManager2();
const sem = require('./SensorEventManager.js').getInstance();
const ExceptionManager = require('../alarm/ExceptionManager.js');
const exceptionManager = new ExceptionManager();

const FireRouter = require('../net2/FireRouter');
const _ = require('lodash');
const ActionOpData = require('../lib/ActionOpData.js');

const platformLoader = require('../platform/PlatformLoader.js');
const platform = platformLoader.getPlatform();

const tokenManager = require('../util/FWTokenManager.js');
const { REDIS_KEY_MSP_DATA, REDIS_KEY_MSP_SYNC_OPS, FEATURE_MSP_SYNC_OPS, REDIS_KEY_EID_BLACKLIST } = require('../net2/Constants.js');
const { execFile } = require('child-process-promise');

const RECONNECT_DELAY_MAX = 5 * 60 * 1000; // socket.io defaults to 5s, way too aggressive for a server that is gone for good
const RECONNECT_NOW_MIN_INTERVAL = 10 * 1000; // a flapping network may restart a disconnected session at most this often
const SESSION_TTL = 24 * 60 * 60 * 1000; // idle lifetime of a non-msp (my.firewalla) session
const READONLY_ACCESS_PROFILE = "readonly_access"; // msp mobileAccess profile denied set/cmd via the eid blacklist

module.exports = class {
  constructor(name, config = {}, daemon = true) {
    this.name = name;
    const suffix = this.getKeySuffix(name);
    this.configServerKey = `ext.guardian.socketio.server${suffix}`;
    this.configRegionKey = `ext.guardian.socketio.region${suffix}`;
    this.configBizModeKey = `ext.guardian.business${suffix}`; // this key save msp instance basic info, e.g. id/name/plan
    this.configAdminStatusKey = `ext.guardian.socketio.adminStatus${suffix}`;
    this.configActiveTsKey = `ext.guardian.socketio.activeTs${suffix}`; // last time this session was known to be alive
    this.configSioSecretKey = `ext.guardian.socketio.secret${suffix}`; // {sid, secret} sent in box_registration
    // non-enumerable: callers serialize the Guardian (e.g. _precedeRecord's history copy), the secret must not go along
    Object.defineProperty(this, 'sioSecret', { value: null, writable: true });
    this.mspDataKey = `${REDIS_KEY_MSP_DATA}${suffix}`; // this key save msp user's info, e.g. targetlists
    this.liveTransportCache = {};
    this.socketConnected = false; // Track socket.io connectivity status
    if (daemon) {
      setInterval(() => {
        this.cleanupLiveTransport()
        this.truncateOpQueue().catch((err) => {
          log.error(`Failed to truncate op queue`, err);
        });
      }, (config.cleanInterval || 30) * 1000);
    }
  }

  cleanupLiveTransport() {
    for (const key in this.liveTransportCache) {
      const liveTransport = this.liveTransportCache[key];
      if (!liveTransport.isLivetimeValid()) {
        log.info("Destory live transport for", key);
        delete this.liveTransportCache[key];
      }
    }
  }

  async truncateOpQueue() {
    if (this.name == "default") {
      if (fc.isFeatureOn(FEATURE_MSP_SYNC_OPS)) {
        // keep the latest 100 ops
        await rclient.ltrimAsync(REDIS_KEY_MSP_SYNC_OPS, -100, -1);
      } else {
        await rclient.delAsync(REDIS_KEY_MSP_SYNC_OPS);
      }
    }
  }

  registerLiveTransport(key, options) {
    let liveTransport = this.liveTransportCache[key];
    if (!liveTransport) {
      liveTransport = new LiveTransport(options);
      this.liveTransportCache[key] = liveTransport;
    } else {
      // refresh stored request so a re-subscribe is not pinned to the first caller's message/replyid
      liveTransport.updateSubscription(options);
    }
    return liveTransport;
  }

  getKeySuffix(name) {
    if (name == "default") return '';
    return name ? `.${name.toLowerCase()}` : '';
  }

  async init() {
    const adminStatusOn = await this.isAdminStatusOn();
    if (adminStatusOn) {
      await this.start();
    }
    await this.handlLegacy();
  }

  scheduleCheck() {
    if (this.checkId) {
      clearInterval(this.checkId);
    }
    this.checkId = setInterval(async () => {
      await this.handlLegacy();
    }, 15 * 60 * 1000) // check every 15 mins
  }

  async handlLegacy() {
    // a my.firewalla session gets no membership check from the cloud, the only
    // sign it ended is the close command, which is lost when the box is offline
    if (await this.expireIdleSession()) return;
    // box might be removed from msp but it was offline before
    // remove legacy settings to avoid the box been locked forever
    const mspResult = await this.checkBoxWithMsp();
    log.info("Check box msp relationship with msp server result", mspResult);
    if (mspResult.is_member === true) return; // belong to msp, return
    if (mspResult.is_member === false) { // not belong to msp, reset
      await this.reset();
      return;
    }
    // fallback to check with cloud when msp is inactivated, or when the box token expired while the
    // box was offline after being removed (checkLicense then only ever returns 401)
    const cloudResult = await this.checkBoxWithCloud();
    log.info("Check box msp relationship with cloud result", cloudResult);
    if (!cloudResult) return;
    if (mspResult.check_license_failed === true && (cloudResult.status === 'inactive' || cloudResult.is_member === false)) {
      await this.reset();
    }
  }

  async checkBoxWithMsp() {
    const result = {};
    try {
      const region = await this.getRegion();
      const server = await this.getServer();
      const business = await this.getBusiness();
      if (business && business.jwtToken && server) {
        const licenseJSON = license.getLicense();
        const licenseString = licenseJSON && licenseJSON.DATA && licenseJSON.DATA.UUID;
        const uri = region ? `${server}/${region}/v1/binding/checkLicense/${licenseString}` : `${server}/v1/binding/checkLicense/${licenseString}`
        const options = {
          method: 'GET',
          family: 4,
          uri: uri,
          headers: {
            Authorization: `Bearer ${business.jwtToken}`,
            ContentType: 'application/json'
          },
          json: true
        }
        const checkResult = await rp(options)
        if (checkResult.id == business.id) {
          result.is_member = true;
        } else {
          log.forceInfo("The box doesn't belong to the msp anymore. From MSP", business.id);
          result.is_member = false;
        }
      }
    } catch (e) {
      log.warn("Check license from msp error", e && e.message, this.name);
      result.check_license_failed = true;
    }
    return result;
  }

  async checkBoxWithCloud() {
    let result;
    try {
      const server = await this.getServer();
      const business = await this.getBusiness();
      if (business && server) {
        const url = await rclient.getAsync("sys:bone:url");
        const token = await tokenManager.getToken();
        const gid = await et.getGID();
        const options = {
          method: 'POST',
          family: 4,
          uri: `${url}/msp/check_box`,
          headers: {
            Authorization: `Bearer ${token}`,
            ContentType: 'application/json'
          },
          json: {
            gid: gid,
            msps: [{ id: business.id, domain: server }]
          }
        }
        const checkResult = await rp(options);
        /*
          {
            "result": [
              {
                "id": "mspid1",
                "status": 'active' | 'inactive' | 'not_found',
                "is_member": true,
                "update": 1685065043122
              },
              {
                "id": "mspid2",
                "status": 'active' | 'inactive' | 'not_found',
                "update": 1685065058521
              }
            ]
          }
        */
        if (checkResult && checkResult.result) {
          result = _.find(checkResult.result, (m) => m.id == business.id);
        }
      }
    } catch (e) {
      log.warn("Check box msp relationship error", e && e.message, this.name);
    }
    return result;
  }

  async setServer(data) {
    if (await this.locked(data.id, data.force)) {
      throw { code: 423, msg: "Box had been locked" }
    }
    const { server, region } = data;
    if (server) {
      if (region) {
        await rclient.setAsync(this.configRegionKey, region);
      } else {
        await rclient.unlinkAsync(this.configRegionKey);
      }
      await rclient.setAsync(this.configServerKey, server);
      await this.touchActiveTs();
      this._scheduleRedisBackgroundSave();
    } else {
      throw new Error("invalid server");
    }
  }

  async locked(id, force) {
    if (force) return false;
    const business = await this.getBusiness(); // if the box belong to MSP, deny from logging to other web container or my.firewalla.com
    if (business && business.type == 'msp' && business.id != id) {
      return true;
    }
    return false;
  }

  async setMspData(data = {}) {
    const result = await rclient.setAsync(this.mspDataKey, JSON.stringify(data));
    await this.syncEidBlacklist(data).catch(err => log.error("Failed to sync eid blacklist from msp data", err.message));
    return result;
  }

  getReadonlyEids(data) {
    const mobileAccess = _.get(data, "mobileAccess");
    if (!_.isPlainObject(mobileAccess)) return [];
    return Object.keys(mobileAccess).filter(eid => _.get(mobileAccess[eid], "profileId") == READONLY_ACCESS_PROFILE);
  }

  // eid blacklist is managed by msp, replace it with readonly_access eids in msp mobileAccess
  async syncEidBlacklist(data) {
    if (!_.isPlainObject(_.get(data, "mobileAccess"))) return; // keep the blacklist as is if msp doesn't send mobileAccess
    const readonlyEids = this.getReadonlyEids(data);
    const multi = rclient.multi();
    multi.unlink(REDIS_KEY_EID_BLACKLIST);
    if (readonlyEids.length)
      multi.sadd(REDIS_KEY_EID_BLACKLIST, readonlyEids);
    await multi.execAsync();
    log.info("Sync eid blacklist with readonly eids in msp mobileAccess", readonlyEids);
  }

  async getMspData() {
    try {
      return JSON.parse(await rclient.getAsync(this.mspDataKey))
    } catch (e) {
      return [];
    }
  }

  async getBusiness() {
    const data = await rclient.getAsync(this.configBizModeKey);
    if (!data) {
      return null;
    }
    try {
      return JSON.parse(data);
    } catch (err) {
      log.error(`Failed to parse data, err: ${err}`, this.name);
      return null;
    }
  }

  async setBusiness(data) {
    if (await this.locked(data.id, data.force)) {
      throw { code: 423, msg: "Box had been locked" }
    }
    await rclient.setAsync(this.configBizModeKey, JSON.stringify(data));
  }

  async getSioSecret() {
    const data = await rclient.getAsync(this.configSioSecretKey);
    if (!data) return null;
    try {
      return JSON.parse(data);
    } catch (err) {
      log.error("Failed to parse socket.io secret", this.name); // the parse error quotes the data
      return null;
    }
  }

  // MSP takes the returned sid as the ack and then enforces the secret, so the secret must be on disk before
  // returning. Any failure throws (no ack) and MSP tries again later
  async setSioSecret(data = {}) {
    const { sid, secret } = data;
    if (typeof sid !== 'string' || !/^[A-Za-z0-9_-]{8,64}$/.test(sid) ||
      typeof secret !== 'string' || !/^[A-Za-z0-9_-]{32,128}$/.test(secret)) {
      const err = new Error("invalid socket.io sid or secret");
      err.code = 400;
      throw err;
    }
    // a Buffer: node_redis's debug output and errors print string args, not buffers
    await rclient.setAsync(this.configSioSecretKey, Buffer.from(JSON.stringify({ sid, secret })))
      .catch(() => { throw new Error("failed to store socket.io secret"); }); // a redis error carries the args
    // BGSAVE is refused while another save runs (that one may predate the SET); once ours is accepted, the
    // save that finishes next is ours or a later one, both holding the SET
    await rclient.bgsaveAsync();
    let status = null;
    for (let i = 0; i < 30 && !status; i++) {
      await delay(1000);
      const info = await rclient.infoAsync('persistence');
      if (/rdb_bgsave_in_progress:0/.test(info)) status = (info.match(/rdb_last_bgsave_status:(\w+)/) || [])[1] || 'unknown';
    }
    if (status !== 'ok') throw new Error(`socket.io secret not saved to disk: ${status || 'timeout'}`);
    // a redis restart in between reports ok but reloads an older snapshot without it
    if (await rclient.getAsync(this.configSioSecretKey) !== JSON.stringify({ sid, secret })) throw new Error("socket.io secret lost while saving");
    await execFile("sync", []);
    this.sioSecret = { sid, secret }; // sent in box_registration from the next connect, the current one is kept
    return { sid };
  }

  async getMspId() {
    const business = await this.getBusiness();
    const mspId = business ? business.id : "";
    return mspId;
  }

  async getServer() {
    const value = await rclient.getAsync(this.configServerKey);
    return value || "";
  }

  async getRegion() {
    return rclient.getAsync(this.configRegionKey);
  }

  async isAdminStatusOn() {
    const status = await rclient.getAsync(this.configAdminStatusKey);
    return status === '1';
  }

  async adminStatusOn() {
    return rclient.setAsync(this.configAdminStatusKey, '1');
  }

  async adminStatusOff() {
    return rclient.setAsync(this.configAdminStatusKey, '0');
  }

  // a session that predates this key starts its ttl now, so an upgrade never
  // expires a session that is still in use
  async getActiveTs() {
    const ts = Number(await rclient.getAsync(this.configActiveTsKey));
    if (ts) return ts;
    const now = Date.now();
    await rclient.setAsync(this.configActiveTsKey, now);
    return now;
  }

  async touchActiveTs() {
    await rclient.setAsync(this.configActiveTsKey, Date.now());
  }

  // a session carrying an msp business id, msp or support, has its own lifecycle
  // and its own membership check; a bare my.firewalla session only stays alive as
  // long as messages keep coming, so silence past the ttl means it is over
  async expireIdleSession() {
    const mspId = await this.getMspId();
    if (mspId) return false;
    const isAdminStatusOn = await this.isAdminStatusOn();
    if (!isAdminStatusOn) return false;
    const activeTs = await this.getActiveTs();
    if (Date.now() - activeTs < SESSION_TTL) return false;
    log.forceInfo(`No message from ${this.name} since ${new Date(activeTs).toISOString()}, treat the session as ended and close the socket io connection`);
    await this.stop();
    await rclient.unlinkAsync(this.configServerKey);
    await rclient.unlinkAsync(this.configRegionKey);
    await rclient.unlinkAsync(this.configActiveTsKey);
    // the socket.io secret stays (only unpair or reset clear it): a box presenting a secret MSP no longer records is still
    // accepted, while one that dropped it could be refused by a record MSP kept
    return true;
  }

  async getGuardianInfo() {
    const server = await this.getServer();
    const region = await this.getRegion();
    const business = await this.getBusiness();
    if (business) delete business.jwtToken;
    // whether the session is on: a signed-out session keeps its server, stop() and reset() turn this off
    const adminStatus = await this.isAdminStatusOn();
    return { server, region, business, alias: this.name, adminStatus };
  }

  isSocketConnected() {
    return this.socketConnected;
  }

  // The box's own network came back (a WAN up, a network config applied or reverted), but a disconnected
  // session keeps waiting out its socket.io backoff, up to RECONNECT_DELAY_MAX: MSP shows the box offline
  // for that long (firecommit#11576). Restart it, so it dials now and its backoff starts over.
  async reconnectNow(reason) {
    if (!this.socket || this.socketConnected) return;
    const now = Date.now();
    if (now - (this.lastReconnectNowTs || 0) < RECONNECT_NOW_MIN_INTERVAL) return;
    this.lastReconnectNowTs = now;
    log.info(`Socket IO reconnecting to ${this.name} now, ${reason}`);
    await this.start();
  }

  async setAndStartGuardianService(data) {
    const socketioServer = data.server;
    if (!socketioServer) {
      throw new Error("invalid guardian relay server");
    }
    const forceRestart = !this.socket || (await this.getRegion() != data.region) || (await this.getServer() != socketioServer)
    await this.setServer(data);

    forceRestart && await this.start();
  }

  async start() {
    this.scheduleCheck();
    if (this.name == "default") {
      this.scheduleSyncOpsToMsp();
    }
    const server = await this.getServer();
    if (!server) {
      throw new Error("socketio server not set");
    }

    this._stop();

    await this.adminStatusOn();

    const gid = await et.getGID();
    const eid = await et.getEID();
    const mspId = await this.getMspId();

    const region = await this.getRegion();
    const socketPath = region ? `/${region}/socket.io` : '/socket.io'
    this.sioSecret = await this.getSioSecret();
    this.socket = io(server, {
      path: socketPath,
      transports: ['websocket'],
      reconnectionDelayMax: RECONNECT_DELAY_MAX
    });
    if (!this.socket) {
      throw new Error("failed to init socket io");
    }

    // a failing handshake never reaches the connect/disconnect handlers, these
    // are the only trace of a relay we keep dialing without ever getting in
    let lastAttemptTs = Date.now();
    this.socket.io.on('reconnect_attempt', (attempt) => {
      const now = Date.now();
      log.info(`Socket IO reconnecting to ${this.name} ${server}, attempt ${attempt}, ${Math.round((now - lastAttemptTs) / 1000)}s since last attempt`);
      lastAttemptTs = now;
    });

    this.socket.on('connect_error', (err) => {
      log.info(`Socket IO connection to ${this.name} ${server} failed:`, err && err.message || err);
    });

    this.socket.on('connect', () => {
      this.socketConnected = true;
      lastAttemptTs = Date.now();
      log.forceInfo(`Socket IO connection to ${this.name} ${server}${region ? ", " + region : ""} is connected.`);
      this.socket && this.socket.emit("box_registration", Object.assign({
        gid: gid,
        eid: eid,
        mspId: mspId
      }, this.sioSecret)); // adds sid and secret once the box holds a secret
    });

    this.socket.on('disconnect', (reason) => {
      this.socketConnected = false;
      log.forceInfo(`Socket IO connection to ${this.name} ${server}${region ? ", " + region : ""} is disconnected. reason:`, reason);
    });

    const key = `send_to_box_${gid}`;
    this.socket.on(key, (message) => {
      if (message.gid === gid) {
        this.onMessage(gid, message).catch((err) => {
          log.error(`Failed to process message from group ${gid}`, err, this.name);
        });
      }
    })

    const liveKey = `realtime_send_to_box_${gid}`;
    this.socket.on(liveKey, (message) => {
      if (message.gid === gid) {
        switch (message.action) {
          case "keepalive":
            this.setRealtimeExpirationDate();
            break;
          case "close":
            this.resetRealtimeExpirationDate();
            break;
          default:
            this.setRealtimeExpirationDate();
            this.onRealTimeMessage(gid, message).catch((err) => {
              log.error(`Failed to process message from group ${gid}`, err, this.name);
            });
        }
      }
    })
  }

  scheduleSyncOpsToMsp() {
    if (this.syncOpsTask) {
      clearInterval(this.syncOpsTask);
    }
    this.syncOpsTask = setInterval(async () => {
      if (fc.isFeatureOn(FEATURE_MSP_SYNC_OPS)) {
        await this.syncOpsToMsp();
      }
    }, 5 * 1000);
  }

  _stop() {
    if (this.socket) {
      this.socket.disconnect();
      this.socket = null;
    }
    this.socketConnected = false;
  }

  async stop() {
    if (this.checkId) {
      clearInterval(this.checkId);
      this.checkId = null;
    }
    if (this.syncOpsTask) {
      clearInterval(this.syncOpsTask);
      this.syncOpsTask = null;
    }
    await this.adminStatusOff();
    this._stop();
  }

  // need find a better way to identify the msp related rules
  // a simple flag to identify the msp rules
  // mspData can't consistent with msp real time data if box is offline
  // in this case, once box remove from msp, box should use the flag to clean up msp related rules
  async isMspRelatedRule(rule, { mspData }) {
    const mspId = await this.getMspId();
    if (rule.msp_id == mspId && (rule.msp_rid || rule.purpose == 'mesh')) return true; // msp global rule or vpn mesh rule
    if (mspData && mspData.targetlists) {
      if (_.find(mspData.targetlists, { id: rule.target })) { // if it is msp target list rule
        return true;
      }
    }
    return false
  }

  // same staleness caveat as isMspRelatedRule above: mspData.targetlists may be stale if the
  // box was offline when the msp-side target list/membership changed
  async isMspRelatedException(exception, { mspData }) {
    if (mspData && mspData.targetlists) {
      if (_.find(mspData.targetlists, { id: exception['p.category.id'] })) { // if it references an msp target list
        return true;
      }
    }
    return false
  }

  async reset() {
    log.warn("Reset guardian settings", this.name);
    const mspId = await this.getMspId();
    try {
      // remove all msp related rules
      const count = await pm2.countActivePolicyNumber()
      const policies = await pm2.loadActivePoliciesAsync({ number: count });
      const mspData = await this.getMspData();
      await Promise.all(policies.map(async p => {
        if (await this.isMspRelatedRule(p, { mspData })) {
          log.info("Remove msp policy", p.pid);
          await pm2.disableAndDeletePolicy(p.pid);
        }
      }))

      // remove all msp related exceptions, e.g. exceptions muting alarms on an msp target list;
      // these are not tied to any rule's lifecycle and would otherwise keep the target list's
      // category activated (and its hashset polled) forever
      const exceptions = await exceptionManager.loadExceptionsAsync();
      const mspRelatedEids = (await Promise.all(exceptions.map(async e =>
        await this.isMspRelatedException(e, { mspData }) ? e.eid : null
      ))).filter(eid => eid);
      if (mspRelatedEids.length) {
        log.info("Remove msp exceptions", mspRelatedEids);
        await exceptionManager.deleteExceptions(mspRelatedEids);
        // same notification netbot sends on exception:delete, otherwise FireMain keeps a stale
        // CategoryMatcher for the removed exception and can re-activate its target list
        sem.sendEventToOthers({
          type: "ExceptionChange",
          message: "msp exceptions removed"
        });
      }

      // reset no_auto_upgrade flags
      await upgradeManager.setAutoUpgradeState()

      if (platform.isFireRouterManaged()) {
        // delete related mesh settings (WireGuard and AmneziaWG)
        const networkConfig = await FireRouter.getConfig(true);
        let updateNetworkConfig = false;
        for (const ncKey of ['wireguard', 'amneziawg']) {
          const ifaces = networkConfig.interface[ncKey] || {};
          for (const intf of Object.keys(ifaces)) {
            if (ifaces[intf] && ifaces[intf].mspId == mspId) {
              networkConfig.interface[ncKey] = _.omit(networkConfig.interface[ncKey], intf);

              // delete dns config
              networkConfig.dns = _.omit(networkConfig.dns || {}, intf);

              // delete icmp config
              networkConfig.icmp = _.omit(networkConfig.icmp || {}, intf);

              // delete mdns_reflector config
              networkConfig.mdns_reflector = _.omit(networkConfig.mdns_reflector || {}, intf);

              // delete sshd config
              networkConfig.sshd = _.omit(networkConfig.sshd || {}, intf);

              // delete nat config
              const nat = networkConfig.nat || {};
              for (const key in nat) {
                if (key.startsWith(`${intf}-`)) {
                  delete nat[key];
                }
              }
              networkConfig.nat = nat;
              updateNetworkConfig = true;
            }
          }
        }
        if (updateNetworkConfig) {
          networkConfig.ts = Date.now();
          await FireRouter.setConfig(networkConfig);
        }
      }

      // disable msp features if not support msp
      if (this.name != "support") {
        const features = Object.keys(fc.getFeatures()).filter(i => i.startsWith('msp_'));
        for (const f of features) {
          await fc.disableDynamicFeature(f);
        }
      }
    } catch (e) {
      log.warn('Clean msp rules failed', e);
    }

    await rclient.unlinkAsync(this.configServerKey);
    await rclient.unlinkAsync(this.configRegionKey);
    await rclient.unlinkAsync(this.configBizModeKey);
    await rclient.unlinkAsync(this.configAdminStatusKey);
    await rclient.unlinkAsync(this.configActiveTsKey);
    await rclient.unlinkAsync(this.configSioSecretKey);
    this.sioSecret = null;
    if (this.name != "support")
      await rclient.unlinkAsync(REDIS_KEY_EID_BLACKLIST); // msp no longer manages the box, release its readonly eids
    await rclient.unlinkAsync(this.mspDataKey);
    this._stop();

    // no need to wait on this so that app/web can get the api response before key becomes invalid
    this.enable_key_rotation();

    // stop schedule check
    clearInterval(this.checkId);
    if (this.syncOpsTask) {
      clearInterval(this.syncOpsTask);
      this.syncOpsTask = null;
    }
    await rclient.unlinkAsync(REDIS_KEY_MSP_SYNC_OPS);
  }

  async enable_key_rotation() {
    await delay(10 * 1000);
    const gid = await et.getGID();
    await fc.enableDynamicFeature("rekey");
    await cw.getCloud().reKeyForAll(gid);
    // make sure the rekey config is saved to local storage
    this._scheduleRedisBackgroundSave();
  }

  isRealtimeValid() {
    return this.realtimeExpireDate && new Date() / 1000 < this.realtimeExpireDate;
  }

  setRealtimeExpirationDate() {
    this.realtimeExpireDate = Math.floor(new Date() / 1000) + 300; // extend for 5 mins
  }

  resetRealtimeExpirationDate() {
    this.realtimeExpireDate = 0;
  }

  // copy from netbot.js
  _scheduleRedisBackgroundSave() {
    if (this.bgsaveTask)
      clearTimeout(this.bgsaveTask);

    this.bgsaveTask = setTimeout(async () => {
      try {
        await platform.ledSaving().catch(() => undefined);
        const ts = Math.floor(Date.now() / 1000);
        await rclient.bgsaveAsync();
        const maxCount = 15;
        let count = 0;
        while (count < maxCount) {
          count++;
          await delay(1000);
          const syncTS = await rclient.lastsaveAsync();
          if (syncTS >= ts) {
            break;
          }
        }
        await execFile("sync", []);
      } catch (err) {
        log.error("Redis background save returns error", err.message);
      }
      await platform.ledDoneSaving().catch(() => undefined);
    }, 5000);
  }

  async onRealTimeMessage(gid, message) {
    if (this.realtimeRunning) {
      return;
    }

    const controller = await cw.getNetBotController(gid);
    const mspId = await this.getMspId();
    this.realtimeRunning = true;

    if (controller && this.socket) {
      const encryptedMessage = message.message;

      const rkeyts = message.rkeyts;

      if (rkeyts) {
        const localRkeyts = cw.getCloud().getRKeyTimestamp(gid);
        if (rkeyts !== localRkeyts) {
          log.error(`Unmatched rekey timestamp, likely the key is already rotated, app ts: ${new Date(rkeyts)}, box ts: ${new Date(localRkeyts)}`);
          return; // direct return without doing anything
        }
      }

      const receicveMessageAsync = util.promisify(cw.getCloud().receiveMessage).bind(cw.getCloud());
      const encryptMessageAsync = util.promisify(cw.getCloud().encryptMessage).bind(cw.getCloud());
      const decryptedMessage = await receicveMessageAsync(gid, encryptedMessage);
      decryptedMessage.mtype = decryptedMessage.message.mtype;
      decryptedMessage.obj.data.value.streaming = { id: decryptedMessage.message.obj.id };
      decryptedMessage.message.suppressLog = true; // reduce sse message

      while (this.isRealtimeValid()) {
        try {
          const response = await controller.msgHandlerAsync(gid, decryptedMessage, 'web');

          const input = Buffer.from(JSON.stringify(response), 'utf8');
          const output = await deflateAsync(input);

          const compressedResponse = JSON.stringify({
            compressed: 1,
            compressMode: 1,
            data: output.toString('base64')
          });

          const encryptedResponse = await encryptMessageAsync(gid, compressedResponse);

          try {
            if (this.socket) {
              this.socket.emit("realtime_send_from_box", {
                message: encryptedResponse,
                gid: gid,
                mspId: mspId
              });
            }
            log.debug("response sent back to web cloud via realtime, req id:", decryptedMessage.message.obj.id, this.name);
          } catch (err) {
            log.error('Socket IO connection error', err);
          }

          await delay(500); // self protection
        } catch (err) {
          log.error("Got error when handling request, err:", err);
          await delay(500); // self protection
          break;
        }
      }
      this.realtimeRunning = false;
    }
  }

  async onMessage(gid, message) {
    this.scheduleCheck(); // every time recived message, clean job and restart the check job
    this.touchActiveTs().catch((err) => log.error("Failed to refresh session active timestamp", err, this.name));
    const controller = await cw.getNetBotController(gid);
    const mspId = await this.getMspId();
    if (controller && this.socket) {
      const encryptedMessage = message.message;
      const replyid = message.replyid; // replyid will not encrypted
      let response, decryptedMessage, code = 200, encryptedResponse;
      // decryptRequest reports the request scheme (gcm/cbc-iv/legacy) so the
      // reply mirrors it; the iv/tag travel inside the message envelope.
      let replyScheme = 'legacy';
      try {
        const { decrypted, scheme } = await cw.getCloud().decryptRequest(gid, encryptedMessage);
        decryptedMessage = decrypted;
        replyScheme = scheme;
        decryptedMessage.mtype = decryptedMessage.message.mtype;
        const obj = decryptedMessage.message.obj;
        const item = obj.data.item;
        const value = JSON.parse(JSON.stringify(obj.data.value || {}))
        if (value.streaming) {
          // key by item + streaming.id so concurrent same-item queries get separate transports
          const key = value.streaming.id ? `${item}:${value.streaming.id}` : item;
          const liveTransport = this.registerLiveTransport(key, {
            alias: item,
            gid: gid,
            mspId: mspId,
            guardianAlias: this.name,
            message: decryptedMessage,
            streaming: value.streaming,
            replyid: replyid,
            socket: this.socket
          });
          switch (value.action) {
            case "keepalive":
              return liveTransport.setLivetimeExpirationDate();
            case "close":
              return liveTransport.resetLivetimeExpirationDate();
            default:
              return liveTransport.onLiveTimeMessage();
          }
        }
        response = await controller.msgHandlerAsync(gid, decryptedMessage, 'web');
        const input = Buffer.from(JSON.stringify(response), 'utf8');
        const output = await deflateAsync(input);
        const compressedResponse = JSON.stringify({
          compressed: 1,
          compressMode: 1,
          data: output.toString('base64')
        });
        encryptedResponse = await cw.getCloud().encryptResponse(gid, compressedResponse, replyScheme);
      } catch (err) {
        log.warn(`Process web message error`, err);
        if (err && err.message == "decrypt_error") {
          code = 412; // "decryption error"
        } else {
          code = 500; // "Unknown error"
        }
      }

      try {
        if (this.socket) {
          this.socket.emit("send_from_box", {
            // The reply IV (if any) is embedded in the message envelope, so no
            // top-level iv field. On error frames encryptedResponse is undefined.
            message: encryptedResponse,
            gid: gid,
            mspId: mspId,
            replyid: replyid,
            code: code
          });
        }
        log.debug("response sent to back web cloud, req id:", decryptedMessage ? decryptedMessage.message.obj.id : "decryption error", this.name);
      } catch (err) {
        log.error('Socket IO connection error', err);
      }
    }
  }

  async enqueueOp(op) {
    op.ts = Date.now() / 1000;
    await rclient.rpushAsync(REDIS_KEY_MSP_SYNC_OPS, JSON.stringify(op));
  }

  async pushOp(op) {
    await rclient.lpushAsync(REDIS_KEY_MSP_SYNC_OPS, JSON.stringify(op));
  }

  async pushOps(ops) {
    if (ops.length === 0) return;
    const serialized = ops.slice().reverse().map(op => JSON.stringify(op));
    await rclient.lpushAsync(REDIS_KEY_MSP_SYNC_OPS, ...serialized);
  }

  async dequeueOp() {
    const op = await rclient.lpopAsync(REDIS_KEY_MSP_SYNC_OPS);
    if (op) {
      return JSON.parse(op);
    }
    return null;
  }

  async dequeueOps(count) {
    const ops = [];
    for (let i = 0; i < count; i++) {
      // LPOP key count not support on redis 6.0.16
      const op = await rclient.lpopAsync(REDIS_KEY_MSP_SYNC_OPS);
      if (op == null) break;
      ops.push(JSON.parse(op));
    }
    return ops;
  }

  async syncOpsToMsp() {
    if (this.socket && this.isSocketConnected()) {
      const msgCount = await rclient.llenAsync(REDIS_KEY_MSP_SYNC_OPS);
      if (msgCount == 0) {
        return;
      }
      const gid = await et.getGID();
      const mspId = await this.getMspId();
      if (!gid || !mspId) {
        return;
      }
      const encryptMessageAsync = util.promisify(cw.getCloud().encryptMessage).bind(cw.getCloud());
      const MAX_OPS_PER_TIME = 100;

      const ops = await this.dequeueOps(MAX_OPS_PER_TIME);
      if (ops.length === 0)
        return;

      // compress, encrypt and emit all ops in one batch
      try {
        // log.debug("syncOpsToMsp: sync ops to msp", ops);
        log.debug(`syncOpsToMsp: sync ${ops.length} ops to msp`);
        const msg = {
          data: ops,
          replyid: "sync_op_from_box"
        }
        const buffer = Buffer.from(JSON.stringify(msg), 'utf8');
        const compressedData = await deflateAsync(buffer);
        const compressedMsg = JSON.stringify({
          compressed: 1,
          compressMode: 1,
          data: compressedData.toString('base64')
        });
        const encryptedMsg = await encryptMessageAsync(gid, compressedMsg);
        this.socket.emit("send_from_box", {
          message: encryptedMsg,
          gid: gid,
          mspId: mspId
        });
        log.info(`Synced ${ops.length} ops to msp`);
      } catch (err) {
        log.error(`Failed to sync ops to msp`, ActionOpData.errText(err));
        await this.pushOps(ops).catch(e => log.error(`Failed to push ops back`, ActionOpData.errText(e), ops.length));
      }
    }
  }
}
