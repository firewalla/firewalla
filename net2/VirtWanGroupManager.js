/*    Copyright 2019-2023 Firewalla Inc.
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

const log = require('./logger.js')(__filename);
const rclient = require('../util/redis_manager.js').getRedisClient();
const f = require('./Firewalla.js');
const sysManager = require('./SysManager.js');
const sem = require('../sensor/SensorEventManager.js').getInstance();
const VirtWanGroup = require('./VirtWanGroup.js');
const _ = require('lodash');
const Message = require('./Message.js');
const Constants = require('./Constants.js');

const AsyncLock = require('../vendor_lib/async-lock');
const lock = new AsyncLock();
const LOCK_REFRESH_WAN_GROUPS = "LOCK_REFRESH_VWGS";
const scheduler = require('../util/scheduler.js');
const fc = require('./config.js');

// DataMigrationSensor code name of the uuid set's rebuild
const MIGRATION_INDEX = "virt_wan_group_index";

class VirtWanGroupManager {
  constructor() {
    this.virtWanGroups = {};

    this.refreshJob = new scheduler.UpdateJob(this.refreshVirtWanGroups.bind(this), 3000);
    this.refreshJob.exec().catch((err) => {
      log.error("Failed to refresh virtual wan groups", err.message);
    });
    /*
    if (f.isMain()) {
      sem.once('IPTABLES_READY', async () => {
        log.info("Iptables is ready, apply virtual wan groups ...");
        this.refreshJob.exec().catch((err) => {
          log.error("Failed to refresh virtual wan groups", err.message);
        });
      });
    }
    */

    sem.on(Message.MSG_VIRT_WAN_GROUP_UPDATED, async () => {
      this.refreshJob.exec().catch((err) => {
        log.error("Failed to refresh virtual wan groups", err.message);
      });
    });
  }

  async toJson() {
    const result = [];
    for (const vwg of Object.values(this.virtWanGroups)) {
      const json = await vwg.toJson();
      result.push(json);
    }
    return result;
  }

  parse(o) {
    const result = {};
    result.uuid = o.uuid;
    result.name = o.name;
    result.type = o.type;
    if (_.isString(o.wans))
      result.wans = JSON.parse(o.wans);
    else
      result.wans = o.wans;
    if (_.isString(o.failback))
      result.failback = JSON.parse(o.failback);
    else
      result.failback = o.failback;
    if (_.isString(o.strictVPN))
      result.strictVPN = JSON.parse(o.strictVPN);
    else
      result.strictVPN = o.strictVPN;
    return result;
  }

  redisfy(o) {
    const result = {};
    result.uuid = o.uuid;
    result.name = o.name;
    result.type = o.type;
    result.failback = o.failback;
    result.strictVPN = o.strictVPN;
    if (_.isArray(o.wans))
      result.wans = JSON.stringify(o.wans);
    else
      result.wans = o.wans;
    return result;
  }

  async createOrUpdateVirtWanGroup(o) {
    if (!o.uuid) {
      o.uuid = require('uuid').v4();
    }
    const multi = rclient.multi();
    multi.hmset(VirtWanGroup.getRedisKeyName(o.uuid), this.redisfy(o));
    if (!o.hasOwnProperty("failback"))
      multi.hdel(VirtWanGroup.getRedisKeyName(o.uuid), "failback");
    if (!o.hasOwnProperty("strictVPN"))
      multi.hdel(VirtWanGroup.getRedisKeyName(o.uuid), "strictVPN");
    multi.sadd(Constants.REDIS_KEY_VIRT_WAN_GROUPS, o.uuid);
    await multi.execAsync();
    const event = {
      type: Message.MSG_VIRT_WAN_GROUP_UPDATED
    };
    sem.sendEventToAll(event);
  }

  async removeVirtWanGroup(uuid) {
    await this._deleteGroupRecord(uuid);
    const event = {
      type: Message.MSG_VIRT_WAN_GROUP_UPDATED
    };
    // make virtual wan group removal take effect immediately in fireapi
    if (f.isApi())
      delete this.virtWanGroups[uuid];
    sem.sendEventToAll(event);
  }

  // uuids of the groups in redis. the uuid set is complete once DataMigrationSensor has rebuilt it after this
  // version was installed, which it tells every process with MSG_VIRT_WAN_GROUP_UPDATED. before that the group
  // keys are listed
  async _listGroupUuids() {
    if (await fc.isMigrationRecorded(MIGRATION_INDEX))
      return rclient.smembersAsync(Constants.REDIS_KEY_VIRT_WAN_GROUPS);
    return this._scanGroupUuids();
  }

  async _scanGroupUuids() {
    const prefix = VirtWanGroup.getRedisKeyName("");
    return (await rclient.keysAsync(prefix + "*")).map(key => key.substring(prefix.length));
  }

  // a group's config and its entry in the uuid set go together
  async _deleteGroupRecord(uuid) {
    await rclient.multi()
      .unlink(VirtWanGroup.getRedisKeyName(uuid))
      .srem(Constants.REDIS_KEY_VIRT_WAN_GROUPS, uuid)
      .execAsync();
  }

  // rebuilds the uuid set from the group keys, run by DataMigrationSensor as the version is installed. a
  // downgraded version leaves the set as it was while it creates and removes groups, and its DataMigrationSensor
  // drops the record of this migration, so it runs again on the next upgrade. a uuid is only added, or removed
  // once its key is gone, so a group written meanwhile stays in the set
  async rebuildIndex() {
    const found = await this._scanGroupUuids();
    if (found.length)
      await rclient.saddAsync(Constants.REDIS_KEY_VIRT_WAN_GROUPS, found);
    for (const uuid of await rclient.smembersAsync(Constants.REDIS_KEY_VIRT_WAN_GROUPS)) {
      if (!await rclient.existsAsync(VirtWanGroup.getRedisKeyName(uuid)))
        await rclient.sremAsync(Constants.REDIS_KEY_VIRT_WAN_GROUPS, uuid);
    }
    log.info(`Indexed ${found.length} virtual wan groups`);
  }

  async refreshVirtWanGroups() {
    await lock.acquire(LOCK_REFRESH_WAN_GROUPS, async () => {
      const markMap = {};
      for (const uuid of await this._listGroupUuids()) {
        const data = await rclient.hgetallAsync(VirtWanGroup.getRedisKeyName(uuid));
        if (!data)
          continue;
        const o = this.parse(data);
        if (!this.virtWanGroups[uuid]) {
          const vwg = new VirtWanGroup(o);
          this.virtWanGroups[uuid] = vwg;
          if (f.isMain()) {
            (async () => {
              await sysManager.waitTillIptablesReady()
              log.info(`Creating environment for virtual wan group ${uuid} ...`);
              await vwg.createEnv();
              await vwg.refreshRT();
            })()
          }
        } else {
          const vwg = this.virtWanGroups[uuid];
          const updated = vwg.update(o);
          if (updated && f.isMain()) {
            (async () => {
              await sysManager.waitTillIptablesReady()
              log.info(`Updating routing for virtual wan group ${uuid} ...`, o);
              await vwg.refreshRT();
            })()
          }
        }
        markMap[uuid] = true;
      }
      const removedVwgs = Object.keys(this.virtWanGroups).filter(uuid => markMap[uuid] !== true).map(uuid => this.virtWanGroups[uuid]);
      for (const vwg of removedVwgs) {
        if (f.isMain()) {
          await this._deleteGroupRecord(vwg.uuid);
          (async () => {
            await sysManager.waitTillIptablesReady()
            log.info(`Destroying environment for virtual wan group ${vwg.uuid} ...`);
            await vwg.destroyEnv();
          })()
        }
        delete this.virtWanGroups[vwg.uuid];
      }
    }).catch((err) => {
      log.error("Failed to refresh virtual wan groups", err);
    });
  }

  // return a list of profile id of the group's enabled members, regardless of the group's kill
  // switch. A hard PBR rule to this group blocks on disconnect whether or not strictVPN is set,
  // see refreshRT().
  getAllEnabledVPNClients(uuid) {
    const list = [];
    const vwg = this.virtWanGroups[uuid];
    if (vwg && vwg.connState) {
      for (const client of Object.keys(vwg.connState)) {
        const clientState = vwg.connState[client];
        if (clientState && clientState.enabled == true && clientState.profileId) {
          list.push(clientState.profileId)
        }
      }
    }
    return list;
  }

  async getAllEnabledStrictVPNClients(uuid) {
    const vwg = this.virtWanGroups[uuid];
    if (!vwg || vwg.strictVPN != true)
      return [];
    return this.getAllEnabledVPNClients(uuid);
  }

}

module.exports = new VirtWanGroupManager();
