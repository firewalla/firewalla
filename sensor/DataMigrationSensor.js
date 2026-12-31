/*    Copyright 2016-2022 Firewalla Inc.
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

const log = require('../net2/logger.js')(__filename);

const Sensor = require('./Sensor.js').Sensor;
const sem = require('./SensorEventManager.js').getInstance();

const rclient = require('../util/redis_manager.js').getRedisClient();
const pclient = require('../util/redis_manager.js').getPublishClient();

const HostTool = require('../net2/HostTool.js');
const hostTool = new HostTool();

const FlowAggrTool = require('../net2/FlowAggrTool.js');
const flowAggrTool = new FlowAggrTool();
const DNSTool = require('../net2/DNSTool.js');
const dnsTool = new DNSTool();
const IntelTool = require('../net2/IntelTool.js');
const intelTool = new IntelTool();
const HostManager = require('../net2/HostManager.js');
const hostManager = new HostManager();
const IdentityManager = require('../net2/IdentityManager.js');
const platform = require('../platform/PlatformLoader.js').getPlatform();

const ipTool = require('ip');
const _ = require('lodash');
const Constants = require('../net2/Constants.js');
const sysManager = require('../net2/SysManager.js');
const mode = require('../net2/Mode.js');
const fc = require('../net2/config.js');
const Message = require('../net2/Message.js');

class DataMigrationSensor extends Sensor {
  async run() {
    const previousMigrationCodeNames = await this._list_previous_migrations();
    const migrationCodeNames = this.config.migrationCodeNames;
    if (migrationCodeNames && migrationCodeNames.constructor.name == "Array") {
      // no need to do migration for previously recorded codenames
      const upgradeCodeNames = migrationCodeNames.filter((codeName) => {
        return !previousMigrationCodeNames.includes(codeName);
      })
      for (let codeName of upgradeCodeNames) {
        try {
          log.info("Start migration: " + codeName);
          await this._migrate(codeName);
          await this._set_migration_done(codeName);
          log.info("Migration complete: " + codeName);
          this._notifyMigrated(codeName);
        } catch (err) {
          log.error("Failed to migrate, code name: " + codeName, err);
        }
      }

      // rollback migrations that are previously done. This usually happens after version rollback
      const rollbackCodeNames = previousMigrationCodeNames.filter((code) => {
        return !migrationCodeNames.includes(code);
      });
      for (let codeName of rollbackCodeNames) {
        try {
          // looks like there should be symmetric rollback() function as an equivalent of migratie()?
          // but it is hardly useful since rollback code logic for a specific code name may also be reverted after rollback...
          await this._unset_migration_done(codeName);
        } catch (err) {
          log.error("Failed to rollback, code name: " + codeName, err);
        }
      }
    }
  }

  async _list_previous_migrations() {
    let migrations = await rclient.scanResults("migration:*");
    if (migrations && Array.isArray(migrations)) {
      migrations = migrations.map((migration) => {
        return migration.substring(10);
      });
    }
    return migrations || [];
  }

  async _is_migration_done(codeName) {
    return fc.isMigrationRecorded(codeName);
  }

  async _set_migration_done(codeName) {
    // record the time the migration ran so consumers can reason about it (e.g. LogQuery
    // waits bro.conn.expires past this before trusting baked flow intel)
    const ts = Math.floor(Date.now() / 1000);
    await rclient.setAsync("migration:" + codeName, ts);
    // let config.js update its in-memory migration state without a redis re-scan
    await pclient.publishAsync("migration:updated", JSON.stringify({ codeName, ts }));
  }

  async _unset_migration_done(codeName) {
    await rclient.delAsync("migration:" + codeName);
    await pclient.publishAsync("migration:updated", JSON.stringify({ codeName, ts: null }));
  }

  async _migrate(codeName) {
    switch (codeName) {
      case "clairvoyant": // Device has nowhere to hide through mac address!
        const hosts = await hostTool.getAllIPs();
        for (const host of hosts) {
          const mac = host.mac;
          const ips = host.ips;
          for (const ip of ips) {
            log.info("Mac of " + ip + " is " + mac);
            if (mac) {
              let key = "flow:conn:in:" + ip;
              let dstKey = "flow:conn:in:" + mac;
              if (await rclient.existsAsync(key)) {
                await rclient.zunionstoreAsync([dstKey, 2, key, dstKey, "AGGREGATE", "MAX"]);
                await rclient.delAsync(key);
              }

              key = "flow:conn:out:" + ip;
              dstKey = "flow:conn:out:" + mac;
              if (await rclient.existsAsync(key)) {
                await rclient.zunionstoreAsync([dstKey, 2, key, dstKey, "AGGREGATE", "MAX"]);
                await rclient.delAsync(key);
              }

              key = "stats:hour:in:" + ip;
              dstKey = "stats:hour:in:" + mac;
              if (await rclient.existsAsync(key)) {
                await rclient.zunionstoreAsync([dstKey, 2, key, dstKey, "AGGREGATE", "MAX"]);
                await rclient.delAsync(key);
              }

              key = "stats:hour:out:" + ip;
              dstKey = "stats:hour:out:" + mac;
              if (await rclient.existsAsync(key)) {
                await rclient.zunionstoreAsync([dstKey, 2, key, dstKey, "AGGREGATE", "MAX"]);
                await rclient.delAsync(key);
              }

              key = "stats:last24:" + ip + ":upload";
              dstKey = "stats:last24:" + mac + ":upload";
              if (ipTool.isV4Format(ip) && (await rclient.existsAsync(key))) { // only handle ip v4 stats since hash merge is too complicated
                await rclient.renameAsync(key, dstKey);
              }

              key = "stats:last24:" + ip + ":download";
              dstKey = "stats:last24:" + mac + ":download";
              if (ipTool.isV4Format(ip) && (await rclient.existsAsync(key))) { // only handle ip v4 stats since hash merge is too complicated
                await rclient.renameAsync(key, dstKey);
              }
            }
          }
        };
        break;
      case "bipartite_graph": // many-to-many relationship between domain and ip is like a bipartite graph
        const dnsIpKeys = await rclient.scanResults("dns:ip:*");
        const now = Math.ceil(Date.now() / 1000);
        for (let dnsIpKey of dnsIpKeys) {
          const keyType = await rclient.typeAsync(dnsIpKey);
          const newDnsIpKey = `r${dnsIpKey}`; // new key is 'rdns:ip:xxxx'
          if (keyType === "zset") {
            await rclient.zunionstoreAsync([newDnsIpKey, 2, dnsIpKey, newDnsIpKey, "AGGREGATE", "MAX"]);
            await rclient.delAsync(dnsIpKey);
            await rclient.expireAsync(newDnsIpKey, 86400);
            continue;
          }
          if (keyType !== "hash")
            continue;
          const dnsEntry = await rclient.hgetallAsync(dnsIpKey);
          await rclient.delAsync(dnsIpKey);
          const ip = dnsIpKey.substring(7);
          if (!ipTool.isV4Format(ip) && !ipTool.isV6Format(ip))
            continue;
          if (dnsEntry && dnsEntry.host) {
            await rclient.zaddAsync(newDnsIpKey, dnsEntry.lastActive || now, dnsEntry.host);
            await rclient.expireAsync(newDnsIpKey, 86400);
          }
        }
        break;
      case "per_wan_data_usage": {
        try {
          if (!await mode.isRouterModeOn() || !fc.isFeatureOn("data_plan"))
            break;
          const dataPlan = await rclient.getAsync(Constants.REDIS_KEY_DATA_PLAN_SETTINGS);
          if (dataPlan) {
            const dataPlanObj = JSON.parse(dataPlan);
            const {date, total} = dataPlanObj;
            // on upgrade, fill wanConfs with all WAN interfaces if wan uuid is not defined in wanConfs
            if (!_.has(dataPlanObj, 'wanConfs')) {
              dataPlanObj.wanConfs = {};
            }
            const wanIntfs = sysManager.getWanInterfaces();
            for (const wanIntf of wanIntfs) {
              const wanUUID = wanIntf.uuid;
              if (!_.has(dataPlanObj.wanConfs, wanUUID)) {
                dataPlanObj.wanConfs[wanUUID] = {
                  date: date,
                  total: total,
                  enable: true,
                };
              }
            }
            await rclient.setAsync(Constants.REDIS_KEY_DATA_PLAN_SETTINGS,JSON.stringify(dataPlanObj));
          }
        } catch (err) {
          log.error(`Failed to migrate per_wan_data_usage, err: ${err}`);
        }
        break;
      }
      case "flow_inline_intel":
        // records when inline flow-intel baking became active (see _set_migration_done).
        // LogQuery uses this timestamp to decide when every stored flow is guaranteed to
        // carry a baked intel snapshot and query-time enrichment can be skipped.
        // Backfill the snapshot into pre-upgrade sumflow buckets to minimize aggregation
        // data loss during the transition, see backfillSumFlowCategory.
        await this.backfillSumFlowCategory();
        break;
      case "subdomains_zset": // legacy subdomains:<suffix> set is replaced by subdomains2:<suffix> zset
        await dnsTool.migrateLegacySubDomains();
        break;
      case "flow_inline_intel_cc":
        // same as flow_inline_intel for the security category (cc) of 'intel' records.
        // LogQuery waits on this one, as it is the later of the two
        await this.backfillSumFlowCategory();
        break;
      case "new_device_tag_undecided":
        await this.followQuarantinedDevices();
        break;
      case "virt_wan_group_index":
        await require('../net2/VirtWanGroupManager.js').rebuildIndex();
        break;
      default:
        log.warn("Unrecognized code name: " + codeName);
    }
  }

  // tells the processes reading data a migration rebuilt to read it again, once it is recorded as done
  _notifyMigrated(codeName) {
    switch (codeName) {
      case "virt_wan_group_index":
        // VirtWanGroupManager lists the groups from the uuid set from now on
        sem.sendEventToAll({ type: Message.MSG_VIRT_WAN_GROUP_UPDATED });
        break;
    }
  }

  // A device already in a quarantine group gets an entry in new_device_tag:undecided, so a move to
  // a quarantine-off network takes it out like a device quarantined from now on. The box kept no
  // record of who put it there, so a device quarantined by hand is included
  async followQuarantinedDevices() {
    const groups = new Set();
    for (const key of ['policy:system'].concat(await rclient.scanResults('policy:network:*'))) {
      const policy = JSON.parse(await rclient.hgetAsync(key, 'newDeviceTag'));
      if (policy && policy.tag)
        groups.add(String(policy.tag));
    }
    const entries = {};
    for (const host of await hostTool.getAllMACEntries()) {
      const [tags, userTags] = (await rclient.hmgetAsync(`policy:mac:${host.mac}`, 'tags', 'userTags')).map(v => JSON.parse(v) || []);
      if (!host.intf || tags.length !== 1 || !groups.has(String(tags[0])) || userTags.length)
        continue;
      const entry = `${host.intf},${tags[0]}`;
      if (await rclient.hsetnxAsync(Constants.REDIS_KEY_NEW_DEVICE_TAG_UNDECIDED, host.mac, entry))
        entries[host.mac] = entry;
    }
    log.info(`Following ${Object.keys(entries).length} quarantined devices`);
    // NewDeviceTagSensor may have read the hash already
    sem.emitLocalEvent({ type: 'NewDeviceTag:UndecidedAdded', entries, suppressEventLogging: true });
  }

  // Members written before the flow_inline_intel upgrade don't carry the coded category
  // (c) while newly written ones do, and the same goes for cc of 'intel' members after
  // flow_inline_intel_cc. zunionstore aggregates members by exact string, so
  // the same destination would split into two entries, each ranking lower and possibly
  // trimmed off by the sumflow cap (data loss). Backfill c into existing hourly buckets
  // so old and new members of one destination merge again.
  // upload/download/ipB/dnsB buckets carry c; local flow and ifB members don't, so they
  // have a single format and don't split.
  async backfillSumFlowCategory() {
    // hourly buckets of the retention window, current (still being written) hour first:
    // it is where new-format members accumulate alongside old ones, earlier buckets are
    // immutable
    const currentHourEnd = Math.ceil(Date.now() / 1000 / 3600) * 3600;
    const hours = [];
    for (let end = currentHourEnd; end > currentHourEnd - 86400; end -= 3600)
      hours.push(end);

    // same target set sumflow buckets are generated on, see sumViews
    await hostManager.getHostsAsync();
    const targets = hostManager.getActiveMACs();
    if (platform.isFireRouterManaged())
      targets.push(...IdentityManager.getAllIdentitiesGUID());
    const tags = await hostManager.getActiveTags(['group', 'user']);
    targets.push(...tags.filter(t => t && !_.isEmpty(t.macs)).map(t => `tag:${t.tag}`));
    const intfs = hostManager.getActiveIntfs();
    targets.push(...intfs.filter(i => i && !_.isEmpty(i.macs)).map(i => `intf:${i.intf}`));
    targets.push('global');

    const dimensions = [
      { dimension: 'upload' },
      { dimension: 'download' },
      { dimension: 'ipB', fd: 'in' },
      { dimension: 'ipB', fd: 'out' },
      { dimension: 'dnsB' },
    ];

    log.info(`Backfilling category into hourly sumflow buckets of ${targets.length} targets ...`);
    for (const end of hours) {
      for (const target of targets) {
        for (const { dimension, fd } of dimensions) {
          const key = flowAggrTool.getSumFlowKey(target, dimension, end - 3600, end, fd);
          await this.backfillSumFlowKey(key).catch((err) => {
            log.error("Failed to backfill sumflow", key, err.message);
          });
        }
      }
    }
  }

  async backfillSumFlowKey(key) {
    const memberScores = await rclient.zrangeAsync(key, 0, -1, "withscores");
    const transactions = [];
    for (let i = 0; i < memberScores.length; i += 2) {
      const member = memberScores[i];
      const score = Number(memberScores[i + 1]);
      if (member === "_") continue; // trim counter placeholder
      let entry;
      try {
        entry = JSON.parse(member);
      } catch (err) {
        continue;
      }
      if (!entry || !entry.destIP && !entry.domain)
        continue;
      // complete once it has c, and cc too when c is 'intel'
      if (entry.c && (entry.cc || intelTool.numberToCategory(entry.c) != 'intel'))
        continue;
      const intel = await intelTool.getIntel(entry.destIP, entry.domain ? [entry.domain] : []);
      if (!intel || !intel.category)
        continue; // no intel known for this destination, leave the member as is
      if (!entry.c)
        entry.c = await intelTool.categoryToNumber(intel.category);
      const cc = intelTool.getIntelCategory(intel);
      if (cc)
        entry.cc = cc;
      // getFlowStr keeps the member format canonical so it merges (zincrby) with newly
      // written members of the same destination
      const newMember = flowAggrTool.getFlowStr(entry.device, entry);
      if (newMember === member)
        continue; // nothing to add, and zrem would drop the member
      transactions.push(['zincrby', key, score, newMember]);
      transactions.push(['zrem', key, member]);
    }
    if (!_.isEmpty(transactions))
      await rclient.multi(transactions).execAsync();
  }
}

module.exports = DataMigrationSensor;
