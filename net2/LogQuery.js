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

const log = require('./logger.js')(__filename);

const flowStore = require('./FlowStore.js')
const sysManager = require('./SysManager')
const IntelTool = require('../net2/IntelTool');
const intelTool = new IntelTool();
const DestIPFoundHook = require('../hook/DestIPFoundHook');
const destIPFoundHook = new DestIPFoundHook();
const country = require('../extension/country/country.js')
const asn = require('../extension/asn/asn.js')
const HostTool = require('../net2/HostTool')
const hostTool = new HostTool()
const identityManager = require('../net2/IdentityManager.js');
const networkProfileManager = require('../net2/NetworkProfileManager.js');
const tagManager = require('../net2/TagManager.js');
const { mapLimit } = require('../util/asyncNative.js')

const Constants = require('../net2/Constants.js');
const DEFAULT_QUERY_INTERVAL = 24 * 60 * 60; // one day
const DEFAULT_QUERY_COUNT = 100;
const MAX_QUERY_COUNT = 5000;

const _ = require('lodash');
const firewalla = require('../net2/Firewalla.js');
const sl = firewalla.isApi() ? require('../sensor/APISensorLoader.js') : firewalla.isMain() ? require('../sensor/SensorLoader.js') : null;
const DomainTrie = require('../util/DomainTrie.js');
const sem = require('../sensor/SensorEventManager.js').getInstance();

class LogQuery {

  // override this
  mergeLog(result, incoming) {
    throw new Error('not implemented')
  }

  shouldMerge(previous, incoming) {
    throw new Error('not implemented')
  }

  // logs should already be sorted
  mergeLogs(logs, options) {
    if (options.no_merge) return logs

    let mergedLogs = [];
    let lastLog = null;

    logs.forEach(entry => {
      if (!lastLog || !this.shouldMerge(lastLog, entry)) {
        mergedLogs.push(entry);
        lastLog = entry;
      } else {
        this.mergeLog(lastLog, entry);
      }
    });

    return mergedLogs;
  }

  stringToJSON(string) {
    try {
      return JSON.parse(string);
    } catch(err) {
      log.debug('Failed to parse log', string)
      return null;
    }
  }

  optionsToFilter(options) {
    const filterKeys = ["include", "exclude"];
    const filter = JSON.parse(JSON.stringify(_.pick(options, filterKeys)));
    for (const key of filterKeys) {
      if (_.isArray(filter[key])) {
        for (const logicFilter of filter[key]) {
          for (const key of Object.keys(logicFilter)) {
            switch (key) {
              case "host":
              case "domain": { // convert domains in filter to DomainTrie for better lookup performance
                const trie = new DomainTrie();
                const domains = _.isArray(logicFilter[key]) ? logicFilter[key] : [logicFilter[key]];
                for (const domain of domains) {
                  if (domain.startsWith("*."))
                    trie.add(domain.substring(2), domain.substring(2));
                  else
                    trie.add(domain, domain, false);
                }
                logicFilter[key] = trie;
                break;
              }
              default: {
                if (_.isArray(logicFilter[key])) // convert array in filter to Set for better lookup performance
                  logicFilter[key] = new Set(logicFilter[key]);
              }
            }
          }
        }
      }
    }
    return filter
  }

  isLogValid(logObj, filter) {
    if (!logObj) return false

    if (_.isArray(filter.exclude)) {
      if (filter.exclude.some(f => this.isLogValid(logObj, f))) // discard log if it matches any excluded filter
        return false;
    }
    if (_.isArray(filter.include)) {
      if (filter.include.every(f => !this.isLogValid(logObj, f))) // discard log if no included filter is matched, beware that this also satisfies if include is an empty array
        return false;
    }
    for (const key in filter) {
      if (key === "exclude" || key === "include")
        continue;
      if (filter[key] === null) {
        if (logObj.hasOwnProperty(key) && logObj[key] !== null) // mismatch if log has non-null value on a key with null value in filter
          return false;
        continue;
      }
      if (!logObj.hasOwnProperty(key) && filter[key] !== false)
        return false;
      switch (filter[key].constructor.name) {
        case "DomainTrie": { // domain in log is always literal string, no need to take array of string into consideration
          const values = filter[key].find(logObj[key]);
          if (_.isEmpty(values))
            return false;
          break;
        }
        case "Set": {
          if (_.isArray(logObj[key])) {
            if (!logObj[key].some(val => filter[key].has(val)))
              return false;
          } else {
            if (!filter[key].has(logObj[key]))
              return false;
          }
          break;
        }
        case "String": {
          if (_.isArray(logObj[key])) {
            if (!logObj[key].includes(filter[key]))
              return false;
          } else {
            if (logObj[key] !== filter[key])
              return false;
          }
          break;
        }
        default:
          if (logObj[key] !== filter[key])
            return false;
      }
    }

    return true
  }

  // override this
  // convert to a simplified json format that's more readable by app
  toSimpleFormat(entry) {
    return entry
  }

  // results with ts behind feed.ts, results should have been sorted here
  validResultCount(options, results) {
    const safeIndex = results.findIndex(l => options.asc ? l.ts > options.ts : l.ts < options.ts)

    return safeIndex == -1 ? results.length : safeIndex
  }

  // The database reads the devices of one log type in one statement, so feeds that differ
  // only in the device become one feed whose mac is the list of them.
  joinFeeds(feeds) {
    const groups = new Map()
    for (const feed of feeds) {
      const id = feed.base.constructor.name + JSON.stringify(_.omit(feed.options, 'mac'))
      if (!groups.has(id)) groups.set(id, [])
      groups.get(id).push(feed)
    }
    return Array.from(groups.values()).map(group => group.length == 1 ? group[0]
      : { base: group[0].base, options: Object.assign({}, group[0].options, { mac: group.map(feed => feed.options.mac) }) })
  }

  /**
   * @param {Object} options - common options for all feeds
   * @param {Object[]} feeds - feeds of logs
   * @param {function} feeds[].query - function that gets log
   * @param {Object} feeds[].options - unique options for the query
   */
  async logFeeder(options, feeds, global = false) {
    options = this.checkArguments(options)
    const commonOptions = _.pick(options, ['ts', 'ets', 'asc', 'count'])
    log.verbose(`logFeeder ${feeds.length} feeds`, JSON.stringify(_.omit(options, 'macs')))
    if (!global && feeds.length > 1 && await flowStore.isSqliteOnly()) feeds = this.joinFeeds(feeds)
    feeds.forEach(f => {
      f.options = f.options || {};
      // feed based filter is only added in optionsToFeeds(), and we are only dealing with exclude for now
      // both include and exclude can only be array, check optionsToFilter()
      if (!_.isEmpty(f.options.exclude) || !_.isEmpty(options.exclude))
        f.options.exclude = [].concat(f.options.exclude || [], options.exclude || [])
      if (!_.isEmpty(options.include))
        f.options.include = options.include
      f.filter = this.optionsToFilter(f.options)
      Object.assign(f.options, commonOptions)
    })
    // log.debug( feeds.map(f => JSON.stringify(f) + '\n') )
    let results = []

    const toRemove = []
    // query every feed once concurrentyly to reduce io block
    results = _.flatten(await Promise.all(feeds.map(async feed => {
      // use half of the desired count to do initial concurrent query to reduce memory consumption
      const logs = await feed.base.getDeviceLogs(Object.assign({}, feed.options, {count: global ? options.count : Math.ceil(options.count/2)}))
      if (logs.length) {
        feed.options.ts = logs[logs.length - 1].ts
      } else {
        // no more elements, remove feed from feeds
        toRemove.push(feed)
      }
      // log.silly(JSON.stringify(_.omit(feed.options, 'exclude')), feed.filter)
      return logs.filter(log => feed.base.isLogValid(log, feed.filter))
    })))

    // the following code could be optimized further by using a heap
    results = _.orderBy(results, 'ts', options.asc ? 'asc' : 'desc')
    feeds = feeds.filter(f => !toRemove.includes(f))
    log.verbose(this.constructor.name, `Removed ${toRemove.length} feeds, ${feeds.length} remaining`, JSON.stringify(options))

    // always query the feed moves slowest
    let feed = options.asc ? _.minBy(feeds, 'options.ts') : _.maxBy(feeds, 'options.ts')
    if (!feed) return results
    let prevFeed, prevTS

    let validResultCount = this.validResultCount(feed.options, results)

    while (validResultCount < options.count) {

      prevFeed = feed
      prevTS = feed.options.ts

      let logs = await feed.base.getDeviceLogs(
        // cuts query count when there's no filter
        Object.assign(feed.options, {count: options.count - (Object.keys(feed.filter).length ? 0 : validResultCount)})
      )
      if (logs.length) {
        feed.options.ts = logs[logs.length - 1].ts // this is simple formatted data

        // log.silly(JSON.stringify(_.omit(feed.options, 'exclude')), feed.filter)
        logs = logs.filter(log => feed.base.isLogValid(log, feed.filter))
        if (logs.length) {
          // a more complicated but faster ordered merging without accessing elements via index.
          // result should be the same as
          // Array.prototype.push.apply(results, logs)
          // results.sort((a, b) => options.asc ? a.ts - b.ts : b.ts - a.ts )
          const merged = []
          let a = logs.shift();
          let b = results.shift();
          while (a || b) {
            if (a && (!b || options.asc ^ a.ts > b.ts)) {
              merged.push(a)
              a = logs.shift()
            } else {
              merged.push(b)
              b = results.shift()
            }
          }
          results = merged

          // leaving merging for front-end
          // results = this.mergeLogs(results, options);
        }
      } else if (global) {
        // when query system logs, stop when any of the feed is exhausted
        log.debug('System flow exhausted', feed.base.constructor.name,
          feed.options.local ? 'local' : feed.options.dns ? 'dns' : feed.options.ntp ? 'regular' : 'ntp',
          feed.options.block ? 'block' : 'accept', feed.options.ts)
        break
      } else {
        // no more elements, remove feed from feeds
        feeds = feeds.filter(f => f != feed)
        log.debug('Removing', feed.base.constructor.name, feed.options.direction,
          feed.options.local ? 'local' : feed.options.dns ? 'dns' : feed.options.ntp ? 'ntp' : 'regular',
          feed.options.block ? 'block' : 'accept', feed.options.mac, feed.options.ts)
      }

      feed = options.asc ? _.minBy(feeds, 'options.ts') : _.maxBy(feeds, 'options.ts')
      if (!feed) break
      if (feed == prevFeed && feed.options.ts == prevTS) {
        log.error("Looping!!", feed.base.constructor.name, feed.options)
        break
      }

      validResultCount = this.validResultCount(feed.options, results)
    }

    return results.slice(0, options.count)
  }

  checkArguments(options) {
    options = options || {}

    if (!options.count) options.count = DEFAULT_QUERY_COUNT
    if (options.count > MAX_QUERY_COUNT) options.count = MAX_QUERY_COUNT
    if (!options.asc) options.asc = false;
    if (!options.ts) {
      options.ts = options.asc ?
        options.begin || new Date() / 1000 - DEFAULT_QUERY_INTERVAL :
        options.end || new Date() / 1000
    }
    if (!options.ets) {
      options.ets = options.asc ?
        (options.end || options.ts + DEFAULT_QUERY_INTERVAL) :
        (options.begin || options.ts - DEFAULT_QUERY_INTERVAL)
    }

    delete options.begin
    delete options.end

    return options
  }

  validMacGUID(hostManager, mac) {
    if (!_.isString(mac)) return null
    if (hostTool.isMacAddress(mac)) {
      const host = hostManager.getHostFastByMAC(mac);
      if (!host || !host.o.mac) {
        return null
      }
      return mac
    } else if (identityManager.isGUID(mac)) {
      const identity = identityManager.getIdentityByGUID(mac);
      if (!identity) {
        return null
      }
      return identityManager.getGUID(identity)
    } else if (mac.startsWith(Constants.NS_INTERFACE + ':')) {
      const intf = networkProfileManager.getNetworkProfile(mac.substring(Constants.NS_INTERFACE.length + 1));
      if (!intf) {
        return null;
      }
      return mac
    }
  }

  async expendMacs(options) {
    log.debug('Expending mac addresses from options', options)

    const HostManager = require("../net2/HostManager.js");
    const hostManager = new HostManager();
    await hostManager.getHostsAsync()

    const excludedMacs = new Set();
    if (_.isArray(options.exclude)) {
      for (const exFilter of options.exclude) {
        if (exFilter.device && Object.keys(exFilter).length === 1) { // filter excluded device before redis query to reduce unnecessary IO overhead
          excludedMacs.add(exFilter.device);
        }
      }
    }
    let includedMacs = null;
    if (_.isArray(options.include) && options.include.every(f => f.device)) { // only consider included devices before redis query to reduce unnecessary IO overhead
      includedMacs = new Set();
      for (const inFilter of options.include) {
        inFilter.device && includedMacs.add(inFilter.device);
      }
    }

    let allMacs = [];
    if (options.mac) {
      // options.macValidated is set by callers that have already validated the
      // target mac/GUID against redis or a manager, so trust it directly instead
      // of doing an in-memory hostsdb lookup that may transiently miss inactive devices
      const mac = options.macValidated ? options.mac : this.validMacGUID(hostManager, options.mac)
      if (mac) {
        allMacs.push(mac)
      } else {
        throw new Error('Invalid mac value ' + options.mac)
      }
    } else if(options.macs && options.macs.length > 0){
      for (const m of options.macs) {
        const mac = this.validMacGUID(hostManager, m)
        mac && allMacs.push(mac)
      }
      if (allMacs.length == 0) {
        throw new Error('Invalid macs value ' + options.macs)
      }
    } else if (options.intf) {
      const intf = networkProfileManager.getNetworkProfile(options.intf);
      if (!intf) {
        throw new Error('Invalid Interface ' + options.intf)
      }
      if (intf.o && (intf.o.intf === "tun_fwvpn" || intf.o.intf.startsWith("wg") || intf.o.intf.startsWith("awg"))) {
        // add additional macs into options for VPN server network
        const allIdentities = identityManager.getIdentitiesByNicName(intf.o.intf);
        for (const ns of Object.keys(allIdentities)) {
          const identities = allIdentities[ns];
          for (const uid of Object.keys(identities)) {
            if (identities[uid])
              allMacs.push(identityManager.getGUID(identities[uid]));
          }
        }
      } else {
        allMacs = hostManager.getIntfMacs(options.intf);
      }
    } else if (options.tag) {
      const tag = tagManager.getTagByUid(options.tag);
      if (!tag) {
        throw new Error('Invalid Tag ' + options.tag)
      }
      allMacs = await hostManager.getTagMacs(options.tag);
    } else {
      const toMerge = [ identityManager.getAllIdentitiesGUID() ]

      if (options.audit || options.block || this.includeFirewallaInterfaces())
        toMerge.push(sysManager.getLogicInterfaces().map(i => `${Constants.NS_INTERFACE}:${i.uuid}`))

      allMacs = hostManager.getActiveMACs().concat(... toMerge)
    }

    if (!allMacs || !allMacs.length) return []

    allMacs = allMacs.filter(mac => !excludedMacs.has(mac));
    if (_.isSet(includedMacs))
      allMacs = allMacs.filter(mac => includedMacs.has(mac));
    log.silly('Expended mac addresses', allMacs)

    return allMacs
  }

  // get logs across different devices
  expendFeeds(options) {
    options = options || {}

    log.verbose('----====', this.constructor.name, 'expendFeeds', JSON.stringify(_.omit(options, 'macs')))

    const allMacs = options.macs || [ options.mac ]

    if (!Array.isArray(allMacs)) throw new Error('Invalid mac set ' + allMacs)

    delete options.macs // for a cleaner debug log
    delete options.mac

    const feeds = allMacs.map(mac => {
      return {
        base: this, // returning base class directly so member functions are all accessible
        options: Object.assign({mac}, options)
      }
    })

    // // query less each time to improve perf
    // options = Object.assign({count: options.count}, options)

    return feeds
  }

  // a local flow is stored under both devices, drop the destination side's copy when both are queried
  localCopyExclude(macs) {
    // fd "out" still covers ordinary copies written before the reverse marker, and audit copies
    return [{dstMac: macs, fd: "out"}, {dstMac: macs, reverse: true}]
  }

  async enrichWithIntel(logs, enrichIP = false) {
    // once the flow_inline_intel_cc migration matures, every stored record was written with
    // its intel snapshot baked in — absence of a category then means the flow simply has
    // no intel, so query-time intel:ip lookups are skipped across the board. It never runs
    // before flow_inline_intel, so it covers the category (c) as well
    const inlineIntelReady = intelTool.isInlineIntelReady('flow_inline_intel_cc');
    const categoryReady = intelTool.isInlineIntelReady();

    return mapLimit(logs, 50, async f => {
      // sumflow records (incl. ipB/dnsB) carry the coded category as-is; regular flows
      // are decoded in toSimpleFormat
      if (f.category == null && f.c != null) {
        const category = intelTool.numberToCategory(f.c);
        if (category) f.category = category;
      }
      // an intel record written before flow_inline_intel_cc carries no cc
      const skipIntel = inlineIntelReady || f.category != null && !(f.category == 'intel' && !f.cc)
      // the cc lookup reads local intel only, a cloud refresh is for a missing category
      const refreshIntel = !categoryReady && f.category == null
      // ignore dns and ntp here as ip intel doesn't make sense for intercepted flows
      if (f.ip && f.type == 'ip' && !f.local || enrichIP) {
        let intel
        if (!skipIntel) {
          intel = await intelTool.getIntel(f.ip, f.appHosts)

          // lodash/assign appears to be x4 times less efficient
          // Object.assign(f, _.pick(intel, ['country', 'category', 'app', 'host']))
          if (intel) {
            // a baked category wins over the live one
            if (intel.category && !f.category) f.category = intel.category
            const cc = intelTool.getIntelCategory(intel)
            if (cc) f.cc = cc
            // if (intel.app) f.app = intel.app
          }
        }

        const host = f.appHosts && f.appHosts[0] || intel && intel.host
        if (host) f.host = host

        // getIntel should always return host if at least 1 domain is provided
        delete f.appHosts

        if (!f.country) {
          const c = country.getCountry(f.ip)
          if (c) f.country = c
        }

        const a = asn.getASN(f.ip)
        if (a) f.asn = a

        // failed on previous cloud request, try again (only when we actually looked up)
        if (refreshIntel && (!intel || intel.cloudFailed)) {
          if (!firewalla.isApi()) {
            destIPFoundHook.processIP(f.ip);
          } else {
            // in fireapi, send to firemain for async intel check, which can use FastIntelPlugin and cloud
            sem.sendEventToFireMain({
              type: 'DestIP',
              ip: f.ip,
              skipReadLocalCache: true,
              suppressEventLogging: true
            });
          }
        }
      } else if (f.domain) {
        if (!skipIntel) {
          const intel = await intelTool.getIntel(undefined, [f.domain])

          if (intel) {
            if (intel.category && !f.category) f.category = intel.category
            const cc = intelTool.getIntelCategory(intel)
            if (cc) f.cc = cc
            // if (intel.app) f.app = intel.app
          }
        }
      }

      for (const rlKey of ['rl', 'drl'])
        if (f[rlKey]) {
          const c = country.getCountry(f[rlKey].split(':')[0]);
          if (c)
            f[rlKey+'Country'] = c;
        }

      // special handling of flows blocked by adblock, ensure category is ad,
      // better do this by consolidating cloud data for domain intel and adblock list
      if (f.reason == "adblock") {
          f.category = "ad";
          delete f.cc;
      }
      if (sl && !f.flowTags && (f.host || f.domain || f.ip)) {
        const nds = sl.getSensor("NoiseDomainsSensor");
        if (nds) {
          const flowTags = nds.find(f.host || f.domain || f.ip);
          if (!_.isEmpty(flowTags))
            f.flowTags = Array.from(flowTags);
        }
      }
      return f;
    })
  }

  async enrichSimpleLogs(logs, options = {}) {
    const filtered = (logs || []).filter(Boolean);
    if (_.isEmpty(filtered)) return filtered;

    if (options.enrich === false)
      return filtered;

    return this.enrichWithIntel(filtered, options.enrichIP);
  }

  async enrichSimpleLog(log, options = {}) {
    if (!log) return null;
    const logs = await this.enrichSimpleLogs([log], options);
    return logs[0] || null;
  }

  // override this
  getLogKey(target, options) {
    throw new Error('not implemented')
  }

  // Don't call this outside of LogQuery
  // note that some fields are added with intel enrichment
  // options should not contains filters with these fields when called with enrich = false
  async getDeviceLogs(options) {
    const target = options.mac
    if (!target) throw new Error('Invalid device')

    // a feed from joinFeeds(): its records carry their mac as system records do
    const joined = Array.isArray(target)
    const key = joined ? target.map(mac => this.getLogKey(mac, options)) : this.getLogKey(target, options);

    const results = await flowStore[joined ? 'rangeDevices' : 'range'](key, options.asc
      ? { min: options.ts, minEx: true, max: options.ets, asc: true, count: options.count }
      : { max: options.ts, maxEx: true, min: options.ets, count: options.count });

    log.silly(key, '(' + options.ts, options.ets, "LIMIT", 0 , options.count)
    if(results === null || results.length === 0)
      return [];

    const { enrich = true } = options
    delete options.enrich

    let logObjects = results
      .map(str => {
        const obj = this.stringToJSON(str)
        if (!obj) return null

        const s = this.toSimpleFormat(obj, options)
        s.device = target == 'system' || joined ? obj.mac : target; // record the mac address here
        return s;
      })

    if (enrich)
      logObjects = await this.enrichWithIntel(logObjects)

    return logObjects
  }
}

module.exports = LogQuery;
