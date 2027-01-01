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

'use strict'

const log = require('../net2/logger.js')(__filename);

const rclient = require('../util/redis_manager.js').getRedisClient()
const pclient = require('../util/redis_manager.js').getPublishClient()

const Bone = require('../lib/Bone.js');

const sysManager = require('../net2/SysManager.js')
const tm = require('./TrustManager.js');

let instance = null;

const policyActiveKey = "policy_active";
const MAX_TIMEOUT_MS = 2147483647;
const activeBypassPolicyKey = "active_bypass_policy";
const policyIDKey = "policy:id";
const policyPrefix = "policy:";
const initID = 1;
const POLICY_MAX_ID = 65535; // iptables log use last 16 bit MARK as rule id
const MAX_IPSET_TESTS = 100000; // in one acl or route check, many more would not finish before batchTest() times out
// check and write atomically, so a policy deleted by another process is never written back
const HMSET_IF_EXISTS_LUA = `
if redis.call('EXISTS', KEYS[1]) == 0 then return 0 end
redis.call('HMSET', KEYS[1], unpack(ARGV))
return 1`;
// hit count and the latest hit time of a policy, only while it exists; lastHitTs never goes back
const ADD_HIT_STATS_IF_EXISTS_LUA = `
if redis.call('EXISTS', KEYS[1]) == 0 then return 0 end
redis.call('HINCRBY', KEYS[1], 'hitCount', ARGV[1])
local cur = tonumber(redis.call('HGET', KEYS[1], 'lastHitTs') or '0') or 0
local ts = tonumber(ARGV[2])
if ts and ts > cur then redis.call('HSET', KEYS[1], 'lastHitTs', ARGV[2]) end
return 1`;
const AsyncLock = require('../vendor_lib/async-lock');
const lock = new AsyncLock();
const LOCK_POLICY_ID = "LOCK_POLICY_ID";
const LOCK_DEVICE_CLEANUP = "LOCK_DEVICE_CLEANUP";
const { Address4, Address6 } = require('ip-address');
const Host = require('../net2/Host.js');
const Constants = require('../net2/Constants.js');
// pids reserved for synthetic rules (e.g. adblock TLS); getNextID never hands these out
const RESERVED_PIDS = new Set([Constants.RESERVED_PID_ADBLOCK_TLS]);

const sem = require('../sensor/SensorEventManager.js').getInstance();

const Block = require('../control/Block.js');
const { CategoryEntry } = require('../control/CategoryEntry.js');
const qos = require('../control/QoS.js');
const Bypass = require('../control/Bypass.js');

const { Rule } = require('../net2/Iptables.js');
const iptc = require('../control/IptablesControl.js');
const tlsc = require('../control/TLSSetControl.js');

const Policy = require('./Policy.js');

const HostTool = require('../net2/HostTool.js')
const ht = new HostTool()

const DomainIPTool = require('../control/DomainIPTool.js');
const domainIPTool = new DomainIPTool();

const domainBlock = require('../control/DomainBlock.js');

const CategoryUpdater = require('../control/CategoryUpdater.js')
const categoryUpdater = new CategoryUpdater()
const ExceptionManager = require('./ExceptionManager.js')
const exceptionManager = new ExceptionManager()
const CountryUpdater = require('../control/CountryUpdater.js')
const countryUpdater = new CountryUpdater()
const fc = require('../net2/config.js')

const scheduler = require('../extension/scheduler/scheduler.js')

const Queue = require('../util/BeeQueue.js')

const platform = require('../platform/PlatformLoader.js').getPlatform();
const policyCapacity = platform.getPolicyCapacity();

const DNSMASQ = require('../extension/dnsmasq/dnsmasq.js');
const dnsmasq = new DNSMASQ();

const NetworkProfile = require('../net2/NetworkProfile.js');
const Tag = require('../net2/Tag.js');
const tagManager = require('../net2/TagManager')
const ipset = require('../net2/Ipset.js');
const blockControl = require('../control/BlockControl.js');
const _ = require('lodash');

const { delay, isSameOrSubDomain, batchKeyExists, isDomainTargetValid, isIpInSubnet } = require('../util/util.js');
const validator = require('validator');
const iptool = require('ip');
const util = require('util');
const { exec, execFile } = require('child-process-promise');
const net = require('net');
const LRU = require('lru-cache');

const DNSTool = require('../net2/DNSTool.js');
const dnsTool = new DNSTool();

const IdentityManager = require('../net2/IdentityManager.js');
const Message = require('../net2/Message.js');
const AppTimeUsageManager = require('./AppTimeUsageManager.js');
const flowTool = require('../net2/FlowTool.js');
const auditTool = require('../net2/AuditTool.js');

const PolicyDisturbManager = require('./PolicyDisturbManager.js');

const VPNClient = require('../extension/vpnclient/VPNClient.js');
let hostManager;

const NetworkProfileManager = require('../net2/NetworkProfileManager.js');

const ruleSetTypeMap = {
  'ip': 'hash:ip',
  'net': 'hash:net',
  'remotePort': 'bitmap:port',
  'remoteIpPort': 'hash:ip,port',
  'remoteNetPort': 'hash:net,port'
}
const simpleRuleSetMap = {
  'ip': 'ip_set',
  'net': 'net_set',
  'remotePort': 'remote_port_set',
  'remoteIpPort': 'remote_ip_port_set',
  'remoteNetPort': 'remote_net_port_set',
  'domain': 'domain_set',
  'dns': 'domain_set'
}

const validActions = ["block", "allow", "qos", "route", "match_group", "alarm", "resolve", "address", "snat", "bypass"];
const DEVICE_RESOLVER_ERROR = "Resolver must be an IP address, optionally #port";

// the cloud counts every policy feedback as a block, so only blocking policies report
const intelFeedbackActions = ["block", "app_block"];

// zssids adds "server,proto:port,device" to these the moment a drop rule matches, must match its --block-set
const ZSSIDS_BLOCK_SET = "zssids_block_set";
const ZSSIDS_BLOCK_SET6 = "zssids_block_set6";

function submitPolicyIntelFeedback(feedbackAction, policy) {
  if (!intelFeedbackActions.includes(policy.action)) return;
  Bone.submitIntelFeedback(feedbackAction, policy).catch((err) => {
    log.error(`Failed to submit intel feedback`, feedbackAction, policy, err);
  });
}

class PolicyManager2 {
  constructor() {
    if (instance == null) {
      instance = this;

      scheduler.enforceCallback = (policy) => {
        const p = Object.assign(Object.create(Policy.prototype), policy);
        delete p.cronTime;
        return this.enforce(p); // recursively invoke enforce but removed the cronTime from the policy. It won't fall into scheduler again
      }

      scheduler.unenforceCallback = (policy) => {
        const p = Object.assign(Object.create(Policy.prototype), policy);
        delete p.cronTime;
        return this.unenforce(p); // recursively invoke unenforce but removed the cronTime from the policy. It won't fall into scheduler again
      }

      this.enabledTimers = {}

      this.ipsetCache = null;
      this.ipsetCacheUpdateTime = null;
      this.sortedActiveRulesCache = null;
      this.sortedRoutesCache = null;
      this.allRulesInitialized = false;

      this.tlsInstalled = false;

      this.policyCache = new LRU({max: 2000});
      sem.on('Policy:Updated', (event) => {
        const pid = event && event.pid;
        if (!isNaN(pid)) {
          this.policyCache.del(Number(pid));
        }
      });
      sem.on('Policy:CacheInvalidate', () => this.invalidatePolicyCache());
    }
    return instance;
  }

  shouldFilter(rule) {
    // this is to filter legacy schedule rules that is not compatible with current system any more
    // all legacy rules should already been migrated in OldDataCleanSensor, any leftovers should be bug
    // and here is a protection for that
    if (rule.cronTime && rule.cronTime.startsWith("* *")) {
      return true;
    }
    return false;
  }

  async removeBypassChainForPolicy(policy) {
    // check if policy type/action can have a related bypass chain
    // if yes, check if policy is removed from redis, then remove related bypass chain
    if ((policy.action == "block" || policy.action == "app_block" || policy.action == "disturb")) {
      if (!(await this.policyExists(policy.pid))) {
        const chainName = `FW_${policy.pid}_BYPASS`;
        const tables = ["filter", "mangle"];
        for (const table of tables) {
          if (!Bypass.isBypassChainExist(table, policy.pid)) {
            continue;
          }
          await Bypass.removeBypassChain(table, policy.pid).catch((err) => {
            log.error(`Failed to remove bypass chain for policy ${policy.pid} on table ${table}`, err.message);
          });
        }
      }
    }
  }

  async setupPolicyQueue() {
    this.queue = new Queue('policy', {
      removeOnFailure: true,
      removeOnSuccess: true
    });

    this.queue.on('error', (err) => {
      log.error("Queue got err:", err)
    })

    this.queue.on('failed', (job, err) => {
      // a deleted policy is already logged as a warning by the job itself
      if (err.message === "Policy not exist") return;
      log.error(`Job ${job.id} ${JSON.stringify(job.data)} failed with error ${err.message}`);
    });

    this.queue.destroy(() => {
      log.info("policy queue is cleaned up")
    })

    this.queue.process(async (job) => {
      const event = job.data;
      let policy = new Policy(event.policy);
      if (event.booting) {
        // loaded before the queue got to it: a change queued since may already be applied, and enforcing the
        // snapshot would replace that version's timers with its own
        const current = await this.getPolicy(policy.pid);
        if (!current) return;
        policy = current;
      }
      const oldPolicy = event.oldPolicy ? new Policy(event.oldPolicy) : null;
      const action = event.action

      if (this.shouldFilter(policy)) {
        return;
      }

      switch (action) {
        case "enforce": {
          try {
            log.verbose("START ENFORCING POLICY", policy.pid, action);
            await this.enforce(policy, { lifecycle: true })
          } catch (err) {
            // deleted while the job was queued, expected when a delete races an enable
            if (err.message === "Policy not exist")
              log.warn(`Policy ${policy.pid} was deleted before enforcement, skip`);
            else
              log.error("enforce policy failed", err, policy)
          } finally {
            log.verbose("COMPLETE ENFORCING POLICY", policy.pid, action);
          }
          break
        }

        case "unenforce": {
          try {
            log.info("START UNENFORCING POLICY", policy.pid, action);
            // if policy is disabled, skip unenforce
            if (policy.isDisabled()) {
              this.invalidateExpireTimer(policy);
              log.info("Policy is disabled, skip unenforce", policy.pid);
            } else {
              await this.unenforce(policy, { lifecycle: true })
            }
            await this.removeBypassChainForPolicy(policy);
          } catch (err) {
            log.error("unenforce policy failed:", err, policy)
            throw err;
          } finally {
            log.info("COMPLETE UNENFORCING POLICY", policy.pid, action);
          }
          break
        }

        case "reenforce": {
          try {
            log.info("START REENFORCING POLICY", policy.pid, action);
            if (oldPolicy) {
              // if oldPolicy is disabled, skip unenforce
              let oldPolicyUnenforced = false;
              if (oldPolicy.isDisabled()) {
                // its timers (e.g. resume from pause) are replaced by enforce() below
                log.info("Old policy is disabled, skip unenforce", oldPolicy.pid);
              } else {
                await this.unenforce(oldPolicy, { lifecycle: true });
                oldPolicyUnenforced = true;
              }

              await this.enforce(policy, { lifecycle: true }).catch(async (err) => {
                // a deleted policy has nothing to restore
                if (oldPolicyUnenforced && err.message !== "Policy not exist") {
                  // replacement failed after the old policy was already torn down; restore it so
                  // runtime enforcement doesn't diverge from the still-persisted old policy state
                  // without lifecycle: the timers stay those of the rule saved in redis, the new one
                  await this.enforce(oldPolicy).catch(rollbackErr => {
                    log.error("Failed to restore old policy after failed reenforcement", oldPolicy.pid, rollbackErr.message);
                  });
                }
                throw err;
              });
            }
          } catch (err) {
            if (err.message === "Policy not exist")
              log.warn(`Policy ${policy.pid} was deleted before reenforcement, skip`);
            else
              log.error("reenforce policy failed:", err, policy)
            // still fail the job: enforceOnQueue callers must not go on writing to a deleted policy
            throw err;
          } finally {
            log.info("COMPLETE ENFORCING POLICY", policy.pid, action);
          }
          break
        }

        case "incrementalUpdate": {
          try {
            const list = await domainIPTool.getAllIPMappings()
            for (const l of list) {
              const matchDomain = l.match(/ipmapping:domain:(.*)/)
              if (matchDomain) {
                const domain = matchDomain[1]
                await domainBlock.incrementalUpdateIPMapping(domain, {})
                return
              }

              const matchBlockSetDomain = l.match(/ipmapping:blockset:({^:}*):domain:(.*)/);
              if (matchBlockSetDomain) {
                const blockSet = matchBlockSetDomain[1];
                const domain = matchBlockSetDomain[2];
                await domainBlock.incrementalUpdateIPMapping(domain, { blockSet: blockSet })
                return;
              }

              const matchExactDomain = l.match(/ipmapping:exactdomain:(.*)/)
              if (matchExactDomain) {
                const domain = matchExactDomain[1]
                await domainBlock.incrementalUpdateIPMapping(domain, { exactMatch: 1 })
                return
              }

              const matchBlockSetExactDomain = l.match(/ipmapping:blockset:({^:}*):exactdomain:(.*)/);
              if (matchBlockSetExactDomain) {
                const blockSet = matchBlockSetExactDomain[1];
                const domain = matchBlockSetExactDomain[2];
                await domainBlock.incrementalUpdateIPMapping(domain, { exactMatch: 1, blockSet: blockSet });
              }
            }
          } catch (err) {
            log.error("incremental update policy failed:", err);
          } finally {
            log.info("COMPLETE incremental update policy");
          }
          break
        }

        default:
          log.error("unrecoganized policy enforcement action:" + action)
          return
      }
    })

    setInterval(() => {
      this.queue.checkHealth((error, counts) => {
        log.debug("Policy queue status:", counts);
      })

    }, 60 * 1000)

    return this.queue.ready();
  }

  // routes through the same serialized bee-queue as tryPolicyEnforcement, but awaits
  // completion and rejects on failure so callers can abort instead of racing/ignoring it
  enforceOnQueue(event) {
    return new Promise((resolve, reject) => {
      const job = this.queue.createJob(event);
      job.timeout(60 * 1000).save((err) => {
        if (err) reject(err);
      });
      job.on('succeeded', resolve);
      job.on('failed', reject);
    });
  }

  registerPolicyEnforcementListener() { // need to ensure it's serialized
    log.info("register policy enforcement listener")
    sem.on("PolicyEnforcement", (event) => {
      if (event && event.policy) {
        log.info("got policy enforcement event:" + event.action + ":" + event.policy.pid)
        if (this.queue) {
          const job = this.queue.createJob(event)
          job.timeout(60 * 1000).save((err) => {
            if (err) {
              log.error("Failed to create policy job", err.message);
            }
          })
        }
      }
    })
  }

  // invalidate ipset and active rules cache after policy update
  invalidatePolicyCache() {
    this.ipsetCache = null;
    this.sortedActiveRulesCache = null;
    this.sortedRoutesCache = null;
    this.activeBypassRulesCache = null;
  }

  tryPolicyEnforcement(policy, action, oldPolicy) {
    if (policy) {
      action = action || 'enforce'
      log.info("try policy enforcement:" + action + ":" + policy.pid)

      this.invalidatePolicyCache();

      sem.emitEvent({
        type: 'PolicyEnforcement',
        toProcess: 'FireMain',//make sure firemain process handle enforce policy event
        message: 'Policy Enforcement:' + action,
        action: action, //'enforce', 'unenforce', 'reenforce'
        policy: policy,
        oldPolicy: oldPolicy,
        suppressEventLogging: true,
      })
    }
  }

  async createPolicyIDKey() {
    await rclient.setAsync(policyIDKey, initID);
  }

  async getNextID() {
    return lock.acquire(LOCK_POLICY_ID, async () => {
      const prev = await rclient.getAsync(policyIDKey);
      if (prev) {
        while (true) {
          let next = await rclient.incrAsync(policyIDKey);
          if (next > POLICY_MAX_ID) {
            // wrap around
            await this.createPolicyIDKey();
            next = 1;
          }
          if (next === prev)
            throw new Error(`No free pid is available`);
          if (RESERVED_PIDS.has(next))
            continue;
          if (await rclient.existsAsync(`policy:${next}`))
            continue;
          return next;
        }
      } else {
        await this.createPolicyIDKey();
        return initID;
      }
    });
  }

  async addToActiveQueue(policy) {
    const score = parseFloat(policy.timestamp);
    const id = policy.pid;
    await rclient.zaddAsync(policyActiveKey, score, id);
    if (policy.action === "bypass") {
      await rclient.zaddAsync(activeBypassPolicyKey, score, id);
    }
  }

  // writes the fields only while the policy exists, so a deleted policy is never recreated, not even in part
  async updateFieldsIfExists(pid, fields) {
    return await rclient.evalAsync(HMSET_IF_EXISTS_LUA, 1, policyPrefix + pid, ..._.flatten(Object.entries(fields))) == 1;
  }

  // same as updateFieldsIfExists, queued on a batch; its result is 1 if written, 0 if the policy is gone
  batchUpdateFieldsIfExists(batch, pid, fields) {
    batch.eval(HMSET_IF_EXISTS_LUA, 1, policyPrefix + pid, ..._.flatten(Object.entries(fields)));
  }

  batchAddHitStatsIfExists(batch, pid, count, lastHitTs) {
    batch.eval(ADD_HIT_STATS_IF_EXISTS_LUA, 1, policyPrefix + pid, count, lastHitTs);
  }

  async _hmsetIfExists(policy) {
    if (!await this.updateFieldsIfExists(policy.pid, policy.redisfy()))
      throw new Error("Policy not exist");
  }

  // TODO: A better solution will be we always provide full policy data on calling this (requires mobile app update)
  // it's hard to keep sanity dealing with partial update and redis in the same time
  async updatePolicyAsync(policy) {
    if (!policy.pid)
      throw new Error("UpdatePolicyAsync requires policy ID");

    const policyKey = policyPrefix + policy.pid;

    if (policy instanceof Policy) {
      await this._hmsetIfExists(policy);
      return;
    }

    let existing = await this.getPolicy(policy.pid);

    if (!existing)
      throw new Error("Policy not exist");

    let merged = new Policy(Object.assign({}, existing, policy));

    if (merged.target && merged.type) {
      switch (merged.type) {
        case "mac":
          merged.target = merged.target.toUpperCase(); // always upper case for mac address
          break;
        case "dns":
        case "domain":
          merged.target = merged.target.toLowerCase(); // always lower case for domain block
          break;
        default:
        // do nothing;
      }
    }

    // a stored rule with a bad resolver can still be disabled and enabled
    const bad = p => p.isDeviceResolveRule() && !p.isDeviceUpstreamRule();
    if (bad(merged) && (!bad(existing) || merged.resolver !== existing.resolver || merged.action !== existing.action))
      throw new Error(DEVICE_RESOLVER_ERROR);

    await this._hmsetIfExists(merged);

    const emptyStringCheckKeys = ["expire", "expireTs", "cronTime", "duration", "activatedTime", "idleTs",
      "remote", "remoteType", "local", "localType", "localPort", "remotePort", "protocol",
      "parentRgId", "targetRgId", "targetList", "disturbLevel", 'appTimeUsage', "useBf",
      "notes", 
    ];

    for (const key of emptyStringCheckKeys) {
      if (!merged[key] || merged[key] === '')
        await rclient.hdelAsync(policyKey, key);
    }

    // an update that carries no device field must not delete one: the field is already empty in the
    // snapshot this merged, and a device cleanup may have written it in the meantime. losing it
    // would leave the rule applied to everything. scope and guids go together, since a rule written
    // before the guids field existed keeps its identities in scope
    const devicesGiven = policy.hasOwnProperty('scope') || policy.hasOwnProperty('guids');
    if (devicesGiven && _.isEmpty(merged.scope)) {
      await rclient.hdelAsync(policyKey, "scope");
    }
    if (policy.hasOwnProperty('tag') && _.isEmpty(merged.tag)) {
      await rclient.hdelAsync(policyKey, "tag");
    }
    if (devicesGiven && _.isEmpty(merged.guids)) {
      await rclient.hdelAsync(policyKey, "guids");
    }
    if (!merged.hasOwnProperty('appTimeUsage') || _.isEmpty(merged.appTimeUsage)) {
      await rclient.hdelAsync(policyKey, "appTimeUsage");
    }
    if (!merged.hasOwnProperty('disturbMethod') || _.isEmpty(merged.disturbMethod)) {
      await rclient.hdelAsync(policyKey, "disturbMethod");
    }
  }

  async savePolicyAsync(policy) {
    log.info("In save policy:", policy);
    const id = await this.getNextID();
    policy.pid = id + ""; // convert to string

    let policyKey = policyPrefix + id;
    await rclient.hmsetAsync(policyKey, policy.redisfy());
    await this.addToActiveQueue(policy);
    this.tryPolicyEnforcement(policy);
    submitPolicyIntelFeedback('block', policy);
    return policy;
  }

  async checkAndSave(policy, callback) {
    callback = callback || function () { }
    if (!(policy instanceof Policy)) callback(new Error("Not Policy instance"));
    //FIXME: data inconsistence risk for multi-processes or multi-threads
    try {
      if (this.isFirewallaOrCloud(policy) && (policy.action || "block") === "block") {
        callback(new Error("To keep Firewalla Box running normally, Firewalla Box or Firewalla Cloud can't be blocked."));
        return
      }
      if (policy.isDeviceResolveRule() && !policy.isDeviceUpstreamRule()) {
        callback(new Error(DEVICE_RESOLVER_ERROR));
        return
      }
      let policies = await this.getSamePolicies(policy)
      if (policies && policies.length > 0) {
        const samePolicy = policies[0]
        log.info(`policy with type:${policy.type}, target:${policy.target} already existed, ${samePolicy.pid}`)
        if (samePolicy.disabled && samePolicy.disabled == "1" && policy.disabled != "1") {
          // there is a policy in place and disabled, just need to enable it
          await this.enablePolicy(samePolicy)
          callback(null, samePolicy, "duplicated_and_updated")
        } else {
          callback(null, samePolicy, "duplicated")
        }
      } else {
        if (policy && policy.appTimeUsage){
          const usage = await AppTimeUsageManager.getAppTimeUsage(policy);
          policy.appTimeUsed = usage;
        }
        const data = await this.savePolicyAsync(policy);
        callback(null, data);
      }
    } catch (err) {
      log.error("failed to save policy:", err)
      callback(err)
    }
  }

  checkAndSaveAsync(policy) {
    return new Promise((resolve, reject) => {
      this.checkAndSave(policy, (err, policy, alreadyExists) => {
        if (err) {
          reject(err)
        } else {
          resolve({ policy, alreadyExists })
        }
      })
    })
  }

  async policyExists(policyID) {
    const check = await rclient.existsAsync(policyPrefix + policyID)
    return check == 1
  }

  async getPolicy(policyID, useCache = false) {
    if (useCache) {
      // update policy is removed from cache, safe to extend ttl here
      const policy = this.policyCache.get(policyID)
      if (policy) {
        return policy
      }
    }

    const results = await this.idsToPolicies([policyID])

    if (results == null || results.length === 0) {
      return null
    } else if (useCache) {
      this.policyCache.set(policyID, results[0])
    }

    return results[0]
  }

  async getPolicyForApp(policyID, useCache = false, options = {}) {
    const policy = await this.getPolicy(policyID, useCache);
    if (!policy) {
      return null;
    }

    const formattedPolicy = useCache ? _.cloneDeep(policy) : policy;
    await this.formatPolicyLastHitFlowForApp(formattedPolicy, options);
    return formattedPolicy;
  }

  async getSamePolicies(policy) {
    const count = await this.countActivePolicyNumber()
    let policies = await this.loadActivePoliciesAsync({ includingDisabled: true, number: count });

    if (policies) {
      return policies.filter(p => policy.isEqual(p))
    }
  }

  // These two enable/disable functions are intended to be used by all nodejs processes, not just FireMain
  // So cross-process communication is used
  // the real execution is on FireMain, check out _enablePolicy and _disablePolicy below
  async enablePolicy(policy) {
    if (policy.disabled != '1') {
      return policy // do nothing, since it's already enabled
    }
    await this._enablePolicy(policy)

    this.tryPolicyEnforcement(policy, "enforce")
    submitPolicyIntelFeedback('enable', policy)
    return policy
  }

  async disablePolicy(policy) {
    if (policy.disabled == '1') {
      return // do nothing, since it's already disabled
    }
    const oldPolicy = Object.assign(Object.create(Policy.prototype), policy);
    await this._disablePolicy(policy)
    this.tryPolicyEnforcement(oldPolicy, "unenforce")
    submitPolicyIntelFeedback('disable', policy)
  }

  async resetStats(policyIDs) {
    if (policyIDs && !Array.isArray(policyIDs))
      throw new Error('Invalid policy ID array', policyIDs)

    log.info("Trying to reset policy hit count:", policyIDs || 'all');

    const resetTime = Date.now() / 1000;
    const policyKeys = (policyIDs || await this.loadActivePolicyIDs()).map(this.getPolicyKey)
    const existingKeys = await batchKeyExists(policyKeys, 1500)

    for (const chunk of _.chunk(existingKeys, 1000)) {
      const batch = rclient.batch() // we don't really need transaction here
      for (const key of chunk) {
        batch.hdel(key, "hitCount", "lastHitTs", "lastHitFlow");
        this.batchUpdateFieldsIfExists(batch, key.substring(policyPrefix.length), { statsResetTs: resetTime });
      }
      await batch.execAsync()
    }

    sem.emitEvent({
      type: "Policy:StatsReset",
      toProcess: "FireMain",
      suppressEventLogging: true,
      policyIDs, // null means all policies are reset
      resetTime,
    });
  }

  async getPoliciesByAction(actions) {
    if (_.isString(actions)) actions = [actions]
    const policies = await this.loadActivePoliciesAsync({ includingDisabled: 1 });
    const results = {}

    for (const p of policies) {
      const action = p.action || 'undefined'
      if (actions && !actions.includes(action)) continue
      if (!results[action]) results[action] = []

      results[action].push(p)
    }

    return results
  }

  async createInboundFirewallRule() {
    const policy = new Policy({
      action: 'block',
      direction: 'inbound',
      type: 'mac',
      method: 'auto',
    })
    return this.checkAndSaveAsync(policy)
  }

  async createActiveProtectRule() {
    const policy = new Policy({
      target: 'default_c',
      type: 'category',
      category: 'intel',
      method: 'auto',
    })
    await Block.setupCategoryEnv("default_c", "hash:net", 4096)
    // setup active protect category mapping file
    await dnsmasq.createCategoryMappingFile("default_c", [categoryUpdater.getIPSetName("default_c"), categoryUpdater.getIPSetNameForIPV6("default_c")]);
    return this.checkAndSaveAsync(policy)
  }

  async removeFromRefrencedBypassPolicies(policy) {
    if (!policy) return;
    if (!(policy.type == "category" || policy.type == "mac" || policy.type == "internet")) return; // currently only support category, mac and internet policy as bypass reference, can add more if needed in the future

    if (!(policy.action == "block" || policy.action == "app_block" || policy.action == "disturb")) return; // currently only support blocking and disturb policy as bypass reference, can add more if needed in the future

    const bypassPolicies = await this.loadActiveBypassPoliciesAsync();
    for (const bypassPolicy of bypassPolicies) {
      if (bypassPolicy.affectedPids && bypassPolicy.affectedPids.includes(String(policy.pid))) {
        const newAffectedPids = bypassPolicy.affectedPids.filter(pid => pid !== String(policy.pid));
        if (newAffectedPids.length === 0) {
          await this.disableAndDeletePolicy(bypassPolicy.pid);
        } else {
          const oldBypassPolicy = Object.assign(Object.create(Policy.prototype), bypassPolicy);
          bypassPolicy.affectedPids = newAffectedPids;
          await this.updatePolicyAsync(bypassPolicy);
          this.tryPolicyEnforcement(bypassPolicy, "reenforce", oldBypassPolicy);
        }
      }
    }
  }

  async disableAndDeletePolicy(policyID) {
    if (!policyID) return;

    let policy = await this.getPolicy(policyID);

    if (!policy) {
      return;
    }

    await this.deletePolicy(policyID); // delete before broadcast

    this.tryPolicyEnforcement(policy, "unenforce")
    // if PolicyID is refrenced by a bypass policy, remove it from the affectedPids list and update the bypass policy. 
    // If the affectedPids list is empty after removal, unenforce the bypass policy and delete it
    await this.removeFromRefrencedBypassPolicies(policy);

    submitPolicyIntelFeedback('unblock', policy);
  }

  getPolicyKey(pid) {
    return policyPrefix + pid;
  }

  // for autoblock revalidation dry run only
  async markAsShouldDelete(policyID) {
    return this.updateFieldsIfExists(policyID, { shouldDelete: "1" });
  }

  async deletePolicy(policyID) {
    log.info("Trying to delete policy " + policyID);
    const exists = this.policyExists(policyID)
    if (!exists) {
      log.error("policy " + policyID + " doesn't exists");
      return
    }

    const multi = rclient.multi();
    multi.zrem(policyActiveKey, policyID);
    multi.unlink(policyPrefix + policyID);
    multi.zrem(activeBypassPolicyKey, policyID);
    await multi.execAsync()
  }

  async deleteRuleGroupRelatedPolicies(uuid) {
    if (!uuid)
      return;
    let rules = await this.loadActivePoliciesAsync({ includingDisabled: 1 });
    const pidsToDelete = [];
    for (const rule of rules) {
      if (!rule.pid)
        continue;
      if (rule.parentRgId === uuid || rule.targetRgId === uuid)
        pidsToDelete.push(rule.pid);
    }
    for (const pid of pidsToDelete) {
      await this.disableAndDeletePolicy(pid);
    }
  }

  // enabled route rules to the wan in the capped set enforcement loads, schedules not resolved
  async countRouteRules(wanUUID) {
    const routes = (await this.loadActivePoliciesAsync()).filter(rule => rule.action === 'route' && rule.wanUUID === wanUUID);
    // split as Block.js enforces it, a rule without routeType is hard
    const softRoutes = routes.filter(rule => rule.routeType === 'soft').length;
    return { hardRoutes: routes.length - softRoutes, softRoutes };
  }

  async deleteVpnClientRelatedPolicies(profileId) {
    const rules = await this.loadActivePoliciesAsync({ includingDisabled: 1 });
    const pidsToDelete = [];
    for (const rule of rules) {
      if (!rule.pid)
        continue;
      if (rule.wanUUID && rule.wanUUID === `${Block.VPN_CLIENT_WAN_PREFIX}${profileId}`)
        pidsToDelete.push(rule.pid);
      if (rule.owanUUID && rule.owanUUID === `${Block.VPN_CLIENT_WAN_PREFIX}${profileId}`)
        pidsToDelete.push(rule.pid);
    }
    for (const pid of pidsToDelete) {
      await this.disableAndDeletePolicy(pid);
    }
  }

  async deleteVirtWanGroupRelatedPolicies(profileId) {
    const rules = await this.loadActivePoliciesAsync({ includingDisabled: 1 });
    const pidsToDelete = [];
    for (const rule of rules) {
      if (!rule.pid)
        continue;
      if (rule.wanUUID && rule.wanUUID === `${Block.VIRT_WAN_GROUP_PREFIX}${profileId}`)
        pidsToDelete.push(rule.pid);
    }
    for (const pid of pidsToDelete) {
      await this.disableAndDeletePolicy(pid);
    }
  }

  // await all async opertions here to ensure errors are caught
  // macs: a mac or guid, or an array of them
  async deleteMacRelatedPolicies(macs) {
    // identities are removed one call per identity, concurrently. two calls reducing the same
    // rule would each write the list they read, leaving the other's device on the rule
    return lock.acquire(LOCK_DEVICE_CLEANUP, () => this._deleteMacRelatedPolicies([].concat(macs)));
  }

  async _deleteMacRelatedPolicies(macs) {
    const macSet = new Set(macs)
    let rules = await this.loadActivePoliciesAsync({ includingDisabled: 1 })
    let policyIds = [];
    let policyKeys = [];
    let changed = false;

    for (let rule of rules) {
      // a mac rule's target is the device the rule applies to, a device rule's target(s) are the
      // remote devices of an Allowed Devices or disturb rule. both can be a MAC or an identity guid
      const targets = rule.type == 'mac' || rule.type == 'device' ? Policy.getTargets(rule) : [];
      // identity guids are moved from scope to guids when a rule is loaded, so both are checked
      const reducedTargets = targets.filter(t => !macSet.has(t));
      const reducedScope = (rule.scope || []).filter(m => !macSet.has(m));
      const reducedGuids = (rule.guids || []).filter(g => !macSet.has(g));
      const targetsShrank = reducedTargets.length < targets.length;
      const scopeShrank = reducedScope.length < (rule.scope || []).length;
      const guidsShrank = reducedGuids.length < (rule.guids || []).length;

      if (!targetsShrank && !scopeShrank && !guidsShrank)
        continue;

      // no device left to match, or nothing left to apply the rule to. tags, networks and a rule
      // group are applied beside scope and guids, so a rule that still has one of them stays
      const appliedToGone = !reducedScope.length && !reducedGuids.length
        && _.isEmpty(rule.tag) && _.isEmpty(rule.parentRgId);
      if (targetsShrank && !reducedTargets.length || (scopeShrank || guidsShrank) && appliedToGone) {
        policyIds.push(rule.pid);
        policyKeys.push('policy:' + rule.pid);
        this.tryPolicyEnforcement(rule, 'unenforce');
        continue;
      }

      const fields = {};
      if (scopeShrank || guidsShrank) {
        // both are written whenever either shrinks: a rule written before the guids field existed
        // keeps its guids inside scope, and writing one field alone would drop the other's devices
        // and leave the rule applied to everything
        fields.scope = JSON.stringify(reducedScope);
        fields.guids = JSON.stringify(reducedGuids);
      }
      if (targetsShrank) {
        if (macSet.has(rule.target))
          fields.target = reducedTargets[0];
        if (!_.isEmpty(rule.targets))
          fields.targets = JSON.stringify(reducedTargets);
      }
      if (!await this.updateFieldsIfExists(rule.pid, fields)) {
        log.info(`Policy ${rule.pid} was deleted meanwhile, skip removing devices`);
        continue;
      }
      changed = true;
      const newRule = await this.getPolicy(rule.pid)

      this.tryPolicyEnforcement(newRule, 'reenforce', rule);

      log.info('remove devices from policy:' + rule.pid, _.intersection(_.concat(targets, rule.scope, rule.guids), macs));
    }

    if (policyIds.length) { // policyIds & policyKeys should have same length
      await rclient.unlinkAsync(policyKeys);
      await rclient.zremAsync(policyActiveKey, policyIds);
      await rclient.zremAsync(activeBypassPolicyKey, policyIds);
      changed = true;
    }
    // FireApi answers acl:check and route:check from its own rule cache, also for removals FireMain makes
    if (changed)
      sem.sendEventToFireApi({ type: 'Policy:CacheInvalidate', message: 'device related policies changed', suppressEventLogging: true });
    log.info('Deleted', macs, 'related policies:', policyKeys);
  }

  async deleteTagRelatedPolicies(tag) {
    // device specified policy
    await rclient.unlinkAsync('policy:tag:' + tag);

    let rules = await this.loadActivePoliciesAsync({ includingDisabled: 1 })
    let policyIds = [];
    let policyKeys = [];
    let unenforcedRules = [];

    for (let rule of rules) {
      if (_.isEmpty(rule.tag) && rule.type !== "tag") continue;

      for (const type of Object.keys(Constants.TAG_TYPE_MAP)) {
        const tagUid = Constants.TAG_TYPE_MAP[type].ruleTagPrefix + tag;
        if (_.isArray(rule.tag) && rule.tag.some(m => m == tagUid)) {
          if (rule.tag.length <= 1) {
            const unenforced = await this.enforceOnQueue({ action: 'unenforce', policy: rule }).then(() => true).catch(err => {
              log.error(`Failed to unenforce policy ${rule.pid} while deleting tag ${tag}, leaving policy in place`, err.message);
              return false;
            });
            if (unenforced) {
              policyIds.push(rule.pid);
              policyKeys.push('policy:' + rule.pid);
              unenforcedRules.push(rule);
            }
          } else {
            const reducedTag = _.without(rule.tag, tagUid);
            const newRule = new Policy(Object.assign({}, rule, { tag: reducedTag }));

            const reenforced = await this.enforceOnQueue({ action: 'reenforce', policy: newRule, oldPolicy: rule }).then(() => true).catch(err => {
              log.error(`Failed to reenforce policy ${rule.pid} while deleting tag ${tag}, leaving tag list unchanged`, err.message);
              return false;
            });
            if (reenforced) {
              if (await this.updateFieldsIfExists(rule.pid, { tag: JSON.stringify(reducedTag) }))
                log.info('remove tag from policy:' + rule.pid, tag);
              else
                log.info(`Policy ${rule.pid} was deleted meanwhile, skip removing tag`, tag);
            }
          }
        }
      }
      if (rule.type === "tag" && rule.target == tag) {
        const unenforced = await this.enforceOnQueue({ action: 'unenforce', policy: rule }).then(() => true).catch(err => {
          log.error(`Failed to unenforce policy ${rule.pid} while deleting tag ${tag}, leaving policy in place`, err.message);
          return false;
        });
        if (unenforced) {
          policyIds.push(rule.pid);
          policyKeys.push(`policy:${rule.pid}`);
          unenforcedRules.push(rule);
        }
      }
    }

    if (policyIds.length) {
      await rclient.unlinkAsync(policyKeys);
      await rclient.zremAsync(policyActiveKey, policyIds);
      await rclient.zremAsync(activeBypassPolicyKey, policyIds);
      for (const rule of unenforcedRules) {
        await this.removeBypassChainForPolicy(rule).catch(err => {
          log.error(`Failed to remove bypass chain for policy ${rule.pid} while deleting tag ${tag}`, err.message);
        });
      }
    }
    // invalidate once at the end, after iptables/redis are fully settled, so a concurrent
    // checkACL()/checkRoute() never rebuilds the cache from a half-updated state
    this.invalidatePolicyCache();
    log.info('Deleted', tag, 'related policies:', policyKeys);
  }

  async idsToPolicies(ids) {
    const multi = rclient.multi();

    ids.forEach((pid) => {
      multi.hgetall(policyPrefix + pid);
    });

    const results = await multi.execAsync()

    let rr = results
      .map(r => {
        if (!r) return null;

        let p = null;
        try {
          p = new Policy(r)
        } catch (e) {
          log.error(e, r);
        } finally {
          return p;
        }
      })
      .filter(r => r != null)

    // recent first
    rr.sort((a, b) => {
      return b.timestamp - a.timestamp
    })

    return rr
  }

  async formatPolicyLastHitFlowForApp(policy, options = {}) {
    const lastHitFlow = _.get(policy, 'lastHitFlow');
    if (!policy || !_.isObject(lastHitFlow) || _.isEmpty(lastHitFlow) || lastHitFlow.ltype) {
      return policy;
    }

    const { kind } = lastHitFlow;
    let formatted = null;
    if (kind === 'audit') formatted = await auditTool.formatHitFlow(lastHitFlow, options);
    else if (kind === 'flow') formatted = await flowTool.formatHitFlow(lastHitFlow, options);

    formatted ? (policy.lastHitFlow = formatted) : delete policy.lastHitFlow;
    return policy;
  }

  async formatPoliciesForApp(policies, options = {}) {
    if (!_.isArray(policies) || _.isEmpty(policies)) {
      return policies;
    }

    await Promise.all(policies.map(async (policy) => {
      try {
        await this.formatPolicyLastHitFlowForApp(policy, options);
      } catch (err) {
        log.error(`Failed to format lastHitFlow for policy ${_.get(policy, 'pid')}:`, err.message);
      }
    }));

    return policies;
  }

  async loadActivePoliciesForApp(options = {}) {
    const policies = await this.loadActivePoliciesAsync(options);
    await this.formatPoliciesForApp(policies, options);
    return policies;
  }

  numberOfPolicies(callback) {
    callback = callback || function () { }

    rclient.zcount(policyActiveKey, "-inf", "+inf", (err, result) => {
      if (err) {
        callback(err);
        return;
      }

      // TODO: support more than 20 in the future
      callback(null, result > 20 ? 20 : result);
    });
  }

  async countActivePolicyNumber() {
    return rclient.zcardAsync(policyActiveKey);
  }

  async loadActivePolicyIDs(options = {}) {
    // options: { offset, number }
    const number = options.number || policyCapacity;
    const offset = options.offset || 0;
    return rclient.zrevrangeAsync(policyActiveKey, offset, offset + number - 1)
  }

  async loadActiveBypassPolicyIDs(options = {}) {
    const number = options.number || policyCapacity;
    const offset = options.offset || 0;
    return rclient.zrevrangeAsync(activeBypassPolicyKey, offset, offset + number - 1)
  }

  // we may need to limit number of policy rules created by user
  // options: { offset, number }
  async loadActivePoliciesAsync(options = {}) {
    const results = await this.loadActivePolicyIDs(options)
    const policyRules = await this.idsToPolicies(results)
    if (options.includingDisabled) {
      return policyRules
    } else {
      return policyRules.filter(r => r.disabled != "1") // remove all disabled/idle ones
    }
  }

  async loadActiveBypassPoliciesAsync(options = {}) {
    const results = await this.loadActiveBypassPolicyIDs(options)
    const policyRules = await this.idsToPolicies(results)
    if (options.includingDisabled) {
      return policyRules
    } else {
      return policyRules.filter(r => r.disabled != "1") // remove all disabled/idle ones
    }
  }

  async cleanActiveSet(options = {}) {
    const IDs = await this.loadActivePolicyIDs(options)
    const keys = IDs.map(this.getPolicyKey)
    const existingKeys = await batchKeyExists(keys, 1000)

    const IDtoDel = _.difference(IDs, existingKeys.map(k => k.substring(7)))
    if (!IDtoDel.length) return

    log.info('Deleting none existing ID from active set:', IDtoDel)
    await rclient.zremAsync(policyActiveKey, IDtoDel)
    await rclient.zremAsync(activeBypassPolicyKey, IDtoDel)
  }

  // cleanup before use
  async cleanupPolicyData() {
    // await this.cleanActiveSet()
    await domainIPTool.removeAllDomainIPMapping()
    await tm.reset();
  }

  // split rules to routing rules, inbound rules, internet blocking rules, intranet blocking rules & others
  // these three are high impactful rules
  splitRules(rules) {
    let routeRules = [];
    // inbound block internet rules
    let inboundBlockInternetRules = [];
    // inbound allow internet rules
    let inboundAllowInternetRules = [];
    // inbound block intranet rules
    let inboundBlockIntranetRules = [];
    // inbound allow intranet rules
    let inboundAllowIntranetRules = [];
    // outbound/bidirection internet block rules
    let internetRules = [];
    // outbound/bidirection intranet block rules
    let intranetRules = [];
    // oubound/bidirection allow rules
    let outboundAllowRules = [];
    let otherRules = [];

    rules.forEach((rule) => {
      if (rule.isRouteRuleToVPN()) {
        routeRules.push(rule);
      } else if (rule.isInboundInternetBlockRule()) {
        inboundBlockInternetRules.push(rule);
      } else if (rule.isInboundInternetAllowRule()) {
        inboundAllowInternetRules.push(rule);
      } else if (rule.isInboundIntranetBlockRule()) {
        inboundBlockIntranetRules.push(rule);
      } else if (rule.isInboundIntranetAllowRule()) {
        inboundAllowIntranetRules.push(rule);
      } else if (rule.isBlockingInternetRule()) {
        internetRules.push(rule);
      } else if (rule.isBlockingIntranetRule()) {
        intranetRules.push(rule);
      } else if (rule.isOutboundAllowRule()) {
        outboundAllowRules.push(rule);
      } else {
        otherRules.push(rule);
      }
    });

    return [
      routeRules,
      inboundBlockInternetRules, inboundAllowInternetRules,
      inboundBlockIntranetRules, inboundAllowIntranetRules,
      internetRules, intranetRules,
      outboundAllowRules, otherRules,
    ];
  }

  async getHighImpactfulRules() {
    const policies = await this.loadActivePoliciesAsync();
    return policies.filter((x) => {
      return x.isRouteRuleToVPN() ||
        x.isBlockingInternetRule() ||
        x.isBlockingIntranetRule();
    });
  }

  async enforceAllPolicies() {
    const start = Date.now();
    const isReboot = await rclient.getAsync(Constants.REDIS_KEY_RUN_REBOOT) == "1";

    const rules = await this.loadActivePoliciesAsync({ includingDisabled: 1 });

    const [routeRules, inboundBlockInternetRules, inboundAllowInternetRules, inboundBlockIntranetRules, inboundAllowIntranetRules,
      internetRules, intranetRules, outboundAllowRules, otherRules] = this.splitRules(rules);

    let initialRuleJob = (rule) => {
      return new Promise((resolve, reject) => {
        try {
          if (this.queue) {
            const job = this.queue.createJob({
              policy: rule,
              action: "enforce",
              booting: true
            })
            job.timeout(60000).save();
            job.on('succeeded', resolve);
            job.on('failed', resolve);
          }
        } catch (err) {
          log.error(`Failed to queue policy ${rule.pid}`, err)
          resolve(err)
        }
      })
    };

    await Promise.all(routeRules.map((rule) => initialRuleJob(rule)));

    log.info(">>>>>==== All Hard ROUTING policy rules are enforced ====<<<<<", routeRules.length);

    // enforce policy rules in priority order:
    // inbound block (internet > intranet) > inbound allow (internet > intranet) > outbound/bidirection block (internet > intranet) > outbound allow > others

    // enforce inbound block internet rules
    await Promise.all(inboundBlockInternetRules.map((rule) => initialRuleJob(rule)));
    log.info(">>>>>==== All inbound blocking internet rules are enforced ====<<<<<", inboundBlockInternetRules.length);

    sem.sendEventToFireMain({
      type: Message.MSG_OSI_INBOUND_BLOCK_RULES_DONE,
      message: ""
    });

    // enforce inbound allow internet rules
    await Promise.all(inboundAllowInternetRules.map((rule) => initialRuleJob(rule)));
    log.info(">>>>>==== All inbound allow internet rules are enforced ====<<<<<", inboundAllowInternetRules.length);

    // enforce inbound block intranet rules
    await Promise.all(inboundBlockIntranetRules.map((rule) => initialRuleJob(rule)));
    log.info(">>>>>==== All inbound blocking intranet rules are enforced ====<<<<<", inboundBlockIntranetRules.length);

    // enforce inbound allow intranet rules
    await Promise.all(inboundAllowIntranetRules.map((rule) => initialRuleJob(rule)));
    log.info(">>>>>==== All inbound allow intranet rules are enforced ====<<<<<", inboundAllowIntranetRules.length);


    // enforce outbound block internet rules
    await Promise.all(internetRules.map((rule) => initialRuleJob(rule)));

    log.info(">>>>>==== All internet blocking rules are enforced ====<<<<<", internetRules.length);

    // enforce outbound block intranet rules
    await Promise.all(intranetRules.map((rule) => initialRuleJob(rule)));

    log.info(">>>>>==== All intranet blocking rules are enforced ====<<<<<", intranetRules.length);

    // enforce outbound allow intranet rules
    await Promise.all(outboundAllowRules.map((rule) => initialRuleJob(rule)));
    log.info(">>>>>==== All outbound allow rules are enforced ====<<<<<", outboundAllowRules.length);

    sem.sendEventToFireMain({
      type: Message.MSG_OSI_RULES_DONE,
      message: ""
    });

    const initialOtherEnforcement = otherRules.map((rule) => initialRuleJob(rule));
    await Promise.all(initialOtherEnforcement);

    log.forceInfo(">>>>>==== All policy rules are enforced ====<<<<<", otherRules.length);
    this.allRulesInitialized = true;

    // Wait for the initial category/country cloud fetch to be attempted so the initial atomic
    // ipset swap captures as much state as possible. A category whose fetch fails is marked
    // attempted too, so only a slow fetch delays this.
    // Hard cap so a failing remote source doesn't stall startup indefinitely.
    const initWait = fc.getConfig().timing['policy.category.init_wait'] || 120
    const initWaitDeadline = Date.now() + initWait * 1000;
    let pending;
    while (
      (pending = [
        ...categoryUpdater.getUnattemptedCategories(),
        ...countryUpdater.getUnattemptedCategories()
      ]).length > 0
    ) {
      const remaining = initWaitDeadline - Date.now();
      if (remaining <= 0) {
        log.warn(`Category init wait timeout after ${initWait}s, still pending: ${pending.join(', ')}`);
        break;
      }
      log.info(`Waiting for ${pending.length} category/country init, ${Math.floor(remaining / 1000)}s left: ${pending.join(', ')}`);
      await delay(Math.min(2000, remaining));
    }

    // Finish initialization - this will process all queued rules (setup script runs, then rules are applied)
    await blockControl.finishInitialization();

    // the queued rules and ipsets are in the kernel now; processes outside firewalla
    // (e.g. vulcan) re-check their own chains on this. A plain channel rather than a
    // sem event, which would also fire listeners in the other firewalla processes.
    // The key is set first, so a subscriber that reads it after subscribing can't miss it
    try {
      const ts = Date.now();
      await rclient.setAsync('iptables:rebuilt_ts', ts);
      await pclient.publishAsync('iptables:rebuilt', String(ts));
    } catch (err) {
      log.error('Failed to publish iptables:rebuilt', err);
    }

    await rclient.setAsync(Constants.REDIS_KEY_POLICY_STATE, 'done')
    const end = Date.now();
    await rclient.setAsync(Constants.REDIS_KEY_POLICY_ENFORCE_SPENT, JSON.stringify({ spend: (end - start) / 1000, reboot: isReboot, ts: end / 1000 }));

    const event = {
      type: 'Policy:AllInitialized',
      message: 'All policies are enforced'
    }
    sem.sendEventToFireApi(event)
    sem.emitLocalEvent(event)
  }

  isAllRulesInitialized() {
    return this.allRulesInitialized;
  }

  parseDevicePortRule(target) {
    let matches = target.match(/(.*):(\d+):(tcp|udp)/)
    if (matches) {
      let mac = matches[1];
      return {
        mac: mac,
        port: matches[2],
        protocol: matches[3]
      }
    } else {
      return null
    }
  }

  isFirewallaOrCloud(policy) {
    const target = policy.target
    if (!_.isString(target)) return false
    // target check is only applicable to IP/MAC address or domain
    if (policy.type && !["ip", "mac", "dns"].includes(policy.type)) return false
    return target && (sysManager.isMyServer(target) ||
      // sysManager.myIp() === target ||
      sysManager.isMyIP(target) ||
      sysManager.isMyMac(target) ||
      // compare mac, ignoring case
      sysManager.isMyMac(target.substring(0, 17)) || // devicePort policies have target like mac:protocol:prot
      isSameOrSubDomain(target, 'firewalla.encipher.io') ||
      target.endsWith('.firewalla.encipher.io') ||
      isSameOrSubDomain(target, 'firewalla.com') ||
      target.endsWith('.firewalla.com') ||
      isSameOrSubDomain(target, 'firewalla.net') ||
      target.endsWith('.firewalla.net')
    )
  }

  needDisturbRegister(policy) {
    if (policy && policy.disturbPretreatDone) return false;
    // Time usage owns the outer lifecycle; disturb is applied only after quota state changes.
    if (this.needAppTimeUsageRegister(policy)) return false;

    const isDisturbAction = policy && policy.action === 'disturb';
    const hasQuota = policy && policy.appTimeUsage && policy.appTimeUsage.disturbQuota != undefined;

    return isDisturbAction || hasQuota;
  }

  needAppTimeUsageRegister(policy) {
    if (policy && policy.appTimeUsageRegisterDone) return false;
    return policy && policy.appTimeUsage;
  }

  // lifecycle: the call is for the rule as a whole (the policy queue), which owns the rule's timers (resume from
  // pause, expire, auto delete): they are replaced to follow this version of the rule. the managers that enforce
  // part of a rule from a copy (scheduler windows, disturb, time usage) leave them alone
  async enforce(policy, { lifecycle = false } = {}) {
    if (lifecycle)
      this.invalidateExpireTimer(policy);
    try {
      if (policy.disabled == 1) {
        if (lifecycle)
          this._setDisabledPolicyTimer(policy);
        return // ignore disabled policy rules
      }

      const expiring = policy.expire || policy.expireTs;
      if (expiring && this._endClock(policy).willExpireSoon()) {
        // skip enforce as it's already expired or expiring
        log.info(`Skip policy ${policy.pid} as it's already expired or expiring`)
        if (lifecycle)
          this._setExpiredPolicyTimer(policy);
        return;
      }

      try {
        if (policy.cronTime) {
          await scheduler.registerPolicy(policy);
        } else if (this.needDisturbRegister(policy)) {
          // this is a disturb policy, use DisturbManager to manage it
          await PolicyDisturbManager.registerPolicy(policy);
        } else if (this.needAppTimeUsageRegister(policy)) {
          // this is an app time usage policy, use AppTimeUsageManager to manage it. its copy has no expiry: the
          // rule's end is timed below, the copy is enforced per device until then
          await AppTimeUsageManager.registerPolicy(this._timeUsageCopy(policy));
        } else if (expiring) {
          await this._enforce(policy);
          this.notifyPolicyActivated(policy);
        } else {
          this.notifyPolicyActivated(policy);
          await this._enforce(policy); // regular enforce
        }
      } finally {
        // the end is timed here rather than by the managers above, which only enforce part of the rule. after
        // enforcement, as a first activation sets activatedTime, which a relative expire counts from, and also
        // when it failed: the rule is saved and still ends
        if (expiring && lifecycle)
          this._setRevokeTimer(policy);
      }
    } finally {
      const action = policy.action || "block";
      if (action === "block" || action === "app_block") {
        blockControl.scheduleRefreshConnmark();
      } else if (action === "route") {
        sem.sendEventToFireMain({
          type: Message.MSG_OSI_UPDATE_NOW,
          message: ""
        });
      }
    }
  }



  async _enforceBypass(bypassPolicy) {
    await this._applyBypass(bypassPolicy, "enforce");
  }

  async _applyBypass(bypassPolicy, action="enforce") {
    let {affectedPids, tag, pid, type, target, targets, scope, guids} = bypassPolicy;
    log.info(`${action} bypass policy ${pid} for affected policies ${affectedPids}, tag ${tag}`);
    const ruleScope = await this.resolveRuleScope(tag, pid, action);
    if (!ruleScope) return;
    let { intfs, tags } = ruleScope;

    if (_.isEmpty(targets)) {
      targets = [target];
    }

    const commonOptions = { pid, affectedPids, targets, type, tags, intfs, scope, guids, action, newDeviceTagUids: this.getNewDeviceTagUids(tags) };

    let needBypassDNS = false;
    let needBypassIptables = false;

    switch (type) {
      case "ip":
      case "net":
      case "remotePort":
      case "remoteIpPort":
      case "remoteNetPort":
        needBypassIptables = true;
        break;
      case "mac":
      case "internet":
        commonOptions.scope = bypassPolicy.getDeviceScope();
        needBypassIptables = true;
        break;
      case "dns":
      case "domain":
        needBypassDNS = true;
        needBypassIptables = true;
        break;
      case "domain_re":
        needBypassDNS = true;
        break;
      case "devicePort":
        let data = this.parseDevicePortRule(target);
        if (data && data.mac) {
          commonOptions.scope = [data.mac];
        }
        needBypassIptables = true;
        break;
      case "category":
        const derivedAppTargets = [];
        for (const catTarget of targets) {
          const derived = await this._getDerivedAppTargetsForCategory(catTarget);
          derivedAppTargets.push(...derived);
        }
        if (!_.isEmpty(derivedAppTargets)) {
          commonOptions.targets.push(...derivedAppTargets);
        }

        needBypassIptables = true;
        needBypassDNS = true;
        break;

      case "country":
      case "intranet":
      case "network":
      case "tag":
      case "device":
        needBypassIptables = true;
        break;
      default:
        throw new Error(`Unsupported bypass policy type ${type} for policy ${pid}`);
    }

    if (needBypassDNS) {
      await Bypass.bypassDNSRules(commonOptions);
    }
    
    if (needBypassIptables) {
      await Bypass.bypassIptablesRules(commonOptions);
    }
  }


  async _unenforceBypass(bypassPolicy) {
    await this._applyBypass(bypassPolicy, "unenforce");
  }

  // should be invoked right before the policy is effectively enforced, e.g., regular enforcement, schedule/pause until triggered
  notifyPolicyActivated(policy) {
    sem.emitLocalEvent({
      type: "Policy:Activated",
      policy,
      suppressEventLogging: true
    });
  }

  // should be invoked right before the policy is effectively unenforced, e.g., regular unenforcement, end of schedule, one time only
  notifyPolicyDeactivated(policy) {
    sem.emitLocalEvent({
      type: "Policy:Deactivated",
      policy,
      suppressEventLogging: true
    });
  }

  // this is the real execution of enable and disable policy
  async _enablePolicy(policy) {
    // remove activated time here, it will be refreshed when the rule is taking effect in _enforce,
    // some rules won't take effect immediately after being resumed, e.g., scheduled rule, time limit rule
    await this.updatePolicyAsync({
      pid: policy.pid,
      disabled: 0,
      activatedTime: "",
      idleTs: ''
    })
    policy.disabled = 0
    policy.activatedTime = ""
    log.info(`Policy ${policy.pid} is enabled`)
    return policy
  }

  async _disablePolicy(policy) {
    await this.updatePolicyAsync({
      pid: policy.pid,
      disabled: 1 // flag to indicate that this policy is revoked successfully.
    })
    policy.disabled = 1
    log.info(`Policy ${policy.pid} is disabled`)
    return policy
  }

  async _refreshActivatedTime(policy) {
    const now = new Date() / 1000
    let activatedTime = now;
    // retain previous activated time, this happens if policy is not deactivated normally, e.g., reboot, restart
    if (policy.activatedTime) {
      activatedTime = policy.activatedTime;
    }
    // written as two fields, not through a merged copy of the whole rule: enforcement runs beside
    // device cleanup, and rewriting the rest would undo its reductions. lastActivatedTime stays
    // when the rule is unenforced, activatedTime does not
    if (!await this.updateFieldsIfExists(policy.pid, { activatedTime, lastActivatedTime: activatedTime }))
      throw new Error("Policy not exist");
    policy.activatedTime = activatedTime
    policy.lastActivatedTime = activatedTime;
    return policy
  }

  async _removeActivatedTime(policy) {
    // dropped on its own for the same reason as in _refreshActivatedTime. an already deleted
    // policy leaves nothing to update, and the caller must still tear the rule down
    await rclient.hdelAsync(policyPrefix + policy.pid, "activatedTime");

    delete policy.activatedTime;
    return policy;
  }

  generateTaget(policy) {
    let { type, target, protocol, ip, net, port } = policy
    if (!_.isEmpty(target)) return target

    if (!_.isEmpty(ip) && !_.isArray(ip)) ip = [ip]
    if (!_.isEmpty(ip) && !_.isArray(net)) net = [net]
    if (!_.isEmpty(ip) && !_.isArray(port)) port = [port]

    switch (type) {
      case 'ip':
        return ip
      case 'net':
        return net
      case 'remotePort':
        return port
      case 'remoteIpPort': {
        let res = []
        for (const i of ip)
          for (const p of port)
            if (protocol)
              res.push(`${i},${protocol}:${p}`)
            else
              res.push(`${i}:${p}`)
        return res
      }
      case 'remoteNetPort': {
        let res = []
        for (const n of net)
          for (const p of port)
            if (protocol)
              res.push(`${n},${protocol}:${p}`)
            else
              res.push(`${n}:${p}`)
        return res
      }
    }
  }

  parseTags(unsorted) {
    let intfs = [];
    let tags = [];
    if (!_.isEmpty(unsorted)) {
      for (const tagStr of unsorted) {
        const parsed = Policy.parseTagStr(tagStr);
        if (!parsed)
          continue;
        if (parsed.type === "intf")
          intfs.push(parsed.uid);
        else
          tags.push(parsed.uid);
      }
    }
    tags = _.uniq(tags);

    return { intfs, tags }
  }

  // Resolve a rule's tag/interface scope. Returns null when the rule's tag field is
  // non-empty but names nothing usable, meaning the caller should stop.
  //
  // The existence filter applies to enforcement only. On enforce, a tag that no longer
  // exists must be dropped: Block.setupTagsRules() would call ensureCreateEnforcementEnv()
  // and create ipsets nothing will ever clean up. On unenforce the opposite holds -- the
  // tag being gone is the reason teardown must run, and the uid has to survive into
  // commonOptions.tags or the -D commands won't match what enforcement installed,
  // stranding FW_DISTURB_QOS_* jumps that pin the tag's ipsets at References != 0.
  async resolveRuleScope(tag, pid, action) {
    let { intfs, tags } = this.parseTags(tag)
    // do not check for interface validity here as some of them might not be ready during enforcement. e.g. VPN
    if (action === "enforce") {
      const tagExistenceChecks = await Promise.all(tags.map(t => tagManager.tagUidExists(t)))
      tags = tags.filter((_, index) => tagExistenceChecks[index])
    }
    // invalid tag should not continue
    if (tag && tag.length && !tags.length && !intfs.length) {
      const logFn = action === "enforce" ? log.verbose : log.warn;
      logFn(`Unknown policy tags format policy id: ${pid}, stop ${action} policy`);
      return null;
    }
    return { intfs, tags };
  }

  async _enforce(policy) {
    log.info(`Enforce policy ${policy.pid}:`, policy.action || "block", policy.type, policy.target, policy.scope, policy.tag);

    const type = policy["i.type"] || policy["type"]; //backward compatibility

    await this._refreshActivatedTime(policy);

    if (this.isFirewallaOrCloud(policy) && (policy.action || "block") === "block") {
      throw new Error("Firewalla and it's cloud service can't be blocked.")
    }

    // for now, targets is only used for multiple category block/app time limit/app disturb
    let { pid, scope, target, targets, action = "block", tag, remotePort, localPort, protocol, direction, upnp, trafficDirection, rateLimit,
      priority, qdisc, transferredBytes, transferredPackets, avgPacketBytes, wanUUID, owanUUID, origDst, origDport, snatIP, routeType, guids,
      parentRgId, targetRgId, ipttl, resolver, ipOnly, flowIsolation, dscpClass, increaseLatency, dropPacketRate } = policy;
    const qosRef = { pid, subKey: policy.qosSubKey };

    if (action === "app_block")
      action = "block"; // treat app_block same as block, but using a different term for version compatibility, otherwise, block rule will always take effect in previous versions

    const isBlockOrdisturb = (action === "block" || action === "disturb");
    const origAction = action;
    if (policy.needPolicyDisturb()) {
      action = "qos";  // treat app_disturb same as qos
      qdisc = "netem";
    }

    if (!validActions.includes(action)) {
      log.error(`Unsupported action ${action} for policy ${pid}`);
      return;
    }

    if (action === "bypass") {
      return this._enforceBypass(policy);
    }


    const ruleScope = await this.resolveRuleScope(tag, pid, "enforce");
    if (!ruleScope) return;
    let { intfs, tags } = ruleScope;

    const security = policy.isSecurityBlockPolicy();
    const subPrio = this._getRuleSubPriority(type);

    const seq = policy.getSeq()
    const purpose = policy.getSwitchedPurpose();
    const deviceUpstream = policy.isDeviceScopedUpstreamRule();

    let remoteSet4 = null;
    let remoteSet6 = null;
    let connSet4 = null;
    let connSet6 = null;
    let remoteSets = []; // only for multiple categories rule
    let connSets = [];
    let localPortSet = null;
    let remotePortSet = null;
    let remoteNegate = false;
    let remoteTupleCount = 1;
    let ctstate = null;
    let tlsHostSet = null;
    let tlsHostSets = []; // only for multiple categories rule
    let tlsHost = null;
    let skipFinalApplyRules = false;
    let qosHandler = null;
    if (localPort) {
      localPortSet = `c_bp_${pid}_local_port`;
      await ipset.create(localPortSet, "bitmap:port");
      await Block.batchBlock(localPort.split(","), localPortSet);
    }
    if (remotePort) {
      remotePortSet = `c_bp_${pid}_remote_port`;
      await ipset.create(remotePortSet, "bitmap:port");
      await Block.batchBlock(remotePort.split(","), remotePortSet);
    }

    if (upnp) {
      direction = "inbound";
      ctstate = "DNAT";
    }

    if (action === "qos") {
      qosHandler = await qos.allocateQoSHanderForPolicy(qosRef);
    }

    const devOpts = { tags, intfs, scope, guids };

    switch (type) {
      case "ip":

        if (action === "allow" && policy.trust) {
          await tm.addIP(target);
        }

      case "net": {
        remoteSet4 = Block.getDstSet(pid);
        remoteSet6 = Block.getDstSet6(pid);
        if (!_.isEmpty(tags) || !_.isEmpty(intfs) || !_.isEmpty(scope) || !_.isEmpty(guids) || parentRgId || localPortSet || remotePortSet || owanUUID || origDst || origDport || action === "qos" || action === "route" || action === "alarm" || action === "snat" || (seq !== Constants.RULE_SEQ_REG && !security)) {
          await ipset.create(remoteSet4, ruleSetTypeMap[type]);
          await ipset.create(remoteSet6, ruleSetTypeMap[type], true);
          await Block.block(target, Block.getDstSet(pid));
        } else {
          if (["allow", "block"].includes(action)) {
            // apply to global without specified src/dst port, directly add to global ip or net allow/block set
            const set = (security ? 'sec_' : '')
              + (action === "allow" ? 'allow_' : 'block_')
              + (direction === "inbound" ? "ib_" : (direction === "outbound" ? "ob_" : ""))
              + simpleRuleSetMap[type];
            // Block.block will distribute IPv4/IPv6 to corresponding ipset, additional '6' will be added to set name for IPv6 ipset
            await Block.block(target, set);
            return;
          }
        }
        break;
      }
      case "remotePort":
        remotePort = target;
      case "remoteIpPort":
      case "remoteNetPort": {
        const values = (target && target.split(',')) || [];
        if (values.length == 2 && (type === "remoteIpPort" || type === "remoteNetPort")) {
          // ip,port or net,port
          if (type === "remoteIpPort") {
            remoteSet4 = Block.getDstSet(pid);
            remoteSet6 = Block.getDstSet6(pid);
            await ipset.create(remoteSet4, "hash:ip");
            await ipset.create(remoteSet6, "hash:ip", true);
          }
          if (type === "remoteNetPort") {
            remoteSet4 = Block.getDstSet(pid);
            remoteSet6 = Block.getDstSet6(pid);
            await ipset.create(remoteSet4, "hash:net");
            await ipset.create(remoteSet6, "hash:net", true);
          }
          await Block.block(values[0], Block.getDstSet(pid));
          remotePort = values[1];
        }

        if (remotePort) {
          remotePortSet = `c_bp_${pid}_remote_port`;
          await ipset.create(remotePortSet, "bitmap:port");
          await Block.batchBlock(remotePort.split(","), remotePortSet);
        }
        break;
      }
      case "mac":
      case "internet": // mac is the alias of internet
        remoteSet4 = ipset.CONSTANTS.IPSET_MONITORED_NET;
        remoteSet6 = ipset.CONSTANTS.IPSET_MONITORED_NET;
        remoteNegate = true;
        remoteTupleCount = 2;
        scope = policy.getDeviceScope();
        if (["allow", "block", "resolve", "address", "route"].includes(action)) {
          if (direction !== "inbound" && !localPort && !remotePort) {
            const scheduling = policy.isSchedulingPolicy();
            if (action != "block" || policy.dnsmasq_only) { // dnsmasq_only + block indicates if DNS block should be applied on internet block
              // empty string matches all domains
              await dnsmasq.addPolicyFilterEntry([""], { pid, scope, intfs, tags, guids, action, parentRgId, seq, scheduling, resolver, ipOnly, wanUUID, routeType, deviceUpstream, purpose }).catch(() => { });
              dnsmasq.scheduleRestartDNSService();
            }
          }
        }
        if (action === "resolve" || action === "address") // no further action is needed for resolve rule
          return;
        break;
      case "domain":
      case "dns":
        remoteSet4 = Block.getDstSet(pid);
        remoteSet6 = Block.getDstSet6(pid);

        if (platform.isTLSBlockSupport() || platform.isUdpTLSBlockSupport()) { // default on
          // the tls host is interpolated into an iptables command line that runs as root, only a
          // plain domain can go there. an odd target still gets ipset enforcement below
          if (!isDomainTargetValid(target))
            log.error(`Target of policy ${pid} is not a valid domain, skip TLS rule`, target);
          else if (!policy.domainExactMatch && !target.startsWith("*."))
            tlsHost = `*.${target}`;
          else
            tlsHost = target;
        }

        if (action === "allow" && policy.trust) {
          const finalTarget = (policy.domainExactMatch || target.startsWith("*.")) ? target : `*.${target}`;
          if (isDomainTargetValid(finalTarget))
            await tm.addDomain(finalTarget);
          else
            log.error(`Target of policy ${pid} is not a valid domain, skip trust domain`, target);
        }

        if (["allow", "block", "resolve", "address", "route"].includes(action)) {
          if (direction !== "inbound" && (action === "allow" || !localPort && !remotePort)) { // always implement allow rule in dnsmasq, but implement block rule only in iptables
            const scheduling = policy.isSchedulingPolicy();
            const exactMatch = policy.domainExactMatch;
            const flag = await dnsmasq.addPolicyFilterEntry([target], { pid, scope, intfs, tags, guids, action, parentRgId, seq, scheduling, exactMatch, resolver, ipOnly, wanUUID, routeType, deviceUpstream, purpose }).catch(() => { });
            if (flag !== "skip_restart") {
              dnsmasq.scheduleRestartDNSService();
            }
          }
          if (policy.dnsmasq_only) {
            skipFinalApplyRules = true;
          }
        }
        if (action === "resolve" || action == "address") // no further action is needed for pure dns rule
          return;
        if (origAction === "disturb" && policy.dnsmasq_only) {
          skipFinalApplyRules = true;
        }

        if (!_.isEmpty(tags) || !_.isEmpty(intfs) || !_.isEmpty(scope) || !_.isEmpty(guids) || parentRgId
          || localPortSet || remotePortSet || owanUUID || origDst || origDport
          || action === "qos" || action === "route" || action === "alarm" || action === "snat"
          || Number.isInteger(ipttl) || (seq !== Constants.RULE_SEQ_REG && !security)
        ) {
          if (!policy.dnsmasq_only) {
            await ipset.create(remoteSet4, "hash:ip", false, { timeout: ipttl });
            await ipset.create(remoteSet6, "hash:ip", true, { timeout: ipttl });
            // register ipset update in dnsmasq config so that it will immediately take effect in ip level
            await dnsmasq.addIpsetUpdateEntry([target], [remoteSet4, remoteSet6], pid, purpose);
            dnsmasq.scheduleRestartDNSService();
          } else { //dnsmasq_only
              if (isBlockOrdisturb) {
                connSet4 = Block.getConnSet(pid);
                connSet6 = Block.getConnSet6(pid);
                await ipset.create(connSet4, "hash:ip,port,ip", false, {timeout: 300})
                await ipset.create(connSet6, "hash:ip,port,ip", true, {timeout: 300})
              }
          }
          
          await domainBlock.blockDomain(target, {
            domainOnly: policy.dnsmasq_only ? true : false,
            exactMatch: policy.domainExactMatch,
            blockSet: Block.getDstSet(pid),
            connSet: isBlockOrdisturb ? connSet4 : null,
            devOpts: devOpts,
            ipttl: ipttl
          });
        } else {
          if (["allow", "block"].includes(action)) {
            const set = (security ? 'sec_' : '')
              + (action === "allow" ? 'allow_' : 'block_')
              + (direction === "inbound" ? "ib_" : (direction === "outbound" ? "ob_" : ""))
              + simpleRuleSetMap[type];
            tlsHostSet = (security ? 'sec_' : '') + (action === "allow" ? 'allow_' : 'block_') + "domain_set";
            let connSet = null;
            if (policy.dnsmasq_only && isBlockOrdisturb) {
              connSet = Block.getPredefinedConnSet(security, direction);
            }
            await domainBlock.blockDomain(target, {
              domainOnly: policy.dnsmasq_only ? true : false,
              exactMatch: policy.domainExactMatch,
              blockSet: set,
              connSet: connSet,
              devOpts: devOpts,
              tlsHostSet: tlsHostSet
            });
            if (!policy.dnsmasq_only) {
              await dnsmasq.addIpsetUpdateEntry([target], [set, `${set}6`], pid, purpose);
              dnsmasq.scheduleRestartDNSService();
            }
            if (policy.blockby == 'fastdns') {
              sem.emitEvent({
                type: 'FastDNSPolicyComplete',
                domain: target,
                suppressEventLogging: true
              })
            }
            return;
          }
        }
        break;

      case "domain_re":
        // 1. Validate action type
        if (!["block", "resolve"].includes(action)) {
          log.error("Only block and resolve actions are supported by domain_re type");
          return;
        }

        // 2. Validate direction and port constraints
        // Domain RE does not support inbound traffic or specific port filtering
        if (direction === "inbound" || localPort || remotePort) {
          log.error("Port or inbound direction not supported on domain RE");
          return;
        }

        // 3. Validate the regular expression format
        if (!this.checkValidDomainRE(target)) {
          log.error("Invalid domain regular expression", target);
          return;
        }

        // 4. Execute core logic: add policy filter entry
        const scheduling = policy.isSchedulingPolicy();
        const matchType = "re";

        const flag = await dnsmasq.addPolicyFilterEntry([target], {
          pid, scope, intfs, tags, guids, action, parentRgId, seq, scheduling, resolver, matchType, deviceUpstream, purpose
        }).catch((err) => {
          log.error("Failed to add dnsmasq policy entry", err);
        });

        // 5. Restart DNS service unless explicitly skipped
        if (flag !== "skip_restart") {
          dnsmasq.scheduleRestartDNSService();
        }

        // 6. Post-processing flags
        skipFinalApplyRules = true;
        tlsHost = null;
        break;

      // target format host:mac:proto, ONLY support single host
      // do not support scope || tags || intfs
      case "devicePort": {
        let data = this.parseDevicePortRule(target);
        if (data && data.mac) {
          protocol = data.protocol;
          localPort = data.port;
          scope = [data.mac];

          if (localPort) {
            localPortSet = `c_bp_${pid}_local_port`;
            await ipset.create(localPortSet, "bitmap:port");
            await Block.batchBlock(localPort.split(","), localPortSet);
          } else
            return;
        } else
          return;
        break;
      }

      case "category":
        if (_.isEmpty(targets))
          targets = [target];

        // Derive app-level targets for this category (only for block/disturb)
        if (isBlockOrdisturb) {
          const derivedAppTargets = [];
          for (const catTarget of targets) {
            const derived = await this._getDerivedAppTargetsForCategory(catTarget);
            derivedAppTargets.push(...derived);
          }
          if (!_.isEmpty(derivedAppTargets)) {
            log.info(`Policy ${pid}: derive app targets from category:`, derivedAppTargets);
            targets.push(...derivedAppTargets);
          }
        }

        if (platform.isTLSBlockSupport() || platform.isUdpTLSBlockSupport()) { // default on
          for (const target of targets)
            tlsHostSets.push(categoryUpdater.getHostSetName(target));
        }

        if (["allow", "block", "route"].includes(action)) {
          if (direction !== "inbound" && (action === "allow" || !localPort && !remotePort)) {
            await domainBlock.blockCategory({
              pid,
              scope: scope,
              categories: targets,
              intfs,
              guids,
              action: action,
              tags,
              parentRgId,
              seq,
              wanUUID,
              routeType,
              purpose
            });
            if (policy.useBf) {
              // useBf only applies to original categories, not TLX-fw-* derived targets
              const bfTargets = targets.filter(t => !categoryUpdater.isSmallExtendedTargetList(t));
              if (!_.isEmpty(bfTargets)) {
                await domainBlock.blockCategory({
                  pid,
                  scope: scope, categories: bfTargets.map(t => categoryUpdater.getBfCategoryName(t)), intfs, guids,
                  action: action, tags, parentRgId, seq, wanUUID, routeType, purpose, append: true
                });
              }
            }
          }
        }


        for (const target of targets) {
          await categoryUpdater.activateCategory(target);
          await categoryUpdater.updateCategoryState(target, devOpts, pid, policy.dnsmasq_only, isBlockOrdisturb, true);
          if (policy.useBf && !categoryUpdater.isSmallExtendedTargetList(target)) {
            await categoryUpdater.activateCategory(categoryUpdater.getBfCategoryName(target));
            categoryUpdater.addUseBfCategory(target);
          }

          if (action === "allow") {
            remoteSets.push({
              remoteSet4: categoryUpdater.getAllowIPSetName(target),
              remoteSet6: categoryUpdater.getAllowIPSetNameForIPV6(target)
            });
          } else if (policy.dnsmasq_only) {
            // only use static ipset if dnsmasq_only is set
            remoteSets.push({
              remoteSet4: categoryUpdater.getAggrIPSetName(target, true),
              remoteSet6: categoryUpdater.getAggrIPSetNameForIPV6(target, true)
            });
            if (isBlockOrdisturb) {
              connSets.push({
                connSet4: categoryUpdater.getConnectionIPSetName(target),
                connSet6: categoryUpdater.getConnectionIPSetNameForIPV6(target)
              });
            }
          } else {
            remoteSets.push({
              remoteSet4: categoryUpdater.getAggrIPSetName(target),
              remoteSet6: categoryUpdater.getAggrIPSetNameForIPV6(target)
            });
          }
        }

        remoteTupleCount = 2;
        break;

      case "country":
        if (_.isEmpty(targets))
          targets = [target];
        for (const target of targets) {
          await countryUpdater.activateCountry(target);
          remoteSets.push({
            remoteSet4: countryUpdater.getIPSetName(countryUpdater.getCategory(target)),
            remoteSet6: countryUpdater.getIPSetNameForIPV6(countryUpdater.getCategory(target))
          });
        }
        break;

      case "intranet":
        remoteSet4 = ipset.CONSTANTS.IPSET_MONITORED_NET;
        remoteSet6 = ipset.CONSTANTS.IPSET_MONITORED_NET;
        remoteTupleCount = 2;
        break;

      case "network":
        // target is network uuid
        await NetworkProfile.ensureCreateEnforcementEnv(target);
        remoteSet4 = NetworkProfile.getNetListIpsetName(target);
        remoteSet6 = NetworkProfile.getNetListIpsetName(target);
        remoteTupleCount = 2;
        break;

      case "tag":
        // target is tag uid
        await Tag.ensureCreateEnforcementEnv(target);
        remoteSet4 = Tag.getTagSetName(target);
        remoteSet6 = Tag.getTagSetName(target);
        remoteTupleCount = 2;
        break;

      case "device":
        if (ht.isMacAddress(target)) {
          // target is device mac address
          await Host.ensureCreateEnforcementEnv(target);
          remoteSet4 = Host.getDeviceSetName(target);
          remoteSet6 = Host.getDeviceSetName(target);
        } else {
          const c = IdentityManager.getIdentityClassByGUID(target);
          if (c) {
            const { ns, uid } = IdentityManager.getNSAndUID(target);
            await c.ensureCreateEnforcementEnv(uid);
            remoteSet4 = c.getEnforcementIPsetName(uid, 4);
            remoteSet6 = c.getEnforcementIPsetName(uid, 6);
          } else {
            log.error(`Unrecognized device target: ${target}`);
            return;
          }
        }

        break;

      case "match_group":
        action = "match_group";
        break;
      default:
        throw new Error("Unsupported policy type");
    }

    if (action === "match_group") {
      // add rule group link in dnsmasq config
      await dnsmasq.linkRuleToRuleGroup({ scope, intfs, tags, guids, pid }, targetRgId);
      dnsmasq.scheduleRestartDNSService();
    }

    const commonOptions = {
      pid, type, tags, intfs, scope, guids, parentRgId,
      localPortSet, /*remoteSet4, remoteSet6,*/ remoteTupleCount, remoteNegate, remotePortSet, proto: protocol,
      action, direction, createOrDestroy: "create", ctstate,
      trafficDirection, rateLimit, priority, qdisc, transferredBytes, transferredPackets, avgPacketBytes,
      wanUUID, security, targetRgId, seq, purpose, // tlsHostSet, tlsHost,
      subPrio, routeType, qosHandler, upnp, owanUUID, origDst, origDport, snatIP, flowIsolation, dscpClass, increaseLatency, dropPacketRate,
      qosSubKey: policy.qosSubKey
    }

    if (isBlockOrdisturb) {
      const chainName = `FW_${policy.pid}_BYPASS`;
      commonOptions.byPassChain = chainName;
      let table = "filter";
      if (action === "disturb" || action === "qos") {
        table = "mangle";
      }
      await Bypass.ensureCreateBypassChain(table, pid).catch((err) => {
        log.error(`Failed to create bypass chain for policy ${pid}`, err.message);
      });
    }

    if ((tlsHostSet || tlsHost || !_.isEmpty(tlsHostSets))) {
      this.tlsInstalled = true;
      await platform.installTLSModules().catch((err) => {
        log.error(`Failed to install TLS module, will not apply rule ${pid} based on tls`, err.message);
        this.tlsInstalled = false;
      })

      if (this.tlsInstalled) {
        // no need to specify remote set 4 & 6 for tls block\
        if (!_.isEmpty(tlsHostSets)) {
          await Promise.all(tlsHostSets.map(async (tlsHostSet) => {
            await this.__applyTlsRules({ ...commonOptions, tlsHostSet, tlsHost }).catch((err) => {
              log.error(`Failed to enforce rule ${pid} based on tls`, err.message);
            });
          }));
          // activate TLS category after rule is added in iptables, this can guarante hostset is generated in /proc filesystem
          if (!_.isEmpty(targets)) {
            for (const target of targets)
              await categoryUpdater.activateTLSCategory(target, protocol);
          }
        } else {
          await this.__applyTlsRules({ ...commonOptions, tlsHostSet, tlsHost }).catch((err) => {
            log.error(`Failed to enforce rule ${pid} based on tls`, err.message);
          });
          // activate TLS category after rule is added in iptables, this can guarante hostset is generated in /proc filesystem
          if (tlsHostSet)
            await categoryUpdater.activateTLSCategory(target, protocol);
        }

        // For default mode (dnsmasq_only === false) domain/dns rules where TLS/SNI rules are installed, exclude port 443
        // from the generic ipset-based rules to avoid over-blocking shared IPs on 443. TLS rules will still handle 443.
        // only use this on domain block as global block might block TLS handshake for domain allow
        if (['domain', 'dns'].includes(type) && action == 'block' && !policy.dnsmasq_only) {
          if (!remotePortSet) {
            remotePortSet = `c_bp_${pid}_remote_port`;
            await ipset.create(remotePortSet, "bitmap:port");
            await Block.batchBlock(["443"], remotePortSet);
            commonOptions.remotePortNegate = true;
            commonOptions.remotePortSet = remotePortSet;
          }
        }
      }
    }

    if (!_.isEmpty(connSets)) {
      await Promise.all(connSets.map(async (connSet) => {
        const { connSet4, connSet6 } = connSet;
        await this.__applyRules({ ...commonOptions, connSet4, connSet6 }).catch((err) => {
          log.error(`Failed to enforce rule ${pid} based on connection set`, err.message);
        });
      }));
    } else if (connSet4 || connSet6) {
      await this.__applyRules({ ...commonOptions, connSet4, connSet6 }).catch((err) => {
        log.error(`Failed to enforce rule ${pid} based on connection set`, err.message);
      });
    }

    let overrideDscp = false;
    if (qosHandler && priority === qos.PRIO_HIGH && policy.overrideDscp !== false) {
      overrideDscp = true;
    }

    if (qosHandler && overrideDscp) {
      await qos.applyOverrideDscp({ qosHandler, op: "-A", priority, comments: `rule_${pid}`, trafficDirection: trafficDirection });
    }

    if (skipFinalApplyRules) {
      return;
    }

    if (!_.isEmpty(remoteSets)) {
      await Promise.all(remoteSets.map(async (remoteSet) => {
        const { remoteSet4, remoteSet6 } = remoteSet;
        await this.__applyRules({ ...commonOptions, remoteSet4, remoteSet6 }).catch((err) => {
          log.error(`Failed to enforce rule ${pid} based on ip`, err.message);
        });
      }));
    } else {
      await this.__applyRules({ ...commonOptions, remoteSet4, remoteSet6 }).catch((err) => {
        log.error(`Failed to enforce rule ${pid} based on ip`, err.message);
      });
    }
  }

  async __applyRules(options) {
    if (options.action === "qos" && options.qdisc === "netem") {
      // for app disturb action, traffic direction is not specified, we handle both upload and download here.
      for (const direction of ["upload", "download"]) {
        options.trafficDirection = direction;
        await this._applyRules(options);
      }
    } else {
      await this._applyRules(options);
    }
  }

  // the quarantine groups among a rule's tags: their rules are rendered once more for devices on a
  // quarantine-on network the box has not decided about yet
  getNewDeviceTagUids(tags) {
    if (_.isEmpty(tags))
      return [];
    if (!hostManager) {
      const HostManager = require('../net2/HostManager.js');
      hostManager = new HostManager();
    }
    const { tagUids } = hostManager.getNewDeviceTagConfig();
    return tags.filter(uid => tagUids.has(String(uid)));
  }

  async _applyRules(options) {
    const { tags, intfs, scope, guids, parentRgId, type } = options || {};
    const ruleOptions = _.omit(options, 'tags', 'intfs', 'scope', 'guids', 'parentRgId')

    const DEVICE = 1, GROUP = 2, NETWORK = 3;
    const targetLevel = { device: DEVICE, tag: GROUP, network: NETWORK }[type];
    const targetScope = { [DEVICE]: "DEV", [GROUP]: "DEV_G", [NETWORK]: "NET" }[targetLevel];

    const targetScopeIfMoreSpecificThan = (applyToLevel) =>
      targetLevel && targetLevel < applyToLevel ? targetScope : undefined;

    if (!_.isEmpty(tags) || !_.isEmpty(intfs) || !_.isEmpty(scope) || !_.isEmpty(guids) || !_.isEmpty(parentRgId)) {
      if (!_.isEmpty(tags))
        await Block.setupTagsRules({ ...ruleOptions, uids: tags, newDeviceTagUids: this.getNewDeviceTagUids(tags), fwScope: targetScopeIfMoreSpecificThan(GROUP) });
      if (!_.isEmpty(intfs))
        await Block.setupIntfsRules({ ...ruleOptions, uuids: intfs, fwScope: targetScopeIfMoreSpecificThan(NETWORK) });
      if (!_.isEmpty(scope))
        await Block.setupDevicesRules({ ...ruleOptions, macAddresses: scope });
      if (!_.isEmpty(guids))
        await Block.setupGenericIdentitiesRules({ ...ruleOptions, guids });
      if (!_.isEmpty(parentRgId))
        await Block.setupRuleGroupRules({ ...ruleOptions, ruleGroupUUID: parentRgId });
    } else {
      // apply to global; a local-network target raises the chain to that target's scope
      await Block.setupGlobalRules({ ...ruleOptions, fwScope: targetScope });
    }
  }

  async __applyTlsRules(options) {
    const { proto } = options;

    if (proto === "tcp" || proto === "udp") {
      if ((proto == "tcp" && platform.isTLSBlockSupport()) || 
          (proto == "udp" && platform.isUdpTLSBlockSupport())) {
        await this.__applyRules(options);
      }
    } else if (!proto) {
      for (const proto of ["tcp", "udp"]) {
        if ((proto == "tcp" && platform.isTLSBlockSupport()) || 
            (proto == "udp" && platform.isUdpTLSBlockSupport())) {
          await this.__applyRules({ ...options, proto });
        }
      }
    }
  }

  // a rule whose scheduled window has already ended must not be activated, e.g. the box was powered
  // off across the whole window. only applies to rules carrying an absolute end time, a rule with a
  // relative expire has no meaningful window until it is activated
  async dropIfWindowEnded(policy) {
    if (!policy.expireTs || !policy.isExpired())
      return false;
    log.info(`Scheduled window of policy ${policy.pid} has already ended, skip activation`);
    if (policy.autoDeleteWhenExpires == "1") {
      await this._deleteExpired(policy);
    } else {
      // keep it paused, but drop the stale start time so it is not re-evaluated on every restart
      await this.updatePolicyAsync({ pid: policy.pid, idleTs: '' });
    }
    return true;
  }

  // what AppTimeUsageManager registers and enforces per device: the rule without its end, which is timed here
  _timeUsageCopy(policy) {
    const p = Object.assign(Object.create(Policy.prototype), policy);
    delete p.expire;
    delete p.expireTs;
    return p;
  }

  // a rule handed to the scheduler, disturb or time usage, which enforce it through copies
  _isDelegated(policy) {
    return !!(policy.cronTime || this.needDisturbRegister(policy) || this.needAppTimeUsageRegister(policy));
  }

  // the rule as its end is timed. a delegated rule's copies write and clear its activatedTime as they come and go,
  // e.g. one left in redis by a restart within a window, so its relative expire counts from when it was saved
  _endClock(policy) {
    if (policy.expireTs || !policy.activatedTime || !this._isDelegated(policy))
      return policy;
    const p = Object.assign(Object.create(Policy.prototype), policy);
    delete p.activatedTime;
    return p;
  }

  // whether a rule read back still has the end a timer was set for. the stored fields, not getWhenExpired():
  // activatedTime, which a relative expire counts from, is moved by unenforce and by the managers enforcing
  // part of the rule
  _sameEnd(policy) {
    const { expire, expireTs, activatedTime, timestamp } = policy;
    if (expireTs)
      return current => current.expireTs == expireTs;
    // a relative end counts from timestamp for a delegated rule or one not activated, else from activatedTime,
    // which teardown clears: only a different one is a different end
    if (this._isDelegated(policy) || !activatedTime)
      return current => !current.expireTs && current.expire == expire && current.timestamp == timestamp;
    return current => !current.expireTs && current.expire == expire
      && (!current.activatedTime || current.activatedTime == activatedTime);
  }

  // the end of a one-time rule: deleted if it asks for it, disabled otherwise
  async _deleteExpired(policy) {
    await this.deletePolicy(policy.pid);
    await this.removeBypassChainForPolicy(policy);
  }

  async _finishExpired(policy) {
    if (policy.autoDeleteWhenExpires && policy.autoDeleteWhenExpires == "1") {
      await this._deleteExpired(policy);
    } else {
      await this._disablePolicy(policy);
    }
  }

  // a disabled rule: back on when its pause ends, or deleted when its one-time window would have ended
  _setDisabledPolicyTimer(policy) {
    const idleInfo = policy.getIdleInfo();
    if (idleInfo) {
      const idleTs = Number(policy.idleTs);
      this.setPolicyTimer(policy, idleInfo.idleTsFromNow, 'resume',
        current => current.disabled == '1' && Number(current.idleTs) === idleTs,
        async current => {
          if (await this.dropIfWindowEnded(current))
            return;
          log.info(`Re-enable policy ${current.pid} as it's idle expired`);
          await this.enablePolicy(current);
        });
    } else if ((policy.expire || policy.expireTs) && policy.autoDeleteWhenExpires == "1") {
      // expire (relative, one time only rule) and idleTs (pause until a specific time) used to be
      // mutually exclusive. a rule with a future start time now carries idleTs (start) together with
      // expireTs (end): idleTs is handled above and the window is applied once the rule is enabled,
      // so the two keys still never need to be timed against each other here
      const sameEnd = this._sameEnd(policy);
      const seconds = this._endClock(policy).getExpireDiffFromNow();
      log.info(`Will auto delete paused policy ${policy.pid} in ${Math.max(Math.floor(seconds), 0)} seconds`);
      this.setPolicyTimer(policy, seconds, 'auto delete',
        current => current.disabled == '1' && sameEnd(current),
        current => this._deleteExpired(current));
    }
  }

  // a rule already expired or about to: not enforced by this call, wound up when it ends
  _setExpiredPolicyTimer(policy) {
    this.setPolicyTimer(policy, this._endClock(policy).getExpireDiffFromNow(), 'expire', this._sameEnd(policy),
      async current => {
        // a manager may hold it from an earlier enforce, e.g. one applied before the startup replay got to this
        // rule, and deregistering one it does not hold does nothing. a regular rule is not torn down: this call did
        // not enforce it, and its kernel entries can be shared with another rule
        if (this._isDelegated(current))
          await this.unenforce(current);
        await this._finishExpired(current);
      });
  }

  // an enforced rule with an end: unenforced then, and disabled or deleted
  _setRevokeTimer(policy) {
    const seconds = this._endClock(policy).getExpireDiffFromNow();
    log.info(`Will auto revoke policy ${policy.pid} in ${Math.floor(seconds)} seconds`)
    const sameEnd = this._sameEnd(policy);
    this.setPolicyTimer(policy, seconds, 'revoke',
      current => !current.isDisabled() && sameEnd(current),
      async current => {
        log.info(`Revoke policy ${current.pid}, since it's expired`)
        await this.unenforce(current);
        await this._finishExpired(current);
      });
  }

  // Runs fn on a rule after a delay from a timer, never by waiting in the policy queue job: such a
  // wait holds back every rule change queued behind it, then acts on the rule as it was when the job
  // started. The timer sits in enabledTimers, so the queue's enforce/unenforce replace or clear it, and fn
  // gets the rule read back from redis, only if stillSame() says it is the one the timer was set for
  setPolicyTimer(policy, seconds, what, stillSame, fn) {
    const pid = policy.pid;
    const dueAt = Date.now() + Math.max(seconds, 0) * 1000;
    // setTimeout fires at once for a delay over 2^31-1 ms (24.8 days), a longer one is waited for in steps
    const wait = Math.min(Math.max(seconds, 0) * 1000, MAX_TIMEOUT_MS);
    const timer = setTimeout(async () => {
      if (this.enabledTimers[pid] !== timer)
        return;
      if (Date.now() < dueAt) {
        this.setPolicyTimer(policy, (dueAt - Date.now()) / 1000, what, stillSame, fn);
        return;
      }
      delete this.enabledTimers[pid];
      try {
        const current = await this.getPolicy(pid);
        if (!current || !stillSame(current)) {
          log.info(`Policy ${pid} changed since its ${what} was scheduled, skip`);
          return;
        }
        await fn(current);
      } catch (err) {
        log.error(`Failed to ${what} policy ${pid}`, err);
      }
    }, wait);
    this.invalidateExpireTimer(policy); // remove old one if exists
    this.enabledTimers[pid] = timer;
  }

  invalidateExpireTimer(policy) {
    const pid = policy.pid
    if (this.enabledTimers[pid]) {
      log.info("Invalidate expire timer for policy", pid);
      clearTimeout(this.enabledTimers[pid])
      delete this.enabledTimers[pid]
    }
  }

  // lifecycle: as in enforce(), only a call for the rule as a whole clears its timers
  async unenforce(policy, { lifecycle = false } = {}) {
    try {
      if (lifecycle)
        this.invalidateExpireTimer(policy);

      if (policy.cronTime) {
        return scheduler.deregisterPolicy(policy)
      } else if (this.needDisturbRegister(policy)) {
        // this is a disturb policy, use DisturbManager to manage it
        return PolicyDisturbManager.deregisterPolicy(policy);
      } else if (this.needAppTimeUsageRegister(policy)) {
        // this is an app time usage policy, use AppTimeUsageManager to manage it
        // the shape it was registered with: teardown is built from it
        return AppTimeUsageManager.deregisterPolicy(this._timeUsageCopy(policy));
      } else {
        this.notifyPolicyDeactivated(policy);
        return this._unenforce(policy) // regular unenforce
      }
    } finally {
      if (policy.action === "allow") {
        blockControl.scheduleRefreshConnmark();
      } else if (policy.action === "route") {
        sem.sendEventToFireMain({
          type: Message.MSG_OSI_UPDATE_NOW,
          message: ""
        });
      }
    }
  }

  // the "server,proto:port,device" entries zssids added for the hits this rule was saved for, one per device IP
  async removeZssidsBlockEntry(policy) {
    const port = Number(policy.remotePort);
    const protocol = String(policy.protocol || "").toLowerCase();
    if (!net.isIP(policy.target) || !Number.isInteger(port) || !["tcp", "udp"].includes(protocol)) {
      log.error(`Policy ${policy.pid} is not a valid zssids block`, policy.target, policy.remotePort, policy.protocol);
      return;
    }
    let setName = ZSSIDS_BLOCK_SET;
    if (net.isIPv6(policy.target)) {
      setName = ZSSIDS_BLOCK_SET6;
    }

    const deviceIPs = String(policy.zssidsDeviceIPs || "").split(",").filter(ip => net.isIP(ip));
    for (const deviceIP of deviceIPs) {
      const entry = `${policy.target},${protocol}:${port},${deviceIP}`;
      log.info(`Policy ${policy.pid}: ipset del ${setName} ${entry}`);
      try {
        // -exist: the entry is usually gone already, it only lasts zssids' --block-timeout
        await execFile("sudo", ["ipset", "-exist", "del", setName, entry]);
      } catch (err) {
        log.error(`Policy ${policy.pid}: failed to remove ${entry} from ${setName}`, err.message);
      }
    }
  }

  async _unenforce(policy) {
    log.info(`Unenforce policy ${policy.pid}:`, policy.action || "block", policy.type, policy.target, policy.scope, policy.tag);

    await this._removeActivatedTime(policy);

    // zssids blocked the server on its own until this rule took over; lift that too, or undo would wait for its timeout
    if (policy.isZssidsBlock()) {
      await this.removeZssidsBlockEntry(policy);
    }

    const type = policy["i.type"] || policy["type"]; //backward compatibility

    let { pid, scope, target, targets, action = "block", tag, remotePort, localPort, protocol, direction, upnp, trafficDirection, rateLimit,
      priority, qdisc, transferredBytes, transferredPackets, avgPacketBytes, wanUUID, owanUUID, origDst, origDport, snatIP, routeType,
      guids, parentRgId, targetRgId, ipttl, resolver, flowIsolation, dscpClass, increaseLatency, dropPacketRate } = policy;
    const qosRef = { pid, subKey: policy.qosSubKey };

    if (action === "app_block")
      action = "block";

    const isBlockOrdisturb = (action === "block" || action === "disturb");
    const origAction = action;
    if (policy.needPolicyDisturb()) {
      action = "qos";  // treat app_disturb same as qos
      qdisc = "netem";
    }

    if (!validActions.includes(action)) {
      log.error(`Unsupported action ${action} for policy ${pid}`);
      return;
    }

    if (action === "bypass") {
      return this._unenforceBypass(policy);
    }

    const ruleScope = await this.resolveRuleScope(tag, pid, "unenforce");
    if (!ruleScope) return;
    let { intfs, tags } = ruleScope;

    const devOpts = { tags, intfs, scope, guids };

    const security = policy.isSecurityBlockPolicy();
    const subPrio = this._getRuleSubPriority(type);

    const seq = policy.getSeq()
    const purpose = policy.getSwitchedPurpose();

    let remoteSet4 = null;
    let remoteSet6 = null;
    let remoteSets = []; // only for multiple categories rule
    let connSets = [];
    let connSet4 = null;
    let connSet6 = null;
    let localPortSet = null;
    let remotePortSet = null;
    let remoteNegate = false;
    let remoteTupleCount = 1;
    let ctstate = null;
    let tlsHostSet = null;
    let tlsHostSets = []; // only for multiple categories rule
    let tlsHost = null;
    let qosHandler = null;
    if (localPort) {
      localPortSet = `c_bp_${pid}_local_port`;
      await Block.batchUnblock(localPort.split(","), localPortSet);
    }
    if (remotePort) {
      remotePortSet = `c_bp_${pid}_remote_port`;
      await Block.batchUnblock(remotePort.split(","), remotePortSet);
    }

    if (upnp) {
      direction = "inbound";
      ctstate = "DNAT";
    }

    if (action === "qos")
      qosHandler = await qos.getQoSHandlerForPolicy(qosRef);

    switch (type) {
      case "ip":

        if (action === "allow" && policy.trust) {
          await tm.removeIP(target);
        }

      case "net": {
        remoteSet4 = Block.getDstSet(pid);
        remoteSet6 = Block.getDstSet6(pid);
        if (!_.isEmpty(tags) || !_.isEmpty(intfs) || !_.isEmpty(scope) || !_.isEmpty(guids) || parentRgId || localPortSet || remotePortSet || owanUUID || origDst || origDport || action === "qos" || action === "route" || action === "alarm" || action == "snat" || (seq !== Constants.RULE_SEQ_REG && !security)) {
          await Block.unblock(target, Block.getDstSet(pid));
        } else {
          if (["allow", "block"].includes(action)) {
            const set = (security ? 'sec_' : '')
              + (action === "allow" ? 'allow_' : 'block_')
              + (direction === "inbound" ? "ib_" : (direction === "outbound" ? "ob_" : ""))
              + simpleRuleSetMap[type];
            await Block.unblock(target, set);
            return;
          }
        }
        break;
      }
      case "remotePort":
        remotePort = target;
      case "remoteIpPort":
      case "remoteNetPort": {
        const values = (target && target.split(',')) || [];
        if (values.length == 2 && (type === "remoteIpPort" || type === "remoteNetPort")) {
          // ip,port or net,port
          if (type === "remoteIpPort") {
            remoteSet4 = Block.getDstSet(pid);
            remoteSet6 = Block.getDstSet6(pid);
            await ipset.create(remoteSet4, "hash:ip");
            await ipset.create(remoteSet6, "hash:ip", true);
          }
          if (type === "remoteNetPort") {
            remoteSet4 = Block.getDstSet(pid);
            remoteSet6 = Block.getDstSet6(pid);
            await ipset.create(remoteSet4, "hash:net");
            await ipset.create(remoteSet6, "hash:net", true);
          }
          await Block.block(values[0], Block.getDstSet(pid));
          remotePort = values[1];
        }
        if (remotePort) {
          remotePortSet = `c_bp_${pid}_remote_port`;
          await Block.batchUnblock(remotePort.split(","), remotePortSet);
        }
        break;
      }
      case "mac":
      case "internet":
        remoteSet4 = ipset.CONSTANTS.IPSET_MONITORED_NET;
        remoteSet6 = ipset.CONSTANTS.IPSET_MONITORED_NET;
        remoteNegate = true;
        remoteTupleCount = 2;
        scope = policy.getDeviceScope();
        if (["allow", "block", "resolve", "address", "route"].includes(action)) {
          if (direction !== "inbound" && !localPort && !remotePort) {
            const scheduling = policy.isSchedulingPolicy();
            // empty string matches all domains
            await dnsmasq.removePolicyFilterEntry([""], { pid, scope, intfs, tags, guids, action, parentRgId, seq, scheduling, resolver, wanUUID, routeType, purpose }).catch(() => { });
            dnsmasq.scheduleRestartDNSService();
          }
        }
        if (action === "resolve" || action === "address") // no further action is needed for pure dns rule
          return;
        break;
      case "domain":
      case "dns":
        if (platform.isTLSBlockSupport() || platform.isUdpTLSBlockSupport()) { // default on
          // mirrors _enforce: a target that is not a plain domain never got a TLS rule, so leave
          // tlsHost null here too, otherwise the delete is issued without its --tls-host match
          if (!isDomainTargetValid(target))
            log.error(`Target of policy ${pid} is not a valid domain, skip TLS rule`, target);
          else if (!policy.domainExactMatch && !target.startsWith("*."))
            tlsHost = `*.${target}`;
          else
            tlsHost = target;
        }

        if (action === "allow" && policy.trust) {
          const finalTarget = (policy.domainExactMatch || target.startsWith("*.")) ? target : `*.${target}`;
          if (isDomainTargetValid(finalTarget))
            await tm.removeDomain(finalTarget);
          else
            log.error(`Target of policy ${pid} is not a valid domain, skip trust domain`, target);
        }

        if (!policy.dnsmasq_only) {
          await dnsmasq.removeIpsetUpdateEntry(pid, purpose);
          dnsmasq.scheduleRestartDNSService();
        }

        if (["allow", "block", "resolve", "address", "route"].includes(action)) {
          if (direction !== "inbound" && (action === "allow" || !localPort && !remotePort)) {
            const scheduling = policy.isSchedulingPolicy();
            const exactMatch = policy.domainExactMatch;
            const flag = await dnsmasq.removePolicyFilterEntry([target], { pid, scope, intfs, tags, guids, action, parentRgId, seq, scheduling, exactMatch, resolver, wanUUID, routeType, purpose }).catch(() => { });
            if (flag !== "skip_restart") {
              dnsmasq.scheduleRestartDNSService();
            }
          }
        }
        if (action === "resolve" || action === "address") // no further action is needed for pure dns rule
          return;
        remoteSet4 = Block.getDstSet(pid);
        remoteSet6 = Block.getDstSet6(pid);
        if (!_.isEmpty(tags) || !_.isEmpty(scope) || !_.isEmpty(intfs) || !_.isEmpty(guids) || parentRgId || localPortSet || remotePortSet || owanUUID || origDst || origDport || action === "qos" || action === "route" || action === "alarm" || action == "snat"
          || Number.isInteger(ipttl) || (seq !== Constants.RULE_SEQ_REG && !security)) {
          if (isBlockOrdisturb && policy.dnsmasq_only) {
            connSet4 = Block.getConnSet(pid);
            connSet6 = Block.getConnSet6(pid);
          }
          await domainBlock.unblockDomain(target, {
            domainOnly: policy.dnsmasq_only ? true : false,
            exactMatch: policy.domainExactMatch,
            blockSet: Block.getDstSet(pid),
            connSet: isBlockOrdisturb ? connSet4 : null
          });

        } else {
          if (["allow", "block"].includes(action)) {
            const set = (security ? 'sec_' : '')
              + (action === "allow" ? 'allow_' : 'block_')
              + (direction === "inbound" ? "ib_" : (direction === "outbound" ? "ob_" : ""))
              + simpleRuleSetMap[type];
            tlsHostSet = (security ? 'sec_' : '') + (action === "allow" ? 'allow_' : 'block_') + "domain_set";
            let connSet = null;
            if (policy.dnsmasq_only && isBlockOrdisturb) {
              connSet = Block.getPredefinedConnSet(security, direction);
            }

            await delay(5000); // wait 5 seconds to wait dnsmasq restart
            await domainBlock.unblockDomain(target, {
              domainOnly: policy.dnsmasq_only ? true : false,
              exactMatch: policy.domainExactMatch,
              blockSet: set,
              connSet: connSet,
              tlsHostSet: tlsHostSet
            });
            return;
          }
        }
        break;

      case "domain_re": {
        if (["block", "resolve"].includes(action)) {
          if (direction !== "inbound" && !localPort && !remotePort) {
            if (this.checkValidDomainRE(target)) {
              const scheduling = policy.isSchedulingPolicy();
              const matchType = "re";
              const flag = await dnsmasq.removePolicyFilterEntry([target], { pid, scope, intfs, tags, guids, action, parentRgId, seq, scheduling, resolver, matchType, purpose }).catch(() => { });
              if (flag !== "skip_restart") {
                dnsmasq.scheduleRestartDNSService();
              }
            } else {
              log.error("Invalid domain regular expression", target);
              return;
            }
          } else {
            log.error("Port not supported on domain RE", target);
            return;
          }
        } else {
          log.error("Only block and resolve actions are supported by domain_re type");
          return;
        }
        break;
      }

      case "devicePort": {
        let data = this.parseDevicePortRule(target)
        if (data && data.mac) {
          protocol = data.protocol;
          localPort = data.port;
          scope = [data.mac];

          if (localPort) {
            localPortSet = `c_bp_${pid}_local_port`;
            await Block.batchUnblock(localPort.split(","), localPortSet);
          } else
            return;
        } else
          return;
        break;
      }

      case "category":
        if (_.isEmpty(targets))
          targets = [target];

        // Derive app-level targets for this category (only for block/disturb)
        if (isBlockOrdisturb) {
          const derivedAppTargets = [];
          for (const catTarget of targets) {
            const derived = await this._getDerivedAppTargetsForCategory(catTarget);
            derivedAppTargets.push(...derived);
          }
          if (!_.isEmpty(derivedAppTargets)) {
            log.info(`Policy ${pid}: unenforce derived app targets:`, derivedAppTargets);
            targets.push(...derivedAppTargets);
          }
        }

        if (platform.isTLSBlockSupport() || platform.isUdpTLSBlockSupport()) { // default on
          for (const target of targets)
            tlsHostSets.push(categoryUpdater.getHostSetName(target));
        }

        for (const target of targets) {
          await categoryUpdater.updateCategoryState(target, devOpts, pid, policy.dnsmasq_only, isBlockOrdisturb, false);
          // user target list categories are activated on demand and never deactivated by the
          // built-in category refresh logic; once the last rule referencing one is removed,
          // stop polling its hashset instead of leaving it active until the next reboot
          await exceptionManager.maybeDeactivateCategory(target);
        }

        if (["allow", "block", "route"].includes(action)) {
          if (direction !== "inbound" && (action === "allow" || !localPort && !remotePort)) {
            await domainBlock.unblockCategory({
              pid,
              action,
              scope: scope,
              categories: targets,
              intfs,
              tags,
              guids,
              parentRgId,
              seq,
              wanUUID,
              routeType,
              purpose
            });
          }
        }
        for (const target of targets) {
          if (action === "allow") {
            remoteSets.push({
              remoteSet4: categoryUpdater.getAllowIPSetName(target),
              remoteSet6: categoryUpdater.getAllowIPSetNameForIPV6(target)
            });
          } else if (policy.dnsmasq_only) {
            // only use static ipset if dnsmasq_only is set
            remoteSets.push({
              remoteSet4: categoryUpdater.getAggrIPSetName(target, true),
              remoteSet6: categoryUpdater.getAggrIPSetNameForIPV6(target, true)
            });
            if (isBlockOrdisturb) {
              connSets.push({
                connSet4: categoryUpdater.getConnectionIPSetName(target),
                connSet6: categoryUpdater.getConnectionIPSetNameForIPV6(target)
              });
            }
          } else {
            remoteSets.push({
              remoteSet4: categoryUpdater.getAggrIPSetName(target),
              remoteSet6: categoryUpdater.getAggrIPSetNameForIPV6(target)
            });
          }
        }

        remoteTupleCount = 2;
        break;

      case "country":
        if (_.isEmpty(targets))
          targets = [target];
        for (const target of targets) {
          remoteSets.push({
            remoteSet4: countryUpdater.getIPSetName(countryUpdater.getCategory(target)),
            remoteSet6: countryUpdater.getIPSetNameForIPV6(countryUpdater.getCategory(target))
          });
        }
        break;

      case "intranet":
        remoteSet4 = ipset.CONSTANTS.IPSET_MONITORED_NET;
        remoteSet6 = ipset.CONSTANTS.IPSET_MONITORED_NET;
        remoteTupleCount = 2;
        break;

      case "network":
        // target is network uuid
        await NetworkProfile.ensureCreateEnforcementEnv(target);
        remoteSet4 = NetworkProfile.getNetListIpsetName(target);
        remoteSet6 = NetworkProfile.getNetListIpsetName(target);
        remoteTupleCount = 2;
        break;

      case "tag":
        // target is tag uid
        await Tag.ensureCreateEnforcementEnv(target);
        remoteSet4 = Tag.getTagSetName(target);
        remoteSet6 = Tag.getTagSetName(target);
        remoteTupleCount = 2;
        break;

      case "device":
        if (ht.isMacAddress(target)) {
          // target is device mac address
          await Host.ensureCreateEnforcementEnv(target);
          remoteSet4 = Host.getDeviceSetName(target);
          remoteSet6 = Host.getDeviceSetName(target);
        } else {
          const c = IdentityManager.getIdentityClassByGUID(target);
          if (c) {
            const { ns, uid } = IdentityManager.getNSAndUID(target);
            await c.ensureCreateEnforcementEnv(uid);
            remoteSet4 = c.getEnforcementIPsetName(uid, 4);
            remoteSet6 = c.getEnforcementIPsetName(uid, 6);
          } else {
            log.error(`Unrecognized device target: ${target}`);
            return;
          }
        }
        break;

      case "match_group":
        action = "match_group";
        break;
      default:
        throw new Error("Unsupported policy");
    }

    if (action === "match_group") {
      // remove rule group link in dnsmasq config
      await dnsmasq.unlinkRuleFromRuleGroup({ scope, intfs, tags, guids, pid }, targetRgId);
      dnsmasq.scheduleRestartDNSService();
    }

    const commonOptions = {
      pid, type, tags, intfs, scope, guids, parentRgId,
      localPortSet, /*remoteSet4, remoteSet6,*/ remoteTupleCount, remoteNegate, remotePortSet, proto: protocol,
      action, direction, createOrDestroy: "destroy", ctstate,
      trafficDirection, rateLimit, priority, qdisc, transferredBytes, transferredPackets, avgPacketBytes,
      wanUUID, security, targetRgId, seq, purpose, // tlsHostSet, tlsHost,
      subPrio, routeType, qosHandler, upnp, owanUUID, origDst, origDport, snatIP, flowIsolation, dscpClass, increaseLatency, dropPacketRate,
      qosSubKey: policy.qosSubKey
    }

    if (isBlockOrdisturb) {
      const chainName = `FW_${pid}_BYPASS`;
      commonOptions.byPassChain = chainName;
    }

    if (tlsHostSet || tlsHost || !_.isEmpty(tlsHostSets)) {
      if (this.tlsInstalled) {
        if (!_.isEmpty(tlsHostSets)) {
          await Promise.all(tlsHostSets.map(async (tlsHostSet) => {
            await this.__applyTlsRules({ ...commonOptions, tlsHostSet, tlsHost }).catch((err) => {
              log.error(`Failed to unenforce rule ${pid} based on tls`, err.message);
            });
          }));
        } else {
          await this.__applyTlsRules({ ...commonOptions, tlsHostSet, tlsHost }).catch((err) => {
            log.error(`Failed to unenforce rule ${pid} based on tls`, err.message);
          });
        }
        // hostset in /proc filesystem is removed after the last iptables reference is gone;
        // scheduleRefresh() coalesces bursts and lets the kernel purge the file first.
        if (tlsHostSet || !_.isEmpty(tlsHostSets)) {
          tlsc.scheduleRefresh();
        }

        // Mirror enforcement behavior: exclude 443 via inverted bitmap:port set
        if (['domain', 'dns'].includes(type) && action == 'block' && !policy.dnsmasq_only) {
          if (!remotePortSet) {
            remotePortSet = `c_bp_${pid}_remote_port`;
            commonOptions.remotePortNegate = true;
            commonOptions.remotePortSet = remotePortSet;
          }
        }
      }
    }

    if (!_.isEmpty(remoteSets)) {
      await Promise.all(remoteSets.map(async (setPair) => {
        await this.__applyRules(Object.assign(setPair, commonOptions)).catch((err) => {
          log.error(`Failed to unenforce rule ${pid} based on ip`, err.message);
        });
      }));
    } else {
      await this.__applyRules(Object.assign({ remoteSet4, remoteSet6 }, commonOptions)).catch((err) => {
        log.error(`Failed to unenforce rule ${pid} based on ip`, err.message);
      });
    }

    let overrideDscp = false;
    if (qosHandler && priority === qos.PRIO_HIGH && policy.overrideDscp !== false) {
      overrideDscp = true;
    }

    if (qosHandler && overrideDscp) {
      await qos.applyOverrideDscp({ qosHandler, op: "-D", priority, comments: `rule_${pid}`, trafficDirection: trafficDirection });
    }

    if (!_.isEmpty(connSets)) {
      await Promise.all(connSets.map(async (connSet) => {
        const { connSet4, connSet6 } = connSet;
        await this.__applyRules({ ...commonOptions, connSet4, connSet6 }).catch((err) => {
          log.error(`Failed to unenforce rule ${pid} based on connection set`, err.message);
        });
      }));
    } else if (connSet4 || connSet6) {
      await this.__applyRules({ ...commonOptions, connSet4, connSet6 }).catch((err) => {
        log.error(`Failed to unenforce rule ${pid} based on connection set`, err.message);
      });
    }

    if (localPortSet) {
      await ipset.flush(localPortSet);
      await ipset.destroy(localPortSet);
    }
    if (remotePortSet) {
      await ipset.flush(remotePortSet);
      await ipset.destroy(remotePortSet);
    }
    if (remoteSet4) {
      if (type === "ip" || type === "net" || type === "remoteIpPort" || type === "remoteNetPort" || type === "domain" || type === "dns") {
        if (!policy.dnsmasq_only) {
          await ipset.flush(remoteSet4);
          await ipset.destroy(remoteSet4);
        }
      }
    }
    if (remoteSet6) {
      if (type === "ip" || type === "net" || type === "remoteIpPort" || type === "remoteNetPort" || type === "domain" || type === "dns") {
        if (!policy.dnsmasq_only) {
          await ipset.flush(remoteSet6);
          await ipset.destroy(remoteSet6);
        }
      }
    }

    if (policy.dnsmasq_only && (type === "domain" || type === "dns")) { // do not need to remove conn ipset for other types
      if (!_.isEmpty(connSets)) {
        await Promise.all(connSets.map(async (connSet) => {
          const { connSet4, connSet6 } = connSet;
          if (connSet4) {
            await ipset.flush(connSet4)
            await ipset.destroy(connSet4).catch((_err) => {});
          }
          if (connSet6) {
            await ipset.flush(connSet6)
            await ipset.destroy(connSet6).catch((_err) => {});
          }
        }));
      } else {
        if (connSet4) {
          await ipset.flush(connSet4)
          await ipset.destroy(connSet4).catch((_err) => {});
        }
        if (connSet6) {
          await ipset.flush(connSet6)
          await ipset.destroy(connSet6).catch((_err) => {});
        }
      }
    }
    if (qosHandler)
      await qos.deallocateQoSHandlerForPolicy({ pid, subKey: policy.qosSubKey });
  }

  // excludePid: a rule that does not count, the one the alarm itself stands for
  async match(alarm, excludePid = null) {
    log.verbose("Checking policies against", alarm.type, alarm.device, alarm['p.device.id']);
    const policies = await this.loadActivePoliciesAsync()
    // an intel alarm leads to a HI auto-block rule, which a block in a lower band can't stand in for
    const hiBlockOnly = alarm.type === 'ALARM_INTEL'

    const matchedPolicies = policies
      .filter(policy =>
        String(policy.pid) !== String(excludePid) &&
        // excludes pbr and qos, lagacy blocking rule might not have action
        (!policy.action || ["allow", "block", "app_block"].includes(policy.action)) &&
        // low priority rule should not mute alarms
        !policy.isInboundAllowRule() &&
        !policy.isInboundFirewallRule() &&
        !(hiBlockOnly && policy.isBlockAction() && policy.getSeq() != Constants.RULE_SEQ_HI) &&
        policy.match(alarm)
      )
      .sort((a, b) => a.priorityCompare(b))

    if (matchedPolicies.length) {
      const p = matchedPolicies[0]
      // still match allow policy with ip/domain, in other words
      // allow policy on a very specific target is considered as an exception for alarm
      if (p.action == 'allow' && !Policy.ALARM_MUTING_ALLOW_TYPES.includes(p.type)) {
        log.info('ignore matched allow policy:', p.pid, p.action, p.type, p.target)
        return false
      } else if (p.isBlockAction() && await this.allowBeforeBlocks(alarm, matchedPolicies, policies, excludePid)) {
        return false
      } else {
        log.info('matched policy:', p.pid, p.action, p.type, p.target)
        return true
      }
    } else {
      return false
    }
  }


  // firecommit#12378: the sort above ranks user, device-type and SSID tag rules as box-wide, but the
  // box walks such a rule at DEV_G when the device carries the tag itself, before network and
  // box-wide rules. Returns the matched allow of that kind that the box applies before every block
  // that may decide the flow, if any. It only turns a mute into a raised alarm, and only on what the
  // alarm shows, so it can miss such an allow but never mutes an alarm.
  async allowBeforeBlocks(alarm, matched, active, excludePid) {
    const prefixes = ['user', 'device', 'ssid'].map(type => Constants.TAG_TYPE_MAP[type].ruleTagPrefix)
    const allows = matched.filter(p => _.isArray(p.tag) && p.coversAlarmFlow(alarm) && _.isEmpty(p.scope) && _.isEmpty(p.guids) &&
      !p.parentRgId && p.matchedTags(alarm).some(t => prefixes.some(prefix => t.startsWith(prefix))))
    if (!allows.length) return null
    // an allow on the alarm's exact destination mutes it, whichever allow the box applies first
    if (matched.some(p => p.action === 'allow' && Policy.ALARM_MUTING_ALLOW_TYPES.includes(p.type))) return null
    const device = await alarm.getDevice()
    if (!device) return null
    const ownTags = new Set()
    for (const type of ['user', 'device', 'ssid'])
      for (const uid of await device.getTags(type))
        ownTags.add(`${Constants.TAG_TYPE_MAP[type].ruleTagPrefix}${uid}`)
    // the blocks that may decide the flow before the allow: the matched ones, any block on the device
    // itself (it comes before DEV_G whether it matched or not), and one in an earlier band that
    // match() can't rule out (a type it can't compare with the alarm, or a category that may be a
    // target list)
    const unseen = p => !Policy.ALARM_MATCH_TYPES.includes(p.type) || p.type === 'category' && !p.isActiveProtectRule()
    const blocks = active.filter(p => p.isBlockAction() && (matched.includes(p) ||
      String(p.pid) !== String(excludePid) && !p.isDisabled() && !p.isExpired() && (p.isBeforeTagsOf(alarm) || unseen(p))))
    const allow = allows.find(a => a.matchedTags(alarm).some(t => ownTags.has(t)) &&
      blocks.every(b => b.getSeq() > a.getSeq() || b.getSeq() === a.getSeq() && !b.isBeforeTagsOf(alarm, matched.includes(b))))
    if (allow)
      log.info('ignore matched block policy:', matched[0].pid, ', the box applies allow policy', allow.pid, 'first')
    return allow || null
  }

  // utility functions
  async findPolicy(target, type) {
    let rules = await this.loadActivePoliciesAsync();

    for (const index in rules) {
      const rule = rules[index]
      if (rule.target === target && type === rule.type) {
        return rule
      }
    }

    return null
  }

  isPort(port) {
    return (!Number.isNaN(port) && Number.isInteger(Number(port)) && Number(port) > 0 && Number(port) <= 65535)
  }

  async checkSearchTarget(target) {
    let result = {};
    let waitSearch = [];
    if (!target) {
      result.err = { code: 400, msg: "invalid target" };
      return result;
    }

    const addrPort = target.split(":");
    let isDomain = false;
    const addr = addrPort[0];
    if (!iptool.isV4Format(addr) && !this.isPort(addr)) {
      try {
        isDomain = validator.isFQDN(addr);
      } catch (err) {
      }
      if (!isDomain) {
        result.err = { code: 400, msg: "Invalid value" };
        return result;
      }
    }
    if (addrPort.length == 2 && (!this.isPort(addrPort[1]) || (this.isPort(addr) && this.isPort(addrPort[1])))) {
      result.err = { code: 400, msg: "Invalid value" };
      return result;
    }
    if (isDomain) {
      await domainBlock.resolveDomain(addr);
      const addresses = await dnsTool.getIPsByDomain(addr);
      waitSearch.push.apply(waitSearch, addresses);
      if (addrPort.length == 2) {
        waitSearch.push(addrPort[1]);
        for (const address of addresses) {
          waitSearch.push(address + "," + addrPort[1]); // for ipset test command
        }
      }
    } else {
      waitSearch.push(addr);
      if (addrPort.length == 2) {
        waitSearch.push(addrPort[1]);
        waitSearch.push(addr + "," + addrPort[1]); // for ipset test command
      }
    }

    result.err = null;
    result.waitSearch = waitSearch;
    result.isDomain = waitSearch;
    return result;
  }

  async searchPolicy(waitSearch, isDomain, target) {
    const addrPort = target.split(":");
    const targetDomain = addrPort[0];
    let ipsets = [];
    let ipsetContent = ""; // for string matching
    try {
      const chainPrefixes = ["FW_FIREWALL", ...Constants.SWITCHED_RULE_PURPOSES.map(p => `FW_${p.toUpperCase()}_`)];
      let cmdResult = await exec(`sudo iptables -w -S | grep -E '${chainPrefixes.join("|")}'`);
      let iptableFW = cmdResult.stdout.toString().trim(); // iptables content
      cmdResult = await execFile("sudo", ["ipset", "-S"]);
      let cmdResultContent = cmdResult.stdout.toString().trim().split('\n');
      for (const line of cmdResultContent) {
        const splitCurrent = line.split(" ");
        if (splitCurrent[0] == "create") {
          // ipset name
          if (iptableFW.indexOf(' ' + splitCurrent[1] + ' ') > -1) {
            // ipset name in iptables
            ipsets.push({ ipsetName: splitCurrent[1], ipsetType: splitCurrent[2] });
          }
        } else {
          //ipset content
          if (ipsets.some((current) => current.ipsetName == splitCurrent[1])) {
            ipsetContent += line + "\n";
          }
        }
      }
    } catch (err) {
      log.error(err);
    }

    let polices = [];
    let crossIps = [];
    const rules = await this.loadActivePoliciesAsync();
    for (const currentTxt of waitSearch) {
      if (!currentTxt || currentTxt.trim().length == 0) continue;
      log.info("Start check target:", currentTxt);
      for (const ipset of ipsets) {
        const ipsetName = ipset.ipsetName;
        if ((ipset.ipsetType == "hash:net" && iptool.isV4Format(currentTxt)) || (["hash:ip,port", "hash:net,port"].includes(ipset.ipsetType) && currentTxt.indexOf(",") > -1)) {
          // use ipset test command
          const testCommand = util.format("sudo ipset test %s %s", ipsetName, currentTxt);
          try {
            await exec(testCommand);
          } catch (err) {
            continue;
          }
        } else {
          // use string matching
          const testStr = "add " + ipsetName + " " + currentTxt + "\n";
          if (ipsetContent.indexOf(testStr) == -1) {
            continue;
          }
        }

        const matches = ipsetName.match(/(.*)_(\d+)_(.*)/); // match rule id
        let matchedRules = [];
        if (matches) {
          let rule = await this.getPolicy(matches[2]);
          if (rule) {
            matchedRules.push(rule);
          }
        } else if (['block_ip_set', 'sec_block_ip_set'].includes(ipsetName) && iptool.isV4Format(currentTxt)) {
          matchedRules = rules.filter(rule => rule.type == "ip" && rule.target === currentTxt);
        } else if (['block_net_set', 'sec_block_net_set'].includes(ipsetName) && iptool.isV4Format(currentTxt)) {
          matchedRules = rules.filter(rule => rule.type == "net" && iptool.cidrSubnet(rule.target).contains(currentTxt));
        } else if (['block_domain_set', 'sec_block_domain_set'].includes(ipsetName) && iptool.isV4Format(currentTxt)) {
          const filterRules = rules.filter(rule => ["dns", "domain"].includes(rule.type));
          if (isDomain) {
            const domains = await dnsTool.getAllDns(currentTxt); // 54.169.195.247 => ["api.github.com", "github.com"]
            if (domains && domains.length > 0) {
              for (const rule of filterRules) {
                if (domains.some(domain => (domain == rule.target || domain.indexOf(rule.target) > -1))) {
                  matchedRules.push(rule);
                }
              }
            }
          } else {
            for (const rule of filterRules) {
              const dnsAddresses = await dnsTool.getIPsByDomain(rule.target);
              if (dnsAddresses && dnsAddresses.length > 0 && dnsAddresses.some(dnsIp => dnsIp == currentTxt)) {
                matchedRules.push(rule);
              }
            }
          }
        } else if (ipsetName == "blocked_remote_port_set" && Number.isInteger(Number(currentTxt))) {
          const filterRules = rules.filter(rule => rule.type == "remotePort");
          for (const rule of filterRules) {
            let matchFlag = false;
            let splitTarget = rule.target.split("-");  //Example 9901-9908
            if (splitTarget.length == 2) {
              let portStart = splitTarget[0];
              let portEnd = splitTarget[1];
              if (Number.isInteger(Number(portStart)) && Number.isInteger(Number(portEnd)) && Number(currentTxt) >= Number(portStart) && Number(currentTxt) <= Number(portEnd)) {
                matchFlag = true;
              }
            } else if (rule.target == currentTxt) {
              matchFlag = true;
            }
            if (matchFlag) {
              matchedRules.push(rule);
            }
          }
        } else if (ipsetName == "blocked_remote_ip_port_set" && currentTxt.indexOf(",") > -1) {
          const filterRules = rules.filter(rule => rule.type == "remoteIpPort");
          for (const rule of filterRules) {
            let matchFlag = false;
            let splitTarget = rule.target.split(":"); //Example 101.89.76.251,tcp:44449
            let targetIp = splitTarget[0];
            let targetPort = splitTarget[1];
            if (targetIp.indexOf(",") > -1) {
              targetIp = targetIp.split(",")[0];
            }
            if (targetIp + "," + targetPort == currentTxt) {
              matchFlag = true;
            }
            if (matchFlag) {
              matchedRules.push(rule);
            }
          }
        } else if (ipsetName == "blocked_remote_net_port_set" && currentTxt.indexOf(",") > -1) {
          const filterRules = rules.filter(rule => rule.type == "remoteNetPort");
          let splitTxt = currentTxt.split(",");  //Example 10.0.0.1,44449
          let currentIp = splitTxt[0];
          let currentPort = splitTxt[1];
          for (const rule of filterRules) {
            let matchFlag = false;
            let splitTarget = rule.target.split(":"); //Example 10.0.0.0/8,tcp:44449
            let targetNet = splitTarget[0];
            let targetPort = splitTarget[1];
            if (targetNet.indexOf(",") > -1) {
              targetNet = targetNet.split(",")[0];
            }
            if (iptool.isV4Format(currentIp) && iptool.cidrSubnet(targetNet).contains(currentIp) && targetPort == currentPort) {
              matchFlag = true;
            }
            if (matchFlag) {
              matchedRules.push(rule);
            }
          }
        } else if (ipsetName.search(/c_bd_([a-zA-Z_]+)_set/) > -1 && iptool.isV4Format(currentTxt)) {
          matchedRules = rules.filter(rule => rule.type == "category" && ipsetName === Block.getDstSet(rule.target));
          if (isDomain) {
            for (const matchedRule of matchedRules) {
              let domains = await domainBlock.getCategoryDomains(matchedRule.target);
              domains = domains.filter(domain => !(domain == targetDomain || domain.indexOf(targetDomain) > -1));
              for (const domain of domains) {
                const dnsAddresses = await dnsTool.getIPsByDomain(domain);
                if (dnsAddresses && dnsAddresses.length > 0 && dnsAddresses.some(dnsIp => dnsIp == currentTxt)) {
                  crossIps.push({ ip: currentTxt, domain: domain, pid: matchedRule.pid });
                }
              }
            }
          }
        } else if (ipsetName.indexOf("_country:") > -1 && iptool.isV4Format(currentTxt)) {
          matchedRules = rules.filter(rule => rule.type == "country" && ipsetName === Block.getDstSet(countryUpdater.getCategory(rule.target)));
        }

        if (matchedRules.length > 0) {
          polices.push.apply(polices, matchedRules.map((rule) => rule.pid));
        }
      }
    }

    let result = {};
    result.polices = _.uniqWith(polices, _.isEqual);
    result.crossIps = _.uniqWith(crossIps, _.isEqual);
    return result;
  }

  async _getDerivedAppTargetsForCategory(category) {
    const cloudConfig = await rclient.getAsync(Constants.REDIS_KEY_APP_TIME_USAGE_CLOUD_CONFIG)
      .then(r => r && JSON.parse(r)).catch(() => null);
    const appConfs = _.get(cloudConfig, 'appConfs', {});
    if (_.isEmpty(appConfs)) return [];

    return Object.keys(appConfs).filter(app => {
      return appConfs[app].category === category
        && _.get(appConfs[app], ['features', 'acl']) === true;
    }).map(app => `TLX-fw-${app}`);
  }

  _getRuleSubPriority(type) {
    switch (type) {
      case "ip": // a specific remote ip
      case "remotePort":
      case "device": // a specific device
      case "devicePort":
        return 1;
      case "net":
      case "dns":
      case "domain":
      case "domain_re":
      case "tag": // a specific device group
        return 2;
      case "network": // a specific local network
      case "category":
        return 3;
      case "country":
        return 4;
      case "mac":
      case "internet":
      case "intranet": // all local networks
        return 5;
      default:
        return 3;
    }
  }

  async getDeviceByIdentity(identity) {
    let device = null;

    //check if there is a device policy that matches the criteria
    if (ht.isMacAddress(identity)) {
      if (!hostManager) {
        const HostManager = require('../net2/HostManager.js');
        hostManager = new HostManager()
      }
      device = await hostManager.getHostAsync(identity);
    } else if (IdentityManager.isGUID(identity)) {
      device = IdentityManager.getIdentityByGUID(identity);
    }

    return device;
  }

  async _matchLocal(rule, localMac) {
    if (!localMac)
      return false;
    if (rule.scope && rule.scope.length > 0) {
      if (!rule.scope.includes(localMac))
        return false;
    }
    // matching local device group if applicable
    if (rule.tags && rule.tags.length > 0) {
      // const tagId = rule.tags[0].substring(Policy.TAG_PREFIX.length);
      const tagId = rule.tags[0];
      // check if the localMac has this tag
      const device = await this.getDeviceByIdentity(localMac);
      if (!device)
        return false;
      for (const type of Object.keys(Constants.TAG_TYPE_MAP)) {
        const uids = await device.getTags(type) || [];
        if (uids.includes(tagId)) {
          return true;
        }
      }
      return false;
    }
    // matching local network if applicable
    if (rule.intfs && rule.intfs.length > 0) {
      if (ht.isMacAddress(localMac)) {
        const deviceIps = await ht.getIPsByMac(localMac);
        const deviceIP4 = deviceIps.filter(i => new Address4(i).isValid());
        const deviceIP6 = deviceIps.filter(i => new Address6(i).isValid());
        if (!rule.intfs.some(uuid => {
          const iface = sysManager.getInterfaceViaUUID(uuid);
          if (!iface || !iface.active)
            return false;
          if (deviceIP4.some(i => sysManager.inMySubnets4(i, iface.name)))
            return true;
          if (deviceIP6.some(i => sysManager.inMySubnet6(i, iface.name)))
            return true;
          return false;
        }))
          return false;
      } else {
        if (IdentityManager.isGUID(localMac)) {
          const { ns, uid } = IdentityManager.getNSAndUID(localMac);
          if (!rule.intfs.some(uuid => {
            const iface = sysManager.getInterfaceViaUUID(uuid);
            if (!iface || !iface.active)
              return false;
            const allIdentities = IdentityManager.getIdentitiesByNicName(iface.name);
            if (allIdentities[ns] && allIdentities[ns][uid])
              return true;
            else
              return false;
          }))
            return false;
        } else
          return false;
      }
    }
    // matching vpn profile if applicable
    if (rule.guids && rule.guids.length > 0) {
      if (!rule.guids.some(guid => guid === localMac))
        return false;
    }
    return true;
  }

  // Whether an active bypass rule cancels `rule` for this device. Two shapes of bypass rule exist:
  // an exclusion ("apply to all devices except ..."), which has no appTimeUsage and always applies,
  // and an app-time-usage bypass, which only applies while quota is left. A bypass rule only covers
  // the devices in its own scope; one without a scope covers every device.
  async _isBypassedFor(rule, localMac, bypassRules) {
    if (_.isEmpty(bypassRules) || !rule)
      return false;
    for (const bypassRule of bypassRules) {
      if (_.isEmpty(bypassRule.affectedPids) || !bypassRule.affectedPids.includes(String(rule.pid)))
        continue;
      // a scheduled bypass rule only holds inside its time window, same check the affected rules
      // themselves go through above
      if (bypassRule.cronTime && !scheduler.shouldPolicyBeRunning(bypassRule))
        continue;
      const au = bypassRule.appTimeUsage;
      if (_.isObject(au)) {
        const effectiveQuota = (Number(au.quota) || 0)
          + ((au.extraQuota != null && au.extraQuotaUntilTs != null && (Date.now() / 1000) < au.extraQuotaUntilTs) ? (Number(au.extraQuota) || 0) : 0);
        if (effectiveQuota <= (Number(bypassRule.appTimeUsed) || 0))
          continue; // quota is used up, the affected rule is back in effect
      }
      if (await this._matchBypassScope(bypassRule, localMac))
        return true;
    }
    return false;
  }

  // bypassIptablesRules() installs an independent exception per excluded object, so a device is
  // covered as soon as it matches *any* of them. _matchLocal() instead ands its fields together, so
  // it is called once per object here. A bypass rule that names no object at all covers every device.
  async _matchBypassScope(bypassRule, localMac) {
    const { intfs, tags } = this.parseTags(bypassRule.tag);
    const objects = [];
    if (!_.isEmpty(bypassRule.scope))
      objects.push({ scope: bypassRule.scope });
    if (!_.isEmpty(bypassRule.guids))
      objects.push({ guids: bypassRule.guids });
    if (!_.isEmpty(intfs))
      objects.push({ intfs });
    if (_.isEmpty(objects) && _.isEmpty(tags))
      return true;
    for (const object of objects) {
      if (await this._matchLocal(object, localMac))
        return true;
    }
    return !_.isEmpty(tags) && await this._matchBypassTags(tags, localMac);
  }

  // A tag a bypass rule names can be reached in more ways than a direct device assignment, and
  // bypassIptablesRules() exempts two sets per tag, which do not propagate the same way:
  //   - the tag's device set: Tag.tags() adds a child tag's device mac/ip sets into its parent's
  //     device set, so a device in a group that is assigned to a user is inside that user tag's set
  //     as well. Device assignments are therefore followed transitively.
  //   - the tag's network set: Tag.tags() does *not* add a child tag's network set into the parent,
  //     so a network only ever reaches the tags it is assigned to directly. Following the network's
  //     parents here would claim a bypass the firewall never installed.
  // Monitorable.getTags() reports direct assignments only, hence the two different collectors.
  // _matchLocal() ignores both chains for ordinary rules, that is pre-existing and left alone.
  async _matchBypassTags(tags, localMac) {
    const device = await this.getDeviceByIdentity(localMac);
    if (!device)
      return false;
    const uids = new Set();
    await this._collectTransitiveTagUids(device, uids);
    const nicUUID = typeof device.getNicUUID === "function" && device.getNicUUID();
    if (nicUUID)
      await this._collectDirectTagUids(NetworkProfileManager.getNetworkProfile(nicUUID), uids);
    return tags.some(tag => uids.has(String(tag)));
  }

  async _collectTransitiveTagUids(monitorable, uids) {
    if (!monitorable || typeof monitorable.getTransitiveTags !== "function")
      return;
    const transitiveTags = await monitorable.getTransitiveTags().catch((err) => {
      log.error(`Failed to get transitive tags: ${err}`);
      return {};
    });
    for (const type of Object.keys(transitiveTags))
      for (const uid of Object.keys(transitiveTags[type]))
        uids.add(String(uid));
  }

  async _collectDirectTagUids(monitorable, uids) {
    if (!monitorable || typeof monitorable.getTags !== "function")
      return;
    for (const type of Object.keys(Constants.TAG_TYPE_MAP)) {
      const tags = await monitorable.getTags(type).catch((err) => {
        log.error(`Failed to get ${type} tags: ${err}`);
        return [];
      });
      for (const uid of tags || [])
        uids.add(String(uid));
    }
  }

  async _matchRemote(rule, remoteType, remoteVal, remoteIpsToCheck, protocol, remotePort, ipsetCache) {
    const security = rule.isSecurityBlockPolicy();

    // matching remote target
    switch (rule.type) {
      case "ip": {
        if (!remoteIpsToCheck.includes(rule.target))
          return false;
        break;
      }
      case "net": {
        // a target that is no subnet is left unchecked, as it always was
        if ((new Address4(rule.target).isValid() || new Address6(rule.target).isValid())
          && !remoteIpsToCheck.some(ip => isIpInSubnet(ip, rule.target)))
          return false;
        break;
      }
      case "domain":
      case "dns": {
        if (remoteVal && (
          remoteVal.toLowerCase() === rule.target.toLowerCase()
          || remoteVal.toLowerCase().endsWith(`.${rule.target.toLowerCase()}`)
          || (rule.target.startsWith("*.") && remoteVal.toLowerCase().endsWith(rule.target.substring(1).toLowerCase()))
        ))
          return true;
        // matching ipset elements
        if (!rule.dnsmasq_only) {
          let remoteSet4 = null;
          let remoteSet6 = null;
          if (!_.isEmpty(rule.tags) || !_.isEmpty(rule.intfs) || !_.isEmpty(rule.scope) || !_.isEmpty(rule.guids) || rule.localPort || rule.remotePort || rule.parentRgId || Number.isInteger(rule.ipttl) || rule.seq !== Constants.RULE_SEQ_REG && !security) { // security block on all devices will use common ipset and iptables rule
            remoteSet4 = Block.getDstSet(rule.pid);
            remoteSet6 = Block.getDstSet6(rule.pid);
            if (!(ipsetCache[remoteSet4] && _.intersection(ipsetCache[remoteSet4], remoteIpsToCheck).length > 0) && !(ipsetCache[remoteSet6] && _.intersection(ipsetCache[remoteSet6], remoteIpsToCheck).length > 0))
              return false;
          } else {
            remoteSet4 = (security ? 'sec_' : '') + (rule.action === "allow" ? 'allow_' : 'block_') + (rule.direction === "inbound" ? "ib_" : (rule.direction === "outbound" ? "ob_" : "")) + simpleRuleSetMap[rule.type];
            remoteSet6 = remoteSet4 + "6";
            const mappedAddresses = (await domainIPTool.getMappedIPAddresses(rule.target, { blockSet: remoteSet4 })) || [];
            if (!(_.intersection(mappedAddresses, remoteIpsToCheck).length > 0)
              || !(ipsetCache[remoteSet4] && _.intersection(ipsetCache[remoteSet4], remoteIpsToCheck).length > 0) && !(ipsetCache[remoteSet6] && _.intersection(ipsetCache[remoteSet6], remoteIpsToCheck).length > 0)
            )
              return false;
          }
        } else return false;
        break;
      }
      case "domain_re": {
        try {
          const regex = new RegExp(rule.target);
          if (regex.test(remoteVal)) {
            return true;
          }
        } catch (err) {
          // pass
        }
        return false;
      }
      case "category": {
        const targets = _.isEmpty(rule.targets) ? [rule.target] : rule.targets;
        for (const target of targets) {
          const domains = await domainBlock.getCategoryDomains(target);
          if (remoteVal && domains.filter(domain => remoteVal === domain || (domain.startsWith("*.") && (remoteVal.endsWith(domain.substring(1)) || remoteVal === domain.substring(2)))).length > 0)
            return true;
          // Category target lists may contain regex members. Mirror dnsmasq's
          // re-match enforcement at the app layer so alarm attribution stays
          // consistent with what dnsmasq actually blocks.
          if (remoteVal) {
            const compiledRegexes = await categoryUpdater.getCompiledRegexDomains(target);
            for (const re of compiledRegexes) {
              if (re.test(remoteVal)) return true;
            }
          }
          const remoteIPSet4 = categoryUpdater.getIPSetName(target, true);
          const remoteIPSet6 = categoryUpdater.getIPSetNameForIPV6(target, true);
          if ((ipsetCache[remoteIPSet4] && ipsetCache[remoteIPSet4].some(net => remoteIpsToCheck.some(ip => new Address4(ip).isValid() && new Address4(ip).isInSubnet(new Address4(net))))) ||
            (ipsetCache[remoteIPSet6] && ipsetCache[remoteIPSet6].some(net => remoteIpsToCheck.some(ip => new Address6(ip).isValid() && new Address6(ip).isInSubnet(new Address6(net))))))
            return true;
          if (!rule.dnsmasq_only) {
            const remoteDomainSet4 = categoryUpdater.getIPSetName(target, false);
            const remoteDomainSet6 = categoryUpdater.getIPSetNameForIPV6(target, false);
            if ((ipsetCache[remoteDomainSet4] && ipsetCache[remoteDomainSet4].some(net => remoteIpsToCheck.some(ip => new Address4(ip).isValid() && new Address4(ip).isInSubnet(new Address4(net))))) ||
              (ipsetCache[remoteDomainSet6] && ipsetCache[remoteDomainSet6].some(net => remoteIpsToCheck.some(ip => new Address6(ip).isValid() && new Address6(ip).isInSubnet(new Address6(net))))))
              return true;
          }

          if (remotePort && protocol) {
            const domainsWithPort = await domainBlock.getCategoryDomainsWithPort(target);
            for (const domainObj of domainsWithPort) {
              if (domainObj.id === remoteVal && domainObj.port.start <= remotePort && remotePort <= domainObj.port.end && domainObj.port.proto === protocol) {
                return true;
              }
            }
            const netportIpset4 = categoryUpdater.getNetPortIPSetName(target);
            const domainportIpset4 = categoryUpdater.getDomainPortIPSetName(target);
            let elements = [];
            if (ipsetCache[netportIpset4])
              elements = elements.concat(ipsetCache[netportIpset4]);
            if (ipsetCache[domainportIpset4])
              elements = elements.concat(ipsetCache[domainportIpset4]);
            for (const item of elements) {
              let [net, protoport] = item.split(",");
              if (protoport !== `${protocol}:${remotePort}`) {
                continue;
              }
              for (const ip of remoteIpsToCheck) {
                const ipv4 = new Address4(ip);
                if (ipv4.isValid() && ipv4.isInSubnet(new Address4(net))) {
                  return true;
                }
              }
            }

            const netportIpset6 = categoryUpdater.getNetPortIPSetNameForIPV6(target);
            const domainportIpset6 = categoryUpdater.getDomainPortIPSetNameForIPV6(target);
            elements = [];
            if (ipsetCache[netportIpset6])
              elements = elements.concat(ipsetCache[netportIpset6]);
            if (ipsetCache[domainportIpset6])
              elements = elements.concat(ipsetCache[domainportIpset6]);
            for (const item of elements) {
              let [net, protoport] = item.split(",");
              if (protoport !== `${protocol}:${remotePort}`) {
                continue;
              }
              for (const ip of remoteIpsToCheck) {
                const ipv6 = new Address6(ip);
                if (ipv6.isValid() && ipv6.isInSubnet(new Address6(net))) {
                  return true;
                }
              }
            }
          }
        }
        return false;
        break;
      }
      case "country": {
        const targets = _.isEmpty(rule.targets) ? [rule.target] : rule.targets;
        for (const target of targets) {
          const remoteSet4 = categoryUpdater.getIPSetName(countryUpdater.getCategory(target));
          const remoteSet6 = categoryUpdater.getIPSetNameForIPV6(countryUpdater.getCategory(target));
          if ((ipsetCache[remoteSet4] && ipsetCache[remoteSet4].some(net => remoteIpsToCheck.some(ip => new Address4(ip).isValid() && new Address4(ip).isInSubnet(new Address4(net))))) ||
            (ipsetCache[remoteSet6] && ipsetCache[remoteSet6].some(net => remoteIpsToCheck.some(ip => new Address6(ip).isValid() && new Address6(ip).isInSubnet(new Address6(net)))))
          )
            return true;
        }
        return false;
        break;
      }
      case "intranet":
        if (!remoteIpsToCheck.some(ip => sysManager.inMySubnets4(ip) || sysManager.inMySubnet6(ip)))
          return false;
        break;
      case "mac":
      case "internet":
        if (remoteIpsToCheck.filter(ip => sysManager.inMySubnets4(ip) || sysManager.inMySubnet6(ip)).length === remoteIpsToCheck.length)
          return false;
        break;
      case "network":
        const iface = rule.target && sysManager.getInterfaceViaUUID(rule.target);
        if (!iface || !remoteIpsToCheck.some(ip => sysManager.inMySubnets4(ip, iface.name) || sysManager.inMySubnet6(ip, iface.name)))
          return false;
        break;
      case "tag":
      case "device":
        // not supported yet
        return false;
      default:
    }
    return true;
  }

  filterAndSortRule(rules) {
    let sortedRules = rules.map(rule => {
      let { scope, target, action = "block", tag, guids } = rule;
      rule.type = rule["i.type"] || rule["type"];
      rule.direction = rule.direction || "bidirection";
      let intfs = [];
      let tags = [];
      if (!_.isEmpty(tag)) {
        ({ intfs, tags } = this.parseTags(tag));
        if (intfs.length === 0 && tags.length === 0) {
          rule.rank = -1;
          return rule;
        }
      }

      const seq = rule.getSeq()

      rule.rank = 6;
      if (scope && scope.length > 0)
        rule.rank = 0;
      if (tags && tags.length > 0)
        rule.rank = 2;
      if (guids && guids.length > 0)
        rule.rank = 0;
      if (intfs && intfs.length > 0)
        rule.rank = 4;
      if (rule.parentRgId)
        rule.rank = 8;
      switch (rule.type) {
        case "ip":
        case "net":
          break;
        case "remotePort":
          rule.remotePort = target;
          break;
        case "mac":
        case "internet":
          if (ht.isMacAddress(target)) {
            rule.scope = rule.getDeviceScope();
            rule.rank = 0;
          }
          break;
        case "domain":
        case "dns":
        case "domain_re":
          break;
        case "devicePort":
          let data = this.parseDevicePortRule(target);
          if (data && data.mac) {
            rule.protocol = data.protocol;
            rule.localPort = data.port;
            rule.scope = [data.mac];
            rule.rank = 0;
            rule.direction = "inbound";
          } else {
            rule.rank = -1;
          }
          break;
        case "category":
        case "country":
        case "intranet":
        case "network":
        case "tag":
        case "device":
          break;
        default:
      }
      rule.intfs = intfs;
      rule.tags = tags;

      if (action === "block" || action === "app_block")
        // block has lower priority than allow
        rule.rank++;
      if (action === "match_group" || rule.type === "match_group")
        // a trick that makes match_group rule be checked after allow rule and before block rule
        rule.rank += 0.5;
      // high priority rule has a smaller base rank
      if (rule.rank >= 0 && rule.action != "route") {
        switch (seq) {
          case Constants.RULE_SEQ_REG:
            // security block still has high priority and low rank
            if (!rule.isSecurityBlockPolicy())
              rule.rank += 10;
            break;
          case Constants.RULE_SEQ_LO:
            rule.rank += 20;
            break;
          default:
        }
      }
      return rule;
      // sort rules by rank in ascending order
    }).filter(rule => rule.rank >= 0).sort((a, b) => { return a.rank - b.rank });
    return sortedRules;
  }

  // returns the members _matchRemote() can match this remote against, by set name. A large set has no
  // members in the cache, so the kernel is asked, and what it finds there is listed as the set's members
  async getIpsetsForRemote(ipsetCache, remoteIps, protocol, remotePort) {
    const tests = [];
    const members = [];
    const hasPort = ["tcp", "udp"].includes(protocol) && /^[0-9]{1,5}$/.test(remotePort) && Number(remotePort) <= 65535;
    // each address becomes part of a line in the input of ipset. net.isIP() accepts any zone after a %
    const ips = remoteIps.filter(ip => /^[0-9a-fA-F:.]+$/.test(ip) && net.isIP(ip));
    const largeSets = ipsetCache.largeSets.filter(({ type }) => type === "hash:net,port" ? hasPort : ["hash:ip", "hash:net"].includes(type));
    // checked before the list is built, a domain can have any number of addresses
    const ipv6Count = ips.filter(ip => net.isIPv6(ip)).length;
    const testCount = _.sumBy(largeSets, ({ family }) => family === "inet6" ? ipv6Count : ips.length - ipv6Count);
    if (testCount > MAX_IPSET_TESTS) {
      const reason = `Too many ipset tests in one check: ${testCount}, limit ${MAX_IPSET_TESTS}, ${ips.length} addresses, ${largeSets.length} sets`;
      log.error(reason);
      throw new Error(reason);
    }
    for (const { name, type, family } of largeSets) {
      const isPortSet = type === "hash:net,port";
      for (const ip of ips) {
        if (net.isIP(ip) !== (family === "inet6" ? 6 : 4))
          continue;
        // a leading 0 makes ipset read the port as octal
        tests.push({ set: name, entry: isPortSet ? `${ip},${protocol}:${Number(remotePort)}` : ip });
        members.push(isPortSet ? `${ip},${protocol}:${remotePort}` : ip);
      }
    }
    if (!tests.length)
      return ipsetCache.sets;

    const sets = Object.assign({}, ipsetCache.sets);
    const results = await ipset.batchTest(tests);
    results.forEach((found, i) => {
      if (found)
        (sets[tests[i].set] = sets[tests[i].set] || []).push(members[i]);
    });
    return sets;
  }

  // every ipset _matchRemote() can read for this rule. A large set that is missing here is never tested,
  // so the rule would not match on it
  getRemoteIpsetNames(rule) {
    const targets = _.isEmpty(rule.targets) ? [rule.target] : rule.targets;
    switch (rule.type) {
      case "domain":
      case "dns": {
        // the rule has either its own sets or the common ones, _matchRemote() decides which
        const commonSet = (rule.isSecurityBlockPolicy() ? 'sec_' : '') + (rule.action === "allow" ? 'allow_' : 'block_') + (rule.direction === "inbound" ? "ib_" : (rule.direction === "outbound" ? "ob_" : "")) + simpleRuleSetMap[rule.type];
        return [Block.getDstSet(rule.pid), Block.getDstSet6(rule.pid), commonSet, commonSet + "6"];
      }
      case "category":
        return _.flatMap(targets, target => [
          categoryUpdater.getIPSetName(target, true), categoryUpdater.getIPSetNameForIPV6(target, true),
          categoryUpdater.getIPSetName(target, false), categoryUpdater.getIPSetNameForIPV6(target, false),
          categoryUpdater.getNetPortIPSetName(target), categoryUpdater.getNetPortIPSetNameForIPV6(target),
          categoryUpdater.getDomainPortIPSetName(target), categoryUpdater.getDomainPortIPSetNameForIPV6(target)
        ]);
      case "country":
        return _.flatMap(targets.map(target => countryUpdater.getCategory(target)), category => [
          categoryUpdater.getIPSetName(category), categoryUpdater.getIPSetNameForIPV6(category)
        ]);
      default:
        return [];
    }
  }

  async getBestMatchRule(rules, localMac, localPort, remoteType, remoteVal = "", remotePort, protocol, direction = "outbound", bypassRules = [], ipsetCache) {
    let remoteIpsToCheck = [];
    switch (remoteType) {
      case "ip":
        if (remoteVal)
          remoteIpsToCheck.push(remoteVal);
        break;
      case "domain":
        if (remoteVal)
          remoteIpsToCheck = (await dnsTool.getIPsByDomain(remoteVal)) || [];
        if (remoteIpsToCheck.length === 0) // domain exact match not found, try matching domain pattern
          remoteIpsToCheck = remoteIpsToCheck.concat(await dnsTool.getIPsByDomainPattern(remoteVal));
        break;
      default:
    }

    let matchedRules = [];
    let lastMatchedRuleRank = -1;

    // rules that apply to this device, port, direction and protocol, only the remote is left to match
    const candidates = [];
    for (const rule of rules) {
      // rules in rule group will be checked in match_group rule
      if (rule.parentRgId)
        continue;
      if (rule.action === "app_block") {
        if (_.isObject(rule.appTimeUsage) && rule.appTimeUsed) {
          const au = rule.appTimeUsage;
          const base = Number(au.quota) || 0;
          const extra = (au.extraQuota != null && au.extraQuotaUntilTs != null && (Date.now() / 1000) < au.extraQuotaUntilTs)
            ? (Number(au.extraQuota) || 0) : 0;
          const effectiveQuota = base + extra;
          if (effectiveQuota > rule.appTimeUsed)
            continue;
        }
      }
      // matching local port if applicable
      if (rule.localPort) {
        if (!localPort)
          continue;
        const ranges = rule.localPort.split("-", 2).map(n => Number(n));
        if (ranges.length === 1)
          if (Number(localPort) !== ranges[0])
            continue;
        if (ranges.length > 1)
          if (Number(localPort) < ranges[0] || Number(localPort) > ranges[1])
            continue;
      }
      // matching remote port if applicable
      if (rule.remotePort) {
        if (!remotePort)
          continue;
        const ports = rule.remotePort.split(",");
        let matched = false;
        for (const port of ports) {
          const ranges = port.split("-", 2).map(n => Number(n));
          if (ranges.length === 1) {
            if (Number(remotePort) === ranges[0]) {
              matched = true;
              break;
            }
          }
          if (ranges.length > 1) {
            if (Number(remotePort) >= ranges[0] && Number(remotePort) <= ranges[1]) {
              matched = true;
              break;
            }
          }
        }
        if (!matched)
          continue;
      }
      // matching direction if applicable
      if (rule.direction !== direction && rule.direction !== "bidirection" && direction !== "bidirection") {
        continue;
      }
      // matching protocol if applicable
      if (rule.protocol) {
        if (!protocol || rule.protocol !== protocol)
          continue;
      }
      if (!await this._matchLocal(rule, localMac)) {
        continue;
      }
      // a bypass rule takes the rule out of effect for the devices that bypass rule covers
      if (await this._isBypassedFor(rule, localMac, bypassRules)) {
        continue;
      }
      candidates.push(rule);
    }

    // the time of the kernel tests grows with sets x addresses, so leave out the sets no candidate reads
    const groups = candidates.filter(r => r.action === "match_group" || r.type === "match_group").map(r => r.targetRgId);
    const setNames = new Set(_.flatMap(candidates.concat(rules.filter(r => r.parentRgId && groups.includes(r.parentRgId))), r => this.getRemoteIpsetNames(r)));
    const largeSets = ipsetCache.largeSets.filter(set => setNames.has(set.name));
    const ipsets = await this.getIpsetsForRemote({ sets: ipsetCache.sets, largeSets }, remoteIpsToCheck, protocol, remotePort);

    for (const rule of candidates) {
      if (lastMatchedRuleRank > -1 && rule.rank > lastMatchedRuleRank) {
        break; // no need to check rules with higher rank
      }

      if (rule.action === "match_group" || rule.type === "match_group") {
        // check rules in the rule group against remote target
        const targetRgId = rule.targetRgId;
        if (!targetRgId)
          continue;
        const subRules = rules.filter(r => r.parentRgId === targetRgId); // allow rules come first in the subRules list, the rank should be 8 and 9
        for (const subRule of subRules) {
          if (await this._isBypassedFor(subRule, localMac, bypassRules))
            continue;
          if (await this._matchRemote(subRule, remoteType, remoteVal, remoteIpsToCheck, protocol, remotePort, ipsets)) {
            return subRule;
          }
        }
        continue;
      } else {
        if (!await this._matchRemote(rule, remoteType, remoteVal, remoteIpsToCheck, protocol, remotePort, ipsets))
          continue;
      }
      // reach here if the rule matches the criteria
      matchedRules.push(rule);
      lastMatchedRuleRank = rule.rank;
    }

    // get best matched rules by sub priority
    let highestSubPriority = -1;
    let isPreferred = false;
    let bestMatchRule = null;
    for (const rule of matchedRules) {
      const subPriority = this._getRuleSubPriority(rule.type);
      if (!bestMatchRule || highestSubPriority == -1 || subPriority < highestSubPriority) {
        highestSubPriority = subPriority;
        bestMatchRule = rule;
        isPreferred = rule.routeType === "soft";
      } else if (subPriority === highestSubPriority) {
        if (!isPreferred && rule.routeType === "soft") {
          bestMatchRule = rule; // prefer soft route over hard route
          isPreferred = true;
        }
      }
    }
    return bestMatchRule;
  }

  async loadAllVpnClientsState() {
    const allVpnClientsStr = await rclient.hgetAsync("policy:system", "vpnClient");
    if (!allVpnClientsStr)
      return null;

    const allVpnClients = JSON.parse(allVpnClientsStr);
    if (!allVpnClients || !allVpnClients.multiClients) {
      return null;
    }
    return allVpnClients;
  }

  isVpnClientEnabled(allVpnClients, vpnClientId) {
    if (!allVpnClients || !allVpnClients.multiClients)
      return false;
    for (const vpnClient of allVpnClients.multiClients) {
      const vpnType = vpnClient.type;
      const vpnProfileInfo = vpnClient[vpnType];
      if (vpnProfileInfo && vpnProfileInfo.profileId && vpnProfileInfo.profileId == vpnClientId) {
        return vpnClient.state;
      }
    }
    return false;
  }

  // options.forPBR: when checking an explicit route rule (PBR), skip the "Internet: Direct" gate
  // since PBR has its own ipset that is always populated regardless of overrideDefaultRoute.
  async checkVPN(allVpnClients, resultMap, vpnClientId, remoteIpsToCheck, routeType = "hard", options = {}) {
    let isEnabled = false;
    let isConnected = false;
    let isStrictVPN = false;
    let isDirect = true;
    let serverSubnets = [];

    if (resultMap.has(vpnClientId)) { // found in resultMap, retrun result directly
      isEnabled = resultMap[vpnClientId].isEnabled;
      isConnected = resultMap[vpnClientId].isConnected;
      isStrictVPN = resultMap[vpnClientId].isStrictVPN;
      isDirect = resultMap[vpnClientId].isDirect;
    } else {
      let vpnClient = VPNClient.getInstance(vpnClientId);
      if (!vpnClient) {
        return false;
      }
      isEnabled = this.isVpnClientEnabled(allVpnClients, vpnClientId);
      isConnected = await vpnClient.status();
      const settings = await vpnClient.loadSettings();
      if (settings) {
        if (settings.strictVPN) {
          isStrictVPN = true;
        }
        if (settings.overrideDefaultRoute) {
          isDirect = false;
        }
        if (settings.serverSubnets && settings.serverSubnets.length > 0) {
          serverSubnets = settings.serverSubnets;
        } else {
          serverSubnets = [];
        }
      }

      resultMap[vpnClientId] = { isEnabled: isEnabled, isConnected: isConnected, isStrictVPN: isStrictVPN, isDirect: isDirect, serverSubnets: serverSubnets };
    }

    if (!isEnabled) {
      return false;
    }

    if (!isConnected) {
      if (!isStrictVPN) {
        return false;
      }
      if (routeType == "soft") {
        return false;
      }
    }
    log.debug(`VPN client ${vpnClientId} is enabled: ${isEnabled}, connected: ${isConnected}, strictVPN: ${isStrictVPN}, direct: ${isDirect}`);
    log.debug(`VPN client ${vpnClientId} server subnets: ${serverSubnets.join(", ")}`);
    log.debug(`Remote IPs to check: ${remoteIpsToCheck.join(", ")}`);
    if (isDirect && !options.forPBR) { // direct internet access, if remoteIpsToCheck is not in the server subnets, return false
      if (serverSubnets && serverSubnets.length > 0) {
        // check if the remote ips are in the server subnets
        for (const subnet of serverSubnets) {
          const net4 = new Address4(subnet);
          const net6 = new Address6(subnet);
          if (net4.isValid()) {
            if (remoteIpsToCheck.some(ip => new Address4(ip).isValid() && new Address4(ip).isInSubnet(net4))) {
              return true;
            }
          } else if (net6.isValid()) {
            if (remoteIpsToCheck.some(ip => new Address6(ip).isValid() && new Address6(ip).isInSubnet(net6))) {
              return true;
            }
          }
        }
      }
      return false;
    }

    return true;
  }

  // check the rule created by VPN client
  async getBestMatchVpnPolicie(localMac, allVpnClients, remoteIpsToCheck) {
    let policies = [];

    //check if there is a device policy that matches the criteria
    const device = await this.getDeviceByIdentity(localMac);
    if (!device)
      return null;

    const devicePolicy = await device.loadPolicyAsync();
    if (devicePolicy) {
      devicePolicy.rank = 0;
      devicePolicy.matchedTarget = localMac;
      policies.push(devicePolicy);
    }

    // check if there is a group policy that matches the criteria
    let tags = [];
    for (const type of Object.keys(Constants.TAG_TYPE_MAP)) {
      const uids = await device.getTags(type) || [];
      tags.push(...uids);
    }
    tags = _.uniq(tags);

    for (const tagId of tags) {
      const tag = tagManager.getTagByUid(tagId);
      const groupPolicy = await tag.loadPolicyAsync();
      if (groupPolicy && Object.keys(groupPolicy).length !== 0) {
        groupPolicy.rank = 2;
        groupPolicy.matchedTarget = "tag:" + tag.getTagUid();
        policies.push(groupPolicy);
      }
    }

    // check if there is a network policy that matches the criteria
    const nicUUID = device.getNicUUID();
    const networkProfile = NetworkProfileManager.getNetworkProfile(nicUUID);
    const networkPolicy = await networkProfile.loadPolicyAsync();
    if (networkPolicy && Object.keys(networkPolicy).length !== 0) {
      networkPolicy.rank = 4;
      networkPolicy.matchedTarget = "network:" + nicUUID;
      policies.push(networkPolicy);
    }

    const checkedVpnMap = new Map();
    let matchedVpnPolicies = [];
    let lastPolicyRank = -1;
    for (const policy of policies) {
      if (lastPolicyRank > -1 && policy.rank > lastPolicyRank) {
        break; // no need to check leftover policies with higher rank
      }
      const vpnClient = policy.vpnClient;
      if (!vpnClient || !vpnClient.profileId)
        continue;
      const matched = await this.checkVPN(allVpnClients, checkedVpnMap, vpnClient.profileId, remoteIpsToCheck, policy.routeType);

      if (matched) {
        policy.wanUUID = Block.VPN_CLIENT_WAN_PREFIX + vpnClient.profileId;
        matchedVpnPolicies.push(policy);
        lastPolicyRank = policy.rank;
      }
    }

    let bestMatchPolicy = null;
    for (const policy of matchedVpnPolicies) {
      if (!bestMatchPolicy || policy.rank < bestMatchPolicy.rank) {
        bestMatchPolicy = policy;
      } else if (policy.rank === bestMatchPolicy.rank) {
        if (policy.routeType === "soft" && bestMatchPolicy.routeType !== "soft") {
          bestMatchPolicy = policy; // prefer soft route over hard route
          break;
        }
      }
    }
    return bestMatchPolicy;
  }

  // callers keep the returned cache, a policy update can set this.ipsetCache to null at any time
  async initIpsetCache() {
    let ipsetCache = this.ipsetCache;
    if (!ipsetCache || (this.ipsetCacheUpdateTime && Date.now() / 1000 - this.ipsetCacheUpdateTime > 60)) { // ipset cache becomes invalid after 60 seconds
      ipsetCache = await ipset.readAllIpsets();
      this.ipsetCache = ipsetCache;
      this.ipsetCacheUpdateTime = Date.now() / 1000
    }
    return ipsetCache;
  }

  /**
   * 
   * @returns
   * {
   *   "wanUUID": "xxxx-xxxx"/"VC:xxxxx", // either wan UUID or VPN client profile id pretending with "VC:"
   *   "reason": "rule"/"policy", // return "rule" if it is determined by a rule, or return "policy" if it is determined by VPN client settings
   *   "pid": "123", // rule id if reason is "rule"
   *   "target": "xxxxx" // MAC address if reason is "policy" and the VPN client is applied to a device, or "tag:<group_id>" 
   * }
   */
  async checkRoute(localMac, localPort, remoteType, remoteVal = "", remotePort, protocol, direction = "outbound") {
    const ipsetCache = await this.initIpsetCache();

    if (!this.sortedRoutesCache) {
      let routes = await this.loadActivePoliciesAsync() || [];
      routes = routes.filter(rule => rule.action === "route");
      this.sortedRoutesCache = this.filterAndSortRule(routes);
    }

    let remoteIpsToCheck = [];
    switch (remoteType) {
      case "ip":
        if (remoteVal)
          remoteIpsToCheck.push(remoteVal);
        break;
      case "domain":
        if (remoteVal)
          remoteIpsToCheck = (await dnsTool.getIPsByDomain(remoteVal)) || [];
        if (remoteIpsToCheck.length === 0) // domain exact match not found, try matching domain pattern
          remoteIpsToCheck = remoteIpsToCheck.concat(await dnsTool.getIPsByDomainPattern(remoteVal));
        break;
      default:
    }

    // 1. if a VPN client is mannually disabled, all route rule and policies using it should be ignored.
    // 2. if a VPN client is enabled but disconnected at the moment, and the kill switch(strictVPN) is not enabled on it, all route rules and policies using it should be ingnored
    // 3. if routeType in a route is soft and the wan/VPN client in the rule is disconnected, the rule should be ignored.

    let activeRules = [];
    let checkedVpnMap = new Map();
    const allVpnClients = await this.loadAllVpnClientsState();

    for (const rule of this.sortedRoutesCache) {
      if (rule.wanUUID.startsWith(Block.VPN_CLIENT_WAN_PREFIX)) {
        const vpnID = rule.wanUUID.substring(Block.VPN_CLIENT_WAN_PREFIX.length);
        // using forPBR: true !
        const vpnCheckRsult = await this.checkVPN(allVpnClients, checkedVpnMap, vpnID, remoteIpsToCheck, rule.routeType, { forPBR: true });
        if (!vpnCheckRsult) {
          continue;
        }
      } else if (rule.routeType == "soft") {
        // check if the wan interface is up
        const wanUUID = rule.wanUUID;
        const networkProfile = NetworkProfileManager.getNetworkProfile(wanUUID);
        if (!networkProfile.isReady()) {
          continue;
        }
      }
      activeRules.push(rule);
    }
    let result = null;
    const bestMatchRoute = await this.getBestMatchRule(activeRules, localMac, localPort, remoteType, remoteVal, remotePort, protocol, direction, [], ipsetCache);
    if (bestMatchRoute) {
      const matchedTarget = Policy.getMathcedTarget(bestMatchRoute);
      result = {
        "wanUUID": bestMatchRoute.wanUUID,
        "reason": "rule",
        "pid": bestMatchRoute.pid,
        "target": matchedTarget
      }
    }


    const bestMatchVpnPolicy = await this.getBestMatchVpnPolicie(localMac, allVpnClients, remoteIpsToCheck);
    if (bestMatchVpnPolicy) {
      if (!result || bestMatchVpnPolicy.rank < bestMatchRoute.rank || (bestMatchVpnPolicy.routeType === "soft" && bestMatchRoute.routeType !== "soft")) {
        result = {
          "wanUUID": bestMatchVpnPolicy.wanUUID,
          "reason": "policy",
          "target": bestMatchVpnPolicy.matchedTarget
        }
      }
    }
    return result;
  }

  async checkACL(localMac, localPort, remoteType, remoteVal = "", remotePort, protocol, direction = "outbound") {
    const ipsetCache = await this.initIpsetCache();

    if (!this.sortedActiveRulesCache) {
      let activeRules = await this.loadActivePoliciesAsync() || [];
      activeRules = activeRules.filter(rule => !rule.action || ["allow", "block", "match_group", "app_block"].includes(rule.action) || rule.type === "match_group").filter(rule => (!rule.cronTime || scheduler.shouldPolicyBeRunning(rule)));
      this.sortedActiveRulesCache = this.filterAndSortRule(activeRules);
    }
    // bypass rules are applied per device in getBestMatchRule(), a bypass rule only cancels the
    // affected rule for the devices it covers
    if (!this.activeBypassRulesCache) {
      this.activeBypassRulesCache = await this.loadActiveBypassPoliciesAsync({includingDisabled: false}) || [];
    }

    return await this.getBestMatchRule(this.sortedActiveRulesCache, localMac, localPort, remoteType, remoteVal, remotePort, protocol, direction, this.activeBypassRulesCache, ipsetCache);
  }

  async batchPolicy(actions) {
    let results = {
      'create': [],
      'update': [],
      'delete': []
    };
    for (const action in actions) {
      const rawData = actions[action] || [];
      switch (action) {
        case 'create':
          for (const rawPolicy of rawData) {
            const { policy, alreadyExists } = await this.checkAndSaveAsync(new Policy(rawPolicy));
            let result = policy;
            if (alreadyExists == 'duplicated') {
              result = 'duplicated'
            }
            results.create.push(result);
          }
          break;
        case 'update':
          for (const rawPolicy of rawData) {
            const pid = rawPolicy.pid;
            const oldPolicy = await this.getPolicy(pid)
            const policyObj = new Policy(Object.assign({}, oldPolicy, rawPolicy));
            const samePolicies = await this.getSamePolicies(policyObj);
            if (_.isArray(samePolicies) && samePolicies.filter(p => p.pid != pid).length > 0) {
              results.update.push('duplicated');
            } else {
              await this.updatePolicyAsync(rawPolicy);
              const newPolicy = await this.getPolicy(pid);
              this.tryPolicyEnforcement(newPolicy, 'reenforce', oldPolicy);
              results.update.push(newPolicy);
            }
          }
          break;
        case 'delete':
          for (const policyID of rawData) {
            let policy = await this.getPolicy(policyID);
            let result;
            if (policy) {
              await this.disableAndDeletePolicy(policyID);
              policy.deleted = true;
              result = policy;
            } else {
              result = "invalid policy";
            }
            results.delete.push(result);
          }
          break;
      }
    }
    return results;
  }

  _getRuleGroupRedisKey(uuid) {
    return `rule_group:${uuid}`;
  }

  async createOrUpdateRuleGroup(uuid, obj) {
    if (!obj || !obj.name)
      throw new Error("name is not defined");

    if (!uuid) // generate random uuid
      uuid = require('uuid').v4();

    obj.uuid = uuid;
    const key = this._getRuleGroupRedisKey(uuid);
    await rclient.unlinkAsync(key);
    await rclient.hmsetAsync(key, obj);
    return obj;
  }

  async removeRuleGroup(uuid) {
    const key = this._getRuleGroupRedisKey(uuid);
    await rclient.unlinkAsync(key);
  }

  async getAllRuleGroupMetaData() {
    const keys = await rclient.keysAsync("rule_group:*");
    const objs = [];
    for (const key of keys) {
      const obj = await rclient.hgetallAsync(key);
      if (obj)
        objs.push(obj);
    }
    return objs;
  }

  checkValidDomainRE(expr) {
    return CategoryEntry.isValidDomainRE(expr);
  }

  async deletePoliciesData(policyArray) {
    if (policyArray.length) {
      await rclient.unlinkAsync(policyArray.map(p => this.getPolicyKey(p.pid)))
      await rclient.zremAsync(policyActiveKey, policyArray.map(p => p.pid))
      await rclient.zremAsync(activeBypassPolicyKey, policyArray.map(p => p.pid))
    }
  }

  async getPurposeRelatedPolicies(purposeName, deviceId) {
    let result = [];
    const rules = (await this.loadActivePoliciesAsync({ includingDisabled: 1 }))
      .filter(r => r.purpose === purposeName)

    if (deviceId) {
      result = rules.filter(rule => {
        const isScopeMatch = Array.isArray(rule.scope) && rule.scope.indexOf(deviceId) !== -1
        const isDirectMacMatch = rule.type === 'mac' && (rule.target === deviceId);
        const isGuidMatch = (rule.guids && rule.guids.length && rule.guids[0] === deviceId);
        return isScopeMatch || isDirectMacMatch || isGuidMatch
      })
    } else {
      result = rules.slice()
    }
    // old first
    return result.sort((a, b) => a.timestamp - b.timestamp)
  }

}


module.exports = PolicyManager2;
