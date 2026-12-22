/*    Copyright 2023-2026 Firewalla Inc.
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
const rclient = require('../util/redis_manager.js').getRedisClient()
const sclient = require('../util/redis_manager.js').getSubscriptionClient()
const fc = require('../net2/config.js')
const platform = require('../platform/PlatformLoader.js').getPlatform()
const MonitorablePolicyPlugin = require('./MonitorablePolicyPlugin.js')
const NetworkProfile = require('../net2/NetworkProfile.js')
const { Rule } = require('../net2/Iptables.js');
const Constant = require('../net2/Constants.js')
const extensionManager = require('./ExtensionManager.js')
const sem = require('./SensorEventManager.js').getInstance()
const { isLocalDomainSuffixValid } = require('../util/util.js')
const { UpdateJob } = require('../util/scheduler.js')

const execAsync = require('child-process-promise').exec
const fs = require('fs')
const net = require('net')
const _ = require('lodash')
const fsp = fs.promises

const ipset = require('../net2/Ipset.js');
const iptc = require('../control/IptablesControl.js');

const IdentityManager = require('../net2/IdentityManager.js');
const HostTool = require('../net2/HostTool.js');
const hostTool = new HostTool();

const PREROUTING_CHAIN = 'FW_PREROUTING'
const NTP_CHAIN = 'FW_PREROUTING_NTP'
const NTP_CHAIN_DNAT = 'FW_PREROUTING_NTP_DNAT'

const NTP_SVC_CHRONY = 'chrony'
const NTP_SVC_NTP = 'ntp'

// shared with scripts/chrony_nts.sh, which renders the chrony.conf every platform runs on
const CHRONY_DIR = '/home/pi/.firewalla/run/chrony'
const CHRONY_CONF = `${CHRONY_DIR}/chrony.conf`
const CHRONY_SERVERS = `${CHRONY_DIR}/servers.json`
const CHRONY_LOCK = `${CHRONY_DIR}/lock`
const CHRONY_HOLD = `${CHRONY_DIR}/hold`
const CHRONY_PENDING = `${CHRONY_DIR}/pending`
const CHRONY_NTS_SH = '/home/pi/firewalla/scripts/chrony_nts.sh'
const SYSTEM_CHRONYD = '/usr/sbin/chronyd'
// flock's exit code when chrony_nts.sh holds the lock
const LOCK_BUSY = 75
const UNSYNCED_LOG_DELAY = 10 * 60 * 1000
// seconds between job() asking chrony_nts.sh whether a hold has expired, so it costs one process per hour at most
const HOLD_CHECK_INTERVAL = 60 * 60
// chrony_nts.sh hold-expired: 0 expired, this when it has not (or there is no hold), anything else is a failed run
const HOLD_NOT_EXPIRED = 3
const MAX_CUSTOM_SERVERS = 4


class NTPRedirectPlugin extends MonitorablePolicyPlugin {
  constructor(config) {
    super(config)

    this.refreshInterval = (this.config.refreshInterval || 60) * 1000;
    this.ntpOffSet = new Set();
    this.lastNtpOffSetUpdateTime = 0;
    this.ntpOffSetUpdateInterval = 1000 * 60 * 60 * 4; // 4 hours

    // only request is DNATed
    this.ruleFeature = new Rule('nat').chn(PREROUTING_CHAIN).pro('udp').dport(123)
      .set('monitored_net_set', 'src,src').set('acl_off_set', 'src,src', true).jmp(NTP_CHAIN)
    this.ruleFeature6 = this.ruleFeature.clone().fam(6)

    this.ruleNtpOff = new Rule('nat').chn(NTP_CHAIN_DNAT).set(ipset.CONSTANTS.IPSET_NTP_OFF, 'src,src').jmp('RETURN')
    this.ruleNtpOff6 = this.ruleNtpOff.clone().fam(6)

    // TODO: local NTP traffic is not distinguished here
    this.ruleLog = new Rule('nat').chn(NTP_CHAIN_DNAT).mdl('conntrack', '--ctstate NEW --ctdir ORIGINAL')
      .log(Constant.IPTABLES_LOG_PREFIX_AUDIT + 'A=RD D=O ')
    this.ruleLog6 = this.ruleLog.clone().fam(6)

    // -j DNAT --to-destination ::1 won't work on v6 as there's no equivalent for net.ipv4.conf.all.route_localnet
    // https://serverfault.com/questions/975558/nftables-ip6-route-to-localhost-ipv6-nat-to-loopback/975890#975890
    //
    // REDIRECT
    // This target is only valid in the nat table, in the PREROUTING and OUTPUT chains, and user-defined
    // chains which are only called from those chains. It redirects the packet to the machine itself by
    // changing the destination IP to the primary address of the incoming interface (locally-generated
    // packets are mapped to the 127.0.0.1 address).
    this.ruleDNAT = new Rule('nat').chn(NTP_CHAIN_DNAT).jmp('REDIRECT')
    this.ruleDNAT6 = this.ruleDNAT.clone().fam(6)

    this.localServerStatus = true
    this.runDone = false
    this.applyJob = new UpdateJob(this.applyServerList.bind(this))
    this.holdCheckedAt = null
    this.chronySince = 0
    this.unsyncedChecked = false
    // the selected source authdata was last read for, null to read it again
    this.checkedSource = null
  }

  async run() {
    // the lock lives here, job() needs it on every platform
    await fsp.mkdir(CHRONY_DIR, { recursive: true }).catch((err) => log.error('Failed to create', CHRONY_DIR, err.message));

    // create chains no matter feature is enabled or not
    // simple and minimal change as there's no feature guard on other iptables operations
    for (const chain of [NTP_CHAIN, NTP_CHAIN_DNAT])
      for (const fam of [4, 6])
        await iptc.addRule(new Rule('nat').chn(chain).fam(fam).opr('-N'));

    await super.run();
    const service = platform.getNtpServiceName();
    log.info('NTP service:', service);
    await this.prepareConfig(service);
    await this.restartService(service);

    await this.applyJob.exec();
    sclient.on('message', (channel) => {
      if (channel === 'config:updated')
        this.applyJob.exec();
    });
    sclient.subscribe('config:updated');
    sem.on('NTP_SERVERS_REFRESH', () => this.applyJob.exec());
    this.runDone = true
  }

  async apiRun() {
    extensionManager.onSet('ntpServers', async (msg, data) => {
      const stored = await NTPRedirectPlugin.getSettings()
      try { await extensionManager._precedeRecord(msg.id, { origin: stored }) } catch (err) { }
      const settings = NTPRedirectPlugin.mergeSettings(stored, data, fc.getConfig())
      await rclient.setAsync(Constant.REDIS_KEY_NTP_SERVERS, JSON.stringify(settings))
      sem.sendEventToFireMain({ type: 'NTP_SERVERS_REFRESH' })
    })
  }

  static async getSettings() {
    const raw = await rclient.getAsync(Constant.REDIS_KEY_NTP_SERVERS)
    let stored = null
    // an unreadable value must not fail app init, which carries these
    try { stored = JSON.parse(raw) } catch (err) { log.error('Invalid NTP server settings', err.message) }
    return {
      nts: Object.assign({ mode: 'default', servers: [] }, stored && stored.nts),
      ntp: Object.assign({ mode: 'default', servers: [] }, stored && stored.ntp)
    }
  }

  static defaultServers(config) {
    return { nts: _.get(config, 'nts.servers') || [], ntp: _.get(config, 'ntp.servers') || [] }
  }

  // in the shape of servers.json, which chrony_nts.sh reads: servers is NTS, plain is NTP
  static effectiveServers(settings, config) {
    const defaults = NTPRedirectPlugin.defaultServers(config)
    const pick = type => settings[type].mode === 'custom' ? settings[type].servers : defaults[type]
    return { servers: pick('nts'), plain: pick('ntp') }
  }

  static async getNtpConfig() {
    const settings = await NTPRedirectPlugin.getSettings()
    const defaults = NTPRedirectPlugin.defaultServers(fc.getConfig())
    for (const type of ['nts', 'ntp'])
      settings[type].defaultServers = defaults[type]
    return settings
  }

  // chrony_nts.sh drops what does not match this pattern; an all-digit last label is an IP, well formed or not
  static isServerName(name) {
    return _.isString(name) && /^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/i.test(name) &&
      isLocalDomainSuffixValid(name) && !/(^|\.)\d+$/.test(name)
  }

  // a partial change on top of the stored settings; throws 400, so nothing invalid is ever stored
  static mergeSettings(stored, change, config) {
    const reject = (msg) => { throw { code: 400, msg } }
    if (!_.isPlainObject(change)) reject('value should be an object')
    const settings = { nts: Object.assign({}, stored.nts), ntp: Object.assign({}, stored.ntp) }
    for (const [type, list] of Object.entries(change)) {
      if (type !== 'nts' && type !== 'ntp') reject(`unknown field ${type}`)
      if (!_.isPlainObject(list)) reject(`${type} should be an object`)
      for (const [key, value] of Object.entries(list)) {
        // the app may send back what init gave it
        if (key === 'defaultServers') continue
        if (key === 'mode') {
          if (value !== 'default' && value !== 'custom') reject(`${type}.mode should be default or custom`)
        } else if (key === 'servers') {
          if (!Array.isArray(value) || value.length > MAX_CUSTOM_SERVERS)
            reject(`${type}.servers should be an array of at most ${MAX_CUSTOM_SERVERS} servers`)
          const valid = s => NTPRedirectPlugin.isServerName(s) || type === 'ntp' && _.isString(s) && net.isIPv4(s)
          if (!value.every(valid))
            reject(`${type}.servers should only hold host names${type === 'ntp' ? ' or IPv4 addresses' : ''}`)
        } else
          reject(`unknown field ${type}.${key}`)
        settings[type][key] = value
      }
    }
    const effective = NTPRedirectPlugin.effectiveServers(settings, config)
    if (!effective.servers.length && !effective.plain.length) reject('at least one NTS or NTP server is required')
    return settings
  }

  // chrony_nts.sh cannot read the aggregated config, so hand it the list and let it re-render through pending
  async writeServerList() {
    const settings = await NTPRedirectPlugin.getSettings();
    const content = JSON.stringify(NTPRedirectPlugin.effectiveServers(settings, fc.getConfig()));
    if (content === this.serverListWritten) return
    const current = await fsp.readFile(CHRONY_SERVERS, 'utf8').catch(() => null);
    if (current !== content) {
      await fsp.writeFile(`${CHRONY_SERVERS}.tmp`, content);
      await fsp.rename(`${CHRONY_SERVERS}.tmp`, CHRONY_SERVERS);
      await fsp.writeFile(CHRONY_PENDING, '');
      // nothing has synced from the new lists yet, updateTimeSource fills these in once a source is selected
      await this.saveTimeSource('ntp', '')
      log.info('NTP server list updated', content);
    }
    this.serverListWritten = content
  }

  // a full disk or a bad permission must not stop run() before the subscription and runDone; the next list
  // change retries, as the failed content is not remembered in serverListWritten
  async writeServerListSafe() {
    await this.writeServerList().catch((err) => log.error('Failed to write NTP server list', err.message));
  }

  // the one path that writes the list and runs ensure; UpdateJob runs one at a time, so a list is never written
  // between ensure reading it and ensure dropping pending
  async applyServerList() {
    await this.writeServerListSafe()
    await this.ensureIfPending()
    // not while ensure is yet to run or to succeed: the daemon may still be on an older list
    if (this.runDone && !fs.existsSync(CHRONY_PENDING))
      await this.updateTimeSource(platform.getNtpServiceName()).catch(err => log.warn('Failed to update time source', err.message))
  }

  // ensure drops pending while a hold exists, so nothing else would look at the hold again before the next boot or
  // list change; the expiry rule lives in chrony_nts.sh only, and ensure itself clears the expired hold
  async expireHold() {
    if (!this.runDone || !fs.existsSync(CHRONY_HOLD)) return
    // process.uptime() and not Date.now(): a clock set back must not stall the check
    if (this.holdCheckedAt !== null && process.uptime() - this.holdCheckedAt < HOLD_CHECK_INTERVAL) return
    this.holdCheckedAt = process.uptime()
    try {
      await execAsync(`sudo ${CHRONY_NTS_SH} hold-expired`, { timeout: 10000 });
    } catch (err) {
      if (err.code !== HOLD_NOT_EXPIRED) log.warn('chrony_nts.sh hold-expired failed', err.message);
      return
    }
    log.info('chrony hold expired, migration pending');
    await fsp.writeFile(CHRONY_PENDING, '').catch((err) => log.error('Failed to set', CHRONY_PENDING, err.message));
  }

  // asset installs and server list changes set pending; ensure is serialised with the daemon restarts here by the lock
  async ensureIfPending() {
    if (!this.runDone || !fs.existsSync(CHRONY_PENDING)) return
    try {
      log.info('Running chrony_nts.sh ensure');
      await execAsync(`sudo ${CHRONY_NTS_SH} ensure`, { timeout: 120000 });
    } catch (err) {
      log.warn('chrony_nts.sh ensure failed', err.message);
    }
    this.checkedSource = null
  }

  // not synced is no reason to leave chrony, local stratum 10 keeps LAN clients served; only leave a trace once
  async logIfUnsynced(service) {
    if (service !== NTP_SVC_CHRONY) {
      this.chronySince = 0
      return
    }
    if (!this.chronySince) this.chronySince = Date.now()
    if (this.unsyncedChecked || Date.now() - this.chronySince < UNSYNCED_LOG_DELAY) return
    this.unsyncedChecked = true
    const out = await execAsync('chronyc -c tracking').then(r => r.stdout).catch(() => '');
    if (!NTPRedirectPlugin.upstreamSynced(out))
      log.info('chrony not synchronised to any upstream 10 minutes after it took over');
  }

  // the app shows whether the box takes its time over NTS and which server it last synced from; no selected
  // source (not synced yet, or the network is down) keeps both
  async updateTimeSource(service) {
    // chronyc failing (daemon down) means chrony is not what keeps the time, so plain ntp
    const sources = service !== NTP_SVC_CHRONY ? null :
      await execAsync('chronyc -c sources', { timeout: 10000 }).then(r => r.stdout, () => null)
    if (sources === null) return this.saveTimeSource('ntp', '')
    const selected = NTPRedirectPlugin.selectedSource(sources)
    if (!selected || selected === this.checkedSource) return
    // authdata needs root on the system chrony, which runs as _chrony; a failure here must not pass as "ntp"
    const auth = await execAsync('sudo -n chronyc -c authdata', { timeout: 10000 }).then(r => r.stdout, (err) => {
      log.warn('chronyc authdata failed', err.message)
      return null
    })
    if (auth === null) return
    // the configured name, or the address of a DHCP-learned source; a failure keeps the last one and asks again
    const name = await execAsync(`chronyc -c sourcename ${selected}`, { timeout: 10000 }).then(r => r.stdout.trim(), () => null)
    await this.saveTimeSource(NTPRedirectPlugin.sourceIsNts(auth, selected) ? 'nts' : 'ntp', name)
    if (name !== null) this.checkedSource = selected
  }

  // name null leaves the stored one
  async saveTimeSource(timeSource, name) {
    this.checkedSource = null
    await rclient.setAsync(Constant.REDIS_KEY_NTP_TIME_SOURCE, timeSource)
    if (name !== null) await rclient.setAsync(Constant.REDIS_KEY_NTP_LAST_SYNCED_FROM, name)
  }

  // csv of chronyc sources: mode,state,address,...; state * is the source chrony is synchronised to
  static selectedSource(sourcesCsv) {
    for (const line of String(sourcesCsv || '').split('\n')) {
      const f = line.split(',')
      if (f[1] === '*') return f[2]
    }
    return null
  }

  // csv of chronyc authdata: address,mode,...; an unreachable NTS source also reads NTS, so ask for the selected one only
  static sourceIsNts(authdataCsv, address) {
    for (const line of String(authdataCsv || '').split('\n')) {
      const f = line.split(',')
      if (f[0] === address) return f[1] === 'NTS'
    }
    return false
  }

  // same test as ntp_upstream_synced() in scripts/sync_clock.sh: csv field 3 is the stratum, field 14 the
  // leap status; local stratum 10 also reports "Normal", so only stratum 1-9 means a real upstream
  static upstreamSynced(trackingCsv) {
    const fields = String(trackingCsv || '').trim().split(',')
    const stratum = Number(fields[2])
    return fields[13] === 'Normal' && stratum >= 1 && stratum < 10
  }

  // keep NTP daemon working in orphan/local mode even if external peers are not available, in most cases the time on the box should be accurate
  // this is to avoid suspending NTP intercept, which may cause NTP flows being blocked if there is another internet block rule
  async prepareConfig(service) {
    // chrony_nts.sh writes our chrony.conf with these lines; the system one is still used while ours is missing or on hold
    if (fs.existsSync(SYSTEM_CHRONYD)) {
      await execAsync(String.raw`sudo bash -c 'grep -q "^local stratum" /etc/chrony/chrony.conf || echo "local stratum 10" >> /etc/chrony/chrony.conf'`).catch(() => { });
      // bare "allow" permits all IPs; WAN exposure is mitigated by FW_WAN_IN_DROP blocking new inbound connections not matching DNAT
      await execAsync(String.raw`sudo bash -c 'grep -qE "^allow\s*$" /etc/chrony/chrony.conf || echo "allow" >> /etc/chrony/chrony.conf'`).catch(() => { });
    }
    // ntpd stays installed as the fallback of chrony_nts.sh, keep it ready even while chrony runs
    if (fs.existsSync('/etc/ntp.conf')) {
      // /etc/ntp.conf adjustments:
      // - tos orphan 10: keep ntpd working in orphan mode even if external peers are not available, in most cases
      //   the time on the box should be accurate. this is to avoid suspending NTP intercept, which may cause NTP
      //   flows being blocked if there is another internet block rule
      // - server 127.127.1.0 / fudge 127.127.1.0 stratum 10: enable local clock as fallback reference so ntpd
      //   stays synchronized in orphan mode
      // - strip `limited` from restrict lines so the local server answers redirected NTP queries without rate
      //   limiting
      await execAsync(String.raw`sudo bash -c '
        grep -q "^tos orphan" /etc/ntp.conf || echo "tos orphan 10" >> /etc/ntp.conf
        grep -q "^server 127.127.1.0" /etc/ntp.conf || echo "server 127.127.1.0" >> /etc/ntp.conf
        grep -q "^fudge 127.127.1.0" /etc/ntp.conf || echo "fudge 127.127.1.0 stratum 10" >> /etc/ntp.conf
        sed -i -E "s/(^restrict .*)limited(.*$)/\1\2/" /etc/ntp.conf
      '`).catch(()=>{});
    }
    if (service !== NTP_SVC_CHRONY && service !== NTP_SVC_NTP)
      log.warn(`NTP service: ${service}`);
  }

  // a chrony running on our conf is started and restarted only by chrony_nts.sh
  async restartService(service) {
    if (service === NTP_SVC_CHRONY && fs.existsSync(CHRONY_CONF) && !fs.existsSync(CHRONY_HOLD)) return
    if (service === NTP_SVC_CHRONY || service === NTP_SVC_NTP)
      await execAsync(`sudo flock ${CHRONY_LOCK} systemctl restart ${service}`).catch(() => { });
  }

  async updateNtpOff(devId, op='add', updateRedis=false, useTemp=false) {
    if (!devId) return;

    if (updateRedis === true) {
      if (op === 'add') {
        const now = Math.floor(Date.now() / 1000);
        await rclient.zaddAsync(Constant.REDIS_KEY_NTP_OFF_SET, now, devId).catch((err) => {
          log.error(`Failed to store ${devId} to NTP off set`, err);
        });
      } else if (op === 'del') {
        await rclient.zremAsync(Constant.REDIS_KEY_NTP_OFF_SET, devId).catch((err) => {
          log.error(`Failed to remove ${devId} from NTP off set`, err);
        });
      }
    }

    const ipsetName = useTemp ? `${ipset.CONSTANTS.IPSET_NTP_OFF}_TEMP` : ipset.CONSTANTS.IPSET_NTP_OFF;
    let devIpsets = new Set();
    if (hostTool.isMacAddress(devId)) {
      const Host = require('../net2/Host.js');
      Host.ensureCreateEnforcementEnv(devId);

      const ipSet4 = Host.getIpSetName(devId, 4);
      const ipSet6 = Host.getIpSetName(devId, 6);
      const macSet = Host.getMacSetName(devId);
      devIpsets.add(ipSet4);
      devIpsets.add(ipSet6);
      devIpsets.add(macSet);
    } else if (IdentityManager.isGUID(devId)) {
      const c = IdentityManager.getIdentityClassByGUID(devId);
      if (c) {
        const { ns, uid } = IdentityManager.getNSAndUID(devId);
        await c.ensureCreateEnforcementEnv(uid);
        const ipSet4 = c.getEnforcementIPsetName(uid, 4);
        const ipSet6 = c.getEnforcementIPsetName(uid, 6);
        devIpsets.add(ipSet4);
        devIpsets.add(ipSet6);
      }
    }
    if (devIpsets.size === 0) {
      log.error(`Cannot find remote sets for devId ${devId}`);
      return;
    }
    if (op === 'add') {
      if (this.ntpOffSet.has(devId))
        return;
      this.ntpOffSet.add(devId);
      for (const ipSet of devIpsets) {
        await ipset.add(ipsetName, ipSet);
      }
    } else if (op === 'del') {
      if (!this.ntpOffSet.has(devId))
        return;
      this.ntpOffSet.delete(devId);
      for (const ipSet of devIpsets) {
        await ipset.del(ipsetName, ipSet);
      }
    }
  }

  async swapIpset() {
    const ipsetName = ipset.CONSTANTS.IPSET_NTP_OFF;
    const tmpIPSetName = `${ipsetName}_TEMP`;

    await ipset.swap(ipsetName, tmpIPSetName);
    await ipset.flush(tmpIPSetName);
  }

  async syncNtpOffSet() {
    const now = Date.now();
    if (now - this.lastNtpOffSetUpdateTime < this.ntpOffSetUpdateInterval)
      return;

    let ntpOffSetEntries;
    try {
      ntpOffSetEntries = await rclient.zrangeAsync(Constant.REDIS_KEY_NTP_OFF_SET, 0, -1);
    } catch (err) {
      log.error(`Failed to load NTP off set from redis, skip this sync and keep existing state`, err);
      return;
    }

    this.ntpOffSet.clear();
    for (const devId of ntpOffSetEntries) {
      await this.updateNtpOff(devId, 'add', false, true);
    }

    await this.swapIpset();
    this.lastNtpOffSetUpdateTime = now;
  }

  async cleanupNtpOffSet() {
    const ipsetName = ipset.CONSTANTS.IPSET_NTP_OFF;
    await ipset.flush(ipsetName);
    this.ntpOffSet.clear();
  }

  async job(retry = 5) {
    super.job()

    await this.expireHold();
    await this.applyJob.exec();
    const service = platform.getNtpServiceName();
    await this.logIfUnsynced(service);

    if (!fc.isFeatureOn(this.config.featureName)) return

    while (retry--)
      try {
        // a shared lock, so the check never sees the daemon switch half way
        await execAsync(`flock -n -s -E ${LOCK_BUSY} ${CHRONY_LOCK} ` + (service === NTP_SVC_CHRONY ? "chronyd -Q 'server 127.0.0.1 iburst'" : 'ntpdate -q 127.0.0.1'))
        if (!this.localServerStatus)
          log.info('NTP is back online on localhost')
        await iptc.addRule(this.ruleFeature.opr('-A'));
        await iptc.addRule(this.ruleFeature6.opr('-A'));
        await rclient.setAsync(Constant.REDIS_KEY_NTP_SERVER_STATUS, 1)
        this.localServerStatus = true
        await this.syncNtpOffSet();
        return
      } catch(err) {
        if (err.code === LOCK_BUSY) {
          log.verbose('chrony_nts.sh is switching the NTP daemon, skip the check');
          return
        }
        (this.localServerStatus ? log.warn : log.verbose)('NTP not available on localhost, retries left', retry)
        log.debug(err.message)
      }

    if (this.localServerStatus)
      log.error('Local NTP down, removing redirection')
    await iptc.addRule(this.ruleFeature.opr('-D'));
    await iptc.addRule(this.ruleFeature6.opr('-D'));
    await rclient.setAsync(Constant.REDIS_KEY_NTP_SERVER_STATUS, 0)
    this.localServerStatus = false
  }

  async applyMonitorable(m, setting) {
    if (!(m instanceof NetworkProfile)) {
      if (setting !== 0)
        log.warn(`Policy on ${m.constructor.getClassName()}:${m.getGUID()} not supported`)
      return
    }

    await NetworkProfile.ensureCreateEnforcementEnv(m.getUniqueId())

    const ruleBase = new Rule('nat').chn(NTP_CHAIN)
      .set(NetworkProfile.getNetListIpsetName(m.getUniqueId()), 'src,src')
    const ruleEnable = ruleBase.clone().jmp(NTP_CHAIN_DNAT)
    const ruleDisable = ruleBase.clone().jmp('RETURN')

    const ruleBase6 = new Rule('nat').chn(NTP_CHAIN).fam(6)
      .set(NetworkProfile.getNetListIpsetName(m.getUniqueId()), 'src,src')
    const ruleEnable6 = ruleBase6.clone().jmp(NTP_CHAIN_DNAT)
    const ruleDisable6 = ruleBase6.clone().jmp('RETURN')

    if (setting == 1) { // positive
      await iptc.addRule(ruleEnable.opr('-I'));
      await iptc.addRule(ruleEnable6.opr('-I'));
      await iptc.addRule(ruleDisable.opr('-D'));
      await iptc.addRule(ruleDisable6.opr('-D'));
    } else if (setting == -1) { // negative
      await iptc.addRule(ruleEnable.opr('-D'));
      await iptc.addRule(ruleEnable6.opr('-D'));
      await iptc.addRule(ruleDisable.opr('-I'));
      await iptc.addRule(ruleDisable6.opr('-I'));
    } else if (setting == 0) { // neutral/reset
      await iptc.addRule(ruleEnable.opr('-D'));
      await iptc.addRule(ruleEnable6.opr('-D'));
      await iptc.addRule(ruleDisable.opr('-D'));
      await iptc.addRule(ruleDisable6.opr('-D'));
    }
  }

  async systemStart() {
    const rule = new Rule('nat').chn(NTP_CHAIN).jmp(NTP_CHAIN_DNAT)
    await iptc.addRule(rule);
    await iptc.addRule(rule.fam(6));
  }

  async systemStop() {
    const rule = new Rule('nat').chn(NTP_CHAIN).jmp(NTP_CHAIN_DNAT)
    await iptc.addRule(rule.opr('-D'));
    await iptc.addRule(rule.fam(6).opr('-D'));
  }

  // consider using iptables-restore/scripts if complexity goes up
  async globalOn() {
    await iptc.addRule(this.ruleFeature.opr('-A'));
    await iptc.addRule(this.ruleFeature6.opr('-A'));
    await iptc.addRule(this.ruleNtpOff.opr('-A'));
    await iptc.addRule(this.ruleNtpOff6.opr('-A'));
    await iptc.addRule(this.ruleLog.opr('-A'));
    await iptc.addRule(this.ruleLog6.opr('-A'));
    await iptc.addRule(this.ruleDNAT.opr('-A'));
    await iptc.addRule(this.ruleDNAT6.opr('-A'));

    // create temp ipset
    await ipset.create(`${ipset.CONSTANTS.IPSET_NTP_OFF}_TEMP`, 'list:set');
    await this.syncNtpOffSet();

    await super.globalOn()
    // start a quick check right away
    await this.job(1)
  }

  async globalOff() {
    await iptc.addRule(this.ruleFeature.opr('-D'));
    await iptc.addRule(this.ruleFeature6.opr('-D'));
    // no need to touch FW_PREROUTING_NTP_DNAT chain here

    if (this.adminSystemSwitch) {
      await ipset.destroy(`${ipset.CONSTANTS.IPSET_NTP_OFF}_TEMP`);
    }
    await super.globalOff()
  }
}

module.exports = NTPRedirectPlugin;
