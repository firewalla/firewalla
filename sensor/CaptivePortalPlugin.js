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
'use strict';

// Captive portal of a network, set by its policy captivePortal {state, sessionHours}. Until a device
// on it (wired or Wi-Fi) logs in, its HTTP goes to the page server, DNS to the box, the rest is
// dropped; logged-in devices, fwapc's APs and switches, and the network's gateway pass.
//
// Logins are kept in redis KEY ("<MAC>|<network uuid>") by FireApi commands: captivePortal:login from
// the page server (sessionHours, 24 when unset), and the app's captivePortal:authorize (hours 0 never
// expires). A timed Wi-Fi login is also kept in fwapc when its SSID profile has captivePortal.
//
// The page server (SERVER_DIR/server.js if it uses API_URL, else extension/captiveportal) runs while
// any network has the portal. It decides how a guest gets in and sends captivePortal:login {mac, ip}
// to <API_URL>/v1/encipher/simple.

const log = require('../net2/logger.js')(__filename);
const fs = require('fs');
const http = require('http');
const path = require('path');
const { spawn, spawnSync } = require('child_process');
const { execFile } = require('child-process-promise');
const Sensor = require('./Sensor.js').Sensor;
const extensionManager = require('./ExtensionManager.js');
const rclient = require('../util/redis_manager.js').getRedisClient();
const { Rule } = require('../net2/Iptables.js');
const iptc = require('../control/IptablesControl.js');
const fwapc = require('../net2/fwapc.js');
const Ipset = require('../net2/Ipset.js');
const ipsetControl = require('../control/IpsetControl.js');
const sysManager = require('../net2/SysManager.js');
const platform = require('../platform/PlatformLoader.js').getPlatform();
const HostTool = require('../net2/HostTool.js');
const hostTool = new HostTool();
const era = require('../event/EventRequestApi.js');
const sem = require('./SensorEventManager.js').getInstance();
const Message = require('../net2/Message.js');

const SERVER_DIR = '/home/pi/.firewalla/run/captive-portal';
const BUILTIN_SERVER = path.join(__dirname, '../extension/captiveportal/server.js');
const USER_DIR = '/home/pi/.firewalla/config/captive-portal';
const LOG_FILE = '/home/pi/.forever/captive-portal.log';
// FireApi's local API, where the page server sends a login
const API_URL = 'http://127.0.0.1:8834';
const KEY = 'captive_portal:authorized';
const CHANGED = 'captive_portal:changed';
const POLICY = 'captivePortal';
// a network's policy change, {type: uuid, id: policy name, msg} (NetworkProfile.getPolicyChangeCh)
const POLICY_CHANGED = require('../net2/NetworkProfile.js').getPolicyChangeCh();
// the live and staging sets, alike so they can be swapped
const SET_OPTIONS = { timeout: 0 };
const NAT_CHAIN = 'FW_PREROUTING_CAPTIVE';
const FWD_CHAIN = 'FW_FORWARD_CAPTIVE';
const PORT = 8890;
const CHECK_SECS = 10;
const RESTART_SECS = 10;
// a server that misses this many checks in a row is restarted
const HEALTH_FAILS = 3;
const DEFAULT_HOURS = 24;
// as fwapc's
const MAX_HOURS = 24 * 30;
// fwapc lists a new station up to ~15s after it connects
const FWAPC_TRIES = 20;
// a guest's login, pushed only when the app turns notify.captive_portal_login on
const EVENT_LOGIN = 'captive_portal_login';

class CaptivePortalPlugin extends Sensor {
  async run() {
    // APs, and so fwapc, only on these platforms
    if (!platform.isFireRouterManaged())
      return;
    this.server = null;
    // interface -> port, with rules in place
    this.portals = {};
    this.healthFails = 0;
    this.port = PORT;
    // fwapc's APs and switches, kept while fwapc doesn't answer
    this.devices = [];
    // interface -> its gateway's MAC
    this.gateways = {};
    for (const fam of [4, 6]) {
      for (const table of ['nat', 'filter']) {
        const chain = table == 'nat' ? NAT_CHAIN : FWD_CHAIN;
        await iptc.addRule(new Rule(table).fam(fam).chn(chain).opr('-N'));
        // rules of an earlier run may match sets no longer kept
        await iptc.addRule(new Rule(table).fam(fam).chn(chain).opr('-F'));
      }
    }
    extensionManager.registerExtension(POLICY, this, { applyPolicy: this.applyPolicy });
    const sclient = require('../util/redis_manager.js').getSubscriptionClient();
    sclient.subscribe(CHANGED);
    sclient.subscribe('captive_auth_event');
    // a network with monitoring off has no applyPolicy call
    sclient.subscribe(POLICY_CHANGED);
    sclient.on('message', (channel, message) => {
      if (channel === CHANGED) this.sync();
      if (channel === POLICY_CHANGED && policyName(message) === POLICY) this.sync();
      if (channel === 'captive_auth_event') this.onFwapcEvent(message);
    });
    // a network that lost its address and got it back has no policy change
    sem.on(Message.MSG_SYS_NETWORK_INFO_RELOADED, () => this.sync());
    this.sync();
  }

  async apiRun() {
    if (!platform.isFireRouterManaged())
      return;
    // the page server's report of a guest it let in, {mac, ip}, through the local API
    extensionManager.onCmd('captivePortal:login', async (msg, data) => login(data || {}));
    // {mac, network, hours}; hours 0 never expires
    extensionManager.onCmd('captivePortal:authorize', async (msg, data) => {
      data = data || {};
      const intf = typeof data.network === 'string' && sysManager.getInterfaceViaUUID(data.network);
      return authorize(data.mac, intf, data.hours);
    });
    // {mac, network}; without network, every network
    extensionManager.onCmd('captivePortal:deauthorize', async (msg, data) => deauthorize(data || {}));
    extensionManager.onGet('captivePortal:authorized', async () => {
      const now = Date.now() / 1000;
      return (await loadRecords()).filter(x => !x.expiresAt || x.expiresAt > now);
    });
  }

  async applyPolicy(host, ip, policy) {
    this.sync();
  }

  async onConfigChange() {
    this.sync();
  }

  // a login ended in fwapc ends the timed logins of the MAC on the networks of that SSID profile
  async onFwapcEvent(message) {
    try {
      const msg = JSON.parse(message);
      if (!msg || msg.removed !== true || !hostTool.isMacAddress(msg.mac)) return;
      const config = await fwapc.apiCall('GET', '/config/active');
      if (config.code !== 200 || !config.body) return;
      const intfs = profileIntfs(config.body, msg.ssid);
      const uuids = sysManager.getLogicInterfaces().filter(i => intfs.includes(i.name)).map(i => i.uuid);
      const mac = msg.mac.toUpperCase();
      const fields = (await loadRecords())
        .filter(x => x.mac === mac && x.expiresAt && uuids.includes(x.network))
        .map(x => field(x.mac, x.network));
      if (!fields.length) return;
      await rclient.hdelAsync(KEY, ...fields);
      log.info(`Captive portal login ended in fwapc: ${fields.join(', ')}`);
      this.sync();
    } catch (err) {
      log.warn('Captive portal fwapc event failed', err.message);
    }
  }

  // a bad value keeps the port in use, so guests never lose a working portal
  serverPort() {
    const value = this.config.port;
    if (value === undefined || value === null) return PORT;
    const port = typeof value === 'number' || /^\d+$/.test(value) ? Number(value) : NaN;
    if (Number.isInteger(port) && port > 0 && port < 65536) return port;
    if (value !== this.badPort) log.warn(`Captive portal port ${value} is invalid, keeping ${this.port}`);
    this.badPort = value;
    return this.port;
  }

  sync() {
    // one at a time, a later call runs again after it
    if (this.syncing) {
      this.again = true;
      return;
    }
    this.syncing = true;
    this.check()
      .catch(err => log.warn('Captive portal sync failed', err.message))
      .then(() => {
        this.syncing = false;
        if (this.again) {
          this.again = false;
          this.sync();
        }
      });
  }

  async check() {
    const port = this.port = this.serverPort();
    // interface -> network uuid
    const nets = {};
    for (const intf of sysManager.getLogicInterfaces())
      if (intf.name && intf.uuid && await networkPolicy(intf.uuid)) nets[intf.name] = intf.uuid;

    for (const intf of Object.keys(this.portals))
      if (!nets[intf] || port !== this.portals[intf]) await this.stopPortal(intf);

    // the page is up before guests are sent to it
    const wanted = Object.keys(nets).length > 0;
    // with no network on the portal there is no timer; a policy change or a login syncs at once
    if (wanted && !this.timer) this.timer = setInterval(() => this.sync(), CHECK_SECS * 1000);
    if (!wanted && this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
    const installed = path.join(SERVER_DIR, 'server.js');
    const script = wanted ? (this.usableServer(installed) ? installed : BUILTIN_SERVER) : null;
    const key = script && `${script}:${port}`;
    if (this.server && this.server.key !== key) this.stopServer();
    if (key && !this.server) this.startServer(script, port, key);

    const now = Date.now() / 1000;
    const records = await loadRecords();
    const ended = records.filter(x => x.expiresAt && x.expiresAt <= now);
    if (ended.length) {
      const fields = ended.map(x => field(x.mac, x.network));
      await rclient.hdelAsync(KEY, ...fields);
      log.info(`Captive portal logins ended: ${fields.join(', ')}`);
    }
    if (wanted) ended.push(...await this.endedInFwapc(records.filter(x => x.fwapc && !ended.includes(x)), now));
    if (wanted) await this.updateDevices();
    // read again: FireApi adds a login to the set at once, and the swap must not drop one made
    // during the fwapc calls above
    const gone = new Set(ended.map(x => `${field(x.mac, x.network)}|${x.createdAt}`));
    const live = (await loadRecords()).filter(x => !(x.expiresAt && x.expiresAt <= now)
      && !gone.has(`${field(x.mac, x.network)}|${x.createdAt}`));
    for (const intf of Object.keys(nets)) {
      const macs = new Set(this.devices);
      // in bridge mode the network's router is on it too: its DHCP offers and the replies to
      // logged-in devices carry its MAC; a failed lookup keeps the last one
      const gw = await sysManager.myGatewayMac(intf).catch(() => null);
      if (hostTool.isMacAddress(gw)) this.gateways[intf] = gw.toUpperCase();
      if (this.gateways[intf]) macs.add(this.gateways[intf]);
      for (const x of live)
        if (x.network === nets[intf]) macs.add(x.mac);
      // the allowed devices pass from the first rule on; also puts back a set or rule removed by a
      // firewall reload, -A skips existing rules
      await Ipset.create(setName(intf), 'hash:mac', false, SET_OPTIONS);
      await this.replaceMembers(setName(intf), macs);
      await this.startPortal(intf, port);
    }

    // forwarded traffic enters the chains only while a network has the portal on
    await this.jumps(wanted ? '-I' : '-D');

    if (this.server) await this.checkHealth(port);
  }

  async jumps(opr) {
    for (const fam of [4, 6]) {
      await iptc.addRule(new Rule('nat').fam(fam).chn('FW_PREROUTING').jmp(NAT_CHAIN).opr(opr));
      await iptc.addRule(new Rule('filter').fam(fam).chn('FW_FORWARD').jmp(FWD_CHAIN).opr(opr));
    }
  }

  // a Wi-Fi login fwapc kept but ended with no event (FireMain restarting, its per-SSID cap) ends here
  // too; only on a list fwapc gave, so a failed call ends nothing
  async endedInFwapc(mirrored, now) {
    if (!mirrored.length) return [];
    const r = await fwapc.apiCall('GET', '/captive/authorized').catch(() => null);
    if (!r || r.code !== 200 || !Array.isArray(r.body)) return [];
    const kept = new Set(r.body.filter(x => x && x.expiresAt > now).map(x => `${String(x.mac).toUpperCase()}|${x.ssid}`));
    const gone = mirrored.filter(x => !kept.has(`${x.mac}|${x.fwapc}`));
    if (gone.length) {
      const fields = gone.map(x => field(x.mac, x.network));
      await rclient.hdelAsync(KEY, ...fields);
      log.info(`Captive portal logins ended in fwapc: ${fields.join(', ')}`);
    }
    return gone;
  }

  // a server from before the box kept the logins logs guests in through fwapc, which no longer lets
  // them through; it is not given API_URL
  usableServer(file) {
    let text;
    try {
      text = fs.readFileSync(file, 'utf8');
    } catch (err) {
      return false;
    }
    const usable = text.includes('API_URL');
    if (!usable && this.oldServer !== file) log.warn(`Captive portal server ${file} does not use API_URL, running the built-in one`);
    this.oldServer = usable ? null : file;
    return usable;
  }

  // the APs and switches may sit on a captive network; a box without fwapc has none
  async updateDevices() {
    // a list whose call failed keeps its last answer
    const aps = await fwapc.getAssetsStatus();
    if (aps) this.aps = Object.keys(aps);
    const switches = await fwapc.getSwitchStatus();
    if (switches) this.switches = Object.keys(switches);
    this.devices = [...this.aps || [], ...this.switches || []].map(mac => mac.toUpperCase());
  }

  // a hung server leaves every guest on a blank page
  async checkHealth(port) {
    const server = this.server;
    if (Date.now() - server.startedAt < CHECK_SECS * 2000) return;
    // the whole page, with a success status, within the deadline
    const ok = await new Promise(resolve => {
      const timer = setTimeout(() => done(false), 3000);
      const done = result => {
        clearTimeout(timer);
        req.destroy();
        resolve(result);
      };
      const req = http.get({ host: '127.0.0.1', port, path: '/' }, res => {
        res.resume();
        res.on('end', () => done(res.statusCode >= 200 && res.statusCode < 400));
        res.on('error', () => done(false));
      });
      req.on('error', () => done(false));
    });
    this.healthFails = ok ? 0 : this.healthFails + 1;
    if (this.healthFails >= HEALTH_FAILS && this.server === server) {
      log.warn(`Captive portal server not answering on ${port}, restarting`);
      this.healthFails = 0;
      // the exit handler starts it again
      server.kill('SIGKILL');
    }
  }

  // every MAC of the network not in its allowed set
  rules(intf, port) {
    const fams = [4, 6];
    const match = rule => rule.iif(intf).set(setName(intf), 'src', true);
    return [
      ...fams.map(fam => match(new Rule('nat').fam(fam).chn(NAT_CHAIN)).pro('tcp').dport(80)
        .jmp(`REDIRECT --to-ports ${port}`)),
      // also a device's own resolver (e.g. 8.8.8.8)
      ...fams.flatMap(fam => ['udp', 'tcp'].map(p => match(new Rule('nat').fam(fam).chn(NAT_CHAIN))
        .pro(p).dport(53).jmp('REDIRECT --to-ports 53'))),
      // in bridge mode a guest's DHCP request goes on to the router's server
      new Rule('filter').fam(4).chn(FWD_CHAIN).iif(intf).pro('udp').sport(68).dport(67).jmp('RETURN'),
      new Rule('filter').fam(6).chn(FWD_CHAIN).iif(intf).pro('udp').sport(546).dport(547).jmp('RETURN'),
      // HTTPS can't be redirected without a certificate error, so fail it fast
      ...fams.flatMap(fam => [
        match(new Rule('filter').fam(fam).chn(FWD_CHAIN)).pro('tcp').jmp('REJECT --reject-with tcp-reset'),
        match(new Rule('filter').fam(fam).chn(FWD_CHAIN)).jmp('DROP'),
      ]),
    ];
  }

  async startPortal(intf, port) {
    for (const rule of this.rules(intf, port)) await iptc.addRule(rule.opr('-A'));
    if (this.portals[intf] !== port) log.info(`Captive portal on ${intf}, page on port ${port}`);
    this.portals[intf] = port;
  }

  async stopPortal(intf) {
    for (const rule of this.rules(intf, this.portals[intf])) await iptc.addRule(rule.opr('-D'));
    delete this.portals[intf];
    log.info(`Captive portal off on ${intf}`);
  }

  // the rules never see the set empty: while the box starts, IpsetControl swaps queued sets in;
  // later a staging set is filled and swapped in (a leftover _swp set is cleaned at start)
  async replaceMembers(set, macs) {
    const valid = Array.from(macs).filter(mac => /^[0-9A-F:]{17}$/.test(mac));
    if (ipsetControl.phase !== 'autonomous') {
      await Ipset.restore([`flush ${set}`, ...valid.map(mac => `add ${set} ${mac}`)]);
      return;
    }
    const tmp = `${set}_swp`;
    await Ipset.create(tmp, 'hash:mac', false, SET_OPTIONS);
    await Ipset.restore([
      `flush ${tmp}`,
      ...valid.map(mac => `add ${tmp} ${mac}`),
      `swap ${tmp} ${set}`,
      `destroy ${tmp}`,
    ]);
  }

  startServer(script, port, key) {
    // one left by an earlier firemain run would hold the port
    spawnSync('pkill', ['-f', `^\\S*node ${script}$`]);
    const out = fs.openSync(LOG_FILE, 'a');
    const env = Object.assign({}, process.env, { PORT: String(port), API_URL, USER_DIR });
    // the node that runs firemain
    const server = spawn(process.execPath, [script], { stdio: ['ignore', out, out], env });
    fs.closeSync(out);
    server.key = key;
    server.startedAt = Date.now();
    this.server = server;
    this.healthFails = 0;
    log.info(`Captive portal server started, pid ${server.pid}: ${script}`);
    const gone = reason => {
      if (this.server !== server) return;
      this.server = null;
      log.warn(`Captive portal server ${reason}`);
      setTimeout(() => this.sync(), RESTART_SECS * 1000);
    };
    server.on('error', err => gone(`failed: ${err.message}`));
    server.on('exit', code => gone(`exited with ${code}`));
  }

  stopServer() {
    const server = this.server;
    this.server = null;
    server.kill();
    log.info('Captive portal server stopped');
  }
}

// a failed read throws, so a sync stops before it takes down a portal that is on
async function networkPolicy(uuid) {
  const value = await rclient.hgetAsync(`policy:network:${uuid}`, POLICY);
  let policy = null;
  try {
    policy = JSON.parse(value);
  } catch (err) {
    return null;
  }
  return policy && policy.state === true ? policy : null;
}

async function loadRecords() {
  const all = await rclient.hgetallAsync(KEY) || {};
  const records = [];
  for (const value of Object.values(all)) {
    try {
      records.push(JSON.parse(value));
    } catch (err) { /* skipped */ }
  }
  return records;
}

function policyName(message) {
  try {
    return JSON.parse(message).id;
  } catch (err) {
    return null;
  }
}

function field(mac, network) {
  return `${mac}|${network}`;
}

function badRequest(msg) {
  return { code: 400, msg };
}

// a login the page server reports for the guest at ip, however its page let the guest in; always
// timed, the network's sessionHours or 24
async function login(data) {
  const intf = typeof data.ip === 'string' && sysManager.getInterfaceViaIP(data.ip, undefined, false);
  const old = await loadRecord(data.mac, intf);
  const record = await authorize(data.mac, intf, null);
  // a double submit within the session is the same login
  if (!(old && old.expiresAt > Date.now() / 1000)) notifyLogin(record, intf);
  return record;
}

async function loadRecord(mac, intf) {
  if (typeof mac !== 'string' || !intf || !intf.uuid) return null;
  try {
    return JSON.parse(await rclient.hgetAsync(KEY, field(mac.toUpperCase(), intf.uuid)));
  } catch (err) {
    return null;
  }
}

// netbot's push names the network by the ssid label: a wired guest has no SSID
function notifyLogin(record, intf) {
  const labels = { mac: record.mac, network: record.network, ssid: intf.desc || intf.name, expiresAt: record.expiresAt };
  era.addNotifiedActionEvent(EVENT_LOGIN, 1, labels).catch(err => log.warn('Captive portal login event failed', err.message));
}

async function authorize(mac, intf, hours) {
  mac = typeof mac === 'string' && mac.toUpperCase();
  if (!hostTool.isMacAddress(mac)) throw badRequest('invalid mac');
  if (!intf || !intf.uuid) throw badRequest('network not found');
  const policy = await networkPolicy(intf.uuid);
  if (!policy) throw badRequest('captive portal is off on the network');
  if (hours === undefined || hours === null) hours = Number(policy.sessionHours) || DEFAULT_HOURS;
  if (!Number.isInteger(hours) || hours < 0) throw badRequest('invalid hours');
  hours = Math.min(hours, MAX_HOURS);
  const now = Math.floor(Date.now() / 1000);
  const record = { mac, network: intf.uuid, createdAt: now, expiresAt: hours ? now + hours * 3600 : 0 };
  await rclient.hsetAsync(KEY, field(mac, intf.uuid), JSON.stringify(record));
  // let it through before the page says so: Apple devices check for Internet the moment the page
  // loads, and mark the network offline if FireMain's sync has not added it yet
  await execFile('sudo', ['ipset', '-!', 'add', setName(intf.name), mac])
    .catch(err => log.warn(`Captive portal add of ${mac} failed`, err.message));
  await publishChange();
  log.info(`Captive portal authorized ${mac} on ${intf.name} ${hours ? `for ${hours}h` : 'with no expiry'}`);
  if (hours) authorizeFwapc(record, hours).catch(err => log.warn(`Captive portal fwapc login of ${mac} failed`, err.message));
  return record;
}

// fwapc keeps the Wi-Fi logins of SSID profiles with captivePortal; a wired MAC or another SSID
// fails until this gives up, as does a login ended on the box meanwhile
async function authorizeFwapc(record, hours) {
  for (let i = 0; i < FWAPC_TRIES; i++) {
    const current = JSON.parse(await rclient.hgetAsync(KEY, field(record.mac, record.network)) || 'null');
    if (!current || current.createdAt !== record.createdAt) return;
    const r = await fwapc.apiCall('POST', '/captive/authorized', { mac: record.mac, hours }).catch(() => null);
    if (r && r.code === 200) {
      // the SSID profile fwapc keeps it under, checked against fwapc's list while the portal is on
      if (r.body && r.body.ssid) {
        const now = JSON.parse(await rclient.hgetAsync(KEY, field(record.mac, record.network)) || 'null');
        if (now && now.createdAt === record.createdAt)
          await rclient.hsetAsync(KEY, field(record.mac, record.network), JSON.stringify(Object.assign(now, { fwapc: r.body.ssid })));
      }
      return;
    }
    await new Promise(resolve => setTimeout(resolve, 1000));
  }
  log.info(`Captive portal login of ${record.mac} not kept in fwapc`);
}

async function deauthorize(data) {
  const mac = typeof data.mac === 'string' && data.mac.toUpperCase();
  if (!hostTool.isMacAddress(mac)) throw badRequest('invalid mac');
  // only a missing network means all networks
  if (data.network !== undefined && (typeof data.network !== 'string' || !data.network)) throw badRequest('invalid network');
  const records = (await loadRecords()).filter(x => x.mac === mac && (!data.network || x.network === data.network));
  if (records.length) {
    await rclient.hdelAsync(KEY, ...records.map(x => field(x.mac, x.network)));
    await publishChange();
    log.info(`Captive portal deauthorized ${mac} on ${records.map(x => x.network).join(', ')}`);
  }
  await deauthorizeFwapc(mac, data.network).catch(err => log.warn(`Captive portal fwapc logout of ${mac} failed`, err.message));
  return { removed: records.length };
}

// the fwapc logins on the network's SSID profiles, or all of the MAC
async function deauthorizeFwapc(mac, network) {
  if (!network) {
    await fwapc.apiCall('DELETE', `/captive/authorized/${mac}`);
    return;
  }
  const intf = sysManager.getInterfaceViaUUID(network);
  const config = await fwapc.apiCall('GET', '/config/active');
  if (!intf || config.code !== 200 || !config.body) return;
  const profiles = Object.keys(config.body.profile || {}).filter(id => profileIntfs(config.body, id).includes(intf.name));
  for (const id of profiles)
    await fwapc.apiCall('DELETE', `/captive/authorized/${mac}?ssid=${encodeURIComponent(id)}`);
}

// the box interfaces of the AP networks that carry the SSID profile
function profileIntfs(config, id) {
  return Object.values(config.assets_template || {})
    .flatMap(t => t.wifiNetworks || [])
    .filter(net => (net.ssidProfiles || []).includes(id))
    .map(net => net.intf);
}

async function publishChange() {
  const pclient = require('../util/redis_manager.js').getPublishClient();
  await pclient.publishAsync(CHANGED, '');
}

// ipset names are at most 31 chars, with room for _swp
function setName(intf) {
  return `c_ok_${intf.replace(/[^A-Za-z0-9]/g, '_')}`.slice(0, 27);
}

// a LAN with the portal on, for the RADIUS AD mapping check
CaptivePortalPlugin.networkPolicy = networkPolicy;

module.exports = CaptivePortalPlugin;
