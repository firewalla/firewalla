'use strict';

const { exec } = require('child_process');
const util = require('util');
const execAsync = util.promisify(exec);
const fs = require('fs');
const uuid = require('uuid');
const rp = require('request-promise');
const _ = require('lodash');

const Cloud = require('../encipher');
const rclient = require('../util/redis_manager.js').getRedisClient();
const licenseUtil = require('../util/license.js');
const eptGroup = require('../util/eptGroup.js');
const { maskId, maskKnownIds } = require('../util/util.js');
const bone = require('../lib/Bone.js');
const networkTool = require('../net2/NetworkTool.js')();
const sysManager = require('../net2/SysManager.js');
const platform = require('../platform/PlatformLoader.js').getPlatform();
const nodePersist = require('node-persist');

const CONFIG_FILE = process.env.FW_CONFIG || '/encipher.config/netbot.config';
const DEFAULT_PROVISION_BASE = 'https://msp.dd.firewalla.net';
let PROVISION_BASE = DEFAULT_PROVISION_BASE;
const BOOTSTRAP_PATH = '/vmbox/bootstrap';
const ONBOARD_CONFIG = process.env.FW_ONBOARD_CONFIG || '/home/pi/.firewalla/onboard-config.json';
const ENCIPHER_DB = `${process.env.HOME || '/home/pi'}/.encipher/db`;

const POLL_INTERVAL_SEC = 1; // reduce activate time
const RETRY_ATTEMPTS = Number(process.env.FW_ONBOARD_RETRY_ATTEMPTS) || 20;
const RETRY_INTERVAL_SEC = Number(process.env.FW_ONBOARD_RETRY_INTERVAL) || 3;

let eptcloud;
let cloudConfig;

const sleep = ms => new Promise(r => setTimeout(r, ms));

const uptime = () => {
  try {
    return Number(fs.readFileSync('/proc/uptime', 'utf8').split(' ')[0]);
  } catch (e) {
    return null;
  }
};

const timing = {};
const mark = key => { timing[key] = uptime(); };

const LEVEL_COLOR = { INFO: 32, WARN: 33, ERROR: 31 };

const stamp = () => {
  const d = new Date();
  const pad = n => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
};

// console output bypasses the logger, so the ids this process knows are masked here
const write = (level, msg) =>
  console.log(`${stamp()} \u001b[${LEVEL_COLOR[level]}m${level}\u001b[39m Onboard: ${maskKnownIds(msg)} (up=${Math.round(uptime())}s)`);

const log = msg => write('INFO', msg);
const warn = msg => write('WARN', msg);
const error = msg => write('ERROR', msg);

async function retry(label, fn) {
  for (let i = 1; ; i++) {
    try {
      return await fn();
    } catch (e) {
      if (i >= RETRY_ATTEMPTS) throw e;
      warn(`${label} failed (${i}/${RETRY_ATTEMPTS}): ${e.message}, retrying in ${RETRY_INTERVAL_SEC}s`);
      await sleep(RETRY_INTERVAL_SEC * 1000);
    }
  }
}

function loadOnboardConfig() {
  try {
    const cfg = JSON.parse(fs.readFileSync(ONBOARD_CONFIG, 'utf8'));
    return cfg && typeof cfg === 'object' ? cfg : null;
  } catch (e) {
    return null;
  }
}

async function connectCloud() {
  cloudConfig = JSON.parse(fs.readFileSync(CONFIG_FILE, 'utf8'));
  for (const k of ['appId', 'appSecret', 'service']) {
    if (!cloudConfig[k]) throw new Error(`${CONFIG_FILE} missing field: ${k}`);
  }
  eptcloud = new Cloud(cloudConfig.endpoint_name || 'netbot', null);
  await eptcloud.loadKeys();
  await eptcloud.eptLogin(cloudConfig.appId, cloudConfig.appSecret, null, cloudConfig.endpoint_name);
}

async function ensureGid() {
  fs.mkdirSync(ENCIPHER_DB, { recursive: true });
  nodePersist.initSync({ dir: ENCIPHER_DB });

  const gid = await eptGroup.ensureGroup({
    eptcloud,
    config: cloudConfig,
    model: platform.getName(),
    storage: nodePersist
  });
  await eptGroup.publishEpt(eptcloud, gid);
  return gid;
}

async function registerBootstrap({ bootstrapId, rid, gid }) {
  await rp({
    uri: `${PROVISION_BASE}${BOOTSTRAP_PATH}`,
    method: 'POST',
    json: true,
    body: { bootstrap_id: bootstrapId, rid, gid },
    timeout: 15000
  });
}

async function waitForInvitation(rid) {
  let i = 0;
  const heartbeatEvery = Math.max(1, Math.round(300 / POLL_INTERVAL_SEC));
  for (;;) {
    try {
      const res = await eptcloud.rendezvousMap(rid);
      if (res && res.value) return res;
    } catch (e) {
      if (e.statusCode !== 404) warn(`poll error: ${e.message}`);
    }
    if (++i % heartbeatEvery === 0) {
      log(`still waiting for activate... (${i * POLL_INTERVAL_SEC}s elapsed)`);
    }
    await sleep(POLL_INTERVAL_SEC * 1000);
  }
}

function parsePayload(evalue) {
  if (!evalue) throw new Error('evalue missing');
  const payload = typeof evalue === 'string' ? JSON.parse(evalue) : evalue;
  if (!payload.license)  throw new Error('payload.license missing');
  if (!payload.server)   throw new Error('payload.server missing');
  if (!payload.business) throw new Error('payload.business missing');
  return payload;
}

async function installLicense(licenseUuid, mac) {
  await bone.waitUntilCloudReadyAsync();
  const license = await bone.getLicenseAsync(licenseUuid, mac).catch(e => {
    throw new Error(String(e && e.message).split(licenseUuid.trim()).join(maskId(licenseUuid.trim())));
  });
  if (!license || !license.DATA || !license.DATA.UUID) {
    throw new Error(`license fetch failed for ${maskId(licenseUuid)}`);
  }
  await licenseUtil.writeLicenseAsync(license);
  return license;
}

async function installLicenseAndMark(licenseUuid, mac) {
  log(`installing license ${maskId(licenseUuid)}`);
  const license = await retry('installLicense', () => installLicense(licenseUuid, mac));
  await persistState({
    stage: 'licensed',
    license_uuid: license.DATA.UUID,
    license_type: license.DATA.LICENSE,
    bound_mac: license.DATA.MAC,
    licensed_at: new Date().toISOString(),
  });
  log(`license installed uuid=${maskId(license.DATA.UUID)} type=${license.DATA.LICENSE}`);
  return license;
}

async function joinWebEidToGroup(gid, webEid) {
  let findResult = await eptcloud.groupFind(gid);
  const already = _.get(findResult, 'group.symmetricKeys', []).some(k => k.eid === webEid);
  if (!already) {
    await eptcloud.eptInviteGroup(gid, webEid);
    findResult = await eptcloud.groupFind(gid);
  }
  const count = _.get(findResult, 'group.symmetricKeys.length', 0);
  if (count < 2) {
    throw new Error(`expected group_member_cnt > 1 after invite, got ${count}`);
  }
  await rclient.hsetAsync('sys:ept', 'group_member_cnt', count);
  return count;
}

async function writeUiConf(gid) {
  await fs.promises.writeFile('/home/pi/.firewalla/ui.conf', JSON.stringify({ gid }), 'utf8');
}

async function configureGuardian({ server, region, business }) {
  await rclient.setAsync('ext.guardian.socketio.server', server);
  if (region) await rclient.setAsync('ext.guardian.socketio.region', region);
  await rclient.setAsync('ext.guardian.socketio.adminStatus', '1');
  await rclient.setAsync('ext.guardian.business', JSON.stringify(business));
}

async function saveMspdToken(mspd) {
  if (!mspd) {
    log('no mspd token in onboard-config, skipping');
    return;
  }
  await rclient.hsetAsync('policy:system', 'mspd', JSON.stringify(mspd));
  log(`mspd token saved, expires_at=${mspd.expires_at}`);
}


async function applyTimezone(tz) {
  if (!tz) {
    log('no timezone in onboard-config - skipping');
    return;
  }
  const existing = await rclient.hgetAsync('sys:config', 'timezone');
  if (existing) {
    log(`timezone already set (${existing}) - skipping`);
    return;
  }
  if (!fs.existsSync(`/usr/share/zoneinfo/${tz}`)) {
    warn(`unknown timezone in onboard-config: ${tz} - skipping, is tzdata-legacy installed?`);
    return;
  }
  const err = await sysManager.setTimezone(tz);
  if (err) {
    await rclient.hdelAsync('sys:config', 'timezone');
    sysManager.timezone = null;
    warn(`failed to set timezone ${tz}: ${err.message}`);
    return;
  }
  log(`timezone set to ${tz}`);
}

async function restartFireApi() {
  const state = await execAsync('sudo systemctl is-active fireapi')
    .then(r => r.stdout.trim())
    .catch(e => (e.stdout || '').trim());
  if (state !== 'active') {
    log(`fireapi is ${state}, main-run will bring it up with this config`);
    return;
  }
  await execAsync('sudo systemctl restart fireapi');
}

const STATE_FILE = '/home/pi/.firewalla/bootstrap.json';
const state = { created_at: new Date().toISOString() };

async function persistState(patch) {
  Object.assign(state, patch, { updated_at: new Date().toISOString() });
  try {
    await fs.promises.mkdir(require('path').dirname(STATE_FILE), { recursive: true });
    await fs.promises.writeFile(STATE_FILE, JSON.stringify(state, null, 2) + '\n', 'utf8');
  } catch (e) {}
}

async function main(onboard) {
  log('onboard start');
  await retry('connectCloud', connectCloud);
  const gid = await retry('ensureGid', ensureGid);
  mark('gid');
  const mac = await networkTool.getIdentifierMAC();
  if (!mac) throw new Error('failed to read identifier MAC');
  log(`gid=${maskId(gid)} mac=${mac}`);
  await persistState({ stage: 'onboard_start', gid, mac, timing });

  await applyTimezone(_.get(onboard, 'timezone'))
      .catch((e) => warn(`applyTimezone failed: ${e.message}`));

  await saveMspdToken(_.get(onboard, 'mspd'))
      .catch((e) => warn(`saveMspdToken failed: ${e.message}`));

  const bid = _.get(onboard, 'activation.bid') || uuid.v4();
  const rid = eptcloud.eptGenerateInvite().r;
  log(`register bid=${bid}`);
  await retry('registerBootstrap', () => registerBootstrap({ bootstrapId: bid, rid, gid }));
  mark('registered');
  await persistState({ stage: 'awaiting_activation', bootstrap_id: bid, rid });

  log('waiting for activate (polling rendezvous)...');
  const { value: webEid, evalue } = await waitForInvitation(rid);
  const payload = parsePayload(evalue);
  mark('activated');
  log(`activate confirmed: web_eid=${maskId(webEid)} msp=${_.get(payload, 'business.name')}`);
  await persistState({ stage: 'activating', web_eid: webEid, payload_received_at: new Date().toISOString() });

  await installLicenseAndMark(payload.license, mac);
  const memberCount = await retry('joinWebEidToGroup', () => joinWebEidToGroup(gid, webEid));
  await writeUiConf(gid);
  await configureGuardian(payload);
  log(`msp joined: members=${memberCount} server=${payload.server}${payload.region ? ` region=${payload.region}` : ''}`);

  await restartFireApi();

  await persistState({
    stage: 'completed',
    business: _.get(payload, 'business'),
    server: payload.server,
    region: payload.region,
    activated_at: new Date().toISOString(),
  });
  mark('done');
  log(`timing: gid=${timing.gid}s registered=${timing.registered}s activated=${timing.activated}s done=${timing.done}s`);
  log('onboard done');
}

const onboard = loadOnboardConfig();
if (!onboard) {
  error(`no/invalid onboard-config at ${ONBOARD_CONFIG} - abort`);
  process.exit(1);
}

PROVISION_BASE = process.env.FW_PROVISION_BASE || onboard.provisionBase || DEFAULT_PROVISION_BASE;

main(onboard).catch(async (err) => {
  error(`bootstrap failed: ${err.message}`);
  if (err.stack) console.log(maskKnownIds(err.stack));
  log(`timing: gid=${timing.gid}s registered=${timing.registered}s activated=${timing.activated}s`);
  try { await persistState({ stage: 'failed', error: err.message, failed_at: new Date().toISOString(), timing }); } catch (_) {}
  process.exitCode = 1;
}).finally(async () => {
  try { await rclient.quitAsync(); } catch (_) {}
  process.exit(process.exitCode || 0);
});
