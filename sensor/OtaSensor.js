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

const log = require('../net2/logger.js')(__filename);
const Sensor = require('./Sensor.js').Sensor;
const extensionManager = require('./ExtensionManager.js');
const sem = require('./SensorEventManager.js').getInstance();
const sysManager = require('../net2/SysManager.js');
const localApi = require('../util/localApi.js');
const otaRebootMarker = require('../util/otaRebootMarker.js');
const SysTool = require('../net2/SysTool.js');
const sysTool = new SysTool();
const NM = require('../ui/NotifyManager.js');
const nm = new NM();
const { execFile } = require('child-process-promise');
const AsyncLock = require('../vendor_lib/async-lock');
const lock = new AsyncLock();
const fsp = require('fs').promises;
const { delay } = require('../util/util.js');
const moment = require('moment-timezone/moment-timezone.js');
moment.tz.load(require('../vendor_lib/moment-tz-data.json'));

const SCHEDULE_FILE = '/dev/shm/ota_reboot_schedule.json';
// every read-modify-write of the schedule file and its timer, so the app and the daily run don't overwrite each other
const LOCK_SCHEDULE = 'ota_reboot_schedule';
// let FireApi finish starting before a run can send a notification
const MIN_START_DELAY = 120;
const PAST_TIME_DELAY = 60;
const CHECK = '/ota/image/check';
const DOWNLOAD = '/ota/image/download';
const UPGRADE = '/ota/image/upgrade';
// above vulcan's own limits: 30 min for a download, which an upgrade may repeat, and 15 min for a script
const TIMEOUTS = { [CHECK]: 30000, [DOWNLOAD]: 35 * 60000, [UPGRADE]: 50 * 60000 };
const MAX_WAIT = 50 * 60000;
const POLL_INTERVAL = 30000;
const DEFAULT_REBOOT_SETTINGS = { grace_period: 28800, max_delay: 86400 };

// The only failure that can't be undone is a reboot while vulcan writes the kernel, or after a failed
// write: the box may not boot. So a reboot needs vulcan to say upgrading: false and the image installed.
// Any other failure drops the attempt, and the next daily run announces a new time.
class OtaSensor extends Sensor {
  constructor(config) {
    super(config);
    this.dailyTimer = null;
    this.rebootTimer = null;
    // the check/download run in flight, from the timer or the app
    this.running = null;
    this.installing = false;
    // true once a reboot is committed
    this.rebooting = false;
    this.scheduleGen = 0;
    this.lastWindowEnd = 0;
    this.tmpSeq = 0;
  }

  async apiRun() {
    try {
      await lock.acquire(LOCK_SCHEDULE, async () => this.armTimer(await this.readSchedule()));
    } catch (err) {
      log.error('Failed to restore OTA schedule', err.message);
    }

    extensionManager.onSet('otaRebootSchedule', async (msg, data) => this.setSchedule(data));
    extensionManager.onGet('otaRebootSchedule', async () => this.getSchedule());
    extensionManager.onCmd('otaCheckUpgrade', async () => this.checkUpgrade());
    extensionManager.onCmd('otaUpgrade', async () => this.requestInstall());
    extensionManager.onGet('otaUpgrade', async () => this.getInstallState());

    this.scheduleDailyRun();
  }

  apiCall(method, path, body) {
    return localApi.call(this.config.baseUrl, method, path, body, { timeout: TIMEOUTS[path] || 10000, errorCode: localApi.gatewayErrorCode });
  }

  // a random time in the first local [startHour, endHour) window that ends after notBefore, never before notBefore
  windowTime(notBefore, startHour, endHour) {
    const tz = sysManager.getTimezone();
    const day = (tz ? moment.unix(notBefore).tz(tz) : moment.unix(notBefore)).startOf('day');
    for (let i = 0; ; i++) {
      const d = day.clone().add(i, 'days');
      const start = this.atLocalHour(d, startHour);
      const end = this.atLocalHour(d, endHour);
      if (end > notBefore) {
        const from = Math.max(start, notBefore);
        return { time: from + Math.floor(Math.random() * (end - from)), end };
      }
    }
  }

  // set the wall clock, not add minutes to midnight, which shifts by an hour on DST days
  atLocalHour(day, hour) {
    return day.clone().set({ hour: Math.floor(hour), minute: Math.round((hour % 1) * 60) }).unix();
  }

  checkWindowTime(notBefore) {
    return this.windowTime(notBefore, this.config.checkWindowStartHour, this.config.checkWindowEndHour);
  }

  // after the check window, so a nightly run doesn't overlap an install
  rebootWindowTime(notBefore) {
    return this.windowTime(notBefore, this.config.rebootWindowStartHour, this.config.rebootWindowEndHour);
  }

  scheduleDailyRun() {
    const now = Date.now() / 1000;
    // after a run, skip the rest of the window it ran in
    const { time, end } = this.checkWindowTime(Math.max(now + MIN_START_DELAY, this.lastWindowEnd));
    log.info(`Next OTA check at ${new Date(time * 1000).toISOString()}`);
    clearTimeout(this.dailyTimer);
    this.dailyTimer = setTimeout(async () => {
      this.lastWindowEnd = end;
      if (this.running || this.installing || this.rebooting)
        log.info('OTA daily run skipped, a check, an install or a reboot is in progress');
      else
        await this.runOnce().catch((err) => log.error('OTA daily run failed', err.message));
      this.scheduleDailyRun();
    }, (time - now) * 1000);
  }

  // one check/download run at a time
  runOnce(onCheck) {
    if (!this.running)
      this.running = this.dailyRun(onCheck).finally(() => { this.running = null; });
    return this.running;
  }

  // the app's check: answer once vulcan's check is known, a download can take minutes, longer than a request waits
  async checkUpgrade() {
    if (this.rebooting)
      throw new Error('OTA reboot in progress');
    if (this.installing)
      throw new Error('OTA upgrade in progress');
    if (this.running)
      throw new Error('OTA check already in progress');
    log.info('OTA check requested by the app');
    let checked;
    const result = new Promise((resolve) => { checked = resolve; });
    this.runOnce(checked).catch((err) => {
      log.error('OTA run failed', err.message);
      checked(null);
    });
    const check = await result;
    if (!check)
      throw new Error('OTA check failed');
    return check;
  }

  // check, download and announce, but never write: a power cut during a write bricks the box,
  // so the user is told first
  async dailyRun(onCheck = () => {}) {
    const checked = await this.apiCall('POST', CHECK);
    const check = checked.code === 200 && checked.body;
    const needUpgrade = !!check && check.need_upgrade === true;
    if (!check) {
      log.error('OTA check failed', checked.code, checked.msg);
      onCheck(null);
    } else {
      const { current_build, latest_build } = check;
      onCheck({ current_build, latest_build, need_upgrade: needUpgrade, upgrade_started: false });
    }

    const status = await this.getStatus();
    if (!status)
      return;
    if (status.upgrading !== false) {
      log.error('OTA run skipped, vulcan is upgrading or too old to tell');
      return;
    }
    const { image } = status;
    if (image.write_failed) {
      log.error(`OTA image ${image.build} write failed:`, image.write_error);
      return;
    }
    // installed but not booted: only the reboot is left, a newer build waits for it
    if (image.reboot_required) {
      await this.schedule(image);
      return;
    }
    if (!needUpgrade)
      return;

    log.info(`OTA download ${check.current_build} -> ${check.latest_build}`);
    const resp = await this.apiCall('POST', DOWNLOAD);
    const offer = resp.code === 200 && resp.body;
    if (!offer) {
      log.error('OTA download failed', resp.code, resp.msg);
      return;
    }
    if (offer.need_upgrade !== true)
      return;
    const offered = { build: offer.latest_build, reboot_settings: this.rebootSettings(offer) };
    if (offer.release_notes)
      offered.release_notes = offer.release_notes;
    await this.schedule(offered);
  }

  // {upgrading, image}, or null if it can't be read. image is final once upgrading is false;
  // an older vulcan has no upgrading, and nothing is installed with it
  async getStatus() {
    const resp = await this.apiCall('GET', '/ota/image');
    if (resp.code === 200 && resp.body && resp.body.image)
      return resp.body;
    log.error('Failed to get OTA image', resp.code, resp.msg);
    return null;
  }

  // written and waiting for a reboot
  isInstalled(image) {
    return !!image && image.reboot_required === true && !image.write_failed;
  }

  rebootSettings(image) {
    const settings = image.reboot_settings;
    return settings && Number.isFinite(settings.grace_period) && Number.isFinite(settings.max_delay) ?
      settings : DEFAULT_REBOOT_SETTINGS;
  }

  // the install and reboot of image, announced once; a newer build takes over the announced time
  async schedule(image) {
    await lock.acquire(LOCK_SCHEDULE, async () => {
      if (this.installing || this.rebooting)
        return;
      const current = await this.readSchedule();
      if (current) {
        await this.writeSchedule(Object.assign({}, current, { image }));
        return;
      }
      const { grace_period, max_delay } = this.rebootSettings(image);
      const { time } = this.rebootWindowTime(Date.now() / 1000 + grace_period);
      const schedule = { time, before: Math.ceil((time + max_delay) / 3600) * 3600, image };
      await this.writeSchedule(schedule);
      log.info(`OTA install for ${image.build} scheduled`, schedule.time, schedule.before);
      this.notifyScheduled(image, schedule);
      this.scheduleGen++;
      await this.armTimer(schedule);
    });
  }

  // the local hour the notification names for a scheduled time
  announcedHour(time) {
    const tz = sysManager.getTimezone();
    const start = (tz ? moment.unix(time).tz(tz) : moment.unix(time)).startOf('hour');
    return { start, end: start.clone().add(1, 'hour') };
  }

  notifyScheduled(image, schedule) {
    if (nm.canNotify() != true)
      return;
    const { start, end } = this.announcedHour(schedule.time);
    const releaseType = this.releaseType(image);
    sem.sendEventToFireApi({
      type: 'FW_NOTIFICATION',
      titleKey: 'NOTIF_OTA_REBOOT_SCHEDULED_TITLE',
      bodyKey: 'NOTIF_OTA_REBOOT_SCHEDULED',
      titleLocalKey: 'OTA_REBOOT_SCHEDULED',
      bodyLocalKey: 'OTA_REBOOT_SCHEDULED',
      bodyLocalArgs: [start.format('HH:00'), end.format('HH:00'), start.format('MMM D'), releaseType],
      payload: { build: image.build, time: schedule.time, before: schedule.before, releaseType }
    });
  }

  releaseType(image) {
    return image.release_notes && image.release_notes.type || otaRebootMarker.DEFAULT_RELEASE_TYPE;
  }

  // under the lock
  async armTimer(schedule) {
    clearTimeout(this.rebootTimer);
    if (!schedule || this.installing || this.rebooting)
      return;
    const now = Date.now() / 1000;
    let time = schedule.time;
    if (time <= now) {
      // FireApi was down at the time: only within the hour the user was told
      if (now >= this.announcedHour(time).end.unix()) {
        log.info('OTA install missed its announced hour, left to the next daily run');
        await this.writeSchedule(null);
        return;
      }
      time = now + PAST_TIME_DELAY;
    }
    log.info(`OTA install timer armed for ${new Date(time * 1000).toISOString()}`);
    const gen = this.scheduleGen;
    this.rebootTimer = setTimeout(() => {
      this.startScheduledInstall(gen).catch((err) => log.error('OTA scheduled install failed', err.message));
    }, (time - now) * 1000);
  }

  async startScheduledInstall(gen) {
    await lock.acquire(LOCK_SCHEDULE, async () => {
      // the app may have moved the schedule just as the timer fired
      if (gen !== this.scheduleGen || this.installing || this.rebooting) {
        log.info('OTA scheduled install superseded by a new schedule, an install or a reboot');
        return;
      }
      await this.startInstall('scheduled');
    });
  }

  // the app's Update Now: install and reboot. answers right away, getInstallState tells how it goes
  async requestInstall() {
    await lock.acquire(LOCK_SCHEDULE, async () => {
      if (this.installing || this.rebooting)
        log.info('OTA install or reboot already in progress');
      else
        await this.startInstall('requested');
    });
    return this.getInstallState();
  }

  // why the app's plain reboot is refused, or null: during a kernel write, or after one whose old
  // kernel couldn't be restored, the box may not boot again
  async rebootRefusal() {
    if (this.installing)
      return 'OTA upgrade in progress';
    const status = await this.getStatus();
    if (status && status.upgrading === true)
      return 'OTA upgrade in progress';
    if (status && status.image.write_failed)
      return 'OTA kernel write failed, the box may not boot';
    return null;
  }

  async getInstallState() {
    // read before vulcan's status, or an install ending in between shows as false, false
    const installing = this.installing;
    const { image, upgrading } = await this.getStatus() || {};
    return { upgrading: installing || upgrading === true, reboot_required: this.isInstalled(image) };
  }

  // under the lock. the attempt replaces the schedule: if it fails, the next daily run announces a new one
  async startInstall(why) {
    await this.writeSchedule(null);
    clearTimeout(this.rebootTimer);
    this.scheduleGen++;
    this.installing = true;
    log.info(`OTA install started (${why})`);
    this.runInstall();
  }

  // never rejects
  async runInstall() {
    try {
      const image = await this.installImage();
      if (image)
        await this.rebootInto(image);
    } catch (err) {
      log.error('OTA install failed', err.message);
    } finally {
      this.installing = false;
    }
  }

  // the installed image to reboot into, or null
  async installImage() {
    // a daily download in flight would answer 409
    if (this.running)
      await this.running.catch(() => {});
    let status = await this.getStatus();
    if (!status || status.upgrading !== false) {
      log.error('OTA install skipped, vulcan is unreachable, upgrading or too old');
      return null;
    }
    if (!this.isInstalled(status.image)) {
      const download = await this.apiCall('POST', DOWNLOAD);
      if (download.code !== 200 || !download.body) {
        log.error('OTA download failed', download.code, download.msg);
        return null;
      }
      if (download.body.need_upgrade !== true) {
        log.info('OTA install skipped, no newer build');
        return null;
      }
      const upgrade = await this.apiCall('POST', UPGRADE);
      // even a refused or lost request may have started a write: always wait for vulcan to say it ended
      if (upgrade.code !== 200)
        log.error('OTA upgrade failed, or its answer was lost', upgrade.code, upgrade.msg);
      status = await this.waitUpgraded();
      if (!status) {
        log.error('OTA upgrade state unknown, not rebooting');
        return null;
      }
    }
    const { image } = status;
    if (!this.isInstalled(image)) {
      log.error('OTA image not installed', image.write_error || image.upgrade_error);
      return null;
    }
    return image;
  }

  // vulcan's status once no upgrade is in progress, or null if it can't tell within MAX_WAIT
  async waitUpgraded() {
    const deadline = Date.now() + MAX_WAIT;
    for (;;) {
      const status = await this.getStatus();
      if (status && status.upgrading === false)
        return status;
      if (Date.now() >= deadline)
        return null;
      await delay(POLL_INTERVAL);
    }
  }

  async rebootInto(image) {
    this.rebooting = true;
    // only for the notice after the boot, not worth keeping the old kernel for
    await this.writeMarker(image).catch((err) => log.error('Failed to write the OTA reboot marker', err.message));
    log.info(`Rebooting for OTA image ${image.build}`);
    try {
      await sysTool.rebootSystem();
    } catch (err) {
      // the image stays installed: the next daily run announces a reboot time
      this.rebooting = false;
      throw err;
    }
  }

  async setSchedule(data) {
    return lock.acquire(LOCK_SCHEDULE, async () => {
      if (this.rebooting)
        throw new Error('OTA reboot in progress');
      if (this.installing)
        throw new Error('OTA upgrade in progress');
      const schedule = await this.readSchedule();
      if (!schedule)
        throw new Error('No OTA reboot schedule');
      const time = data && data.time;
      if (!Number.isFinite(time) || time <= Date.now() / 1000 || time > schedule.before)
        throw new Error(`time must be between now and ${schedule.before}`);
      const updated = Object.assign({}, schedule, { time });
      await this.writeSchedule(updated);
      // with clearTimeout in the same tick, a run already past its timer sees the change
      this.scheduleGen++;
      await this.armTimer(updated);
      return updated;
    });
  }

  // read by SystemRebootSensor on the next boot to tell an OTA reboot from any other
  async writeMarker(image) {
    await otaRebootMarker.write({
      build: image.build,
      releaseNotes: image.release_notes ? image.release_notes.url : undefined,
      releaseType: this.releaseType(image)
    });
  }

  async getSchedule() {
    return (await this.readSchedule()) || {};
  }

  // {time, before, image}, or null
  async readSchedule() {
    let schedule;
    try {
      schedule = JSON.parse(await fsp.readFile(SCHEDULE_FILE, 'utf8'));
    } catch (err) {
      if (err.code === 'ENOENT')
        return null;
      throw err;
    }
    return schedule && Number.isFinite(schedule.time) ? schedule : null;
  }

  // root-owned, or systemd RemoveIPC deletes it when pi logs out;
  // renamed into place so a concurrent get never reads a partial file
  async writeSchedule(schedule) {
    if (!schedule) {
      await execFile('sudo', ['rm', '-f', SCHEDULE_FILE]);
      return;
    }
    const tmp = `${SCHEDULE_FILE}.${process.pid}.${++this.tmpSeq}.tmp`;
    try {
      await fsp.writeFile(tmp, JSON.stringify(schedule));
      await execFile('sudo', ['chown', 'root:root', tmp]);
      await execFile('sudo', ['mv', '-f', tmp, SCHEDULE_FILE]);
    } catch (err) {
      await execFile('sudo', ['rm', '-f', tmp]).catch(() => {});
      throw err;
    }
  }
}

module.exports = OtaSensor;
