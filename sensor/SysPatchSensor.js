/*    Copyright 2022 Firewalla Inc.
 *
 *    This program is free software: you can redistribute it and/or modify
 *    it under the terms of the GNU Affero General Public License, version 3,
 *    as published by the Free Software Foundation.
 *
 *    This program is distributed in the hope that it will be useful,
 *    but WITHOUT ANY WARRANTY; without even the implied warranty of
 *    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 *    GNU Affero General Public License for more details.
 *
 *    You should have received a copy of the GNU Affero General Public License
 *    along with this program. If not, see <http://www.gnu.org/licenses/>.
 */
'use strict';

const log = require('../net2/logger.js')(__filename);
const Sensor = require('./Sensor.js').Sensor;
const f = require('../net2/Firewalla.js');
const fc = require('../net2/config.js')
const sclient = require('../util/redis_manager.js').getSubscriptionClient()
const platform = require('../platform/PlatformLoader.js').getPlatform();

const fs = require('fs')
const fsp = fs.promises
const AsyncLock = require('../vendor_lib/async-lock');
const lock = new AsyncLock();

const lockSysPatch = 'LOCK_SYSPATCH'

const assetFilePath = `${f.getHiddenFolder()}/config/assets.d/10_hotfix.lst`
const featureName = 'sys_patch'

// both fields end up in an assets.d line that update_assets.sh splits with eval
const validName = /^[A-Za-z0-9][A-Za-z0-9._+-]*$/
const validRemotePath = /^\/[A-Za-z0-9._~%+\/-]+$/

function isValidPatch(p) {
  return p && typeof p.name == 'string' && validName.test(p.name)
    && typeof p.remotePath == 'string' && validRemotePath.test(p.remotePath)
}

const debPrefix = '/data/patch/deb/'

// a line this sensor writes, see writeAssetsFile() below
function isValidLine(line) {
  const params = line.split(' ')
  if (params.length != 3 || !params[0].startsWith(debPrefix) || params[2] != '644') return false
  return isValidPatch({name: params[0].substring(debPrefix.length), remotePath: params[1]})
}

/* How things work here
 * 1. gets hotfix list from cloudConfig
 * 2. convert the list to hotfix.lst under ~/.firewalla/config/assets.d
 * 3. cronjob invokes update_assets.sh and drop packages under /data/patch/deb/
 * 4. update_assets.sh calls patch_system.sh eventually installs all packages under /data/patch/deb/
 */

class SysPatchSensor extends Sensor {
  async run() {
    // save binded version for removeListener()
    this.eventListener = this.configListener.bind(this)
    await this.removeInvalidAssetsFile()
    this.hookFeature(featureName)
  }

  // a build from before the name/remotePath validation could have written an injected line here.
  // the file outlives the upgrade and the daily cron keeps evaluating it, while writeAssetsFile()
  // only rewrites it when the hotfix list is non-empty, so it survives an empty list and a disabled
  // feature. drop any file holding a line this sensor would never write
  async removeInvalidAssetsFile() {
    const content = await fsp.readFile(assetFilePath, {encoding: 'utf8'}).catch(err => null)
    if (content == null) return
    if (content.split('\n').filter(line => line.length).every(isValidLine)) return

    log.warn('Removing hotfix assets file with invalid entries')
    await fsp.unlink(assetFilePath).catch(err => {
      log.error('Error removing patch file', err)
    })
  }

  configListener(channel, _) {
    if (channel == 'config:updated') {
      // config:updated always published from main, no need to parse message here
      this.checkConfig(fc.getConfig())
    }
  }

  async globalOn() {
    super.globalOn()
    this.checkConfig(fc.getConfig())

    sclient.subscribe('config:updated')
    sclient.on("message", this.eventListener)
  }

  async globalOff() {
    super.globalOff()
    sclient.removeListener("message", this.eventListener)
  }

  checkConfig(config) {
    lock.acquire(lockSysPatch, async() => {
      log.debug('checkConfig')
      const newList = config && config.hotfix
      if (!newList || JSON.stringify(newList) == JSON.stringify(this.listWritten)) return

      await this.writeAssetsFile(newList)
    }).catch(err => {
      log.error(err)
    })
  }

  async writeAssetsFile(list) {
    if (!Array.isArray(list) || !list.length) return

    try {
      if (!this.releaseHash) {
        this.releaseHash = await platform.getReleaseHash()
      }

      const lines = list
        .filter(p => {
          if (!isValidPatch(p)) {
            log.error('Invalid hotfix entry, skipped', p)
            return false
          }
          return p.remotePath.includes(this.releaseHash)
        })
        .map(p => `/data/patch/deb/${p.name} ${p.remotePath} 644\n`)

      log.debug(lines)

      await fsp.writeFile(assetFilePath, lines.join(''))
      this.listWritten = list
    } catch(err) {
      log.error('Error writing patch file', err)
    }
  }
}

module.exports = SysPatchSensor
