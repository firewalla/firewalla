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

const fsp = require('fs').promises;
const crypto = require('crypto');
const log = require('../net2/logger.js')(__filename);
const f = require('../net2/Firewalla.js');
const Hashes = require('./Hashes.js');

const KEY_BYTES = 32;
const KEY_PATTERN = /^[A-Za-z0-9+/]{43}=$/;

// Per-box secret for MAC pseudonyms sent to the cloud. It never leaves the box: not in redis,
// not in support bundles (scripts/techsupport leaves out run/), never logged.
class MacPseudonym {
  constructor(keyFile) {
    this.keyFile = keyFile;
    this.cache = null;   // { key, keyId, ino, mtimeMs }
    this.loading = null;
    this.lastError = null;
  }

  static keyIdOf(key) {
    return crypto.createHash('sha256').update('keyid:').update(key).digest('hex').slice(0, 16);
  }

  // { keyId, pseudonymize(mac) }. Every call stats the key file and re-reads it once replaced, so a key
  // rebuilt by another process is picked up on next use; callers are infrequent (identify, local API)
  async getPseudonymizer() {
    const { key, keyId } = await this._getKey();
    return {
      keyId,
      pseudonymize: (mac) => Hashes.getHmacBase64(key, 'mac:' + mac.toUpperCase()),
    };
  }

  async _getKey() {
    // one check at a time, so concurrent callers in this process agree on the key
    if (!this.loading) {
      this.loading = this._refresh().finally(() => { this.loading = null; });
    }
    return this.loading;
  }

  async _refresh() {
    try {
      const st = await fsp.stat(this.keyFile).catch(err => {
        if (err.code === 'ENOENT') return null;
        throw err;
      });
      if (!st) {
        this.cache = await this._create();
      } else if (!this.cache || this.cache.ino !== st.ino || this.cache.mtimeMs !== st.mtimeMs) {
        this.cache = await this._load();
      }
      this.lastError = null;
      return this.cache;
    } catch (err) {
      // a process that already holds a valid key keeps using it, so its pseudonyms still match the ones the
      // cloud stored (the cloud never sees the key), and retries on next use; only a process without one fails
      if (this.cache) {
        this._logError('Failed to check MAC pseudonym key file, keep the loaded key', err);
        return this.cache;
      }
      this._logError('MAC pseudonym key unavailable', err);
      throw err;
    }
  }

  async _load() {
    let text, st;
    try {
      // stat and content from one descriptor, so the cached inode belongs to the key read
      const fh = await fsp.open(this.keyFile, 'r');
      try {
        st = await fh.stat();
        text = (await fh.readFile('utf8')).trim();
      } finally {
        await fh.close();
      }
    } catch (err) {
      if (err.code === 'ENOENT') return this._create();
      return this._rebuild(`unreadable, ${err.code || err.message}`);
    }
    if (!KEY_PATTERN.test(text))
      return this._rebuild('invalid content');
    return this._entry(Buffer.from(text, 'base64'), st);
  }

  // first key: link() fails with EEXIST instead of replacing a key another process just created
  async _create() {
    const tmp = await this._writeTmp();
    try {
      await fsp.link(tmp.path, this.keyFile);
      log.info('MAC pseudonym key created');
      return this._entry(tmp.key, tmp.st);
    } catch (err) {
      if (err.code !== 'EEXIST') throw err;
      return this._load();
    } finally {
      await fsp.unlink(tmp.path).catch(() => {});
    }
  }

  // replaces an unreadable or invalid key; every pseudonym of this box changes once, like an upgrade.
  // a failed rebuild is logged, once, by _refresh
  async _rebuild(reason) {
    const tmp = await this._writeTmp();
    try {
      await fsp.rename(tmp.path, this.keyFile);
    } catch (err) {
      await fsp.unlink(tmp.path).catch(() => {});
      throw err;
    }
    log.warn(`MAC pseudonym key file ${reason}, rebuilt it, pseudonyms of all devices change`);
    return this._entry(tmp.key, tmp.st);
  }

  async _writeTmp() {
    const key = crypto.randomBytes(KEY_BYTES);
    const path = `${this.keyFile}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
    const fh = await fsp.open(path, 'w', 0o600);
    let st;
    try {
      await fh.writeFile(key.toString('base64') + '\n');
      await fh.sync();
      // link() and rename() keep the inode, so this stat identifies the key file once it is in place
      st = await fh.stat();
      await fh.close();
    } catch (err) {
      // every retry uses a new name, so a failed write (e.g. ENOSPC) must not leave its file behind
      await fh.close().catch(() => {});
      await fsp.unlink(path).catch(() => {});
      throw err;
    }
    return { key, path, st };
  }

  _entry(key, st) {
    return { key, keyId: MacPseudonym.keyIdOf(key), ino: st.ino, mtimeMs: st.mtimeMs };
  }

  // a persistent failure is logged once, not on every identify
  _logError(msg, err) {
    const detail = err.code || err.message;
    if (this.lastError === detail) return;
    this.lastError = detail;
    log.error(msg, detail);
  }
}

// run/, not config/: every techsupport leaves out run/, while an older release's would pack config/
// and leak the key after a rollback
const instance = new MacPseudonym(`${f.getRuntimeInfoFolder()}/mac_pseudonym.key`);

module.exports = {
  MacPseudonym,
  getPseudonymizer: () => instance.getPseudonymizer(),
  // null when the key is unavailable, MacPseudonym has logged why
  getPseudonymizerOrNull: () => instance.getPseudonymizer().catch(() => null),
};
