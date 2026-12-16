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

const Queue = require('bee-queue');
const lua = require('bee-queue/lib/lua');

// bee-queue runs its Lua scripts by hash and loads them only when a queue is created. Redis keeps
// loaded scripts in memory only, so after a redis restart every script call (saving a job, the
// stalled job check) fails with NOSCRIPT. This queue then loads the scripts again and runs the
// script once more. Redis runs nothing when it answers NOSCRIPT, so no script runs twice.
class BeeQueue extends Queue {
  _evalScript(...args) {
    return super._evalScript(...args).catch((err) => {
      if (err.code !== 'NOSCRIPT') throw err;
      // calls that find the scripts missing at the same time share one reload
      if (!this.scriptReload)
        this.scriptReload = this._commandable().then(client => lua.buildCache(client))
          .finally(() => { this.scriptReload = null; });
      return this.scriptReload.then(() => super._evalScript(...args));
    });
  }
}

module.exports = BeeQueue;
