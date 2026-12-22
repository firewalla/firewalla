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

const morgan = require('morgan');
const { maskKnownIds } = require('../../util/util.js');

// the access log of every FireApi app, by morgan format name; ids in request paths (the box gid) are
// masked as in the rest of the logs
module.exports = function accessLog(name) {
  const format = typeof morgan[name] === 'function' ? morgan[name] : morgan.compile(morgan[name]);
  return morgan((tokens, req, res) => maskKnownIds(format(tokens, req, res)));
};
