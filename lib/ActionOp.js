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
'use strict';

const _ = require('lodash');
const ActionOpData = require('./ActionOpData.js');

// the App tags each set/cmd with the user action it belongs to, data.op = {id, name, v, data} (firecommit#3550).
// It is stored in the action history and forwarded to MSP, so only these fields survive: id and name
// as short plain tokens (a name may be a dotted event id), v and data as ActionOpData.sanitize keeps them
const ID = /^[A-Za-z0-9_:-]{1,64}$/;
const NAME = /^[A-Za-z0-9_:.-]{1,64}$/;
const valid = (v, token) => _.isString(v) && token.test(v);

function normalize(data) {
  if (!_.isPlainObject(data) || !_.has(data, 'op')) return data;
  const op = data.op;
  const out = _.omit(data, 'op');
  if (!_.isPlainObject(op) || !valid(op.id, ID)) return out;
  // a name sent but unusable says the op is not what the App meant: drop it whole, never keep it as unnamed
  if (_.has(op, 'name') && !valid(op.name, NAME)) return out;
  out.op = ActionOpData.sanitize(op);
  return out;
}

module.exports = { normalize };
