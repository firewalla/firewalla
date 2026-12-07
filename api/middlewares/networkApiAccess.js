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

const log = require('../../net2/logger.js')(__filename);
const sysManager = require('../../net2/SysManager.js');
const networkProfileManager = require('../../net2/NetworkProfileManager.js');
const { getPeerIP } = require('../lib/clientIP.js');

// Keyed on the source, so a client on a disabled network is refused on every box IP and port.
// Sources outside the monitored networks (loopback, the relay, WAN) are always allowed.
module.exports = function networkApiAccess(req, res, next) {
  const ip = getPeerIP(req);
  const intf = sysManager.getInterfaceViaIP(ip);
  const profile = intf && intf.uuid && networkProfileManager.getNetworkProfile(intf.uuid);
  if (profile && profile.policy.apiAccess && profile.policy.apiAccess.enabled === false) {
    log.verbose(`API access denied for ${ip} on network ${intf.uuid}`);
    res.status(403).json({ code: 'access_denied', error: 'API access is disabled on this network' });
    return;
  }
  next();
};
