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
const dgram = require('dgram');

// arbitrary high port, not expected to have anything listening; the reply (if any) is discarded
const NDP_TRIGGER_PORT = 33434;

let ndpTriggerSocket = null;

function createNDPTriggerSocket() {
  const sock = dgram.createSocket('udp6');
  let dropped = false;
  sock.on('error', (err) => {
    log.warn("NDP trigger socket error, will recreate on next use:", err);
    if (dropped) return;
    dropped = true;
    if (ndpTriggerSocket === sock) ndpTriggerSocket = null;
    sock.close();
  });
  sock.bind();
  return sock;
}

// sending a datagram to the address makes the kernel run neighbor discovery for it, without spawning a process
async function triggerNDP(ipv6) {
  if (!ndpTriggerSocket)
    ndpTriggerSocket = createNDPTriggerSocket();
  await new Promise((resolve) => {
    ndpTriggerSocket.send(Buffer.alloc(0), NDP_TRIGGER_PORT, ipv6, () => resolve());
  });
}

module.exports = {
  triggerNDP
};
