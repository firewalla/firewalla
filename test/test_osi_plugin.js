/*    Copyright 2016-2026 Firewalla Inc.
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

'use strict'

const { expect } = require('chai');

const OSIPlugin = require('../sensor/OSIPlugin.js');
const identityManager = require('../net2/IdentityManager.js');
const hostManager = new (require('../net2/HostManager.js'))();
const rclient = require('../util/redis_manager.js').getRedisClient();

const KEY = 'osi:rules:active:test';

class FakeIdentity {
  constructor(uid, ips, groups = []) { Object.assign(this, { uid, ips, groups }); }
  getUniqueId() { return this.uid; }
  getIPs() { return this.ips; }
  async getTags(type) { return type === 'group' ? this.groups : []; }
}
class FakeWGPeer extends FakeIdentity { static getNamespace() { return 'wg_peer'; } }
class FakeAWGPeer extends FakeIdentity { static getNamespace() { return 'awg_peer'; } }
class FakeVPNProfile extends FakeIdentity { static getNamespace() { return 'vpn_profile'; } }

describe('Test OSIPlugin identity entries', function() {
  const plugin = Object.create(OSIPlugin.prototype);
  let origIdentities, origGetHostsFast, origSadd, added;

  beforeEach(() => {
    added = [];
    origIdentities = identityManager.allIdentities;
    origGetHostsFast = hostManager.getHostsFast;
    origSadd = rclient.saddAsync;
    identityManager.allIdentities = {
      // the same key on both servers, a rule only applies to the peer it names
      wg_peer: { same: new FakeWGPeer('same', ['10.1.0.2/32']) },
      awg_peer: {
        same: new FakeAWGPeer('same', ['10.2.0.2/32']),
        dual: new FakeAWGPeer('dual', ['10.2.0.3/32', 'fd00::3/128', '0.0.0.0/0', '192.168.9.0/24'], ['99']),
      },
      vpn_profile: { ovpn: new FakeVPNProfile('ovpn', ['10.3.0.2']) },
    };
    hostManager.getHostsFast = () => [];
    rclient.saddAsync = async (key, value) => { added.push(value); };
  });

  afterEach(() => {
    identityManager.allIdentities = origIdentities;
    hostManager.getHostsFast = origGetHostsFast;
    rclient.saddAsync = origSadd;
  });

  it('adds the WireGuard or AmneziaWG peer a rule names', async () => {
    await plugin.processRule({ type: 'mac', guids: ['wg_peer:same'] }, KEY);
    expect(added).to.deep.equal(['identity,same,10.1.0.2/32']);
    added = [];
    await plugin.processRule({ type: 'mac', guids: ['awg_peer:same'] }, KEY);
    expect(added).to.deep.equal(['identity,same,10.2.0.2/32']);
  });

  it('skips a deleted peer and an OpenVPN profile', async () => {
    await plugin.processRule({ type: 'mac', guids: ['awg_peer:gone', 'vpn_profile:ovpn'] }, KEY);
    expect(added).to.deep.equal([]);
  });

  it('leaves out addresses the ipv4 ipset cannot take', async () => {
    await plugin.processRule({ type: 'mac', guids: ['awg_peer:dual'] }, KEY);
    expect(added).to.deep.equal(['identity,dual,10.2.0.3/32', 'identity,dual,192.168.9.0/24']);
    added = [];
    await plugin.processRule({ type: 'mac', tag: ['tag:99'] }, KEY);
    expect(added).to.deep.equal(['identityTag,99,dual,10.2.0.3/32', 'identityTag,99,dual,192.168.9.0/24']);
  });
});
