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

const Monitorable = require('../net2/Monitorable.js');
const VPNClient = require('../extension/vpnclient/VPNClient.js');
const VirtWanGroup = require('../net2/VirtWanGroup.js');
const iptc = require('../control/IptablesControl.js');
const Dnsmasq = require('../extension/dnsmasq/dnsmasq.js');

const VWG_UUID = '1b4e28ba-2fa1-41d2-883f-0016d3cca427';

class FakeDevice extends Monitorable {
  static getClassName() { return 'FakeDevice' }
  static async ensureCreateEnforcementEnv() { }
  getUniqueId() { return 'fake' }
  getGUID() { return 'fake' }
  getVPNClientRules() { return [] }
  getVPNClientTagPath() { return '/nonexistent/fake.conf' }
  getVPNClientTagEntry() { return '' }
}

describe('Test Monitorable.vpnClient profileId check', function() {
  const stubbed = [];
  let envIds, ruleBatches, device;

  function stub(object, name, replacement) {
    stubbed.push([object, name, object[name]]);
    object[name] = replacement;
  }

  before(() => {
    stub(VPNClient, 'ensureCreateEnforcementEnv', async (id) => { envIds.push(id) });
    stub(VirtWanGroup, 'ensureCreateEnforcementEnv', async (id) => { envIds.push(id) });
    stub(iptc, 'addRuleBatch', async (rules, operation) => { ruleBatches.push(operation) });
    stub(Dnsmasq.prototype, 'writeConfig', async () => { });
    stub(Dnsmasq.prototype, 'scheduleRestartDNSService', () => { });
  });
  after(() => {
    for (const [object, name, original] of stubbed)
      object[name] = original;
  });
  beforeEach(() => {
    envIds = [];
    ruleBatches = [];
    // skip the constructor, it subscribes to redis
    device = Object.create(FakeDevice.prototype);
  });

  for (const profileId of [';touch /tmp/a', 'VWG:;id', 42]) {
    it(`ignores a stored ${JSON.stringify(profileId)}`, async () => {
      await device.vpnClient({ state: true, profileId });
      expect(envIds).to.be.empty;
      expect(ruleBatches).to.be.empty;
    });
  }

  it('applies a VPN profile id and a VPN group id', async () => {
    await device.vpnClient({ state: true, profileId: 'vpn_1' });
    await device.vpnClient({ state: true, profileId: `VWG:${VWG_UUID}` });
    expect(envIds).to.deep.equal(['vpn_1', VWG_UUID]);
    expect(ruleBatches).to.include('-A');
  });

  it('removes the rules of the previous profile when the new id is invalid', async () => {
    await device.vpnClient({ state: true, profileId: 'vpn_1' });
    ruleBatches = [];
    await device.vpnClient({ state: true, profileId: ';id' });
    expect(ruleBatches).to.deep.equal(['-D', '-D']);
    expect(envIds).to.deep.equal(['vpn_1']);
  });
});

describe('Test OSIPlugin.hasValidProfileId', function() {
  const OSIPlugin = require('../sensor/OSIPlugin.js');
  const hasValidProfileId = (vpnClient) => Boolean(OSIPlugin.prototype.hasValidProfileId({ policy: { vpnClient } }));

  it('skips a stored invalid profileId, so it cannot abort the pool refresh', () => {
    for (const profileId of [42, ['vpn'], ';id', 'VWG:;id', '', undefined])
      expect(hasValidProfileId({ state: true, profileId }), JSON.stringify(profileId)).to.be.false;
  });

  it('takes an enabled VPN profile or VPN group', () => {
    expect(hasValidProfileId({ state: true, profileId: 'vpn_1' })).to.be.true;
    expect(hasValidProfileId({ state: true, profileId: `VWG:${VWG_UUID}` })).to.be.true;
    expect(hasValidProfileId({ state: false, profileId: 'vpn_1' })).to.be.false;
  });
});
