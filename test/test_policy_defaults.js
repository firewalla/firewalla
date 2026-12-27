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
'use strict'

const chai = require('chai');
const expect = chai.expect;
const Host = require('../net2/Host.js');
const HostManager = require('../net2/HostManager.js');
const NetworkProfile = require('../net2/NetworkProfile.js');
const Identity = require('../net2/Identity.js');
const Tag = require('../net2/Tag.js');

// the defaults the config import writes for a key the source box does not have, and device teardown applies
describe('policy defaults', function () {
  it('leaves a device, network or identity in QoS', () => {
    for (const cls of [Host, NetworkProfile, Identity, Tag])
      expect(cls.defaultPolicy().qos).to.eql({ state: true });
    expect(HostManager.defaultPolicy().qos).to.eql({ state: false });
  });

  it('stops network monitoring, where a missing state means on', () => {
    expect(Host.defaultPolicy().network_monitor).to.eql({ state: false });
    expect(HostManager.defaultPolicy().network_monitor).to.eql({ state: false });
  });

  it('keeps system service scans on and leaves a scheduled password scan alone', () => {
    expect(HostManager.defaultPolicy().device_service_scan).to.eql(true);
    expect(Host.defaultPolicy().device_service_scan).to.eql(false); // follow the system setting
    expect('weak_password_scan' in HostManager.defaultPolicy()).to.eql(false);
  });

  it('makes FireApi fall back to the monitoring interfaces', () => {
    expect(HostManager.defaultPolicy().apiInterface).to.eql({ state: false });
  });

  it('has no default for a key the box mode sets or one that writes itself back', () => {
    const d = HostManager.defaultPolicy();
    expect('enhancedSpoof' in d).to.eql(false);
    expect('vpn' in d).to.eql(false);
  });

  it('clears the ssid config of a group', () => {
    expect(Tag.defaultPolicy().ssidPSK).to.eql({});
  });

  it('has no adblock_ext default, applying one reloads the lists from the cloud', () => {
    expect('adblock_ext' in HostManager.defaultPolicy()).to.eql(false);
  });

  it('clears timers on every class and leaves dapAdmin to fwdap', () => {
    for (const cls of [Host, NetworkProfile, Identity, HostManager]) {
      const d = cls.defaultPolicy();
      // fwdap resolves an unset dapAdmin from group, network and system, PurposeRulePlugin would resume the rules
      expect('dapAdmin' in d).to.eql(false);
      expect(d.qosTimer).to.eql({});
      expect(d.aclTimer).to.eql({});
      expect(d.ssidTags).to.eql([]);
    }
  });
});
