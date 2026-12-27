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

const policyManager = require('../net2/PolicyManager.js');
const HostManager = require('../net2/HostManager.js');

class FakeTarget {
  static defaultPolicy() {
    return { adblock: false, tags: [], monitor: true, vpnClient: { state: false } };
  }
  static removedPolicy(key) { return this.defaultPolicy()[key] }
  constructor(oper) { this.oper = oper }
  getUniqueId() { return 'fake' }
}

describe('PolicyManager removed policy keys', function () {

  it('applies the default of a key applied before and removed now', () => {
    const target = new FakeTarget({ adblock: true, tags: ['3'], family: true });
    const policy = { family: true };
    policyManager._resetRemovedPolicies(target, policy);
    expect(policy).to.eql({ family: true, adblock: false, tags: [] });
  });

  it('forgets a removed key that has no default, leaving it as applied', () => {
    const target = new FakeTarget({ freeradius_server: { enabled: true }, adblock: true });
    const policy = { adblock: true };
    policyManager._resetRemovedPolicies(target, policy);
    expect(policy).to.eql({ adblock: true });
    expect(target.oper).to.not.have.property('freeradius_server');
  });

  it('leaves the keys execute fills in itself', () => {
    const target = new FakeTarget({ monitor: false, ipAllocation: { a: 1 } });
    const policy = {};
    policyManager._resetRemovedPolicies(target, policy);
    expect(policy).to.eql({});
  });

  it('does not reset a key again once it is at its default', () => {
    const target = new FakeTarget({ adblock: false });
    const policy = {};
    policyManager._resetRemovedPolicies(target, policy);
    expect(policy).to.eql({});
  });

  it('does nothing to a key still present', () => {
    const target = new FakeTarget({ adblock: true });
    const policy = { adblock: true };
    policyManager._resetRemovedPolicies(target, policy);
    expect(policy).to.eql({ adblock: true });
  });

  describe('vpnClient on the system', () => {
    it('stops every client the removed policy started, without their settings', () => {
      const applied = { multiClients: [
        { type: 'wireguard', state: true, wireguard: { profileId: 'a', settings: { killSwitch: true } } },
        { type: 'openvpn', state: true, openvpn: { profileId: 'b' } },
      ] };
      expect(HostManager.removedPolicy('vpnClient', applied)).to.eql({ multiClients: [
        { type: 'wireguard', state: false, wireguard: { profileId: 'a' } },
        { type: 'openvpn', state: false, openvpn: { profileId: 'b' } },
      ] });
    });

    it('stops a single client policy', () => {
      const applied = { type: 'wireguard', state: true, wireguard: { profileId: 'a' } };
      expect(HostManager.removedPolicy('vpnClient', applied)).to.eql({ multiClients: [
        { type: 'wireguard', state: false, wireguard: { profileId: 'a' } },
      ] });
    });

    it('gives the same value for its own stop value, so it is applied once', () => {
      const stop = HostManager.removedPolicy('vpnClient', { type: 'wireguard', state: true, wireguard: { profileId: 'a' } });
      expect(HostManager.removedPolicy('vpnClient', stop)).to.eql(stop);
    });

    it('stops a running client the retained policy no longer names', () => {
      const applied = { multiClients: [
        { type: 'wireguard', state: true, wireguard: { profileId: 'a' } },
        { type: 'openvpn', state: true, openvpn: { profileId: 'b', settings: { x: 1 } } },
      ] };
      const value = { multiClients: [ { type: 'wireguard', state: true, wireguard: { profileId: 'a' } } ] };
      // the stop comes first, so it runs before the retained client starts
      expect(HostManager.reconciledPolicy('vpnClient', value, applied)).to.eql({ multiClients: [
        { type: 'openvpn', state: false, openvpn: { profileId: 'b' } },
        { type: 'wireguard', state: true, wireguard: { profileId: 'a' } },
      ] });
      expect(HostManager.reconciledPolicy('vpnClient', { multiClients: [] }, applied).multiClients).to.have.length(2);
    });

    it('leaves a retained policy that names every running client', () => {
      const value = { multiClients: [ { type: 'wireguard', state: false, wireguard: { profileId: 'a' } } ] };
      const applied = { multiClients: [ { type: 'wireguard', state: true, wireguard: { profileId: 'a' } },
        { type: 'openvpn', state: false, openvpn: { profileId: 'b' } } ] };
      expect(HostManager.reconciledPolicy('vpnClient', value, applied)).to.equal(value);
    });

    it('adds the stop through a full apply', () => {
      const target = Object.create(HostManager.prototype);
      target.oper = { vpnClient: { type: 'wireguard', state: true, wireguard: { profileId: 'a' } } };
      target.getUniqueId = () => 'system';
      const policy = { vpnClient: { multiClients: [] } };
      const recordAs = policyManager._resetRemovedPolicies(target, policy);
      expect(policy.vpnClient).to.eql({ multiClients: [ { type: 'wireguard', state: false, wireguard: { profileId: 'a' } } ] });
      // oper keeps the value as the policy holds it, so the next apply of the same value changes nothing
      expect(recordAs.get('vpnClient')).to.eql({ multiClients: [] });
    });

    it('stops running clients when the policy holds null', () => {
      const applied = { type: 'wireguard', state: true, wireguard: { profileId: 'a' } };
      expect(HostManager.reconciledPolicy('vpnClient', null, applied)).to.eql({ multiClients: [
        { type: 'wireguard', state: false, wireguard: { profileId: 'a' } },
      ] });
      expect(HostManager.reconciledPolicy('vpnClient', null, null)).to.equal(null);
    });

    it('falls back to the default for other keys', () => {
      expect(HostManager.removedPolicy('apiInterface', { state: true })).to.eql({ state: false });
    });
  });

  describe('dnsmasq on the system', () => {
    it('clears the name servers a removed policy set', () => {
      const applied = { dnsCaching: true, secondaryDnsServers: ['1.1.1.1'], alternativeDnsServers: [] };
      expect(HostManager.removedPolicy('dnsmasq', applied)).to.eql({ dnsCaching: true, secondaryDnsServers: [] });
    });

    it('settles on the default once the name servers are cleared', () => {
      expect(HostManager.removedPolicy('dnsmasq', { dnsCaching: true, secondaryDnsServers: [] })).to.eql({ dnsCaching: true });
    });

    it('clears a name server the retained policy no longer holds', () => {
      const applied = { secondaryDnsServers: ['1.1.1.1'], alternativeDnsServers: ['8.8.8.8'] };
      const value = { secondaryDnsServers: ['1.1.1.1'] };
      expect(HostManager.reconciledPolicy('dnsmasq', value, applied)).to.eql({ secondaryDnsServers: ['1.1.1.1'], alternativeDnsServers: [] });
      expect(HostManager.reconciledPolicy('dnsmasq', value, { secondaryDnsServers: ['1.1.1.1'] })).to.equal(value);
    });

    it('clears a name server the policy holds as something other than an array, which the handler ignores', () => {
      const applied = { alternativeDnsServers: ['8.8.8.8'] };
      expect(HostManager.reconciledPolicy('dnsmasq', { alternativeDnsServers: null }, applied)).to.eql({ alternativeDnsServers: [] });
    });
  });
});
