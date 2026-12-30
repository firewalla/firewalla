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

const chai = require('chai');
const expect = chai.expect;
// no noPreserveCache(): it evicts the proxied module's dependencies from require.cache,
// which leaves other test files running against half-reloaded modules
const proxyquire = require('proxyquire').noCallThru();

const DNSMASQ_DIR = '/tmp/firewalla/dnsmasq';
const logger = () => ({ info: () => {}, warn: () => {}, error: () => {}, debug: () => {} });
const sem = { getInstance: () => ({ on: () => {}, sendEventToFireMain: () => {} }) };
const extensionManager = { registerExtension: () => {}, onSet: () => {}, onGet: () => {}, onCmd: () => {}, _precedeRecord: async () => {} };
const constants = { DNS_DEFAULT_WAN_TAG: 'wan', STATE_EVENT_DNS_SERVICE: 'dns_service' };

function makeBaseSensor() {
  return class {
    constructor(config) {
      this.config = config || {};
    }
    hookFeature() {}
    async globalOn() {}
    async globalOff() {}
  };
}

function makeFsMock() {
  return {
    unlink(path, cb) {
      cb(null);
    }
  };
}

function loadBase() {
  return proxyquire('../sensor/base/DnsServicePluginBase.js', {
    '../Sensor.js': { Sensor: makeBaseSensor() },
    '../ExtensionManager.js': extensionManager,
    '../../net2/logger.js': logger,
    '../../net2/NetworkProfileManager.js': { getNetworkProfile: () => null },
    '../../net2/NetworkProfile.js': { getDnsmasqConfigDirectory: () => '/tmp/dns' },
    '../../net2/TagManager.js': { tagUidExists: async () => true },
    '../../net2/IdentityManager.js': { getIdentityByGUID: () => null },
    '../../net2/Constants.js': constants,
    '../../net2/config.js': { isFeatureOn: () => true, disableDynamicFeature: async () => {} },
    fs: makeFsMock(),
    '../../extension/dnsmasq/dnsmasq.js': class {
      async writeConfig() {}
      scheduleRestartDNSService() {}
    }
  });
}

function loadHealthMixin(stateEvents = []) {
  return proxyquire('../sensor/base/HealthCheckMixin.js', {
    '../../net2/logger.js': logger,
    '../../net2/Constants.js': constants,
    '../../event/EventRequestApi.js': {
      addStateEvent: async (stateType, stateKey, stateValue, labels) => {
        stateEvents.push({ stateType, stateKey, stateValue, labels });
      }
    }
  });
}

function initPlugin(plugin, featureName) {
  plugin._initServiceState(featureName, DNSMASQ_DIR);
  plugin.featureSwitch = true;
  return plugin;
}

describe('DNS service config resilience', () => {
  it('should emit a distinct disabled DNS service state value', async () => {
    const stateEvents = [];
    const DNSCryptPlugin = proxyquire('../sensor/DNSCryptPlugin.js', {
      '../net2/logger.js': logger,
      './base/DnsServicePluginBase.js': loadBase(),
      './base/HealthCheckMixin.js': loadHealthMixin(stateEvents),
      './ExtensionManager.js': extensionManager,
      '../sensor/SensorEventManager.js': sem,
      '../net2/Firewalla.js': { getUserConfigFolder: () => '/tmp/firewalla' },
      '../net2/IdentityManager.js': { isIdentity: () => false, getGUID: () => null, getIdentityByGUID: () => null },
      'child-process-promise': { exec: async () => ({}) },
      '../util/scheduler': { UpdateJob: class { constructor(fn) { this.fn = fn; } async exec(...args) { return this.fn(...args); } } },
      '../util/DNSUpstreamHealthCheck.js': {},
      '../net2/config.js': { isFeatureOn: () => true, disableDynamicFeature: async () => {} },
      '../extension/dnscrypt/dnscrypt': {
        getSettings: async () => ({ killSwitch: true }),
        getLocalServer: () => '127.0.0.1#8854',
        getLocalPort: () => 8854,
        stop: async () => {},
        start: async () => {},
        restart: async () => {},
        prepareConfig: async () => false,
        getServers: async () => [],
        getCustomizedServers: async () => [],
        getAllServerNames: async () => [],
        setServers: async () => {},
        updateSettings: async () => {},
        resetSettings: async () => {}
      }
    });

    const plugin = initPlugin(new DNSCryptPlugin({}), 'doh');
    await plugin.emitHealthState({
      healthy: true,
      enabled: false,
      bypassActive: false,
      reason: 'feature_disabled',
      target: ''
    });

    expect(stateEvents).to.have.lengthOf(1);
    expect(stateEvents[0].stateType).to.equal('dns_service');
    expect(stateEvents[0].stateKey).to.equal('doh');
    expect(stateEvents[0].stateValue).to.equal(2);
    expect(stateEvents[0].labels.error_value).to.equal(1);
  });

  it('should reload Family Protect servers from persisted config when refresh config omits servers', async () => {
    const FamilyProtectPlugin = proxyquire('../sensor/FamilyProtectPlugin.js', {
      '../net2/logger.js': logger,
      './base/DnsServicePluginBase.js': loadBase(),
      './base/HealthCheckMixin.js': loadHealthMixin(),
      './ExtensionManager.js': extensionManager,
      '../sensor/SensorEventManager.js': sem,
      '../net2/Firewalla.js': { getUserConfigFolder: () => '/tmp/firewalla', getBoneInfoAsync: async () => null },
      '../net2/IdentityManager.js': { isIdentity: () => false, getGUID: () => null, getIdentityByGUID: () => null },
      '../util/redis_manager.js': {
        getRedisClient: () => ({
          getAsync: async () => JSON.stringify({ killSwitch: false, servers: ['9.9.9.9'] }),
          setAsync: async () => {},
          unlinkAsync: async () => {}
        })
      },
      '../net2/config.js': { isFeatureOn: () => true, disableDynamicFeature: async () => {} },
      '../util/scheduler': { UpdateJob: class { constructor(fn) { this.fn = fn; } async exec(...args) { return this.fn(...args); } } },
      '../util/DNSUpstreamHealthCheck.js': {}
    });

    const plugin = initPlugin(new FamilyProtectPlugin({}), 'family_protect');

    plugin.applyFamilyConfig({ servers: ['1.1.1.1'] });
    expect(await plugin.getEffectiveFamilyServers()).to.deep.equal(['1.1.1.1']);

    plugin.applyFamilyConfig({ killSwitch: false });
    expect(await plugin.getEffectiveFamilyServers()).to.deep.equal(['9.9.9.9']);
  });

  function loadFamily({ stored = null, bone = null, writes = [], warnings = [] } = {}) {
    const FamilyProtectPlugin = proxyquire('../sensor/FamilyProtectPlugin.js', {
      '../net2/logger.js': () => Object.assign(logger(), { warn: (msg) => warnings.push(msg) }),
      './base/DnsServicePluginBase.js': loadBase(),
      './base/HealthCheckMixin.js': loadHealthMixin(),
      './ExtensionManager.js': extensionManager,
      '../sensor/SensorEventManager.js': sem,
      '../net2/Firewalla.js': { getUserConfigFolder: () => '/tmp/firewalla', getBoneInfoAsync: async () => bone },
      '../net2/IdentityManager.js': { isIdentity: () => false, getGUID: () => null, getIdentityByGUID: () => null },
      '../util/redis_manager.js': {
        getRedisClient: () => ({
          getAsync: async () => stored && JSON.stringify(stored),
          setAsync: async (key, value) => writes.push(JSON.parse(value))
        })
      },
      '../net2/config.js': { isFeatureOn: () => true },
      '../util/scheduler': {},
      '../util/DNSUpstreamHealthCheck.js': {}
    });
    return initPlugin(new FamilyProtectPlugin({}), 'family_protect');
  }

  const invalidServers = ['dns.example.com', '1.1.1.3:53', '[fd00::1]:53', '1.1.1.3#0', '1.1.1.3#65536', '1.1.1.3#',
    'fe80::1%br0', '1.1.1.3\naddress=/example.test/192.0.2.1', '/example.test/192.0.2.1', '1.1.1.3\u0000x', 0, false, 53, {}];

  it('should refuse to save a Family Protect server that is not an IP with an optional port', async () => {
    const writes = [];
    const plugin = loadFamily({ writes });
    for (const servers of [...invalidServers.map(s => ['1.1.1.3', s]), '1.1.1.3', {}, false, 0, '']) {
      const error = await plugin.setFamilyConfig({ servers }).then(() => null, (err) => err);
      expect(error && error.message, JSON.stringify(servers)).to.equal('Invalid family DNS server');
    }
    expect(writes).to.have.lengthOf(0);

    for (const servers of [['1.1.1.3', '1.0.0.3#53', 'fd00::1#65535', '', null], [], null])
      await plugin.setFamilyConfig({ servers });
    expect(writes).to.have.lengthOf(3);
  });

  it('should ignore invalid stored, event and cloud Family Protect servers', async () => {
    const warnings = [];
    const stored = loadFamily({ stored: { servers: [...invalidServers, '', null, '9.9.9.9'] }, warnings });
    expect((await stored.getFamilyConfig()).servers).to.deep.equal(['9.9.9.9']);
    await stored.getFamilyConfig();
    expect(warnings).to.have.lengthOf(invalidServers.length);

    stored.applyFamilyConfig({ servers: ['/example.test/192.0.2.1', '1.1.1.3#53'] });
    expect(await stored.familyDnsAddr()).to.deep.equal(['1.1.1.3#53']);
    stored.applyFamilyConfig({ servers: ['dns.example.com'] });
    expect(await stored.familyDnsAddr()).to.deep.equal(['9.9.9.9']);

    const bone = (familymode) => ({ config: { dns: { familymode } } });
    const cloud = loadFamily({ stored: { servers: ['dns.example.com'] }, bone: bone(['bad', '1.1.1.3']) });
    expect(await cloud.familyDnsAddr()).to.deep.equal(['1.1.1.3']);
    expect(await loadFamily({ bone: bone(['bad']) }).familyDnsAddr()).to.deep.equal(['8.8.8.8']);
  });

  it('should ignore malformed Unbound redis entries and keep defaults', async () => {
    const unbound = proxyquire('../extension/unbound/unbound.js', {
      '../../net2/logger': logger,
      '../../util/redis_manager': {
        getRedisClient: () => ({
          hgetallAsync: async () => ({
            upstream: '"tcp"',
            dnssec: 'not-json',
            killSwitch: 'false'
          })
        })
      },
      'child-process-promise': { exec: async () => ({}) },
      '../../net2/Firewalla.js': { getFirewallaHome: () => '/tmp/firewalla', getRuntimeInfoFolder: () => '/tmp/runtime' },
      '../../util/DNSUpstreamHealthCheck.js': { createCacheFlusher: () => async () => {} },
      '../../util/util.js': { fileRemove: async () => {} },
      mustache: { render: () => '' },
      '../vpnclient/VPNClient': { getRouteMarkKey: () => 'mark' },
      '../../net2/VirtWanGroup.js': { getRouteMarkKey: () => 'mark' },
      '../../net2/Constants.js': { ACL_VIRT_WAN_GROUP_PREFIX: 'VWG:' }
    });

    const config = await unbound.getConfig();
    expect(config).to.deep.include({
      upstream: 'tcp',
      dnssec: true,
      killSwitch: false
    });
  });
});
