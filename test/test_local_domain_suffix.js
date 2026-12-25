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
const proxyquire = require('proxyquire');

const { isLocalDomainSuffixValid, getLocalDomainSuffix, isReservedLocalHostname } = require('../util/util.js');

// a suffix that turns the one-line dnsmasq directive into three
const INJECTION = 'lan\naddress=/inject.test/1.2.3.4\n#';

describe('isLocalDomainSuffixValid', () => {

  it('should accept the suffixes people actually set', () => {
    for (const suffix of ['lan', 'home.lan', 'home.arpa', 'my-home.lan', 'UPPER.LAN', 'x_y.lan', 'a'.repeat(63)])
      expect(isLocalDomainSuffixValid(suffix), suffix).to.be.true;
  });

  it('should reject anything that could add a dnsmasq directive', () => {
    const cases = [
      INJECTION,
      'lan\rdhcp-script=/tmp/x.sh',
      'lan\nscript-arp',
      'lan/127.0.0.1#33333\nserver=/#/8.8.8.8',
      'lan conf-file=/etc/shadow',
      'lan#comment',
      'lan\tx',
      'lan/x',
      '/',
      'lan\0x',
    ];
    for (const suffix of cases)
      expect(isLocalDomainSuffixValid(suffix), JSON.stringify(suffix)).to.be.false;
  });

  it('should reject the lengths dnsmasq itself refuses to parse', () => {
    // verified against the box dnsmasq binary: a 64-character label and a 359-character
    // name both fail `dnsmasq --test`, which would stop the DNS service from starting
    expect(isLocalDomainSuffixValid('a'.repeat(64))).to.be.false;
    expect(isLocalDomainSuffixValid(new Array(40).fill('abcdefgh').join('.'))).to.be.false;
    expect(isLocalDomainSuffixValid(`${'a'.repeat(63)}.${'b'.repeat(63)}.${'c'.repeat(63)}.${'d'.repeat(63)}`)).to.be.false;
  });

  it('should reject empty labels and non-strings', () => {
    for (const suffix of ['', '.', '..', 'a..b', '.lan', 'lan.'])
      expect(isLocalDomainSuffixValid(suffix), JSON.stringify(suffix)).to.be.false;
    for (const suffix of [undefined, null, 42, {}, ['lan'], true])
      expect(isLocalDomainSuffixValid(suffix), String(suffix)).to.be.false;
  });
});

describe('isReservedLocalHostname', () => {

  it('should match localhost as the first label and the box own name', () => {
    for (const alias of ['localhost', 'localhost.foo', 'fire.walla', 'overlay.fire.walla'])
      expect(isReservedLocalHostname(alias), alias).to.be.true;
  });

  it('should not match other names', () => {
    for (const alias of ['fire', 'firewalla', 'fire.walla2', 'myfire.walla', 'foo.localhost', 'mylocalhost', 'wpad', 'isatap'])
      expect(isReservedLocalHostname(alias), alias).to.be.false;
  });
});

describe('getLocalDomainSuffix', () => {

  it('should keep a usable suffix as the hosts file would spell it', () => {
    expect(getLocalDomainSuffix('lan')).to.equal('lan');
    expect(getLocalDomainSuffix('home.lan')).to.equal('home.lan');
    // the same canonicalization Host.hostsFileEntries applies, so both agree on one name
    expect(getLocalDomainSuffix('home.arpa.')).to.equal('home.arpa');
    expect(getLocalDomainSuffix('a..b')).to.equal('a.b');
    expect(getLocalDomainSuffix('UPPER.LAN')).to.equal('upper.lan');
  });

  it('should strip anything that could add a dnsmasq directive', () => {
    for (const stored of [INJECTION, 'lan\nscript-arp\ndhcp-script=/tmp/x.sh', 'lan conf-file=/etc/shadow'])
      expect(getLocalDomainSuffix(stored)).to.satisfy(isLocalDomainSuffixValid);
  });

  // SysManager compares a query against `.${localDomainSuffix}` to keep local lookups out of
  // flow records, so it has to agree with the name the hosts file actually serves
  it('should return a suffix that is already lowercased for the SysManager comparison', () => {
    for (const stored of ['UPPER.LAN', 'Home.Lan', 'home.arpa.'])
      expect(getLocalDomainSuffix(stored)).to.equal(getLocalDomainSuffix(stored).toLowerCase());
    expect(`bedroom.${getLocalDomainSuffix('a'.repeat(64))}`).to.equal('bedroom.lan');
  });

  it('should fall back to lan when nothing usable is left', () => {
    for (const stored of ['a'.repeat(64), '', '   ', '/', undefined, null, 42, {}])
      expect(getLocalDomainSuffix(stored), JSON.stringify(stored)).to.equal('lan');
  });
});

// LocalDomainSensor with redis and every box-facing module stubbed. What the dnsmasq config
// file is given is recorded instead of written
function loadSensor(stored) {
  const redis = {};
  if (stored !== undefined)
    redis['local:domain:suffix'] = stored;
  redis['local:domain:no_forward'] = 'true';
  const written = [];
  const unlinked = [];
  const logged = [];
  const LocalDomainSensor = proxyquire('../sensor/LocalDomainSensor.js', {
    './Sensor.js': { Sensor: class { constructor(config) { this.config = config; } hookFeature() {} }, '@noCallThru': true },
    '../net2/Firewalla.js': { getUserConfigFolder: () => '/tmp/fw-test-12011/config', getRuntimeInfoFolder: () => '/tmp/fw-test-12011/run', '@noCallThru': true },
    '../net2/logger.js': Object.assign(() => ({
      info: () => {}, warn: () => {}, debug: () => {}, verbose: () => {},
      error: (...args) => logged.push(args.join(' ')),
    }), { '@noCallThru': true }),
    '../net2/Constants.js': require('../net2/Constants.js'),
    '../net2/HostManager.js': Object.assign(class { getHostsAsync() { return []; } }, { '@noCallThru': true }),
    '../extension/dnsmasq/dnsmasq.js': Object.assign(class {
      writeConfig(path, content) { written.push({ path, content }); return Promise.resolve(); }
      scheduleRestartDNSService() {}
    }, { '@noCallThru': true }),
    '../sensor/SensorEventManager.js': { getInstance: () => ({ on: () => {} }), '@noCallThru': true },
    '../net2/config.js': { isFeatureOn: () => true, getConfig: () => ({}), '@noCallThru': true },
    '../util/redis_manager.js': { getRedisClient: () => ({ getAsync: async (key) => redis[key] || null }), '@noCallThru': true },
    'child-process-promise': { execFile: async () => ({ stdout: '' }), '@noCallThru': true },
    // promisifyAll runs over this, so the stub carries callback-style methods, not Async ones
    'fs': {
      unlink: (path, cb) => { unlinked.push(path); cb(null); },
      writeFile: (path, content, cb) => { written.push({ path, content }); cb(null); },
      '@noCallThru': true,
    },
  });
  const sensor = new LocalDomainSensor({});
  sensor.localDomainSuffixUpdate = async () => {};
  return { sensor, written, unlinked, logged };
}

const directive = (written) => {
  const entry = written.find(w => w.path.endsWith('local_domain_block.conf'));
  return entry && entry.content;
};

describe('LocalDomainSensor local domain block config', () => {

  it('should serve a usable name when the stored suffix is not a domain name', async () => {
    const { sensor, written, logged } = loadSensor(INJECTION);
    await sensor.updateLocalDomainBlockConf();
    // one directive, and the name in it is the same one the hosts file would use
    expect(directive(written)).to.equal(`server-uhigh=/${getLocalDomainSuffix(INJECTION)}/127.0.0.1#33333`);
    expect(directive(written).split('\n')).to.have.lengthOf(1);
    expect(logged.join('\n')).to.match(/Stored local domain suffix is not usable/);
  });

  it('should write a valid multi-label suffix unchanged', async () => {
    const { sensor, written, logged } = loadSensor('home.lan');
    await sensor.updateLocalDomainBlockConf();
    expect(directive(written)).to.equal('server-uhigh=/home.lan/127.0.0.1#33333');
    expect(logged).to.be.empty;
  });

  it('should use lan when nothing is stored', async () => {
    const { sensor, written, logged } = loadSensor(undefined);
    await sensor.updateLocalDomainBlockConf();
    expect(directive(written)).to.equal('server-uhigh=/lan/127.0.0.1#33333');
    expect(logged).to.be.empty;
  });

  it('should never let the config hold more than the one directive', async () => {
    for (const stored of [INJECTION, 'lan\nscript-arp\ndhcp-script=/tmp/x.sh', 'a'.repeat(64), 'lan conf-file=/etc/shadow']) {
      const { sensor, written } = loadSensor(stored);
      await sensor.updateLocalDomainBlockConf();
      const written_directive = directive(written);
      expect(written_directive.split('\n'), stored).to.have.lengthOf(1);
      expect(written_directive).to.match(/^server-uhigh=\/[a-z0-9_.-]+\/127\.0\.0\.1#33333$/);
    }
  });
});
