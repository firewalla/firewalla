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

const expect = require('chai').expect;
const NTPRedirectPlugin = require('../sensor/NTPRedirectPlugin.js');

// output taken from chronyc -c sources / authdata on a box, one unreachable NTS source included
const SOURCES = [
  '^,?,2606:4700:f1::1,0,10,0,-,+0.000000000,+0.000000000,0.000000000',
  '^,+,185.125.190.122,2,10,377,873,0.003198273,0.002807556,0.134077385',
  '^,*,91.189.91.112,2,10,377,872,0.005450252,0.005059528,0.136018425',
].join('\n') + '\n';
const AUTHDATA = [
  '2606:4700:f1::1,NTS,0,0,0,4294967295,10,0,0,0',
  '185.125.190.122,NTS,3,30,128,38940,0,0,8,64',
  '91.189.91.112,-,0,0,0,0,0,0,0,0',
].join('\n') + '\n';

describe('NTPRedirectPlugin time source', () => {
  it('picks the selected source only', () => {
    expect(NTPRedirectPlugin.selectedSource(SOURCES)).to.equal('91.189.91.112');
  });

  it('has no selected source before chrony syncs', () => {
    expect(NTPRedirectPlugin.selectedSource(SOURCES.replace(',*,', ',+,'))).to.equal(null);
    expect(NTPRedirectPlugin.selectedSource('')).to.equal(null);
    expect(NTPRedirectPlugin.selectedSource(undefined)).to.equal(null);
  });

  it('reads the mode of the given address, not of the other NTS rows', () => {
    expect(NTPRedirectPlugin.sourceIsNts(AUTHDATA, '185.125.190.122')).to.equal(true);
    expect(NTPRedirectPlugin.sourceIsNts(AUTHDATA, '91.189.91.112')).to.equal(false);
    expect(NTPRedirectPlugin.sourceIsNts(AUTHDATA, '1.2.3.4')).to.equal(false);
  });
});

describe('NTPRedirectPlugin custom servers', () => {
  const config = { nts: { servers: ['time.cloudflare.com'] }, ntp: { servers: ['ntp.ubuntu.com'] } };
  const unset = () => ({ nts: { mode: 'default', servers: [] }, ntp: { mode: 'default', servers: [] } });
  const merge = (change, stored = unset()) => NTPRedirectPlugin.mergeSettings(stored, change, config);
  const rejected = (change, stored) => {
    try {
      merge(change, stored);
    } catch (err) {
      return err.code === 400;
    }
    return false;
  };

  it('takes host names in both lists and IPv4 in the NTP list only', () => {
    for (const name of ['a', 'nts.invalid', 'Time-1.Example.com', '1.pool.ntp.org']) {
      expect(NTPRedirectPlugin.isServerName(name), name).to.equal(true);
    }
    for (const name of ['', '-a.com', 'a.com-', 'a.com.', 'a..b', 'a_b.com', 'a b', 'a;reboot', 'a.com\n',
      '1.2.3.4', '999.1.1.1', 'fe80::1', `${'a'.repeat(64)}.com`, `${'a.'.repeat(127)}a`, 1, null]) {
      expect(NTPRedirectPlugin.isServerName(name), String(name)).to.equal(false);
    }
    expect(merge({ ntp: { servers: ['192.168.1.2'] } }).ntp.servers).to.deep.equal(['192.168.1.2']);
    expect(rejected({ nts: { servers: ['192.168.1.2'] } })).to.equal(true);
    expect(rejected({ ntp: { servers: ['999.1.1.1'] } })).to.equal(true);
    expect(rejected({ ntp: { servers: [['1.2.3.4']] } })).to.equal(true);
  });

  it('merges a partial change and tolerates an echoed defaultServers', () => {
    const stored = { nts: { mode: 'custom', servers: ['a.com'] }, ntp: { mode: 'default', servers: ['b.com'] } };
    expect(merge({ ntp: { mode: 'custom', defaultServers: ['x'] } }, stored)).to.deep.equal(
      { nts: { mode: 'custom', servers: ['a.com'] }, ntp: { mode: 'custom', servers: ['b.com'] } });
    expect(stored.ntp.mode).to.equal('default');
  });

  it('rejects malformed values and unknown fields', () => {
    for (const change of [null, [], 'x', { nts: null }, { nts: [] }, { other: {} }, { nts: { other: 1 } },
      { nts: { mode: 'Custom' } }, { nts: { servers: 'a.com' } }, { nts: { servers: ['a', 'b', 'c', 'd', 'e'] } },
      JSON.parse('{"__proto__": {}}')]) {
      expect(rejected(change), JSON.stringify(change)).to.equal(true);
    }
  });

  it('allows one effective list to be empty but not both', () => {
    expect(rejected({ nts: { mode: 'custom' } })).to.equal(false);
    expect(rejected({ ntp: { mode: 'custom' } })).to.equal(false);
    expect(rejected({ nts: { mode: 'custom' }, ntp: { mode: 'custom' } })).to.equal(true);
  });

  it('uses the custom list only under custom mode', () => {
    const settings = { nts: { mode: 'custom', servers: ['a.com'] }, ntp: { mode: 'default', servers: ['b.com'] } };
    expect(JSON.stringify(NTPRedirectPlugin.effectiveServers(settings, config))).to.equal(
      '{"servers":["a.com"],"plain":["ntp.ubuntu.com"]}');
    expect(NTPRedirectPlugin.effectiveServers(unset(), {})).to.deep.equal({ servers: [], plain: [] });
  });
});
