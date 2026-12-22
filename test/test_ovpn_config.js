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
const fs = require('fs');
const os = require('os');
const path = require('path');

const OvpnConfig = require('../extension/vpnclient/OvpnConfig.js');

function names(entries) {
  return entries.map(e => e.kind === 'connection' ? ['connection', names(e.children)] : e.name);
}

function errorKinds(text) {
  return OvpnConfig.parse(text).errors.map(e => e.kind);
}

function filtered(text) {
  const parsed = OvpnConfig.parse(text);
  expect(parsed.errors).to.eql([]);
  return OvpnConfig.filterUnsafe(parsed.entries);
}

const PEM = '-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUQ\n-----END CERTIFICATE-----';

describe('OvpnConfig.parse', () => {
  it('tokenizes quotes, escapes, comments and a leading --', () => {
    const {entries, errors} = OvpnConfig.parse([
      'client',
      '  --remote "vpn example" 1194 # comment',
      "auth-user-pass 'a\\b'",
      'setenv a\\ b c\\"d',
      '\\# escaped comment start is still a comment',
      '; comment',
      'verb "3"x',
    ].join('\n'));
    expect(errors).to.eql([]);
    expect(entries.map(e => [e.name, e.args])).to.eql([
      ['client', []],
      ['remote', ['vpn example', '1194']],
      ['auth-user-pass', ['a\\b']],
      ['setenv', ['a b', 'c"d']],
      ['verb', ['3', 'x']],
    ]);
  });

  it('keeps -- when the token is only two characters', () => {
    expect(OvpnConfig.parse('--').entries[0].name).to.equal('--');
  });

  it('skips a UTF-8 BOM and a trailing CR', () => {
    const {entries, errors} = OvpnConfig.parse('\uFEFFclient\r\ndev tun\r\n');
    expect(errors).to.eql([]);
    expect(entries.map(e => [e.name, e.args])).to.eql([['client', []], ['dev', ['tun']]]);
  });

  it('opens inline blocks from a quoted, indented or -- prefixed single token', () => {
    const {entries, errors} = OvpnConfig.parse(`"<ca>"\n${PEM}\n</ca>\n  <cert>\nx\n</cert>\n--<key>\ny\n</key>\n<tls-auth> 1\n`);
    expect(errors).to.eql([]);
    expect(entries.map(e => [e.kind, e.name])).to.eql([
      ['inline', 'ca'], ['inline', 'cert'], ['inline', 'key'], ['option', '<tls-auth>']]);
    expect(entries[0].body).to.eql(PEM.split('\n'));
  });

  it('closes an inline block the way openvpn 2.4+ does', () => {
    for (const close of ['  </ca>', '\t</ca>', '</ca>x']) {
      const {entries, errors} = OvpnConfig.parse(`<ca>\n${PEM}\n${close}\ndown /tmp/x\n`);
      expect(errors, close).to.eql([]);
      expect(names(entries), close).to.eql(['ca', 'down']);
    }
  });

  it('refuses any other body line starting with </', () => {
    expect(errorKinds(`<ca>\n${PEM}\n</cert>\n</ca>\n`)).to.eql(['inline-close-tag']);
    expect(errorKinds(`<ca>\n  </connection>\n</ca>\n`)).to.eql(['inline-close-tag']);
  });

  it('parses <connection> bodies recursively, nested inline blocks included', () => {
    const {entries, errors} = OvpnConfig.parse(`<connection>\nremote a 1194\n<ca>\n${PEM}\n</ca>\ndown /tmp/x\n</connection>\n`);
    expect(errors).to.eql([]);
    expect(names(entries)).to.eql([['connection', ['remote', 'ca', 'down']]]);
    expect(errorKinds(`<connection>\n<ca>\n</cert>\n</ca>\n</connection>\n`)).to.eql(['inline-close-tag']);
    // the first </connection> closes the outer block, leaving both blocks unterminated
    expect(errorKinds(`<connection>\n<connection>\n</connection>\n</connection>\n`)).to.eql(['unterminated-inline', 'unterminated-inline']);
  });

  it('refuses lines openvpn would read in chunks', () => {
    // a body line of 255+ bytes with </ca> at the 255-byte chunk boundary
    expect(errorKinds(`<ca>\n${'A'.repeat(255)}</ca>\n</ca>\ndown /tmp/x\n`)).to.eql(['line-too-long']);
    // a comment whose tail would be read as a directive
    expect(errorKinds(`#${'x'.repeat(254)}down /tmp/x\n`)).to.eql(['line-too-long']);
    expect(errorKinds(`#${'x'.repeat(253)}\n`)).to.eql([]);
    // multi-byte characters count in bytes, and so does the CR
    expect(errorKinds(`#${'\u00e9'.repeat(127)}\n`)).to.eql(['line-too-long']);
    expect(errorKinds(`#${'x'.repeat(253)}\r\n`)).to.eql(['line-too-long']);
  });

  it('refuses control characters, bad escapes and unterminated input', () => {
    expect(errorKinds('dev tun\0\n')).to.eql(['control-char']);
    expect(errorKinds('dev\vtun\n')).to.eql(['control-char']);
    expect(errorKinds('dev\rtun\n')).to.eql(['control-char']);
    expect(errorKinds('d\\own /tmp/x\n')).to.eql(['bad-backslash']);
    expect(errorKinds('remote "a 1194\n')).to.eql(['unterminated-quote']);
    expect(errorKinds("remote 'a 1194\n")).to.eql(['unterminated-quote']);
    expect(errorKinds('remote a\\')).to.eql(['trailing-backslash']);
    expect(errorKinds(`<ca>\n${PEM}\n`)).to.eql(['unterminated-inline']);
  });
});

describe('OvpnConfig.serialize', () => {
  it('round-trips a parsed profile', () => {
    const text = `client\nremote "a b" 1194\nsetenv x 'q"\\'\n<ca>\n  ${PEM}\n</ca>\n<connection>\nremote c 1\n<ca>\nz\n</ca>\n</connection>\n`;
    const {entries} = OvpnConfig.parse(text);
    const out = OvpnConfig.serialize(entries);
    expect(out).to.equal(`client\nremote "a b" 1194\nsetenv x "q\\"\\\\"\n<ca>\n  ${PEM}\n</ca>\n<connection>\nremote c 1\n<ca>\nz\n</ca>\n</connection>\n`);
    expect(OvpnConfig.roundTrips(entries, out)).to.be.true;
  });

  it('detects output openvpn would read differently', () => {
    // a name that still starts with -- loses it again when openvpn reads the output
    const {entries} = OvpnConfig.parse('----down /tmp/x\n');
    expect(entries[0].name).to.equal('--down');
    expect(OvpnConfig.roundTrips(entries, OvpnConfig.serialize(entries))).to.be.false;
    // an inline tag that is not one token
    const odd = [{kind: 'inline', name: 'ca x', body: ['y']}];
    expect(OvpnConfig.roundTrips(odd, OvpnConfig.serialize(odd))).to.be.false;
    // a line that grows past the limit once quoted
    const long = [{kind: 'option', name: 'remote', args: ['"'.repeat(130)]}];
    expect(OvpnConfig.roundTrips(long, OvpnConfig.serialize(long))).to.be.false;
  });
});

describe('OvpnConfig.filterUnsafe', () => {
  it('removes every spelling of a script hook', () => {
    const {entries, removed} = filtered([
      'client',
      'down /tmp/a',
      '--down /tmp/b',
      '"down" /tmp/c',
      "'down' /tmp/d",
      '   down /tmp/e',
      '<up>\n/tmp/f\n</up>',
      '--<route-up>\n/tmp/g\n</route-up>',
      'tls-verify /tmp/h',
      'route-pre-down /tmp/i',
      'ipchange /tmp/j',
      'iproute /tmp/k',
      'config /tmp/l',
      'writepid /tmp/m',
      'log-append /tmp/n',
      'replay-persist /tmp/o',
      'script-security 3',
      'plugin /tmp/p.so',
      'management 127.0.0.1 7505',
      'management-hold',
      'mode server',
      'dns updown /tmp/q',
      'remote a 1194',
    ].join('\n'));
    expect(names(entries)).to.eql(['client', 'remote']);
    expect(removed).to.include.members(['down', 'up', 'route-up', 'management-hold', 'mode', 'dns']);
  });

  it('filters setenv down to the names openvpn uses itself', () => {
    const {entries, removed} = filtered([
      'setenv PATH /tmp',
      'setenv LD_PRELOAD /tmp/x.so',
      'setenv opt down /tmp/x',
      'setenv opt setenv opt down /tmp/x',
      'setenv opt --down /tmp/x',
      'setenv opt',
      '<setenv>\nPATH /tmp\n</setenv>',
      'setenv opt block-outside-dns',
      'setenv FORWARD_COMPATIBLE 1',
      'setenv PUSH_PEER_INFO',
      'setenv REMOTE_RANDOM_HOSTNAME',
      'setenv SERVER_POLL_TIMEOUT 4',
      'setenv-safe FOO bar',
      'mode p2p',
    ].join('\n'));
    expect(entries.map(e => [e.name, ...e.args].join(' '))).to.eql([
      'setenv opt block-outside-dns',
      'setenv FORWARD_COMPATIBLE 1',
      'setenv PUSH_PEER_INFO',
      'setenv REMOTE_RANDOM_HOSTNAME',
      'setenv SERVER_POLL_TIMEOUT 4',
      'setenv-safe FOO bar',
      'mode p2p',
    ]);
    expect(removed.length).to.equal(7);
  });

  it('drops a dev that would escape the generator rewrite', () => {
    const {entries, removed} = filtered([
      'dev tun',
      'setenv opt dev "x;touch /tmp/ov11995/m"',
      '<dev>\nx;touch /tmp/ov11995/m\n</dev>',
      '<dev-type>\ntap\n</dev-type>',
      'dev-type tun',
    ].join('\n'));
    expect(entries.map(e => [e.kind, e.name, ...e.args])).to.eql([['option', 'dev', 'tun'], ['option', 'dev-type', 'tun']]);
    expect(removed).to.eql(['setenv', 'dev', 'dev-type']);
  });

  it('recurses into <connection>', () => {
    const {entries, removed} = filtered(`<connection>\nremote a 1194\ndown /tmp/x\n</connection>\n`);
    expect(names(entries)).to.eql([['connection', ['remote']]]);
    expect(removed).to.eql(['down']);
  });

  it('keeps a provider profile working without its resolv-conf hooks', () => {
    const profile = [
      'client',
      'dev tun',
      'proto udp',
      'remote vpn.example.com 1194',
      'resolv-retry infinite',
      'nobind',
      'persist-key',
      'persist-tun',
      'remote-cert-tls server',
      'auth-user-pass',
      'cipher AES-256-GCM',
      'verb 3',
      'script-security 2',
      'up /etc/openvpn/update-resolv-conf',
      'down /etc/openvpn/update-resolv-conf',
      `<ca>\n${PEM}\n</ca>`,
      'key-direction 1',
      '<tls-auth>\n-----BEGIN OpenVPN Static key V1-----\n0123456789abcdef0123456789abcdef\n-----END OpenVPN Static key V1-----\n</tls-auth>',
    ].join('\n');
    const {entries, removed} = filtered(profile);
    expect(removed).to.eql(['script-security', 'up', 'down']);
    expect(names(entries)).to.eql(['client', 'dev', 'proto', 'remote', 'resolv-retry', 'nobind', 'persist-key',
      'persist-tun', 'remote-cert-tls', 'auth-user-pass', 'cipher', 'verb', 'ca', 'key-direction', 'tls-auth']);
    const out = OvpnConfig.serialize(entries);
    expect(OvpnConfig.roundTrips(entries, out)).to.be.true;
    expect(out).to.not.match(/^(up|down|script-security)\b/m);
  });
});

describe('OpenVPNClient runtime profile', function () {
  const intf = 'vpn_ov11995test';
  let OpenVPNClient;
  let dir;

  before(function () {
    // requiring the client module takes about 3 s on a Gold, over mocha's 2 s default
    this.timeout(30000);
    // the client module loads the box config at require time, so these cases run on a box only
    if (!fs.existsSync('/home/pi/firewalla/net2/config.json'))
      this.skip();
    OpenVPNClient = require('../extension/vpnclient/OpenVPNClient.js');
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ov11995-'));
  });

  after(() => {
    if (dir)
      fs.rmdirSync(dir, {recursive: true});
  });

  function client(text, overrides = {}) {
    fs.writeFileSync(path.join(dir, 'p.ovpn'), text);
    return Object.assign(Object.create(OpenVPNClient.prototype), {
      profileId: 'ov11995test',
      _getProfilePath: () => path.join(dir, 'p.ovpn'),
      _getRuntimeProfilePath: () => path.join(dir, 'p.conf'),
      _getPasswordPath: () => path.join(dir, 'none.password'),
      _getUserPassPath: () => path.join(dir, 'none.userpass'),
      getInterfaceName: () => intf,
      getFwMark: () => null,
      resolveFirewallaDDNS: async () => '203.0.113.7',
    }, overrides);
  }

  async function generate(text, overrides) {
    await client(text, overrides)._generateRuntimeProfile();
    // the profile sha256 line at the end has a case of its own
    return fs.readFileSync(path.join(dir, 'p.conf'), 'utf8').split('\n').filter(l => l && !l.startsWith('# fw-profile-sha256 '));
  }

  it('ends with the sha256 of the saved profile, BOM included', async () => {
    const text = '\uFEFFclient\r\ndev tun\r\n';
    await client(text)._generateRuntimeProfile();
    const lines = fs.readFileSync(path.join(dir, 'p.conf'), 'utf8').split('\n').filter(l => l);
    expect(lines[0]).to.equal('dev-type tun');
    expect(lines[lines.length - 1]).to.equal(`# fw-profile-sha256 ${require('crypto').createHash('sha256').update(text).digest('hex')}`);
  });

  it('rewrites every dev line, argless ones included, and drops setenv opt dev', async () => {
    const lines = await generate('client\ndev tun\ndev\nsetenv opt dev "x;touch /tmp/ov11995/m"\ndev tun5\n');
    expect(lines).to.eql(['dev-type tun', 'client', `dev ${intf}`, `dev ${intf}`, `dev ${intf}`, `management /dev/${intf} unix`]);
  });

  it('drops an inline <dev>', async () => {
    const lines = await generate('client\n<dev>\nx;touch /tmp/ov11995/m\n</dev>\ndev tun\n');
    expect(lines).to.eql(['dev-type tun', 'client', `dev ${intf}`, `management /dev/${intf} unix`]);
  });

  it('resolves only the firewalla ddns remote and keeps backup remotes', async () => {
    let lines = await generate('client\nremote a.firewalla.org 1194\nremote backup.example.com 443\nremote a.firewalla.org 1194\n');
    expect(lines.filter(l => l.startsWith('remote'))).to.eql(['remote 203.0.113.7 1194', 'remote backup.example.com 443', 'remote 203.0.113.7 1194']);
    // a commented ddns remote is not the first remote, so nothing is resolved
    lines = await generate('client\n#remote a.firewalla.org 1194\nremote backup.example.com 443\n');
    expect(lines.filter(l => l.startsWith('remote'))).to.eql(['remote backup.example.com 443']);
  });

  it('caps the refusal reason at five parse errors', async () => {
    const c = client('client\n' + 'remote "x\n'.repeat(7));
    let error;
    await c._generateRuntimeProfile().catch(err => { error = err; });
    expect(error.message).to.equal('openvpn profile ov11995test is refused: ' +
      [2, 3, 4, 5, 6].map(n => `unterminated-quote at line ${n}`).join(', ') + ', +2 more');
    expect(fs.existsSync(path.join(dir, 'p.conf'))).to.be.false;
  });

  it('refuses the profile and removes the old .conf when generation throws', async () => {
    fs.writeFileSync(path.join(dir, 'p.conf'), 'stale\n');
    const secret = 'secret-profile-text';
    const c = client(`client\nremote a.firewalla.org 1194\n# ${secret}\n`, {
      resolveFirewallaDDNS: async () => { throw new TypeError(secret); },
    });
    let error;
    await c._generateRuntimeProfile().catch(err => { error = err; });
    expect(error.message).to.equal('openvpn profile ov11995test is refused: error TypeError');
    expect(fs.existsSync(path.join(dir, 'p.conf'))).to.be.false;
  });
});
