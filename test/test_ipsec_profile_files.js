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
const fs = require('fs');
const os = require('os');
const path = require('path');

const IPSecDockerClient = require('../extension/vpnclient/docker/IPSecDockerClient.js');

describe('Test IPSecDockerClient.checkAndSaveProfile files', function() {
  this.timeout(10000);

  let dir, client, origGetConfigDirectory;

  const filesDir = () => path.join(dir, 'ipsec_test', 'files');
  const savedConfig = () => JSON.parse(fs.readFileSync(client._getJSONConfigPath(), 'utf8'));
  const save = (files, config = { type: 'ikev2-generic' }) => client.checkAndSaveProfile({ config, files });

  before(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ipsec_files_'));
    origGetConfigDirectory = IPSecDockerClient.getConfigDirectory;
    IPSecDockerClient.getConfigDirectory = () => dir;
    // skip the constructor, it starts timers and subscribes to redis
    client = Object.create(IPSecDockerClient.prototype);
    client.profileId = 'ipsec_test';
  });

  after(() => {
    IPSecDockerClient.getConfigDirectory = origGetConfigDirectory;
    require('child_process').execFileSync('rm', ['-rf', dir]);
  });

  it('saves files with their content and permission', async () => {
    await save([
      { path: '/etc/ipsec.conf', content: 'conn a', permission: '644' },
      { path: 'etc/ipsec.secrets', content: '', permission: 600 },
      { path: 'etc/ipsec.d/../up script@1.sh', content: 'exit 0', permission: '0755' },
      { path: 'etc/a..b', content: 'x' },
    ]);
    const mode = (name) => (fs.statSync(path.join(filesDir(), name)).mode & 0o7777).toString(8);
    expect(fs.readFileSync(path.join(filesDir(), 'etc/ipsec.conf'), 'utf8')).to.equal('conn a');
    expect(mode('etc/ipsec.conf')).to.equal('644');
    expect(mode('etc/ipsec.secrets')).to.equal('600');
    expect(mode('etc/up script@1.sh')).to.equal('755');
    expect(mode('etc/a..b')).to.equal('644');
  });

  const good = { path: 'etc/new.conf', content: 'new' };
  const badFiles = {
    'a path outside the directory': { path: '../outside', content: 'x' },
    'a nested path outside the directory': { path: '/etc/../../outside', content: 'x' },
    'a sibling directory with the same prefix': { path: '../files2/x', content: 'x' },
    'the directory itself': { path: '/', content: 'x' },
    'the directory itself through ..': { path: 'etc/..', content: 'x' },
    'a line break in the path': { path: 'a\nb', content: 'x' },
    'a NUL in the path': { path: 'a\0b', content: 'x' },
    'a compose separator in the path': { path: 'a:/etc', content: 'x' },
    'a compose variable in the path': { path: '${A:-..}/x', content: 'x' },
    'no path': { content: 'x' },
    'a path that is not a string': { path: ['etc/x'], content: 'x' },
    'no content': { path: 'etc/x' },
    'an option as permission': { path: 'etc/x', content: 'x', permission: '--reference=/etc/shadow' },
    'a symbolic permission': { path: 'etc/x', content: 'x', permission: 'u+s' },
    'a setuid permission': { path: 'etc/x', content: 'x', permission: '4755' },
    'a null entry': null,
  };

  for (const name of Object.keys(badFiles)) {
    it(`rejects ${name} and keeps the existing profile`, async () => {
      await save([{ path: 'etc/old.conf', content: 'old' }], { type: 'old' });
      let error = null;
      await save([good, badFiles[name]], { type: 'new' }).catch((err) => { error = err });
      expect(error).to.be.an('object');
      expect(error.code).to.equal(400);
      expect(fs.readFileSync(path.join(filesDir(), 'etc/old.conf'), 'utf8')).to.equal('old');
      expect(fs.existsSync(path.join(filesDir(), 'etc/new.conf'))).to.be.false;
      expect(fs.readdirSync(path.join(dir, 'ipsec_test'))).to.deep.equal(['files']);
      expect(savedConfig()).to.deep.equal({ type: 'old' });
    });
  }

  it('rejects files that is not an array', async () => {
    let error = null;
    await save({ path: 'etc/x', content: 'x' }).catch((err) => { error = err });
    expect(error.code).to.equal(400);
  });

  it('saves a profile without files', async () => {
    await save(undefined, { type: 'ikev2-p12' });
    expect(fs.existsSync(filesDir())).to.be.false;
    expect(savedConfig()).to.deep.equal({ type: 'ikev2-p12' });
  });
});
