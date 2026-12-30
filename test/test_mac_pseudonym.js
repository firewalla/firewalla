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

const { expect } = require('chai');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');

const { MacPseudonym } = require('../util/MacPseudonym.js');

describe('MacPseudonym', function () {
  let dir, keyFile;

  beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'macpseudo-'));
    keyFile = path.join(dir, 'mac_pseudonym.key');
  });

  afterEach(() => {
    try { fs.chmodSync(dir, 0o700); } catch (err) { /* already writable */ }
    fs.rmdirSync(dir, { recursive: true }); // node 12 on the box has no fs.rmSync
  });

  it('creates a 0600 key file and gives stable 44-char pseudonyms', async () => {
    const p = await new MacPseudonym(keyFile).getPseudonymizer();
    const st = fs.statSync(keyFile);
    expect(st.mode & 0o777).to.equal(0o600);
    expect(fs.readFileSync(keyFile, 'utf8').trim()).to.match(/^[A-Za-z0-9+/]{43}=$/);

    const a = p.pseudonymize('aa:bb:cc:dd:ee:ff');
    expect(a).to.have.lengthOf(44);
    expect(Buffer.from(a, 'base64')).to.have.lengthOf(32);
    // case-insensitive, same as the upper-case MAC
    expect(p.pseudonymize('AA:BB:CC:DD:EE:FF')).to.equal(a);
    expect(p.pseudonymize('AA:BB:CC:DD:EE:FE')).to.not.equal(a);
    expect(fs.readdirSync(dir)).to.deep.equal(['mac_pseudonym.key']);
  });

  it('matches HMAC-SHA256(key, "mac:" + upper-case MAC), base64', async () => {
    const key = Buffer.alloc(32, 7);
    fs.writeFileSync(keyFile, key.toString('base64') + '\n', { mode: 0o600 });
    const p = await new MacPseudonym(keyFile).getPseudonymizer();
    const expected = crypto.createHmac('sha256', key).update('mac:AA:BB:CC:DD:EE:FF').digest('base64');
    expect(p.pseudonymize('aa:bb:cc:dd:ee:ff')).to.equal(expected);
    expect(p.keyId).to.equal(crypto.createHash('sha256').update('keyid:').update(key).digest('hex').slice(0, 16));
  });

  // shared with DAP's own implementation, keep both in sync with the design doc
  it('matches the shared test vectors', async () => {
    fs.writeFileSync(keyFile, 'BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=\n', { mode: 0o600 });
    const p = await new MacPseudonym(keyFile).getPseudonymizer();
    expect(p.keyId).to.equal('bdf647386c213ee8');
    expect(p.pseudonymize('AA:BB:CC:DD:EE:FF')).to.equal('9+uVG6yilqHOTXws/6SURi3N7NixpudNIWfsB+qwfBI=');
    expect(p.pseudonymize('aa:bb:cc:dd:ee:ff')).to.equal('9+uVG6yilqHOTXws/6SURi3N7NixpudNIWfsB+qwfBI=');
    expect(p.pseudonymize('20:6D:31:00:00:01')).to.equal('Jal+xzDlnxg8A8ZbU7YuNBPL5+8GcQ56N+JVOMd3ic0=');
  });

  it('keeps the key across instances (restarts)', async () => {
    const a = await new MacPseudonym(keyFile).getPseudonymizer();
    const b = await new MacPseudonym(keyFile).getPseudonymizer();
    expect(b.keyId).to.equal(a.keyId);
  });

  it('ends with one key when two processes create it at once', async () => {
    const results = await Promise.all([1, 2, 3, 4].map(() => new MacPseudonym(keyFile).getPseudonymizer()));
    expect(new Set(results.map(r => r.keyId)).size).to.equal(1);
    expect(fs.readdirSync(dir)).to.deep.equal(['mac_pseudonym.key']);
  });

  it('rebuilds an invalid key file', async () => {
    fs.writeFileSync(keyFile, 'garbage\n');
    const p = await new MacPseudonym(keyFile).getPseudonymizer();
    expect(fs.readFileSync(keyFile, 'utf8').trim()).to.match(/^[A-Za-z0-9+/]{43}=$/);
    expect(p.pseudonymize('AA:BB:CC:DD:EE:FF')).to.have.lengthOf(44);
  });

  it('picks up a key replaced by another process on next use', async () => {
    const reader = new MacPseudonym(keyFile);
    const before = await reader.getPseudonymizer();
    fs.writeFileSync(keyFile, 'garbage\n');
    // another process meets the invalid file and rebuilds it
    const rebuilt = await new MacPseudonym(keyFile).getPseudonymizer();
    expect(rebuilt.keyId).to.not.equal(before.keyId);
    const after = await reader.getPseudonymizer();
    expect(after.keyId).to.equal(rebuilt.keyId);
  });

  it('reuses the loaded key while the file is unchanged', async () => {
    const reader = new MacPseudonym(keyFile);
    await reader.getPseudonymizer();
    const cached = reader.cache;
    await reader.getPseudonymizer();
    expect(reader.cache).to.equal(cached);
  });

  it('creates a new key on next use once the file is deleted', async () => {
    const reader = new MacPseudonym(keyFile);
    const before = await reader.getPseudonymizer();
    fs.unlinkSync(keyFile);
    const after = await reader.getPseudonymizer();
    expect(after.keyId).to.not.equal(before.keyId);
    expect(fs.existsSync(keyFile)).to.equal(true);
  });

  it('leaves no temp file behind when writing the key fails', async () => {
    const fsp = fs.promises;
    const realOpen = fsp.open;
    // ENOSPC on write, as on a full disk
    fsp.open = async (...args) => {
      const fh = await realOpen.apply(fsp, args);
      if (args[1] === 'w') fh.writeFile = async () => { throw Object.assign(new Error('no space'), { code: 'ENOSPC' }); };
      return fh;
    };
    try {
      for (let i = 0; i < 5; i++) {
        let error = null;
        await new MacPseudonym(keyFile).getPseudonymizer().catch(err => { error = err; });
        expect(error && error.code).to.equal('ENOSPC');
      }
      expect(fs.readdirSync(dir)).to.deep.equal([]);
    } finally {
      fsp.open = realOpen;
    }
    await new MacPseudonym(keyFile).getPseudonymizer();
    expect(fs.readdirSync(dir)).to.deep.equal(['mac_pseudonym.key']);
  });

  it('keeps a loaded key while the file is broken and cannot be rebuilt, a new process fails', async function () {
    if (process.getuid && process.getuid() === 0) this.skip();
    const hot = new MacPseudonym(keyFile);
    const before = await hot.getPseudonymizer();
    fs.writeFileSync(keyFile, 'garbage\n');
    fs.chmodSync(dir, 0o500); // the rebuild cannot write its temp file
    try {
      const still = await hot.getPseudonymizer();
      expect(still.keyId).to.equal(before.keyId);
      let error = null;
      await new MacPseudonym(keyFile).getPseudonymizer().catch(err => { error = err; });
      expect(error && error.code).to.equal('EACCES');
    } finally {
      fs.chmodSync(dir, 0o700);
    }
    // once writable, the next use rebuilds and every process converges on the new key
    const cold = await new MacPseudonym(keyFile).getPseudonymizer();
    expect(cold.keyId).to.not.equal(before.keyId);
    expect((await hot.getPseudonymizer()).keyId).to.equal(cold.keyId);
  });

  it('fails without a key when the key file cannot be written', async function () {
    if (process.getuid && process.getuid() === 0) this.skip();
    fs.chmodSync(dir, 0o500);
    let error = null;
    await new MacPseudonym(keyFile).getPseudonymizer().catch(err => { error = err; });
    expect(error).to.not.equal(null);
  });
});
