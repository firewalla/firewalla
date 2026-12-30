'use strict';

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

const chai = require('chai');
const expect = chai.expect;
const fs = require('fs');
const path = require('path');
const vm = require('vm');

// Load only the pure _pkcs7Unpad method out of encipherio.js so this test runs
// without pulling in the module's redis/cloud/socket dependencies.
const source = fs.readFileSync(
  path.join(__dirname, '..', 'encipher', 'lib', 'encipherio.js'),
  'utf8'
);

function extractMethod(name) {
  const match = source.match(new RegExp('^  (?:async |static )?' + name + '\\([\\s\\S]*?^  }', 'm'));
  if (!match) throw new Error(`could not extract ${name} from encipherio.js`);
  return match[0];
}

const Cloud = vm.runInNewContext(`(class { ${extractMethod('_pkcs7Unpad')} })`, {
  Buffer,
  Error,
});
const unpad = new Cloud();

describe('encipherio.js _pkcs7Unpad (constant-time PKCS#7)', () => {
  it('strips valid padding', () => {
    const buf = Buffer.concat([Buffer.from('hello'), Buffer.alloc(11, 11)]);
    expect(unpad._pkcs7Unpad(buf).toString()).to.equal('hello');
  });

  it('accepts a full block of padding', () => {
    expect(unpad._pkcs7Unpad(Buffer.alloc(16, 0x10)).length).to.equal(0);
  });

  it('rejects a pad byte greater than 16', () => {
    expect(() => unpad._pkcs7Unpad(Buffer.alloc(16, 0x78))).to.throw(/decrypt_error/);
  });

  it('rejects a zero pad byte', () => {
    expect(() => unpad._pkcs7Unpad(Buffer.alloc(16, 0x00))).to.throw(/decrypt_error/);
  });

  it('rejects padding bytes that do not match the declared length', () => {
    const buf = Buffer.alloc(16, 0x04);
    buf[12] = 0x03; // one of the four declared pad bytes is wrong
    expect(() => unpad._pkcs7Unpad(buf)).to.throw(/decrypt_error/);
  });

  it('rejects input that is not block-aligned', () => {
    expect(() => unpad._pkcs7Unpad(Buffer.alloc(15, 0x01))).to.throw(/decrypt_error/);
  });
});
