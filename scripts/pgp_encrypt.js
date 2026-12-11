/*    Copyright 2026 Firewalla INC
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

// OpenPGP (RFC 4880) password encryption for platforms without gpg, decryptable with gpg -d:
// SKESK v4 (iterated+salted SHA256 S2K, AES256) followed by SEIPD v1 with MDC.
// Usage: PASSPHRASE=... node pgp_encrypt.js <in> <out>
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const S2K_COUNT_BYTE = 0xEF; // 31457280 bytes hashed
const s2kCount = c => (16 + (c & 15)) << ((c >> 4) + 6);

function deriveKey(passphrase, salt) {
  const unit = Buffer.concat([salt, passphrase]);
  const block = Buffer.alloc(Math.max(1, Math.floor(65536 / unit.length)) * unit.length);
  for (let i = 0; i < block.length; i += unit.length) unit.copy(block, i);
  const h = crypto.createHash('sha256');
  let left = Math.max(s2kCount(S2K_COUNT_BYTE), unit.length);
  while (left > 0) {
    const n = Math.min(left, block.length);
    h.update(block.subarray(0, n));
    left -= n;
  }
  return h.digest();
}

// new-format packet header with a five-octet body length
function header(tag, len) {
  const b = Buffer.alloc(6);
  b[0] = 0xC0 | tag; b[1] = 0xFF; b.writeUInt32BE(len, 2);
  return b;
}

function encrypt(inFile, outFile, passphrase) {
  const size = fs.statSync(inFile).size;
  const salt = crypto.randomBytes(8);
  const key = deriveKey(Buffer.from(passphrase, 'utf8'), salt);

  // tag 3: version 4, AES256 (9), S2K type 3, SHA256 (8), salt, count
  const skeskBody = Buffer.concat([Buffer.from([4, 9, 3, 8]), salt, Buffer.from([S2K_COUNT_BYTE])]);
  const skesk = Buffer.concat([Buffer.from([0xC3, skeskBody.length]), skeskBody]);

  // tag 11: binary literal data, file name and date ahead of the content
  const name = Buffer.from(path.basename(inFile).slice(0, 255), 'utf8');
  const date = Buffer.alloc(4);
  date.writeUInt32BE(Math.floor(Date.now() / 1000), 0);
  const litMeta = Buffer.concat([Buffer.from([0x62, name.length]), name, date]);
  const literal = Buffer.concat([header(11, litMeta.length + size), litMeta]);

  // tag 18: version 1, CFB with zero IV over random prefix | literal packet | MDC packet
  const prefix = crypto.randomBytes(16);
  const prefixFull = Buffer.concat([prefix, prefix.subarray(14)]);
  const seipdLen = 1 + prefixFull.length + literal.length + size + 22;

  const out = fs.openSync(outFile, 'w', 0o600);
  const cipher = crypto.createCipheriv('aes-256-cfb', key, Buffer.alloc(16));
  const mdc = crypto.createHash('sha1');
  const feed = buf => { mdc.update(buf); fs.writeSync(out, cipher.update(buf)); };

  fs.writeSync(out, skesk);
  fs.writeSync(out, header(18, seipdLen));
  fs.writeSync(out, Buffer.from([1]));
  feed(prefixFull);
  feed(literal);
  const fd = fs.openSync(inFile, 'r');
  const chunk = Buffer.alloc(1 << 20);
  let n;
  while ((n = fs.readSync(fd, chunk, 0, chunk.length, null)) > 0) feed(chunk.subarray(0, n));
  fs.closeSync(fd);
  const mdcHead = Buffer.from([0xD3, 0x14]);
  mdc.update(mdcHead);
  fs.writeSync(out, cipher.update(Buffer.concat([mdcHead, mdc.digest()])));
  fs.writeSync(out, cipher.final());
  fs.closeSync(out);
}

const [inFile, outFile] = process.argv.slice(2);
if (!inFile || !outFile || !process.env.PASSPHRASE) {
  console.error('usage: PASSPHRASE=... node pgp_encrypt.js <in> <out>');
  process.exit(2);
}
encrypt(inFile, outFile, process.env.PASSPHRASE);
