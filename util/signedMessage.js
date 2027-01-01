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

const crypto = require('crypto');

const MESSAGE_SIG_VERSION = 1; // RSA-SHA256
const SIG_START = ',"sig":';

// DER of a 2048-bit RSA key with exponent 65537, as all members have: only the 256-byte modulus differs.
// Other keys are refused, so that there's just one way to read a key.
const RSA_HEAD = Buffer.from('30820122300d06092a864886f70d01010105000382010f003082010a02820101', 'hex');
const RSA_TAIL = Buffer.from('0203010001', 'hex');
const RSA_DER_LENGTH = 294;
const PKCS1_START = 24; // where the key in PKCS#1 form starts in it

// what gets signed: each field with its length in front, a number as 8 bytes
function encodeFields(fields) {
  const parts = [];
  for (const field of fields) {
    let bytes;
    if (typeof field === 'number') {
      bytes = Buffer.alloc(8);
      bytes.writeUInt32BE(Math.floor(field / 2 ** 32), 0);
      bytes.writeUInt32BE(field % 2 ** 32, 4);
    } else {
      bytes = Buffer.from(field);
    }
    const length = Buffer.alloc(4);
    length.writeUInt32BE(bytes.length, 0);
    parts.push(length, bytes);
  }
  return Buffer.concat(parts);
}

function readPublicKey(base64) {
  const der = Buffer.from(base64, 'base64');
  const modulus = der.slice(RSA_HEAD.length, -RSA_TAIL.length); // with a leading 0
  if (der.length !== RSA_DER_LENGTH || modulus[0] !== 0 ||
    !der.slice(0, RSA_HEAD.length).equals(RSA_HEAD) || !der.slice(-RSA_TAIL.length).equals(RSA_TAIL))
    throw new Error('unexpected public key');
  return {
    // the md5 fingerprint of the key in ssh format, as the cloud makes it
    eid: crypto.createHash('md5')
      .update(encodeFields(['ssh-rsa', RSA_TAIL.slice(2), modulus])).digest('base64')
      .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''),
    pem: `-----BEGIN PUBLIC KEY-----\n${der.toString('base64').replace(/.{64}/g, '$&\n')}\n-----END PUBLIC KEY-----\n`,
  };
}

// The eid of who signed a message from an app, with the time and id it was signed with.
// An app signs its JSON text, then adds `"sig":{v,key,ts,id,value}` to it as the last field.
// Boxes that don't know the field ignore it.
function verifyMessage(text, gid) {
  const at = text.lastIndexOf(SIG_START);
  if (at < 0) throw new Error('sig is not the last field');
  const { v, key, ts, id, value } = JSON.parse(text.slice(at + SIG_START.length, -1));
  if (v !== MESSAGE_SIG_VERSION) throw new Error(`unknown sig version ${v}`);
  if (!Number.isSafeInteger(ts) || ts < 0) throw new Error('invalid ts');
  if (!/^[\w-]{16,64}$/.test(id)) throw new Error('invalid id');

  // an eid is the fingerprint of the member's key, so the key in the message proves itself
  const { eid, pem } = readPublicKey(key);
  const signed = encodeFields(['fw-app-message', v, gid, eid, ts, id, text.slice(0, at) + '}']);
  if (!crypto.createVerify('RSA-SHA256').update(signed).verify(pem, value, 'base64'))
    throw new Error('wrong signature');
  return { eid, ts, id };
}

// The member's public key as PEM, if the one from the cloud is the one the eid was made from. Throws otherwise.
// Encrypt with the result and not with what the cloud sent, as that could hold more than the key checked here.
function checkMemberKey(publicKey, eid) {
  let der = Buffer.from(String(publicKey).replace(/-----[^-]*-----|\s/g, ''), 'base64');
  // boxes set up by early Node 12 releases have theirs in PKCS#1, which is the same without the first bytes
  if (der.length === RSA_DER_LENGTH - PKCS1_START) der = Buffer.concat([RSA_HEAD.slice(0, PKCS1_START), der]);
  const { eid: actual, pem } = readPublicKey(der.toString('base64'));
  if (actual !== eid) throw new Error(`public key belongs to ${actual}, not ${eid}`);
  return pem;
}

module.exports = { encodeFields, verifyMessage, checkMemberKey };
