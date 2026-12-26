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

module.exports = { encodeFields };
