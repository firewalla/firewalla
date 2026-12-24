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

const childProcess = require('child_process');
const { EventEmitter } = require('events');
const { PassThrough } = require('stream');
const { expect } = require('chai');

const LOG_READER_PATH = require.resolve('../util/LogReader.js');

describe('LogReader', () => {
  const originalSpawn = childProcess.spawn;
  let stdout;
  let lines;

  beforeEach(() => {
    stdout = new PassThrough();
    childProcess.spawn = () => {
      const source = new EventEmitter();
      source.stdout = stdout;
      return source;
    };
    // LogReader binds spawn at load time, so load it again with the fake one
    delete require.cache[LOG_READER_PATH];
    const LogReader = require('../util/LogReader.js');

    lines = [];
    const reader = new LogReader('/fake.log');
    reader.on('line', (line) => { lines.push(line); });
    reader.watch();
  });

  afterEach(() => {
    childProcess.spawn = originalSpawn;
    delete require.cache[LOG_READER_PATH];
  });

  async function write(chunk) {
    stdout.write(chunk);
    await new Promise((resolve) => setImmediate(resolve));
  }

  it('should keep a record with U+2028 and U+2029 in one line', async () => {
    const record = JSON.stringify({ host: 'a\u2028b\u2029c' });
    await write(Buffer.from(record + '\n'));
    expect(lines).to.deep.equal([record]);
  });

  it('should join lines and multi-byte characters split across chunks', async () => {
    const data = Buffer.from('first 中文\nsecond\n');
    const middleOfCharacter = Buffer.from('first ').length + 1;
    await write(data.slice(0, middleOfCharacter));
    expect(lines).to.deep.equal([]);
    await write(data.slice(middleOfCharacter));
    expect(lines).to.deep.equal(['first 中文', 'second']);
  });

  it('should strip the CR of a CRLF line ending', async () => {
    await write(Buffer.from('first\r\nsecond\n'));
    expect(lines).to.deep.equal(['first', 'second']);
  });
});
