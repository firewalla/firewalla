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

const { expect } = require('chai');
const lua = require('bee-queue/lib/lua');
const BeeQueue = require('../util/BeeQueue.js');

// no script has this hash, so redis answers NOSCRIPT to it
const missingSha = '0000000000000000000000000000000000000000';

// Makes redis answer NOSCRIPT to this client's script calls, as it does after a restart, without
// emptying the script cache the box's services use. The first SCRIPT command, which is the queue
// loading its scripts again, ends it unless keepLost is set. Returns the commands the client sent.
function loseScripts(client, keepLost = false) {
  const sent = [];
  let lost = true;
  const send = client.internal_send_command;
  client.internal_send_command = function (commandObj) {
    const command = commandObj.command.toUpperCase();
    sent.push(command === 'SCRIPT' ? `SCRIPT ${String(commandObj.args[0]).toUpperCase()}` : command);
    if (command === 'SCRIPT' && !keepLost) lost = false;
    if (command === 'EVALSHA' && lost) commandObj.args[0] = missingSha;
    return send.call(this, commandObj);
  };
  return sent;
}

const count = (sent, command) => sent.filter(c => c === command).length;

describe('BeeQueue', function () {
  this.timeout(10000);

  let queue, queueId = 0;

  // not a worker, so the only script calls are the ones a test makes
  beforeEach(async () => {
    queue = new BeeQueue(`test-beequeue-${process.pid}-${queueId++}`, { isWorker: false, getEvents: false });
    await queue.ready();
  });

  afterEach(async () => {
    delete queue.client.internal_send_command;
    await queue.destroy();
    await queue.close();
  });

  it('saves a job after redis lost the scripts', async () => {
    const sent = loseScripts(queue.client);
    const job = await queue.createJob({ n: 1 }).save();
    expect(job.id).to.be.ok;
    expect(count(sent, 'EVALSHA')).to.equal(2);
  });

  it('loads the scripts once for calls that find them missing together', async () => {
    const sent = loseScripts(queue.client);
    const [first, second, stalled] = await Promise.all([
      queue.createJob({ n: 1 }).save(),
      queue.createJob({ n: 2 }).save(),
      queue.checkStalledJobs()
    ]);
    expect(first.id).to.be.ok;
    expect(second.id).to.be.ok;
    expect(first.id).to.not.equal(second.id);
    expect(stalled).to.equal(0);
    expect(count(sent, 'SCRIPT EXISTS')).to.equal(Object.keys(lua.shas).length);
    expect(queue.scriptReload).to.equal(null);
  });

  it('adds each job once', async () => {
    loseScripts(queue.client);
    await Promise.all([1, 2, 3].map(n => queue.createJob({ n }).save()));
    expect((await queue.checkHealth()).waiting).to.equal(3);
  });

  it('loads the scripts again when they are lost a second time', async () => {
    loseScripts(queue.client);
    await queue.createJob({ n: 1 }).save();
    delete queue.client.internal_send_command;
    const sent = loseScripts(queue.client);
    const job = await queue.createJob({ n: 2 }).save();
    expect(job.id).to.be.ok;
    expect(count(sent, 'SCRIPT EXISTS')).to.equal(Object.keys(lua.shas).length);
  });

  it('fails the call when the scripts are still missing after the reload', async () => {
    const sent = loseScripts(queue.client, true);
    let error;
    await queue.createJob({ n: 1 }).save().catch((err) => { error = err; });
    expect(error && error.code).to.equal('NOSCRIPT');
    expect(count(sent, 'EVALSHA')).to.equal(2);
    expect(queue.scriptReload).to.equal(null);
  });

  it('does not reload the scripts on another error', async () => {
    const sent = [];
    const send = queue.client.internal_send_command;
    queue.client.internal_send_command = function (commandObj) {
      sent.push(commandObj.command.toUpperCase());
      return send.call(this, commandObj);
    };
    let error;
    // too few arguments for the keys the call declares
    await queue._evalScript('addJob', 3, 'key').catch((err) => { error = err; });
    expect(error && error.code).to.equal('ERR');
    expect(sent).to.deep.equal(['EVALSHA']);
  });
});
