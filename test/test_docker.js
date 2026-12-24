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
const proxyquire = require('proxyquire');

const logger = () => ({ info: () => {}, warn: () => {}, error: () => {}, debug: () => {}, verbose: () => {} });

// Docker with child-process-promise recorded instead of run. shell commands and argv
// commands are kept apart: joining the argv into a string would hide the argument
// boundaries, which is what running docker without a shell is about
function loadDocker(stdout = '[]') {
  const shellCommands = [];
  const execFileCalls = [];
  const docker = proxyquire('../extension/docker/docker.js', {
    '../../net2/logger.js': logger,
    'child-process-promise': {
      exec: async (cmd) => { shellCommands.push(cmd); return { stdout }; },
      execFile: async (file, args) => { execFileCalls.push({ file, args: args || [] }); return { stdout }; },
    },
  });
  return { docker, shellCommands, execFileCalls };
}

// a container name that would run `sudo touch /tmp/a8` as root in a shell command
const INJECTION = 'x;sudo touch /tmp/a8;#';

describe('docker container name handling', function() {

  it('should not run anything when a container name carries shell metacharacters', async () => {
    for (const name of [INJECTION, 'x`id`', 'x$(id)', 'x|id', 'x id', 'x&&id', "x'y", 'x\nid']) {
      const { docker, shellCommands, execFileCalls } = loadDocker();
      expect(await docker.inspectContainer(name)).to.equal('');
      expect(await docker.startContainer(name)).to.equal('');
      expect(await docker.stopContainer(name)).to.equal('');
      expect(await docker.rmContainer(name)).to.equal('');
      expect(shellCommands).to.be.empty;
      expect(execFileCalls).to.be.empty;
    }
  });

  it('should not run anything when a container name is not a string', async () => {
    // a regex test on undefined would match the string "undefined", so the type is checked
    for (const name of [undefined, null, 42, {}, ['x'], true]) {
      const { docker, shellCommands, execFileCalls } = loadDocker();
      expect(await docker.inspectContainer(name)).to.equal('');
      expect(await docker.rmContainer(name)).to.equal('');
      expect(shellCommands).to.be.empty;
      expect(execFileCalls).to.be.empty;
    }
  });

  it('should reject a container name that docker would take as a flag', async () => {
    const { docker, execFileCalls } = loadDocker();
    expect(await docker.inspectContainer('--format={{.Id}}')).to.equal('');
    expect(await docker.inspectContainer('-f')).to.equal('');
    expect(execFileCalls).to.be.empty;
  });

  it('should pass a valid container name to docker as one argument, without a shell', async () => {
    for (const name of ['freeradius', 'fw_clash.1', 'my-app_2', '3a7f91b2c4d5']) {
      const { docker, shellCommands, execFileCalls } = loadDocker();
      await docker.inspectContainer(name);
      await docker.startContainer(name);
      await docker.stopContainer(name);
      await docker.rmContainer(name);
      expect(shellCommands).to.be.empty;
      expect(execFileCalls.map(c => c.args)).to.deep.equal([
        ['docker', 'container', 'inspect', name],
        ['docker', 'container', 'start', name],
        ['docker', 'container', 'stop', name],
        ['docker', 'container', 'rm', name],
      ]);
      for (const call of execFileCalls)
        expect(call.file).to.equal('sudo');
    }
  });

  it('should still return the inspect output parsed as JSON', async () => {
    const { docker } = loadDocker('[{"Name":"/freeradius"}]\n');
    expect(await docker.inspectContainer('freeradius')).to.deep.equal([{ Name: '/freeradius' }]);
  });

  it('should return an empty string when docker output is not JSON', async () => {
    const { docker } = loadDocker('Error: No such container\n');
    expect(await docker.inspectContainer('freeradius')).to.equal('');
  });

  it('should return the raw output of a container operation', async () => {
    const { docker } = loadDocker('freeradius\n');
    expect(await docker.stopContainer('freeradius')).to.equal('freeradius');
  });

  it('should keep listing containers and images through the shell pipeline', async () => {
    const { docker, shellCommands, execFileCalls } = loadDocker('[{"ID":"3a7f91b2c4d5"}]');
    expect(await docker.listContainers()).to.deep.equal([{ ID: '3a7f91b2c4d5' }]);
    expect(await docker.listImages()).to.deep.equal([{ ID: '3a7f91b2c4d5' }]);
    expect(execFileCalls).to.be.empty;
    expect(shellCommands).to.have.lengthOf(2);
    for (const cmd of shellCommands)
      expect(cmd).to.match(/^sudo docker .*\| *jq /);
  });
});
