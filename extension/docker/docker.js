/*    Copyright 2020 Firewalla Inc.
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

const exec = require('child-process-promise').exec;
const execFile = require('child-process-promise').execFile;
const log = require('../../net2/logger.js')(__filename);

// docker's own container name pattern, which container IDs match as well. The leading
// alphanumeric also keeps a name from being taken as a command line flag by docker
const CONTAINER_NAME = /^[a-zA-Z0-9][a-zA-Z0-9_.-]*$/;

let instance = null;

class Docker {
    constructor() {
        if (instance === null) {
            instance = this;
            this.ready = false;
        }
        return instance;
    }

    // the command is started by the caller, so a synchronous argument error is caught here too
    async _runCommand(run) {
        try {
            const result = await run();
            return result && result.stdout && result.stdout.replace(/\n$/,'');
        } catch(err) {
            log.error("ERROR: "+err);
            return "";
        }
    }

    async _getShellOutput(cmd) {
        return this._runCommand(() => exec(cmd, { encoding: 'utf8' }));
    }

    async _getShellOutputJSON(cmd) {
        return this._toJSON(await this._getShellOutput(cmd));
    }

    // container names come from the App, so they are never put in a shell command
    async _getCommandOutput(args) {
        return this._runCommand(() => execFile("sudo", args, { encoding: 'utf8' }));
    }

    _toJSON(data) {
        try {
            return JSON.parse(data);
        } catch (err) {
            log.error(`Failed to parse docker output: ${err}`);
            return "";
        }
    }

    _isValidContainer(container) {
        if (typeof container === "string" && CONTAINER_NAME.test(container))
            return true;
        log.error("Invalid container name:", container);
        return false;
    }

    async listContainers() {
        return await this._getShellOutputJSON("sudo docker container ls -a --format '{{json .}}'| jq -r -s .");
    }

    async listImages() {
        return await this._getShellOutputJSON("sudo docker images --format '{{json .}}' | jq -s .");
    }

    async inspectContainer(container) {
        if (!this._isValidContainer(container))
            return "";
        return this._toJSON(await this._getCommandOutput(["docker", "container", "inspect", container]));
    }

    async _opContainer(op,container) {
        if (!this._isValidContainer(container))
            return "";
        return this._getCommandOutput(["docker", "container", op, container]);
    }

    async startContainer(container) {
        return await this._opContainer("start",container);
    }

    async stopContainer(container) {
        return await this._opContainer("stop",container);
    }

    async rmContainer(container) {
        return await this._opContainer("rm",container);
    }

    async _opDocker(op) {
        return this._getShellOutput(`sudo systemctl ${op} docker`);
    }

    async startDocker() {
        return this._opDocker("start");
    }

    async stopDocker() {
        return this._opDocker("stop");
    }

}

 module.exports = new Docker();

 /*
 (async () => {
     const d = new Docker();
     const containerName = "hw";
     log.info("containers:", await d.listContainers());
     await d.startContainer(containerName);
     log.info("containers:", await d.listContainers());
     await d.stopContainer(containerName);
     log.info("inspect container:", await d.inspectContainer(containerName));
     await d.rmContainer(containerName);
     log.info("containers:", await d.listContainers());
     log.info("images:", await d.listImages());
     log.info("status docker:", await d.statusDocker());
     log.info("stop docker:", await d.stopDocker());
     log.info("status docker:", await d.statusDocker());
     log.info("start docker:", await d.startDocker());
     log.info("status docker:", await d.statusDocker());
 })();
 */