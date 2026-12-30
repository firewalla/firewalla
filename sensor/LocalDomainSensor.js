/*    Copyright 2020-2026 Firewalla Inc.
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

const log = require('../net2/logger.js')(__filename);
const Sensor = require('./Sensor.js').Sensor;
const HostManager = require("../net2/HostManager.js");
const hostManager = new HostManager();
const DNSMASQ = require('../extension/dnsmasq/dnsmasq.js');
const sem = require('../sensor/SensorEventManager.js').getInstance();
const dnsmasq = new DNSMASQ();
const featureName = 'local_domain';
const f = require('../net2/Firewalla.js');
const fc = require('../net2/config.js');
const FILTER_DIR = f.getUserConfigFolder() + "/dnsmasq";
const ADDN_HOSTS_CONF = FILTER_DIR + "/addn_hosts.conf";
const LOCAL_DOMAIN_BLOCK_CONF = FILTER_DIR + "/local_domain_block.conf";
const rclient = require('../util/redis_manager.js').getRedisClient();
const BLACK_HOLE = "127.0.0.1#33333";
const HOSTS_DIR = f.getRuntimeInfoFolder() + "/hosts";
const fs = require('fs');
const Promise = require('bluebird');
const Constants = require('../net2/Constants.js');
const { getLocalDomainSuffix } = require('../util/util.js');
Promise.promisifyAll(fs);
const { execFile } = require('child-process-promise');

class LocalDomainSensor extends Sensor {
    async run() {
        this.hookFeature(featureName);
        sem.on('LocalDomainUpdate', async (event) => {
            const macArr = event.macArr || [];
            if (macArr.includes('0.0.0.0')) {
                if (fc.isFeatureOn(featureName))
                  await this.updateLocalDomainBlockConf();
                await this.localDomainSuffixUpdate();
                return;
            }
            for (const mac of macArr) {
                const host = await hostManager.getHostAsync(mac);
                await host.updateHostsFile().catch((err) => {
                    log.error(`Failed to update hosts file for ${host.o.mac}`, err.messsage);
                });
            }
        });
    }

    async globalOn() {
        await execFile("mkdir", ["-p", HOSTS_DIR]);
        await dnsmasq.writeConfig(ADDN_HOSTS_CONF, "addn-hosts=" + HOSTS_DIR);
        await this.updateLocalDomainBlockConf();
        await this.localDomainSuffixUpdate();
    }

    // a suffix stored by an older build was never validated, so it is sanitized here too and
    // not only where it is set: a value that is not a domain name would otherwise keep
    // injecting directives into the config, or stop dnsmasq from starting
    async getSuffix() {
        const stored = await rclient.getAsync(Constants.REDIS_KEY_LOCAL_DOMAIN_SUFFIX);
        const suffix = getLocalDomainSuffix(stored);
        if (stored && suffix !== stored)
            log.error(`Stored local domain suffix is not usable, serving`, suffix, `instead of`, stored);
        return suffix;
    }

    async updateLocalDomainBlockConf() {
        const suffix = await this.getSuffix();
        let noForward = await rclient.getAsync(Constants.REDIS_KEY_LOCAL_DOMAIN_NO_FORWARD);
        noForward = noForward && JSON.parse(noForward) || false;
        // use the highest priority for this directive in case there is another server or server-high directive using another upstream
        if (noForward)
          await dnsmasq.writeConfig(LOCAL_DOMAIN_BLOCK_CONF, `server-uhigh=/${suffix}/${BLACK_HOLE}`);
        else
          await fs.unlinkAsync(LOCAL_DOMAIN_BLOCK_CONF).catch((err) => {});
        dnsmasq.scheduleRestartDNSService();
    }

    async globalOff() {
        try {
            await fs.unlinkAsync(ADDN_HOSTS_CONF);
            await fs.unlinkAsync(LOCAL_DOMAIN_BLOCK_CONF).catch((err) => {});
            dnsmasq.scheduleRestartDNSService();
        } catch (err) {
            if (err.code === 'ENOENT') {
                log.info(`Dnsmasq: No ${ADDN_HOSTS_CONF}, skip remove`);
            } else {
                log.warn(`Dnsmasq: Error when remove ${ADDN_HOSTS_CONF}`, err);
            }
        }
    }

    async localDomainSuffixUpdate() {
        const hosts = await hostManager.getHostsAsync();
        for (const host of hosts) {
            if (host && host.o && host.o.mac) {
                await host.updateHostsFile().catch((err) => {
                    log.error(`Failed to update hosts file for ${host.o.mac}`, err.messsage);
                });
            }
        }
    }
}

module.exports = LocalDomainSensor;
