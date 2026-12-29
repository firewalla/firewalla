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

const chai = require('chai');
const expect = chai.expect;
// noCallThru: the real dependencies pull in the logger and redis
const proxyquire = require('proxyquire').noPreserveCache().noCallThru();

const upnpHttp = require('../extension/upnp/upnpHttp.js');

const SUBNET_PREFIX = '192.0.2.';
const BOX = `${SUBNET_PREFIX}254`;
const BOX_SECONDARY = `${SUBNET_PREFIX}253`;

describe('SSDPSensor onResponse', () => {
  let fetches, sensor;

  beforeEach(() => {
    fetches = [];
    const noop = () => {};
    const SSDPSensor = proxyquire('../sensor/SSDPSensor.js', {
      '../net2/logger.js': () => ({ debug: noop, verbose: noop, info: noop, warn: noop, error: noop }),
      './Sensor.js': { Sensor: class { constructor(config) { this.config = config; } } },
      '../sensor/SensorEventManager.js': { getInstance: () => ({ once: noop, on: noop, emitEvent: noop }) },
      'node-ssdp': { Client: class {} },
      '../extension/upnp/upnpHttp.js': {
        onResponder: upnpHttp.onResponder,
        displayUrl: upnpHttp.displayUrl,
        // each fetch stays pending until the test settles it
        fetch: (options) => new Promise((resolve, reject) => fetches.push({ uri: options.uri, resolve, reject })),
      },
      '../extension/xml2json/xml2json.js': { parse: async () => ({}) },
      '../util/Layer2.js': {},
      '../net2/SysManager.js': { inMySubnets4: ip => ip.startsWith(SUBNET_PREFIX), getInterfaces: () => [{ ip_address: BOX, ip4_addresses: [BOX, BOX_SECONDARY] }] },
      '../net2/Message.js': {},
      '../util/scheduler.js': { ChangeGate: class {} },
    });
    sensor = new SSDPSensor({ cacheTTL: 3600 });
    sensor.run();
  });

  function reply(responder, location = `http://${responder}:5000/desc.xml`) {
    sensor.onResponse({ LOCATION: location }, 200, { family: 'IPv4', address: responder, port: 1900 });
  }

  const settle = () => new Promise(resolve => setImmediate(resolve));

  it('should fetch a description on the responder', () => {
    reply(`${SUBNET_PREFIX}10`);
    expect(fetches.map(f => f.uri)).to.eql([`http://${SUBNET_PREFIX}10:5000/desc.xml`]);
  });

  it('should drop a location that is not on the responder', () => {
    reply(`${SUBNET_PREFIX}10`, `http://${SUBNET_PREFIX}11:5000/desc.xml`);
    reply(`${SUBNET_PREFIX}10`, 'http://127.0.0.1:8834/desc.xml');
    reply(`${SUBNET_PREFIX}10`, 'not a url');
    expect(fetches).to.eql([]);
  });

  it('should drop a reply from the box itself', () => {
    reply(BOX, `http://${BOX}:8834/v1/encipher/simple?command=cmd&item=reboot`);
    reply(BOX, `http://${BOX}:35163/rootDesc.xml`);
    reply(BOX_SECONDARY, `http://${BOX_SECONDARY}:8834/desc.xml`);
    expect(fetches).to.eql([]);
  });

  it('should drop a responder outside of the monitored subnets', () => {
    reply('198.51.100.10');
    expect(fetches).to.eql([]);
  });

  it('should keep a responder throttled after a failed fetch', async () => {
    reply(`${SUBNET_PREFIX}10`);
    fetches[0].reject(new Error('UPnP HTTP body too large'));
    await settle();
    expect(sensor.fetching).to.equal(0);
    reply(`${SUBNET_PREFIX}10`);
    expect(fetches.length).to.equal(1);
  });

  it('should drop a fifth concurrent fetch without throttling its responder', async () => {
    for (let i = 1; i <= 5; i++) reply(`${SUBNET_PREFIX}${i}`);
    expect(fetches.length).to.equal(4);
    expect(sensor.fetching).to.equal(4);

    fetches[0].resolve({ statusCode: 200, body: '' });
    await settle();
    expect(sensor.fetching).to.equal(3);
    reply(`${SUBNET_PREFIX}5`);
    expect(fetches.length).to.equal(5);
    expect(fetches[4].uri).to.equal(`http://${SUBNET_PREFIX}5:5000/desc.xml`);
  });
});
