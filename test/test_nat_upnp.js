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
// noCallThru: the real xml2json wrapper pulls in the logger and redis
const proxyquire = require('proxyquire').noPreserveCache().noCallThru();

const GATEWAY = '192.0.2.1';
const OTHER_HOST = '192.0.2.9';
const IGD = 'urn:schemas-upnp-org:device:InternetGatewayDevice:1';
const WAN_IP_CONNECTION = 'urn:schemas-upnp-org:service:WANIPConnection:1';

describe('nat-upnp', function () {

  describe('ssdp parseResponse', () => {
    // no interface means no socket is opened, replies are fed to parseResponse directly
    const ssdp = proxyquire('../extension/upnp/nat-upnp/ssdp.js', {
      os: { networkInterfaces: () => ({}) }
    });

    function accepted(location, source, allowedSourceAddress = GATEWAY) {
      const client = ssdp.create({ allowedSourceAddress });
      let emitted = false;
      client.on('_device', () => { emitted = true; });
      const reply = 'HTTP/1.1 200 OK\r\n' +
        `ST: ${IGD}\r\n` +
        (location ? `LOCATION: ${location}\r\n` : '') +
        '\r\n';
      client.parseResponse(reply, GATEWAY, source && { address: source });
      return emitted;
    }

    it('should accept a description on the responder', () => {
      expect(accepted(`http://${GATEWAY}:5000/rootDesc.xml`, GATEWAY)).to.equal(true);
    });

    it('should accept a description on the responder when no source is enforced', () => {
      expect(accepted(`http://${OTHER_HOST}/desc.xml`, OTHER_HOST, null)).to.equal(true);
    });

    // one per line: every form names a host other than the responder
    const foreignLocations = [
      'http://127.0.0.1:8834/v1/encipher/simple?command=cmd&item=debugOn',
      'http://localhost:8834/desc.xml',
      'http://127.1:8834/desc.xml',
      `http://${GATEWAY}@127.0.0.1:8834/desc.xml`,
      `http://${OTHER_HOST}/desc.xml`,
    ];
    for (const location of foreignLocations) {
      it(`should drop a description that is not on the responder: ${location}`, () => {
        expect(accepted(location, GATEWAY)).to.equal(false);
      });
    }

    it('should drop a description not on the responder when no source is enforced', () => {
      expect(accepted('http://127.0.0.1:8834/desc.xml', OTHER_HOST, null)).to.equal(false);
    });

    // url.parse throws on the first with every node version and on the second with node 20 and later
    const malformedLocations = [
      `http://%ZZ@${GATEWAY}/desc.xml`,
      'http://[::1/desc.xml',
    ];
    for (const location of malformedLocations) {
      it(`should drop a malformed location without throwing: ${location}`, () => {
        expect(() => accepted(location, GATEWAY)).to.not.throw();
        expect(accepted(location, GATEWAY)).to.equal(false);
      });
    }

    it('should drop a reply with no location', () => {
      expect(accepted(null, GATEWAY)).to.equal(false);
    });

    it('should drop a reply from another source than the enforced one', () => {
      expect(accepted(`http://${OTHER_HOST}/desc.xml`, OTHER_HOST)).to.equal(false);
    });
  });

  describe('device getService', () => {
    const DESCRIPTION = `http://${GATEWAY}:5000/rootDesc.xml`;
    let controlURL;

    const device = proxyquire('../extension/upnp/nat-upnp/device.js', {
      '../nat-upnp': {},
      request: (options, callback) => callback(null, { statusCode: 200 }, ''),
      '../../xml2json/xml2json.js': {
        parse: async () => ({
          device: { serviceList: { service: { serviceType: WAN_IP_CONNECTION, controlURL, SCPDURL: '/scpd.xml' } } }
        })
      }
    });

    function getService(url) {
      controlURL = url;
      const dev = device.create(DESCRIPTION);
      return new Promise(resolve => dev.getService(dev.services, (err, info) => resolve({ err, info })));
    }

    it('should resolve a relative control URL against the description', async () => {
      const { err, info } = await getService('/ctl/IPConn');
      expect(err).to.equal(null);
      expect(info.controlURL).to.equal(`http://${GATEWAY}:5000/ctl/IPConn`);
    });

    it('should accept an absolute control URL on the device, on another port', async () => {
      const { err, info } = await getService(`http://${GATEWAY}:5431/ctl/IPConn`);
      expect(err).to.equal(null);
      expect(info.controlURL).to.equal(`http://${GATEWAY}:5431/ctl/IPConn`);
    });

    it('should keep a protocol-relative control URL on the device', async () => {
      const { err, info } = await getService(`//${OTHER_HOST}/ctl`);
      expect(err).to.equal(null);
      expect(info.controlURL).to.equal(`http://${GATEWAY}:5000//${OTHER_HOST}/ctl`);
    });

    // one per line: every form names a host other than the one that served the description
    const foreignControlURLs = [
      'http://127.0.0.1:8834/v1/encipher/simple?command=cmd&item=reboot',
      'http://localhost:8834/ctl',
      `http://${GATEWAY}@127.0.0.1:8834/ctl`,
      `http://${OTHER_HOST}/ctl`,
    ];
    for (const url of foreignControlURLs) {
      it(`should reject a control URL that is not on the device: ${url}`, async () => {
        const { err, info } = await getService(url);
        expect(err).to.be.an('error');
        expect(err.message).to.equal('Service not on the device');
        expect(info).to.equal(undefined);
      });
    }
  });
});
