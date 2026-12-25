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
const http = require('http');
// noCallThru: the real xml2json wrapper pulls in the logger and redis
const proxyquire = require('proxyquire').noPreserveCache().noCallThru();

const GATEWAY = '192.0.2.1';
const OTHER_HOST = '192.0.2.9';
const BOX = '192.0.2.254';
const IGD = 'urn:schemas-upnp-org:device:InternetGatewayDevice:1';
const WAN_IP_CONNECTION = 'urn:schemas-upnp-org:service:WANIPConnection:1';

describe('nat-upnp', function () {

  describe('ssdp parseResponse', () => {
    // no interface means no socket is opened, replies are fed to parseResponse directly
    const ssdp = proxyquire('../extension/upnp/nat-upnp/ssdp.js', {
      os: { networkInterfaces: () => ({}) }
    });

    function accepted(location, source, allowedSourceAddress = GATEWAY, listenAddr = null) {
      const client = ssdp.create({ allowedSourceAddress });
      // set after create, so no socket is bound to it
      client.listenAddr = listenAddr;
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

    for (const port of [8833, 8834, 8837]) {
      it(`should drop a description on a box API of the box itself: ${port}`, () => {
        expect(accepted(`http://${BOX}:${port}/v1/encipher/simple?command=get&item=ping`, BOX, BOX, BOX)).to.equal(false);
      });
    }

    it('should drop a box API port written with a leading zero', () => {
      expect(accepted(`http://${BOX}:08834/desc.xml`, BOX, BOX, BOX)).to.equal(false);
    });

    it('should accept a description on the box itself on another port', () => {
      expect(accepted(`http://${BOX}:35163/rootDesc.xml`, BOX, BOX, BOX)).to.equal(true);
    });

    it('should accept an API port on a device that is not the box', () => {
      expect(accepted(`http://${GATEWAY}:8834/rootDesc.xml`, GATEWAY, GATEWAY, BOX)).to.equal(true);
    });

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
      '../upnpHttp.js': { fetch: async () => ({ statusCode: 200, body: '' }), onBoxApi: require('../extension/upnp/upnpHttp.js').onBoxApi },
      '../../xml2json/xml2json.js': {
        parse: async () => ({
          device: { serviceList: { service: { serviceType: WAN_IP_CONNECTION, controlURL, SCPDURL: '/scpd.xml' } } }
        })
      }
    });

    function getService(url, boxAddress) {
      controlURL = url;
      const dev = device.create(DESCRIPTION, boxAddress);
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
    for (const port of [8833, 8834, 8837]) {
      it(`should reject a control URL on a box API when the device is the box: ${port}`, async () => {
        const { err, info } = await getService(`http://${GATEWAY}:${port}/v1/encipher/simple?command=cmd&item=reboot`, GATEWAY);
        expect(err).to.be.an('error');
        expect(err.message).to.equal('Service on a box API');
        expect(info).to.equal(undefined);
      });
    }

    it('should reject a box API port written with a leading zero', async () => {
      const { err } = await getService(`http://${GATEWAY}:08834/ctl`, GATEWAY);
      expect(err.message).to.equal('Service on a box API');
    });

    it('should accept a control URL on the box itself on another port', async () => {
      const { err, info } = await getService('/ctl/IPConn', GATEWAY);
      expect(err).to.equal(null);
      expect(info.controlURL).to.equal(`http://${GATEWAY}:5000/ctl/IPConn`);
    });

    it('should accept an API port on a device that is not the box', async () => {
      const { err } = await getService(`http://${GATEWAY}:8834/ctl`, BOX);
      expect(err).to.equal(null);
    });

    for (const url of foreignControlURLs) {
      it(`should reject a control URL that is not on the device: ${url}`, async () => {
        const { err, info } = await getService(url);
        expect(err).to.be.an('error');
        expect(err.message).to.equal('Service not on the device');
        expect(info).to.equal(undefined);
      });
    }
  });

  describe('upnpHttp fetch', () => {
    const upnpHttp = require('../extension/upnp/upnpHttp.js');
    const LIMITS = { maxBytes: 1024, timeoutMs: 500 };
    let server, base, sockets;

    before(done => {
      sockets = new Set();
      server = http.createServer((req, res) => {
        switch (req.url.split('?')[0]) {
          case '/normal':
            res.end('<root>ok</root>');
            break;
          case '/big-length':
            res.writeHead(200, { 'Content-Length': 10 * 1024 * 1024 });
            res.write('x');
            break;
          case '/big-chunked':
            res.writeHead(200);
            for (let i = 0; i < 8; i++) res.write(Buffer.alloc(512, 'x'));
            break;
          case '/drip': {
            res.writeHead(200);
            const t = setInterval(() => res.write('x'), 50);
            res.on('close', () => clearInterval(t));
            break;
          }
        }
      });
      server.on('connection', s => { sockets.add(s); s.on('close', () => sockets.delete(s)); });
      server.listen(0, '127.0.0.1', () => {
        base = `http://127.0.0.1:${server.address().port}`;
        done();
      });
    });

    after(done => {
      for (const s of sockets) s.destroy();
      server.close(done);
    });

    it('should resolve a normal body', async () => {
      const res = await upnpHttp.fetch({ uri: `${base}/normal` }, LIMITS);
      expect(res).to.eql({ statusCode: 200, body: '<root>ok</root>' });
    });

    it('should reject an oversized Content-Length', async () => {
      const err = await upnpHttp.fetch({ uri: `${base}/big-length` }, LIMITS).catch(e => e);
      expect(err.message).to.match(/too large/);
    });

    it('should reject a body past the limit without Content-Length', async () => {
      const err = await upnpHttp.fetch({ uri: `${base}/big-chunked` }, LIMITS).catch(e => e);
      expect(err.message).to.match(/too large/);
    });

    it('should reject a slow drip at the total deadline', async () => {
      const start = Date.now();
      const err = await upnpHttp.fetch({ uri: `${base}/drip` }, { maxBytes: 1024 * 1024, timeoutMs: 300 }).catch(e => e);
      expect(err.message).to.match(/timed out/);
      expect(Date.now() - start).to.be.below(1000);
    });

    it('should name the URL without userinfo or query', async () => {
      const port = server.address().port;
      const err = await upnpHttp.fetch({ uri: `http://user:secret@127.0.0.1:${port}/big-length?token=secret` }, LIMITS).catch(e => e);
      expect(err.message).to.contain(`http://127.0.0.1:${port}/big-length`);
      expect(err.message).to.not.contain('secret');
    });

    it('should reject an unsupported protocol', async () => {
      const err = await upnpHttp.fetch({ uri: 'ftp://127.0.0.1/desc.xml' }, LIMITS).catch(e => e);
      expect(err).to.be.an('error');
    });
  });
});
