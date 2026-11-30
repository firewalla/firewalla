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
// no noPreserveCache(): it evicts the proxied module's dependencies from require.cache,
// which leaves other test files running against half-reloaded modules
const proxyquire = require('proxyquire').noCallThru();

describe('DNSUpstreamHealthCheck', () => {
  function loadHelper(execFileImpl, config = { dns: { verificationDomains: ['health.firewalla.test'] } }) {
    return proxyquire('../util/DNSUpstreamHealthCheck.js', {
      '../net2/logger.js': () => ({
        debug: () => {},
        info: () => {},
        warn: () => {},
        error: () => {}
      }),
      'child-process-promise': {
        execFile: execFileImpl
      },
      '../net2/config.js': {
        getConfig: () => config
      }
    });
  }

  it('should normalize IPv4, hostname and bracketed IPv6 server specs', () => {
    const helper = loadHelper(async () => ({ stdout: '' }));

    expect(helper.normalizeServerSpec('1.1.1.1')).to.deep.equal({
      raw: '1.1.1.1',
      host: '1.1.1.1',
      port: null
    });
    expect(helper.normalizeServerSpec('resolver.example.com#5353')).to.deep.equal({
      raw: 'resolver.example.com#5353',
      host: 'resolver.example.com',
      port: 5353
    });
    expect(helper.normalizeServerSpec('[2606:4700:4700::1111]#5353')).to.deep.equal({
      raw: '[2606:4700:4700::1111]#5353',
      host: '2606:4700:4700::1111',
      port: 5353
    });
  });

  it('should parse only valid IP addresses from dig output', () => {
    const helper = loadHelper(async () => ({ stdout: '' }));
    expect(helper.parseAddresses('1.1.1.1\nnot-an-ip\n2606:4700:4700::1111\n')).to.deep.equal([
      '1.1.1.1',
      '2606:4700:4700::1111'
    ]);
  });

  it('should build dig args with port and query type', () => {
    const helper = loadHelper(async () => ({ stdout: '' }));
    const args = helper.buildDigArgs({
      host: '127.0.0.1',
      port: 8854,
      domain: 'example.com',
      timeout: 4,
      tries: 3
    });
    expect(args).to.deep.equal(['-p', '8854', '@127.0.0.1', 'example.com', 'A', '+short', '+time=4', '+tries=3']);
  });

  it('should build dig args for an IPv6 host without brackets (dig does not accept @[ipv6])', () => {
    const helper = loadHelper(async () => ({ stdout: '' }));
    const args = helper.buildDigArgs({
      host: '2606:4700:4700::1111',
      port: null,
      domain: 'example.com'
    });
    expect(args).to.deep.equal(['@2606:4700:4700::1111', 'example.com', 'A', '+short', '+time=3', '+tries=2']);
  });

  it('should probe a server successfully when dig returns addresses', async () => {
    let seenArgs = null;
    const helper = loadHelper(async (cmd, args) => {
      seenArgs = args;
      return { stdout: '104.18.0.1\n104.18.0.2\n', stderr: '' };
    });

    const result = await helper.probeServer('1.1.1.1#53', {
      domains: ['example.com'],
      timeout: 3,
      tries: 2
    });

    expect(seenArgs).to.include("@1.1.1.1");
    expect(result.healthy).to.equal(true);
    expect(result.domain).to.equal('example.com');
    expect(result.addresses).to.deep.equal(['104.18.0.1', '104.18.0.2']);
  });

  it('should report unhealthy when every probe fails', async () => {
    const helper = loadHelper(async () => {
      const err = new Error('dig failed');
      err.stderr = 'connection timed out';
      throw err;
    });

    const result = await helper.probeLocalServer('127.0.0.1', 8953, {
      domains: ['example.com']
    });

    expect(result.healthy).to.equal(false);
    expect(result.error).to.include('connection timed out');
  });

  it('should report empty server as unhealthy without running dig', async () => {
    let execCalled = false;
    const helper = loadHelper(async () => {
      execCalled = true;
      return { stdout: '' };
    });

    const result = await helper.probeServer('', {
      domains: ['example.com']
    });

    expect(execCalled).to.equal(false);
    expect(result.healthy).to.equal(false);
    expect(result.error).to.equal('empty server');
  });

  describe('UDP probe', () => {
    const dgram = require('dgram');

    // answers the nth attempt and records what the client sent, so the test can assert
    // that a retry keeps the source port and query id a stub resolver would keep
    function fakeServer({ answerOnAttempt = 1, address = '1.2.3.4' }) {
      const seen = [];
      const socket = dgram.createSocket('udp4');
      socket.on('message', (msg, rinfo) => {
        seen.push({ port: rinfo.port, id: msg.readUInt16BE(0), msg });
        if (seen.length !== answerOnAttempt)
          return;
        const question = msg.slice(12);
        const header = Buffer.alloc(12);
        header.writeUInt16BE(msg.readUInt16BE(0), 0);
        header.writeUInt16BE(0x8180, 2); // response, recursion available
        header.writeUInt16BE(1, 4);
        header.writeUInt16BE(1, 6);
        const rr = Buffer.concat([
          Buffer.from([0xc0, 0x0c]), // pointer to the question name
          Buffer.from([0, 1, 0, 1, 0, 0, 0, 60, 0, 4]),
          Buffer.from(address.split('.').map(Number))
        ]);
        const reply = Buffer.concat([header, question, rr]);
        socket.send(reply, 0, reply.length, rinfo.port, rinfo.address);
      });
      return new Promise(resolve => {
        socket.bind(0, '127.0.0.1', () => resolve({ socket, seen, port: socket.address().port }));
      });
    }

    it('should encode and parse back an A query and its answer', () => {
      const helper = loadHelper(async () => ({ stdout: '' }));
      const query = helper.encodeQuery(0x1234, 'health.firewalla.test');

      expect(query.readUInt16BE(0)).to.equal(0x1234);
      expect(query.readUInt16BE(4)).to.equal(1);
      expect(query.slice(12, 19).toString('ascii')).to.equal('\x06health');
      expect(helper.parseAnswerAddresses(query, 0x1234)).to.deep.equal([]); // a query carries no answer
    });

    it('should ignore an answer that does not match the query id', async () => {
      const helper = loadHelper(async () => ({ stdout: '' }));
      const server = await fakeServer({ answerOnAttempt: 1 });
      try {
        const reply = await new Promise(resolve => {
          const client = dgram.createSocket('udp4');
          const query = helper.encodeQuery(0x4321, 'health.firewalla.test');
          client.on('message', msg => { client.close(); resolve(msg); });
          client.send(query, 0, query.length, server.port, '127.0.0.1');
        });
        expect(helper.parseAnswerAddresses(reply, 0x4321)).to.deep.equal(['1.2.3.4']);
        expect(helper.parseAnswerAddresses(reply, 0x1111)).to.deep.equal([]);
      } finally {
        server.socket.close();
      }
    });

    it('should not throw on a truncated or malformed reply carrying the query id', () => {
      const helper = loadHelper(async () => ({ stdout: '' }));
      const header = Buffer.alloc(12);
      header.writeUInt16BE(0x2222, 0);
      header.writeUInt16BE(0x8180, 2);
      header.writeUInt16BE(1, 4);
      header.writeUInt16BE(1, 6); // claims an answer the buffer does not hold
      const question = Buffer.concat([
        Buffer.from([4]), Buffer.from('test', 'ascii'), Buffer.alloc(1),
        Buffer.from([0, 1, 0, 1])
      ]);

      // record cut short right after the compression pointer, and a name that runs off the end
      expect(helper.parseAnswerAddresses(Buffer.concat([header, question, Buffer.from([0xc0, 0x0c, 0, 1])]), 0x2222)).to.deep.equal([]);
      expect(helper.parseAnswerAddresses(Buffer.concat([header, question, Buffer.from([0x3f, 0x61, 0x62])]), 0x2222)).to.deep.equal([]);
      // an rdlength that points past the end of the buffer
      expect(helper.parseAnswerAddresses(Buffer.concat([
        header, question, Buffer.from([0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0xff, 0xff, 1, 2, 3, 4])
      ]), 0x2222)).to.deep.equal([]);
    });

    it('should retry a timed-out query on the same socket with the same id', async () => {
      const helper = loadHelper(async () => ({ stdout: '' }));
      const server = await fakeServer({ answerOnAttempt: 2, address: '5.6.7.8' });
      try {
        const result = await helper.queryAOverUDP({
          host: '127.0.0.1',
          port: server.port,
          srcIP: '127.0.0.1',
          domain: 'health.firewalla.test',
          timeout: 1,
          tries: 2
        });

        expect(result.addresses).to.deep.equal(['5.6.7.8']);
        expect(server.seen).to.have.lengthOf(2);
        expect(server.seen[1].port).to.equal(server.seen[0].port);
        expect(server.seen[1].id).to.equal(server.seen[0].id);
      } finally {
        server.socket.close();
      }
    }).timeout(5000);

    it('should report unhealthy when no attempt is answered', async () => {
      const helper = loadHelper(async () => ({ stdout: '' }));
      const server = await fakeServer({ answerOnAttempt: 99 });
      try {
        const result = await helper.probeServerOverUDP('127.0.0.1', server.port, {
          srcIP: '127.0.0.1',
          domains: ['health.firewalla.test'],
          timeout: 1,
          tries: 2
        });

        expect(result.healthy).to.equal(false);
        expect(result.addresses).to.deep.equal([]);
        expect(server.seen).to.have.lengthOf(2);
      } finally {
        server.socket.close();
      }
    }).timeout(6000);

    it('should move on to the next verification domain and report the first answer', async () => {
      const helper = loadHelper(async () => ({ stdout: '' }));
      const server = await fakeServer({ answerOnAttempt: 3, address: '9.9.9.9' }); // first domain fails both tries
      try {
        const result = await helper.probeServerOverUDP('127.0.0.1', server.port, {
          srcIP: '127.0.0.1',
          domains: ['first.firewalla.test', 'second.firewalla.test'],
          timeout: 1,
          tries: 2
        });

        expect(result.healthy).to.equal(true);
        expect(result.domain).to.equal('second.firewalla.test');
        expect(result.addresses).to.deep.equal(['9.9.9.9']);
      } finally {
        server.socket.close();
      }
    }).timeout(8000);
  });

  it('should summarize an empty result set as unhealthy', () => {
    const helper = loadHelper(async () => ({ stdout: '' }));
    const summary = helper.summarizeProbeResults([]);

    expect(summary.healthy).to.equal(false);
    expect(summary.firstHealthy).to.equal(undefined);
    expect(summary.firstError).to.equal(undefined);
    expect(summary.error).to.equal(null);
  });

  it('should summarize multiple probe results', () => {
    const helper = loadHelper(async () => ({ stdout: '' }));
    const summary = helper.summarizeProbeResults([
      { server: '1.1.1.1', healthy: false, error: 'timeout' },
      { server: '9.9.9.9', healthy: true, addresses: ['9.9.9.9'] }
    ]);

    expect(summary.healthy).to.equal(true);
    expect(summary.firstHealthy.server).to.equal('9.9.9.9');
    expect(summary.firstError.server).to.equal('1.1.1.1');
  });
});
