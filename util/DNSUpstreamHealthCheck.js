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

const log = require('../net2/logger.js')(__filename);

const net = require('net');
const dgram = require('dgram');
const { execFile } = require('child-process-promise');
const fc = require('../net2/config.js');

const DEFAULT_TIMEOUT = 3;
const DEFAULT_TRIES = 2;
const DEFAULT_VERIFICATION_DOMAINS = ["firewalla.encipher.io", "github.com", "api.firewalla.com"];

function getVerificationDomains(domains) {
  if (Array.isArray(domains) && domains.length > 0)
    return domains.filter(Boolean);
  const config = fc.getConfig();
  return config && config.dns && Array.isArray(config.dns.verificationDomains) && config.dns.verificationDomains.length > 0
    ? config.dns.verificationDomains.filter(Boolean)
    : DEFAULT_VERIFICATION_DOMAINS;
}

function normalizeServerSpec(serverSpec) {
  const raw = typeof serverSpec === 'string' ? serverSpec.trim() : '';
  let host = raw;
  let port = null;

  if (!raw)
    return { raw, host: '', port: null };

  const bracketMatch = raw.match(/^\[([^\]]+)\](?:[:#](\d+))?$/);
  if (bracketMatch) {
    return {
      raw,
      host: bracketMatch[1],
      port: bracketMatch[2] ? Number(bracketMatch[2]) : null
    };
  }

  const hashIndex = raw.lastIndexOf('#');
  if (hashIndex > 0) {
    const portPart = raw.substring(hashIndex + 1);
    if (/^\d+$/.test(portPart)) {
      host = raw.substring(0, hashIndex);
      port = Number(portPart);
      return { raw, host, port };
    }
  }

  if (net.isIP(raw) !== 6) {
    const colonIndex = raw.lastIndexOf(':');
    if (colonIndex > 0) {
      const portPart = raw.substring(colonIndex + 1);
      const hostPart = raw.substring(0, colonIndex);
      if (/^\d+$/.test(portPart) && net.isIP(hostPart) !== 6) {
        host = hostPart;
        port = Number(portPart);
      }
    }
  }

  return { raw, host, port };
}

function buildDigArgs({ host, port, domain, timeout = DEFAULT_TIMEOUT, tries = DEFAULT_TRIES }) {
  const args = [];
  if (port) args.push('-p', String(Number(port)));
  args.push(
    `@${host}`,
    domain,
    'A',
    '+short',
    `+time=${Number(timeout)}`,
    `+tries=${Number(tries)}`
  );
  return args;
}

function parseAddresses(stdout) {
  return String(stdout || '')
    .split('\n')
    .map(line => line.trim())
    .filter(line => net.isIP(line) !== 0);
}

// A stub resolver retransmits a timed-out query on the same socket with the same query id.
// dnsmasq only recognizes that as a retry and moves on to the next upstream, so a probe of a
// local dnsmasq has to behave the same way or it never sees the failover a real client gets.
// dig cannot: it binds a new socket per try, which also makes a fixed source port unusable.
function encodeQuery(id, domain) {
  const labels = String(domain).split('.').filter(Boolean);
  const header = Buffer.alloc(12);
  header.writeUInt16BE(id, 0);
  header.writeUInt16BE(0x0100, 2); // standard query, recursion desired
  header.writeUInt16BE(1, 4); // one question
  const question = Buffer.concat(labels.map(label => {
    const name = Buffer.from(label, 'ascii');
    return Buffer.concat([Buffer.from([name.length]), name]);
  }).concat([Buffer.alloc(1)]));
  const trailer = Buffer.alloc(4);
  trailer.writeUInt16BE(1, 0); // A
  trailer.writeUInt16BE(1, 2); // IN
  return Buffer.concat([header, question, trailer]);
}

function skipName(msg, offset) {
  while (offset < msg.length) {
    const length = msg[offset];
    if (length === 0)
      return offset + 1;
    if ((length & 0xc0) === 0xc0) // compression pointer, always the last label
      return offset + 2;
    offset += length + 1;
  }
  return msg.length;
}

function parseAnswerAddresses(msg, id) {
  if (!Buffer.isBuffer(msg) || msg.length < 12 || msg.readUInt16BE(0) !== id)
    return [];
  if ((msg[2] & 0x80) === 0 || (msg[3] & 0x0f) !== 0) // not a response, or not NOERROR
    return [];
  const questions = msg.readUInt16BE(4);
  const answers = msg.readUInt16BE(6);
  let offset = 12;
  for (let i = 0; i < questions; i++)
    offset = skipName(msg, offset) + 4;
  const addresses = [];
  for (let i = 0; i < answers; i++) {
    offset = skipName(msg, offset);
    if (offset + 10 > msg.length) // a truncated or malformed record, nothing more to read
      break;
    const type = msg.readUInt16BE(offset);
    const rdLength = msg.readUInt16BE(offset + 8);
    const rdOffset = offset + 10;
    if (rdOffset + rdLength > msg.length)
      break;
    if (type === 1 && rdLength === 4)
      addresses.push(Array.from(msg.slice(rdOffset, rdOffset + 4)).join('.'));
    offset = rdOffset + rdLength;
  }
  return addresses;
}

// resolves to { addresses, error }, never rejects
function queryAOverUDP({ host, port, srcIP, domain, timeout = DEFAULT_TIMEOUT, tries = DEFAULT_TRIES }) {
  return new Promise(resolve => {
    const id = Math.floor(Math.random() * 65536);
    const query = encodeQuery(id, domain);
    const socket = dgram.createSocket('udp4');
    let triesLeft = Number(tries);
    let timer = null;
    let settled = false;
    const done = (addresses, error) => {
      if (settled)
        return;
      settled = true;
      clearTimeout(timer);
      socket.close(() => resolve({ addresses, error }));
    };
    const send = () => {
      if (triesLeft-- <= 0)
        return done([], `no response from ${host}#${port} for ${domain}`);
      socket.send(query, 0, query.length, Number(port), host, err => {
        if (err)
          done([], err.message);
      });
      timer = setTimeout(send, Number(timeout) * 1000);
    };
    socket.on('error', err => done([], err.message));
    socket.on('message', (msg, rinfo) => {
      if (rinfo.address !== host) // the socket is not connected, so anyone on the network can send here
        return;
      const addresses = parseAnswerAddresses(msg, id);
      if (addresses.length > 0)
        done(addresses, null);
    });
    // source address matters: dnsmasq answers per network, and binding fails once the
    // interface is gone, which is the answer the caller wants anyway
    socket.bind(0, srcIP, send);
  });
}

// same result shape as probeServer, but over a socket instead of dig
async function probeServerOverUDP(host, port, options = {}) {
  const domains = getVerificationDomains(options.domains);
  const timeout = options.timeout || DEFAULT_TIMEOUT;
  const tries = options.tries || DEFAULT_TRIES;
  const result = {
    server: `${host}#${port}`,
    host,
    port,
    healthy: false,
    domain: null,
    addresses: [],
    error: null
  };

  for (const domain of domains) {
    const { addresses, error } = await queryAOverUDP({ host, port, srcIP: options.srcIP, domain, timeout, tries });
    if (addresses.length > 0) {
      result.healthy = true;
      result.domain = domain;
      result.addresses = addresses;
      result.error = null;
      return result;
    }
    result.error = error;
    log.debug(`Probe failed on ${result.server} for ${domain}`, error);
  }

  return result;
}

async function probeServer(serverSpec, options = {}) {
  const normalized = typeof serverSpec === 'string' ? normalizeServerSpec(serverSpec) : serverSpec;
  const domains = getVerificationDomains(options.domains);
  const timeout = options.timeout || DEFAULT_TIMEOUT;
  const tries = options.tries || DEFAULT_TRIES;
  const result = {
    server: normalized.raw || normalized.host,
    host: normalized.host,
    port: normalized.port,
    healthy: false,
    domain: null,
    addresses: [],
    error: null
  };

  if (!normalized.host) {
    result.error = 'empty server';
    return result;
  }

  for (const domain of domains) {
    const args = buildDigArgs({
      host: normalized.host,
      port: normalized.port,
      domain,
      timeout,
      tries
    });
    try {
      const { stdout, stderr } = await execFile('dig', args);
      const addresses = parseAddresses(stdout);
      if (addresses.length > 0) {
        result.healthy = true;
        result.domain = domain;
        result.addresses = addresses;
        result.error = null;
        return result;
      }
      result.error = stderr || stdout || `no valid address returned for ${domain}`;
    } catch (err) {
      result.error = [err.stderr, err.stdout, err.message].filter(Boolean).join(' | ');
      log.debug(`Probe failed on ${normalized.raw || normalized.host} for ${domain}`, result.error);
    }
  }

  return result;
}

async function probeLocalServer(host, port, options = {}) {
  return probeServer({
    raw: `${host}${port ? `#${port}` : ''}`,
    host,
    port
  }, options);
}

async function probeServers(servers, options = {}) {
  const results = [];
  for (const server of (Array.isArray(servers) ? servers : [])) {
    results.push(await probeServer(server, options));
  }
  return results;
}

function summarizeProbeResults(results) {
  const probeResults = Array.isArray(results) ? results : [];
  const firstHealthy = probeResults.find(result => result && result.healthy);
  const firstError = probeResults.find(result => result && result.error);
  return {
    healthy: Boolean(firstHealthy),
    firstHealthy,
    firstError,
    error: firstHealthy ? null : (firstError ? (firstError.error !== undefined ? firstError.error : null) : null)
  };
}

const CONTROL_TIMEOUT_MS = 1000;

// Returns a function that drops names from a local caching resolver's cache
// through its control channel, so a health probe that follows has to reach the
// upstream instead of being answered from the cache (or from a stale entry once
// the upstream is gone). The returned function never throws: when the channel
// is not there (skipCode, e.g. the resolver is not running) the cache is left as
// it is. connect: net.connect options; prefix: protocol prefix of the command.
function createCacheFlusher({ connect, prefix = '', skipCode, label }) {
  let failing = false;
  return async function flushCache(names) {
    for (const name of names) {
      const reply = await new Promise((resolve) => {
        let data = '';
        const socket = net.connect(connect);
        socket.setTimeout(CONTROL_TIMEOUT_MS);
        socket.on('connect', () => socket.end(`${prefix}flush ${name}\n`));
        socket.on('data', (chunk) => { data += chunk; });
        socket.on('timeout', () => { socket.destroy(); resolve('error timeout'); });
        socket.on('error', (err) => resolve(err.code === skipCode ? 'skip' : `error ${err.message}`));
        socket.on('close', () => resolve(data.trim()));
      });
      if (reply === 'skip')
        return;
      // health checks run every minute; report a failure once, not every time
      const failed = !reply.startsWith('ok');
      if (failed && !failing)
        log.warn(`Failed to flush ${name} from ${label} cache:`, reply);
      else if (!failed && failing)
        log.info(`Flushing ${label} cache works again`);
      failing = failed;
    }
  };
}

module.exports = {
  DEFAULT_TIMEOUT,
  DEFAULT_TRIES,
  DEFAULT_VERIFICATION_DOMAINS,
  buildDigArgs,
  createCacheFlusher,
  encodeQuery,
  getVerificationDomains,
  normalizeServerSpec,
  parseAddresses,
  parseAnswerAddresses,
  probeServerOverUDP,
  queryAOverUDP,
  probeLocalServer,
  probeServer,
  probeServers,
  summarizeProbeResults
};
