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

// HTTP exchanges with LAN UPnP devices, shared by SSDPSensor and nat-upnp

const request = require('request');
const url = require('url');

// url.parse, not URL: request resolves string URIs with url.parse, so this sees the host the GET reaches
function onResponder(location, address) {
  try {
    return url.parse(location || '').hostname === address;
  } catch (e) {
    return false;
  }
}

// HTTP APIs the box serves on its LAN addresses: FireApi (8833, 8834) and FireRouter (8837).
// A UPnP device on the box itself is miniupnpd, on a port of its own, never one of these
const BOX_API_PORTS = [8833, 8834, 8837];

function onBoxApi(location, boxAddress) {
  if (!boxAddress) return false;
  try {
    const p = url.parse(location || '');
    // numeric, since url.parse keeps a port such as 08834 as written
    return p.hostname === boxAddress && BOX_API_PORTS.includes(Number(p.port));
  } catch (e) {
    return false;
  }
}

const MAX_BYTES = 256 * 1024;
const TIMEOUT_MS = 10000;

// scheme, host and path only: userinfo and query may carry secrets
function displayUrl(u) {
  try {
    const p = url.parse(String(u));
    return `${p.protocol}//${p.host}${p.pathname || ''}`;
  } catch (e) {
    return '<invalid url>';
  }
}

// resolves {statusCode, body}; rejects past limits.maxBytes or limits.timeoutMs, never throws
function fetch(options, limits = {}) {
  const maxBytes = limits.maxBytes || MAX_BYTES;
  const timeoutMs = limits.timeoutMs || TIMEOUT_MS;
  const target = displayUrl(options.uri || options.url);

  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    let settled = false;

    // a sync throw here (invalid URI or protocol) rejects the promise before any timer exists
    const req = request(options);

    function fail(err) {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      // abort emits 'abort', not 'error', so the promise is settled here first
      req.abort();
      reject(err);
    }

    // a total deadline: request's own timeout is per idle socket, so a slow drip never hits it
    const timer = setTimeout(() => fail(new Error(`UPnP HTTP timed out after ${timeoutMs} ms: ${target}`)), timeoutMs);

    req.on('error', fail);
    req.on('response', (res) => {
      const length = Number(res.headers['content-length']);
      if (length > maxBytes)
        fail(new Error(`UPnP HTTP body too large (Content-Length ${length}): ${target}`));
    });
    req.on('data', (chunk) => {
      if (settled) return;
      size += chunk.length;
      if (size > maxBytes) {
        fail(new Error(`UPnP HTTP body too large (over ${maxBytes} bytes): ${target}`));
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({ statusCode: req.response.statusCode, body: Buffer.concat(chunks).toString('utf8') });
    });
  });
}

module.exports = {
  onResponder,
  onBoxApi,
  displayUrl,
  fetch,
};
