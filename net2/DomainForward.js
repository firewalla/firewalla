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

const _ = require('lodash');
const dns = require('dns');
const PolicyManager2 = require('../alarm/PolicyManager2.js');
const pm2 = new PolicyManager2();

// "ip#port" of a rule to what node's resolver takes
function nodeServer(resolver) {
  const [ip, port] = resolver.split('#');
  if (!port) return ip;
  return ip.includes(':') ? `[${ip}]:${port}` : `${ip}:${port}`;
}

// the servers of the most specific forward rule covering the name, none if no rule does
async function getForwardServers(name) {
  const n = String(name).toLowerCase().replace(/\.$/, "");
  const rules = (await pm2.loadActivePoliciesAsync({ number: await pm2.countActivePolicyNumber() }))
    .filter(p => p.isDomainForwardRule() && (n === p.target || n.endsWith(`.${p.target}`)));
  if (rules.length === 0) return [];
  const target = _.maxBy(rules, p => p.target.length).target;
  return _.uniq(rules.filter(p => p.target === target).map(p => nodeServer(p.resolver)));
}

// the box's own lookups go to the WAN DNS in resolv.conf, not through dnsmasq, so a name under a
// forwarded domain is asked at the rule's servers here
async function lookup4(name) {
  const servers = await getForwardServers(name);
  if (servers.length === 0)
    return (await dns.promises.lookup(name, { family: 4 })).address;
  const resolver = new dns.promises.Resolver({ timeout: 2000 });
  resolver.setServers(servers);
  return (await resolver.resolve4(name))[0];
}

module.exports = { getForwardServers, lookup4 };
