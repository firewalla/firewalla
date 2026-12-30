/*    Copyright 2016-2026 Firewalla Inc.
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

const { isRuleMatchValueValid, isRuleProtocolValid, isDscpClassValid } = require('../util/util.js');
const Policy = require('../alarm/Policy.js');
const { Rule } = require('../net2/Iptables.js');

// what an attacker needs: a shell metacharacter that survives into the iptables command line
const SHELL_PAYLOADS = [
  "1.1.1.1;sudo id>/tmp/pwn;#",
  "1.1.1.1;reboot;#",
  "1.1.1.1`id`",
  "1.1.1.1$(id)",
  "1.1.1.1|id",
  "1.1.1.1&id",
  "1.1.1.1 -j ACCEPT",
  "1.1.1.1>/tmp/pwn",
  "1.1.1.1'y",
  '1.1.1.1"y',
];

// a rule a box really builds: block what a port forward lets in, on the wan address and the
// forwarded port
const FORWARD_RULE = { type: "ip", target: "203.0.113.250", action: "block", direction: "inbound",
  protocol: "tcp", origDst: "198.51.100.7", origDport: "8443" };

describe('Test rule match value validation', function () {

  it('accepts every address and port spelling iptables itself takes', () => {
    for (const value of [
      "1.1.1.1", "2001:db8::1", "198.51.100.7",          // an address
      "10.0.0.0/8", "10.0.0.0/255.0.0.0", "2001:db8::/64", // with a mask
      "ntp.example.com", "ntp.example.com/32",           // a name iptables resolves, masked too
      "1.1.1.1-1.1.1.5",                                 // a range, for SNAT --to-source
      "198.51.100.7:4000-5000",                          // with a source port range
      "443", 443, 0, "0", "65535",                       // a port
      "1000:2000", "1024:", ":443",                      // a port range, open ended either way
      "https", "z39.50", "3com-tsmux", "000443",         // a service name, and a padded number
      "a".repeat(255),
    ])
      expect(isRuleMatchValueValid(value), String(value)).to.be.true;
  });

  it('rejects what could leave the argument it is written into', () => {
    for (const value of [
      "-j", "--to-source", "-1",            // a value that would become an option of its own
      "1.1.1.1 -j ACCEPT",                  // a second argument, without a shell metacharacter
      "a".repeat(256), "", null, undefined, {}, [], true, NaN,
    ])
      expect(isRuleMatchValueValid(value), JSON.stringify(value)).to.be.false;
  });

  it('accepts a protocol name or number without pinning the list', () => {
    // every name /etc/protocols holds, "ax.25" and "mobility-header" included, stays usable
    for (const proto of ["tcp", "udp", "icmp", "icmpv6", "ipv6-icmp", "ax.25", "mobility-header",
                         "esp", "gre", "sctp", 6, 17])
      expect(isRuleProtocolValid(proto), String(proto)).to.be.true;
    // a value that would start an option of its own, and one too long to be a protocol
    for (const proto of ["-j", "-p", 256, -1, "a".repeat(17), "", null])
      expect(isRuleProtocolValid(proto), JSON.stringify(proto)).to.be.false;
  });

  it('accepts the DSCP classes iptables knows, in any case', () => {
    for (const cls of ["BE", "EF", "ef", "CS0", "CS7", "AF11", "af11", "AF43"])
      expect(isDscpClassValid(cls), cls).to.be.true;
    // LE and DF are not in libxt_dscp's table, and a number needs --dscp instead
    for (const cls of ["LE", "DF", "CS8", "AF14", "AF51", "0x2e", "46", ""])
      expect(isDscpClassValid(cls), cls).to.be.false;
  });

  it('rejects every shell payload in every match validator', () => {
    for (const payload of SHELL_PAYLOADS) {
      expect(isRuleMatchValueValid(payload), payload).to.be.false;
      expect(isRuleProtocolValid(payload), payload).to.be.false;
      expect(isDscpClassValid(payload), payload).to.be.false;
    }
  });
});

describe('Test policy match field validation', function () {

  it('rejects a shell payload in every field that reaches the rule unquoted', () => {
    for (const field of ["protocol", "origDst", "origDport", "dscpClass", "snatIP"])
      for (const payload of SHELL_PAYLOADS)
        expect(() => new Policy(Object.assign({}, FORWARD_RULE, { [field]: payload })), `${field} ${payload}`)
          .to.throw(new RegExp(`Invalid ${field} in policy`));
  });

  it('accepts the rule the box really builds these fields from', () => {
    const p = new Policy(FORWARD_RULE);
    expect(p.origDst).to.equal("198.51.100.7");
    expect(p.origDport).to.equal("8443");
    expect(p.protocol).to.equal("tcp");
  });

  it('accepts a qos rule with a dscp class and a snat rule with a source', () => {
    expect(new Policy({ type: "dns", target: "example.com", action: "qos", dscpClass: "AF41" }).dscpClass)
      .to.equal("AF41");
    expect(new Policy({ type: "net", target: "192.168.1.0/24", action: "snat", snatIP: "198.51.100.7" }).snatIP)
      .to.equal("198.51.100.7");
  });

  it('leaves a rule without these fields alone', () => {
    for (const value of [undefined, ""])
      for (const field of ["protocol", "origDst", "origDport", "dscpClass", "snatIP"])
        expect(new Policy({ type: "dns", target: "example.com", action: "block", [field]: value }).type, field)
          .to.equal("dns");
  });

  it('keeps a payload out of the iptables command the match is built into', () => {
    // the sink: Rule joins its tokens into one string that Iptables.Rule.exec runs through bash
    const cmd = new Rule('filter').chn("FW_FIREWALL_GLOBAL_BLOCK").pro("tcp")
      .mdl("conntrack", `--ctorigdst ${FORWARD_RULE.origDst} --ctorigdstport ${FORWARD_RULE.origDport}`)
      .jmp("FW_DROP").toCmd("-A");
    expect(cmd).to.contain("--ctorigdst 198.51.100.7 --ctorigdstport 8443");
    // the check rule, "||" and the append rule: the only shell operators in a clean command
    expect(cmd.match(/[;&|`$]+/g)).to.deep.equal(["&", "||"]);
  });
});
