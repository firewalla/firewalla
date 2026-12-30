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

const { isRuleIdValid } = require('../util/util.js');
const Policy = require('../alarm/Policy.js');
const Tag = require('../net2/Tag.js');
const { Rule } = require('../net2/Iptables.js');

// a wireguard peer's uid is its base64 public key, so "+", "/" and "=" have to stay valid.
// synthetic, not a key from any box
const WG_KEY = "DYS/jLQvhyQa9HSKQ+4GSwqt65cx6ipYlsHQ2oP31Wg=";

// what an attacker needs: a shell metacharacter that survives into the iptables command line
const SHELL_PAYLOADS = [
  "x;sudo id>/tmp/tagpwn;#",
  "x;reboot;#",
  "x`id`",
  "x$(id)",
  "x|id",
  "x&id",
  "x id",
  "x>/tmp/pwn",
  "x'y",
  'x"y',
  "x\\y",
  "../../etc/passwd",
];

describe('Test isRuleIdValid', function () {

  it('accepts the id shapes the box actually builds names from', () => {
    for (const id of [
      "1", "42", 1, 42,                                  // tag uid
      "2b4a7d0c-1f3e-4f2a-9b2c-6a1e0d8c3f55",            // network / rule group uuid
      "VC:2b4a7d0c-1f3e-4f2a-9b2c-6a1e0d8c3f55",         // vpn client wan
      "VWG:2b4a7d0c-1f3e-4f2a-9b2c-6a1e0d8c3f55",        // virtual wan group
      "games", "social_media", "av", "country:US",       // category and country
      "20:6D:31:00:00:01:443:tcp",                       // devicePort target
      "3f9a1c2e",                                        // qos sub key
      "vpn_profile:fishboneVPN1",                        // identity guid
      "a".repeat(64),
    ])
      expect(isRuleIdValid(id), String(id)).to.be.true;
  });

  it('takes base64 only where it is asked for, so a uuid cannot become a path', () => {
    expect(WG_KEY).to.match(/[+/=]/);
    expect(isRuleIdValid(`wg_peer:${WG_KEY}`, true)).to.be.true;
    expect(isRuleIdValid(`wg_peer:${WG_KEY}`)).to.be.false;
    // a rule group or wan uuid is also a dnsmasq config file name
    expect(isRuleIdValid("../../etc/passwd")).to.be.false;
    expect(isRuleIdValid("../../etc/passwd", true)).to.be.true;
  });

  it('rejects every shell payload', () => {
    for (const id of SHELL_PAYLOADS)
      expect(isRuleIdValid(id), id).to.be.false;
  });

  it('rejects an empty, overlong or non-string id', () => {
    for (const id of ["", "a".repeat(65), null, undefined, {}, [], true])
      expect(isRuleIdValid(id), JSON.stringify(id)).to.be.false;
  });
});

describe('Test policy id field validation', function () {

  it('rejects a shell payload as the target of every id-shaped type', () => {
    for (const type of Policy.ID_TARGET_TYPES)
      for (const target of SHELL_PAYLOADS)
        expect(() => new Policy({ type, target, action: "block" }), `${type} ${target}`)
          .to.throw(/Invalid target in policy/);
  });

  it('accepts a real target for every id-shaped type', () => {
    const targets = { tag: "1", network: "2b4a7d0c-1f3e-4f2a-9b2c-6a1e0d8c3f55", category: "games", country: "US" };
    for (const type of Policy.ID_TARGET_TYPES)
      expect(new Policy({ type, target: targets[type], action: "block" }).target).to.equal(targets[type]);
  });

  it('rejects a shell payload in the targets array', () => {
    expect(() => new Policy({ type: "category", target: "games", targets: ["games", "x;id;#"], action: "block" }))
      .to.throw(/Invalid targets in policy/);
    expect(new Policy({ type: "category", target: "games", targets: ["games", "social"], action: "block" }).targets)
      .to.deep.equal(["games", "social"]);
  });

  it('rejects a shell payload in each uuid field', () => {
    for (const field of ["wanUUID", "owanUUID", "targetRgId", "parentRgId"])
      expect(() => new Policy({ type: "dns", target: "example.com", action: "block", [field]: "x;id;#" }), field)
        .to.throw(new RegExp(`Invalid ${field} in policy`));
  });

  it('accepts a prefixed wan uuid and an empty uuid field', () => {
    const uuid = "2b4a7d0c-1f3e-4f2a-9b2c-6a1e0d8c3f55";
    for (const wanUUID of [uuid, `VC:${uuid}`, `VWG:${uuid}`])
      expect(new Policy({ type: "dns", target: "example.com", action: "route", wanUUID }).wanUUID).to.equal(wanUUID);
    expect(new Policy({ type: "dns", target: "example.com", action: "block", targetRgId: "" }).type).to.equal("dns");
  });

  it('rejects a shell payload in a tag uid, under every tag prefix', () => {
    for (const prefix of ["tag:", "userTag:", "deviceTag:", "ssidTag:", "intf:"])
      expect(() => new Policy({ type: "dns", target: "example.com", action: "block", tag: [`${prefix}x;sudo id;#`] }), prefix)
        .to.throw(/Invalid tag in policy/);
  });

  it('accepts real tag and interface entries', () => {
    const tag = ["tag:1", "userTag:3", "intf:2b4a7d0c-1f3e-4f2a-9b2c-6a1e0d8c3f55"];
    expect(new Policy({ type: "dns", target: "example.com", action: "block", tag }).tag).to.deep.equal(tag);
  });

  it('leaves an entry with an unknown prefix alone: parseTags drops it before any set name', () => {
    const tag = ["x;sudo id;#"];
    expect(Policy.parseTagStr(tag[0])).to.be.null;
    expect(new Policy({ type: "dns", target: "example.com", action: "block", tag }).tag).to.deep.equal(tag);
  });

  it('does not touch a target that is not id-shaped', () => {
    // these types build no set name from the target, and their targets hold characters the id
    // charset rejects. breaking them would take real rules down
    for (const [type, target] of [["ip", "1.2.3.4"], ["net", "192.168.1.0/24"], ["dns", "www.example.com"],
                                  ["domain", "*.example.com"], ["domain_re", "^ad[0-9]+\\.example\\.com$"],
                                  ["remotePort", "80-443"], ["mac", "20:6D:31:00:00:01"]])
      expect(new Policy({ type, target, action: "block" }).target, type).to.equal(target);
  });

  it('keeps dropping a non-MAC scope entry instead of rejecting the rule', () => {
    const p = new Policy({ type: "dns", target: "example.com", action: "block", scope: ["x;id;#", "20:6D:31:00:00:01"] });
    expect(p.scope).to.deep.equal(["20:6D:31:00:00:01"]);
  });

  it('rejects a shell payload in qosSubKey, which the payload can carry in', () => {
    expect(() => new Policy({ type: "dns", target: "example.com", action: "qos", qosSubKey: "x;id;#" }))
      .to.throw(/Invalid qosSubKey in policy/);
    expect(new Policy({ type: "dns", target: "example.com", action: "qos", qosSubKey: "3f9a1c2e" }).qosSubKey)
      .to.equal("3f9a1c2e");
  });

  it('rejects a shell payload in a guid, whose namespace alone is all isGUID checks', () => {
    for (const guids of [["wg_peer:x;sudo id;#"], [`wg_peer:${WG_KEY}`, "vpn_profile:x;id;#"]])
      expect(() => new Policy({ type: "dns", target: "example.com", action: "block", guids }), String(guids))
        .to.throw(/Invalid guids in policy/);
    // the same value arriving through scope, which the constructor moves into guids
    expect(() => new Policy({ type: "dns", target: "example.com", action: "block", scope: ["wg_peer:x;sudo id;#"] }))
      .to.throw(/Invalid guids in policy/);
  });

  it('accepts a real identity guid, base64 uid and all', () => {
    const guids = [`wg_peer:${WG_KEY}`, "vpn_profile:fishboneVPN1"];
    expect(new Policy({ type: "dns", target: "example.com", action: "block", guids }).guids).to.deep.equal(guids);
  });

  it('rejects a shell payload in a device target, MAC or guid', () => {
    for (const target of ["wg_peer:x;sudo id;#", "x;sudo id;#"])
      expect(() => new Policy({ type: "device", target, action: "block" }), target)
        .to.throw(/Invalid target in policy/);
    for (const target of ["20:6D:31:00:00:01", `wg_peer:${WG_KEY}`])
      expect(new Policy({ type: "device", target, action: "block" }).target, target).to.equal(target);
  });

  it('rejects a shell payload in a device targets array, which a disturb rule splits into targets', () => {
    expect(() => new Policy({ type: "device", target: "20:6D:31:00:00:01", action: "disturb",
      targets: ["20:6D:31:00:00:01", "wg_peer:x;sudo id;#"] }))
      .to.throw(/Invalid targets in policy/);
    const targets = ["20:6D:31:00:00:01", `wg_peer:${WG_KEY}`];
    expect(new Policy({ type: "device", target: targets[0], action: "disturb", targets }).targets)
      .to.deep.equal(targets);
  });

  it('lets disturbMethod carry only the disturbance controls, not a rule field', () => {
    // PolicyDisturbManager overlays these onto a rule it builds without this constructor
    for (const disturbMethod of [{ guids: ["wg_peer:x;sudo id;#"] }, { wanUUID: "x;id;#" },
                                 { type: "tag" }, { qosSubKey: "x;id;#" }, { transferredBytes: "1 -j x;id;#" }])
      expect(() => new Policy({ type: "dns", target: "example.com", action: "disturb", disturbMethod }),
        JSON.stringify(disturbMethod)).to.throw(/Invalid disturbMethod in policy/);
    const disturbMethod = { rateLimit: 5120, dropPacketRate: 5, increaseLatency: 100 };
    expect(new Policy({ type: "dns", target: "example.com", action: "disturb", disturbMethod }).disturbMethod)
      .to.deep.equal(disturbMethod);
  });

  it('rejects a shell payload in the device part of a devicePort target', () => {
    expect(() => new Policy({ type: "devicePort", target: "x;sudo id;#:80:tcp", action: "block" }))
      .to.throw(/Invalid target in policy/);
    expect(new Policy({ type: "devicePort", target: "20:6D:31:00:00:01:80:tcp", action: "block" }).target)
      .to.equal("20:6D:31:00:00:01:80:tcp");
  });

  it('keeps a payload out of the iptables command that the tag set name is built into', () => {
    // the sink: Rule joins its tokens into one string that Iptables.Rule.exec runs through bash
    const cmd = new Rule('filter').chn("FW_FIREWALL_GLOBAL_BLOCK")
      .set(Tag.getTagSetName("1"), "dst").jmp("FW_DROP").toCmd("-A");
    expect(cmd).to.contain("--match-set c_tag_1_set dst");
    // the check rule, "||" and the append rule: the only shell operators in a clean command
    expect(cmd.match(/[;&|`$]+/g)).to.deep.equal(["&", "||"]);
  });
});
