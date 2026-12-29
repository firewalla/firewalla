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
'use strict';
const log = require('../net2/logger.js')(__filename);
const Sensor = require('./Sensor.js').Sensor;
const Block = require('../control/Block.js');
const blockControl = require('../control/BlockControl.js');
const DNSMASQ = require('../extension/dnsmasq/dnsmasq.js');
const dnsmasq = new DNSMASQ();

// switches the rules of a purpose (Constants.SWITCHED_RULE_PURPOSES) with the feature of the same name. the rules
// stay enforced in the purpose's own iptables chains and dnsmasq directory, and the feature only hooks those into the
// regular ones, so it never writes a rule: whoever creates the rules (fwdap for dap) owns them
class PurposeRulePlugin extends Sensor {
  async run() {
    this.hookFeature(this.featureName);
  }

  async globalOn() {
    log.info(`Switching on the rules of purpose ${this.featureName}`);
    await this._switch(true);
  }

  async globalOff() {
    log.info(`Switching off the rules of purpose ${this.featureName}`);
    await this._switch(false);
  }

  async _switch(on) {
    await Block.setupPurposeHooks(this.featureName, on ? "create" : "destroy");
    await dnsmasq.setPurposeConfDir(this.featureName, on);
    // established connections keep the decision made before the switch, have them go through the chains again
    blockControl.scheduleRefreshConnmark();
  }
}

module.exports = PurposeRulePlugin;
