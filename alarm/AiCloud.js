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
const crypto = require('crypto');

const log = require('../net2/logger.js')(__filename);
const AsyncLock = require('../vendor_lib/async-lock');
const delay = require('../util/util.js').delay;
const fc = require('../net2/config.js');
const bone = require('../lib/Bone.js');

// turning it on means agreeing to send findings, alarms and device summaries to the cloud
const FEATURE_NAME = 'ai_advisor';

// the kinds of question the cloud reasoning service answers
const ALARM_QUESTION = 'alarm_judge';
const FINDING_QUESTION = 'aca_judge';
const REVIEW_QUESTION = 'device_review';

const DEFAULTS = {
  // the cloud path drops a request with no answer after about a minute
  timeoutSeconds: 55,
  // counted from the end of the last question, so it covers fishbone's cooldown however fishbone measures it
  cooldownMs: 11000,
};

// never sent to the cloud: who the user is and where, not what the traffic did
const ALARM_FIELDS_NOT_SENT = [
  'p.device.name', 'p.device.id', 'p.device.ip', 'p.device.guid', 'p.device.real.ip',
  'p.device.latitude', 'p.device.longitude', 'p.device.country', 'p.device.wgPeer', 'p.device.awgPeer',
];
const ALARM_FIELD_PREFIXES_NOT_SENT = ['p.intf.', 'p.tag.', 'p.utag.'];
// longer alarm values are evidence dumps the LLM does not need
const MAX_FIELD_LENGTH = 500;
const FINDING_FIELDS_NOT_SENT = ['src', 'src_l2_addr', 'uid'];

// fishbone rejects any question within about 10 seconds of the box's last one, whatever its kind, so all questions share one line
const LINE = 'cloud_reasoning';
const MAX_WAITING = 20;
// more than one only for a cooldown another process on the box started, such as dap
const MAX_ATTEMPTS = 3;

const line = new AsyncLock({ maxPending: MAX_WAITING });
// ms
let lastAskEnd = 0;

// Asks the cloud LLM one question at a time, and decides what may leave the box with it
class AiCloud {

  isReady() {
    return fc.isFeatureOn(FEATURE_NAME) && Boolean(bone.getToken());
  }

  // the cloud's answer, or null; mac is the real MAC of the device the question is about
  async ask(question, mac, input) {
    const cloudMeta = this.prepareForCloud(question, mac, input);
    // what left the box, which can be tens of KB
    log.debug(`Cloud reasoning request for ${question} of ${mac}: ${JSON.stringify(cloudMeta)}`);
    let answer = null;
    try {
      answer = await line.acquire(LINE, () => this.askInTurn(question, cloudMeta));
    } catch (err) {
      // askInTurn never throws: the line already holds too many questions
      log.warn(`Skip cloud reasoning for ${question} of ${mac}: ${err.message}`);
      return null;
    }
    log.verbose(`Cloud reasoning answer for ${question} of ${mac}: ${JSON.stringify(answer)}`);
    return answer;
  }

  // a usable answer or null; a busy answer without a cooldown means no quota, which waiting does not fix
  async askInTurn(question, cloudMeta) {
    const settings = this.getSettings();
    for (let attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
      const waitMs = lastAskEnd + settings.cooldownMs - Date.now();
      if (waitMs > 0) {
        log.verbose(`Wait ${waitMs} ms for the cloud reasoning cooldown before asking ${question}`);
        await delay(waitMs);
      }
      const answer = await bone.fingerReason(question, cloudMeta, settings.timeoutSeconds);
      lastAskEnd = Date.now();

      if (!answer || typeof answer !== 'object') {
        return null;
      }
      if (answer.error) {
        log.warn(`Cloud reasoning gave no answer for ${question}: ${answer.error}`);
        return null;
      }
      if (!answer.busy) {
        return answer;
      }
      if (!answer.cooldown) {
        log.warn(`Cloud reasoning is busy without a cooldown for ${question}, no answer`);
        return null;
      }
      log.info(`Cloud reasoning still in cooldown for ${question} on attempt ${attempt}`);
    }
    log.warn(`Cloud reasoning stayed in cooldown for ${question} after ${MAX_ATTEMPTS} attempts, no answer`);
    return null;
  }

  // ---- what leaves the box ----

  // picks what the LLM needs from input, without who the user is and with the MAC hashed; input itself is left as it was
  prepareForCloud(question, mac, input) {
    const hashedMac = this.hashMac(mac);
    if (question === ALARM_QUESTION) {
      return { alarm: this.prepareAlarm(input.alarm, input.deviceType, hashedMac), mac: hashedMac };
    }
    if (question === FINDING_QUESTION) {
      return { context: this.prepareContext(input.context, hashedMac), matchedRule: _.cloneDeep(input.matchedRule), mac: hashedMac };
    }
    // DeviceReviewSummary already left out names and the router's own addresses
    const summary = _.cloneDeep(input.summary);
    summary.device.mac = hashedMac;
    return { summary: summary, mac: hashedMac };
  }

  prepareAlarm(alarm, deviceType, hashedMac) {
    const fields = {};
    for (const key of Object.keys(alarm)) {
      if (key !== 'type' && !key.startsWith('p.')) {
        continue;
      }
      if (ALARM_FIELDS_NOT_SENT.includes(key)) {
        continue;
      }
      if (ALARM_FIELD_PREFIXES_NOT_SENT.some((prefix) => key.startsWith(prefix))) {
        continue;
      }
      const value = alarm[key];
      if (typeof value === 'string' && value.length > MAX_FIELD_LENGTH) {
        continue;
      }
      fields[key] = _.cloneDeep(value);
    }
    fields['p.device.mac'] = hashedMac;
    // the verdict is reused for every device of this type, so the LLM has to know it
    if (deviceType) {
      fields['p.device.type'] = deviceType;
    }
    // the detector's sentence names the device, e.g. "Wei's iPhone accessed site ..."
    const deviceName = alarm['p.device.name'];
    if (deviceName && typeof fields['p.message'] === 'string') {
      fields['p.message'] = fields['p.message'].split(deviceName).join('The device');
    }
    return fields;
  }

  // the finding and what the box knows about its device, as AcaLogPlugin built it
  prepareContext(context, hashedMac) {
    const device = _.omit(context.device, ['alarmFields', 'name']);
    device.id = hashedMac;
    return _.cloneDeep({
      finding: _.omit(context.finding, FINDING_FIELDS_NOT_SENT),
      device: device,
      learned: context.learned,
      cloud: context.cloud,
      summary: context.summary,
    });
  }

  // the way DAP sends a MAC: base64(sha256(uppercase MAC with colons))
  hashMac(mac) {
    return crypto.createHash('sha256').update(String(mac).toUpperCase()).digest('base64');
  }

  getSettings() {
    return Object.assign({}, DEFAULTS, fc.getConfig().aiAdvisor || {});
  }
}

module.exports = new AiCloud();
module.exports.ALARM_QUESTION = ALARM_QUESTION;
module.exports.FINDING_QUESTION = FINDING_QUESTION;
module.exports.REVIEW_QUESTION = REVIEW_QUESTION;
