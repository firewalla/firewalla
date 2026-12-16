/*    Copyright 2016-2025 Firewalla Inc.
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

let chai = require('chai');
let expect = chai.expect;

const AlarmManager2 = require('../alarm/AlarmManager2.js');
const am2 = new AlarmManager2();
const Alarm = require('../alarm/Alarm.js')
const HostManager = require('../net2/HostManager.js');
const hostManager = new HostManager();
const intelLoader = require('../intel/IntelLoader.js');
const { getPreferredName } = require('../util/util.js')
const _ = require('lodash');


describe('Test localization', function(){
    this.timeout(30000);

    it('test customized security by msp', async() => {
        const alarm = am2._genAlarm({"p.event.ts":"1721710424.77783","p.device.ip":"192.168.3.124","p.msp.decision":"create","device":"20:6D:31:61:CC:24","type":"customized_security","p.dest.ip":"52.88.2.1","p.device.name":"Janie AP",
            "p.utag.names":[{"uid":"6","name":"Janie"}],"p.utag.ids":["6"],"p.dtag.names":[{"uid":"44","name":"desktop"}],"p.dtag.ids":["44"],"p.tag.ids":["7"],"alarmTimestamp":"1721710545.902","p.showMap":"false","timestamp":"1721710545.901",
            "p.device.mac":"20:6D:31:61:CC:24","p.description":"intel:alarm:20:6D:31:61:CC:24:fwdev.fake.io","p.dest.name":"fwdev.fake.io","aid":"24816","p.event.timestampTimezone":"12:53 PM","p.device.type":"Firewalla AP","p.dest.port":"443",
            "p.protocol":"tcp","p.device.id":"20:6D:31:61:CC:24","state":"active"});
        expect(alarm.localizedNotificationContentKey()).to.be.equal("notif.content.ALARM_CUSTOMIZED_SECURITY.user");
        expect(alarm.localizedNotificationContentArray()).to.be.eql(['Janie AP','fwdev.fake.io','12:53 PM','Janie']);
    });

    it('test fwapc', async() => {
      const alarm = am2._genAlarm({"type":"fw_apc","p.subtype":"connection:frequent","p.description":"80:04:5F:72:FB:8E","p.device.name":"Firewalla AP", "p.cooldown":3600,"device":"80:04:5F:72:FB:8E","p.device.mac":"80:04:5F:72:FB:8E","p.connection.count":6,
        "p.connection.begin":1721969965,"p.connection.end":1721973565,"p.connection.threshold":5,"p.connection.details":"[{\"from\":1721973407,\"to\":1721973422,\"ap\":\"30:60:0A:9E:4D:ED\",\"channel\":128,\"duration\":4}]"});
      expect(alarm.localizedNotificationContentArray()).to.be.eql(['Firewalla AP', '60 minutes'])
    });
});

const data = {"p.device.id":"A:BB:CC:DD:EE:FF","p.device.ip":"172.16.1.144","p.protocol":"tcp","p.dest.name":"www.nintendo.co.jp","p.dest.ip":"23.5.1.243","p.dest.id":"www.nintendo.co.jp",
  "p.dest.port":443,"p.intf.id":"0000000-0000-0000-0000-00000000000","p.dtag.ids":["1"],"p.device.mac":"A:BB:CC:DD:EE:FF", "p.dest.category":"games","p.dest.name.suffix":"nintendo.co.jp"}

describe('Test dedup keys', () => {
  it('test outbound domain suffix key', async() => {
    const gameAlarm = new Alarm.GameAlarm(Date.now()/1000, 'MacBook Air', 'support.nintendo.com', data);
    expect(gameAlarm.getDomainSuffixKey()).to.be.eql("p.dest.name.suffix")
  });

  it('test compare dedup keys', async() => {
    const gameAlarm = new Alarm.GameAlarm(Date.now()/1000, 'MacBook Air', 'support.nintendo.com', data);
    expect(gameAlarm.keysToCompareForDedup()).to.be.eql(["p.device.mac", "p.dest.name.suffix",  "p.intf.id", "p.utag.ids"]);
  });

  it('test dedup in action', async() => {
    const alarm1 = new Alarm.LargeUploadAlarm(Date.now()/1000, 'MacBook Air', 'www.nintendo.co.jp', data);
    const alarm2 = new Alarm.LargeUploadAlarm(Date.now()/1000, 'MacBook Air', 'www.nintendo.co.jp', Object.assign({}, data, {
      'p.dest.ip': '1.2.3.4',
    }))
    expect(alarm1.isDup(alarm2)).to.be.true;
    const alarm3 = new Alarm.LargeUploadAlarm(Date.now()/1000, 'MacBook Air', 'www.nintendo.co.jp', Object.assign({}, data, {
      'p.dest.name': 'www.nintendo.com',
      'p.dest.name.suffix': 'nintendo.com',
    }))
    expect(alarm1.isDup(alarm3)).to.be.false;
  })

  it('test intel alarm dedup on url', async() => {
    const urlA = new Alarm.IntelAlarm(Date.now()/1000, 'MacBook Air', 'major', Object.assign({}, data, {
      'p.dest.url': 'http://www.nintendo.co.jp/a',
    }));
    const urlB = new Alarm.IntelAlarm(Date.now()/1000, 'MacBook Air', 'major', Object.assign({}, data, {
      'p.dest.url': 'http://www.nintendo.co.jp/b',
    }));
    expect(urlA.keysToCompareForDedup()).to.be.eql(["p.device.mac", "p.dest.name", "p.dest.port", "p.intf.id", "p.utag.ids", "p.dest.url"]);
    // same device, host and port, different url
    expect(urlA.isDup(urlB)).to.be.false;
    expect(urlB.isDup(urlA)).to.be.false;

    const urlAAgain = new Alarm.IntelAlarm(Date.now()/1000, 'MacBook Air', 'major', Object.assign({}, data, {
      'p.dest.url': 'http://www.nintendo.co.jp/a',
    }));
    expect(urlAAgain.isDup(urlA)).to.be.true;
  })

  it('test per-wan data plan dedup', async() => {
    const planData = {'p.monthly.endts': 1790784000, 'p.alarm.level': 8};
    const wan1 = new Alarm.OverDataPlanUsageAlarm(Date.now()/1000, null, Object.assign({}, planData, {
      'p.wan.uuid': '7d61d250-0000-0000-0000-000000000000',
    }));
    const wan2 = new Alarm.OverDataPlanUsageAlarm(Date.now()/1000, null, Object.assign({}, planData, {
      'p.wan.uuid': '1e0f364c-0000-0000-0000-000000000000',
    }));
    expect(wan1.isDup(wan2)).to.be.false;

    const wan1Again = new Alarm.OverDataPlanUsageAlarm(Date.now()/1000, null, Object.assign({}, planData, {
      'p.wan.uuid': '7d61d250-0000-0000-0000-000000000000',
    }));
    expect(wan1.isDup(wan1Again)).to.be.true;

    // system-wide plan alarms carry no wan and still dedup against each other
    const sys1 = new Alarm.OverDataPlanUsageAlarm(Date.now()/1000, null, Object.assign({}, planData));
    const sys2 = new Alarm.OverDataPlanUsageAlarm(Date.now()/1000, null, Object.assign({}, planData));
    expect(sys1.isDup(sys2)).to.be.true;
    // both directions: dedup runs as new.isDup(existing), so either side may be the one without a wan
    expect(sys1.isDup(wan1)).to.be.false;
    expect(wan1.isDup(sys1)).to.be.false;
  })

  it('test new device alarm dedup on quarantine', async() => {
    const device = { 'p.device.mac': '00:00:5E:00:53:0A' };
    const found = new Alarm.NewDeviceAlarm(Date.now()/1000, 'Printer', Object.assign({ 'p.quarantine': 0 }, device));
    const quarantined = new Alarm.NewDeviceAlarm(Date.now()/1000, 'Printer', Object.assign({ 'p.quarantine': 1 }, device));
    // the quarantine alarm of a device first seen on a quarantine-off network follows its discovery alarm
    expect(quarantined.isDup(found)).to.be.false;
    expect(found.isDup(quarantined)).to.be.false;
    // the same alarm again, and as it comes back out of redis, where the number became a string
    expect(found.isDup(new Alarm.NewDeviceAlarm(Date.now()/1000, 'Printer', Object.assign({ 'p.quarantine': 0 }, device)))).to.be.true;
    expect(found.isDup(new Alarm.NewDeviceAlarm(Date.now()/1000, 'Printer', Object.assign({ 'p.quarantine': '0' }, device)))).to.be.true;
    expect(quarantined.isDup(new Alarm.NewDeviceAlarm(Date.now()/1000, 'Printer', Object.assign({ 'p.quarantine': '1' }, device)))).to.be.true;
    // a device put back into quarantine after a move is reported every time
    const moved = new Alarm.NewDeviceAlarm(Date.now()/1000, 'Printer', Object.assign({ 'p.quarantine': 1, 'p.quarantine.move': '1' }, device));
    expect(moved.isDup(quarantined)).to.be.false;
    expect(moved.isDup(new Alarm.NewDeviceAlarm(Date.now()/1000, 'Printer', Object.assign({ 'p.quarantine': '1', 'p.quarantine.move': '1' }, device)))).to.be.false;
    // another device is never a repeat
    expect(found.isDup(new Alarm.NewDeviceAlarm(Date.now()/1000, 'Printer', { 'p.device.mac': '00:00:5E:00:53:0B', 'p.quarantine': 0 }))).to.be.false;
  })
});

describe('Test generation', () => {
   it('tests alarm dedup', () => {
     const payload = {
       'p.intf.id': '0000000-0000-0000-0000-00000000000',
       'p.dest.category': 'av',
       'p.dest.ip': '74.125.160.38',
       'p.device.ip': '192.168.1.144',
       'p.dest.port': '443',
       'p.device.mac': 'AA:BB:CC:DD:EE:FF',
       message: 'Reinhard MBP is watching video on googlevideo.com',
       'p.protocol': 'tcp',
       'p.dest.app.id': 'youtube',
       'p.dest.domain': 'googlevideo.com',
       'p.device.name': 'Reinhard MBP',
       'p.dest.id': 'googlevideo.com',
       'p.dest.app': 'YouTube',
       'p.dest.name': 'googlevideo.com',
       'p.device.id': 'AA:BB:CC:DD:EE:FF',
       'p.tag.ids': [ '4' ],
       'p.tag.names': [ { uid: '4', name: 'Reinhard’s Devices' } ],
       'p.utag.ids': [ '3' ],
       'p.utag.names': [ { uid: '3', name: 'Reinhard' } ],
       'p.dtag.ids': [ '8' ],
       'p.dtag.names': [ { uid: '8', name: 'desktop' } ],
     }
     const alarm1 = new Alarm.VideoAlarm(Date.now()/1000, 'Reinhard MBP', 'googlevideo.com', payload)

     payload['p.tag.ids'] = [ '5' ]
     const alarm2 = new Alarm.VideoAlarm(Date.now()/1000, 'Reinhard MBP', 'googlevideo.com', payload)

     expect(alarm1.isDup(alarm2)).to.be.true

     payload['p.utag.ids'] = [ '6' ]
     const alarm3 = new Alarm.VideoAlarm(Date.now()/1000, 'Reinhard MBP', 'googlevideo.com', payload)

     expect(alarm1.isDup(alarm3)).to.be.false
   })

   it('should enriched device info with mac, not IP', async () => {
     await hostManager.getHostsAsync();
     const host = hostManager.hosts.all[0]

     const payload = {
       'p.device.ip': '192.168.1.1',
       'p.device.mac': host.o.mac
     }
     let alarm = new Alarm.VideoAlarm(Date.now()/1000, 'test device', 'test-domain.com', payload)

     alarm = await intelLoader.enrichAlarm(alarm);

     expect(alarm['p.device.name']).to.be.equal(getPreferredName(host.o))
   })
})

describe('Test msp alarm', () => {
  const payload = {
    "type": "customized_msp", "p.notif.title": "Suspicious login", "p.notif.message": "3 failed admin logins in 5 minutes",
    "p.msp.ext.type": "nas_login", "p.msp.ext.id": "evt-1", "p.msp.ext.rule": "r-12", "p.device.ip": "192.168.1.20"
  };

  it('pushes the title and message as is', () => {
    const alarm = am2._genAlarm(payload);
    expect(alarm.type).to.be.equal('ALARM_CUSTOMIZED_MSP');
    expect(alarm.plainNotification()).to.be.eql({ title: 'Suspicious login', body: '3 failed admin logins in 5 minutes' });
    expect(am2.jsonToAlarm(JSON.parse(JSON.stringify(alarm))).message).to.be.equal('3 failed admin logins in 5 minutes');
    expect(new Alarm.CustomizedAlarm(Date.now()/1000, null, {}).plainNotification()).to.be.null;
  });

  it('keeps MSP text that looks like JSON as a string', () => {
    const raw = JSON.parse(JSON.stringify(am2._genAlarm(Object.assign({}, payload, {
      "p.notif.message": '{"error":"permission denied"}', "p.msp.ext.rule": '["r-12"]', "p.msp.ext.note": "undefined"
    }))));
    const alarm = am2.jsonToAlarm(raw);
    expect(alarm.plainNotification().body).to.be.equal('{"error":"permission denied"}');
    expect(alarm.message).to.be.equal('{"error":"permission denied"}');
    expect(alarm["p.msp.ext.rule"]).to.be.equal('["r-12"]');
    expect(alarm["p.msp.ext.note"]).to.be.equal('undefined');
  });

  it('is a duplicate by type and id alone, whatever the device', () => {
    const alarm = am2._genAlarm(payload);
    expect(alarm.isDup(am2._genAlarm(Object.assign({}, payload, { "p.msp.ext.rule": "r-13" })))).to.be.true;
    expect(alarm.isDup(am2._genAlarm(Object.assign({}, payload, { "p.device.ip": "192.168.1.21" })))).to.be.true;
    expect(alarm.isDup(am2._genAlarm(Object.assign({}, payload, { "p.msp.ext.id": "evt-2" })))).to.be.false;
    expect(alarm.isDup(am2._genAlarm(Object.assign({}, payload, { "p.msp.ext.type": "vpn_down" })))).to.be.false;
  });

  it('pushes only the short msp fields, at most 512 bytes of them', () => {
    const big = Object.assign({}, payload, {
      "p.msp.ext.facts": JSON.stringify(Array(80).fill('x'.repeat(50))), "p.msp.ext.priority": "high",
      "p.msp.ext.why": "y".repeat(65)
    });
    for (let i = 0; i < 20; i++) big[`p.msp.ext.k${String(i).padStart(2, '0')}`] = 'v'.repeat(60);
    const alarm = am2._genAlarm(big);
    const pushed = alarm.mspExtForPush();
    expect(pushed).to.include({ "p.msp.ext.type": "nas_login", "p.msp.ext.id": "evt-1", "p.msp.ext.priority": "high" });
    expect(pushed).to.not.have.property("p.msp.ext.facts");
    expect(pushed).to.not.have.property("p.msp.ext.why");
    const bytes = Object.entries(pushed).reduce((n, [k, v]) => n + Buffer.byteLength(k) + Buffer.byteLength(v), 0);
    expect(bytes).to.be.at.most(512);
    // the stored alarm keeps every field
    expect(am2.jsonToAlarm(JSON.parse(JSON.stringify(alarm)))["p.msp.ext.facts"]).to.be.equal(big["p.msp.ext.facts"]);
  });

  it('needs no device', async () => {
    const alarm = am2._genAlarm(_.omit(payload, ['p.device.ip']));
    await am2.enrichDeviceInfo(alarm);
    expect(am2.validateAlarm(alarm)).to.be.true;
  });

  it('is muted by its msp type from the ignore action', async () => {
    const alarm = am2._genAlarm(payload);
    const e = await am2.createException(alarm, { type: "mspExtType" });
    expect(e["p.msp.ext.type"]).to.be.equal('nas_login');
    expect(e["p.msp.ext.id"]).to.be.undefined;
    expect(e.match(am2._genAlarm(Object.assign({}, payload, { "p.msp.ext.id": "evt-2" })))).to.be.true;
    expect(e.match(am2._genAlarm(Object.assign({}, payload, { "p.msp.ext.type": "vpn_down" })))).to.be.false;
  });
});
