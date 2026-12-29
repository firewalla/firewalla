/*    Copyright 2016-2024 Firewalla Inc.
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

const _ = require('lodash');
const Alarm = require('../alarm/Alarm.js')
const AlarmManager2 = require('../alarm/AlarmManager2.js')
const fc = require('../net2/config.js');
const Constants = require('../net2/Constants.js');
const log = require('../net2/logger.js')(__filename, 'info');
const rclient = require('../util/redis_manager.js').getRedisClient()
const delay = require('../util/util.js').delay;
const LRU = require('lru-cache');
const PolicyManager2 = require('../alarm/PolicyManager2.js');
const ExceptionManager = require('../alarm/ExceptionManager.js');
const tm = require('../alarm/TrustManager.js');
const bone = require('../lib/Bone.js');
const IntelLoader = require('../intel/IntelLoader.js');
const NetworkProfileManager = require('../net2/NetworkProfileManager.js');
const HostManager = require('../net2/HostManager.js');

const am2 = new AlarmManager2();

describe.skip('Test alarm event', function(){
  this.timeout(30000);

  before((done) => {
    (
      async() => {
        await fc.syncDynamicFeatures();
        await fc.getConfig(true);
      }
    )();
    done();
  });

  after((done) => {
    done();
  });

  it('should _genAlarm', () => {
    expect(am2._genAlarm({type: 'video', 'p.dest.id': 'dest-1234'})['p.dest.name']).to.be.equal('dest-1234');
    expect(am2._genAlarm({type: 'game', 'p.dest.id': 'dest-2222'})['p.dest.name']).to.be.equal('dest-2222');
    expect(am2._genAlarm({type: 'porn', 'p.dest.id': 'dest-3333'})['p.showMap']).to.be.false;
    expect(am2._genAlarm({type: 'vpn', 'p.dest.id': 'dest-4444'})['p.showMap']).to.be.false;

    expect(am2._genAlarm({type: 'subnet'}).state).to.be.equal('init');
    expect(am2._genAlarm({type: 'weak_password'}).state).be.equal('init');
    expect(am2._genAlarm({type: 'openport'}).state).to.be.equal('init');
    expect(am2._genAlarm({type: 'upnp'}).state).to.be.equal('init');
    expect(am2._genAlarm({type: 'dual_wan'}).state).to.be.equal('init');
    expect(am2._genAlarm({type: 'screen_time'}).state).to.be.equal('init');
    expect(am2._genAlarm({type: 'network_monitor_rtt'}).state).to.be.equal('init');
    expect(am2._genAlarm({type: 'network_monitor_lossrate'}).state).to.be.equal('init');

    expect(am2._genAlarm({type: 'new_device'}).state).to.be.equal('init');
    expect(am2._genAlarm({type: 'device_back_online'}).state).to.be.equal('init');
    expect(am2._genAlarm({type: 'device_offline'}).state).to.be.equal('init');
    expect(am2._genAlarm({type: 'spoofing_device'}).state).to.be.equal('init');
    expect(am2._genAlarm({type: 'customized'}).state).to.be.equal('init');
    expect(am2._genAlarm({type: 'customized_security'}).state).to.be.equal('init');
    expect(am2._genAlarm({type: 'vpn_client_connection'}).state).to.be.equal('init');
    expect(am2._genAlarm({type: 'vpn_restore'}).state).to.be.equal('init');
    expect(am2._genAlarm({type: 'vpn_disconnect'}).state).to.be.equal('init');
    expect(am2._genAlarm({type: 'vulnerability', 'p.vid': 'p.vid.111'})['p.vid']).to.be.equal('p.vid.111');
    expect(am2._genAlarm({type: 'bro_notice', 'p.noticeType': 'alert', 'p.message': 'test'})['p.message']).to.be.equal('test');
    expect(am2._genAlarm({type: 'intel_report'}).state).to.be.equal('init');
    expect(am2._genAlarm({type: 'intel'}).state).to.be.equal('init');
    expect(am2._genAlarm({type: 'abnormal_bandwidth_usage'}).state).to.be.equal('init');
    expect(am2._genAlarm({type: 'large_upload', 'p.dest.id': 'dest-3333'})['p.dest.name']).to.be.equal('dest-3333');
    expect(am2._genAlarm({type: 'large_upload_2', 'p.dest.id': 'dest-4444'})['p.dest.name']).to.be.equal('dest-4444');;
    expect(am2._genAlarm({type: 'over_data_plan_usage'}).state).to.be.equal('init');
  });

  it('should apply msp sync', async() => {
    const a = new Alarm.WeakPasswordAlarm(Date.now()/1000, 'eth0.288', {});
    const aid = await am2.saveAlarm(a);
    expect(a.state).to.be.equal('init');

    const alarms = [{aid: aid, state: 'ready', 'r.test':'deleteme', 'e.analytics': {'result': 'something'}, 'non': ''}];
    await am2.mspSyncAlarm('apply', alarms);
    const alarm = await am2.getAlarm(aid);
    const alarmDetail = await am2.getAlarmDetail(aid);
    log.debug('apply alarm', alarm);
    log.debug('apply alarmDetail', alarmDetail);

    expect(Alarm.isSecurityAlarm(alarm.type)).to.be.false;
    expect(alarm.aid).to.be.equal(aid);
    expect(alarm.state).to.be.equal(Constants.ST_ACTIVATED);
    expect(alarm.type).to.be.equal('ALARM_WEAK_PASSWORD');
    expect(alarmDetail['e.analytics']).to.be.equal('{"result":"something"}');

    await am2.removeAlarmAsync(aid);
  });

  it('should _mspSyncAlarm', async () => {
    const a = new Alarm.WeakPasswordAlarm(Date.now()/1000, 'eth0.288', {});
    const aid = await am2.saveAlarm(a);
    let alarm = await am2.getAlarm(aid);
    expect(alarm.state).to.be.equal(Constants.ST_INIT);

    const data = {'apply':[{aid: aid, state: 'ignore'}]};
    await am2._mspSyncAlarm(data);

    alarm = await am2.getAlarm(aid);
    expect(alarm.state).to.be.equal('ignore');
    await am2.removeAlarmAsync(aid);
  });

  it('should get alarm type', () => {
    expect(Alarm.alarmType2alias('ALARM_NEW_DEVICE')).to.be.equal('new_device');
    expect(Alarm.alias2alarmType('video')).to.be.equal('ALARM_VIDEO');
    expect(Alarm.alias2alarmType('large_upload')).to.be.equal('ALARM_LARGE_UPLOAD');
  });
});

describe.skip('Test AlarmManager2', function(){
  this.timeout(30000);

  before((done) => {
    (
      async() => {
        await fc.syncDynamicFeatures();
        this.extdata = await rclient.getAsync(Constants.REDIS_KEY_MSP_DATA);
        await rclient.setAsync(Constants.REDIS_KEY_MSP_DATA, "{\"config\":{\"alarms\":{\"apply\":{\"default\":{\"state\":\"ready\",\"timeout\":1800},\"large_upload\":{\"state\":\"pending\"},\"large_upload_2\":{\"state\":\"pending\"}}}}}");
        log.debug("fc.getConfig", await fc.getConfig(true));
      }
    )();
    done();
  });

  after((done) => {
    (
      async() => {
        await rclient.setAsync(Constants.REDIS_KEY_MSP_DATA, this.extdata);
      }
    )();
    done();
  });

  it('test remove alarm', async() => {
    await am2.removeAlarmAsync("9991");
    await am2.removeAlarmAsync("9992");
    await am2.removeAlarmAsync("9993");
  });

  it('should create alarm', async() => {
    await fc.enableDynamicFeature('msp_sync_alarm');
    expect(am2.isAlarmSyncMspEnabled()).to.be.true;

    const alm0 = am2.jsonToAlarm({type: 'ALARM_WEAK_PASSWORD'});
    expect(alm0.type).to.be.equal('ALARM_WEAK_PASSWORD');
    expect(alm0.state).to.be.undefined;
    am2.applyConfig(alm0);
    expect(alm0.state).to.be.equal(Constants.ST_READY);

    const alm1 = am2.jsonToAlarm({type: 'ALARM_WEAK_PASSWORD', state: 'active'});
    expect(alm1.type).to.be.equal('ALARM_WEAK_PASSWORD');
    expect(alm1.state).to.be.equal(Constants.ST_ACTIVATED);

    const alm2 = new Alarm.NewDeviceAlarm(Date.now()/1000, 'eth0.288', {});
    expect(alm2.type).to.be.equal('ALARM_NEW_DEVICE');
    expect(alm2.state).to.be.equal('init');
    am2.applyConfig(alm2);
    expect(alm2.state).to.be.equal(Constants.ST_READY);

    const alm3 = am2._genAlarm({type: 'video', device: 'eth0.288', 'p.category': 'av'});
    expect(alm3.type).to.be.equal('ALARM_VIDEO');
    expect(alm3.state).to.be.equal('init');
    expect(alm3['p.category']).to.be.equal('av');
    am2.applyConfig(alm3);
    expect(alm3.state).to.be.equal(Constants.ST_READY);
  });

  it('should activate alarm', async() => {
    expect(am2.isAlarmSyncMspEnabled()).to.be.true;

    const alarm = new Alarm.WeakPasswordAlarm(Date.now()/1000, 'eth0.288', {});
    am2.applyConfig(alarm);
    expect(alarm.state).to.be.equal(Constants.ST_READY);
    const aid = await am2.saveAlarm(alarm);

    const attrs = await am2._applyAlarm({aid: aid, state: 'ready'});
    expect(attrs).to.eql({state: 'ready'});

    const alm = await am2.getAlarm(aid);
    await am2.activateAlarm(alm, {origin:{state: 'init'}});
    expect(alm.state).to.be.equal(Constants.ST_ACTIVATED);

    delay(1000);
    const a = await am2.getAlarm(aid);
    expect(a.state).to.be.equal(Constants.ST_ACTIVATED);
    const aaids = await rclient.zrevrangeAsync('alarm_active', '0', '0');
    expect(aaids).to.eql([aid]);

    await am2.removeAlarmAsync(aid);
  });

  it('test _activateAlarm', async () => {
    const alarm = new Alarm.WeakPasswordAlarm(Date.now()/1000, 'eth0.288', {});
    alarm.aid = '8888';
    const result = await am2._activateAlarm(alarm);
    log.debug("_activateAlarm result", result);

    const aaids = await rclient.zrevrangeAsync('alarm_active', '0', '0');
    expect(aaids).to.eql([alarm.aid]);

    await rclient.zrem("alarm_active", parseFloat(alarm.aid));
  });

  it('test clean pending queue', async() => {
    const now = Date.now()/1000;
    const alm1 = new Alarm.WeakPasswordAlarm(now, 'eth0.288', {});
    Object.assign(alm1, {aid: '9991', state: 'init', alarmTimestamp: now-3610});
    const alm2= new Alarm.WeakPasswordAlarm(now, 'eth0.288', {'p.device.ip': '192.168.196.105'});
    Object.assign(alm2, {aid: '9992', state: 'ready', alarmTimestamp: now});
    const alm3 = new Alarm.WeakPasswordAlarm(now, 'eth0.288', {});
    Object.assign(alm3, {aid: '9993', state: 'active', alarmTimestamp: now});
    const opts1 = Object.entries(Object.assign({}, alm1)).flat();
    await rclient.hsetAsync('_alarm:' + alm1.aid, opts1);
    const opts2 = Object.entries(Object.assign({}, alm2)).flat();
    await rclient.hsetAsync('_alarm:' + alm2.aid, opts2);
    const opts3 = Object.entries(Object.assign({}, alm3)).flat();
    await rclient.hsetAsync('_alarm:' + alm3.aid, opts3);

    await rclient.zaddAsync('alarm_pending', alm1.alarmTimestamp, alm1.aid);
    await rclient.zaddAsync('alarm_pending', alm2.alarmTimestamp, alm2.aid);
    await rclient.zaddAsync('alarm_pending', alm3.alarmTimestamp, alm3.aid);

    await am2.cleanPendingQueue();

    delay(2000);
    const aids = await rclient.zrevrangeAsync('alarm_pending', 0, -1);
    const aaids = await rclient.zrevrangeAsync('alarm_active', 0, -1);
    
    log.debug('post clean alarm pending', aids)
    expect(aids).to.be.not.include('9991', '9992', '9993' );
    expect(aaids).to.be.includes('9992');
    
    await am2.removeAlarmAsync("9991");
    await am2.removeAlarmAsync("9992");
    await am2.removeAlarmAsync("9993");
  });

  it('test load pending alarms', async() => {
    log.debug('list pending alarms:', (await am2.loadPendingAlarms()).map(a => a.aid));
  });

  it('should apply alarm config', async() =>{
    const alarm1 = am2.jsonToAlarm({ type: 'ALARM_VULNERABILITY', device: 'Device 1', state: 'init', 'p.vid': 'p.vid'});
    expect(alarm1.type).to.be.equal("ALARM_VULNERABILITY");
    am2.applyConfig(alarm1);
    expect(alarm1.state).to.be.equal('ready');

    const alarm2 = am2.jsonToAlarm({ type: 'ALARM_SUBNET', device: 'Device 1', state: 'init'});
    expect(alarm2.type).to.be.equal("ALARM_SUBNET");
    am2.applyConfig(alarm2);
    expect(alarm2.state).to.be.equal('ready');
  })

  it.skip('should load recent alarms', async() => {
    const results = await am2.loadRecentAlarmsAsync(3600);
    expect(results.length).to.be.equal(3);
  })

  it('should msp ignore pending alarm', async() => {
    const alarm1 = am2._genAlarm({type: 'subnet', device: 'Device 1'})
    am2.applyConfig(alarm1);
    expect(alarm1.state).to.be.equal(Constants.ST_READY);
    const aid = await am2.saveAlarm(alarm1);

    await am2.mspSyncAlarm('apply', [{aid: aid, state: 'ignore'}]);

    const arvaids = await rclient.zrevrangeAsync('alarm_archive', 0, 0);
    expect(arvaids).to.eql([aid]);
    const data = await rclient.hmgetAsync("_alarm:" + aid, 'state', 'alarmTimestamp','applyTimestamp');
    expect(data[0]).to.be.equal('ignore');
    expect(data[1]).to.be.not.null;
    expect(data[2]).to.be.not.null;

    await am2.removeAlarmAsync(aid);
  });

  it('should mute alarm', async() => {
    const alarm1 = am2._genAlarm({"type":"customized_security","device":"Unknown","p.description":"01:2B:40",
      "p.dest.name":"cnn.com","p.device.ip":"192.168.196.105","p.event.ts":1721353562.99956,"p.msp.type":"1"})
    if (!fc.isFeatureOn("cyber_security")) {
      expect (am2.isMuteAlarm(alarm1)).to.be.true;
    } else {
      expect (am2.isMuteAlarm(alarm1)).to.be.false;
    }
  });
});

const alarms = [
  {"ts":1724741980.386,"type":"ALARM_LARGE_UPLOAD","state":"active","aid":153,"archived":1},
  {"ts":1724733199.748,"type":"ALARM_INTEL","state":"active","aid":148},
  {"ts":1724733519.949,"type":"ALARM_GAME","state":"active","aid":152},
  {"ts":1724851917.634,"type":"ALARM_DUAL_WAN","state":"active","aid":155},
  {"ts":1724989202.173,"type":"ALARM_NEW_DEVICE","state":"active","aid":175},
  {"ts":1724989220.209,"type":"ALARM_ABNORMAL_BANDWIDTH_USAGE","state":"ignore","aid":176},
  {"ts":1726291741.772,"type":"ALARM_VPN_RESTORE","state":"active","aid":241},
  {"ts":1726290923.7,"type":"ALARM_VPN_DISCONNECT","state":"active","aid":240},
  {"ts":1724733200.606,"type":"ALARM_INTEL","state":"active","aid":150},
  {"ts":1724733200.231,"type":"ALARM_INTEL","state":"pending","aid":149},
];

describe('Test alarm cache', function(){
  this.timeout(30000);

  before((done) => (
    async() => {
      am2.indexCache.cache.reset();
      done();
    })()
  );

  after((done) => (
    async() => {
      done();
    })()
  );

  it('test cache size', () =>  {
    expect(am2.indexCache._sizeof("1")).to.be.equal(16);
    expect(am2.indexCache._sizeof(2)).to.be.equal(8);
    expect(am2.indexCache._sizeof(true)).to.be.equal(4);
    expect(am2.indexCache._objsize([1,"1",true])).to.be.equal(28);
    expect(am2.indexCache._objsize({"aid":"15221","state":"ignore","archived":1,"ts":1724733119.223})).to.be.equal(128);
  });

  it('test set cache', async() => {
    for (const a of alarms) {
      await am2.indexCache.add(a);
    }
    expect(am2.indexCache.keys().sort()).to.be.eql(["ALARM_ABNORMAL_BANDWIDTH_USAGE", "ALARM_DUAL_WAN", "ALARM_GAME", "ALARM_INTEL", "ALARM_LARGE_UPLOAD", "ALARM_NEW_DEVICE", "ALARM_VPN_DISCONNECT", "ALARM_VPN_RESTORE"]);
    expect(am2.indexCache.list().sort()).to.be.eql(["148", "149", "150", "152", "153", "155", "175", "176", "240", "241"]);
    expect(am2.indexCache.size()).to.be.equal(1152);
  });

  it('test query cached alarm ids', async() => {
    let ids;
    ids = am2._queryCachedAlarmIds(6, Date.now()/1000, false, 'active', {types: ["ALARM_INTEL", "ALARM_LARGE_UPLOAD", "ALARM_VPN_DISCONNECT", "ALARM_GAME"]});
    expect(ids).to.be.eql([240, 152, 150, 148]);

    ids = am2._queryCachedAlarmIds(3, 1724733119, true, 'active', {types: ["ALARM_INTEL", "ALARM_LARGE_UPLOAD", "ALARM_VPN_DISCONNECT", "ALARM_GAME"]});
    expect(ids).to.be.eql([148, 150, 152]);

    ids = am2._queryCachedAlarmIds(50, Date.now()/1000, false, 'pending', {types: ["ALARM_INTEL", "ALARM_LARGE_UPLOAD", "ALARM_VPN_DISCONNECT", "ALARM_GAME"]});
    expect(ids).to.be.eql([149]);

    ids = am2._queryCachedAlarmIds(50, Date.now()/1000, false, 'ignore', {types: ["ALARM_INTEL", "ALARM_LARGE_UPLOAD", "ALARM_VPN_DISCONNECT", "ALARM_ABNORMAL_BANDWIDTH_USAGE"]});
    expect(ids).to.be.eql([176]);

    ids = am2._queryCachedAlarmIds(50, Date.now()/1000, false, 'archive', {types: ["ALARM_INTEL", "ALARM_LARGE_UPLOAD", "ALARM_VPN_DISCONNECT", "ALARM_GAME"]});
    expect(ids).to.be.eql([153]);
  });

  it('test delete cache item', async() => {
    expect(am2.indexCache.size()).to.be.equal(1152);
    for (const i of [149, 175]) {
      await am2.indexCache.remove(i);
    }
    expect(am2.indexCache.list().sort()).to.be.eql(["148", "150", "152", "153", "155", "176", "240", "241"]);
    expect(am2.indexCache.size()).to.be.equal(948);
  });

  it('test update alarm cache', async() => {
    await rclient.hsetAsync('_alarm:11111', 'aid', '11111',  'ts', Date.now()/1000, 'type', "ALARM_INTEL", 'state', 'pending');
    await rclient.hsetAsync('_alarm:22222', 'aid', '22222', 'ts', Date.now()/1000, 'type', "ALARM_INTEL", 'state', 'pending');
    await am2._updateAlarmCache({aid: "11111"});
    await am2._updateAlarmCache({aid: "22222"});

    await rclient.unlinkAsync('_alarm:11111');
    await rclient.unlinkAsync('_alarm:22222');
    await am2._deleteAlarmCache({aid: "11111", aids:["22222"]});
  });

  it('test refresh cache', async() => {
    am2.indexCache.add({aid:"11111", type: "ALARM_INTEL", ts: "1724733200.231", state: "active"});
    am2.indexCache.add({aid:"12222", type: "ALARM_INTEL", ts: "1724733200.231", state: "active"});
    am2.indexCache.add({aid:"12333", type: "ALARM_INTEL", ts: "1724733200.231", state: "active"});
    await am2.refreshAlarmCache();
    log.debug(`loaded caches length ${am2.indexCache.length()} items, approximate size ${am2.indexCache.size()} bytes`);
    const alarmIds = await am2.loadAlarmIDs();
    expect(am2.indexCache.length()).to.be.equal(Object.values(alarmIds).flat().length);
  });

  it('test fallback alarm cache', async() => {
    expect(await am2._fallbackAlarmCache()).to.be.true;
    expect(await am2._fallbackAlarmCache("[]")).to.be.true;
    expect(await am2._fallbackAlarmCache([])).to.be.false;
    expect(await am2._fallbackAlarmCache(['test_type'])).to.be.false;
    let result = am2._queryCachedAlarmIds(10, Date.now()/1000, false, 'active', {types: ["test_type"]});
    expect(result).to.be.eql([]);
  });
});

// the queue's own methods are replaced, so no job reaches redis and no FireMain is needed; the job
// events are emitted on the queue the way bee-queue does when FireMain finishes a job
describe('Alarm queue', function () {
  this.timeout(10000);

  const queueConfig = () => fc.getConfig().alarms.queue;
  const alarm = { type: 'ALARM_INTEL', device: 'Test Device' };
  let originals, saved, ids, onSave, waiting, config;

  before(async () => {
    await fc.getConfig(true);
    await am2.queue.ready();
  });

  beforeEach(() => {
    originals = { createJob: am2.queue.createJob, checkHealth: am2.queue.checkHealth };
    config = Object.assign({}, queueConfig());
    saved = [];
    waiting = 0;
    ids = [];
    onSave = () => {};
    am2.queue.checkHealth = async () => ({ waiting });
    am2.queue.createJob = data => {
      const job = {
        timeout() { return job; },
        setId(id) { job.id = id; return job; },
        async save() { saved.push(data); ids.push(job.id); await onSave(job); return job; }
      };
      return job;
    };
  });

  afterEach(() => {
    Object.assign(am2.queue, originals);
    Object.assign(queueConfig(), config);
  });

  it('should save a job and not wait for its result', async () => {
    expect(await am2.enqueueAlarm(alarm, true, { cooldown: 60 })).to.be.true;
    expect(saved).to.deep.equal([{ alarm, profile: { cooldown: 60 }, action: 'create' }]);
    expect(am2.jobWaiters.size).to.equal(0);
  });

  it('should drop an alarm while the queue is full, and take one again below the limit', async () => {
    queueConfig().maxWaiting = 2;
    waiting = 2;
    expect(await am2.enqueueAlarm(alarm)).to.be.false;
    expect(saved).to.be.empty;
    waiting = 1;
    expect(await am2.enqueueAlarm(alarm)).to.be.true;
    expect(saved).to.have.lengthOf(1);
  });

  it('should resolve a waiting caller with the alarm ID of its own job', async () => {
    const first = am2.enqueueAlarm(alarm, true, undefined, true);
    const second = am2.enqueueAlarm(alarm, true, undefined, true);
    await delay(100);
    expect(am2.jobWaiters.size).to.equal(2);
    expect(ids[0]).to.be.a('string').and.not.equal(ids[1]);
    am2.queue.emit('job succeeded', ids[1], 12);
    am2.queue.emit('job succeeded', ids[0], 0);
    expect(await first).to.equal(0);
    expect(await second).to.equal(12);
    expect(am2.jobWaiters.size).to.equal(0);
  });

  it('should resolve a waiting caller with the error code when the alarm is refused', async () => {
    const result = am2.enqueueAlarm(alarm, true, undefined, true);
    await delay(100);
    am2.queue.emit('job succeeded', ids[0], 'ERR_DUP_ALARM');
    expect(await result).to.equal('ERR_DUP_ALARM');
  });

  it('should resolve a waiting caller whose result arrives before the save returns', async () => {
    onSave = job => { am2.queue.emit('job succeeded', job.id, 7); };
    expect(await am2.enqueueAlarm(alarm, true, undefined, true)).to.equal(7);
    expect(am2.jobWaiters.size).to.equal(0);
  });

  it('should resolve a waiting caller with false when the job is not saved', async () => {
    onSave = () => { throw new Error('save failed'); };
    expect(await am2.enqueueAlarm(alarm, true, undefined, true)).to.be.false;
    expect(am2.jobWaiters.size).to.equal(0);
  });

  it('should resolve a waiting caller with false when the job fails or gives no result in time', async () => {
    const failed = am2.enqueueAlarm(alarm, true, undefined, true);
    await delay(100);
    am2.queue.emit('job failed', ids[0], new Error('job timed out'));
    expect(await failed).to.be.false;

    queueConfig().jobTimeout = 0.1;
    expect(await am2.enqueueAlarm(alarm, true, undefined, true)).to.be.false;
    expect(am2.jobWaiters.size).to.equal(0);
  });
});

// the handler FireMain gives to the queue is taken from a second setupAlarmQueue() run as FireMain.
// process(), destroy() and checkStalledJobs() are replaced, so this process takes no job from redis
describe('Alarm queue worker', function () {
  this.timeout(10000);

  const Queue = require('../util/BeeQueue.js');
  const f = require('../net2/Firewalla.js');
  const IdentityManager = require('../net2/IdentityManager.js');
  const stubs = [[f, 'isMain'], [NetworkProfileManager, 'isInitialized'], [IdentityManager, 'isInitialized']];
  const job = age => ({
    id: 'test', options: { timestamp: Date.now() - age * 1000 },
    data: { alarm: { type: 'ALARM_INTEL', device: 'Test Device' }, action: 'create' }
  });
  let handler, checkAndSave, checked, done;

  before(async () => {
    await fc.getConfig(true);
    const saved = { queue: am2.queue, jobWaiters: am2.jobWaiters, stubs: stubs.map(([obj, name]) => obj[name]) };
    try {
      for (const [obj, name] of stubs) obj[name] = () => true;
      Queue.prototype.process = h => { handler = h; };
      Queue.prototype.destroy = Queue.prototype.checkStalledJobs = async () => {};
      await am2.setupAlarmQueue();
      await am2.queue.ready();
      await am2.queue.close();
    } finally {
      for (const name of ['process', 'destroy', 'checkStalledJobs']) delete Queue.prototype[name];
      stubs.forEach(([obj, name], i) => { obj[name] = saved.stubs[i]; });
      am2.queue = saved.queue;
      am2.jobWaiters = saved.jobWaiters;
    }
  });

  beforeEach(() => {
    checked = 0;
    done = 0;
    am2.checkAndSaveAsync = async () => { checked++; return checkAndSave(); };
  });

  afterEach(() => {
    delete am2.checkAndSaveAsync;
  });

  it('should drop a job older than maxAge without checking the alarm', async () => {
    checkAndSave = () => '12';
    const maxAge = fc.getConfig().alarms.queue.maxAge;
    expect(await handler(job(maxAge + 60), () => done++)).to.be.undefined;
    expect(checked).to.equal(0);
    expect(await handler(job(maxAge - 60), () => done++)).to.equal(12);
    expect(checked).to.equal(1);
  });

  it('should return the alarm ID as a number', async () => {
    checkAndSave = () => '12';
    expect(await handler(job(0), () => done++)).to.equal(12);
    checkAndSave = () => 0;
    expect(await handler(job(0), () => done++)).to.equal(0);
    expect(done).to.equal(2);
  });

  it('should return the error code when the alarm is refused, and false for an error without one', async () => {
    checkAndSave = () => { throw Object.assign(new Error('duplicated'), { code: 'ERR_DUP_ALARM' }); };
    expect(await handler(job(0), () => done++)).to.equal('ERR_DUP_ALARM');
    // the worker logs this error with its stack, which reads as a failure in the test output
    const loggerManager = require('../net2/LoggerManager.js');
    const level = loggerManager.loggers['AlarmManager2'].effectiveLogLevel;
    loggerManager.setLogLevel('AlarmManager2', 'none');
    try {
      checkAndSave = () => { throw new Error('redis is down'); };
      expect(await handler(job(0), () => done++)).to.be.false;
    } finally {
      loggerManager.setLogLevel('AlarmManager2', level);
    }
    expect(done).to.equal(2);
  });
});

// a rule matching the alarm would normally mute it; every check before and after pm2.match is
// stubbed so the outcome depends only on whether the policy match ran
describe('Alarm policy match under emergency access', function () {
  this.timeout(10000);

  const INTF = '00000000-0000-0000-0000-0000000000aa';
  const OTHER_INTF = '00000000-0000-0000-0000-0000000000bb';
  const pm2 = new PolicyManager2();
  const exceptionManager = new ExceptionManager();
  const hostManager = new HostManager();

  const originals = [];
  let networkPolicy;
  let systemPolicy;
  let policyMatchCalls;

  function stub(obj, name, fn) {
    originals.push([obj, name, obj[name]]);
    obj[name] = fn;
  }

  function newAlarm(intf) {
    const alarm = new Alarm.PornAlarm(Date.now() / 1000, 'test-device', 'example.com', {
      'p.device.name': 'test-device',
      'p.device.id': 'test-device',
      'p.device.mac': '00:00:5E:00:53:01',
      'p.device.ip': '192.0.2.10',
      'p.dest.name': 'example.com',
      'p.dest.ip': '198.51.100.7',
      'p.dest.port': 443,
      'p.intf.id': intf,
    });
    alarm.getDevice = async () => ({ policy: {} });
    return alarm;
  }

  async function check(alarm) {
    try {
      await am2.checkAndSaveAsync(alarm);
    } catch (err) {
      return err.code;
    }
    return null;
  }

  before(async () => {
    await hostManager.loadPolicyAsync();
    systemPolicy = hostManager.policy;

    stub(IntelLoader, 'enrichAlarm', async (alarm) => alarm);
    stub(am2, 'dedup', async () => false);
    stub(am2, 'hasRelatedAppTimeUsage', async () => true);
    stub(exceptionManager, 'match', async () => []);
    stub(exceptionManager, 'isFirewallaCloud', () => false);
    stub(pm2, 'match', async () => { policyMatchCalls++; return true; });
    stub(tm, 'matchAlarm', async () => false);
    stub(bone, 'arbitration', async () => {
      const err = new Error('reached cloud arbitration');
      err.code = 'REACHED_ARBITRATION';
      throw err;
    });
    stub(NetworkProfileManager, 'getNetworkProfile', (uuid) => uuid === INTF ? { policy: networkPolicy } : null);
  });

  after(() => {
    for (const [obj, name, fn] of originals.reverse())
      obj[name] = fn;
    hostManager.policy = systemPolicy;
  });

  beforeEach(() => {
    policyMatchCalls = 0;
    networkPolicy = { acl: true };
    hostManager.policy = Object.assign({}, systemPolicy, { acl: true });
  });

  it('should drop the alarm as covered by a rule when emergency access is off', async () => {
    expect(await check(newAlarm(INTF))).to.equal('ERR_BLOCKED_BY_POLICY_ALREADY');
    expect(policyMatchCalls).to.equal(1);
  });

  it('should skip the rule match when emergency access is on for the alarm\'s network', async () => {
    networkPolicy = { acl: false };
    expect(await check(newAlarm(INTF))).to.equal('REACHED_ARBITRATION');
    expect(policyMatchCalls).to.equal(0);
  });

  it('should still match rules for an alarm on another network', async () => {
    networkPolicy = { acl: false };
    expect(await check(newAlarm(OTHER_INTF))).to.equal('ERR_BLOCKED_BY_POLICY_ALREADY');
    expect(policyMatchCalls).to.equal(1);
  });

  it('should skip the rule match when emergency access is on for the whole box', async () => {
    hostManager.policy.acl = false;
    expect(await check(newAlarm(INTF))).to.equal('REACHED_ARBITRATION');
    expect(policyMatchCalls).to.equal(0);
  });
});

describe('Alarm dedup window', function () {
  this.timeout(10000);

  const info = {
    'p.device.mac': '02:00:00:00:DE:D0', 'p.device.ip': '192.0.2.10', 'p.dest.ip': '198.51.100.7',
    'p.dest.name': '198.51.100.7', 'p.dest.port': 443, 'p.intf.id': 'dedup-window-test'
  };
  const createdAt = Date.now() / 1000 - 1800;
  let aid;

  const candidate = (alarmTimestamp) => {
    const alarm = new Alarm.IntelAlarm(createdAt, info['p.device.ip'], 'major', info);
    alarm.alarmTimestamp = alarmTimestamp;
    return alarm;
  };

  before(async () => {
    await fc.getConfig(true);
    // saved just now, but created half an hour ago, as after a queue backlog
    aid = await am2.saveAlarm(candidate(createdAt));
    await rclient.zaddAsync('alarm_active', createdAt, aid);
  });

  after(async () => {
    await am2.removeAlarmAsync(aid);
  });

  it('should find an alarm created within the cooldown before the candidate was created', async () => {
    expect(await am2.dedup(candidate(createdAt + 60))).to.be.true;
  });

  it('should not find an alarm created more than the cooldown before the candidate', async () => {
    expect(await am2.dedup(candidate(Date.now() / 1000))).to.be.false;
  });
});
