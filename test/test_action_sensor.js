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
const ActionPlugin = require('../sensor/ActionPlugin.js');
const rclient = require('../util/redis_manager').getRedisClient();
const log = require('../net2/logger.js')(__filename);


describe('Test ActionPlugin', function() {
    this.timeout(30000);
    this.plugin = new ActionPlugin({});

    // records with a unique item to isolate hiddenAction/matchPlatform tests from global data
    const hidden = `{"ts": 1001, "action":{"item":"test:action","autoTriggered":true}, "mtype":"cmd", "appInfo":{"platform":"ios"}}`;
    const iosRecord = `{"ts": 1002, "action":{"item":"test:action"}, "mtype":"cmd", "appInfo":{"platform":"ios"}}`;
    const androidRecord = `{"ts": 1003, "action":{"item":"test:action"}, "mtype":"cmd", "appInfo":{"platform":"android"}}`;

    before((done) => {
      (async() =>{
        const ts = Date.now() / 1000;
        await rclient.zaddAsync("action:history", ts-1, `{"ts": 111, "action":{"item":"policy:delete"}, "mtype":"cmd"}`);
        await rclient.zaddAsync("action:history", ts-2, `{"ts": 222, "action":{"item":"policy:update"}, "mtype":"cmd"}`);
        await rclient.zaddAsync("action:history", ts-3, `{"ts": 333, "action":{"item":"policy:create"}, "mtype":"cmd"}`);
        await rclient.zaddAsync("action:history", ts-4, `{"ts": 444, "action":{"item":"policy"}, "mtype":"set"}`);
        await rclient.zaddAsync("action:history", ts-5, hidden);
        await rclient.zaddAsync("action:history", ts-6, iosRecord);
        await rclient.zaddAsync("action:history", ts-7, androidRecord);
        done();
      })();
    });

    after((done) => {
      (async() => {
        await rclient.zremAsync("action:history", `{"ts": 111, "action":{"item":"policy:delete"}, "mtype":"cmd"}`);
        await rclient.zremAsync("action:history", `{"ts": 222, "action":{"item":"policy:update"}, "mtype":"cmd"}`);
        await rclient.zremAsync("action:history", `{"ts": 333, "action":{"item":"policy:create"}, "mtype":"cmd"}`);
        await rclient.zremAsync("action:history", `{"ts": 444, "action":{"item":"policy"}, "mtype":"set"}`);
        await rclient.zremAsync("action:history", hidden);
        await rclient.zremAsync("action:history", iosRecord);
        await rclient.zremAsync("action:history", androidRecord);
        done();
      })();
    });

    it('should get action history', async() => {
      let result;
      result = await this.plugin.getActionHistory({count: 10});
      expect(result.actions.length).to.be.within(1, 10); // the last 24 hours may hold fewer

      result = await this.plugin.getActionHistory({item: "policy:update", count:10, reverse: true});
      expect(result.actions.length).to.be.above(0);

      result = await this.plugin.getActionHistory({items: ["policy:delete", "policy:create"], count:10, reverse: true});
      expect(result.actions.length).to.be.above(0);

      result = await this.plugin.getActionHistory({mtype: "set", item: "policy", count:10, reverse: true});
      expect(result.actions.length).to.be.above(0);
    })

    it('should hide autoTriggered actions', async() => {
      const result = await this.plugin.getActionHistory({item: "test:action", count: 100, reverse: true});
      expect(result.actions.length).to.equal(2); // hidden autoTriggered record excluded
      expect(result.actions.every(a => !(a.action && a.action.autoTriggered))).to.be.true;
    })

    it('should filter by platform', async() => {
      let result = await this.plugin.getActionHistory({item: "test:action", platform: "ios", count: 100, reverse: true});
      expect(result.actions.length).to.equal(1); // ios record, hidden ios record still excluded
      expect(result.actions[0].appInfo.platform).to.equal("ios");

      result = await this.plugin.getActionHistory({item: "test:action", platform: "ios,android", count: 100, reverse: true});
      expect(result.actions.length).to.equal(2); // comma-separated platforms
    })


    describe('time window', () => {
      const now = Date.now() / 1000;
      const inside = `{"ts": ${now - 2 * 3600}, "action":{"item":"test:window"}, "mtype":"cmd"}`;
      const old = `{"ts": ${now - 30 * 3600}, "action":{"item":"test:window"}, "mtype":"cmd"}`;
      const get = async (opts) => (await this.plugin.getActionHistory(Object.assign({ item: "test:window", count: 100000, reverse: true }, opts))).actions.length;

      before(async () => {
        await rclient.zaddAsync("action:history", now - 2 * 3600, inside);
        await rclient.zaddAsync("action:history", now - 30 * 3600, old);
      });
      after(async () => {
        await rclient.zremAsync("action:history", inside, old);
      });

      it('should return the last 24 hours by default', async () => {
        expect(await get({})).to.equal(1);
        expect(await get({ reverse: false })).to.equal(1);
      });

      it('should return the recent seconds asked for', async () => {
        expect(await get({ recent: 3600 })).to.equal(0);
        expect(await get({ recent: 3 * 3600 })).to.equal(1);
        expect(await get({ recent: "172800" })).to.equal(2); // a query parameter arrives as a string
      });

      it('should ignore an invalid recent', async () => {
        expect(await get({ recent: 0 })).to.equal(1);
        expect(await get({ recent: -5 })).to.equal(1);
        expect(await get({ recent: "abc" })).to.equal(1);
      });

      it('should keep an explicit ts range, narrowed only by an explicit recent', async () => {
        expect(await get({ ts: now - 48 * 3600 })).to.equal(2);
        expect(await get({ ts: now - 48 * 3600, recent: 3 * 3600 })).to.equal(1);
        expect(await get({ ts: now - 3600, recent: 172800 })).to.equal(0); // the later bound wins
      });

      it('should keep the whole range for ts 0 or an ets alone, as MSP and older callers send', async () => {
        expect(await get({ ts: 0, reverse: false })).to.equal(2);
        expect(await get({ ets: now - 3600 })).to.equal(2);
        expect(await get({ ets: now - 24 * 3600 })).to.equal(1);
      });
    });

    describe('paging', () => {
      // newest first: three rows the filter drops above two it keeps, long ago so no real record falls in between
      const now = 500000;
      const rows = [1, 2, 3, 4, 5].map(n => `{"ts": ${now - n}, "action":{"item":"test:page${n <= 3 ? 'skip' : ''}"}}`);

      before(async () => {
        for (const [i, r] of rows.entries()) await rclient.zaddAsync("action:history", now - i - 1, r);
      });
      after(async () => {
        await rclient.zremAsync("action:history", ...rows);
      });

      it('should page on past a page the filter emptied', async () => {
        const first = await this.plugin.getActionHistory({ item: "test:page", count: 3, reverse: true, ets: now, ts: now - 6 });
        expect(first.actions).to.be.empty;
        expect(first.nextTs).to.equal(now - 3); // the last row read, not null
        // ets is inclusive, the boundary row is read again
        const second = await this.plugin.getActionHistory({ item: "test:page", count: 4, reverse: true, ets: first.nextTs, ts: now - 6 });
        expect(second.actions.map(a => a.ts)).to.eql([now - 4, now - 5]);
        expect(second.nextTs).to.be.null; // fewer rows than count, the range is used up
      });
    });

    describe('refs', () => {
      const mac = '02:00:00:C0:DE:0F';
      const pid = '999999901';
      before(async () => {
        await rclient.hmsetAsync(`host:mac:${mac}`, { mac, name: 'Test refs device' });
      });
      after(async () => {
        await rclient.unlinkAsync(`host:mac:${mac}`);
      });

      it('should name the device a record points to', async () => {
        const record = { target: mac, action: { mtype: 'set', item: 'host', value: { name: 'renamed' } } };
        await this.plugin.addRefs([record]);
        expect(record.refs).to.eql({ host: { [mac]: { name: 'Test refs device' } } });
      });

      it('should read a deleted rule and its device from origin', async () => {
        const rule = { pid, action: 'block', type: 'dns', target: 'test-refs.example', scope: [mac] };
        const record = { target: '0.0.0.0', action: { mtype: 'cmd', item: 'policy:delete', value: { policyID: pid }, objectId: { pid } }, origin: rule };
        await this.plugin.addRefs([record]);
        expect(record.refs.policy[pid]).to.eql({ action: 'block', type: 'dns', target: 'test-refs.example', scope: [mac] });
        expect(record.refs.host[mac]).to.eql({ name: 'Test refs device' });
      });

      it('should read the device a deleted mute was for from origin', async () => {
        const record = { target: '0.0.0.0', action: { mtype: 'cmd', item: 'exception:delete', value: { exceptionID: '999999906' }, objectId: { eid: '999999906' } },
          origin: { eid: '999999906', type: 'ALARM_LARGE_UPLOAD', 'p.device.mac': mac } };
        await this.plugin.addRefs([record]);
        expect(record.refs).to.eql({ host: { [mac]: { name: 'Test refs device' } } });
      });

      it('should name the rules a batch updated or deleted from its origin', async () => {
        const record = { target: '0.0.0.0', action: { mtype: 'cmd', item: 'policy:batch', value: { actions: { delete: [pid] } }, objectId: { pid: [] } },
          origin: [{ pid, action: 'block', type: 'dns', target: 'test-refs.example', scope: [mac] }] };
        await this.plugin.addRefs([record]);
        expect(record.refs.policy[pid]).to.eql({ action: 'block', type: 'dns', target: 'test-refs.example', scope: [mac] });
        expect(record.refs.host[mac]).to.eql({ name: 'Test refs device' });
      });

      it('should read rules a bulk delete removed from the origin list', async () => {
        const rules = [{ pid, action: 'block', type: 'dns', target: 'test-refs.example', scope: [mac] }, { pid: '999999902', action: 'allow', type: 'dns', target: 'test-refs2.example' }];
        const record = { target: '0.0.0.0', action: { mtype: 'cmd', item: 'policy:delete', value: { policyIDs: [pid, '999999902'] }, objectId: { pid: [pid, '999999902'] } }, origin: rules };
        await this.plugin.addRefs([record]);
        expect(record.refs.policy).to.have.keys(pid, '999999902');
        expect(record.refs.host[mac]).to.eql({ name: 'Test refs device' });
      });

      it('should name the scope an update moved a rule from', async () => {
        const record = { target: '0.0.0.0', action: { mtype: 'cmd', item: 'policy:update', value: { pid, scope: [] }, objectId: { pid } },
          origin: { pid, action: 'block', type: 'dns', target: 'test-refs.example', scope: [mac] } };
        await this.plugin.addRefs([record]);
        expect(record.refs.host[mac]).to.eql({ name: 'Test refs device' });
      });

      it('should not name the alarms a matchAll ignore matched', async () => {
        const record = { target: '0.0.0.0', action: { mtype: 'cmd', item: 'alarm:ignore', value: { alarmID: '999999903', matchAll: true }, objectId: { aid: ['999999904', '999999905'] } } };
        const am2 = new (require('../alarm/AlarmManager2.js'))();
        const orig = am2.idsToAlarmsAsync;
        let asked = [];
        Object.getPrototypeOf(am2).idsToAlarmsAsync = async (ids) => { asked = ids; return []; };
        try { await this.plugin.addRefs([record]); } finally { Object.getPrototypeOf(am2).idsToAlarmsAsync = orig; }
        expect(asked).to.eql(['999999903']);
      });

      it('should save records sharing a millisecond in their own', async () => {
        const ts = Math.floor(Date.now() / 1000) + 0.5;
        const plugin = new ActionPlugin({});
        for (const id of ['test-ts-1', 'test-ts-2', 'test-ts-3'])
          await plugin.recordAction({ ts, id, target: '0.0.0.0', action: { mtype: 'cmd', item: 'test:ts' } });
        const saved = await rclient.zrangebyscoreAsync("action:history", ts, ts + 1, 'WITHSCORES');
        const mine = _.chunk(saved, 2).filter(([r]) => JSON.parse(r).action.item === 'test:ts');
        await rclient.zremAsync("action:history", ...mine.map(([r]) => r));
        expect(mine.map(([r, score]) => Number(score))).to.eql([ts, ts + 0.001, ts + 0.002]);
        expect(mine.map(([r]) => JSON.parse(r).ts)).to.eql([ts, ts + 0.001, ts + 0.002]);
      });

      it('should keep the time of a record saved after the clock stepped back', async () => {
        const ts = Math.floor(Date.now() / 1000) - 300;
        const plugin = new ActionPlugin({});
        plugin.lastTsLoaded = Promise.resolve(ts + 300);
        await plugin.recordAction({ ts, id: 'test-ts-back', target: '0.0.0.0', action: { mtype: 'cmd', item: 'test:ts' } });
        const saved = await rclient.zrangebyscoreAsync("action:history", ts, ts, 'WITHSCORES');
        const mine = _.chunk(saved, 2).filter(([r]) => JSON.parse(r).action.item === 'test:ts');
        await rclient.zremAsync("action:history", ...mine.map(([r]) => r));
        expect(mine.map(([r, score]) => Number(score))).to.eql([ts]);
      });

      it('should name what a delete removed from origin: a device, an alarm, a target list', async () => {
        const host = { target: '0.0.0.0', action: { mtype: 'cmd', item: 'host:delete', value: { mac: '02:00:00:c0:de:1e' }, objectId: { mac: '02:00:00:C0:DE:1E' } },
          origin: { mac: '02:00:00:C0:DE:1E', name: 'Removed device' } };
        const alarm = { target: '0.0.0.0', action: { mtype: 'cmd', item: 'alarm:delete', value: { alarmIDs: ['999999910'] }, objectId: { aid: ['999999910'] } },
          origin: [{ aid: '999999910', type: 'ALARM_LARGE_UPLOAD', 'p.device.mac': mac }] };
        const category = { target: '0.0.0.0', action: { mtype: 'cmd', item: 'removeCustomizedCategory', value: { category: 'test_cc_gone' }, objectId: { category: 'test_cc_gone' } },
          origin: { category: 'test_cc_gone', name: 'Removed list', type: 'dns' } };
        await this.plugin.addRefs([host, alarm, category]);
        expect(host.refs).to.eql({ host: { '02:00:00:C0:DE:1E': { name: 'Removed device' } } });
        expect(alarm.refs).to.eql({ alarm: { '999999910': { type: 'ALARM_LARGE_UPLOAD', 'p.device.mac': mac } } });
        expect(category.refs).to.eql({ category: { test_cc_gone: { name: 'Removed list', type: 'dns' } } });
      });

      it('should name a target list and the networks a record points to', async () => {
        const FireRouter = require('../net2/FireRouter.js');
        const getConfig = FireRouter.getConfig;
        FireRouter.getConfig = async () => ({ interface: { bridge: { br9: { meta: { uuid: 'test-net-1', name: 'Test LAN', type: 'lan' } } } } });
        await rclient.hmsetAsync('customized_category:id:test_cc_live', { category: 'test_cc_live', name: 'Test list' });
        const rule = { target: '0.0.0.0', action: { mtype: 'cmd', item: 'policy:create', value: { type: 'category', target: 'test_cc_live', action: 'block', tag: ['intf:test-net-1'] } } };
        const save = { target: '0.0.0.0', action: { mtype: 'set', item: 'networkConfig', value: {} }, origin: { dhcp: { br9: { range: {} } } }, diff: { dhcp: { br9: { range: {} } } } };
        try { await this.plugin.addRefs([rule, save]); }
        finally { FireRouter.getConfig = getConfig; await rclient.unlinkAsync('customized_category:id:test_cc_live'); }
        expect(rule.refs).to.eql({ network: { 'test-net-1': { name: 'Test LAN', type: 'lan', intf: 'br9' } }, category: { test_cc_live: { name: 'Test list' } } });
        expect(save.refs).to.eql({ network: { 'test-net-1': { name: 'Test LAN', type: 'lan', intf: 'br9' } } });
      });

      describe('groups and users', () => {
        const tagManager = require('../net2/TagManager.js');
        const fake = (o) => ({ o, getReadableName: () => o.name, getTagType: () => o.type || 'group', getUniqueId: () => o.uid });
        let tags;
        before(() => {
          tags = tagManager.tags;
          tagManager.tags = Object.assign({}, tags, {
            '999999907': fake({ uid: '999999907', name: 'Test user', type: 'user', affiliatedTag: '999999908' }),
            '999999908': fake({ uid: '999999908', name: '1CF2E795-2648-4275-8744-EA7C9B7919FD' }),
          });
        });
        after(() => { tagManager.tags = tags; });

        it('should name a user\'s own device group by the user, with the user', async () => {
          const record = { target: '0.0.0.0', action: { mtype: 'cmd', item: 'policy:create', value: { type: 'dns', target: 'test-refs.example', action: 'block', tag: ['tag:999999908'] } } };
          await this.plugin.addRefs([record]);
          expect(record.refs.tag).to.eql({
            '999999908': { name: '1CF2E795-2648-4275-8744-EA7C9B7919FD', type: 'group', alias: 'Test user', user: '999999907' },
            '999999907': { name: 'Test user', type: 'user', affiliatedTag: '999999908' },
          });
        });

        it('should read a removed user from origin, with its device group', async () => {
          const origin = { uid: '999999906', name: 'Removed user', type: 'user', affiliatedTag: '999999908' };
          const record = { target: '0.0.0.0', action: { mtype: 'cmd', item: 'tag:remove', value: { uid: '999999906' }, objectId: { uid: '999999906' } }, origin };
          await this.plugin.addRefs([record]);
          expect(record.refs.tag['999999906']).to.eql({ name: 'Removed user', type: 'user', affiliatedTag: '999999908' });
          expect(record.refs.tag).to.have.keys('999999906', '999999908');
        });
      });

      it('should diff only the fields a request shares with origin', async () => {
        const ts = Math.floor(Date.now() / 1000) - 600;
        const rows = [
          { id: 'test-diff-feature', action: { mtype: 'cmd', item: 'disableFeature', value: { featureName: 'device_service_scan' } }, origin: true },
          { id: 'test-diff-delete', action: { mtype: 'cmd', item: 'exception:delete', value: { exceptionID: '999999909' } }, origin: { eid: '999999909', type: 'ALARM_LARGE_UPLOAD' } },
          { id: 'test-diff-remove', action: { mtype: 'cmd', item: 'tag:remove', value: { uid: '999999906' } }, origin: { uid: '999999906', name: 'Removed user' } },
          { id: 'test-diff-config', action: { mtype: 'cmd', item: 'test:config', value: { servers: ['a'], mode: 1 } }, origin: { servers: ['b'], mode: 1, other: 2 } },
        ];
        for (const [i, r] of rows.entries()) await this.plugin.recordAction(Object.assign({ ts: ts + i, target: '0.0.0.0' }, r));
        const saved = (await rclient.zrangebyscoreAsync("action:history", ts, ts + rows.length)).filter(r => JSON.parse(r).id.startsWith('test-diff-'));
        await rclient.zremAsync("action:history", ...saved);
        expect(_.mapValues(_.keyBy(saved.map(r => JSON.parse(r)), 'id'), 'diff')).to.eql({
          'test-diff-feature': undefined, 'test-diff-delete': undefined, 'test-diff-remove': undefined, 'test-diff-config': ['servers'],
        });
      });

      it('should save refs with the record', async () => {
        const ts = Date.now() / 1000;
        await this.plugin.recordAction({ ts, id: 'test-refs-save', target: mac, action: { mtype: 'set', item: 'host', value: { name: 'renamed' } } });
        const [saved] = await rclient.zrangebyscoreAsync("action:history", ts, ts);
        await rclient.zremAsync("action:history", saved);
        expect(JSON.parse(saved).refs).to.eql({ host: { [mac]: { name: 'Test refs device' } } });
      });
    });
});
