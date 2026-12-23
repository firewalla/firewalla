'use strict';
const assert = require('assert/strict');
const redis = require('redis');
const {promisify} = require('util');
const socket = process.argv[2];
const setup = require('./replay-setup.cjs')(socket, false);
const buffered = redis.createClient(socket, {return_buffers:true});
require('../../util/redis_manager').getBufferRedisClient = () => buffered;
const {encodeFlow} = require('../../net2/FlowCodecSimple');
const call = (name,...args) => promisify(setup.client[name]).bind(setup.client)(...args);
const key='flow:conn:in:rotation-test', score=Math.floor(Date.now()/1000)-5;
async function rotate(mode) {
  await call('del',key);
  const a={ts:score,_ts:score,sh:'192.0.2.1',dh:'198.51.100.2',ob:2,rb:1,ct:1,
    fd:'in',lh:'192.0.2.1',intf:'first-02',du:1,pr:'tcp',ltype:'mac',dp:443,apid:7};
  const b={...a,ob:10,intf:'first-10',apid:8};
  const left = mode === 'packed' || mode === 'mixed-reversed' ? encodeFlow(a) : JSON.stringify(a);
  const right = mode === 'packed' || mode === 'mixed' ? encodeFlow(b) : JSON.stringify(b);
  await call('zadd',key,score,left,score,right);
  setup.bro.flowstash.conn={keys:new Set([key]),ignore:{}};setup.bro.lastRotate.conn=score-1;
  let task;const oldTimeout=global.setTimeout;
  try {global.setTimeout=fn=>{task=fn;};await setup.bro.rotateFlowStash('conn');}
  finally {global.setTimeout=oldTimeout;}
  assert.equal(typeof task,'function'); await task();
  const rows=await call('zrange',key,0,-1);assert.equal(rows.length,1);return JSON.parse(rows[0]);
}
(async()=>{
  const expected=await rotate('json');
  assert.equal(expected.intf,'first-02');assert.equal(expected.apid,7);
  assert.equal(expected.ct,2);assert.equal(expected.ob,12);
  for (const mode of ['packed','mixed','mixed-reversed']) assert.deepStrictEqual(await rotate(mode),expected);
  assert.equal(setup.getErrors(),0);console.log('equal-score rotation JSON/packed/mixed: PASS');
})().catch(e=>{console.error(e);process.exitCode=1;}).finally(()=>{setup.client.quit();buffered.quit();});
