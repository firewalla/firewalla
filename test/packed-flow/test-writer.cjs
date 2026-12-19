'use strict';
const assert = require('assert/strict');
const redis = require('redis');
const {promisify} = require('util');
const [socket, mode] = process.argv.slice(2);
const setup = require('./replay-setup.cjs')(socket, false);
const buffered = redis.createClient(socket, {return_buffers:true});
require('../../util/redis_manager').getBufferRedisClient = () => buffered;
const {decode} = require('../../net2/FlowCodecCompat');
const call = (client, name, ...args) => promisify(client[name]).bind(client)(...args);
(async () => {
  await call(setup.client,'flushdb'); // private test Redis only
  const ip = '10.23.0.1', mac = setup.macFor(ip);
  const conn = {ts:1700000000.25,uid:'test-flow','id.orig_h':ip,'id.orig_p':20000,
    'id.resp_h':'198.51.100.80','id.resp_p':443,proto:'tcp',service:'ssl',duration:1,
    orig_bytes:80,resp_bytes:47,conn_state:'SF',local_orig:true,local_resp:false,
    missed_bytes:0,history:'ShADdfFa',orig_pkts:6,orig_ip_bytes:320,resp_pkts:4,
    resp_ip_bytes:207,orig_l2_addr:mac};
  await setup.bro.processConnData(JSON.stringify(conn));
  assert.equal(setup.getErrors(),0);
  const rows = await call(buffered,'zrange','flow:conn:system',0,-1,'WITHSCORES');
  assert.equal(rows.length,2);
  assert.equal(rows[0][0] === 0x89, mode === 'packed');
  const flow = decode(rows[0]);
  assert.equal(flow._ts,Number(rows[1])); assert.equal(flow.mac,mac);
  const deviceRows = await call(buffered,'zrange',`flow:conn:${flow.fd}:${mac}`,0,-1);
  assert.equal(deviceRows.length,1);
  const system = {...flow}; delete system.mac;
  assert.deepStrictEqual(decode(deviceRows[0]), system);
  console.log(`${mode} writer: PASS`);
})().catch(e => {console.error(e);process.exitCode=1;}).finally(() => {setup.client.quit();buffered.quit();});
