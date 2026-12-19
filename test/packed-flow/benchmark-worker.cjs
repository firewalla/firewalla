'use strict';
// The fixed mixed-realistic replay used for the headline measurement.
const assert = require('assert/strict');
const fs = require('fs');
const readline = require('readline');
const crypto = require('crypto');
const redis = require('redis');
const {promisify} = require('util');
const [socket, workload, mode] = process.argv.slice(2);
const setup = require('./replay-setup.cjs')(socket, true);
const {client, bro, suricata, macFor, getErrors} = setup;
const buffered = redis.createClient(socket, {return_buffers:true});
const {decode} = require('../../net2/FlowCodecCompat');
const call = (c, name, ...args) => promisify(c[name]).bind(c)(...args);
const active = [];
const counts = {created:0, deleted:0, dns:0, alerts:0};
async function expire(now) {
  active.sort((a,b)=>a.end-b.end);
  while (active.length && active[0].end <= now) {
    const flow=active.shift();
    assert.equal(await call(client,'zremrangebyscore','flow:conn:system',flow.score,flow.score),1);
    assert.equal(await call(client,'zremrangebyscore',`flow:conn:in:${flow.mac}`,flow.score,flow.score),1);
    counts.deleted++;
  }
}
async function main() {
  const maxmemory=await call(client,'config','get','maxmemory');
  const policy=await call(client,'config','get','maxmemory-policy');
  assert.equal(Number(maxmemory[1]),600*1024*1024,'Redis maxmemory mismatch');
  assert.equal(policy[1],'noeviction','Redis eviction policy mismatch');
  let lastAt=0;
  const lines=readline.createInterface({input:fs.createReadStream(workload),crlfDelay:Infinity});
  for await (const line of lines) {
    const e=JSON.parse(line);lastAt=e.at;await expire(e.at);
    const mac=macFor(e.ip);
    if(e.kind==='flow') {
      const base={ts:1700000000+e.at,uid:e.uid,'id.orig_h':e.ip,'id.orig_p':e.port,
        'id.resp_h':'198.51.100.80','id.resp_p':e.tls?443:80};
      if(e.tls) await bro.processSslData(JSON.stringify({...base,server_name:e.host,proto:'tcp'}));
      else await bro.processHttpData(JSON.stringify({...base,host:e.host,method:'GET'}));
      const before=await call(client,'zcard','flow:conn:system');
      await bro.processConnData(JSON.stringify({...base,proto:'tcp',service:e.tls?'ssl':'http',
        duration:e.lifetime,orig_bytes:100,resp_bytes:300,orig_ip_bytes:300,resp_ip_bytes:500,
        orig_pkts:6,resp_pkts:4,conn_state:'SF',missed_bytes:0,history:'ShADadFf',
        local_orig:true,local_resp:false,orig_l2_addr:mac}));
      const latest=await call(client,'zrevrange','flow:conn:system',0,0,'WITHSCORES');
      assert.equal(await call(client,'zcard','flow:conn:system'),before+1,'flow not persisted');
      active.push({end:e.end,score:latest[1],mac});counts.created++;
    } else if(e.kind==='dns') {
      await bro.processDnsData(JSON.stringify({ts:1700000000+e.at,uid:e.uid,'id.orig_h':e.ip,
        'id.resp_h':'198.51.100.53','id.resp_p':53,orig_l2_addr:mac,query:e.host,
        qtype:1,qtype_name:'A',answers:['198.51.100.80']}));counts.dns++;
    } else if(e.kind==='alert') {
      await suricata.processAlertEvent({event_type:'alert',timestamp:'2023-11-14T22:13:20Z',
        src_ip:e.ip,dest_ip:'198.51.100.80',src_port:12345,dest_port:443,proto:'TCP',
        alert:{signature:'Workload alert',signature_id:100001,action:'allowed'}});counts.alerts++;
    } else throw Error(`unexpected event: ${e.kind}`);
    if(getErrors()) throw Error('Firewalla handler logged an error');
  }
  await expire(Math.max(10,lastAt));
  const keys=(await call(client,'keys','flow:conn:*')).filter(k=>k==='flow:conn:system'||k.startsWith('flow:conn:in:')||k.startsWith('flow:conn:out:')).sort();
  let bytes=0, deviceMembers=0, systemMembers=0, packed=0, json=0;
  const logical=[];
  const canonical=value=>JSON.stringify(value,(key,item)=>!item||typeof item!=='object'||Array.isArray(item)
    ? item : Object.fromEntries(Object.keys(item).sort().map(k=>[k,item[k]])));
  for(const key of keys) {
    bytes+=Number(await call(client,'memory','usage',key,'samples',0));
    const members=await call(buffered,'zrange',key,0,-1,'WITHSCORES');
    if(key==='flow:conn:system') systemMembers+=members.length/2;
    else deviceMembers+=members.length/2;
    for(let i=0;i<members.length;i+=2) {
      const member=members[i], score=Number(members[i+1]);
      if(member[0]===0x89) packed++;else json++;
      const flow=decode(member);assert.equal(flow._ts,score);
      delete flow._ts;
      logical.push(canonical({key,flow}));
    }
  }
  logical.sort();
  const hash=crypto.createHash('sha256').update(logical.join('\n')).digest('hex');
  const info=await call(client,'info','stats');
  const stat=name=>Number((info.match(new RegExp('^'+name+':(\\d+)','m'))||[])[1]);
  const errors=stat('total_error_replies'), evictions=stat('evicted_keys');
  assert(Number.isFinite(errors) && Number.isFinite(evictions),'missing Redis stats');
  assert.equal(errors,0);assert.equal(evictions,0);
  assert.equal(counts.created,10000);assert.equal(counts.dns,40);assert.equal(counts.alerts,5);
  assert.equal(systemMembers,counts.created-counts.deleted);
  assert.equal(deviceMembers,systemMembers);
  if(mode==='json') assert.equal(packed,0); else assert(packed>0,'packed mode wrote no packed members');
  console.log(JSON.stringify({mode,bytes,counts,systemMembers,deviceMembers,packedMembers:packed,
    jsonMembers:json,logicalHashWithoutUpdateTimestamp:hash,errors,evictions}));
}
main().catch(e=>{console.error(e);process.exitCode=1;}).finally(()=>{client.quit();buffered.quit();});
