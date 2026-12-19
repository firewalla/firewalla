'use strict';
// Reproduce the original integrated FireMain connection-ZSET memory snapshot.
const fs=require('fs'),os=require('os'),path=require('path'),net=require('net');
const {spawn,spawnSync}=require('child_process');
const assert=require('assert/strict');
const root=path.resolve(__dirname,'../..');
const tmp=fs.mkdtempSync(path.join(os.tmpdir(),'firewalla-packed-bench-'));
const workload=path.join(tmp,'workload.jsonl');
const expectedHash='17121f748e498dfbf99a9f88b3ea3a5477fba44440eba931674dbb8a998eecc1';
const redisBinary=process.env.REDIS_SERVER||'redis-server';
function sync(cmd,args) {
  const r=spawnSync(cmd,args,{cwd:root,encoding:'utf8'});
  if(r.error)throw r.error;
  if(r.status!==0)throw Error(`${cmd} failed: ${r.stderr}`);
  return r.stdout.trim();
}
function child(cmd,args,env) {
  return new Promise((resolve,reject)=>{
    const p=spawn(cmd,args,{cwd:root,env});let out='',err='';
    p.stdout.on('data',d=>{out+=d;});p.stderr.on('data',d=>{err+=d;});
    p.on('error',reject);p.on('close',code=>code===0?resolve(out.trim()):reject(Error(`${cmd} exited ${code}: ${err}`)));
  });
}
async function one(mode,index) {
  const dir=path.join(tmp,`${mode}-${index}`);fs.mkdirSync(dir);
  const socket=path.join(dir,'r.sock');
  const server=spawn(redisBinary,['--port','0','--unixsocket',socket,'--unixsocketperm','700',
    '--save','','--appendonly','no','--dir',dir,'--maxmemory','600mb','--maxmemory-policy','noeviction'],{stdio:'ignore'});
  let serverError;server.on('error',e=>{serverError=e;});
  try {
    let ready=false;
    for(let i=0;i<200;i++) {
      if(serverError)throw serverError;
      if(server.exitCode!==null)throw Error('Redis exited before ready');
      if(fs.existsSync(socket)) {
        ready=await new Promise(resolve=>{const s=net.createConnection(socket);s.once('connect',()=>{s.destroy();resolve(true);});s.once('error',()=>resolve(false));});
        if(ready)break;
      }
      await new Promise(resolve=>setTimeout(resolve,25));
    }
    if(!ready)throw Error('Redis readiness timeout');
    const env={...process.env,FIREWALLA_PACKED_FLOW_WRITES:mode==='packed'?'1':'0'};
    const out=await child(process.execPath,['--max-old-space-size=512',path.join(__dirname,'benchmark-worker.cjs'),socket,workload,mode],env);
    return JSON.parse(out);
  } finally {
    if(server.exitCode===null && !serverError) {
      await new Promise(resolve=>{server.once('exit',resolve);server.kill('SIGTERM');});
    }
  }
}
const median=a=>[...a].sort((x,y)=>x-y)[Math.floor(a.length/2)];
(async()=>{
  const hash=sync(process.env.PYTHON||'python3',[path.join(__dirname,'benchmark-workload.py'),workload]);
  assert.equal(hash,expectedHash,'generated workload differs from original replay');
  const repetitions=3,runs=[];
  for(let i=0;i<repetitions;i++) {
    for(const mode of i%2===0?['json','packed']:['packed','json']) runs.push(await one(mode,i));
  }
  for(const run of runs) {
    assert.equal(run.logicalHashWithoutUpdateTimestamp,runs[0].logicalHashWithoutUpdateTimestamp,'retained logical flow mismatch');
    assert.deepStrictEqual(run.counts,runs[0].counts);
    assert.equal(run.systemMembers,runs[0].systemMembers);
    assert.equal(run.deviceMembers,runs[0].deviceMembers);
  }
  const json=median(runs.filter(r=>r.mode==='json').map(r=>r.bytes));
  const packed=median(runs.filter(r=>r.mode==='packed').map(r=>r.bytes));
  console.log(JSON.stringify({commit:sync('git',['rev-parse','HEAD']),
    source_dirty:!!sync('git',['status','--porcelain']),node:process.version,
    redis:sync(redisBinary,['--version']),workload:{scenario:'mixed-realistic',seed:42,flow_count:10000,
      flows_per_virtual_second:20,devices:10,domain_pool:100,duration:10,long_lifetime:30,
      short_ratio:0.7,tls_ratio:0.5,dns_per_virtual_second:4,alerts_per_virtual_second:0.5,
      sha256:hash},redis_config:{maxmemory:'600mb',maxmemory_policy:'noeviction',persistence:false},
    repetitions_per_mode:repetitions,results:runs,median_json_bytes:json,median_packed_bytes:packed,
    memory_reduction_percent:100*(1-packed/json),correctness:'PASS',
    limitations:['synthetic events, appliance services stubbed, rotation disabled',
      'only retained connection ZSETs measured; other Redis state excluded',
      'Redis scores use the real clock; normalized logical comparison excludes _ts',
      'no production traffic, device or timing claims']},null,2));
})().catch(e=>{console.error(e);process.exitCode=1;}).finally(()=>fs.rmSync(tmp,{recursive:true,force:true}));
