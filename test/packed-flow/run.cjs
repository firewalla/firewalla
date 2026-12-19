'use strict';
// A disposable private Redis instance; never contacts the appliance Redis.
const fs=require('fs'), os=require('os'), path=require('path'), net=require('net');
const {spawn,spawnSync}=require('child_process');
const tmp=fs.mkdtempSync(path.join(os.tmpdir(),'firewalla-packed-test-'));
const socket=path.join(tmp,'redis.sock');
const server=spawn(process.env.REDIS_SERVER || 'redis-server', ['--port','0','--unixsocket',socket,
  '--unixsocketperm','700','--save','','--appendonly','no','--dir',tmp], {stdio:'ignore'});
let startError;server.on('error', e=>{startError=e;});
async function ready() {
  for(let i=0;i<200;i++) {
    if(startError) throw startError;
    if(server.exitCode!==null) throw Error('private redis-server exited');
    if(fs.existsSync(socket)) {
      const ok=await new Promise(resolve=>{const s=net.createConnection(socket);s.once('connect',()=>{s.destroy();resolve(true)});s.once('error',()=>resolve(false));});
      if(ok)return;
    }
    await new Promise(r=>setTimeout(r,25));
  }
  throw Error('private Redis readiness timeout');
}
function run(file,args=[],flag) {
  const env={...process.env};delete env.FIREWALLA_PACKED_FLOW_WRITES;
  if(flag)env.FIREWALLA_PACKED_FLOW_WRITES=flag;
  const result=spawnSync(process.execPath,[path.join(__dirname,file),...args],{stdio:'inherit',env});
  if(result.error)throw result.error;
  if(result.status!==0)throw Error(`${file} failed: ${result.status}`);
}
(async()=>{
  await ready();
  run('test-compat.cjs');run('test-core.cjs',[socket]);
  run('test-writer.cjs',[socket,'json']);
  run('test-writer.cjs',[socket,'packed'],'1');
  run('test-rotation.cjs',[socket]);
  console.log('Packed-flow focused suite: PASS');
})().catch(e=>{console.error(e);process.exitCode=1;}).finally(()=>{
  server.kill('SIGTERM');
  server.once('exit',()=>fs.rmSync(tmp,{recursive:true,force:true}));
});
