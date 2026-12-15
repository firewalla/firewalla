'use strict';
const assert = require('assert/strict');
const { encodeFlow, FlowView } = require('../../net2/FlowCodecSimple');
const { decode } = require('../../net2/FlowCodecCompat');
const value = {ts:1.5,_ts:2,du:3,sh:'192.0.2.1',dh:'198.51.100.2',lh:'192.0.2.1',
  ob:4,rb:5,ct:1,fd:'in',pr:'tcp',ltype:'mac',intf:'abcd1234',mac:'00:11:22:33:44:55',sp:[123],dp:443};
const packed = encodeFlow(value);
assert.deepStrictEqual(decode(Buffer.from(JSON.stringify(value))), value);
assert.deepStrictEqual(decode(packed), value);
const view = decode(packed, true);
assert(view instanceof FlowView);
for (const k of ['ts','_ts','du','sh','dh','lh','ob','rb','ct','fd','pr','ltype','intf']) assert.deepStrictEqual(view[k], value[k]);
const fallback = {...value,sh:'2001:db8::1'};
const fallbackMember = encodeFlow(fallback);
assert.equal(fallbackMember.toString('utf8'),JSON.stringify(fallback));
assert.deepStrictEqual(decode(fallbackMember, true), fallback);
const oldFallback = Buffer.concat([Buffer.from([0x89,0x46,0x57,0x46,1,0x80]),fallbackMember]);
assert.deepStrictEqual(decode(oldFallback), fallback);
for (const fd of ['in','out','lo']) for (const pr of ['tcp','udp']) for (const ltype of ['mac','vpn']) {
  const flow = {...value, fd, pr, ltype, lh:value.dh, optional:{nested:['x',7],bool:true}};
  assert.deepStrictEqual(decode(encodeFlow(flow)), flow);
}
for (const changes of [
  {fd:'unexpected'}, {pr:'icmp'}, {ltype:'unknown'}, {sh:'192.000.2.1'},
  {dh:'2001:db8::2'}, {lh:'203.0.113.1'}, {intf:'x'.repeat(256)},
  {ob:-1}, {rb:2**48}, {ct:1.5}, {du:null}
]) {
  const flow = {...value,...changes}, member = encodeFlow(flow);
  assert.equal(member.toString('utf8'), JSON.stringify(flow));
  assert.deepStrictEqual(decode(member), JSON.parse(JSON.stringify(flow)));
}
assert.throws(() => decode(Buffer.from([0x89,0x46,0x57,0x46,1,0x80,0x7b])), SyntaxError);
assert.throws(() => decode(Buffer.from([0x89,0x46,0x57,0x46,2,0])), /version/);
assert.throws(() => decode(packed.subarray(0, 10)), /Truncated/);
const broken = Buffer.from(packed); broken.writeUInt32BE(0xffffffff, 60);
assert.throws(() => decode(broken), /length/);
// The codec canonicalizes the base-field order: a rollback cannot recover
// which of these distinct Redis JSON members was originally written.
const reordered = {_ts:value._ts,ts:value.ts,sh:value.sh,dh:value.dh,ob:value.ob,rb:value.rb,
  ct:value.ct,fd:value.fd,lh:value.lh,intf:value.intf,du:value.du,pr:value.pr,ltype:value.ltype,
  mac:value.mac,sp:value.sp,dp:value.dp};
assert.notEqual(JSON.stringify(value), JSON.stringify(reordered));
assert(encodeFlow(value).equals(encodeFlow(reordered)));
console.log('Flow codec compatibility checks passed');
