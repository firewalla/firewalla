'use strict';

// Redis flow readers must receive Buffers: packed records are not UTF-8 strings.
const { decodeFlow } = require('./FlowCodecSimple');
function decode(member, lazy = false) {
  return decodeFlow(member, lazy);
}

function decodeRecord(member) {
  return { flow: decode(member), member: Buffer.from(member) };
}

module.exports = { decode, decodeRecord };
