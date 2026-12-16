'use strict';

// Compact layout of the country tables. CountryIntelPlugin converts each downloaded geoip-country(6).dat into it,
// and geoip.js reads it. The downloaded layout stores [start, end, country code] for every range: 10 B for IPv4
// and 34 B for IPv6. This one stores only where each range starts. That is enough because the ranges are sorted
// and do not overlap: an address belongs to the last range that starts at or below it, and each gap between two
// ranges gets a range of its own with country index 0, which finds nothing.
//
//   main     [start, index], sorted. IPv4: the address, 4 B + 1 B. IPv6: the upper 64 bits, 8 B + 1 B, for every
//            range whose start has its lower 64 bits all 0, which is nearly every one
//   sub      [start, index], sorted, IPv6 only: the remaining range starts, 16 B + 1 B
//   codes    the country code of each index from 1, 2 B each, as the downloaded table stores it
//   trailer  code count 1 B, main count 4 B, sub count 4 B, family 1 B, version 1 B, "FWGC"
//
// A lookup returns the same country and range as one on the downloaded table.

const fs = require('fs');
const stream = require('stream');

const MAGIC = Buffer.from('FWGC');
const VERSION = 1;
const TRAILER = 15;
const SOURCE_RECORD = { 4: 10, 6: 34 };
const MAIN_RECORD = { 4: 5, 6: 9 };
const SUB_RECORD = 17;

// Writable stream that takes the downloaded layout and writes the compact one to path. It fails on input that is
// not sorted, has overlapping ranges or more than 255 country codes, as the compact layout cannot express it.
// Addresses are handled as 32-bit words: on Node 12 that is several times faster than BigInt or Buffer.compare.
// It writes the file itself so that one output buffer serves every chunk: the next chunk is taken only once the
// previous one is written. Buffers made per chunk wait for a garbage collection, and pile up to tens of MB.
function createConverter(family, path) {
  let fd = fs.openSync(path, 'w');
  const close = callback => {
    if (fd === null) return callback();
    const closing = fd;
    fd = null;
    fs.close(closing, callback);
  };
  // destroy waits for the write in flight and closes the file after it: closed under the write, the file
  // number can go to another file first, and a retry of a partial write would run on no file at all
  let writing = false, afterWrite = null;
  const writeOut = (buffer, length, callback) => {
    writing = true;
    fs.write(fd, buffer, 0, length, null, (err, written) => {
      writing = false;
      if (afterWrite) return close(afterWrite);
      if (err) callback(err);
      else if (written < length) writeOut(buffer.subarray(written), length - written, callback);
      else callback();
    });
  };
  let outScratch = Buffer.alloc(0);
  // sub records are rare, so this one is reused as well
  let subScratch = Buffer.alloc(0);
  const size = SOURCE_RECORD[family];
  const width = family === 4 ? 1 : 4;              // words of an address
  const mainWidth = family === 4 ? 1 : 2;          // words of a main start
  const codes = new Map();    // the 2 code bytes as a number -> index
  const sub = [];
  let rest = null;
  const next = new Array(width).fill(0);   // where the next range has to start for the table to have no hole
  const start = new Array(width);
  let complete = false;                    // a range ended at the last address
  let records = 0, mainCount = 0, subCount = 0;

  const codeIndex = raw => {
    let index = codes.get(raw);
    if (!index) {
      if (codes.size === 255) throw new Error('country table has more than 255 country codes');
      index = codes.size + 1;
      codes.set(raw, index);
    }
    return index;
  };
  // writes a start to the main table, or to the sub table when its lower 64 bits are not all 0
  const put = (out, sub, words, index) => {
    const target = family === 6 && (words[2] || words[3]) ? sub : out;
    const n = target === sub ? 4 : mainWidth;
    for (let k = 0; k < n; k++) target.buffer.writeUInt32BE(words[k], target.offset + k * 4);
    target.buffer[target.offset + n * 4] = index;
    target.offset += n * 4 + 1;
    if (target === sub) subCount++;
    else mainCount++;
  };

  return new stream.Writable({
    write(chunk, encoding, callback) {
      try {
        // a record split between two chunks is joined on its own, so the chunk itself is never copied
        let head = null, skip = 0;
        if (rest) {
          skip = size - rest.length;
          if (chunk.length < skip) {
            rest = Buffer.concat([rest, chunk]);
            return callback();
          }
          head = Buffer.concat([rest, chunk.subarray(0, skip)]);
        }
        const count = Math.floor((chunk.length - skip) / size);
        rest = chunk.length > skip + count * size ? Buffer.from(chunk.subarray(skip + count * size)) : null;
        const total = count + (head ? 1 : 0);
        // each range adds one record, or two after a gap
        if (outScratch.length < total * 2 * MAIN_RECORD[family]) outScratch = Buffer.alloc(total * 2 * MAIN_RECORD[family]);
        if (family === 6 && subScratch.length < total * 2 * SUB_RECORD) subScratch = Buffer.alloc(total * 2 * SUB_RECORD);
        const out = { buffer: outScratch, offset: 0 };
        const subOut = { buffer: subScratch, offset: 0 };
        for (let r = head ? -1 : 0; r < count; r++) {
          const data = r < 0 ? head : chunk;
          const p = r < 0 ? 0 : skip + r * size;
          // start against next, and end against start: below 0, 0 or above 0
          let startToNext = 0, endToStart = 0;
          for (let k = 0; k < width; k++) {
            start[k] = data.readUInt32BE(p + k * 4);
            if (!startToNext && start[k] !== next[k]) startToNext = start[k] < next[k] ? -1 : 1;
          }
          for (let k = 0; k < width && !endToStart; k++) {
            const end = data.readUInt32BE(p + (width + k) * 4);
            if (end !== start[k]) endToStart = end < start[k] ? -1 : 1;
          }
          if (complete || startToNext < 0 || endToStart < 0) {
            throw new Error('country table is not sorted or has overlapping ranges');
          }
          if (startToNext > 0) put(out, subOut, next, 0);
          put(out, subOut, start, codeIndex(data.readUInt16BE(p + width * 8)));
          // next = end + 1, or complete when the range ends at the last address
          let k = width - 1;
          for (let j = 0; j < width; j++) next[j] = data.readUInt32BE(p + (width + j) * 4);
          while (k >= 0 && next[k] === 0xffffffff) next[k--] = 0;
          if (k < 0) complete = true;
          else next[k]++;
          records++;
        }
        if (subOut.offset) {
          // kept until the end, so made by Buffer.alloc, which never takes a slice of Buffer's shared pool as
          // Buffer.from does: a slice keeps its whole pool, 64 KB on Node 24, alive
          const kept = Buffer.alloc(subOut.offset);
          subOut.buffer.copy(kept, 0, 0, subOut.offset);
          sub.push(kept);
        }
        if (out.offset) writeOut(out.buffer, out.offset, callback);
        else callback();
      } catch (err) {
        callback(err);
      }
    },
    final(callback) {
      try {
        if (rest) throw new Error('country table ends inside a record');
        if (!records) throw new Error('country table is empty');
        const tail = { buffer: Buffer.alloc(MAIN_RECORD[family]), offset: 0 };
        if (!complete) {
          // the gap after the last range
          const gapSub = { buffer: Buffer.alloc(SUB_RECORD), offset: 0 };
          put(tail, gapSub, next, 0);
          if (gapSub.offset) sub.push(gapSub.buffer);
        }
        const codeBuffer = Buffer.alloc(codes.size * 2);
        for (const [raw, index] of codes) codeBuffer.writeUInt16BE(raw, (index - 1) * 2);
        const trailer = Buffer.alloc(TRAILER);
        trailer[0] = codes.size;
        trailer.writeUInt32BE(mainCount, 1);
        trailer.writeUInt32BE(subCount, 5);
        trailer[9] = family;
        trailer[10] = VERSION;
        MAGIC.copy(trailer, 11);
        const end = Buffer.concat([tail.buffer.subarray(0, tail.offset)].concat(sub, [codeBuffer, trailer]));
        writeOut(end, end.length, err => err ? callback(err) : close(callback));
      } catch (err) {
        callback(err);
      }
    },
    destroy(err, callback) {
      if (writing) afterWrite = () => callback(err);
      else close(() => callback(err));
    }
  });
}

function parse(buffer, family) {
  const t = buffer.length - TRAILER;
  if (t < 0 || !buffer.subarray(t + 11).equals(MAGIC) || buffer[t + 10] !== VERSION || buffer[t + 9] !== family) {
    throw new Error(`not a compact IPv${family} country table`);
  }
  const codeCount = buffer[t];
  const mainCount = buffer.readUInt32BE(t + 1);
  const subCount = buffer.readUInt32BE(t + 5);
  const mainBytes = mainCount * MAIN_RECORD[family];
  const subBytes = subCount * SUB_RECORD;
  if (!mainCount || mainBytes + subBytes + codeCount * 2 !== t) {
    throw new Error(`compact IPv${family} country table has the wrong size`);
  }
  // decoded the way geoip.js decodes the downloaded layout of each family
  const codes = [''];
  for (let i = 0; i < codeCount; i++) {
    const code = buffer.toString('utf8', mainBytes + subBytes + i * 2, mainBytes + subBytes + i * 2 + 2);
    codes.push(family === 6 ? code.replace(/\u0000.*/, '') : code);
  }
  return {
    main: buffer.subarray(0, mainBytes),
    sub: buffer.subarray(mainBytes, mainBytes + subBytes),
    mainCount, subCount, codes,
  };
}

// index of the last record whose start is at or below the address, -1 when there is none;
// compareAt(i) is below 0, 0 or above 0 as that start is below, at or above the address
function lastAtOrBelow(count, compareAt) {
  let low = 0, high = count - 1, found = -1;
  while (low <= high) {
    const mid = (low + high) >>> 1;
    if (compareAt(mid) <= 0) {
      found = mid;
      low = mid + 1;
    } else {
      high = mid - 1;
    }
  }
  return found;
}

function result(range, country) {
  return { range, country, region: '', eu: '', timezone: '', city: '', ll: [0, 0] };
}

function lookup4(table, ip) {
  const i = lastAtOrBelow(table.mainCount, j => table.main.readUInt32BE(j * 5) - ip);
  if (i < 0 || !table.main[i * 5 + 4]) return null;
  const end = i + 1 < table.mainCount ? table.main.readUInt32BE((i + 1) * 5) - 1 : 0xffffffff;
  return result([table.main.readUInt32BE(i * 5), end], table.codes[table.main[i * 5 + 4]]);
}

// ip and the returned range are four 32-bit words, as geoip.js uses them
function lookup6(table, ip) {
  const { main, sub, mainCount, subCount } = table;
  // the first n words at offset in buffer against the words of an address: below 0, 0 or above 0
  const compare = (buffer, offset, words, n) => {
    for (let k = 0; k < n; k++) {
      const v = buffer.readUInt32BE(offset + k * 4);
      if (v !== words[k]) return v < words[k] ? -1 : 1;
    }
    return 0;
  };
  const mainStart = i => [main.readUInt32BE(i * 9), main.readUInt32BE(i * 9 + 4), 0, 0];
  const subStart = i => [0, 4, 8, 12].map(k => sub.readUInt32BE(i * 17 + k));
  // a main start is at or below ip whenever its upper 64 bits are, as its lower 64 bits are 0
  const m = lastAtOrBelow(mainCount, i => compare(main, i * 9, ip, 2));
  const s = lastAtOrBelow(subCount, i => compare(sub, i * 17, ip, 4));
  // the range that holds ip is the one whose start is the later of the two
  let start, index;
  if (s >= 0 && (m < 0 || compare(sub, s * 17, mainStart(m), 4) > 0)) {
    start = subStart(s);
    index = sub[s * 17 + 16];
  } else if (m >= 0) {
    start = mainStart(m);
    index = main[m * 9 + 8];
  }
  if (!index) return null;
  // it ends just before the earlier of the next start in each table
  let next = m + 1 < mainCount ? mainStart(m + 1) : null;
  if (s + 1 < subCount && (!next || compare(sub, (s + 1) * 17, next, 4) < 0)) next = subStart(s + 1);
  let end = [0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff];
  if (next) {
    end = next;
    for (let k = 3; k >= 0; k--) {
      if (end[k] > 0) {
        end[k]--;
        break;
      }
      end[k] = 0xffffffff;
    }
  }
  return result([start, end], table.codes[index]);
}

module.exports = { createConverter, parse, lookup4, lookup6 };
