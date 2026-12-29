// SPDX-License-Identifier: AGPL-3.0-only
'use strict'

const fsp = require('fs').promises

// An optional local producer publishes cumulative IPv4 + IPv6 counters by
// logical interface, after VLAN demultiplexing. Never mix counter generations.
async function read(name, index, fs = fsp, now = Date.now()) {
  if (!/^[a-zA-Z0-9_.-]{1,15}$/.test(name) || !Number.isSafeInteger(index) || index <= 0)
    return null
  try {
    const path = '/run/fw-wan-counters/' + name + '.json'
    const s = await fs.lstat(path)
    if (!s.isFile() || s.uid !== 0 || (s.mode & 0o022) || s.size > 1024) return null
    const doc = JSON.parse(await fs.readFile(path, 'utf8'))
    if (doc.version !== 1 || doc.name !== name || doc.index !== index ||
        typeof doc.generation !== 'string' || !/^[a-zA-Z0-9_-]{1,64}$/.test(doc.generation) ||
        ![doc.rxBytes, doc.txBytes, doc.timestamp].every(n => Number.isSafeInteger(n) && n >= 0) ||
        doc.timestamp > now + 1000 || now - doc.timestamp > 5000) return null
    return doc
  } catch (_) {
    return null
  }
}

async function getVlanChildren(name, fs = fsp) {
  try {
    const base = '/sys/class/net/' + name
    const uppers = (await fs.readdir(base)).filter(file => file.startsWith('upper_'))
    const children = await Promise.all(uppers.map(async file => {
      const event = await fs.readFile(base + '/' + file + '/uevent', 'utf8')
      return /^DEVTYPE=vlan$/m.test(event) ? file.slice('upper_'.length) : null
    }))
    return children.filter(Boolean).sort()
  } catch (_) {
    return null
  }
}

async function sample(name, isWan = true, fs = fsp, provider = read) {
  const children = isWan ? await getVlanChildren(name, fs) : []
  const timestamp = Number(process.hrtime.bigint()) / 1e9
  const counters = await Promise.all([name, ...(children || [])].map(async intf => {
    const number = async file => {
      const value = await fs.readFile('/sys/class/net/' + intf + '/' + file, 'utf8').catch(() => '')
      const n = Number(value.trim())
      return /^\d+$/.test(value.trim()) && Number.isSafeInteger(n) ? n : null
    }
    const [rx, tx, index] = await Promise.all([
      number('statistics/rx_bytes'), number('statistics/tx_bytes'), isWan ? number('ifindex') : 0
    ])
    return { name: intf, rx, tx, index }
  }))
  const direct = counters.length > 1 ? await provider(name, counters[0].index, fs) : null
  return { counters, timestamp, complete: children !== null, direct }
}

// Return bytes. Physical port rates always retain the parent counters.
function delta(previous, current) {
  const before = previous.counters
  const after = current.counters
  const a = previous.direct
  const b = current.direct
  const stable = previous.complete && current.complete && before.length === after.length &&
    after.every((c, i) => c.name === before[i].name && c.index !== null && c.index === before[i].index)
  const result = { logical: { rx: 0, tx: 0 } }
  const diff = (old, value) => old === null || value === null || value < old ? null : value - old
  for (const key of ['rx', 'tx']) {
    const raw = diff(before[0][key], after[0][key])
    result[key] = raw === null ? 0 : raw
    if (!stable) continue
    if (a || b) {
      if (a && b && a.generation === b.generation && b.timestamp > a.timestamp) {
        const field = key + 'Bytes'
        result.logical[key] = diff(a[field], b[field]) || 0
      }
      continue
    }
    // Without a provider, subtract same-direction deltas. This is an
    // estimate because VLAN and parent counters can count different headers.
    let bytes = raw
    for (let i = 1; bytes !== null && i < after.length; i++) {
      const tagged = diff(before[i][key], after[i][key])
      bytes = tagged === null ? null : bytes - tagged
    }
    result.logical[key] = bytes === null ? 0 : Math.max(0, bytes)
  }
  return result
}

module.exports = { read, getVlanChildren, sample, delta }
