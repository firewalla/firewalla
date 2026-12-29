'use strict'

const assert = require('assert').strict
const LiveStatsPlugin = require('../sensor/LiveStatsPlugin.js')

describe('LiveStatsPlugin WAN throughput', () => {
  const plugin = new LiveStatsPlugin({})
  const nic = (name, rx, tx, index = 1) => ({ name, rx, tx, index })
  const sample = (...counters) => ({ complete: true, counters })
  const rates = (prev, curr, seconds = 2) =>
    plugin.intfRates({ ...prev, timestamp: 0 }, { ...curr, timestamp: seconds })
  const zero = { rx: 0, tx: 0 }
  const first = sample(nic('bond0', 1000, 2000), nic('bond0.50', 300, 500, 2))

  it('discovers only direct VLAN children, including custom names, without procfs', async () => {
    const base = '/sys/class/net/bond0'
    const files = {
      [base + '/upper_office/uevent']: 'INTERFACE=office\nDEVTYPE=vlan\n',
      [base + '/upper_bond0.10/uevent']: 'DEVTYPE=vlan\n',
      [base + '/upper_bond0.20/uevent']: 'DEVTYPE=macvlan\n',
      [base + '/upper_br0/uevent']: 'DEVTYPE=bridge\n'
    }
    const fs = {
      readdir: async dir => {
        assert.equal(dir, base)
        return ['upper_office', 'upper_br0', 'lower_eth0', 'upper_bond0.10', 'upper_bond0.20']
      },
      readFile: async path => {
        assert.ok(files[path])
        return files[path]
      }
    }
    assert.deepEqual(await plugin.getVlanChildren('bond0', fs), ['bond0.10', 'office'])
    fs.readFile = async () => { throw Error('interface disappeared') }
    assert.equal(await plugin.getVlanChildren('bond0', fs), null)
  })

  it('uses elapsed monotonic time after a missed timer tick', () => {
    const next = sample(nic('bond0', 3000, 3600), nic('bond0.50', 700, 1300, 2))
    assert.deepEqual(rates(first, next, 4).logical, { rx: 400, tx: 200 })
    assert.deepEqual(rates(first, next, 0).logical, zero)
  })

  it('keeps simultaneous untagged traffic in each direction and preserves the raw port', () => {
    const next = sample(nic('bond0', 51000, 2627000), nic('bond0.50', 40300, 2600500, 2))
    assert.deepEqual(rates(first, next), {
      rx: 25000, tx: 1312500, logical: { rx: 5000, tx: 12500 }
    })
  })

  it('leaves an interface with no VLAN children alone', () => {
    const result = rates(sample(nic('ppp0', 100, 200)), sample(nic('ppp0', 200, 270)))
    assert.deepEqual(result, { rx: 50, tx: 35, logical: { rx: 50, tx: 35 } })
  })

  it('subtracts multiple VLAN deltas even when their absolute totals exceed the parent', () => {
    const prev = sample(nic('eth1', 0, 0), nic('eth1.3', 9999, 9000), nic('lan', 20, 100))
    const curr = sample(nic('eth1', 400, 500), nic('eth1.3', 10099, 9100), nic('lan', 200, 300))
    assert.deepEqual(rates(prev, curr).logical, { rx: 60, tx: 100 })
  })

  it('clamps sampling skew and handles a reset in just one direction', () => {
    const next = sample(nic('bond0', 1200, 2500), nic('bond0.50', 501, 501, 2))
    assert.deepEqual(rates(first, next).logical, { rx: 0, tx: 249.5 })
    next.counters[1].rx = 0
    assert.deepEqual(rates(first, next).logical, { rx: 0, tx: 249.5 })
    next.counters[0].tx = 1
    assert.deepEqual(rates(first, next).logical, zero)
  })

  it('rebases on addition, removal and same-name recreation without hiding raw traffic', () => {
    const parent = nic('bond0', 2000, 4000)
    const untagged = sample(nic('bond0', 0, 0))
    assert.deepEqual(rates(untagged, first).logical, zero)
    for (const curr of [sample(parent), sample(parent, nic('bond0.50', 400, 600, 9)),
      sample(parent, nic('bond0.60', 400, 600, 2)), { complete: false, counters: [parent] }]) {
      assert.deepEqual(rates(first, curr), { rx: 500, tx: 1000, logical: zero })
    }
  })

  it('never treats a failed read as a zero baseline', () => {
    const gap = sample(nic('bond0', null, 3000), nic('bond0.50', 350, null, 2))
    const next = sample(nic('bond0', 3000, 4000), nic('bond0.50', 400, 700, 2))
    assert.deepEqual(rates(first, gap).logical, zero)
    assert.deepEqual(rates(gap, next).logical, zero)
    assert.deepEqual(rates(first, next).logical, { rx: 950, tx: 900 })
  })

  it('can return raw and logical rates from one cache in either order', async () => {
    plugin.streamingCache = { eth1: { rx: 900, tx: 1000, logical: { rx: 20, tx: 30 } } }
    for (const logical of [false, true, true, false]) {
      const expected = logical ? { rx: 20, tx: 30 } : { rx: 900, tx: 1000 }
      assert.deepEqual(await plugin.getIntfThroughput('eth1', logical), { name: 'eth1', ...expected })
    }
  })
})
