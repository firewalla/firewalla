'use strict'

const assert = require('assert').strict
const proxyquire = require('proxyquire')
const wanCounter = require('../util/wanCounter.js')

describe('BroDetect WAN usage', () => {
  const nic = (name, rx, tx, index) => ({ name, rx, tx, index })
  const shared = (n, generation = 'a') => ({
    timestamp: n, complete: true,
    counters: [nic('bond0', n * 501000, n * 2627000, 1), nic('bond0.50', n * 500000, n * 2600000, 2)],
    direct: generation ? { generation, rxBytes: n * 410, txBytes: n * 320, timestamp: n } : null
  })
  const hits = []
  let interfaces, samples
  const bro = proxyquire('../net2/BroDetect.js', {
    '../net2/Firewalla.js': { '@noCallThru': true, isMain: () => false, isTest: () => false },
    './SysManager.js': { '@noCallThru': true, getWanInterfaces: () => interfaces },
    '../net2/Mode.js': { '@noCallThru': true, isRouterModeOn: async () => true },
    '../util/TimeSeries.js': {
      '@noCallThru': true,
      getTimeSeries: () => ({ recordHit: (key, ts, bytes) => hits.push([key, ts, bytes]), exec() {} })
    },
    '../util/wanCounter.js': {
      '@noCallThru': true, delta: wanCounter.delta,
      sample: async name => samples[name]
    }
  })

  async function interval(before, after, newId = 'wan') {
    const port = { name: 'bond0', uuid: 'wan', ip_address: '192.0.2.2', gateway: '192.0.2.1' }
    interfaces = [port]
    samples = { bond0: before }
    bro.wanNicStatsCache = await bro.getWanNicStats()
    port.uuid = newId
    samples = { bond0: after }
    const ts = Math.floor(Date.now() / 1000) - 10
    bro.timeSeriesCache = { ts, global: { upload: 1, download: 1 } }
    hits.length = 0
    await bro.writeTrafficCache()
    assert.ok(hits.every(hit => hit[1] === ts))
    return hits.map(([key, , bytes]) => [key, bytes])
  }

  it('records only direct bytes in both the WAN and global usage totals', async () => {
    assert.deepEqual(await interval(shared(1), shared(2)), [
      ['download:wan:wan', 410], ['upload:wan:wan', 320], ['download', 410], ['upload', 320]
    ])
  })

  it('does not attribute any tagged traffic to a quiet standby WAN', async () => {
    const current = shared(2)
    current.direct = { ...shared(1).direct, timestamp: 2 }
    assert.deepEqual(await interval(shared(1), current), [])
  })

  it('rebases when the WAN changes identity or its counter source changes', async () => {
    assert.deepEqual(await interval(shared(1), shared(2), 'replacement'), [])
    assert.deepEqual(await interval(shared(1), shared(2, 'b')), [])
    assert.deepEqual(await interval(shared(1), shared(2, null)), [])
    assert.deepEqual(await interval(shared(1, null), shared(2)), [])
  })

  it('retains VLAN subtraction on systems without direct counters', async () => {
    assert.deepEqual(await interval(shared(1, null), shared(2, null)), [
      ['download:wan:wan', 1000], ['upload:wan:wan', 27000], ['download', 1000], ['upload', 27000]
    ])
  })
})
