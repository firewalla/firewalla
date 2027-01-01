/*    Copyright 2026 Firewalla Inc.
 *
 *    This program is free software: you can redistribute it and/or  modify
 *    it under the terms of the GNU Affero General Public License, version 3,
 *    as published by the Free Software Foundation.
 *
 *    This program is distributed in the hope that it will be useful,
 *    but WITHOUT ANY WARRANTY; without even the implied warranty of
 *    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *    GNU Affero General Public License for more details.
 *
 *    You should have received a copy of the GNU Affero General Public License
 *    along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */
'use strict'

const chai = require('chai');
const expect = chai.expect;
const fs = require('fs');
const os = require('os');

const { SqliteFlowStore } = require('../net2/FlowStore.js');

const PART = 900
const MAC_A = '00:00:5E:00:53:0A'
const MAC_B = '00:00:5E:00:53:0B'
const MAC_C = '00:00:5E:00:53:0C'

describe('SqliteFlowStore', function () {
  // two hours back, so the parts of this hour and the next one can all be closed
  const hour = Math.floor(Date.now() / 1000 / 3600) - 2
  const firstPart = hour * 4
  let root, dir, openDir, store

  // The store on its own directories. Its work is called by the test and not by a timer, and
  // the test says which part takes rows, the clock does not move it
  const start = async () => {
    const s = new SqliteFlowStore(dir, openDir)
    s.setWritable = () => {}
    s.writableFrom = firstPart
    expect(await s.openForWrite()).to.be.true
    clearInterval(s.timer)
    return s
  }
  // ts counts from the start of the hour
  const entry = (mac, ts, record, kind = 'flow:conn:in') => {
    const json = JSON.stringify(Object.assign({ ts: hour * 3600 + ts }, record))
    return { kind, mac, ts: hour * 3600 + ts, json, systemJson: json }
  }
  const read = async (s, key, options = {}) => (await s.range(key, options)).map(JSON.parse)
  // closes every part that is open
  const closeAll = async s => {
    s.writableFrom = Math.floor(Date.now() / 1000 / PART) + 2
    await s.rotate()
  }

  before(function () {
    if (!new SqliteFlowStore().loadModule()) this.skip()
  })

  beforeEach(async () => {
    root = await fs.promises.mkdtemp(os.tmpdir() + '/flowstore-')
    dir = root + '/disk'
    openDir = root + '/memory'
    await fs.promises.mkdir(dir)
    store = await start()
  })

  afterEach(async () => {
    for (const name in store.handles) store.release(name)
    await fs.promises.rmdir(root, { recursive: true })
  })

  it('should keep a new row in an indexed open file and in the log', async () => {
    store.writeBatch([entry(MAC_A, 10, { dh: '203.0.113.1' })])
    await store.flush()

    expect(await fs.promises.readdir(openDir)).to.include(`open-${firstPart}.db`)
    const log = await fs.promises.readFile(`${dir}/open-${firstPart}.log`, 'utf8')
    expect(log.split('\n').filter(Boolean)).to.have.lengthOf(1)
    const indexes = store.openFile(firstPart).db.prepare("SELECT name FROM sqlite_master WHERE type = 'index'").all()
    expect(indexes.map(index => index.name)).to.have.members(['flow_dev', 'flow_ts'])

    expect(await read(store, `flow:conn:in:${MAC_A}`)).to.deep.equal([{ ts: hour * 3600 + 10, dh: '203.0.113.1' }])
    // a system record is the device record plus its mac
    expect(await read(store, 'flow:conn:system')).to.deep.equal([{ ts: hour * 3600 + 10, dh: '203.0.113.1', mac: MAC_A }])
  })

  it('should let a written row be read before its log line is written', async () => {
    store.writeBatch([entry(MAC_A, 10, { n: 0 })])

    expect((await read(store, `flow:conn:in:${MAC_A}`)).map(record => record.n)).to.deep.equal([0])
    expect(await fs.promises.readdir(dir)).to.be.empty
  })

  it('should merge the rows of a closed part and remove its open file and log', async () => {
    store.merges.conn = {
      interval: PART,
      descriptor: record => record.dh,
      merge: (target, record) => { target.ct += record.ct },
    }
    store.writeBatch([
      entry(MAC_A, 10, { dh: '203.0.113.1', ct: 1 }),
      entry(MAC_A, 20, { dh: '203.0.113.1', ct: 2 }),
      entry(MAC_A, 30, { dh: '203.0.113.2', ct: 1 }),
    ])
    await store.flush()
    store.writableFrom = firstPart + 1
    await store.rotate()

    expect(await fs.promises.readdir(dir)).to.deep.equal([`part-${firstPart}.db`])
    expect((await fs.promises.readdir(openDir)).filter(name => name.startsWith(`open-${firstPart}.`))).to.be.empty
    const records = await read(store, `flow:conn:in:${MAC_A}`)
    expect(records.map(record => [record.dh, record.ct])).to.have.deep.members([['203.0.113.1', 3], ['203.0.113.2', 1]])
  })

  it('should read across closed parts and the open file, newest first', async () => {
    store.writeBatch([entry(MAC_A, 5, { n: 0 }), entry(MAC_A, 3605, { n: 1 })])
    await store.flush()
    store.writableFrom = firstPart + 5
    await store.rotate()
    store.writeBatch([entry(MAC_A, 3600 + PART + 5, { n: 2 })])
    await store.flush()

    expect((await fs.promises.readdir(dir)).filter(name => name.endsWith('.db')).sort())
      .to.deep.equal([`part-${firstPart}.db`, `part-${firstPart + 4}.db`])
    expect((await read(store, `flow:conn:in:${MAC_A}`)).map(record => record.n)).to.deep.equal([2, 1, 0])
    expect((await read(store, `flow:conn:in:${MAC_A}`, { count: 2 })).map(record => record.n)).to.deep.equal([2, 1])
    expect((await read(store, `flow:conn:in:${MAC_A}`, { max: hour * 3600 + 3605, maxEx: true })).map(record => record.n)).to.deep.equal([0])
  })

  it('should keep the time order of a count when a row came after its part was closed', async () => {
    store.writeBatch([entry(MAC_A, PART - 10, { n: 0 })])
    store.writableFrom = firstPart + 1
    await store.rotate()
    // older than the row before it, and stored in the next part
    store.writeBatch([entry(MAC_A, PART - 20, { n: 1 })])
    expect((await fs.promises.readdir(openDir)).filter(name => name.endsWith('.db'))).to.deep.equal([`open-${firstPart + 1}.db`])

    expect((await read(store, `flow:conn:in:${MAC_A}`, { count: 1 })).map(record => record.n)).to.deep.equal([0])
    expect((await read(store, `flow:conn:in:${MAC_A}`, { count: 1, asc: true })).map(record => record.n)).to.deep.equal([1])
  })

  it('should read a closed file with a small page cache', async () => {
    store.writeBatch([entry(MAC_A, 10, { n: 0 })])
    store.writableFrom = firstPart + 1
    await store.rotate()
    const [file] = await store.listFiles()

    expect(store.use(file).db.prepare('PRAGMA cache_size').get().cache_size).to.equal(-256)
  })

  it('should read several devices at once, each record with its mac', async () => {
    store.writeBatch([
      entry(MAC_A, 10, { n: 0 }),
      entry(MAC_B, 20, { n: 1 }),
      entry(MAC_C, 30, { n: 2 }),
      entry(MAC_A, PART + 10, { n: 3 }),
      entry(MAC_B, 40, { n: 4 }, 'flow:conn:out'),
    ])
    await store.flush()
    const keys = [`flow:conn:in:${MAC_A}`, `flow:conn:in:${MAC_B}`]

    // the first part is closed and the second one is open
    store.writableFrom = firstPart + 1
    await store.rotate()
    expect(await read(store, keys)).to.deep.equal([
      { ts: hour * 3600 + PART + 10, n: 3, mac: MAC_A },
      { ts: hour * 3600 + 20, n: 1, mac: MAC_B },
      { ts: hour * 3600 + 10, n: 0, mac: MAC_A },
    ])
    expect((await read(store, keys, { count: 2 })).map(record => record.n)).to.deep.equal([3, 1])
  })

  it('should not cut a read of several devices between records of the same time', async () => {
    store.writeBatch([entry(MAC_A, 10, { n: 0 }), entry(MAC_B, 10, { n: 1 }), entry(MAC_A, 20, { n: 2 }), entry(MAC_B, 5, { n: 3 })])
    const keys = [`flow:conn:in:${MAC_A}`, `flow:conn:in:${MAC_B}`]

    // the caller reads on from the time of the last record it got
    expect((await read(store, keys, { count: 2 })).map(record => record.n)).to.have.members([2, 0, 1])
    expect((await read(store, keys, { count: 2, max: hour * 3600 + 10, maxEx: true })).map(record => record.n)).to.deep.equal([3])
  })

  describe('after a reboot', () => {
    // the open files are in memory and are gone, the logs are on the disk
    const reboot = async () => {
      for (const name in store.handles) store.release(name)
      for (const name of await fs.promises.readdir(openDir)) await fs.promises.unlink(`${openDir}/${name}`)
      store = await start()
    }

    it('should build the open file again from its log', async () => {
      store.writeBatch([entry(MAC_A, 10, { n: 0 }), entry(MAC_B, 20, { n: 1 })])
      await store.flush()
      await reboot()

      expect((await read(store, 'flow:conn:system')).map(record => [record.n, record.mac])).to.deep.equal([[1, MAC_B], [0, MAC_A]])
    })

    it('should drop a log line that was cut short', async () => {
      store.writeBatch([entry(MAC_A, 10, { n: 0 }), entry(MAC_A, 20, { n: 1 })])
      await store.flush()
      const path = `${dir}/open-${firstPart}.log`
      const log = await fs.promises.readFile(path, 'utf8')
      await fs.promises.writeFile(path, log.slice(0, -10))
      await reboot()

      expect((await read(store, `flow:conn:in:${MAC_A}`)).map(record => record.n)).to.deep.equal([0])
    })

    it('should not bring back the rows of a removed device', async () => {
      store.writeBatch([entry(MAC_A, 10, { n: 0 }), entry(MAC_B, 20, { n: 1 })])
      await store.flush()
      await store.deleteDevices([MAC_A])
      store.writeBatch([entry(MAC_A, 30, { n: 2 })])
      await store.flush()
      expect((await read(store, 'flow:conn:system')).map(record => record.n)).to.deep.equal([2, 1])
      await reboot()

      // the device was seen again after its removal, those rows stay
      expect((await read(store, 'flow:conn:system')).map(record => record.n)).to.deep.equal([2, 1])
    })

    it('should not bring back a removed row whose log line was still waiting', async () => {
      store.writeBatch([entry(MAC_A, 10, { n: 0 }), entry(MAC_B, 20, { n: 1 })])
      await store.deleteDevices([MAC_A])
      await store.flush()
      await reboot()

      expect((await read(store, 'flow:conn:system')).map(record => record.n)).to.deep.equal([1])
    })

    it('should remove an open file and a log whose part is already closed', async () => {
      store.writeBatch([entry(MAC_A, 10, { n: 0 })])
      await store.flush()
      // a run that stopped after it had written the closed part
      const log = await fs.promises.readFile(`${dir}/open-${firstPart}.log`)
      store.writableFrom = firstPart + 1
      await store.rotate()
      await fs.promises.writeFile(`${dir}/open-${firstPart}.log`, log)
      await reboot()

      expect((await fs.promises.readdir(dir)).filter(name => name.includes(String(firstPart)))).to.deep.equal([`part-${firstPart}.db`])
      expect((await read(store, `flow:conn:in:${MAC_A}`)).map(record => record.n)).to.deep.equal([0])
    })
  })

  it('should remove a device from open and closed files', async () => {
    store.writeBatch([entry(MAC_A, 10, { n: 0 }), entry(MAC_B, 20, { n: 1 }), entry(MAC_A, PART + 10, { n: 2 })])
    await store.flush()
    store.writableFrom = firstPart + 1
    await store.rotate()

    await store.deleteDevices([MAC_A])

    expect(await read(store, `flow:conn:in:${MAC_A}`)).to.be.empty
    expect((await read(store, 'flow:conn:system')).map(record => record.n)).to.deep.equal([1])
  })

  it('should let a reader move on when a file is replaced under its name', async () => {
    const reader = new SqliteFlowStore(dir, openDir)
    try {
      store.writeBatch([entry(MAC_A, 10, { n: 0 })])
      await store.flush()
      expect((await read(reader, `flow:conn:in:${MAC_A}`)).map(record => record.n)).to.deep.equal([0])

      await store.removeFiles()
      store.writeBatch([entry(MAC_A, 20, { n: 1 })])
      await store.flush()
      // the reader looks at the directory again once its list is too old
      reader.filesTs = 0

      expect((await read(reader, `flow:conn:in:${MAC_A}`)).map(record => record.n)).to.deep.equal([1])
    } finally {
      for (const name in reader.handles) reader.release(name)
    }
  })

  it('should let a reader find the rows of a file that was closed after it listed the files', async () => {
    const reader = new SqliteFlowStore(dir, openDir)
    try {
      store.writeBatch([entry(MAC_A, 10, { n: 0 })])
      await store.flush()
      // the reader knows the open file and has not opened it
      expect((await reader.listFiles()).map(file => file.name)).to.deep.equal([`open-${firstPart}.db`])

      store.writableFrom = firstPart + 1
      await store.rotate()

      expect((await read(reader, `flow:conn:in:${MAC_A}`)).map(record => record.n)).to.deep.equal([0])
      expect(await reader.count(`flow:conn:in:${MAC_A}`, '-inf', '+inf')).to.equal(1)
    } finally {
      for (const name in reader.handles) reader.release(name)
    }
  })

  it('should remove files that are older than records are kept', async () => {
    store.writeBatch([entry(MAC_A, 10, { n: 0 }), entry(MAC_A, 3610, { n: 1 })])
    await store.flush()
    await closeAll(store)
    expect((await fs.promises.readdir(dir)).sort()).to.deep.equal([`part-${firstPart}.db`, `part-${firstPart + 4}.db`])

    // records are kept from the start of the second hour on
    store.clean(() => ({ expire: (hour + 1) * 3600 + 1 }))
    await store.removeOldFiles()

    expect(await fs.promises.readdir(dir)).to.deep.equal([`part-${firstPart + 4}.db`])
  })
})
