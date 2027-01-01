/*    Copyright 2016-2026 Firewalla Inc.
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
'use strict';

const log = require('./logger.js')(__filename);

const rclient = require('../util/redis_manager.js').getRedisClient()
const f = require('./Firewalla.js');
const fc = require('./config.js');
const fs = require('fs');
const readline = require('readline');
const { execFile } = require('child-process-promise');
const sem = require('../sensor/SensorEventManager.js').getInstance();

// Flow and audit logs are kept in one of two stores with the same interface. A log is addressed
// by the redis key it has always had, <kind prefix>:<mac> or the kind's system key, so callers
// do not care which store answers.

// the index of a kind is stored in the database, only append to this list
// merge names the rule set by setMerge() that combines the records of this kind
const KINDS = [
  { prefix: 'flow:conn:in', system: 'flow:conn:system', merge: 'conn' },
  { prefix: 'flow:conn:out', system: 'flow:conn:system', merge: 'conn' },
  { prefix: 'flow:local', system: 'flow:local:system', merge: 'local' },
  { prefix: 'flow:dns', system: 'flow:dns:system', merge: 'dns' },
  { prefix: 'audit:local:drop', system: 'audit:local:drop:system', merge: 'audit' },
  { prefix: 'audit:drop', system: 'audit:drop:system', merge: 'audit' },
  { prefix: 'audit:accept', system: 'audit:accept:system', merge: 'audit' },
  { prefix: 'audit:dns', system: 'audit:dns:system', merge: 'audit' },
]
const KIND_INDEX = {}
KINDS.forEach((kind, i) => KIND_INDEX[kind.prefix] = i)
// All kinds share the files, which go as a whole, so all are kept as long as this
// OldDataCleanSensor type. The longer time some platforms give auditAccept in redis is not
// applied, and no kind is limited by count.
const RETENTION = 'conn'

const STATE_KEY = 'sys:flowstore'
const REMOVE_EVENT = 'FlowStore:RemoveDevices'
const DB_DIR = '/data/flowstore'

// in memory, empty after a reboot
const OPEN_DIR = '/dev/shm/flowstore'

// Record time is cut into parts of a quarter hour. open-<part>.db in OPEN_DIR takes the rows of
// a part as they come. It is in memory, so it has its indexes at no disk write, and every row
// is also appended to open-<part>.log in DB_DIR, from which the file is built again after a
// reboot. A row is in the open file as soon as it is written, because FireMon reads the last
// minute by time; its log line follows within FLUSH_INTERVAL. When the part is over its rows are merged into part-<part>.db, which is
// written once with its indexes and only read after that. Old data goes away by removing whole files.
const HOUR = 3600
const PART = 900
// a part that has ended still takes rows for this long, then it is closed
const CLOSE_DELAY = 300
const ROTATE_INTERVAL = 60 * 1000
// records are merged per time slot, a slot is complete once rows this much newer were read
const SLOT_MARGIN = 60
const FILE_NAME = /^(open|part)-(\d+)\.db$/
const LOG_NAME = /^open-(\d+)\.log$/
// A log line is kind, mac, ts, sys and the record, tab separated. A line that starts with
// this and a mac removes the rows of that device that came before it.
const REMOVED = '-'
// how long a reader trusts its list of files
const LIST_TTL = 5000
// Page cache of a connection that only reads. A reader keeps every file it read open, and the
// pages it reads again are the upper pages of the indexes; the rest stays in the kernel's page cache.
const READ_CACHE_KB = 256
const TABLE = `CREATE TABLE IF NOT EXISTS flow (
  kind INTEGER NOT NULL,
  mac TEXT NOT NULL,
  ts REAL NOT NULL,
  sys INTEGER NOT NULL,
  data TEXT NOT NULL
);`
const INDEXES = 'CREATE INDEX IF NOT EXISTS flow_dev ON flow (kind, mac, ts); CREATE INDEX IF NOT EXISTS flow_ts ON flow (kind, ts);'
const INSERT = 'INSERT INTO flow (kind, mac, ts, sys, data) VALUES (?, ?, ?, ?, ?)'

const FLUSH_INTERVAL = 3000
// rows handled in one step, FireMain does nothing else while it runs
const FLUSH_CHUNK = 2000
const BUFFER_MAX = 50000
const MAX_DB_BYTES = 1024 * 1024 * 1024
const MIN_DISK_FREE_BYTES = 100 * 1024 * 1024
const ERROR_LOG_INTERVAL = 60 * 1000

const tick = () => new Promise(resolve => setImmediate(resolve))
// a file that starts at or after this holds no row of ts or older, see filesBetween()
const lateBound = ts => (Math.floor(ts / HOUR) + 2) * HOUR

// null for a key no kind owns, mac is null for a system key
function parseKey(key) {
  const kinds = []
  KINDS.forEach((kind, i) => { if (kind.system === key) kinds.push(i) })
  if (kinds.length) return { kinds, mac: null }
  for (let i = 0; i < KINDS.length; i++) {
    if (key.startsWith(KINDS[i].prefix + ':'))
      return { kinds: [i], mac: key.substring(KINDS[i].prefix.length + 1) }
  }
  return null
}

// macs is the JSON list the statement takes
function joinKeys(keys) {
  const targets = keys.map(parseKey)
  if (targets.includes(null)) return null
  return { kinds: targets[0].kinds, mac: null, macs: JSON.stringify(targets.map(target => target.mac)) }
}

function toBound(value) {
  if (value === undefined || value === null || value === '+inf' || value === '-inf') return null
  return Number(value)
}

class RedisFlowStore {
  // entries: [{ kind, mac, ts, json, systemJson }]
  async writeBatch(entries) {
    const multi = rclient.multi()
    for (const e of entries) {
      const key = `${e.kind}:${e.mac}`
      multi.zadd(key, e.ts, e.json)
      if (e.systemJson)
        multi.zadd(e.kind.startsWith('flow:conn:') ? 'flow:conn:system' : `${e.kind}:system`, e.ts, e.systemJson)
    }
    await multi.execAsync()
  }

  // options: { min, max, minEx, maxEx, asc, count }
  async range(key, options) {
    const min = (options.minEx ? '(' : '') + options.min
    const max = (options.maxEx ? '(' : '') + options.max
    const args = options.asc ? [key, min, max] : [key, max, min]
    if (options.count) args.push('LIMIT', 0, options.count)
    const results = await (options.asc ? rclient.zrangebyscoreAsync(args) : rclient.zrevrangebyscoreAsync(args))
    return results || []
  }

  async count(key, min, max) {
    return rclient.zcountAsync(key, min, max)
  }

  async oldestTs(key) {
    const result = await rclient.zrangebyscoreAsync(key, 0, '+inf', 'LIMIT', 0, 1, 'WITHSCORES')
    return result && Number(result[1]) || null
  }

  async countByKey(prefix) {
    const keys = await rclient.keysAsync(prefix + '*')
    return Promise.all(keys.map(async name => ({ name, count: await rclient.zcountAsync(name, '-inf', '+inf') })))
  }
}

class SqliteFlowStore {
  constructor(dir = DB_DIR, openDir = OPEN_DIR) {
    this.dir = dir
    this.openDir = openDir
    this.sqlite = null
    // file name -> { db, statements }
    this.handles = {}
    this.files = null
    this.filesTs = 0
    // part -> rows that are in the open file and not in its log yet
    this.buffer = {}
    this.buffered = 0
    this.removals = []
    this.merges = {}
    // files whose rows are all older than this are removed
    this.expire = 0
    // the oldest part that still takes rows, a part is closed only once
    this.writableFrom = 0
    this.lastRotate = 0
    this.dropped = 0
    this.lastErrorLog = 0
  }

  logError(...args) {
    const now = Date.now()
    if (now - this.lastErrorLog < ERROR_LOG_INTERVAL) return
    this.lastErrorLog = now
    log.error(...args)
  }

  loadModule() {
    if (this.sqlite === null) try {
      // built into Node 22.5 and later, absent on the Node 12 build
      this.sqlite = require('node:sqlite')
    } catch (err) {
      this.sqlite = false
    }
    return this.sqlite
  }

  // FireMain is the only writer. Returns false when this run has to stay on redis
  async openForWrite() {
    if (!this.loadModule()) return false
    try {
      await fs.promises.access(this.dir, fs.constants.W_OK).catch(async () => {
        await execFile('sudo', ['mkdir', '-p', this.dir])
        await execFile('sudo', ['chown', 'pi:pi', this.dir])
      })
      await fs.promises.mkdir(this.openDir, { recursive: true })
      // what a run left behind when it stopped while closing a part
      const scan = await this.scan()
      for (const name of scan.disk)
        if (name.endsWith('.tmp')) await fs.promises.unlink(`${this.dir}/${name}`)
      for (const file of scan.files)
        if (file.covered) await this.removeFile(file)
      await this.recover()
      const closed = (await this.listFiles()).filter(file => !file.open)
      if (closed.length) this.writableFrom = closed[closed.length - 1].to / PART
      this.setWritable()
      try {
        this.openFile(this.writableFrom)
      } catch (err) {
        log.error('Failed to open flow database, creating it again', err)
        await this.removeFiles()
        this.openFile(this.writableFrom)
      }
      // the parts of an earlier run are closed after the merge rules have been set
      this.lastRotate = Date.now()
      this.timer = setInterval(() => {
        this.work().catch(err => this.logError('Failed to write flows', err))
      }, FLUSH_INTERVAL)
      return true
    } catch (err) {
      log.error('Flow database unavailable', err)
      return false
    }
  }

  // After a reboot the open files are gone, their rows are read back from the logs
  async recover() {
    const { disk, memory } = await this.scan()
    for (const name of disk) {
      const match = name.match(LOG_NAME)
      if (!match || memory.includes(`open-${match[1]}.db`)) continue
      const part = Number(match[1])
      const path = `${this.dir}/${name}`
      if (disk.includes(`part-${part}.db`)) {
        await fs.promises.unlink(path)
        continue
      }
      let rows = [], recovered = 0
      const insert = () => {
        if (this.insertRows(part, rows, 0, rows.length)) recovered += rows.length
        rows = []
      }
      for await (const line of readline.createInterface({ input: fs.createReadStream(path), crlfDelay: Infinity })) {
        const fields = line.split('\t')
        if (fields[0] == REMOVED) {
          insert()
          this.deleteMacs(this.openFile(part).db, [fields[1]])
        } else if (line.endsWith('}')) {
          // a line that a power loss cut short does not end its record
          rows.push([Number(fields[0]), fields[1], Number(fields[2]), Number(fields[3]), fields.slice(4).join('\t')])
          if (rows.length >= FLUSH_CHUNK) {
            insert()
            await tick()
          }
        }
      }
      insert()
      log.info('Flow rows read back from the log of part', part, recovered)
    }
  }

  async appendLog(part, text) {
    await fs.promises.appendFile(`${this.dir}/open-${part}.log`, text)
      .catch(err => this.logError('Failed to write flow log', err))
  }

  setWritable() {
    const now = Date.now() / 1000
    const current = Math.floor(now / PART)
    this.writableFrom = Math.max(this.writableFrom, now - current * PART < CLOSE_DELAY ? current - 1 : current)
  }

  // the file FireMain writes the rows of a part to
  openFile(part) {
    const name = `open-${part}.db`
    if (!this.handles[name]) {
      const db = new this.sqlite.DatabaseSync(`${this.openDir}/${name}`)
      db.exec(`
        PRAGMA journal_mode = WAL;
        PRAGMA synchronous = OFF;
        PRAGMA busy_timeout = 2000;
        PRAGMA journal_size_limit = 4194304;
        ${TABLE}
        ${INDEXES}
      `)
      this.handles[name] = { db, statements: {}, ino: fs.statSync(`${this.openDir}/${name}`).ino }
      this.files = null
    }
    return this.handles[name]
  }

  release(name) {
    const handle = this.handles[name]
    if (!handle) return
    try { handle.db.close() } catch (err) { /* already unusable */ }
    delete this.handles[name]
  }

  // Every file with the record time it holds, from <= ts < to. covered: an open file whose
  // closed part holds the same rows.
  async scan() {
    const disk = await fs.promises.readdir(this.dir).catch(() => [])
    const memory = await fs.promises.readdir(this.openDir).catch(() => [])
    const files = []
    for (const [dir, names] of [[this.dir, disk], [this.openDir, memory]]) {
      for (const name of names) {
        const match = name.match(FILE_NAME)
        if (!match || (match[1] == 'open') != (dir == this.openDir)) continue
        const from = Number(match[2]) * PART
        files.push({
          name, path: `${dir}/${name}`, from, to: from + PART, open: match[1] == 'open',
          covered: match[1] == 'open' && disk.includes(`part-${match[2]}.db`),
        })
      }
    }
    return { disk, memory, files }
  }

  // oldest first, without the covered files
  async listFiles() {
    const now = Date.now()
    if (this.files && now - this.filesTs < LIST_TTL) return this.files
    const { disk, memory, files } = await this.scan()
    for (const name in this.handles)
      if (!disk.includes(name) && !memory.includes(name)) this.release(name)
    // a handle stays on the file it was opened on, also when the name is on a new file now
    for (const file of files) {
      const handle = this.handles[file.name]
      if (handle && handle.ino != (await fs.promises.stat(file.path).catch(() => ({}))).ino) this.release(file.name)
    }
    this.files = files.filter(file => !file.covered).sort((a, b) => a.from - b.from)
    this.filesTs = now
    return this.files
  }

  // A row is stored in the part of its ts. One that comes after its part was closed is stored
  // in the oldest open part with its own ts, so the hour after max is read as well, and such a
  // row can come out of order where two files meet.
  async filesBetween(min, max) {
    if (!this.loadModule()) return []
    const between = async () => (await this.listFiles()).filter(file =>
      (min === null || file.to > min) && (max === null || file.from < lateBound(max)))
    let files = await between()
    // The list can be LIST_TTL old. A file on it that is gone was closed since, and
    // a new list has the file its rows went into.
    if (files.some(file => !this.use(file))) files = await between()
    return files
  }

  // null when the file went away after the list was read
  use(file) {
    try {
      if (file.open && f.isMain()) return this.openFile(file.from / PART)
      if (!this.handles[file.name]) {
        const db = new this.sqlite.DatabaseSync(file.path, { readOnly: true })
        db.exec(`PRAGMA busy_timeout = 2000; PRAGMA cache_size = -${READ_CACHE_KB}`)
        this.handles[file.name] = { db, statements: {}, ino: fs.statSync(file.path).ino }
      }
      return this.handles[file.name]
    } catch (err) {
      this.files = null
      return null
    }
  }

  statement(handle, sql) {
    return handle.statements[sql] || (handle.statements[sql] = handle.db.prepare(sql))
  }

  // This runs on the flow path. The rows go into the open file, which is in memory, in one
  // transaction, and their log lines wait for flush().
  writeBatch(entries) {
    const current = Math.floor(Date.now() / 1000 / PART)
    const byPart = {}
    for (const e of entries) {
      // A row whose part is closed goes into the oldest part that takes rows and keeps its
      // time, so that file then holds a row older than its name says. Writers stamp a record
      // when they process it, so this takes a FireMain that is minutes behind.
      const part = Math.max(Math.min(Math.floor(e.ts / PART), current), this.writableFrom)
      if (!byPart[part]) byPart[part] = []
      byPart[part].push([KIND_INDEX[e.kind], e.mac, e.ts, e.systemJson ? 1 : 0, e.json])
    }
    for (const part in byPart) {
      if (!this.insertRows(Number(part), byPart[part], 0, byPart[part].length)) continue
      if (!this.buffer[part]) this.buffer[part] = []
      this.buffer[part].push(...byPart[part])
      this.buffered += byPart[part].length
    }
    if (this.buffered > BUFFER_MAX) {
      // the log is not keeping up, these rows stay readable but a reboot loses them
      this.logError('Flow log buffer full, rows left out of the log', this.buffered)
      this.buffer = {}
      this.buffered = 0
    }
  }

  // everything that changes a file runs here, one step after the other
  async work() {
    if (this.working) return
    this.working = true
    try {
      if (Date.now() - this.lastRotate >= ROTATE_INTERVAL) await this.rotate()
      await this.flush()
      if (this.removals.length) await this.deleteDevices(this.removals.splice(0))
      if (this.cleanDue) await this.removeOldFiles()
    } finally {
      this.working = false
    }
  }

  async flush() {
    const byPart = this.buffer
    this.buffer = {}
    this.buffered = 0
    for (const part in byPart) {
      // a part that is closed has these rows in its file on the disk and no log any more
      if (Number(part) < this.writableFrom) continue
      await this.appendLog(part, byPart[part].map(row => row.join('\t')).join('\n') + '\n')
    }
  }

  insertRows(part, rows, from, to) {
    let db
    try {
      const handle = this.openFile(part)
      db = handle.db
      const insert = this.statement(handle, INSERT)
      db.exec('BEGIN IMMEDIATE')
      for (let i = from; i < to; i++) insert.run(...rows[i])
      db.exec('COMMIT')
      return true
    } catch (err) {
      if (db) try { db.exec('ROLLBACK') } catch (e) { /* no transaction was open */ }
      this.dropped += to - from
      this.logError('Failed to write flows, total rows dropped', this.dropped, err)
      return false
    }
  }

  async rotate() {
    this.lastRotate = Date.now()
    this.setWritable()
    this.files = null
    for (const file of await this.listFiles())
      if (file.open && file.from / PART < this.writableFrom) await this.close(file.from / PART)
  }

  // the file gets its name only when it is complete and on the disk
  async publish(path) {
    const fd = await fs.promises.open(path + '.tmp', 'r')
    await fd.sync()
    await fd.close()
    await fs.promises.rename(path + '.tmp', path)
    this.files = null
  }

  // Writes part-<part>.db from open-<part>.db. Records of one key that share a descriptor and
  // a time slot become one record, the way the redis keys are merged, the rest is copied.
  async close(part) {
    const name = `open-${part}.db`
    const path = `${this.dir}/part-${part}.db`
    const src = this.openFile(part)
    await fs.promises.unlink(path + '.tmp').catch(() => {})
    const dst = new this.sqlite.DatabaseSync(path + '.tmp')
    let read = 0, written = 0
    const start = Date.now()
    try {
      // the file is not in use until it has its final name, so it needs no journal
      dst.exec(`PRAGMA journal_mode = OFF; PRAGMA synchronous = OFF; ${TABLE}`)
      const insert = dst.prepare(INSERT)
      const select = this.statement(src, 'SELECT rowid, kind, mac, ts, sys, data FROM flow WHERE rowid > ? ORDER BY rowid LIMIT ?')
      // "kind|sys|slot|mac" -> { kind, mac, sys, end, records: { descriptor: { ts, record } } }
      const slots = new Map()
      let last = 0, newest = 0
      for (;;) {
        const rows = select.all(last, FLUSH_CHUNK)
        const out = []
        for (const row of rows) {
          last = row.rowid
          if (row.ts > newest) newest = row.ts
          const merge = this.merges[KINDS[row.kind].merge]
          if (!merge) {
            out.push([row.kind, row.mac, row.ts, row.sys, row.data])
            continue
          }
          try {
            const record = JSON.parse(row.data)
            const slot = Math.floor(row.ts / merge.interval)
            const id = `${row.kind}|${row.sys}|${slot}|${row.mac}`
            let group = slots.get(id)
            if (!group) slots.set(id, group = { kind: row.kind, mac: row.mac, sys: row.sys, end: (slot + 1) * merge.interval, records: {} })
            const descriptor = merge.descriptor(record)
            const entry = group.records[descriptor]
            if (!entry) {
              group.records[descriptor] = { ts: row.ts, record }
            } else {
              merge.merge(entry.record, record)
              if (row.ts > entry.ts) entry.ts = row.ts
            }
          } catch (err) {
            // a record the rule cannot take is kept as it is
            out.push([row.kind, row.mac, row.ts, row.sys, row.data])
          }
        }
        read += rows.length
        // rows are stored close to time order
        for (const [id, group] of slots) {
          if (rows.length && group.end + SLOT_MARGIN > newest) continue
          for (const descriptor in group.records)
            out.push([group.kind, group.mac, group.records[descriptor].ts, group.sys, JSON.stringify(group.records[descriptor].record)])
          slots.delete(id)
        }
        if (out.length) {
          dst.exec('BEGIN')
          for (const row of out) insert.run(...row)
          dst.exec('COMMIT')
          written += out.length
        }
        if (!rows.length) break
        await tick()
      }
      dst.exec(INDEXES)
      dst.close()
    } catch (err) {
      try { dst.close() } catch (e) { /* already closed */ }
      await fs.promises.unlink(path + '.tmp').catch(() => {})
      throw err
    }
    await this.publish(path)
    await this.removeFile({ name, path: `${this.openDir}/${name}`, open: true })
    log.info('Flow part closed', part, read, '=>', written, 'rows in', Date.now() - start, 'ms')
  }

  // an open file goes together with its log
  async removeFile(file) {
    this.release(file.name)
    for (const suffix of ['', '-wal', '-shm'])
      await fs.promises.unlink(file.path + suffix).catch(() => {})
    if (file.open) await fs.promises.unlink(`${this.dir}/${file.name.replace('.db', '.log')}`).catch(() => {})
    this.files = null
  }

  async removeFiles() {
    for (const name in this.handles) this.release(name)
    for (const dir of [this.dir, this.openDir])
      for (const name of await fs.promises.readdir(dir).catch(() => []))
        await fs.promises.unlink(`${dir}/${name}`).catch(() => {})
    this.files = null
  }

  async hasFile() {
    return (await this.scan()).files.length > 0
  }

  rangeFile(handle, target, options, min, max, count) {
    const order = options.asc ? 'ASC' : 'DESC'
    let rows = []
    for (const kind of target.kinds) {
      // By the device index the cost follows the rows of these devices. The planner prefers
      // the time index, which reads the whole file when the devices have few rows.
      let sql = `SELECT ts, mac, data FROM flow${target.macs ? ' INDEXED BY flow_dev' : ''} WHERE kind = ?`
      const params = [kind]
      if (target.macs) {
        sql += ' AND mac IN (SELECT value FROM json_each(?))'
        params.push(target.macs)
      } else if (target.mac === null) {
        sql += ' AND sys = 1'
      } else {
        sql += ' AND mac = ?'
        params.push(target.mac)
      }
      if (min !== null) { sql += ` AND ts ${options.minEx ? '>' : '>='} ?`; params.push(min) }
      if (max !== null) { sql += ` AND ts ${options.maxEx ? '<' : '<='} ?`; params.push(max) }
      sql += ` ORDER BY ts ${order} LIMIT ?`
      params.push(count || -1)
      const result = this.statement(handle, sql).all(...params)
      if (target.mac === null) {
        // a system record is the device record plus its mac
        const local = !target.macs && KINDS[kind].prefix == 'flow:local' ? ',"local":true' : ''
        for (const row of result)
          row.data = `${row.data.slice(0, -1)},"mac":${JSON.stringify(row.mac)}${local}}`
      }
      rows = rows.length ? rows.concat(result) : result
    }
    if (target.kinds.length > 1) {
      rows.sort((a, b) => options.asc ? a.ts - b.ts : b.ts - a.ts)
      if (count) rows = rows.slice(0, count)
    }
    return rows
  }

  // key is one key, or the keys of several devices of one kind. Their records come in one
  // list, each with its mac added the way a system record has it
  async range(key, options) {
    const target = Array.isArray(key) ? joinKeys(key) : parseKey(key)
    if (!target) return []
    const min = toBound(options.min), max = toBound(options.max)
    const files = await this.filesBetween(min, max)
    if (!options.asc) files.reverse()
    // A file can hold a row older than its part (writeBatch()), so once the count is reached
    // the files that can still hold a row before the last one are read as well.
    const before = (file, ts) => options.asc ? file.from < lateBound(ts) : file.to > ts
    let results = []
    for (const file of files) {
      if (options.count && results.length >= options.count && !before(file, results[results.length - 1].ts)) break
      const handle = this.use(file)
      if (!handle) continue
      results = results.concat(this.rangeFile(handle, target, options, min, max, options.count))
      if (options.count) results = results.sort((a, b) => options.asc ? a.ts - b.ts : b.ts - a.ts).slice(0, options.count)
    }
    if (target.macs && options.count && results.length >= options.count) {
      // Records of different devices can have the same ts, and the caller reads on after the
      // last ts it got. So every record of that ts comes along, also over the count.
      const last = results[results.length - 1].ts
      results = results.filter(row => row.ts != last)
      for (const file of await this.filesBetween(last, last)) {
        const handle = this.use(file)
        if (handle) results = results.concat(this.rangeFile(handle, target, {}, last, last, 0))
      }
    }
    return results.map(row => row.data)
  }

  async count(key, min, max) {
    const target = parseKey(key)
    if (!target) return 0
    min = toBound(min)
    max = toBound(max)
    let total = 0
    for (const file of await this.filesBetween(min, max)) {
      const handle = this.use(file)
      if (!handle) continue
      for (const kind of target.kinds) {
        let sql = 'SELECT COUNT(*) AS c FROM flow WHERE kind = ?'
        const params = [kind]
        if (target.mac === null) {
          sql += ' AND sys = 1'
        } else {
          sql += ' AND mac = ?'
          params.push(target.mac)
        }
        if (min !== null) { sql += ' AND ts >= ?'; params.push(min) }
        if (max !== null) { sql += ' AND ts <= ?'; params.push(max) }
        total += this.statement(handle, sql).get(...params).c
      }
    }
    return total
  }

  async oldestTs(key) {
    const target = parseKey(key)
    if (!target) return null
    for (const file of await this.filesBetween(null, null)) {
      const handle = this.use(file)
      if (!handle) continue
      let oldest = null
      for (const kind of target.kinds) {
        const row = target.mac === null
          ? this.statement(handle, 'SELECT MIN(ts) AS ts FROM flow WHERE kind = ?').get(kind)
          : this.statement(handle, 'SELECT MIN(ts) AS ts FROM flow WHERE kind = ? AND mac = ?').get(kind, target.mac)
        if (row.ts !== null && (oldest === null || row.ts < oldest)) oldest = row.ts
      }
      if (oldest !== null) return oldest
    }
    return null
  }

  async countByKey(prefix) {
    const counts = {}
    for (const file of await this.filesBetween(null, null)) {
      const handle = this.use(file)
      if (!handle) continue
      for (let kind = 0; kind < KINDS.length; kind++) {
        if (!KINDS[kind].prefix.startsWith(prefix)) continue
        const rows = this.statement(handle, 'SELECT mac, COUNT(*) AS c FROM flow WHERE kind = ? GROUP BY mac').all(kind)
        for (const row of rows) {
          const name = `${KINDS[kind].prefix}:${row.mac}`
          counts[name] = (counts[name] || 0) + row.c
        }
      }
    }
    return Object.keys(counts).map(name => ({ name, count: counts[name] }))
  }

  removeDevices(macs) {
    this.removals.push(...macs)
  }

  deleteMacs(db, macs) {
    const remove = db.prepare('DELETE FROM flow WHERE kind = ? AND mac = ?')
    for (const mac of macs)
      for (let kind = 0; kind < KINDS.length; kind++) remove.run(kind, mac)
  }

  async deleteDevices(macs) {
    this.files = null
    for (const file of await this.listFiles()) {
      // a closed file is opened for writing only here
      const db = file.open ? this.openFile(file.from / PART).db : new this.sqlite.DatabaseSync(file.path)
      try {
        if (!file.open) db.exec('PRAGMA busy_timeout = 2000')
        this.deleteMacs(db, macs)
      } finally {
        if (!file.open) db.close()
      }
      if (file.open) {
        const part = file.from / PART
        // removed rows that are not in the log yet must not get there after the line below
        if (this.buffer[part]) this.buffer[part] = this.buffer[part].filter(row => !macs.includes(row[1]))
        // the rows are in the log as well, this line removes them when the file is built again
        await this.appendLog(part, macs.map(mac => `${REMOVED}\t${mac}\n`).join(''))
      }
      await tick()
    }
  }

  // retention(type) gives { expire } of an OldDataCleanSensor type
  clean(retention) {
    this.expire = retention(RETENTION).expire || 0
    this.cleanDue = true
  }

  async removeOldFiles() {
    this.cleanDue = false
    const keep = this.expire
    this.files = null
    const files = (await this.listFiles()).filter(file => !file.open || file.from / PART >= this.writableFrom)
    while (files.length && files[0].to < keep)
      await this.removeFile(files.shift())

    // when the files are at their limit or the disk is nearly full the oldest ones go
    const sizes = []
    for (const file of files) {
      let size = 0
      for (const suffix of ['', '-wal'])
        size += await fs.promises.stat(file.path + suffix).then(stat => stat.size, () => 0)
      sizes.push(size)
    }
    let total = sizes.reduce((a, b) => a + b, 0)
    const stat = await fs.promises.statfs(this.dir)
    let free = stat.bavail * stat.bsize
    while (files.length > 1 && (total > MAX_DB_BYTES || free < MIN_DISK_FREE_BYTES)) {
      log.warn('Flow database over its size limit, removing', files[0].name)
      await this.removeFile(files.shift())
      total -= sizes[0]
      free += sizes.shift()
    }
  }
}

const redisStore = new RedisFlowStore()
const sqliteStore = new SqliteFlowStore()

if (f.isMain()) sem.on(REMOVE_EVENT, event => sqliteStore.removeDevices(event.macs))

let state = null
let stateTs = 0
let mainState = null

// how long a record is kept, after that the store that is no longer written is not read
function overlap() {
  const platform = require('../platform/PlatformLoader.js').getPlatform()
  const config = fc.getConfig().sensors.OldDataCleanSensor
  return (config[RETENTION] && config[RETENTION].expires || 0) * platform.getRetentionTimeMultiplier()
}

// FireMain decides which store is written when it starts and records it for the readers.
// Switching the store is kept minimal, three cases are not handled:
// - The other processes keep the state they read for a minute (getState()), so right after a
//   switch they still read only the store that was active before.
// - The database is maintained only while it is written. After a switch back to redis its
//   files are still read for the overlap time, but device removals and expiry do not reach
//   them, and the parts that were open are never closed.
// - A second switch inside the overlap time leaves one store with records from before and
//   after the other one's. readOrder() joins the stores and does not merge them by time, so
//   a read with a count can then skip records.
async function initMain() {
  let active = 'redis'
  let since = 0
  try {
    if (fc.isFeatureOn('flow_sqlite') && await sqliteStore.openForWrite()) active = 'sqlite'
    const previous = await rclient.hgetallAsync(STATE_KEY) || {}
    since = Number(previous.since) || 0
    if ((previous.active || 'redis') != active) {
      since = Math.floor(Date.now() / 1000)
      await rclient.hmsetAsync(STATE_KEY, { active, since })
    }
    if (active == 'redis' && Date.now() / 1000 - since > overlap() && await sqliteStore.hasFile())
      await sqliteStore.removeFiles()
    log.info('Flow store:', active, 'since', since)
  } catch (err) {
    log.error('Failed to initialize flow store', err)
  }
  return { active, since }
}

async function getState() {
  if (f.isMain()) return mainState || (mainState = initMain())
  if (!state || Date.now() - stateTs > 60000) {
    const stored = await rclient.hgetallAsync(STATE_KEY) || {}
    state = { active: stored.active || 'redis', since: Number(stored.since) || 0 }
    stateTs = Date.now()
  }
  return state
}

// The two stores never cover the same time: the active one holds everything since the switch
// and the other one everything before it, so their results are joined, not merged.
async function readOrder(asc) {
  const { active, since } = await getState()
  const stores = active == 'sqlite' ? [sqliteStore, redisStore] : [redisStore, sqliteStore]
  if (Date.now() / 1000 - since > overlap()) stores.pop()
  return asc ? stores.reverse() : stores
}

module.exports = {
  // for tests, which run it on their own directories
  SqliteFlowStore,

  async isSqliteActive() {
    return (await getState()).active == 'sqlite'
  },

  // rule: { interval, descriptor(record), merge(target, record) }. Records of one key with the
  // same descriptor in the same interval are merged into the first of them
  setMerge(name, rule) {
    sqliteStore.merges[name] = rule
  },

  async writeBatch(entries) {
    if ((await getState()).active != 'sqlite')
      return redisStore.writeBatch(entries)
    sqliteStore.writeBatch(entries)
  },

  async range(key, options) {
    let results = []
    for (const store of await readOrder(options.asc)) {
      const part = await store.range(key, options.count ? Object.assign({}, options, { count: options.count - results.length }) : options)
      results = results.length ? results.concat(part) : part
      if (options.count && results.length >= options.count) break
    }
    return results
  },

  // True when the database answers every read alone. Then a system key reaches as far back
  // as the device keys do, and rangeDevices() can be used.
  async isSqliteOnly() {
    const stores = await readOrder()
    return stores.length == 1 && stores[0] == sqliteStore
  },

  // the records of several device keys of one kind in one read, each with its mac added
  async rangeDevices(keys, options) {
    return sqliteStore.range(keys, options)
  },

  async count(key, min, max) {
    let total = 0
    for (const store of await readOrder()) total += await store.count(key, min, max)
    return total
  },

  async oldestTs(key) {
    let oldest = null
    for (const store of await readOrder()) {
      const ts = await store.oldestTs(key)
      if (ts !== null && (oldest === null || ts < oldest)) oldest = ts
    }
    return oldest
  },

  async countByKey(prefix) {
    const counts = {}
    for (const store of await readOrder())
      for (const { name, count } of await store.countByKey(prefix))
        counts[name] = (counts[name] || 0) + count
    return Object.keys(counts).map(name => ({ name, count: counts[name] }))
  },

  // redis keys of a device are removed by the caller
  async removeDevices(macs) {
    macs = [].concat(macs)
    if (f.isMain())
      return sqliteStore.removeDevices(macs)
    // only FireMain writes to the database
    sem.sendEventToFireMain({ type: REMOVE_EVENT, macs, suppressEventLogging: true })
  },

  async clean(retention) {
    return sqliteStore.clean(retention)
  },
}
