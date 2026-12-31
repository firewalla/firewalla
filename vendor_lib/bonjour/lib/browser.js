'use strict'

const log = require('../../../net2/logger.js')(__filename);

var util = require('util')
var EventEmitter = require('events').EventEmitter
var serviceName = require('multicast-dns-service-types')
var dnsEqual = require('dns-equal')
var dnsTxt = require('dns-txt')

var TLD = '.local'
var WILDCARD = '_services._dns-sd._udp' + TLD
// keeps a query well under one ethernet frame, some devices drop fragmented multicast
var MAX_QUESTIONS_PER_QUERY = 20
// learned service types expire and are capped per announcing source; a full list evicts the least
// recently seen, unconfirmed first
var MAX_TYPES = 512
var MAX_TYPES_PER_SOURCE = 64
// seconds; the floor outlives a few 5-minute re-query rounds
var TYPE_TTL_MIN = 15 * 60
var TYPE_TTL_MAX = 2 * 3600
var TYPE_SWEEP_INTERVAL = 10 * 1000
// questions/s and burst for new types, about one query per second
var NEW_TYPE_QUERY_RATE = 20
var NEW_TYPE_QUERY_BURST = 20
var MAX_SERVICES = 1024
var WARN_INTERVAL = 60 * 1000

// monotonic, so a wall clock correction (e.g. at boot) cannot expire or pin the learned types
function monotonicMs () {
  var t = process.hrtime()
  return t[0] * 1000 + t[1] / 1e6
}

module.exports = Browser

util.inherits(Browser, EventEmitter)

/**
 * Start a browser
 *
 * The browser listens for services by querying for PTR records of a given
 * type, protocol and domain, e.g. _http._tcp.local.
 *
 * If no type is given, a wild card search is performed.
 *
 * An internal list of online services is kept which starts out empty. When
 * ever a new service is discovered, it's added to the list and an "up" event
 * is emitted with that service. When it's discovered that the service is no
 * longer available, it is removed from the list and a "down" event is emitted
 * with that service.
 */
function Browser (mdns, opts, onup) {
  if (typeof opts === 'function') return new Browser(mdns, null, opts)

  EventEmitter.call(this)

  this._mdns = mdns
  this._onresponse = null
  this._txt = dnsTxt(opts.txt)

  if (!opts || (!opts.type && !opts.protocol)) {
    this._name = WILDCARD
    this._wildcard = true
  } else {
    this._name = serviceName.stringify(opts.type, opts.protocol || 'tcp') + TLD
    if (opts.name) this._name = opts.name + '.' + this._name
    this._wildcard = false
  }

  this.services = []
  // Single source of truth for "is this fqdn known, and which service object
  // is it" -- keyed by an ASCII-only case-folded fqdn (see normalizeFqdn
  // below) so lookups agree with dnsEqual()'s comparison semantics exactly,
  // in O(1) instead of a this.services linear scan calling dnsEqual() per
  // entry.
  this._servicesByFqdn = new Map()

  if (onup) this.on('up', onup)

  this.start()
}

Browser.prototype.start = function () {
  if (this._onresponse) return

  var self = this

  // Names for the browser to listen for, keyed by folded name. In a normal
  // search this is the primary name stored on the browser. In a wildcard search
  // the names are learned from responses, so they expire and are capped.
  var nameMap = this._nameMap = new Map()
  this._typesBySource = new Map()
  this._lastTypeSweep = 0
  if (!this._wildcard) nameMap.set(normalizeFqdn(this._name), { name: this._name, expires: Infinity, src: null })

  this._onresponse = function (packet, rinfo) {
    var now = monotonicMs()
    if (self._wildcard) {
      var newTypes = []
      packet.answers.forEach(function (answer) {
        if (answer.type !== 'PTR' || answer.name !== self._name || !(answer.ttl > 0)) return
        // a type is queried once here, some devices repeat the type list in every response
        if (self._learnType(answer.data, answer.ttl, rinfo && rinfo.address, now)) newTypes.push(answer.data)
      })
    }

    self._handleRecords(packet.answers.concat(packet.additionals), rinfo, now)
    if (newTypes && newTypes.length) self._queryNewTypes(newTypes, now)
  }

  this._mdns.on('response', this._onresponse)
  this.update()
}

Browser.prototype.stop = function () {
  if (!this._onresponse) return

  this._mdns.removeListener('response', this._onresponse)
  this._onresponse = null
}

Browser.prototype.update = function () {
  // a wildcard answer only lists types, so known types are re-queried for their instances
  var names = [this._name]
  if (this._wildcard && this._nameMap) {
    this._expireTypes(monotonicMs())
    this._nameMap.forEach(function (entry) { names.push(entry.name) })
  }
  this._query(names)
}

// A full list accepts every new type, so queries for them share one budget instead of
// one per packet; a type over budget is asked in the next update(). A type whose
// instance came in the same packet is already confirmed and needs no query.
Browser.prototype._queryNewTypes = function (names, now) {
  var self = this
  this._newTypeTokens = Math.min(NEW_TYPE_QUERY_BURST,
    (this._newTypeTokens === undefined ? NEW_TYPE_QUERY_BURST : this._newTypeTokens) +
    (now - (this._newTypeTokensAt || now)) * NEW_TYPE_QUERY_RATE / 1000)
  this._newTypeTokensAt = now
  var pending = names.filter(function (name) {
    var entry = self._nameMap.get(normalizeFqdn(name))
    return entry && !entry.confirmed
  })
  var n = Math.min(pending.length, Math.floor(this._newTypeTokens))
  if (n <= 0) return
  this._newTypeTokens -= n
  this._query(pending.slice(0, n))
}

Browser.prototype._query = function (names) {
  for (var i = 0; i < names.length; i += MAX_QUESTIONS_PER_QUERY) {
    this._mdns.query(names.slice(i, i + MAX_QUESTIONS_PER_QUERY).map(function (name) { return { name: name, type: 'PTR' } }))
  }
}

function typeExpiry (ttl, now) {
  return now + Math.min(Math.max(ttl, TYPE_TTL_MIN), TYPE_TTL_MAX) * 1000
}

// returns true when the type is new and accepted
Browser.prototype._learnType = function (name, ttl, src, now) {
  var key = normalizeFqdn(name)
  var entry = this._nameMap.get(key)
  if (entry) {
    this._touchType(key, entry, ttl, now)
    return false
  }

  var count = this._typesBySource.get(src) || 0
  if (count >= MAX_TYPES_PER_SOURCE) {
    this._warnDropped('type', 'mDNS service types dropped, ' + count + ' from ' + src)
    return false
  }
  if (this._nameMap.size >= MAX_TYPES && now - this._lastTypeSweep >= TYPE_SWEEP_INTERVAL) this._expireTypes(now)
  // a source address is easy to fake, so a full list makes room instead of locking out new types
  if (this._nameMap.size >= MAX_TYPES) this._evictType()

  this._nameMap.set(key, { name: name, expires: typeExpiry(ttl, now), src: src, confirmed: false })
  this._typesBySource.set(src, count + 1)
  return true
}

// keeps _nameMap in least recently seen order
Browser.prototype._touchType = function (key, entry, ttl, now) {
  var expires = typeExpiry(ttl, now)
  if (expires > entry.expires) entry.expires = expires
  this._nameMap.delete(key)
  this._nameMap.set(key, entry)
}

// an answered instance keeps its type alive
Browser.prototype._refreshType = function (name, ttl, now) {
  var key = normalizeFqdn(name)
  var entry = this._nameMap.get(key)
  if (entry) this._touchType(key, entry, ttl, now)
}

// a type is confirmed once one of its instances came with an SRV, i.e. a real service
Browser.prototype._confirmType = function (name) {
  var entry = this._nameMap.get(normalizeFqdn(name))
  if (entry) entry.confirmed = true
}

// least recently seen unconfirmed type first, else least recently seen type
Browser.prototype._evictType = function () {
  var victim = null
  for (const item of this._nameMap) {
    if (!victim) victim = item
    if (!item[1].confirmed) { victim = item; break }
  }
  if (!victim) return
  this._deleteType(victim[0], victim[1])
  this._warnDropped('evict', 'mDNS service type evicted, ' + MAX_TYPES + ' known, ' +
    victim[1].name + (victim[1].confirmed ? ' confirmed' : ' unconfirmed') + ' from ' + victim[1].src)
}

Browser.prototype._deleteType = function (key, entry) {
  this._nameMap.delete(key)
  var count = (this._typesBySource.get(entry.src) || 1) - 1
  if (count > 0) this._typesBySource.set(entry.src, count)
  else this._typesBySource.delete(entry.src)
}

Browser.prototype._expireTypes = function (now) {
  this._lastTypeSweep = now
  for (const [key, entry] of this._nameMap) {
    if (entry.expires <= now) this._deleteType(key, entry)
  }
}

Browser.prototype._warnDropped = function (kind, message) {
  if (!this._dropped) this._dropped = {}
  var d = this._dropped[kind] || (this._dropped[kind] = { count: 0, warnedAt: 0 })
  d.count++
  var now = monotonicMs()
  if (now - d.warnedAt < WARN_INTERVAL) return
  log.warn(message + ' (' + d.count + ' dropped since last warning)')
  d.warnedAt = now
  d.count = 0
}

// Indexes the packet once, so the work per packet is linear in its records
// and does not grow with the number of known types.
Browser.prototype._handleRecords = function (records, referer, now) {
  var self = this
  var nameMap = this._nameMap
  var byName = new Map()
  var ptrs = []
  records.forEach(function (rr, idx) {
    if (rr.type === 'PTR') {
      if (nameMap.has(normalizeFqdn(rr.name))) ptrs.push(rr)
      return
    }
    // ignore goodbye messages
    if (!(rr.ttl > 0) || (rr.type !== 'SRV' && rr.type !== 'TXT' && rr.type !== 'A' && rr.type !== 'AAAA')) return
    var key = normalizeFqdn(rr.name)
    var list = byName.get(key)
    if (!list) byName.set(key, list = [])
    list.push({ rr: rr, idx: idx })
  })
  if (!ptrs.length) return

  // PTR records with a TTL of 0 are "goodbye" announcements, sent when a
  // service shuts down. https://tools.ietf.org/html/rfc6762#section-8.4
  ptrs.forEach(function (ptr) {
    if (ptr.ttl === 0) self._removeService(ptr.data)
  })

  var deviceInfo = null
  var built = new Set()
  ptrs.forEach(function (ptr) {
    if (!(ptr.ttl > 0)) return
    self._refreshType(ptr.name, ptr.ttl, now)
    var key = normalizeFqdn(ptr.data)
    if (built.has(key)) return
    built.add(key)

    if (!deviceInfo) deviceInfo = deviceInfoTxts(records, self._txt)
    var service = buildService(ptr, byName.get(key) || [], deviceInfo, byName, self._txt, referer)
    if (!service) return
    self._confirmType(ptr.name)

    if (self._servicesByFqdn.has(normalizeFqdn(service.fqdn)))
      self._updateService(service)
    else
      self._addService(service)
  })
}

function equalTxt(a, b) {
  if (!a && !b) return true
  if (!a || !b) return false
  const aKeys = Object.keys(a)
  const bKeys = Object.keys(b)
  if(aKeys.length != bKeys.length) return false
  for(let key of aKeys) {
    if(a[key] != b[key]) return false
  }
  return true
}

// Folds an fqdn the same way dnsEqual() compares, reusing dnsEqual's own
// fold rule (dnsEqual.foldCharCode) instead of a second, independently
// hand-written copy of the same algorithm that could drift out of sync.
function normalizeFqdn (fqdn) {
  let out = ''
  for (let i = 0; i < fqdn.length; i++) {
    out += String.fromCharCode(dnsEqual.foldCharCode(fqdn.charCodeAt(i)))
  }
  return out
}

Browser.prototype._updateService = function (service) {
  const key = normalizeFqdn(service.fqdn)
  const existing = this._servicesByFqdn.get(key)
  if (!existing) return

  let shouldUpdate = false
  if (!equalTxt(service.txt, existing.txt))
    shouldUpdate = true
  if (JSON.stringify(service.addresses) != JSON.stringify(existing.addresses))
    shouldUpdate = true

  if (shouldUpdate) {
    const sIndex = this.services.indexOf(existing)
    if (sIndex != -1) this.services[sIndex] = service
    this._servicesByFqdn.set(key, service)
    this.emit('up', service);
  }
}

Browser.prototype._addService = function (service) {
  // wildcard only: BonjourSensor empties its list every 5 minutes, typed browsers never expire services
  if (this._wildcard && this.services.length >= MAX_SERVICES) {
    this._warnDropped('service', 'mDNS services dropped, ' + this.services.length + ' known, latest ' + service.fqdn)
    return
  }
  this.services.push(service)
  this._servicesByFqdn.set(normalizeFqdn(service.fqdn), service)
  this.emit('up', service)
}

Browser.prototype._removeService = function (fqdn) {
  const key = normalizeFqdn(fqdn)
  const service = this._servicesByFqdn.get(key)
  if (!service) return
  const index = this.services.indexOf(service)
  if (index != -1) this.services.splice(index, 1)
  this._servicesByFqdn.delete(key)
  this.emit('down', service)
}

// TXT records of _device-info are merged into every service of the packet, so
// they are decoded once per packet
function deviceInfoTxts (records, txt) {
  var list = []
  records.forEach(function (rr, idx) {
    if (rr.type === 'TXT' && rr.ttl > 0 && rr.name.indexOf('_device-info') !== -1 &&
      serviceName.parse(rr.name).name === '_device-info')
      list.push({ rr: rr, idx: idx, decoded: txt.decode(rr.data) })
  })
  return list
}

// own: the SRV/TXT/A/AAAA records named ptr.data, in packet order
function buildService (ptr, own, deviceInfo, byName, txt, referer) {
  // only an SRV makes a service, check before merging any TXT
  if (!own.some(function (e) { return e.rr.type === 'SRV' })) return null

  var service = {
    addresses: []
  }
  var fields = null

  // walk own and _device-info records together in packet order, a record in both once
  var i = 0
  var j = 0
  while (i < own.length || j < deviceInfo.length) {
    var e
    if (j >= deviceInfo.length || (i < own.length && own[i].idx < deviceInfo[j].idx)) e = own[i++]
    else if (i < own.length && own[i].idx === deviceInfo[j].idx) { e = deviceInfo[j++]; i++ }
    else e = deviceInfo[j++]

    var rr = e.rr
    if (rr.type == 'SRV') {
      const result = serviceName.parse(rr.name)
      service.name = result.instance
      service.fqdn = rr.name
      service.host = rr.data.target || `${result.instance}.${result.domain}`
      service.referer = referer
      service.port = rr.data.port
      service.type = result.name
      service.protocol = result.protocol
      service.subtype = result.subtype
    } else if (rr.type == 'TXT') {
      // later records override earlier keys
      var decoded = e.decoded || txt.decode(rr.data)
      if (!fields) fields = {}
      for (var k in decoded) fields[k] = decoded[k]
    }
  }

  if (!service.name) return null
  if (fields) service.txt = fields

  if (service.host) {
    (byName.get(normalizeFqdn(service.host)) || []).forEach(function (e) {
      if (e.rr.type === 'A' || e.rr.type === 'AAAA') service.addresses.push(e.rr.data)
    })
  }

  service.addresses.sort()
  return service
}
