import crypto from 'node:crypto'
import { EventEmitter } from 'node:events'
import { stunTxKey, verifyMessageIntegrity } from '@dgram/stun'
import { TURN_CHANNEL_MAX, TURN_CHANNEL_MIN, decodeChannelData, encodeChannelData, isChannelData } from './channel.js'
import {
  TURN_ALLOCATE_REQUEST, TURN_CHANNEL_BIND_REQUEST, TURN_CREATE_PERMISSION_REQUEST,
  TURN_DATA_INDICATION, TURN_REFRESH_REQUEST, TURN_SEND_INDICATION, TURN_TRANSPORT_UDP,
  decodeTurnMessage, deriveLongTermKey, encodeTurnMessage
} from './codec.js'
import { DEFAULT_TURN_TIMERS, bindTurnSocket, defaultCreateTurnSocket, parseTurnServer } from './url.js'

export const MAX_PENDING_TURN_TX = 32
const PERMISSION_LIFETIME_MS = 300_000
const CHANNEL_LIFETIME_MS = 600_000
const CHANNEL_REFRESH_MS = 480_000
const peerKey = (peer) => `${peer.address}:${peer.port}`

export class TurnClient extends EventEmitter {
  #externalSend
  #bindPromise = null
  #permissions = new Map()
  #peerToChannel = new Map()
  #channelToPeer = new Map()
  #nextChannel
  #pendingTx = new Map()
  #refreshTimer = null
  #channelTimers = new Map()

  constructor (options = {}) {
    super()
    const {
      server, username, password, credential, lifetime = 600, rtoMs = 250,
      maxRetransmits = 5, fingerprint = true, sendPacket = null,
      initialChannelNumber = TURN_CHANNEL_MIN,
      createSocket = defaultCreateTurnSocket, timers = DEFAULT_TURN_TIMERS
    } = options

    const secret = password ?? credential
    if (!username || typeof secret !== 'string') {
      throw new TypeError('TurnClient requires username and password (or credential)')
    }

    this.server = parseTurnServer(server)
    this.username = username
    this.password = secret
    this.requestedLifetime = lifetime
    this.lifetime = lifetime
    this.rtoMs = rtoMs
    this.maxRetransmits = maxRetransmits
    this.fingerprint = fingerprint
    this.createSocket = createSocket
    this.timers = timers === DEFAULT_TURN_TIMERS ? DEFAULT_TURN_TIMERS : { ...DEFAULT_TURN_TIMERS, ...timers }
    this.#externalSend = typeof sendPacket === 'function' ? sendPacket : null
    this.#nextChannel = initialChannelNumber
    this.socket = null
    this.state = 'new'
    this.realm = null
    this.nonce = null
    this.ha1 = null
    this.relayedAddress = null
    this.mappedAddress = null
  }

  get pendingTxCount () {
    return this.#pendingTx.size
  }

  hasChannel (peer) {
    const ch = this.#peerToChannel.get(peerKey(peer))
    const bound = ch !== undefined ? this.#channelToPeer.get(ch) : null
    return Boolean(bound && this.timers.now() < bound.expiresAt)
  }

  hasPermission (address) {
    const exp = this.#permissions.get(address)
    return Boolean(exp && this.timers.now() < exp)
  }

  async #ensureSocket () {
    if (this.#externalSend || this.socket) return
    if (!this.#bindPromise) {
      this.#bindPromise = bindTurnSocket(this.createSocket, (msg) => this.handlePacket(msg)).then((sock) => {
        if (this.state === 'closed') {
          try { sock.close() } catch {}
          return
        }
        this.socket = sock
      }, (err) => {
        this.#bindPromise = null
        throw err
      })
    }
    return this.#bindPromise
  }

  #sendRaw (bytes) {
    if (this.state === 'closed') return
    if (this.#externalSend) this.#externalSend(bytes, this.server.address, this.server.port)
    else if (this.socket) try { this.socket.send(bytes, this.server.port, this.server.address) } catch {}
  }

  async allocate () {
    if (this.state === 'closed') throw new Error('TurnClient is closed')
    this.state = 'allocating'
    await this.#ensureSocket()
    if (this.state === 'closed') throw new Error('TurnClient closed')
    const res = await this.#request(TURN_ALLOCATE_REQUEST, {
      requestedTransport: TURN_TRANSPORT_UDP,
      lifetime: this.requestedLifetime
    }, Boolean(this.ha1))
    if (!res.attributes.xorRelayedAddress) {
      this.state = 'failed'
      throw new Error('TURN Allocate response missing XOR-RELAYED-ADDRESS')
    }
    this.relayedAddress = res.attributes.xorRelayedAddress
    this.mappedAddress = res.attributes.xorMappedAddress || null
    if (typeof res.attributes.lifetime === 'number') this.lifetime = res.attributes.lifetime
    this.state = 'allocated'
    this.#scheduleRefresh()
    return { relayedAddress: this.relayedAddress, mappedAddress: this.mappedAddress, lifetime: this.lifetime }
  }

  async refresh (lifetime = this.requestedLifetime) {
    if (this.state === 'closed') throw new Error('TurnClient is closed')
    const res = await this.#request(TURN_REFRESH_REQUEST, { lifetime }, true)
    this.lifetime = typeof res.attributes.lifetime === 'number' ? res.attributes.lifetime : lifetime
    if (this.lifetime === 0) {
      this.#clearRefreshTimer()
      this.state = 'new'
    } else {
      this.#scheduleRefresh()
    }
    return this.lifetime
  }

  async createPermission (peers) {
    const list = Array.isArray(peers) ? peers : [peers]
    const unique = []
    const seen = new Set()
    for (const p of list) {
      if (!seen.has(p.address)) {
        seen.add(p.address)
        unique.push({ address: p.address, port: p.port || 0, family: p.family })
      }
    }
    await this.#request(TURN_CREATE_PERMISSION_REQUEST, { xorPeerAddresses: unique }, true)
    const expiresAt = this.timers.now() + PERMISSION_LIFETIME_MS
    for (const p of unique) this.#permissions.set(p.address, expiresAt)
  }

  async bindChannel (peer, explicitChannel = null) {
    const key = peerKey(peer)
    let ch = explicitChannel ?? this.#peerToChannel.get(key)
    if (ch === undefined || ch === null) {
      if (this.#nextChannel > TURN_CHANNEL_MAX) throw new RangeError('Exhausted TURN channel space')
      ch = this.#nextChannel++
    }
    await this.#request(TURN_CHANNEL_BIND_REQUEST, { channelNumber: ch, xorPeerAddress: peer }, true)
    const now = this.timers.now()
    const family = peer.family || (peer.address.includes(':') ? 'IPv6' : 'IPv4')
    this.#permissions.set(peer.address, now + PERMISSION_LIFETIME_MS)
    this.#peerToChannel.set(key, ch)
    this.#channelToPeer.set(ch, { address: peer.address, port: peer.port, family, expiresAt: now + CHANNEL_LIFETIME_MS })
    this.#scheduleChannelRefresh(ch, peer)
    return ch
  }

  sendToPeer (peer, payload, options = {}) {
    if (this.hasChannel(peer)) {
      return this.#sendRaw(encodeChannelData(this.#peerToChannel.get(peerKey(peer)), payload, options))
    }
    this.#sendRaw(encodeTurnMessage({
      type: TURN_SEND_INDICATION,
      attributes: { xorPeerAddress: peer, data: payload },
      fingerprint: this.fingerprint
    }))
  }

  #request (type, baseAttributes, useAuth, retriedAuth = false) {
    const { promise, resolve, reject } = Promise.withResolvers()
    this.#startTx({ type, baseAttributes, useAuth, retriedAuth, resolve, reject })
    return promise
  }

  #startTx ({ type, baseAttributes, useAuth, retriedAuth, resolve, reject }) {
    if (this.#pendingTx.size >= MAX_PENDING_TURN_TX) {
      const [oldestKey, oldest] = this.#pendingTx.entries().next().value
      this.timers.clearTimeout(oldest.timer)
      this.#pendingTx.delete(oldestKey)
      oldest.reject(new Error('TURN transaction evicted due to pending queue cap'))
    }
    const transactionId = crypto.getRandomValues(new Uint8Array(12))
    const txKey = stunTxKey(transactionId)
    const authenticated = Boolean(useAuth && this.ha1 && this.realm && this.nonce)
    const attributes = authenticated
      ? { username: this.username, realm: this.realm, nonce: this.nonce, ...baseAttributes }
      : { ...baseAttributes }
    const key = authenticated ? this.ha1 : null
    const wire = encodeTurnMessage({ type, transactionId, attributes, integrityKey: key, fingerprint: this.fingerprint })
    const entry = { type, baseAttributes, authenticated, key, retriedAuth, wire, attempt: 0, timer: null, resolve, reject }

    const scheduleRto = () => {
      entry.timer = this.timers.setTimeout(() => {
        if (!this.#pendingTx.has(txKey) || this.state === 'closed') return
        if (entry.attempt >= this.maxRetransmits) {
          this.#pendingTx.delete(txKey)
          if (type === TURN_ALLOCATE_REQUEST) this.state = 'failed'
          reject(new Error(`TURN transaction 0x${type.toString(16)} timed out`))
          return
        }
        entry.attempt++
        this.#sendRaw(entry.wire)
        scheduleRto()
      }, this.rtoMs * (1 << entry.attempt))
    }
    this.#pendingTx.set(txKey, entry)
    this.#sendRaw(wire)
    scheduleRto()
  }

  handlePacket (buf) {
    if (this.state === 'closed' || !buf) return null
    if (isChannelData(buf)) {
      const cd = decodeChannelData(buf)
      const peer = cd ? this.#channelToPeer.get(cd.channelNumber) : null
      if (!peer || this.timers.now() >= peer.expiresAt) return null
      const peerInfo = { address: peer.address, port: peer.port, family: peer.family }
      this.emit('data', cd.data, peerInfo, cd.channelNumber)
      return { type: 'data', data: cd.data, peer: peerInfo, channelNumber: cd.channelNumber }
    }

    const msg = decodeTurnMessage(buf)
    if (!msg || (msg.hasFingerprint && !msg.fingerprintValid)) return null

    if (msg.type === TURN_DATA_INDICATION) {
      const { xorPeerAddress: peer, data } = msg.attributes
      if (!peer || !data || !this.hasPermission(peer.address)) return null
      this.emit('data', data, peer, null)
      return { type: 'data', data, peer, channelNumber: null }
    }

    const txKey = stunTxKey(msg.transactionId)
    const entry = this.#pendingTx.get(txKey)
    if (!entry) return null

    const isError = (msg.type & 0x0110) === 0x0110
    const isSuccess = (msg.type & 0x0110) === 0x0100
    if (!isError && !isSuccess) return null

    if (isError) {
      const code = msg.attributes.errorCode?.code ?? 0
      this.timers.clearTimeout(entry.timer)
      this.#pendingTx.delete(txKey)
      if ((code === 401 || code === 438) && !entry.retriedAuth && msg.attributes.realm && msg.attributes.nonce) {
        this.realm = msg.attributes.realm
        this.nonce = msg.attributes.nonce
        this.ha1 = deriveLongTermKey(this.username, this.realm, this.password)
        this.#startTx({ ...entry, useAuth: true, retriedAuth: true })
        return { type: 'challenge', code }
      }
      if (entry.type === TURN_ALLOCATE_REQUEST) this.state = 'failed'
      entry.reject(new Error(`TURN error ${code}: ${msg.attributes.errorCode?.reason || 'Error'}`))
      return { type: 'error', code }
    }

    if (entry.authenticated && !verifyMessageIntegrity(buf, entry.key, msg.messageIntegrityOffset)) return null
    this.timers.clearTimeout(entry.timer)
    this.#pendingTx.delete(txKey)
    entry.resolve(msg)
    return { type: 'response', message: msg }
  }

  #scheduleRefresh () {
    this.#clearRefreshTimer()
    if (this.state === 'closed' || this.lifetime <= 0) return
    this.#refreshTimer = this.timers.setTimeout(() => {
      this.#refreshTimer = null
      this.refresh().catch((err) => { if (this.listenerCount('error') > 0) this.emit('error', err) })
    }, Math.max(1000, Math.floor(this.lifetime * 800)))
  }

  #clearRefreshTimer () {
    if (this.#refreshTimer !== null) {
      this.timers.clearTimeout(this.#refreshTimer)
      this.#refreshTimer = null
    }
  }

  #scheduleChannelRefresh (ch, peer) {
    const prev = this.#channelTimers.get(ch)
    if (prev) this.timers.clearTimeout(prev)
    this.#channelTimers.set(ch, this.timers.setTimeout(() => {
      this.#channelTimers.delete(ch)
      this.bindChannel(peer, ch).catch((err) => { if (this.listenerCount('error') > 0) this.emit('error', err) })
    }, CHANNEL_REFRESH_MS))
  }

  close () {
    if (this.state === 'closed') return
    this.state = 'closed'
    this.#clearRefreshTimer()
    for (const h of this.#channelTimers.values()) this.timers.clearTimeout(h)
    this.#channelTimers.clear()
    for (const entry of this.#pendingTx.values()) {
      this.timers.clearTimeout(entry.timer)
      entry.reject(new Error('TurnClient closed'))
    }
    this.#pendingTx.clear()
    if (this.socket) {
      try { this.socket.close() } catch {}
      this.socket = null
    }
    this.emit('close')
  }

  [Symbol.dispose] () {
    this.close()
  }
}
