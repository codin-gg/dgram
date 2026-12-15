import crypto from 'node:crypto'
import { Buffer } from 'node:buffer'
import { EventEmitter } from 'node:events'
import { verifyMessageIntegrity } from '@dgram/stun'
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
  constructor (options = {}) {
    super()
    const {
      server, username, password, credential, lifetime = 600, rtoMs = 250,
      maxRetransmits = 5, fingerprint = true, sendPacket = null,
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
    this._externalSend = typeof sendPacket === 'function' ? sendPacket : null
    this.socket = null
    this._bindPromise = null
    this.state = 'new'
    this.realm = null
    this.nonce = null
    this.ha1 = null
    this.relayedAddress = null
    this.mappedAddress = null
    this.permissions = new Map()
    this.peerToChannel = new Map()
    this.channelToPeer = new Map()
    this._nextChannel = TURN_CHANNEL_MIN
    this._pendingTx = new Map()
    this._refreshTimer = null
    this._channelTimers = new Map()
  }

  async _ensureSocket () {
    if (this._externalSend || this.socket) return
    if (!this._bindPromise) {
      this._bindPromise = bindTurnSocket(this.createSocket, (msg) => this.handlePacket(msg)).then((sock) => {
        if (this.state === 'closed') {
          try { sock.close() } catch {}
          return
        }
        this.socket = sock
      }, (err) => {
        this._bindPromise = null
        throw err
      })
    }
    return this._bindPromise
  }

  _sendRaw (bytes) {
    if (this.state === 'closed') return
    if (this._externalSend) this._externalSend(bytes, this.server.address, this.server.port)
    else if (this.socket) try { this.socket.send(bytes, this.server.port, this.server.address) } catch {}
  }

  async allocate () {
    if (this.state === 'closed') throw new Error('TurnClient is closed')
    this.state = 'allocating'
    await this._ensureSocket()
    if (this.state === 'closed') throw new Error('TurnClient closed')
    const res = await this._request(TURN_ALLOCATE_REQUEST, {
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
    this._scheduleRefresh()
    return { relayedAddress: this.relayedAddress, mappedAddress: this.mappedAddress, lifetime: this.lifetime }
  }

  async refresh (lifetime = this.requestedLifetime) {
    if (this.state === 'closed') throw new Error('TurnClient is closed')
    const res = await this._request(TURN_REFRESH_REQUEST, { lifetime }, true)
    this.lifetime = typeof res.attributes.lifetime === 'number' ? res.attributes.lifetime : lifetime
    if (this.lifetime === 0) {
      this._clearRefreshTimer()
      this.state = 'new'
    } else {
      this._scheduleRefresh()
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
    await this._request(TURN_CREATE_PERMISSION_REQUEST, { xorPeerAddresses: unique }, true)
    const expiresAt = this.timers.now() + PERMISSION_LIFETIME_MS
    for (const p of unique) this.permissions.set(p.address, expiresAt)
  }

  async bindChannel (peer, explicitChannel = null) {
    const key = peerKey(peer)
    let ch = explicitChannel ?? this.peerToChannel.get(key)
    if (ch === undefined || ch === null) {
      if (this._nextChannel > TURN_CHANNEL_MAX) throw new RangeError('Exhausted TURN channel space')
      ch = this._nextChannel++
    }
    await this._request(TURN_CHANNEL_BIND_REQUEST, { channelNumber: ch, xorPeerAddress: peer }, true)
    const now = this.timers.now()
    const family = peer.family || (peer.address.includes(':') ? 'IPv6' : 'IPv4')
    this.permissions.set(peer.address, now + PERMISSION_LIFETIME_MS)
    this.peerToChannel.set(key, ch)
    this.channelToPeer.set(ch, { address: peer.address, port: peer.port, family, expiresAt: now + CHANNEL_LIFETIME_MS })
    this._scheduleChannelRefresh(ch, peer)
    return ch
  }

  sendToPeer (peer, payload, options = {}) {
    const ch = this.peerToChannel.get(peerKey(peer))
    const bound = ch !== undefined ? this.channelToPeer.get(ch) : null
    if (bound && this.timers.now() < bound.expiresAt) {
      return this._sendRaw(encodeChannelData(ch, payload, options))
    }
    this._sendRaw(encodeTurnMessage({
      type: TURN_SEND_INDICATION,
      attributes: { xorPeerAddress: peer, data: payload },
      fingerprint: this.fingerprint
    }))
  }

  _request (type, baseAttributes, useAuth, retriedAuth = false) {
    return new Promise((resolve, reject) => this._startTx({ type, baseAttributes, useAuth, retriedAuth, resolve, reject }))
  }

  _startTx ({ type, baseAttributes, useAuth, retriedAuth, resolve, reject }) {
    if (this._pendingTx.size >= MAX_PENDING_TURN_TX) {
      const [oldestHex, oldest] = this._pendingTx.entries().next().value
      this.timers.clearTimeout(oldest.timer)
      this._pendingTx.delete(oldestHex)
      oldest.reject(new Error('TURN transaction evicted due to pending queue cap'))
    }
    const transactionId = crypto.randomBytes(12)
    const txHex = Buffer.from(transactionId).toString('hex')
    const authenticated = Boolean(useAuth && this.ha1 && this.realm && this.nonce)
    const attributes = authenticated
      ? { username: this.username, realm: this.realm, nonce: this.nonce, ...baseAttributes }
      : { ...baseAttributes }
    const key = authenticated ? this.ha1 : null
    const wire = encodeTurnMessage({ type, transactionId, attributes, integrityKey: key, fingerprint: this.fingerprint })
    const entry = { type, baseAttributes, authenticated, key, retriedAuth, wire, attempt: 0, timer: null, resolve, reject }

    const scheduleRto = () => {
      entry.timer = this.timers.setTimeout(() => {
        if (!this._pendingTx.has(txHex) || this.state === 'closed') return
        if (entry.attempt >= this.maxRetransmits) {
          this._pendingTx.delete(txHex)
          if (type === TURN_ALLOCATE_REQUEST) this.state = 'failed'
          reject(new Error(`TURN transaction 0x${type.toString(16)} timed out`))
          return
        }
        entry.attempt++
        this._sendRaw(entry.wire)
        scheduleRto()
      }, this.rtoMs * (1 << entry.attempt))
    }
    this._pendingTx.set(txHex, entry)
    this._sendRaw(wire)
    scheduleRto()
  }

  handlePacket (buf) {
    if (this.state === 'closed' || !buf) return null
    if (isChannelData(buf)) {
      const cd = decodeChannelData(buf)
      const peer = cd ? this.channelToPeer.get(cd.channelNumber) : null
      if (!peer || this.timers.now() >= peer.expiresAt) return null
      const peerInfo = { address: peer.address, port: peer.port, family: peer.family }
      this.emit('data', cd.data, peerInfo, cd.channelNumber)
      return { type: 'data', data: cd.data, peer: peerInfo, channelNumber: cd.channelNumber }
    }

    const msg = decodeTurnMessage(buf)
    if (!msg || (msg.hasFingerprint && !msg.fingerprintValid)) return null

    if (msg.type === TURN_DATA_INDICATION) {
      const { xorPeerAddress: peer, data } = msg.attributes
      const exp = peer ? this.permissions.get(peer.address) : 0
      if (!peer || !data || !exp || this.timers.now() >= exp) return null
      this.emit('data', data, peer, null)
      return { type: 'data', data, peer, channelNumber: null }
    }

    const txHex = Buffer.from(msg.transactionId).toString('hex')
    const entry = this._pendingTx.get(txHex)
    if (!entry) return null

    const isError = (msg.type & 0x0110) === 0x0110
    const isSuccess = (msg.type & 0x0110) === 0x0100
    if (!isError && !isSuccess) return null

    if (isError) {
      const code = msg.attributes.errorCode?.code ?? 0
      if ((code === 401 || code === 438) && !entry.retriedAuth && msg.attributes.realm && msg.attributes.nonce) {
        this.timers.clearTimeout(entry.timer)
        this._pendingTx.delete(txHex)
        this.realm = msg.attributes.realm
        this.nonce = msg.attributes.nonce
        this.ha1 = deriveLongTermKey(this.username, this.realm, this.password)
        this._startTx({ ...entry, useAuth: true, retriedAuth: true })
        return { type: 'challenge', code }
      }
      this.timers.clearTimeout(entry.timer)
      this._pendingTx.delete(txHex)
      if (entry.type === TURN_ALLOCATE_REQUEST) this.state = 'failed'
      entry.reject(new Error(`TURN error ${code}: ${msg.attributes.errorCode?.reason || 'Error'}`))
      return { type: 'error', code }
    }

    if (entry.authenticated && !verifyMessageIntegrity(buf, entry.key, msg.messageIntegrityOffset)) return null
    this.timers.clearTimeout(entry.timer)
    this._pendingTx.delete(txHex)
    entry.resolve(msg)
    return { type: 'response', message: msg }
  }

  _scheduleRefresh () {
    this._clearRefreshTimer()
    if (this.state === 'closed' || this.lifetime <= 0) return
    this._refreshTimer = this.timers.setTimeout(() => {
      this._refreshTimer = null
      this.refresh().catch((err) => { if (this.listenerCount('error') > 0) this.emit('error', err) })
    }, Math.max(1000, Math.floor(this.lifetime * 800)))
  }

  _clearRefreshTimer () {
    if (this._refreshTimer !== null) {
      this.timers.clearTimeout(this._refreshTimer)
      this._refreshTimer = null
    }
  }

  _scheduleChannelRefresh (ch, peer) {
    const prev = this._channelTimers.get(ch)
    if (prev) this.timers.clearTimeout(prev)
    this._channelTimers.set(ch, this.timers.setTimeout(() => {
      this._channelTimers.delete(ch)
      this.bindChannel(peer, ch).catch((err) => { if (this.listenerCount('error') > 0) this.emit('error', err) })
    }, CHANNEL_REFRESH_MS))
  }

  close () {
    if (this.state === 'closed') return
    this.state = 'closed'
    this._clearRefreshTimer()
    for (const h of this._channelTimers.values()) this.timers.clearTimeout(h)
    this._channelTimers.clear()
    for (const entry of this._pendingTx.values()) {
      this.timers.clearTimeout(entry.timer)
      entry.reject(new Error('TurnClient closed'))
    }
    this._pendingTx.clear()
    if (this.socket) {
      try { this.socket.close() } catch {}
      this.socket = null
    }
    this.emit('close')
  }
}
