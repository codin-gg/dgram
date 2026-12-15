import crypto from 'node:crypto'
import {
  STUN_BINDING_REQUEST,
  STUN_BINDING_RESPONSE,
  decodeStun,
  encodeStun,
  stunTxKey,
  verifyMessageIntegrity
} from './codec.js'

export const MAX_PENDING_TX_IDS = 64

export const DEFAULT_ICE_TIMERS = {
  now: () => Date.now()
}

export class IceLiteAgent {
  #pendingTxIds = new Set()

  constructor (options) {
    const {
      localUfrag,
      localPwd,
      remoteUfrag = null,
      remotePwd = null,
      requireFingerprint = true,
      maxPendingTxIds = MAX_PENDING_TX_IDS,
      timers = DEFAULT_ICE_TIMERS,
      onPeerSelected = null
    } = options || {}

    if (!localUfrag || !localPwd) {
      throw new TypeError('IceLiteAgent requires localUfrag and localPwd')
    }

    this.localUfrag = localUfrag
    this.localPwd = localPwd
    this.remoteUfrag = remoteUfrag
    this.remotePwd = remotePwd
    this.requireFingerprint = requireFingerprint
    this.maxPendingTxIds = maxPendingTxIds
    this.timers = timers === DEFAULT_ICE_TIMERS ? DEFAULT_ICE_TIMERS : { ...DEFAULT_ICE_TIMERS, ...timers }
    this.onPeerSelected = onPeerSelected

    this.selectedPeer = null
    this.nominated = false
    this.lastConsentAt = 0
    this.tieBreaker = new DataView(crypto.getRandomValues(new Uint8Array(8)).buffer).getBigUint64(0, false)
  }

  get pendingTxCount () {
    return this.#pendingTxIds.size
  }

  setRemoteCredentials ({ remoteUfrag, remotePwd = null }) {
    if (remoteUfrag) this.remoteUfrag = remoteUfrag
    if (remotePwd) this.remotePwd = remotePwd
  }

  buildBindingRequest ({ useCandidate = true, priority = 0x7effffff } = {}) {
    if (!this.remoteUfrag || !this.remotePwd) {
      throw new Error('Cannot build STUN Binding Request without remote ICE credentials')
    }
    const transactionId = crypto.getRandomValues(new Uint8Array(12))
    const txKey = stunTxKey(transactionId)
    if (!this.#pendingTxIds.has(txKey) && this.#pendingTxIds.size >= this.maxPendingTxIds) {
      const oldest = this.#pendingTxIds.values().next().value
      this.#pendingTxIds.delete(oldest)
    }
    this.#pendingTxIds.add(txKey)
    return encodeStun({
      type: STUN_BINDING_REQUEST,
      transactionId,
      attributes: {
        username: `${this.remoteUfrag}:${this.localUfrag}`,
        priority,
        iceControlling: this.tieBreaker,
        useCandidate
      },
      integrityKey: this.remotePwd,
      fingerprint: true
    })
  }

  #latchPeer (rinfo, nominated) {
    const prev = this.selectedPeer
    const changed = !prev || prev.address !== rinfo.address || prev.port !== rinfo.port
    if (!prev || nominated) {
      this.selectedPeer = {
        address: rinfo.address,
        port: rinfo.port,
        family: rinfo.family || (rinfo.address.includes(':') ? 'IPv6' : 'IPv4')
      }
      if (nominated) this.nominated = true
      if (changed && typeof this.onPeerSelected === 'function') {
        this.onPeerSelected(this.selectedPeer)
      }
    }
    this.lastConsentAt = this.timers.now()
  }

  handlePacket (buf, rinfo) {
    const msg = decodeStun(buf)
    if (!msg) return null

    if (this.requireFingerprint && !msg.hasFingerprint) return null
    if (msg.hasFingerprint && !msg.fingerprintValid) return null

    if (msg.type === STUN_BINDING_RESPONSE) {
      if (!this.remotePwd || !msg.hasMessageIntegrity) return null
      const txKey = stunTxKey(msg.transactionId)
      if (!this.#pendingTxIds.has(txKey)) return null
      if (!verifyMessageIntegrity(buf, this.remotePwd, msg.messageIntegrityOffset)) {
        return null
      }
      this.#pendingTxIds.delete(txKey)
      this.#latchPeer(rinfo, true)
      return null
    }

    if (msg.type !== STUN_BINDING_REQUEST) return null
    if (!msg.hasMessageIntegrity) return null

    const username = msg.attributes.username
    if (typeof username !== 'string') return null

    if (this.remoteUfrag) {
      if (username !== `${this.localUfrag}:${this.remoteUfrag}`) return null
    } else {
      const prefix = `${this.localUfrag}:`
      if (!username.startsWith(prefix) || username.length <= prefix.length) return null
    }

    if (!verifyMessageIntegrity(buf, this.localPwd, msg.messageIntegrityOffset)) {
      return null
    }

    this.#latchPeer(rinfo, Boolean(msg.attributes.useCandidate))

    return encodeStun({
      type: STUN_BINDING_RESPONSE,
      transactionId: msg.transactionId,
      attributes: {
        xorMappedAddress: {
          address: rinfo.address,
          port: rinfo.port,
          family: rinfo.family
        }
      },
      integrityKey: this.localPwd,
      fingerprint: true
    })
  }

  close () {
    this.#pendingTxIds.clear()
  }

  [Symbol.dispose] () {
    this.close()
  }
}
