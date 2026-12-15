import crypto from 'node:crypto'
import { Buffer } from 'node:buffer'
import {
  STUN_BINDING_REQUEST,
  STUN_BINDING_RESPONSE,
  decodeStun,
  encodeStun,
  verifyMessageIntegrity
} from './codec.js'

export const MAX_PENDING_TX_IDS = 64

export const DEFAULT_ICE_TIMERS = {
  now: () => Date.now()
}

export class IceLiteAgent {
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
    this.tieBreaker = crypto.randomBytes(8).readBigUInt64BE(0)
    this._pendingTxIds = new Set()
  }

  setRemoteCredentials ({ remoteUfrag, remotePwd = null }) {
    if (remoteUfrag) this.remoteUfrag = remoteUfrag
    if (remotePwd) this.remotePwd = remotePwd
  }

  buildBindingRequest ({ useCandidate = true, priority = 0x7effffff } = {}) {
    if (!this.remoteUfrag || !this.remotePwd) {
      throw new Error('Cannot build STUN Binding Request without remote ICE credentials')
    }
    const transactionId = crypto.randomBytes(12)
    const txHex = Buffer.from(transactionId).toString('hex')
    if (!this._pendingTxIds.has(txHex) && this._pendingTxIds.size >= this.maxPendingTxIds) {
      const oldest = this._pendingTxIds.values().next().value
      this._pendingTxIds.delete(oldest)
    }
    this._pendingTxIds.add(txHex)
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

  _latchPeer (rinfo, nominated) {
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
      const txHex = Buffer.from(msg.transactionId).toString('hex')
      if (!this._pendingTxIds.has(txHex)) return null
      if (!verifyMessageIntegrity(buf, this.remotePwd, msg.messageIntegrityOffset)) {
        return null
      }
      this._pendingTxIds.delete(txHex)
      this._latchPeer(rinfo, true)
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

    this._latchPeer(rinfo, Boolean(msg.attributes.useCandidate))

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
}
