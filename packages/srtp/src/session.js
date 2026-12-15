import {
  SRTP_AEAD_AES_128_GCM,
  deriveSrtpSessionKeys,
  openSrtpRtcp,
  openSrtpRtp,
  sealSrtpRtcp,
  sealSrtpRtp
} from './kdf.js'
import { RTCP_HEADER_LENGTH, isRtcpPacket, parseRtpHeader } from './rtp.js'

export const MAX_TRACKED_SSRCS = 64
const REPLAY_WINDOW_SIZE = 64n
const REPLAY_WINDOW_MASK = (1n << REPLAY_WINDOW_SIZE) - 1n

export const DEFAULT_SRTP_TIMERS = {
  now: () => Date.now()
}

function estimateRoc (state, seq) {
  if (!state) return { roc: 0, index: BigInt(seq) }
  let v = state.roc
  if (state.sL < 32768) {
    if (seq - state.sL > 32768) {
      if (state.roc === 0) return null
      v = (state.roc - 1) >>> 0
    }
  } else if (state.sL - 32768 > seq) {
    v = (state.roc + 1) >>> 0
  }
  return { roc: v, index: (BigInt(v) << 16n) | BigInt(seq) }
}

function isAllowedByWindow (windowState, index) {
  if (!windowState) return true
  const delta = index - windowState.highest
  if (delta > 0n) return true
  const age = -delta
  if (age >= REPLAY_WINDOW_SIZE) return false
  return ((windowState.bitmap >> age) & 1n) === 0n
}

function commitWindow (map, maxEntries, ssrc, index, extra = null) {
  let entry = map.get(ssrc)
  if (!entry) {
    if (map.size >= maxEntries) {
      const oldest = map.keys().next().value
      map.delete(oldest)
    }
    entry = { highest: index, bitmap: 1n, roc: 0, sL: 0 }
    map.set(ssrc, entry)
  } else {
    const delta = index - entry.highest
    if (delta > 0n) {
      entry.bitmap = delta >= REPLAY_WINDOW_SIZE
        ? 1n
        : (((entry.bitmap << delta) | 1n) & REPLAY_WINDOW_MASK)
      entry.highest = index
    } else {
      entry.bitmap |= (1n << (-delta))
    }
  }
  if (extra) {
    if (extra.roc > entry.roc || (extra.roc === entry.roc && extra.seq > entry.sL)) {
      entry.roc = extra.roc
      entry.sL = extra.seq
    } else if (entry.bitmap === 1n && entry.highest === index) {
      entry.roc = extra.roc
      entry.sL = extra.seq
    }
  }
}

export class SrtpSession {
  constructor (options = {}) {
    const {
      profile = SRTP_AEAD_AES_128_GCM,
      localMasterKey = null,
      localMasterSalt = null,
      remoteMasterKey = localMasterKey,
      remoteMasterSalt = localMasterSalt,
      localSessionKeys = null,
      remoteSessionKeys = null,
      allowReplay = false,
      maxTrackedSsrcs = MAX_TRACKED_SSRCS,
      timers = DEFAULT_SRTP_TIMERS
    } = options

    if (!localSessionKeys && (!localMasterKey || !localMasterSalt)) {
      throw new TypeError('SrtpSession requires localMasterKey/localMasterSalt or localSessionKeys')
    }

    this.profile = profile
    this.allowReplay = Boolean(allowReplay)
    this.maxTrackedSsrcs = maxTrackedSsrcs
    this.timers = timers === DEFAULT_SRTP_TIMERS ? DEFAULT_SRTP_TIMERS : { ...DEFAULT_SRTP_TIMERS, ...timers }

    this.txKeys = localSessionKeys
      ? { profile, ...localSessionKeys }
      : deriveSrtpSessionKeys(profile, localMasterKey, localMasterSalt)
    this.rxKeys = remoteSessionKeys
      ? { profile, ...remoteSessionKeys }
      : deriveSrtpSessionKeys(profile, remoteMasterKey, remoteMasterSalt)

    this._txRtpState = new Map()
    this._rxRtpState = new Map()
    this._txRtcpIndex = new Map()
    this._rxRtcpState = new Map()
    this.lastActivityAt = 0
  }

  static fromDtls (dtlsSession, options = {}) {
    if (!dtlsSession || typeof dtlsSession.exportSrtpKeys !== 'function') {
      throw new TypeError('SrtpSession.fromDtls requires a connected DtlsSession')
    }
    const exported = dtlsSession.exportSrtpKeys()
    return new SrtpSession({
      profile: exported.profile,
      localMasterKey: exported.localMasterKey,
      localMasterSalt: exported.localMasterSalt,
      remoteMasterKey: exported.remoteMasterKey,
      remoteMasterSalt: exported.remoteMasterSalt,
      ...options
    })
  }

  _nextOutboundRoc (ssrc, seq) {
    let entry = this._txRtpState.get(ssrc)
    if (!entry) {
      if (this._txRtpState.size >= this.maxTrackedSsrcs) {
        this._txRtpState.delete(this._txRtpState.keys().next().value)
      }
      entry = { roc: 0, lastSeq: seq }
      this._txRtpState.set(ssrc, entry)
      return 0
    }
    if (seq < entry.lastSeq && (entry.lastSeq - seq) > 32768) {
      entry.roc = (entry.roc + 1) >>> 0
    }
    entry.lastSeq = seq
    return entry.roc
  }

  protectRtp (input) {
    if (!input) throw new TypeError('protectRtp requires an RTP packet')
    const buf = input instanceof Uint8Array ? input : new Uint8Array(input)
    const header = parseRtpHeader(buf)
    if (!header) throw new TypeError('Invalid RTP packet header')

    const roc = this._nextOutboundRoc(header.ssrc, header.sequenceNumber)
    const headerBytes = buf.subarray(0, header.headerLength)
    const plaintext = buf.subarray(header.headerLength)
    this.lastActivityAt = this.timers.now()
    return sealSrtpRtp(this.txKeys, headerBytes, plaintext, header.ssrc, roc, header.sequenceNumber)
  }

  unprotectRtp (input) {
    if (!input) return null
    const buf = input instanceof Uint8Array ? input : new Uint8Array(input)
    const header = parseRtpHeader(buf)
    if (!header) return null

    const rxState = this._rxRtpState.get(header.ssrc)
    const est = estimateRoc(rxState, header.sequenceNumber)
    if (!est) return null
    if (!this.allowReplay && !isAllowedByWindow(rxState, est.index)) return null

    const headerBytes = buf.subarray(0, header.headerLength)
    const bodyAndTag = buf.subarray(header.headerLength)
    const plain = openSrtpRtp(this.rxKeys, headerBytes, bodyAndTag, header.ssrc, est.roc, header.sequenceNumber)
    if (!plain) return null

    commitWindow(this._rxRtpState, this.maxTrackedSsrcs, header.ssrc, est.index, {
      roc: est.roc,
      seq: header.sequenceNumber
    })
    this.lastActivityAt = this.timers.now()
    return plain
  }

  protectRtcp (input) {
    if (!input) throw new TypeError('protectRtcp requires an RTCP packet')
    const buf = input instanceof Uint8Array ? input : new Uint8Array(input)
    if (buf.byteLength < RTCP_HEADER_LENGTH || !isRtcpPacket(buf)) {
      throw new TypeError('Invalid RTCP packet header')
    }
    const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength)
    const ssrc = dv.getUint32(4, false)
    if (!this._txRtcpIndex.has(ssrc) && this._txRtcpIndex.size >= this.maxTrackedSsrcs) {
      this._txRtcpIndex.delete(this._txRtcpIndex.keys().next().value)
    }
    const cur = this._txRtcpIndex.get(ssrc) ?? 0
    const srtcpIndex = cur & 0x7fffffff
    this._txRtcpIndex.set(ssrc, (srtcpIndex + 1) & 0x7fffffff)
    this.lastActivityAt = this.timers.now()
    return sealSrtpRtcp(this.txKeys, buf, ssrc, srtcpIndex)
  }

  unprotectRtcp (input) {
    if (!input) return null
    const buf = input instanceof Uint8Array ? input : new Uint8Array(input)
    if (buf.byteLength < RTCP_HEADER_LENGTH || !isRtcpPacket(buf)) return null

    const res = openSrtpRtcp(this.rxKeys, buf, (ssrc, indexBig) => {
      if (this.allowReplay) return true
      return isAllowedByWindow(this._rxRtcpState.get(ssrc), indexBig)
    })
    if (!res) return null

    commitWindow(this._rxRtcpState, this.maxTrackedSsrcs, res.ssrc, BigInt(res.index))
    this.lastActivityAt = this.timers.now()
    return res.packet
  }

  protect (packet) {
    return isRtcpPacket(packet) ? this.protectRtcp(packet) : this.protectRtp(packet)
  }

  unprotect (packet) {
    return isRtcpPacket(packet) ? this.unprotectRtcp(packet) : this.unprotectRtp(packet)
  }
}
