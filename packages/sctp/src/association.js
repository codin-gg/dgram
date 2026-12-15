import crypto from 'node:crypto'
import { EventEmitter } from 'node:events'
import { Buffer } from 'node:buffer'
import {
  CHUNK_ABORT,
  CHUNK_COOKIE_ACK,
  CHUNK_COOKIE_ECHO,
  CHUNK_DATA,
  CHUNK_HEARTBEAT,
  CHUNK_HEARTBEAT_ACK,
  CHUNK_INIT,
  CHUNK_INIT_ACK,
  CHUNK_RECONFIG,
  CHUNK_SACK,
  CHUNK_SHUTDOWN,
  CHUNK_SHUTDOWN_ACK,
  CHUNK_SHUTDOWN_COMPLETE,
  DATA_FLAG_BEGIN,
  DATA_FLAG_END,
  DATA_FLAG_UNORDERED,
  PARAM_INCOMING_SSN_RESET_REQ,
  PARAM_OUTGOING_SSN_RESET_REQ,
  PARAM_RECONFIG_RESPONSE,
  RECONFIG_SUCCESS_PERFORMED,
  decodeSctpPacket,
  encodeDataChunk,
  encodeInitChunk,
  encodeOutgoingSsnResetChunk,
  encodeReconfigResponseChunk,
  encodeSackChunk,
  encodeSctpPacket,
  wrapChunk
} from './chunks.js'

export function tsnLt (a, b) {
  return (((a - b) >>> 0) & 0x80000000) !== 0
}

export function tsnLte (a, b) {
  return (a >>> 0) === (b >>> 0) || tsnLt(a, b)
}

export function tsnAdd (a, delta) {
  return (a + delta) >>> 0
}

function randomNonZeroU32 () {
  let v = 0
  while (v === 0) {
    v = crypto.randomBytes(4).readUInt32BE(0)
  }
  return v
}

export class SctpAssociation extends EventEmitter {
  constructor (options) {
    super()
    const {
      isDtlsClient = true,
      localPort = 5000,
      remotePort = 5000,
      maxPayloadSize = 1024,
      maxInFlightChunks = 32,
      rtoMs = 200,
      maxRetransmits = 8,
      sendPacket
    } = options || {}

    if (typeof sendPacket !== 'function') {
      throw new TypeError('SctpAssociation requires a sendPacket(Uint8Array) callback')
    }

    this.isDtlsClient = isDtlsClient
    this.localPort = localPort
    this.remotePort = remotePort
    this.maxPayloadSize = maxPayloadSize
    this.maxInFlightChunks = maxInFlightChunks
    this.rtoMs = rtoMs
    this.maxRetransmits = maxRetransmits
    this.sendPacket = sendPacket

    this.state = 'closed'
    this.localTag = randomNonZeroU32()
    this.remoteTag = 0
    this.localInitialTsn = randomNonZeroU32()
    this.nextTsn = this.localInitialTsn
    this.cumulativeTsnAck = 0
    this.peerInitialTsn = 0

    this.cookieSecret = crypto.randomBytes(32)
    this._nextAutoStreamId = isDtlsClient ? 0 : 1
    this._reservedStreams = new Set()

    this._streamNextSsnOut = new Map()
    this._streamOrderedIn = new Map() // streamId -> { nextSsn, queue: Map<ssn, msg> }

    // Outbound pacing & retransmission
    this._outboundQueue = []
    this._inFlight = new Map() // tsn -> { chunkBytes, streamId, userBytes, gapReports, ackedByGap }
    this._bufferedByStream = new Map()

    // Inbound TSN tracking & reassembly
    this._receivedChunks = new Map() // tsn -> decoded DataChunk
    this._deliveredAboveCumAck = new Set()

    // RFC 6525 Stream Reset sequence numbers (initialized to Initial TSNs!)
    this._localReconfigReqSeq = this.localInitialTsn
    this._lastPeerReconfigReqSeq = 0
    this._pendingIncomingResets = []
    this._localClosingStreams = new Set()
    this._pendingStreamResets = new Set()

    this._handshakeTimer = null
    this._handshakeRetries = 0
    this._handshakeChunk = null
    this._rtxTimer = null
    this._rtxRetries = 0
  }

  reserveStreamId (streamId) {
    this._reservedStreams.add(streamId)
  }

  allocateStreamId () {
    while (this._reservedStreams.has(this._nextAutoStreamId)) {
      this._nextAutoStreamId += 2
    }
    const id = this._nextAutoStreamId
    this._reservedStreams.add(id)
    this._nextAutoStreamId += 2
    return id
  }

  getBufferedAmount (streamId) {
    return this._bufferedByStream.get(streamId) || 0
  }

  start () {
    if (this.state !== 'closed') return
    this.state = 'cookie-wait'
    const initChunk = encodeInitChunk({
      isAck: false,
      initiateTag: this.localTag,
      initialTsn: this.localInitialTsn
    })
    this._sendHandshakeWithRetry(0, initChunk)
  }

  close () {
    if (this.state === 'closed') return
    this._clearTimers()
    if (this.state === 'established' && this.remoteTag !== 0) {
      const body = Buffer.alloc(4)
      body.writeUInt32BE(this.cumulativeTsnAck >>> 0, 0)
      this._sendChunks([wrapChunk(CHUNK_SHUTDOWN, 0, body)])
    }
    this.state = 'closed'
    this.emit('close')
  }

  sendMessage (streamId, ppid, payload, { ordered = true, userByteLength = payload.byteLength } = {}) {
    if (this.state === 'closed') {
      throw new Error('Cannot send message on closed SCTP association')
    }
    const data = payload instanceof Uint8Array ? payload : new Uint8Array(payload)
    if (data.length === 0) {
      throw new TypeError('SCTP DATA chunk userData must be at least 1 byte (use PPID 56/57 for empty)')
    }

    let streamSeq = 0
    if (ordered) {
      streamSeq = this._streamNextSsnOut.get(streamId) || 0
      this._streamNextSsnOut.set(streamId, (streamSeq + 1) & 0xffff)
    }

    const totalChunks = Math.ceil(data.length / this.maxPayloadSize)
    let offset = 0
    for (let idx = 0; idx < totalChunks; idx++) {
      const end = Math.min(offset + this.maxPayloadSize, data.length)
      let flags = ordered ? 0 : DATA_FLAG_UNORDERED
      if (idx === 0) flags |= DATA_FLAG_BEGIN
      if (idx === totalChunks - 1) flags |= DATA_FLAG_END

      const chunkUserBytes = idx === totalChunks - 1 ? userByteLength : 0
      this._outboundQueue.push({
        streamId,
        streamSeq,
        ppid,
        flags,
        slice: data.subarray(offset, end),
        userBytes: chunkUserBytes
      })
      offset = end
    }

    const prevBuffered = this.getBufferedAmount(streamId)
    this._bufferedByStream.set(streamId, prevBuffered + userByteLength)

    if (this.state === 'established') {
      this._flushOutbound()
    }
  }

  resetStream (streamId) {
    if (this._localClosingStreams.has(streamId)) return
    this._localClosingStreams.add(streamId)
    this._pendingStreamResets.add(streamId)
    if (this.state === 'established') {
      this._flushPendingStreamResets()
    }
  }

  handlePacket (bytes) {
    const pkt = decodeSctpPacket(bytes)
    if (!pkt) return

    let sawData = false
    const replyChunks = []

    for (const chunk of pkt.chunks) {
      if (chunk.type === CHUNK_INIT) {
        if (pkt.verificationTag !== 0) continue
        this.remotePort = pkt.srcPort
        const cookie = this._createSignedCookie(chunk.initiateTag, chunk.initialTsn)
        const initAck = encodeInitChunk({
          isAck: true,
          initiateTag: this.localTag,
          initialTsn: this.localInitialTsn,
          stateCookie: cookie
        })
        this._sendRawPacket(chunk.initiateTag, [initAck])
      } else if (chunk.type === CHUNK_INIT_ACK) {
        if (pkt.verificationTag !== this.localTag || !chunk.stateCookie) continue
        this.remoteTag = chunk.initiateTag
        this.peerInitialTsn = chunk.initialTsn
        this.cumulativeTsnAck = tsnAdd(chunk.initialTsn, -1)
        this._lastPeerReconfigReqSeq = tsnAdd(chunk.initialTsn, -1)
        this.state = 'cookie-echoed'
        const cookieEcho = wrapChunk(CHUNK_COOKIE_ECHO, 0, chunk.stateCookie)
        this._sendHandshakeWithRetry(this.remoteTag, cookieEcho)
      } else if (chunk.type === CHUNK_COOKIE_ECHO) {
        const parsedCookie = this._verifySignedCookie(chunk.cookie)
        if (!parsedCookie) continue
        this._clearHandshakeTimer()
        this.remoteTag = parsedCookie.peerTag
        this.peerInitialTsn = parsedCookie.peerInitialTsn
        this.cumulativeTsnAck = tsnAdd(parsedCookie.peerInitialTsn, -1)
        this._lastPeerReconfigReqSeq = tsnAdd(parsedCookie.peerInitialTsn, -1)
        replyChunks.push(wrapChunk(CHUNK_COOKIE_ACK, 0, new Uint8Array(0)))
        if (this.state !== 'established') {
          this.state = 'established'
          this.emit('connect')
        }
      } else if (chunk.type === CHUNK_COOKIE_ACK) {
        if (pkt.verificationTag !== this.localTag) continue
        this._clearHandshakeTimer()
        if (this.state !== 'established') {
          this.state = 'established'
          this.emit('connect')
        }
      } else if (chunk.type === CHUNK_HEARTBEAT) {
        replyChunks.push(wrapChunk(CHUNK_HEARTBEAT_ACK, 0, chunk.info))
      } else if (chunk.type === CHUNK_SHUTDOWN) {
        replyChunks.push(wrapChunk(CHUNK_SHUTDOWN_ACK, 0, new Uint8Array(0)))
        this._clearTimers()
        this.state = 'closed'
        this.emit('close')
      } else if (chunk.type === CHUNK_SHUTDOWN_ACK) {
        replyChunks.push(wrapChunk(CHUNK_SHUTDOWN_COMPLETE, 0, new Uint8Array(0)))
        this._clearTimers()
        this.state = 'closed'
        this.emit('close')
      } else if (chunk.type === CHUNK_ABORT || chunk.type === CHUNK_SHUTDOWN_COMPLETE) {
        this._clearTimers()
        this.state = 'closed'
        this.emit('close')
      } else if (chunk.type === CHUNK_DATA) {
        if (pkt.verificationTag !== this.localTag) continue
        sawData = true
        this._onDataChunk(chunk)
      } else if (chunk.type === CHUNK_SACK) {
        if (pkt.verificationTag !== this.localTag) continue
        this._onSackChunk(chunk)
      } else if (chunk.type === CHUNK_RECONFIG) {
        if (pkt.verificationTag !== this.localTag) continue
        this._onReconfigChunk(chunk, replyChunks)
      }
    }

    if (sawData) {
      this._deliverReadyMessages()
      this._processDeferredIncomingResets(replyChunks)
      replyChunks.unshift(this._buildSackChunk())
    }

    if (replyChunks.length > 0 && this.remoteTag !== 0) {
      this._sendChunks(replyChunks)
    }

    if (this.state === 'established') {
      this._flushOutbound()
      this._flushPendingStreamResets()
    }
  }

  _createSignedCookie (peerTag, peerInitialTsn) {
    const payload = Buffer.alloc(16)
    payload.writeUInt32BE(peerTag >>> 0, 0)
    payload.writeUInt32BE(peerInitialTsn >>> 0, 4)
    payload.writeUInt32BE(this.localTag >>> 0, 8)
    payload.writeUInt32BE(this.localInitialTsn >>> 0, 12)
    const mac = crypto.createHmac('sha256', this.cookieSecret).update(payload).digest()
    return Buffer.concat([payload, mac])
  }

  _verifySignedCookie (cookie) {
    if (!cookie || cookie.length !== 48) return null
    const payload = cookie.subarray(0, 16)
    const mac = cookie.subarray(16, 48)
    const expected = crypto.createHmac('sha256', this.cookieSecret).update(payload).digest()
    if (!crypto.timingSafeEqual(mac, expected)) return null
    const view = Buffer.from(payload.buffer, payload.byteOffset, payload.byteLength)
    const localTag = view.readUInt32BE(8)
    if (localTag !== this.localTag) return null
    return {
      peerTag: view.readUInt32BE(0),
      peerInitialTsn: view.readUInt32BE(4)
    }
  }

  _onDataChunk (chunk) {
    if (tsnLte(chunk.tsn, this.cumulativeTsnAck)) return
    if (this._receivedChunks.has(chunk.tsn) || this._deliveredAboveCumAck.has(chunk.tsn)) return

    this._receivedChunks.set(chunk.tsn, chunk)

    while (true) {
      const next = tsnAdd(this.cumulativeTsnAck, 1)
      if (this._receivedChunks.has(next) || this._deliveredAboveCumAck.has(next)) {
        this._deliveredAboveCumAck.delete(next)
        this.cumulativeTsnAck = next
      } else {
        break
      }
    }
  }

  _deliverReadyMessages () {
    // Scan received chunks in TSN order relative to peerInitialTsn / cumulativeTsnAck
    const entries = Array.from(this._receivedChunks.values())
    entries.sort((a, b) => (a.tsn === b.tsn ? 0 : tsnLt(a.tsn, b.tsn) ? -1 : 1))

    for (const startChunk of entries) {
      if (!this._receivedChunks.has(startChunk.tsn)) continue
      if (!startChunk.begin) continue

      // Walk contiguous TSNs until end flag
      const parts = [startChunk]
      let complete = startChunk.end
      let curTsn = startChunk.tsn

      while (!complete) {
        curTsn = tsnAdd(curTsn, 1)
        const nextChunk = this._receivedChunks.get(curTsn)
        if (!nextChunk || nextChunk.begin || nextChunk.streamId !== startChunk.streamId) {
          break
        }
        parts.push(nextChunk)
        if (nextChunk.end) complete = true
      }

      if (!complete) continue

      const payload = parts.length === 1
        ? parts[0].userData
        : new Uint8Array(Buffer.concat(parts.map((p) => p.userData)))

      for (const p of parts) {
        this._receivedChunks.delete(p.tsn)
        if (!tsnLte(p.tsn, this.cumulativeTsnAck)) {
          this._deliveredAboveCumAck.add(p.tsn)
        }
      }

      if (startChunk.unordered) {
        this.emit('message', {
          streamId: startChunk.streamId,
          ppid: startChunk.ppid,
          payload,
          unordered: true
        })
      } else {
        let st = this._streamOrderedIn.get(startChunk.streamId)
        if (!st) {
          st = { nextSsn: 0, queue: new Map() }
          this._streamOrderedIn.set(startChunk.streamId, st)
        }
        st.queue.set(startChunk.streamSeq, {
          streamId: startChunk.streamId,
          ppid: startChunk.ppid,
          payload,
          unordered: false
        })
        while (st.queue.has(st.nextSsn)) {
          const msg = st.queue.get(st.nextSsn)
          st.queue.delete(st.nextSsn)
          st.nextSsn = (st.nextSsn + 1) & 0xffff
          this.emit('message', msg)
        }
      }
    }
  }

  _buildSackChunk () {
    const above = []
    for (const tsn of this._receivedChunks.keys()) {
      if (!tsnLte(tsn, this.cumulativeTsnAck)) above.push(tsn)
    }
    for (const tsn of this._deliveredAboveCumAck) {
      if (!tsnLte(tsn, this.cumulativeTsnAck)) above.push(tsn)
    }

    const offsets = above
      .map((t) => (t - this.cumulativeTsnAck) >>> 0)
      .filter((d) => d >= 1 && d <= 0xffff)
      .sort((a, b) => a - b)

    const gapAckBlocks = []
    for (const d of offsets) {
      const last = gapAckBlocks[gapAckBlocks.length - 1]
      if (!last || d > last[1] + 1) {
        gapAckBlocks.push([d, d])
      } else if (d === last[1] + 1) {
        last[1] = d
      }
    }

    return encodeSackChunk({
      cumulativeTsnAck: this.cumulativeTsnAck,
      gapAckBlocks: gapAckBlocks.slice(0, 32)
    })
  }

  _onSackChunk (sack) {
    let freedAny = false
    const drainedStreams = new Set()

    const releaseEntry = (tsn, entry) => {
      this._inFlight.delete(tsn)
      freedAny = true
      if (entry.userBytes > 0) {
        const cur = this.getBufferedAmount(entry.streamId)
        const next = Math.max(0, cur - entry.userBytes)
        this._bufferedByStream.set(entry.streamId, next)
        drainedStreams.add(entry.streamId)
      }
    }

    for (const [tsn, entry] of this._inFlight) {
      if (tsnLte(tsn, sack.cumulativeTsnAck)) {
        releaseEntry(tsn, entry)
      }
    }

    let highestAcked = sack.cumulativeTsnAck
    for (const [startOff, endOff] of sack.gapAckBlocks) {
      const endTsn = tsnAdd(sack.cumulativeTsnAck, endOff)
      if (tsnLt(highestAcked, endTsn)) highestAcked = endTsn
      for (let d = startOff; d <= endOff; d++) {
        const gTsn = tsnAdd(sack.cumulativeTsnAck, d)
        const entry = this._inFlight.get(gTsn)
        if (entry) entry.ackedByGap = true
      }
    }

    // RFC 4960 Section 7.2.4 Fast Retransmit on 3 missing reports below highest gap-acked TSN
    const fastRtxChunks = []
    for (const [tsn, entry] of this._inFlight) {
      if (!entry.ackedByGap && tsnLt(tsn, highestAcked)) {
        entry.gapReports++
        if (entry.gapReports === 3) {
          fastRtxChunks.push(entry.chunkBytes)
        }
      }
    }
    if (fastRtxChunks.length > 0) {
      this._sendChunksBatched(fastRtxChunks)
    }

    if (this._inFlight.size === 0) {
      this._clearRtxTimer()
    } else if (freedAny) {
      this._rtxRetries = 0
      this._armRtxTimer()
    }

    for (const streamId of drainedStreams) {
      this.emit('bufferedamountchange', {
        streamId,
        bufferedAmount: this.getBufferedAmount(streamId)
      })
    }
  }

  _onReconfigChunk (chunk, replyChunks) {
    for (const param of chunk.params) {
      if (param.paramType === PARAM_OUTGOING_SSN_RESET_REQ) {
        this._lastPeerReconfigReqSeq = param.reconfigRequestSeq
        if (tsnLte(param.sendNextTsn, this.cumulativeTsnAck)) {
          this._applyIncomingStreamReset(param, replyChunks)
        } else {
          this._pendingIncomingResets.push(param)
        }
      } else if (param.paramType === PARAM_INCOMING_SSN_RESET_REQ) {
        this._lastPeerReconfigReqSeq = param.reconfigRequestSeq
        replyChunks.push(
          encodeReconfigResponseChunk({
            reconfigResponseSeq: param.reconfigRequestSeq,
            result: RECONFIG_SUCCESS_PERFORMED
          })
        )
        for (const sid of param.streams) {
          this.resetStream(sid)
        }
      } else if (param.paramType === PARAM_RECONFIG_RESPONSE) {
        // Outgoing stream reset acknowledged by peer
        for (const sid of this._localClosingStreams) {
          this._streamNextSsnOut.set(sid, 0)
        }
      }
    }
  }

  _processDeferredIncomingResets (replyChunks) {
    if (this._pendingIncomingResets.length === 0) return
    const remaining = []
    for (const req of this._pendingIncomingResets) {
      if (tsnLte(req.sendNextTsn, this.cumulativeTsnAck)) {
        this._applyIncomingStreamReset(req, replyChunks)
      } else {
        remaining.push(req)
      }
    }
    this._pendingIncomingResets = remaining
  }

  _applyIncomingStreamReset (param, replyChunks) {
    replyChunks.push(
      encodeReconfigResponseChunk({
        reconfigResponseSeq: param.reconfigRequestSeq,
        result: RECONFIG_SUCCESS_PERFORMED
      })
    )
    for (const sid of param.streams) {
      this._streamOrderedIn.set(sid, { nextSsn: 0, queue: new Map() })
      // RFC 8831 Section 6.7: complete bi-directional WebRTC DataChannel reset
      this.resetStream(sid)
      this.emit('streamreset', sid)
    }
  }

  _flushPendingStreamResets () {
    if (this._pendingStreamResets.size === 0 || this.state !== 'established') return
    const readyStreams = []
    for (const sid of this._pendingStreamResets) {
      const hasQueued = this._outboundQueue.some((item) => item.streamId === sid)
      if (!hasQueued) {
        readyStreams.push(sid)
      }
    }
    if (readyStreams.length === 0) return

    for (const sid of readyStreams) this._pendingStreamResets.delete(sid)
    const reqSeq = this._localReconfigReqSeq
    this._localReconfigReqSeq = tsnAdd(this._localReconfigReqSeq, 1)
    const lastAssignedTsn = tsnAdd(this.nextTsn, -1)

    const reconfigChunk = encodeOutgoingSsnResetChunk({
      reconfigRequestSeq: reqSeq,
      reconfigResponseSeq: this._lastPeerReconfigReqSeq,
      sendNextTsn: lastAssignedTsn,
      streams: readyStreams
    })
    this._sendChunks([reconfigChunk])
  }

  _flushOutbound () {
    if (this.state !== 'established' || this._outboundQueue.length === 0) return
    const toSend = []

    while (this._outboundQueue.length > 0 && this._inFlight.size < this.maxInFlightChunks) {
      const item = this._outboundQueue.shift()
      const tsn = this.nextTsn
      this.nextTsn = tsnAdd(this.nextTsn, 1)

      const chunkBytes = encodeDataChunk({
        tsn,
        streamId: item.streamId,
        streamSeq: item.streamSeq,
        ppid: item.ppid,
        userData: item.slice,
        flags: item.flags
      })

      this._inFlight.set(tsn, {
        chunkBytes,
        streamId: item.streamId,
        userBytes: item.userBytes,
        gapReports: 0,
        ackedByGap: false
      })
      toSend.push(chunkBytes)
    }

    if (toSend.length > 0) {
      this._sendChunksBatched(toSend)
      if (this._rtxTimer === null) {
        this._rtxRetries = 0
        this._armRtxTimer()
      }
    }
  }

  _sendChunksBatched (chunks) {
    // One chunk per SCTP packet when chunk approaches MTU, or bundle small chunks <= 1100B
    let batch = []
    let bytes = 12
    for (const c of chunks) {
      if (batch.length > 0 && bytes + c.length > 1100) {
        this._sendChunks(batch)
        batch = []
        bytes = 12
      }
      batch.push(c)
      bytes += c.length
    }
    if (batch.length > 0) {
      this._sendChunks(batch)
    }
  }

  _sendChunks (chunks) {
    this._sendRawPacket(this.remoteTag, chunks)
  }

  _sendRawPacket (verificationTag, chunks) {
    const pkt = encodeSctpPacket({
      srcPort: this.localPort,
      dstPort: this.remotePort,
      verificationTag,
      chunks
    })
    this.sendPacket(pkt)
  }

  _sendHandshakeWithRetry (vtag, chunk) {
    this._clearHandshakeTimer()
    this._handshakeChunk = { vtag, chunk }
    this._handshakeRetries = 0
    this._sendRawPacket(vtag, [chunk])
    this._armHandshakeTimer()
  }

  _armHandshakeTimer () {
    const delay = this.rtoMs * Math.min(8, 1 << this._handshakeRetries)
    this._handshakeTimer = setTimeout(() => {
      if (!this._handshakeChunk || this.state === 'established' || this.state === 'closed') return
      if (this._handshakeRetries >= this.maxRetransmits) {
        this.state = 'closed'
        if (this.listenerCount('error') > 0) {
          this.emit('error', new Error('SCTP association handshake timed out'))
        }
        return
      }
      this._handshakeRetries++
      this._sendRawPacket(this._handshakeChunk.vtag, [this._handshakeChunk.chunk])
      this._armHandshakeTimer()
    }, delay)
    this._handshakeTimer.unref?.()
  }

  _armRtxTimer () {
    this._clearRtxTimer()
    const delay = this.rtoMs * Math.min(8, 1 << this._rtxRetries)
    this._rtxTimer = setTimeout(() => {
      if (this.state !== 'established' || this._inFlight.size === 0) return
      if (this._rtxRetries >= this.maxRetransmits) {
        this.state = 'closed'
        if (this.listenerCount('error') > 0) {
          this.emit('error', new Error('SCTP data retransmission timed out'))
        }
        return
      }
      this._rtxRetries++
      const unacked = []
      for (const entry of this._inFlight.values()) {
        if (!entry.ackedByGap) unacked.push(entry.chunkBytes)
      }
      if (unacked.length > 0) {
        this._sendChunksBatched(unacked)
      }
      this._armRtxTimer()
    }, delay)
    this._rtxTimer.unref?.()
  }

  _clearHandshakeTimer () {
    if (this._handshakeTimer !== null) {
      clearTimeout(this._handshakeTimer)
      this._handshakeTimer = null
    }
    this._handshakeChunk = null
  }

  _clearRtxTimer () {
    if (this._rtxTimer !== null) {
      clearTimeout(this._rtxTimer)
      this._rtxTimer = null
    }
  }

  _clearTimers () {
    this._clearHandshakeTimer()
    this._clearRtxTimer()
  }
}
