import {
  DATA_FLAG_BEGIN,
  DATA_FLAG_END,
  DATA_FLAG_UNORDERED,
  encodeDataChunk
} from './chunks.js'
import { tsnAdd, tsnLt, tsnLte } from './reassembly.js'

export const DEFAULT_SCTP_TIMERS = {
  now: () => Date.now(),
  setTimeout: (fn, ms) => {
    const handle = setTimeout(fn, ms)
    handle?.unref?.()
    return handle
  },
  clearTimeout: (handle) => clearTimeout(handle)
}

export class SctpOutboundController {
  #ctx
  #handshakeTimer = null
  #handshakeRetries = 0
  #handshakeChunk = null
  #rtxTimer = null
  #rtxRetries = 0

  constructor (ctx) {
    this.#ctx = ctx
    this.assoc = ctx.assoc
    this.streamNextSsnOut = new Map()
    this.outboundQueue = []
    this.inFlight = new Map()
    this.bufferedByStream = new Map()
  }

  getBufferedAmount (streamId) {
    return this.bufferedByStream.get(streamId) || 0
  }

  resetOutboundStream (streamId) {
    this.streamNextSsnOut.set(streamId, 0)
  }

  hasQueuedForStream (streamId) {
    return this.outboundQueue.some((item) => item.streamId === streamId)
  }

  enqueueMessage (streamId, ppid, data, { ordered = true, userByteLength = data.byteLength } = {}) {
    let streamSeq = 0
    if (ordered) {
      streamSeq = this.streamNextSsnOut.get(streamId) || 0
      this.streamNextSsnOut.set(streamId, (streamSeq + 1) & 0xffff)
    }

    const totalChunks = Math.ceil(data.byteLength / this.assoc.maxPayloadSize)
    let remainingUserBytes = userByteLength
    let offset = 0
    for (let idx = 0; idx < totalChunks; idx++) {
      const end = Math.min(offset + this.assoc.maxPayloadSize, data.byteLength)
      let flags = ordered ? 0 : DATA_FLAG_UNORDERED
      if (idx === 0) flags |= DATA_FLAG_BEGIN
      if (idx === totalChunks - 1) flags |= DATA_FLAG_END

      const slice = data.subarray(offset, end)
      const chunkUserBytes = idx === totalChunks - 1
        ? remainingUserBytes
        : Math.min(remainingUserBytes, slice.byteLength)
      remainingUserBytes -= chunkUserBytes

      this.outboundQueue.push({
        streamId,
        streamSeq,
        ppid,
        flags,
        slice,
        userBytes: chunkUserBytes
      })
      offset = end
    }

    this.bufferedByStream.set(streamId, this.getBufferedAmount(streamId) + userByteLength)
    if (this.assoc.state === 'established') {
      this.flush()
    }
  }

  onSackChunk (sack) {
    let freedAny = false
    const drainedStreams = new Set()

    for (const [tsn, entry] of this.inFlight) {
      if (tsnLte(tsn, sack.cumulativeTsnAck)) {
        this.inFlight.delete(tsn)
        freedAny = true
        if (entry.userBytes > 0) {
          const next = Math.max(0, this.getBufferedAmount(entry.streamId) - entry.userBytes)
          this.bufferedByStream.set(entry.streamId, next)
          drainedStreams.add(entry.streamId)
        }
      }
    }

    let highestAcked = sack.cumulativeTsnAck
    for (const [startOff, endOff] of sack.gapAckBlocks) {
      const endTsn = tsnAdd(sack.cumulativeTsnAck, endOff)
      if (tsnLt(highestAcked, endTsn)) highestAcked = endTsn
      for (let d = startOff; d <= endOff; d++) {
        const entry = this.inFlight.get(tsnAdd(sack.cumulativeTsnAck, d))
        if (entry) entry.ackedByGap = true
      }
    }

    const fastRtxChunks = []
    for (const [tsn, entry] of this.inFlight) {
      if (!entry.ackedByGap && tsnLt(tsn, highestAcked)) {
        entry.gapReports++
        if (entry.gapReports === 3) fastRtxChunks.push(entry.chunkBytes)
      }
    }
    if (fastRtxChunks.length > 0) this.sendChunksBatched(fastRtxChunks)

    if (this.inFlight.size === 0) {
      this.clearRtxTimer()
    } else if (freedAny) {
      this.#rtxRetries = 0
      this.#armRtxTimer()
    }

    for (const streamId of drainedStreams) {
      this.assoc.emit('bufferedamountchange', {
        streamId,
        bufferedAmount: this.getBufferedAmount(streamId)
      })
    }
  }

  flush () {
    if (this.assoc.state !== 'established' || this.outboundQueue.length === 0) return
    const toSend = []

    while (this.outboundQueue.length > 0 && this.inFlight.size < this.assoc.maxInFlightChunks) {
      const item = this.outboundQueue.shift()
      const tsn = this.assoc.nextTsn
      this.assoc.nextTsn = tsnAdd(this.assoc.nextTsn, 1)
      const chunkBytes = encodeDataChunk({
        tsn,
        streamId: item.streamId,
        streamSeq: item.streamSeq,
        ppid: item.ppid,
        userData: item.slice,
        flags: item.flags
      })
      this.inFlight.set(tsn, {
        chunkBytes,
        streamId: item.streamId,
        userBytes: item.userBytes,
        gapReports: 0,
        ackedByGap: false
      })
      toSend.push(chunkBytes)
    }

    if (toSend.length > 0) {
      this.sendChunksBatched(toSend)
      if (this.#rtxTimer === null) {
        this.#rtxRetries = 0
        this.#armRtxTimer()
      }
    }
  }

  sendChunksBatched (chunks) {
    let batch = []
    let bytes = 12
    for (const c of chunks) {
      if (batch.length > 0 && bytes + c.byteLength > 1100) {
        this.#ctx.sendChunks(batch)
        batch = []
        bytes = 12
      }
      batch.push(c)
      bytes += c.byteLength
    }
    if (batch.length > 0) this.#ctx.sendChunks(batch)
  }

  sendHandshakeWithRetry (vtag, chunk) {
    this.clearHandshakeTimer()
    this.#handshakeChunk = { vtag, chunk }
    this.#handshakeRetries = 0
    this.#ctx.sendRawPacket(vtag, [chunk])
    this.#armHandshakeTimer()
  }

  #armHandshakeTimer () {
    const delay = this.assoc.rtoMs * Math.min(8, 1 << this.#handshakeRetries)
    this.#handshakeTimer = this.assoc.timers.setTimeout(() => {
      if (!this.#handshakeChunk || this.assoc.state === 'established' || this.assoc.state === 'closed') return
      if (this.#handshakeRetries >= this.assoc.maxRetransmits) {
        this.#ctx.failTimeout('SCTP association handshake timed out')
        return
      }
      this.#handshakeRetries++
      this.#ctx.sendRawPacket(this.#handshakeChunk.vtag, [this.#handshakeChunk.chunk])
      this.#armHandshakeTimer()
    }, delay)
    this.#handshakeTimer?.unref?.()
  }

  #armRtxTimer () {
    this.clearRtxTimer()
    const delay = this.assoc.rtoMs * Math.min(8, 1 << this.#rtxRetries)
    this.#rtxTimer = this.assoc.timers.setTimeout(() => {
      if (this.assoc.state !== 'established' || this.inFlight.size === 0) return
      if (this.#rtxRetries >= this.assoc.maxRetransmits) {
        this.#ctx.failTimeout('SCTP data retransmission timed out')
        return
      }
      this.#rtxRetries++
      const unacked = this.inFlight.values()
        .filter((entry) => !entry.ackedByGap)
        .map((entry) => entry.chunkBytes)
        .toArray()
      if (unacked.length > 0) this.sendChunksBatched(unacked)
      this.#armRtxTimer()
    }, delay)
    this.#rtxTimer?.unref?.()
  }

  clearHandshakeTimer () {
    if (this.#handshakeTimer !== null) {
      this.assoc.timers.clearTimeout(this.#handshakeTimer)
      this.#handshakeTimer = null
    }
    this.#handshakeChunk = null
  }

  clearRtxTimer () {
    if (this.#rtxTimer !== null) {
      this.assoc.timers.clearTimeout(this.#rtxTimer)
      this.#rtxTimer = null
    }
  }

  clearAllTimers () {
    this.clearHandshakeTimer()
    this.clearRtxTimer()
  }
}
