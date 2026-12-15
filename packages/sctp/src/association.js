import crypto from 'node:crypto'
import { EventEmitter } from 'node:events'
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
  decodeSctpPacket,
  encodeInitChunk,
  encodeSctpPacket,
  wrapChunk
} from './chunks.js'
import { DEFAULT_MAX_RECEIVE_CHUNKS, SctpReassembler } from './reassembly.js'
import { SctpReconfigController } from './reconfig.js'
import { DEFAULT_SCTP_TIMERS, SctpOutboundController } from './outbound.js'

function randomNonZeroU32 () {
  const buf = new Uint8Array(4)
  const dv = new DataView(buf.buffer)
  let v = 0
  while (v === 0) {
    crypto.getRandomValues(buf)
    v = dv.getUint32(0, false)
  }
  return v
}

export class SctpAssociation extends EventEmitter {
  #nextAutoStreamId
  #reservedStreams = new Set()
  #reassembler
  #outbound
  #reconfig
  #cookieSecret = crypto.getRandomValues(new Uint8Array(32))

  constructor (options) {
    super()
    const {
      isDtlsClient = true,
      localPort = 5000,
      remotePort = 5000,
      maxPayloadSize = 1024,
      maxInFlightChunks = 32,
      maxReceiveChunks = DEFAULT_MAX_RECEIVE_CHUNKS,
      rtoMs = 200,
      maxRetransmits = 8,
      timers = DEFAULT_SCTP_TIMERS,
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
    this.timers = timers === DEFAULT_SCTP_TIMERS ? DEFAULT_SCTP_TIMERS : { ...DEFAULT_SCTP_TIMERS, ...timers }
    this.sendPacket = sendPacket

    this.state = 'closed'
    this.localTag = randomNonZeroU32()
    this.remoteTag = 0
    this.localInitialTsn = randomNonZeroU32()
    this.nextTsn = this.localInitialTsn
    this.peerInitialTsn = 0
    this.#nextAutoStreamId = isDtlsClient ? 0 : 1

    const ctx = {
      assoc: this,
      sendChunks: (chunks) => this.#sendChunks(chunks),
      sendRawPacket: (vtag, chunks) => this.#sendRawPacket(vtag, chunks),
      failTimeout: (msg) => this.#failTimeout(msg),
      resetOutboundStream: (sid) => this.#outbound.resetOutboundStream(sid),
      resetInboundStream: (sid) => this.#reassembler.resetInboundStream(sid),
      hasQueuedForStream: (sid) => this.#outbound.hasQueuedForStream(sid)
    }

    this.#reassembler = new SctpReassembler({ maxReceiveChunks })
    this.#outbound = new SctpOutboundController(ctx)
    this.#reconfig = new SctpReconfigController(ctx)
  }

  get cumulativeTsnAck () {
    return this.#reassembler.cumulativeTsnAck
  }

  reserveStreamId (streamId) {
    this.#reservedStreams.add(streamId)
  }

  allocateStreamId () {
    while (this.#reservedStreams.has(this.#nextAutoStreamId)) {
      this.#nextAutoStreamId += 2
    }
    const id = this.#nextAutoStreamId
    this.#reservedStreams.add(id)
    this.#nextAutoStreamId += 2
    return id
  }

  getBufferedAmount (streamId) {
    return this.#outbound.getBufferedAmount(streamId)
  }

  start () {
    if (this.state !== 'closed') return
    this.state = 'cookie-wait'
    const initChunk = encodeInitChunk({
      isAck: false,
      initiateTag: this.localTag,
      initialTsn: this.localInitialTsn
    })
    this.#outbound.sendHandshakeWithRetry(0, initChunk)
  }

  close () {
    if (this.state === 'closed') return
    this.#outbound.clearAllTimers()
    this.#reconfig.clearTimer()
    if (this.state === 'established' && this.remoteTag !== 0) {
      const body = new Uint8Array(4)
      new DataView(body.buffer).setUint32(0, this.cumulativeTsnAck >>> 0, false)
      this.#sendChunks([wrapChunk(CHUNK_SHUTDOWN, 0, body)])
    }
    this.state = 'closed'
    this.emit('close')
  }

  [Symbol.dispose] () {
    this.close()
  }

  sendMessage (streamId, ppid, payload, options = {}) {
    if (this.state === 'closed') {
      throw new Error('Cannot send message on closed SCTP association')
    }
    const data = payload instanceof Uint8Array ? payload : new Uint8Array(payload)
    if (data.byteLength === 0) {
      throw new TypeError('SCTP DATA chunk userData must be at least 1 byte (use PPID 56/57 for empty)')
    }
    this.#outbound.enqueueMessage(streamId, ppid, data, options)
  }

  resetStream (streamId) {
    this.#reconfig.requestStreamReset(streamId)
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
        const cookie = this.#createSignedCookie(chunk.initiateTag, chunk.initialTsn)
        const initAck = encodeInitChunk({
          isAck: true,
          initiateTag: this.localTag,
          initialTsn: this.localInitialTsn,
          stateCookie: cookie
        })
        this.#sendRawPacket(chunk.initiateTag, [initAck])
      } else if (chunk.type === CHUNK_INIT_ACK) {
        if (this.state !== 'cookie-wait' || pkt.verificationTag !== this.localTag || !chunk.stateCookie) continue
        this.#latchPeerInit(chunk.initiateTag, chunk.initialTsn)
        this.state = 'cookie-echoed'
        this.#outbound.sendHandshakeWithRetry(this.remoteTag, wrapChunk(CHUNK_COOKIE_ECHO, 0, chunk.stateCookie))
      } else if (chunk.type === CHUNK_COOKIE_ECHO) {
        const parsedCookie = this.#verifySignedCookie(chunk.cookie)
        if (!parsedCookie) continue
        this.#outbound.clearHandshakeTimer()
        if (
          this.state !== 'established' ||
          this.remoteTag !== parsedCookie.peerTag ||
          this.peerInitialTsn !== parsedCookie.peerInitialTsn
        ) {
          this.#latchPeerInit(parsedCookie.peerTag, parsedCookie.peerInitialTsn)
        }
        replyChunks.push(wrapChunk(CHUNK_COOKIE_ACK, 0, new Uint8Array(0)))
        this.#enterEstablished()
      } else if (chunk.type === CHUNK_COOKIE_ACK) {
        if (this.state !== 'cookie-echoed' || pkt.verificationTag !== this.localTag) continue
        this.#outbound.clearHandshakeTimer()
        this.#enterEstablished()
      } else if (chunk.type === CHUNK_HEARTBEAT) {
        replyChunks.push(wrapChunk(CHUNK_HEARTBEAT_ACK, 0, chunk.info))
      } else if (chunk.type === CHUNK_SHUTDOWN || chunk.type === CHUNK_SHUTDOWN_ACK) {
        const ackType = chunk.type === CHUNK_SHUTDOWN ? CHUNK_SHUTDOWN_ACK : CHUNK_SHUTDOWN_COMPLETE
        replyChunks.push(wrapChunk(ackType, 0, new Uint8Array(0)))
        this.#closeImmediate()
      } else if (chunk.type === CHUNK_ABORT || chunk.type === CHUNK_SHUTDOWN_COMPLETE) {
        this.#closeImmediate()
      } else if (chunk.type === CHUNK_DATA && pkt.verificationTag === this.localTag) {
        sawData = true
        this.#reassembler.pushDataChunk(chunk)
      } else if (chunk.type === CHUNK_SACK && pkt.verificationTag === this.localTag) {
        this.#outbound.onSackChunk(chunk)
      } else if (chunk.type === CHUNK_RECONFIG && pkt.verificationTag === this.localTag) {
        this.#reconfig.handleChunk(chunk, replyChunks)
      }
    }

    if (sawData) {
      for (const msg of this.#reassembler.drainReadyMessages()) {
        this.emit('message', msg)
      }
      this.#reconfig.processDeferredIncoming(replyChunks)
      replyChunks.unshift(this.#reassembler.buildSackChunk())
    }

    if (replyChunks.length > 0 && this.remoteTag !== 0) {
      this.#sendChunks(replyChunks)
    }

    if (this.state === 'established') {
      this.#outbound.flush()
      this.#reconfig.flushPending()
    }
  }

  #latchPeerInit (peerTag, peerInitialTsn) {
    this.remoteTag = peerTag
    this.peerInitialTsn = peerInitialTsn
    this.#reassembler.initPeerTsn(peerInitialTsn)
    this.#reconfig.initPeerTsn(peerInitialTsn)
  }

  #enterEstablished () {
    if (this.state !== 'established') {
      this.state = 'established'
      this.emit('connect')
    }
  }

  #closeImmediate () {
    if (this.state === 'closed') return
    this.#outbound.clearAllTimers()
    this.#reconfig.clearTimer()
    this.state = 'closed'
    this.emit('close')
  }

  #failTimeout (message) {
    this.#outbound.clearAllTimers()
    this.#reconfig.clearTimer()
    this.state = 'closed'
    if (this.listenerCount('error') > 0) {
      this.emit('error', new Error(message))
    }
  }

  #createSignedCookie (peerTag, peerInitialTsn) {
    const out = new Uint8Array(48)
    const dv = new DataView(out.buffer)
    dv.setUint32(0, peerTag >>> 0, false)
    dv.setUint32(4, peerInitialTsn >>> 0, false)
    dv.setUint32(8, this.localTag >>> 0, false)
    dv.setUint32(12, this.localInitialTsn >>> 0, false)
    const mac = crypto.createHmac('sha256', this.#cookieSecret).update(out.subarray(0, 16)).digest()
    out.set(mac, 16)
    return out
  }

  #verifySignedCookie (cookie) {
    if (!cookie || cookie.byteLength !== 48) return null
    const payload = cookie.subarray(0, 16)
    const expected = crypto.createHmac('sha256', this.#cookieSecret).update(payload).digest()
    if (!crypto.timingSafeEqual(cookie.subarray(16, 48), expected)) return null
    const dv = new DataView(payload.buffer, payload.byteOffset, payload.byteLength)
    if (dv.getUint32(8, false) !== this.localTag) return null
    return { peerTag: dv.getUint32(0, false), peerInitialTsn: dv.getUint32(4, false) }
  }

  #sendChunks (chunks) {
    this.#sendRawPacket(this.remoteTag, chunks)
  }

  #sendRawPacket (verificationTag, chunks) {
    this.sendPacket(encodeSctpPacket({
      srcPort: this.localPort,
      dstPort: this.remotePort,
      verificationTag,
      chunks
    }))
  }
}
