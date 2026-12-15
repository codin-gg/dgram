import {
  CHUNK_RECONFIG,
  PARAM_INCOMING_SSN_RESET_REQ,
  PARAM_OUTGOING_SSN_RESET_REQ,
  PARAM_RECONFIG_RESPONSE,
  RECONFIG_SUCCESS_PERFORMED,
  decodeReconfigParams,
  encodeTlvParam,
  viewOf,
  wrapChunk
} from './chunks.js'
import { tsnAdd, tsnLte } from './reassembly.js'

export const decodeReconfigChunk = decodeReconfigParams

export function encodeOutgoingSsnResetChunk ({ reconfigRequestSeq, reconfigResponseSeq, sendNextTsn, streams }) {
  const val = new Uint8Array(12 + streams.length * 2)
  const dv = viewOf(val)
  dv.setUint32(0, reconfigRequestSeq >>> 0, false)
  dv.setUint32(4, reconfigResponseSeq >>> 0, false)
  dv.setUint32(8, sendNextTsn >>> 0, false)
  for (let i = 0; i < streams.length; i++) {
    dv.setUint16(12 + i * 2, streams[i] & 0xffff, false)
  }
  return wrapChunk(CHUNK_RECONFIG, 0, encodeTlvParam(PARAM_OUTGOING_SSN_RESET_REQ, val))
}

export function encodeReconfigResponseChunk ({ reconfigResponseSeq, result = RECONFIG_SUCCESS_PERFORMED }) {
  const val = new Uint8Array(8)
  const dv = viewOf(val)
  dv.setUint32(0, reconfigResponseSeq >>> 0, false)
  dv.setUint32(4, result >>> 0, false)
  return wrapChunk(CHUNK_RECONFIG, 0, encodeTlvParam(PARAM_RECONFIG_RESPONSE, val))
}

export class SctpReconfigController {
  constructor (assoc) {
    this.assoc = assoc
    this.localReconfigReqSeq = assoc.localInitialTsn
    this.lastPeerReconfigReqSeq = 0
    this.pendingIncomingResets = []
    this.localClosingStreams = new Set()
    this.pendingStreamResets = new Set()
    this.inFlightReq = null
    this.reconfigTimer = null
  }

  initPeerTsn (peerInitialTsn) {
    this.lastPeerReconfigReqSeq = tsnAdd(peerInitialTsn, -1)
  }

  clearTimer () {
    if (this.reconfigTimer !== null) {
      this.assoc.timers.clearTimeout(this.reconfigTimer)
      this.reconfigTimer = null
    }
    this.inFlightReq = null
  }

  requestStreamReset (streamId) {
    if (this.localClosingStreams.has(streamId)) return
    this.localClosingStreams.add(streamId)
    this.pendingStreamResets.add(streamId)
    if (this.assoc.state === 'established') {
      this.flushPending()
    }
  }

  handleChunk (chunk, replyChunks) {
    for (const param of chunk.params) {
      if (param.paramType === PARAM_OUTGOING_SSN_RESET_REQ) {
        if (tsnLte(param.reconfigRequestSeq, this.lastPeerReconfigReqSeq)) {
          replyChunks.push(
            encodeReconfigResponseChunk({
              reconfigResponseSeq: param.reconfigRequestSeq,
              result: RECONFIG_SUCCESS_PERFORMED
            })
          )
        } else if (tsnLte(param.sendNextTsn, this.assoc.cumulativeTsnAck)) {
          this._applyIncomingReset(param, replyChunks)
        } else if (!this.pendingIncomingResets.some((r) => r.reconfigRequestSeq === param.reconfigRequestSeq)) {
          this.pendingIncomingResets.push(param)
        }
      } else if (param.paramType === PARAM_INCOMING_SSN_RESET_REQ) {
        if (!tsnLte(param.reconfigRequestSeq, this.lastPeerReconfigReqSeq)) {
          this.lastPeerReconfigReqSeq = param.reconfigRequestSeq
        }
        replyChunks.push(
          encodeReconfigResponseChunk({
            reconfigResponseSeq: param.reconfigRequestSeq,
            result: RECONFIG_SUCCESS_PERFORMED
          })
        )
        for (const sid of param.streams) {
          this.requestStreamReset(sid)
        }
      } else if (param.paramType === PARAM_RECONFIG_RESPONSE) {
        if (this.inFlightReq && param.reconfigResponseSeq === this.inFlightReq.reqSeq) {
          const streams = this.inFlightReq.streams
          this.clearTimer()
          for (const sid of streams) {
            this.assoc._outbound.resetOutboundStream(sid)
          }
        }
      }
    }
  }

  processDeferredIncoming (replyChunks) {
    if (this.pendingIncomingResets.length === 0) return
    const remaining = []
    for (const req of this.pendingIncomingResets) {
      if (tsnLte(req.sendNextTsn, this.assoc.cumulativeTsnAck)) {
        this._applyIncomingReset(req, replyChunks)
      } else {
        remaining.push(req)
      }
    }
    this.pendingIncomingResets = remaining
  }

  _applyIncomingReset (param, replyChunks) {
    this.lastPeerReconfigReqSeq = param.reconfigRequestSeq
    replyChunks.push(
      encodeReconfigResponseChunk({
        reconfigResponseSeq: param.reconfigRequestSeq,
        result: RECONFIG_SUCCESS_PERFORMED
      })
    )
    for (const sid of param.streams) {
      this.assoc._reassembler.resetInboundStream(sid)
      this.requestStreamReset(sid)
      this.assoc.emit('streamreset', sid)
    }
  }

  flushPending () {
    if (this.inFlightReq || this.pendingStreamResets.size === 0 || this.assoc.state !== 'established') return
    const readyStreams = []
    for (const sid of this.pendingStreamResets) {
      if (!this.assoc._outbound.hasQueuedForStream(sid)) readyStreams.push(sid)
    }
    if (readyStreams.length === 0) return

    for (const sid of readyStreams) this.pendingStreamResets.delete(sid)
    const reqSeq = this.localReconfigReqSeq
    this.localReconfigReqSeq = tsnAdd(this.localReconfigReqSeq, 1)
    const lastAssignedTsn = tsnAdd(this.assoc.nextTsn, -1)

    const reconfigChunk = encodeOutgoingSsnResetChunk({
      reconfigRequestSeq: reqSeq,
      reconfigResponseSeq: this.lastPeerReconfigReqSeq,
      sendNextTsn: lastAssignedTsn,
      streams: readyStreams
    })
    this.inFlightReq = { reqSeq, chunk: reconfigChunk, streams: readyStreams, retries: 0 }
    this.assoc._sendChunks([reconfigChunk])
    this._armTimer()
  }

  _armTimer () {
    if (this.reconfigTimer !== null) {
      this.assoc.timers.clearTimeout(this.reconfigTimer)
      this.reconfigTimer = null
    }
    const delay = this.assoc.rtoMs * Math.min(8, 1 << this.inFlightReq.retries)
    this.reconfigTimer = this.assoc.timers.setTimeout(() => {
      if (this.assoc.state !== 'established' || !this.inFlightReq) return
      if (this.inFlightReq.retries >= this.assoc.maxRetransmits) {
        this.clearTimer()
        this.assoc._failTimeout('SCTP stream reconfiguration timed out')
        return
      }
      this.inFlightReq.retries++
      this.assoc._sendChunks([this.inFlightReq.chunk])
      this._armTimer()
    }, delay)
    this.reconfigTimer?.unref?.()
  }
}
