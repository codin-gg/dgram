import { Buffer } from 'node:buffer'
import { crc32c } from './crc32c.js'

export const SCTP_COMMON_HEADER_LENGTH = 12

export const CHUNK_DATA = 0
export const CHUNK_INIT = 1
export const CHUNK_INIT_ACK = 2
export const CHUNK_SACK = 3
export const CHUNK_HEARTBEAT = 4
export const CHUNK_HEARTBEAT_ACK = 5
export const CHUNK_ABORT = 6
export const CHUNK_SHUTDOWN = 7
export const CHUNK_SHUTDOWN_ACK = 8
export const CHUNK_COOKIE_ECHO = 10
export const CHUNK_COOKIE_ACK = 11
export const CHUNK_SHUTDOWN_COMPLETE = 14
export const CHUNK_RECONFIG = 130
export const CHUNK_FORWARD_TSN = 192

export const DATA_FLAG_END = 0x01
export const DATA_FLAG_BEGIN = 0x02
export const DATA_FLAG_UNORDERED = 0x04

export const PARAM_STATE_COOKIE = 0x0007
export const PARAM_OUTGOING_SSN_RESET_REQ = 0x000d
export const PARAM_INCOMING_SSN_RESET_REQ = 0x000e
export const PARAM_RECONFIG_RESPONSE = 0x0010
export const PARAM_SUPPORTED_EXTENSIONS = 0x8008
export const PARAM_FORWARD_TSN_SUPPORTED = 0xc000

export const RECONFIG_SUCCESS_NOTHING_TO_DO = 0
export const RECONFIG_SUCCESS_PERFORMED = 1

function pad4 (len) {
  return (len + 3) & ~3
}

function encodeTlvParam (type, valueBytes) {
  const len = 4 + valueBytes.length
  const out = Buffer.alloc(pad4(len))
  out.writeUInt16BE(type, 0)
  out.writeUInt16BE(len, 2)
  out.set(valueBytes, 4)
  return out
}

export function wrapChunk (type, flags, bodyBytes) {
  const len = 4 + bodyBytes.length
  const out = Buffer.alloc(pad4(len))
  out[0] = type
  out[1] = flags
  out.writeUInt16BE(len, 2)
  out.set(bodyBytes, 4)
  return out
}

export function encodeDataChunk ({ tsn, streamId, streamSeq = 0, ppid, userData, flags = 0x03 }) {
  const body = Buffer.alloc(12 + userData.length)
  body.writeUInt32BE(tsn >>> 0, 0)
  body.writeUInt16BE(streamId & 0xffff, 4)
  body.writeUInt16BE(streamSeq & 0xffff, 6)
  body.writeUInt32BE(ppid >>> 0, 8)
  body.set(userData, 12)
  return wrapChunk(CHUNK_DATA, flags, body)
}

export function decodeDataChunk (flags, body) {
  if (body.length < 13) return null
  const view = Buffer.from(body.buffer, body.byteOffset, body.byteLength)
  return {
    type: CHUNK_DATA,
    flags,
    unordered: (flags & DATA_FLAG_UNORDERED) !== 0,
    begin: (flags & DATA_FLAG_BEGIN) !== 0,
    end: (flags & DATA_FLAG_END) !== 0,
    tsn: view.readUInt32BE(0),
    streamId: view.readUInt16BE(4),
    streamSeq: view.readUInt16BE(6),
    ppid: view.readUInt32BE(8),
    userData: body.slice(12)
  }
}

export function encodeInitChunk ({
  isAck = false,
  initiateTag,
  aRwnd = 1048576,
  numOutboundStreams = 2048,
  numInboundStreams = 2048,
  initialTsn,
  stateCookie = null
}) {
  const params = [
    encodeTlvParam(PARAM_FORWARD_TSN_SUPPORTED, new Uint8Array(0)),
    encodeTlvParam(PARAM_SUPPORTED_EXTENSIONS, new Uint8Array([CHUNK_RECONFIG, CHUNK_FORWARD_TSN]))
  ]
  if (isAck && stateCookie) {
    params.push(encodeTlvParam(PARAM_STATE_COOKIE, stateCookie))
  }
  const paramBytes = Buffer.concat(params)

  const body = Buffer.alloc(16 + paramBytes.length)
  body.writeUInt32BE(initiateTag >>> 0, 0)
  body.writeUInt32BE(aRwnd >>> 0, 4)
  body.writeUInt16BE(numOutboundStreams & 0xffff, 8)
  body.writeUInt16BE(numInboundStreams & 0xffff, 10)
  body.writeUInt32BE(initialTsn >>> 0, 12)
  body.set(paramBytes, 16)
  return wrapChunk(isAck ? CHUNK_INIT_ACK : CHUNK_INIT, 0, body)
}

export function decodeInitChunk (type, body) {
  if (body.length < 16) return null
  const view = Buffer.from(body.buffer, body.byteOffset, body.byteLength)
  const initiateTag = view.readUInt32BE(0)
  const aRwnd = view.readUInt32BE(4)
  const numOutboundStreams = view.readUInt16BE(8)
  const numInboundStreams = view.readUInt16BE(10)
  const initialTsn = view.readUInt32BE(12)
  if (initiateTag === 0 || numOutboundStreams === 0 || numInboundStreams === 0) return null

  let stateCookie = null
  let forwardTsnSupported = false
  const supportedExtensions = []

  let off = 16
  while (off + 4 <= body.length) {
    const pType = view.readUInt16BE(off)
    const pLen = view.readUInt16BE(off + 2)
    if (pLen < 4 || off + pLen > body.length) break
    const pVal = body.subarray(off + 4, off + pLen)
    if (pType === PARAM_STATE_COOKIE) {
      stateCookie = new Uint8Array(pVal)
    } else if (pType === PARAM_FORWARD_TSN_SUPPORTED) {
      forwardTsnSupported = true
    } else if (pType === PARAM_SUPPORTED_EXTENSIONS) {
      for (const ext of pVal) supportedExtensions.push(ext)
    }
    off += pad4(pLen)
  }

  return {
    type,
    initiateTag,
    aRwnd,
    numOutboundStreams,
    numInboundStreams,
    initialTsn,
    stateCookie,
    forwardTsnSupported,
    supportedExtensions
  }
}

export function encodeSackChunk ({ cumulativeTsnAck, aRwnd = 1048576, gapAckBlocks = [], dupTsns = [] }) {
  const body = Buffer.alloc(12 + gapAckBlocks.length * 4 + dupTsns.length * 4)
  body.writeUInt32BE(cumulativeTsnAck >>> 0, 0)
  body.writeUInt32BE(aRwnd >>> 0, 4)
  body.writeUInt16BE(gapAckBlocks.length, 8)
  body.writeUInt16BE(dupTsns.length, 10)

  let off = 12
  for (const [start, end] of gapAckBlocks) {
    body.writeUInt16BE(start & 0xffff, off)
    body.writeUInt16BE(end & 0xffff, off + 2)
    off += 4
  }
  for (const dup of dupTsns) {
    body.writeUInt32BE(dup >>> 0, off)
    off += 4
  }
  return wrapChunk(CHUNK_SACK, 0, body)
}

export function decodeSackChunk (body) {
  if (body.length < 12) return null
  const view = Buffer.from(body.buffer, body.byteOffset, body.byteLength)
  const cumulativeTsnAck = view.readUInt32BE(0)
  const aRwnd = view.readUInt32BE(4)
  const numGap = view.readUInt16BE(8)
  const numDup = view.readUInt16BE(10)
  if (12 + numGap * 4 + numDup * 4 > body.length) return null

  const gapAckBlocks = []
  let off = 12
  for (let i = 0; i < numGap; i++) {
    gapAckBlocks.push([view.readUInt16BE(off), view.readUInt16BE(off + 2)])
    off += 4
  }
  const dupTsns = []
  for (let i = 0; i < numDup; i++) {
    dupTsns.push(view.readUInt32BE(off))
    off += 4
  }

  return { type: CHUNK_SACK, cumulativeTsnAck, aRwnd, gapAckBlocks, dupTsns }
}

export function encodeOutgoingSsnResetChunk ({ reconfigRequestSeq, reconfigResponseSeq, sendNextTsn, streams }) {
  const val = Buffer.alloc(12 + streams.length * 2)
  val.writeUInt32BE(reconfigRequestSeq >>> 0, 0)
  val.writeUInt32BE(reconfigResponseSeq >>> 0, 4)
  val.writeUInt32BE(sendNextTsn >>> 0, 8)
  for (let i = 0; i < streams.length; i++) {
    val.writeUInt16BE(streams[i] & 0xffff, 12 + i * 2)
  }
  return wrapChunk(CHUNK_RECONFIG, 0, encodeTlvParam(PARAM_OUTGOING_SSN_RESET_REQ, val))
}

export function encodeReconfigResponseChunk ({ reconfigResponseSeq, result = RECONFIG_SUCCESS_PERFORMED }) {
  const val = Buffer.alloc(8)
  val.writeUInt32BE(reconfigResponseSeq >>> 0, 0)
  val.writeUInt32BE(result >>> 0, 4)
  return wrapChunk(CHUNK_RECONFIG, 0, encodeTlvParam(PARAM_RECONFIG_RESPONSE, val))
}

export function decodeReconfigChunk (body) {
  const view = Buffer.from(body.buffer, body.byteOffset, body.byteLength)
  const params = []
  let off = 0

  while (off + 4 <= body.length) {
    const pType = view.readUInt16BE(off)
    const pLen = view.readUInt16BE(off + 2)
    if (pLen < 4 || off + pLen > body.length) break
    const pEnd = off + pLen

    if (pType === PARAM_OUTGOING_SSN_RESET_REQ && pLen >= 16) {
      const reconfigRequestSeq = view.readUInt32BE(off + 4)
      const reconfigResponseSeq = view.readUInt32BE(off + 8)
      const sendNextTsn = view.readUInt32BE(off + 12)
      const streams = []
      for (let s = off + 16; s + 1 < pEnd; s += 2) {
        streams.push(view.readUInt16BE(s))
      }
      params.push({ paramType: pType, reconfigRequestSeq, reconfigResponseSeq, sendNextTsn, streams })
    } else if (pType === PARAM_INCOMING_SSN_RESET_REQ && pLen >= 8) {
      const reconfigRequestSeq = view.readUInt32BE(off + 4)
      const streams = []
      for (let s = off + 8; s + 1 < pEnd; s += 2) {
        streams.push(view.readUInt16BE(s))
      }
      params.push({ paramType: pType, reconfigRequestSeq, streams })
    } else if (pType === PARAM_RECONFIG_RESPONSE && pLen >= 12) {
      params.push({
        paramType: pType,
        reconfigResponseSeq: view.readUInt32BE(off + 4),
        result: view.readUInt32BE(off + 8)
      })
    }

    off += pad4(pLen)
  }

  return { type: CHUNK_RECONFIG, params }
}

export function encodeSctpPacket ({ srcPort = 5000, dstPort = 5000, verificationTag = 0, chunks }) {
  const body = Buffer.concat(chunks)
  const pkt = Buffer.alloc(SCTP_COMMON_HEADER_LENGTH + body.length)
  pkt.writeUInt16BE(srcPort & 0xffff, 0)
  pkt.writeUInt16BE(dstPort & 0xffff, 2)
  pkt.writeUInt32BE(verificationTag >>> 0, 4)
  pkt.writeUInt32LE(0, 8)
  pkt.set(body, SCTP_COMMON_HEADER_LENGTH)

  // RFC 3309 / RFC 4960 Appendix B: Castagnoli CRC32c written little-endian into bytes 8..11
  const sum = crc32c(pkt)
  pkt.writeUInt32LE(sum, 8)
  return new Uint8Array(pkt.buffer, pkt.byteOffset, pkt.byteLength)
}

export function decodeSctpPacket (input) {
  const buf = input instanceof Uint8Array ? input : new Uint8Array(input)
  if (buf.length < SCTP_COMMON_HEADER_LENGTH + 4) return null

  const view = Buffer.from(buf.buffer, buf.byteOffset, buf.byteLength)
  const expectedChecksum = view.readUInt32LE(8)
  const copy = Buffer.from(buf)
  copy.writeUInt32LE(0, 8)
  if (crc32c(copy) !== expectedChecksum) return null

  const srcPort = view.readUInt16BE(0)
  const dstPort = view.readUInt16BE(2)
  const verificationTag = view.readUInt32BE(4)

  const chunks = []
  let off = SCTP_COMMON_HEADER_LENGTH
  while (off + 4 <= buf.length) {
    const type = buf[off]
    const flags = buf[off + 1]
    const len = view.readUInt16BE(off + 2)
    if (len < 4 || off + len > buf.length) return null
    const chunkBody = buf.subarray(off + 4, off + len)

    if (type === CHUNK_DATA) {
      const d = decodeDataChunk(flags, chunkBody)
      if (!d) return null
      chunks.push(d)
    } else if (type === CHUNK_INIT || type === CHUNK_INIT_ACK) {
      const init = decodeInitChunk(type, chunkBody)
      if (!init) return null
      chunks.push(init)
    } else if (type === CHUNK_SACK) {
      const sack = decodeSackChunk(chunkBody)
      if (!sack) return null
      chunks.push(sack)
    } else if (type === CHUNK_HEARTBEAT || type === CHUNK_HEARTBEAT_ACK) {
      chunks.push({ type, flags, info: new Uint8Array(chunkBody) })
    } else if (type === CHUNK_COOKIE_ECHO) {
      chunks.push({ type, flags, cookie: new Uint8Array(chunkBody) })
    } else if (type === CHUNK_COOKIE_ACK || type === CHUNK_ABORT || type === CHUNK_SHUTDOWN_ACK || type === CHUNK_SHUTDOWN_COMPLETE) {
      chunks.push({ type, flags, body: new Uint8Array(chunkBody) })
    } else if (type === CHUNK_SHUTDOWN && chunkBody.length >= 4) {
      chunks.push({ type, flags, cumulativeTsnAck: view.readUInt32BE(off + 4) })
    } else if (type === CHUNK_RECONFIG) {
      chunks.push(decodeReconfigChunk(chunkBody))
    } else {
      chunks.push({ type, flags, body: new Uint8Array(chunkBody) })
    }

    off += pad4(len)
  }

  return { srcPort, dstPort, verificationTag, chunks }
}
