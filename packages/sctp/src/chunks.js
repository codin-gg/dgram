import { crc32cSctp } from './crc32c.js'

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

export const pad4 = (len) => (len + 3) & ~3
export const viewOf = (u8) => new DataView(u8.buffer, u8.byteOffset, u8.byteLength)

function concatBytes (parts) {
  let total = 0
  for (const p of parts) total += p.byteLength
  const out = new Uint8Array(total)
  let off = 0
  for (const p of parts) {
    out.set(p, off)
    off += p.byteLength
  }
  return out
}

export function encodeTlvParam (type, valueBytes) {
  const len = 4 + valueBytes.byteLength
  const out = new Uint8Array(pad4(len))
  const dv = viewOf(out)
  dv.setUint16(0, type, false)
  dv.setUint16(2, len, false)
  out.set(valueBytes, 4)
  return out
}

export function wrapChunk (type, flags, bodyBytes) {
  const len = 4 + bodyBytes.byteLength
  const out = new Uint8Array(pad4(len))
  out[0] = type
  out[1] = flags
  viewOf(out).setUint16(2, len, false)
  out.set(bodyBytes, 4)
  return out
}

export function encodeDataChunk ({ tsn, streamId, streamSeq = 0, ppid, userData, flags = 0x03 }) {
  const len = 16 + userData.byteLength
  const out = new Uint8Array(pad4(len))
  const dv = viewOf(out)
  out[0] = CHUNK_DATA
  out[1] = flags
  dv.setUint16(2, len, false)
  dv.setUint32(4, tsn >>> 0, false)
  dv.setUint16(8, streamId & 0xffff, false)
  dv.setUint16(10, streamSeq & 0xffff, false)
  dv.setUint32(12, ppid >>> 0, false)
  out.set(userData, 16)
  return out
}

export function decodeDataChunk (flags, body) {
  if (body.byteLength < 13) return null
  const dv = viewOf(body)
  return {
    type: CHUNK_DATA,
    flags,
    unordered: (flags & DATA_FLAG_UNORDERED) !== 0,
    begin: (flags & DATA_FLAG_BEGIN) !== 0,
    end: (flags & DATA_FLAG_END) !== 0,
    tsn: dv.getUint32(0, false),
    streamId: dv.getUint16(4, false),
    streamSeq: dv.getUint16(6, false),
    ppid: dv.getUint32(8, false),
    userData: body.subarray(12)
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
    encodeTlvParam(PARAM_SUPPORTED_EXTENSIONS, new Uint8Array([CHUNK_RECONFIG, CHUNK_FORWARD_TSN])),
    ...(isAck && stateCookie ? [encodeTlvParam(PARAM_STATE_COOKIE, stateCookie)] : [])
  ]
  const paramBytes = concatBytes(params)
  const body = new Uint8Array(16 + paramBytes.byteLength)
  const dv = viewOf(body)
  dv.setUint32(0, initiateTag >>> 0, false)
  dv.setUint32(4, aRwnd >>> 0, false)
  dv.setUint16(8, numOutboundStreams & 0xffff, false)
  dv.setUint16(10, numInboundStreams & 0xffff, false)
  dv.setUint32(12, initialTsn >>> 0, false)
  body.set(paramBytes, 16)
  return wrapChunk(isAck ? CHUNK_INIT_ACK : CHUNK_INIT, 0, body)
}

export function decodeInitChunk (type, body) {
  if (body.byteLength < 16) return null
  const dv = viewOf(body)
  const initiateTag = dv.getUint32(0, false)
  const aRwnd = dv.getUint32(4, false)
  const numOutboundStreams = dv.getUint16(8, false)
  const numInboundStreams = dv.getUint16(10, false)
  const initialTsn = dv.getUint32(12, false)
  if (initiateTag === 0 || numOutboundStreams === 0 || numInboundStreams === 0) return null

  let stateCookie = null
  let forwardTsnSupported = false
  const supportedExtensions = []
  let off = 16
  while (off + 4 <= body.byteLength) {
    const pType = dv.getUint16(off, false)
    const pLen = dv.getUint16(off + 2, false)
    if (pLen < 4 || off + pLen > body.byteLength) break
    const pVal = body.subarray(off + 4, off + pLen)
    if (pType === PARAM_STATE_COOKIE) stateCookie = new Uint8Array(pVal)
    else if (pType === PARAM_FORWARD_TSN_SUPPORTED) forwardTsnSupported = true
    else if (pType === PARAM_SUPPORTED_EXTENSIONS) supportedExtensions.push(...pVal)
    off += pad4(pLen)
  }

  return { type, initiateTag, aRwnd, numOutboundStreams, numInboundStreams, initialTsn, stateCookie, forwardTsnSupported, supportedExtensions }
}

export function encodeSackChunk ({ cumulativeTsnAck, aRwnd = 1048576, gapAckBlocks = [], dupTsns = [] }) {
  const body = new Uint8Array(12 + gapAckBlocks.length * 4 + dupTsns.length * 4)
  const dv = viewOf(body)
  dv.setUint32(0, cumulativeTsnAck >>> 0, false)
  dv.setUint32(4, aRwnd >>> 0, false)
  dv.setUint16(8, gapAckBlocks.length, false)
  dv.setUint16(10, dupTsns.length, false)
  let off = 12
  for (const [start, end] of gapAckBlocks) {
    dv.setUint16(off, start & 0xffff, false)
    dv.setUint16(off + 2, end & 0xffff, false)
    off += 4
  }
  for (const dup of dupTsns) {
    dv.setUint32(off, dup >>> 0, false)
    off += 4
  }
  return wrapChunk(CHUNK_SACK, 0, body)
}

export function decodeSackChunk (body) {
  if (body.byteLength < 12) return null
  const dv = viewOf(body)
  const cumulativeTsnAck = dv.getUint32(0, false)
  const aRwnd = dv.getUint32(4, false)
  const numGap = dv.getUint16(8, false)
  const numDup = dv.getUint16(10, false)
  if (12 + numGap * 4 + numDup * 4 > body.byteLength) return null

  const gapAckBlocks = []
  let off = 12
  for (let i = 0; i < numGap; i++) {
    gapAckBlocks.push([dv.getUint16(off, false), dv.getUint16(off + 2, false)])
    off += 4
  }
  const dupTsns = []
  for (let i = 0; i < numDup; i++) {
    dupTsns.push(dv.getUint32(off, false))
    off += 4
  }
  return { type: CHUNK_SACK, cumulativeTsnAck, aRwnd, gapAckBlocks, dupTsns }
}

export function decodeReconfigParams (body) {
  const dv = viewOf(body)
  const params = []
  let off = 0
  while (off + 4 <= body.byteLength) {
    const pType = dv.getUint16(off, false)
    const pLen = dv.getUint16(off + 2, false)
    if (pLen < 4 || off + pLen > body.byteLength) break
    const pEnd = off + pLen
    if (pType === PARAM_OUTGOING_SSN_RESET_REQ && pLen >= 16) {
      const streams = []
      for (let s = off + 16; s + 1 < pEnd; s += 2) streams.push(dv.getUint16(s, false))
      params.push({
        paramType: pType,
        reconfigRequestSeq: dv.getUint32(off + 4, false),
        reconfigResponseSeq: dv.getUint32(off + 8, false),
        sendNextTsn: dv.getUint32(off + 12, false),
        streams
      })
    } else if (pType === PARAM_INCOMING_SSN_RESET_REQ && pLen >= 8) {
      const streams = []
      for (let s = off + 8; s + 1 < pEnd; s += 2) streams.push(dv.getUint16(s, false))
      params.push({ paramType: pType, reconfigRequestSeq: dv.getUint32(off + 4, false), streams })
    } else if (pType === PARAM_RECONFIG_RESPONSE && pLen >= 12) {
      params.push({
        paramType: pType,
        reconfigResponseSeq: dv.getUint32(off + 4, false),
        result: dv.getUint32(off + 8, false)
      })
    }
    off += pad4(pLen)
  }
  return { type: CHUNK_RECONFIG, params }
}

export function encodeSctpPacket ({ srcPort = 5000, dstPort = 5000, verificationTag = 0, chunks }) {
  let bodyLen = 0
  for (const c of chunks) bodyLen += c.byteLength
  const pkt = new Uint8Array(SCTP_COMMON_HEADER_LENGTH + bodyLen)
  const dv = viewOf(pkt)
  dv.setUint16(0, srcPort & 0xffff, false)
  dv.setUint16(2, dstPort & 0xffff, false)
  dv.setUint32(4, verificationTag >>> 0, false)
  let off = SCTP_COMMON_HEADER_LENGTH
  for (const c of chunks) {
    pkt.set(c, off)
    off += c.byteLength
  }
  dv.setUint32(8, crc32cSctp(pkt), true)
  return pkt
}

export function decodeSctpPacket (input) {
  const buf = input instanceof Uint8Array ? input : new Uint8Array(input)
  if (buf.byteLength < SCTP_COMMON_HEADER_LENGTH + 4) return null
  const dv = viewOf(buf)
  if (crc32cSctp(buf) !== dv.getUint32(8, true)) return null

  const srcPort = dv.getUint16(0, false)
  const dstPort = dv.getUint16(2, false)
  const verificationTag = dv.getUint32(4, false)
  const chunks = []
  let off = SCTP_COMMON_HEADER_LENGTH

  while (off + 4 <= buf.byteLength) {
    const type = buf[off]
    const flags = buf[off + 1]
    const len = dv.getUint16(off + 2, false)
    if (len < 4 || off + len > buf.byteLength) return null
    const body = buf.subarray(off + 4, off + len)

    if (type === CHUNK_DATA) {
      const d = decodeDataChunk(flags, body)
      if (!d) return null
      chunks.push(d)
    } else if (type === CHUNK_INIT || type === CHUNK_INIT_ACK) {
      const init = decodeInitChunk(type, body)
      if (!init) return null
      chunks.push(init)
    } else if (type === CHUNK_SACK) {
      const sack = decodeSackChunk(body)
      if (!sack) return null
      chunks.push(sack)
    } else if (type === CHUNK_HEARTBEAT || type === CHUNK_HEARTBEAT_ACK) {
      chunks.push({ type, flags, info: body })
    } else if (type === CHUNK_COOKIE_ECHO) {
      chunks.push({ type, flags, cookie: body })
    } else if (type === CHUNK_SHUTDOWN && body.byteLength >= 4) {
      chunks.push({ type, flags, cumulativeTsnAck: dv.getUint32(off + 4, false) })
    } else if (type === CHUNK_RECONFIG) {
      chunks.push(decodeReconfigParams(body))
    } else {
      chunks.push({ type, flags, body })
    }
    off += pad4(len)
  }

  return { srcPort, dstPort, verificationTag, chunks }
}
