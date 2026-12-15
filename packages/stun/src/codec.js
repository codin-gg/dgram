import crypto from 'node:crypto'
import { Buffer } from 'node:buffer'
import { stunFingerprint } from './crc32.js'

export const STUN_MAGIC_COOKIE = 0x2112a442
export const STUN_HEADER_LENGTH = 20

export const STUN_BINDING_REQUEST = 0x0001
export const STUN_BINDING_INDICATION = 0x0011
export const STUN_BINDING_RESPONSE = 0x0101
export const STUN_BINDING_ERROR_RESPONSE = 0x0111

export const ATTR_USERNAME = 0x0006
export const ATTR_MESSAGE_INTEGRITY = 0x0008
export const ATTR_ERROR_CODE = 0x0009
export const ATTR_XOR_MAPPED_ADDRESS = 0x0020
export const ATTR_PRIORITY = 0x0024
export const ATTR_USE_CANDIDATE = 0x0025
export const ATTR_SOFTWARE = 0x8022
export const ATTR_FINGERPRINT = 0x8028
export const ATTR_ICE_CONTROLLED = 0x8029
export const ATTR_ICE_CONTROLLING = 0x802a

const COOKIE_BYTES = new Uint8Array([0x21, 0x12, 0xa4, 0x42])
const textEncoder = new TextEncoder()
const textDecoder = new TextDecoder()

function pad4 (len) {
  return (len + 3) & ~3
}

function encodeTlv (type, valueBytes) {
  const padded = pad4(valueBytes.length)
  const out = Buffer.alloc(4 + padded)
  out.writeUInt16BE(type, 0)
  out.writeUInt16BE(valueBytes.length, 2)
  out.set(valueBytes, 4)
  return out
}

export function ipv4ToBytes (ip) {
  const parts = ip.split('.')
  if (parts.length !== 4) throw new TypeError(`Invalid IPv4 address: ${ip}`)
  const out = new Uint8Array(4)
  for (let i = 0; i < 4; i++) {
    const n = Number(parts[i])
    if (!Number.isInteger(n) || n < 0 || n > 255) {
      throw new TypeError(`Invalid IPv4 address: ${ip}`)
    }
    out[i] = n
  }
  return out
}

export function ipv6ToBytes (ip) {
  const halves = ip.split('::')
  if (halves.length > 2) throw new TypeError(`Invalid IPv6 address: ${ip}`)
  const left = halves[0] ? halves[0].split(':') : []
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : []
  const missing = halves.length === 2 ? 8 - (left.length + right.length) : 0
  if ((halves.length === 1 && left.length !== 8) || missing < 0) {
    throw new TypeError(`Invalid IPv6 address: ${ip}`)
  }
  const groups = [...left, ...Array(missing).fill('0'), ...right]
  const out = Buffer.alloc(16)
  for (let i = 0; i < 8; i++) {
    const val = parseInt(groups[i], 16)
    if (Number.isNaN(val) || val < 0 || val > 0xffff) {
      throw new TypeError(`Invalid IPv6 address: ${ip}`)
    }
    out.writeUInt16BE(val, i * 2)
  }
  return new Uint8Array(out)
}

export function bytesToIpv6 (bytes) {
  const parts = []
  for (let i = 0; i < 16; i += 2) {
    parts.push(((bytes[i] << 8) | bytes[i + 1]).toString(16))
  }
  return parts.join(':')
}

export function encodeXorMappedAddress ({ address, port, family }, transactionId) {
  const isV6 = family === 'IPv6' || address.includes(':')
  const xport = (port ^ (STUN_MAGIC_COOKIE >>> 16)) & 0xffff

  if (!isV6) {
    const ipBytes = ipv4ToBytes(address)
    const val = Buffer.alloc(8)
    val[0] = 0x00
    val[1] = 0x01
    val.writeUInt16BE(xport, 2)
    for (let i = 0; i < 4; i++) {
      val[4 + i] = ipBytes[i] ^ COOKIE_BYTES[i]
    }
    return val
  }

  const ipBytes = ipv6ToBytes(address)
  const val = Buffer.alloc(20)
  val[0] = 0x00
  val[1] = 0x02
  val.writeUInt16BE(xport, 2)
  for (let i = 0; i < 4; i++) {
    val[4 + i] = ipBytes[i] ^ COOKIE_BYTES[i]
  }
  for (let i = 0; i < 12; i++) {
    val[8 + i] = ipBytes[4 + i] ^ transactionId[i]
  }
  return val
}

export function decodeXorMappedAddress (val, transactionId) {
  if (val.length < 4) return null
  const familyByte = val[1]
  const port = (((val[2] << 8) | val[3]) ^ (STUN_MAGIC_COOKIE >>> 16)) & 0xffff

  if (familyByte === 0x01 && val.length >= 8) {
    const octets = [
      val[4] ^ COOKIE_BYTES[0],
      val[5] ^ COOKIE_BYTES[1],
      val[6] ^ COOKIE_BYTES[2],
      val[7] ^ COOKIE_BYTES[3]
    ]
    return { family: 'IPv4', port, address: octets.join('.') }
  }

  if (familyByte === 0x02 && val.length >= 20) {
    const raw = new Uint8Array(16)
    for (let i = 0; i < 4; i++) raw[i] = val[4 + i] ^ COOKIE_BYTES[i]
    for (let i = 0; i < 12; i++) raw[4 + i] = val[8 + i] ^ transactionId[i]
    return { family: 'IPv6', port, address: bytesToIpv6(raw) }
  }

  return null
}

export function isStunPacket (buf) {
  if (!buf || buf.length < STUN_HEADER_LENGTH) return false
  if ((buf[0] & 0xc0) !== 0) return false
  const msgLen = (buf[2] << 8) | buf[3]
  if ((msgLen & 3) !== 0 || STUN_HEADER_LENGTH + msgLen !== buf.length) return false
  const cookie = ((buf[4] << 24) | (buf[5] << 16) | (buf[6] << 8) | buf[7]) >>> 0
  return cookie === STUN_MAGIC_COOKIE
}

export function encodeStun (options) {
  const {
    type,
    transactionId = crypto.randomBytes(12),
    attributes = {},
    integrityKey = null,
    fingerprint = true
  } = options

  if (transactionId.length !== 12) {
    throw new TypeError('STUN transactionId must be exactly 12 bytes')
  }

  const chunks = []

  if (attributes.username !== undefined) {
    chunks.push(encodeTlv(ATTR_USERNAME, textEncoder.encode(attributes.username)))
  }

  if (attributes.priority !== undefined) {
    const b = Buffer.alloc(4)
    b.writeUInt32BE(attributes.priority >>> 0, 0)
    chunks.push(encodeTlv(ATTR_PRIORITY, b))
  }

  if (attributes.iceControlling !== undefined) {
    const b = Buffer.alloc(8)
    b.writeBigUInt64BE(BigInt(attributes.iceControlling), 0)
    chunks.push(encodeTlv(ATTR_ICE_CONTROLLING, b))
  }

  if (attributes.iceControlled !== undefined) {
    const b = Buffer.alloc(8)
    b.writeBigUInt64BE(BigInt(attributes.iceControlled), 0)
    chunks.push(encodeTlv(ATTR_ICE_CONTROLLED, b))
  }

  if (attributes.useCandidate) {
    chunks.push(encodeTlv(ATTR_USE_CANDIDATE, new Uint8Array(0)))
  }

  if (attributes.xorMappedAddress !== undefined) {
    chunks.push(
      encodeTlv(
        ATTR_XOR_MAPPED_ADDRESS,
        encodeXorMappedAddress(attributes.xorMappedAddress, transactionId)
      )
    )
  }

  if (attributes.errorCode !== undefined) {
    const { code, reason = '' } = attributes.errorCode
    const reasonBytes = textEncoder.encode(reason)
    const b = Buffer.alloc(4 + reasonBytes.length)
    b[2] = Math.floor(code / 100) & 0x07
    b[3] = code % 100
    b.set(reasonBytes, 4)
    chunks.push(encodeTlv(ATTR_ERROR_CODE, b))
  }

  if (attributes.software !== undefined) {
    chunks.push(encodeTlv(ATTR_SOFTWARE, textEncoder.encode(attributes.software)))
  }

  const bodyBeforeMi = Buffer.concat(chunks)
  const extraLen = (integrityKey !== null ? 24 : 0) + (fingerprint ? 8 : 0)
  const out = Buffer.alloc(STUN_HEADER_LENGTH + bodyBeforeMi.length + extraLen)

  out.writeUInt16BE(type & 0x3fff, 0)
  out.writeUInt32BE(STUN_MAGIC_COOKIE, 4)
  out.set(transactionId, 8)
  out.set(bodyBeforeMi, STUN_HEADER_LENGTH)

  let offset = STUN_HEADER_LENGTH + bodyBeforeMi.length

  if (integrityKey !== null) {
    // Header length MUST cover attributes up to and including MESSAGE-INTEGRITY (24B), excluding FINGERPRINT
    out.writeUInt16BE(bodyBeforeMi.length + 24, 2)
    const hmac = crypto
      .createHmac('sha1', integrityKey)
      .update(out.subarray(0, offset))
      .digest()
    out.writeUInt16BE(ATTR_MESSAGE_INTEGRITY, offset)
    out.writeUInt16BE(20, offset + 2)
    out.set(hmac, offset + 4)
    offset += 24
  }

  if (fingerprint) {
    out.writeUInt16BE(offset + 8 - STUN_HEADER_LENGTH, 2)
    const fp = stunFingerprint(out.subarray(0, offset))
    out.writeUInt16BE(ATTR_FINGERPRINT, offset)
    out.writeUInt16BE(4, offset + 2)
    out.writeUInt32BE(fp, offset + 4)
    offset += 8
  } else {
    out.writeUInt16BE(offset - STUN_HEADER_LENGTH, 2)
  }

  return new Uint8Array(out.buffer, out.byteOffset, out.byteLength)
}

export function verifyMessageIntegrity (packet, integrityKey, miOffset) {
  if (miOffset === undefined || miOffset < STUN_HEADER_LENGTH || miOffset + 24 > packet.length) {
    return false
  }
  const attrType = (packet[miOffset] << 8) | packet[miOffset + 1]
  const attrLen = (packet[miOffset + 2] << 8) | packet[miOffset + 3]
  if (attrType !== ATTR_MESSAGE_INTEGRITY || attrLen !== 20) return false

  const prefix = Buffer.from(packet.subarray(0, miOffset))
  prefix.writeUInt16BE((miOffset - STUN_HEADER_LENGTH) + 24, 2)

  const expected = crypto.createHmac('sha1', integrityKey).update(prefix).digest()
  const actual = packet.subarray(miOffset + 4, miOffset + 24)
  return crypto.timingSafeEqual(expected, actual)
}

export function decodeStun (input, options = {}) {
  const buf = input instanceof Uint8Array ? input : new Uint8Array(input)
  if (!isStunPacket(buf)) return null

  const view = Buffer.from(buf.buffer, buf.byteOffset, buf.byteLength)
  const type = view.readUInt16BE(0)
  const length = view.readUInt16BE(2)
  const transactionId = new Uint8Array(buf.slice(8, 20))

  const attributes = {}
  let offset = STUN_HEADER_LENGTH
  let miOffset
  let hasFingerprint = false
  let fingerprintValid = null

  while (offset < STUN_HEADER_LENGTH + length) {
    if (offset + 4 > buf.length) return null
    const attrType = view.readUInt16BE(offset)
    const attrLen = view.readUInt16BE(offset + 2)
    const valueStart = offset + 4
    const valueEnd = valueStart + attrLen
    if (valueEnd > buf.length) return null

    const val = buf.subarray(valueStart, valueEnd)

    if (attrType === ATTR_USERNAME) {
      attributes.username = textDecoder.decode(val)
    } else if (attrType === ATTR_PRIORITY && attrLen === 4) {
      attributes.priority = view.readUInt32BE(valueStart)
    } else if (attrType === ATTR_USE_CANDIDATE) {
      attributes.useCandidate = true
    } else if (attrType === ATTR_ICE_CONTROLLING && attrLen === 8) {
      attributes.iceControlling = view.readBigUInt64BE(valueStart)
    } else if (attrType === ATTR_ICE_CONTROLLED && attrLen === 8) {
      attributes.iceControlled = view.readBigUInt64BE(valueStart)
    } else if (attrType === ATTR_XOR_MAPPED_ADDRESS) {
      const decoded = decodeXorMappedAddress(val, transactionId)
      if (decoded) attributes.xorMappedAddress = decoded
    } else if (attrType === ATTR_ERROR_CODE && attrLen >= 4) {
      const code = ((val[2] & 0x07) * 100) + val[3]
      const reason = textDecoder.decode(val.subarray(4))
      attributes.errorCode = { code, reason }
    } else if (attrType === ATTR_SOFTWARE) {
      attributes.software = textDecoder.decode(val)
    } else if (attrType === ATTR_MESSAGE_INTEGRITY && attrLen === 20) {
      miOffset = offset
      attributes.messageIntegrity = new Uint8Array(val)
    } else if (attrType === ATTR_FINGERPRINT && attrLen === 4) {
      hasFingerprint = true
      const actualFp = view.readUInt32BE(valueStart)
      const prefix = Buffer.from(buf.subarray(0, offset))
      prefix.writeUInt16BE((offset - STUN_HEADER_LENGTH) + 8, 2)
      fingerprintValid = actualFp === stunFingerprint(prefix)
      attributes.fingerprint = actualFp
    }

    offset += 4 + pad4(attrLen)
  }

  let integrityValid = null
  if (options.integrityKey !== undefined && options.integrityKey !== null) {
    integrityValid = verifyMessageIntegrity(buf, options.integrityKey, miOffset)
  }

  return {
    type,
    length,
    transactionId,
    attributes,
    hasMessageIntegrity: miOffset !== undefined,
    messageIntegrityOffset: miOffset,
    integrityValid,
    hasFingerprint,
    fingerprintValid
  }
}
