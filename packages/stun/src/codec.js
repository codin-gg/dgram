import crypto from 'node:crypto'
import { Buffer } from 'node:buffer'
import { stunFingerprint } from './crc32.js'
import {
  STUN_MAGIC_COOKIE,
  decodeXorMappedAddress,
  encodeXorMappedAddress
} from './address.js'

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
    chunks.push(encodeTlv(ATTR_XOR_MAPPED_ADDRESS, encodeXorMappedAddress(attributes.xorMappedAddress, transactionId)))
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
    out.writeUInt16BE(bodyBeforeMi.length + 24, 2)
    const hmac = crypto.createHmac('sha1', integrityKey).update(out.subarray(0, offset)).digest()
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
