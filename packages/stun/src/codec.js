import crypto from 'node:crypto'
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
const LEN_SCRATCH = new Uint8Array(2)

export function pad4 (len) {
  return (len + 3) & ~3
}

export function stunTxKey (tx) {
  const dv = new DataView(tx.buffer, tx.byteOffset, 12)
  return (dv.getBigUint64(0, false) << 32n) | BigInt(dv.getUint32(8, false))
}

export function encodeStunTlv (type, valueBytes) {
  const out = new Uint8Array(4 + pad4(valueBytes.byteLength))
  const dv = new DataView(out.buffer)
  dv.setUint16(0, type, false)
  dv.setUint16(2, valueBytes.byteLength, false)
  out.set(valueBytes, 4)
  return out
}

export function encodeStunUint32Tlv (type, value) {
  const b = new Uint8Array(4)
  new DataView(b.buffer).setUint32(0, value >>> 0, false)
  return encodeStunTlv(type, b)
}

export function encodeStunUint64Tlv (type, value) {
  const b = new Uint8Array(8)
  new DataView(b.buffer).setBigUint64(0, BigInt(value), false)
  return encodeStunTlv(type, b)
}

export function encodeStunErrorCode (code, reason = '') {
  const reasonBytes = textEncoder.encode(reason)
  const b = new Uint8Array(4 + reasonBytes.byteLength)
  b[2] = Math.floor(code / 100) & 0x07
  b[3] = code % 100
  b.set(reasonBytes, 4)
  return encodeStunTlv(ATTR_ERROR_CODE, b)
}

export function decodeStunErrorCode (val) {
  return {
    code: ((val[2] & 0x07) * 100) + val[3],
    reason: textDecoder.decode(val.subarray(4))
  }
}

export function isStunPacket (buf) {
  if (!buf || buf.byteLength < STUN_HEADER_LENGTH) return false
  if ((buf[0] & 0xc0) !== 0) return false
  const msgLen = (buf[2] << 8) | buf[3]
  if ((msgLen & 3) !== 0 || STUN_HEADER_LENGTH + msgLen !== buf.byteLength) return false
  const cookie = ((buf[4] << 24) | (buf[5] << 16) | (buf[6] << 8) | buf[7]) >>> 0
  return cookie === STUN_MAGIC_COOKIE
}

export function encodeStunFrame ({
  type,
  transactionId = crypto.getRandomValues(new Uint8Array(12)),
  tlvs = [],
  integrityKey = null,
  fingerprint = true
}) {
  if (transactionId.byteLength !== 12) {
    throw new TypeError('STUN transactionId must be exactly 12 bytes')
  }

  let bodyLen = 0
  for (const tlv of tlvs) bodyLen += tlv.byteLength
  const extraLen = (integrityKey !== null ? 24 : 0) + (fingerprint ? 8 : 0)
  const out = new Uint8Array(STUN_HEADER_LENGTH + bodyLen + extraLen)
  const dv = new DataView(out.buffer)

  dv.setUint16(0, type & 0x3fff, false)
  dv.setUint32(4, STUN_MAGIC_COOKIE, false)
  out.set(transactionId, 8)

  let offset = STUN_HEADER_LENGTH
  for (const tlv of tlvs) {
    out.set(tlv, offset)
    offset += tlv.byteLength
  }

  if (integrityKey !== null) {
    dv.setUint16(2, bodyLen + 24, false)
    const hmac = crypto.createHmac('sha1', integrityKey).update(out.subarray(0, offset)).digest()
    dv.setUint16(offset, ATTR_MESSAGE_INTEGRITY, false)
    dv.setUint16(offset + 2, 20, false)
    out.set(hmac, offset + 4)
    offset += 24
  }

  if (fingerprint) {
    dv.setUint16(2, offset + 8 - STUN_HEADER_LENGTH, false)
    const fp = stunFingerprint(out.subarray(0, offset))
    dv.setUint16(offset, ATTR_FINGERPRINT, false)
    dv.setUint16(offset + 2, 4, false)
    dv.setUint32(offset + 4, fp, false)
    offset += 8
  } else {
    dv.setUint16(2, offset - STUN_HEADER_LENGTH, false)
  }

  return out
}

export function encodeStun (options) {
  const {
    type,
    transactionId = crypto.getRandomValues(new Uint8Array(12)),
    attributes = {},
    integrityKey = null,
    fingerprint = true
  } = options

  const tlvs = []
  if (attributes.username !== undefined) {
    tlvs.push(encodeStunTlv(ATTR_USERNAME, textEncoder.encode(attributes.username)))
  }
  if (attributes.priority !== undefined) {
    tlvs.push(encodeStunUint32Tlv(ATTR_PRIORITY, attributes.priority))
  }
  if (attributes.iceControlling !== undefined) {
    tlvs.push(encodeStunUint64Tlv(ATTR_ICE_CONTROLLING, attributes.iceControlling))
  }
  if (attributes.iceControlled !== undefined) {
    tlvs.push(encodeStunUint64Tlv(ATTR_ICE_CONTROLLED, attributes.iceControlled))
  }
  if (attributes.useCandidate) {
    tlvs.push(encodeStunTlv(ATTR_USE_CANDIDATE, new Uint8Array(0)))
  }
  if (attributes.xorMappedAddress !== undefined) {
    tlvs.push(encodeStunTlv(ATTR_XOR_MAPPED_ADDRESS, encodeXorMappedAddress(attributes.xorMappedAddress, transactionId)))
  }
  if (attributes.errorCode !== undefined) {
    tlvs.push(encodeStunErrorCode(attributes.errorCode.code, attributes.errorCode.reason))
  }
  if (attributes.software !== undefined) {
    tlvs.push(encodeStunTlv(ATTR_SOFTWARE, textEncoder.encode(attributes.software)))
  }

  return encodeStunFrame({ type, transactionId, tlvs, integrityKey, fingerprint })
}

export function verifyMessageIntegrity (packet, integrityKey, miOffset) {
  if (miOffset === undefined || miOffset < STUN_HEADER_LENGTH || miOffset + 24 > packet.byteLength) {
    return false
  }
  const attrType = (packet[miOffset] << 8) | packet[miOffset + 1]
  const attrLen = (packet[miOffset + 2] << 8) | packet[miOffset + 3]
  if (attrType !== ATTR_MESSAGE_INTEGRITY || attrLen !== 20) return false

  const adjustedLen = (miOffset - STUN_HEADER_LENGTH) + 24
  LEN_SCRATCH[0] = (adjustedLen >>> 8) & 0xff
  LEN_SCRATCH[1] = adjustedLen & 0xff

  const expected = crypto.createHmac('sha1', integrityKey)
    .update(packet.subarray(0, 2))
    .update(LEN_SCRATCH)
    .update(packet.subarray(4, miOffset))
    .digest()
  const actual = packet.subarray(miOffset + 4, miOffset + 24)
  return crypto.timingSafeEqual(expected, actual)
}

export function decodeStunFrame (input, options = {}, onAttribute) {
  if (!input) return null
  const buf = input instanceof Uint8Array ? input : new Uint8Array(input)
  if (!isStunPacket(buf)) return null

  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength)
  const type = dv.getUint16(0, false)
  const length = dv.getUint16(2, false)
  const transactionId = new Uint8Array(buf.subarray(8, 20))
  const attributes = {}

  let offset = STUN_HEADER_LENGTH
  let miOffset
  let hasFingerprint = false
  let fingerprintValid = null

  while (offset < STUN_HEADER_LENGTH + length) {
    const attrType = dv.getUint16(offset, false)
    const attrLen = dv.getUint16(offset + 2, false)
    const valueStart = offset + 4
    const valueEnd = valueStart + attrLen
    if (valueEnd > STUN_HEADER_LENGTH + length) return null

    const val = buf.subarray(valueStart, valueEnd)
    if (attrType === ATTR_MESSAGE_INTEGRITY && attrLen === 20) {
      miOffset = offset
      attributes.messageIntegrity = new Uint8Array(val)
    } else if (attrType === ATTR_FINGERPRINT && attrLen === 4) {
      hasFingerprint = true
      const actualFp = dv.getUint32(valueStart, false)
      const adjustedLen = (offset - STUN_HEADER_LENGTH) + 8
      LEN_SCRATCH[0] = (adjustedLen >>> 8) & 0xff
      LEN_SCRATCH[1] = adjustedLen & 0xff
      fingerprintValid = actualFp === stunFingerprint(buf.subarray(0, 2), LEN_SCRATCH, buf.subarray(4, offset))
      attributes.fingerprint = actualFp
    } else {
      onAttribute(attrType, val, dv, valueStart, transactionId, attributes)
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

export function decodeStun (input, options = {}) {
  return decodeStunFrame(input, options, (attrType, val, dv, valueStart, transactionId, attributes) => {
    if (attrType === ATTR_USERNAME) {
      attributes.username = textDecoder.decode(val)
    } else if (attrType === ATTR_PRIORITY && val.byteLength === 4) {
      attributes.priority = dv.getUint32(valueStart, false)
    } else if (attrType === ATTR_USE_CANDIDATE) {
      attributes.useCandidate = true
    } else if (attrType === ATTR_ICE_CONTROLLING && val.byteLength === 8) {
      attributes.iceControlling = dv.getBigUint64(valueStart, false)
    } else if (attrType === ATTR_ICE_CONTROLLED && val.byteLength === 8) {
      attributes.iceControlled = dv.getBigUint64(valueStart, false)
    } else if (attrType === ATTR_XOR_MAPPED_ADDRESS) {
      const decoded = decodeXorMappedAddress(val, transactionId)
      if (decoded) attributes.xorMappedAddress = decoded
    } else if (attrType === ATTR_ERROR_CODE && val.byteLength >= 4) {
      attributes.errorCode = decodeStunErrorCode(val)
    } else if (attrType === ATTR_SOFTWARE) {
      attributes.software = textDecoder.decode(val)
    }
  })
}
