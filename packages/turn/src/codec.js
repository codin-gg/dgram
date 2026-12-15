import crypto from 'node:crypto'
import { Buffer } from 'node:buffer'
import {
  ATTR_ERROR_CODE,
  ATTR_FINGERPRINT,
  ATTR_MESSAGE_INTEGRITY,
  ATTR_SOFTWARE,
  ATTR_USERNAME,
  ATTR_XOR_MAPPED_ADDRESS,
  STUN_HEADER_LENGTH,
  STUN_MAGIC_COOKIE,
  decodeXorMappedAddress,
  encodeXorMappedAddress,
  isStunPacket,
  stunFingerprint,
  verifyMessageIntegrity
} from '@dgram/stun'
import { TURN_CHANNEL_MAX, TURN_CHANNEL_MIN } from './channel.js'

export const TURN_ALLOCATE_REQUEST = 0x0003
export const TURN_ALLOCATE_RESPONSE = 0x0103
export const TURN_ALLOCATE_ERROR_RESPONSE = 0x0113
export const TURN_REFRESH_REQUEST = 0x0004
export const TURN_REFRESH_RESPONSE = 0x0104
export const TURN_REFRESH_ERROR_RESPONSE = 0x0114
export const TURN_SEND_INDICATION = 0x0016
export const TURN_DATA_INDICATION = 0x0017
export const TURN_CREATE_PERMISSION_REQUEST = 0x0008
export const TURN_CREATE_PERMISSION_RESPONSE = 0x0108
export const TURN_CREATE_PERMISSION_ERROR_RESPONSE = 0x0118
export const TURN_CHANNEL_BIND_REQUEST = 0x0009
export const TURN_CHANNEL_BIND_RESPONSE = 0x0109
export const TURN_CHANNEL_BIND_ERROR_RESPONSE = 0x0119

export const ATTR_CHANNEL_NUMBER = 0x000c
export const ATTR_LIFETIME = 0x000d
export const ATTR_XOR_PEER_ADDRESS = 0x0012
export const ATTR_DATA = 0x0013
export const ATTR_REALM = 0x0014
export const ATTR_NONCE = 0x0015
export const ATTR_XOR_RELAYED_ADDRESS = 0x0016
export const ATTR_REQUESTED_TRANSPORT = 0x0019

export const TURN_TRANSPORT_UDP = 17

const textEncoder = new TextEncoder()
const textDecoder = new TextDecoder()

function pad4 (len) {
  return (len + 3) & ~3
}

function encodeTlv (type, valueBytes) {
  const out = Buffer.alloc(4 + pad4(valueBytes.length))
  out.writeUInt16BE(type, 0)
  out.writeUInt16BE(valueBytes.length, 2)
  out.set(valueBytes, 4)
  return out
}

export function deriveLongTermKey (username, realm, password) {
  if (typeof username !== 'string' || typeof realm !== 'string' || typeof password !== 'string') {
    throw new TypeError('deriveLongTermKey requires string username, realm, and password')
  }
  const digest = crypto.createHash('md5').update(`${username}:${realm}:${password}`, 'utf8').digest()
  return new Uint8Array(digest.buffer, digest.byteOffset, digest.byteLength)
}

export function encodeTurnMessage (options) {
  const {
    type,
    transactionId = crypto.randomBytes(12),
    attributes = {},
    integrityKey = null,
    fingerprint = true
  } = options

  if (transactionId.length !== 12) {
    throw new TypeError('STUN/TURN transactionId must be exactly 12 bytes')
  }

  const chunks = []
  if (attributes.username !== undefined) chunks.push(encodeTlv(ATTR_USERNAME, textEncoder.encode(attributes.username)))
  if (attributes.realm !== undefined) chunks.push(encodeTlv(ATTR_REALM, textEncoder.encode(attributes.realm)))
  if (attributes.nonce !== undefined) chunks.push(encodeTlv(ATTR_NONCE, textEncoder.encode(attributes.nonce)))
  if (attributes.requestedTransport !== undefined) {
    chunks.push(encodeTlv(ATTR_REQUESTED_TRANSPORT, new Uint8Array([attributes.requestedTransport & 0xff, 0, 0, 0])))
  }
  if (attributes.lifetime !== undefined) {
    const b = Buffer.alloc(4)
    b.writeUInt32BE(attributes.lifetime >>> 0, 0)
    chunks.push(encodeTlv(ATTR_LIFETIME, b))
  }
  if (attributes.channelNumber !== undefined) {
    const ch = attributes.channelNumber
    if (!Number.isInteger(ch) || ch < TURN_CHANNEL_MIN || ch > TURN_CHANNEL_MAX) {
      throw new RangeError('CHANNEL-NUMBER must be in 0x4000..0x7fff')
    }
    const b = Buffer.alloc(4)
    b.writeUInt16BE(ch, 0)
    chunks.push(encodeTlv(ATTR_CHANNEL_NUMBER, b))
  }
  const peers = attributes.xorPeerAddresses || (attributes.xorPeerAddress ? [attributes.xorPeerAddress] : null)
  if (peers) {
    for (const peer of peers) chunks.push(encodeTlv(ATTR_XOR_PEER_ADDRESS, encodeXorMappedAddress(peer, transactionId)))
  }
  if (attributes.xorRelayedAddress !== undefined) {
    chunks.push(encodeTlv(ATTR_XOR_RELAYED_ADDRESS, encodeXorMappedAddress(attributes.xorRelayedAddress, transactionId)))
  }
  if (attributes.xorMappedAddress !== undefined) {
    chunks.push(encodeTlv(ATTR_XOR_MAPPED_ADDRESS, encodeXorMappedAddress(attributes.xorMappedAddress, transactionId)))
  }
  if (attributes.data !== undefined) {
    const d = attributes.data instanceof Uint8Array ? attributes.data : new Uint8Array(attributes.data)
    chunks.push(encodeTlv(ATTR_DATA, d))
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

export function decodeTurnMessage (input, options = {}) {
  if (!input) return null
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

    if (attrType === ATTR_USERNAME) attributes.username = textDecoder.decode(val)
    else if (attrType === ATTR_REALM) attributes.realm = textDecoder.decode(val)
    else if (attrType === ATTR_NONCE) attributes.nonce = textDecoder.decode(val)
    else if (attrType === ATTR_REQUESTED_TRANSPORT && attrLen >= 4) attributes.requestedTransport = val[0]
    else if (attrType === ATTR_LIFETIME && attrLen === 4) attributes.lifetime = view.readUInt32BE(valueStart)
    else if (attrType === ATTR_CHANNEL_NUMBER && attrLen >= 4) attributes.channelNumber = view.readUInt16BE(valueStart)
    else if (attrType === ATTR_XOR_PEER_ADDRESS) {
      const peer = decodeXorMappedAddress(val, transactionId)
      if (peer) {
        if (!attributes.xorPeerAddresses) attributes.xorPeerAddresses = []
        attributes.xorPeerAddresses.push(peer)
        if (!attributes.xorPeerAddress) attributes.xorPeerAddress = peer
      }
    } else if (attrType === ATTR_XOR_RELAYED_ADDRESS) {
      const rel = decodeXorMappedAddress(val, transactionId)
      if (rel) attributes.xorRelayedAddress = rel
    } else if (attrType === ATTR_XOR_MAPPED_ADDRESS) {
      const mapped = decodeXorMappedAddress(val, transactionId)
      if (mapped) attributes.xorMappedAddress = mapped
    } else if (attrType === ATTR_DATA) {
      attributes.data = new Uint8Array(val)
    } else if (attrType === ATTR_ERROR_CODE && attrLen >= 4) {
      attributes.errorCode = {
        code: ((val[2] & 0x07) * 100) + val[3],
        reason: textDecoder.decode(val.subarray(4))
      }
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
