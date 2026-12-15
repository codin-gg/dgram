import crypto from 'node:crypto'
import {
  ATTR_ERROR_CODE,
  ATTR_SOFTWARE,
  ATTR_USERNAME,
  ATTR_XOR_MAPPED_ADDRESS,
  decodeStunErrorCode,
  decodeStunFrame,
  decodeXorMappedAddress,
  encodeStunErrorCode,
  encodeStunFrame,
  encodeStunTlv,
  encodeStunUint32Tlv,
  encodeXorMappedAddress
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

export function deriveLongTermKey (username, realm, password) {
  if (typeof username !== 'string' || typeof realm !== 'string' || typeof password !== 'string') {
    throw new TypeError('deriveLongTermKey requires string username, realm, and password')
  }
  const digest = crypto.createHash('md5').update(`${username}:${realm}:${password}`, 'utf8').digest()
  return new Uint8Array(digest)
}

export function encodeTurnMessage (options) {
  const {
    type,
    transactionId = crypto.getRandomValues(new Uint8Array(12)),
    attributes = {},
    integrityKey = null,
    fingerprint = true
  } = options

  if (transactionId.byteLength !== 12) {
    throw new TypeError('STUN/TURN transactionId must be exactly 12 bytes')
  }

  const tlvs = []
  if (attributes.username !== undefined) tlvs.push(encodeStunTlv(ATTR_USERNAME, textEncoder.encode(attributes.username)))
  if (attributes.realm !== undefined) tlvs.push(encodeStunTlv(ATTR_REALM, textEncoder.encode(attributes.realm)))
  if (attributes.nonce !== undefined) tlvs.push(encodeStunTlv(ATTR_NONCE, textEncoder.encode(attributes.nonce)))
  if (attributes.requestedTransport !== undefined) {
    tlvs.push(encodeStunTlv(ATTR_REQUESTED_TRANSPORT, new Uint8Array([attributes.requestedTransport & 0xff, 0, 0, 0])))
  }
  if (attributes.lifetime !== undefined) {
    tlvs.push(encodeStunUint32Tlv(ATTR_LIFETIME, attributes.lifetime))
  }
  if (attributes.channelNumber !== undefined) {
    const ch = attributes.channelNumber
    if (!Number.isInteger(ch) || ch < TURN_CHANNEL_MIN || ch > TURN_CHANNEL_MAX) {
      throw new RangeError('CHANNEL-NUMBER must be in 0x4000..0x7fff')
    }
    const b = new Uint8Array(4)
    new DataView(b.buffer).setUint16(0, ch, false)
    tlvs.push(encodeStunTlv(ATTR_CHANNEL_NUMBER, b))
  }
  const peers = attributes.xorPeerAddresses || (attributes.xorPeerAddress ? [attributes.xorPeerAddress] : null)
  if (peers) {
    for (const peer of peers) tlvs.push(encodeStunTlv(ATTR_XOR_PEER_ADDRESS, encodeXorMappedAddress(peer, transactionId)))
  }
  if (attributes.xorRelayedAddress !== undefined) {
    tlvs.push(encodeStunTlv(ATTR_XOR_RELAYED_ADDRESS, encodeXorMappedAddress(attributes.xorRelayedAddress, transactionId)))
  }
  if (attributes.xorMappedAddress !== undefined) {
    tlvs.push(encodeStunTlv(ATTR_XOR_MAPPED_ADDRESS, encodeXorMappedAddress(attributes.xorMappedAddress, transactionId)))
  }
  if (attributes.data !== undefined) {
    const d = attributes.data instanceof Uint8Array ? attributes.data : new Uint8Array(attributes.data)
    tlvs.push(encodeStunTlv(ATTR_DATA, d))
  }
  if (attributes.errorCode !== undefined) {
    tlvs.push(encodeStunErrorCode(attributes.errorCode.code, attributes.errorCode.reason))
  }
  if (attributes.software !== undefined) {
    tlvs.push(encodeStunTlv(ATTR_SOFTWARE, textEncoder.encode(attributes.software)))
  }

  return encodeStunFrame({ type, transactionId, tlvs, integrityKey, fingerprint })
}

export function decodeTurnMessage (input, options = {}) {
  return decodeStunFrame(input, options, (attrType, val, dv, valueStart, transactionId, attributes) => {
    if (attrType === ATTR_USERNAME) attributes.username = textDecoder.decode(val)
    else if (attrType === ATTR_REALM) attributes.realm = textDecoder.decode(val)
    else if (attrType === ATTR_NONCE) attributes.nonce = textDecoder.decode(val)
    else if (attrType === ATTR_REQUESTED_TRANSPORT && val.byteLength >= 4) attributes.requestedTransport = val[0]
    else if (attrType === ATTR_LIFETIME && val.byteLength === 4) attributes.lifetime = dv.getUint32(valueStart, false)
    else if (attrType === ATTR_CHANNEL_NUMBER && val.byteLength >= 4) attributes.channelNumber = dv.getUint16(valueStart, false)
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
    } else if (attrType === ATTR_ERROR_CODE && val.byteLength >= 4) {
      attributes.errorCode = decodeStunErrorCode(val)
    } else if (attrType === ATTR_SOFTWARE) {
      attributes.software = textDecoder.decode(val)
    }
  })
}
