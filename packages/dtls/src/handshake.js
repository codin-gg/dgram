import crypto from 'node:crypto'
import { Buffer } from 'node:buffer'
import { DTLS_VERSION_1_2 } from './record.js'
import { readUint24BE, writeUint24BE } from './fragment.js'

export const HS_CLIENT_HELLO = 1
export const HS_SERVER_HELLO = 2
export const HS_HELLO_VERIFY_REQUEST = 3
export const HS_CERTIFICATE = 11
export const HS_SERVER_KEY_EXCHANGE = 12
export const HS_CERTIFICATE_REQUEST = 13
export const HS_SERVER_HELLO_DONE = 14
export const HS_CERTIFICATE_VERIFY = 15
export const HS_CLIENT_KEY_EXCHANGE = 16
export const HS_FINISHED = 20

export const CIPHER_ECDHE_ECDSA_AES_128_GCM_SHA256 = 0xc02b
export const CIPHER_EMPTY_RENEGOTIATION_INFO_SCSV = 0x00ff
export const NAMED_CURVE_SECP256R1 = 0x0017
export const SIG_ECDSA_SECP256R1_SHA256 = 0x0403

export const EXT_SUPPORTED_GROUPS = 0x000a
export const EXT_EC_POINT_FORMATS = 0x000b
export const EXT_SIGNATURE_ALGORITHMS = 0x000d
export const EXT_USE_SRTP = 0x000e
export const EXT_EXTENDED_MASTER_SECRET = 0x0017
export const EXT_RENEGOTIATION_INFO = 0xff01

const HASH_BY_TLS_ID = {
  4: 'sha256',
  5: 'sha384',
  6: 'sha512'
}

function encodeExtension (type, payload) {
  const out = Buffer.alloc(4 + payload.length)
  out.writeUInt16BE(type, 0)
  out.writeUInt16BE(payload.length, 2)
  out.set(payload, 4)
  return out
}

export function encodeClientHello ({ clientRandom, cookie = new Uint8Array(0) }) {
  const extensions = Buffer.concat([
    encodeExtension(EXT_SUPPORTED_GROUPS, Buffer.from([0x00, 0x02, 0x00, 0x17])),
    encodeExtension(EXT_EC_POINT_FORMATS, Buffer.from([0x01, 0x00])),
    encodeExtension(EXT_SIGNATURE_ALGORITHMS, Buffer.from([0x00, 0x02, 0x04, 0x03])),
    encodeExtension(EXT_EXTENDED_MASTER_SECRET, Buffer.alloc(0)),
    encodeExtension(EXT_RENEGOTIATION_INFO, Buffer.from([0x00])),
    encodeExtension(EXT_USE_SRTP, Buffer.from([0x00, 0x04, 0x00, 0x07, 0x00, 0x01, 0x00]))
  ])

  const out = Buffer.alloc(2 + 32 + 1 + 1 + cookie.length + 4 + 2 + 2 + extensions.length)
  let off = 0
  out.writeUInt16BE(DTLS_VERSION_1_2, off); off += 2
  out.set(clientRandom, off); off += 32
  out[off++] = 0 // session_id length
  out[off++] = cookie.length
  out.set(cookie, off); off += cookie.length
  out.writeUInt16BE(2, off); off += 2 // cipher_suites length
  out.writeUInt16BE(CIPHER_ECDHE_ECDSA_AES_128_GCM_SHA256, off); off += 2
  out[off++] = 1 // compression_methods length
  out[off++] = 0 // null compression
  out.writeUInt16BE(extensions.length, off); off += 2
  out.set(extensions, off)
  return new Uint8Array(out.buffer, out.byteOffset, out.byteLength)
}

export function decodeClientHello (body) {
  if (body.length < 38) return null
  const view = Buffer.from(body.buffer, body.byteOffset, body.byteLength)
  let off = 0
  const version = view.readUInt16BE(off); off += 2
  const clientRandom = body.slice(off, off + 32); off += 32
  const sidLen = body[off++]
  if (off + sidLen + 1 > body.length) return null
  const sessionId = body.slice(off, off + sidLen); off += sidLen

  const cookieLen = body[off++]
  if (off + cookieLen + 2 > body.length) return null
  const cookie = body.slice(off, off + cookieLen); off += cookieLen

  const csLen = view.readUInt16BE(off); off += 2
  if (off + csLen + 1 > body.length || (csLen & 1) !== 0) return null
  const cipherSuites = []
  for (let i = 0; i < csLen; i += 2) {
    cipherSuites.push(view.readUInt16BE(off + i))
  }
  off += csLen

  const compLen = body[off++]
  if (off + compLen > body.length) return null
  off += compLen

  let hasExtendedMasterSecret = false
  let hasRenegotiationInfo = cipherSuites.includes(CIPHER_EMPTY_RENEGOTIATION_INFO_SCSV)
  let hasEcPointFormats = false
  const srtpProfiles = []

  if (off + 2 <= body.length) {
    const extTotal = view.readUInt16BE(off); off += 2
    const extEnd = Math.min(body.length, off + extTotal)
    while (off + 4 <= extEnd) {
      const extType = view.readUInt16BE(off)
      const extLen = view.readUInt16BE(off + 2)
      off += 4
      if (off + extLen > extEnd) break
      const extVal = body.subarray(off, off + extLen)
      off += extLen

      if (extType === EXT_EXTENDED_MASTER_SECRET) {
        hasExtendedMasterSecret = true
      } else if (extType === EXT_RENEGOTIATION_INFO) {
        hasRenegotiationInfo = true
      } else if (extType === EXT_EC_POINT_FORMATS) {
        hasEcPointFormats = true
      } else if (extType === EXT_USE_SRTP && extVal.length >= 3) {
        const listLen = (extVal[0] << 8) | extVal[1]
        for (let i = 2; i + 1 < 2 + listLen && i + 1 < extVal.length; i += 2) {
          srtpProfiles.push((extVal[i] << 8) | extVal[i + 1])
        }
      }
    }
  }

  return {
    version,
    clientRandom,
    sessionId,
    cookie,
    cipherSuites,
    hasExtendedMasterSecret,
    hasRenegotiationInfo,
    hasEcPointFormats,
    srtpProfiles
  }
}

export function encodeHelloVerifyRequest (cookie) {
  const out = Buffer.alloc(3 + cookie.length)
  out.writeUInt16BE(DTLS_VERSION_1_2, 0)
  out[2] = cookie.length
  out.set(cookie, 3)
  return new Uint8Array(out.buffer, out.byteOffset, out.byteLength)
}

export function decodeHelloVerifyRequest (body) {
  if (body.length < 3) return null
  const cookieLen = body[2]
  if (3 + cookieLen > body.length) return null
  return { cookie: body.slice(3, 3 + cookieLen) }
}

export function encodeServerHello ({
  serverRandom,
  extendedMasterSecret = true,
  renegotiationInfo = true,
  ecPointFormats = true,
  srtpProfile = null
}) {
  const extChunks = []
  if (extendedMasterSecret) extChunks.push(encodeExtension(EXT_EXTENDED_MASTER_SECRET, Buffer.alloc(0)))
  if (renegotiationInfo) extChunks.push(encodeExtension(EXT_RENEGOTIATION_INFO, Buffer.from([0x00])))
  if (ecPointFormats) extChunks.push(encodeExtension(EXT_EC_POINT_FORMATS, Buffer.from([0x01, 0x00])))
  if (srtpProfile !== null) {
    const srtp = Buffer.from([0x00, 0x02, (srtpProfile >>> 8) & 0xff, srtpProfile & 0xff, 0x00])
    extChunks.push(encodeExtension(EXT_USE_SRTP, srtp))
  }
  const extensions = Buffer.concat(extChunks)

  const out = Buffer.alloc(2 + 32 + 1 + 2 + 1 + 2 + extensions.length)
  let off = 0
  out.writeUInt16BE(DTLS_VERSION_1_2, off); off += 2
  out.set(serverRandom, off); off += 32
  out[off++] = 0 // session_id length
  out.writeUInt16BE(CIPHER_ECDHE_ECDSA_AES_128_GCM_SHA256, off); off += 2
  out[off++] = 0 // null compression
  out.writeUInt16BE(extensions.length, off); off += 2
  out.set(extensions, off)
  return new Uint8Array(out.buffer, out.byteOffset, out.byteLength)
}

export function decodeServerHello (body) {
  if (body.length < 38) return null
  const view = Buffer.from(body.buffer, body.byteOffset, body.byteLength)
  let off = 0
  const version = view.readUInt16BE(off); off += 2
  const serverRandom = body.slice(off, off + 32); off += 32
  const sidLen = body[off++]
  if (off + sidLen + 3 > body.length) return null
  off += sidLen
  const cipherSuite = view.readUInt16BE(off); off += 2
  const compression = body[off++]

  let hasExtendedMasterSecret = false
  let srtpProfile = null
  if (off + 2 <= body.length) {
    const extTotal = view.readUInt16BE(off); off += 2
    const extEnd = Math.min(body.length, off + extTotal)
    while (off + 4 <= extEnd) {
      const extType = view.readUInt16BE(off)
      const extLen = view.readUInt16BE(off + 2)
      off += 4
      if (off + extLen > extEnd) break
      if (extType === EXT_EXTENDED_MASTER_SECRET) hasExtendedMasterSecret = true
      else if (extType === EXT_USE_SRTP && extLen >= 5) srtpProfile = view.readUInt16BE(off + 2)
      off += extLen
    }
  }

  return { version, serverRandom, cipherSuite, compression, hasExtendedMasterSecret, srtpProfile }
}

export function encodeCertificate (certDer) {
  const out = Buffer.alloc(6 + certDer.length)
  writeUint24BE(out, 3 + certDer.length, 0)
  writeUint24BE(out, certDer.length, 3)
  out.set(certDer, 6)
  return new Uint8Array(out.buffer, out.byteOffset, out.byteLength)
}

export function decodeCertificate (body) {
  if (body.length < 6) return null
  const totalLen = readUint24BE(body, 0)
  if (3 + totalLen > body.length || totalLen < 3) return null
  const leafLen = readUint24BE(body, 3)
  if (6 + leafLen > body.length || leafLen === 0) return null
  return { leafCertDer: body.slice(6, 6 + leafLen) }
}

export function encodeServerKeyExchange ({ ecdhPublicKey, clientRandom, serverRandom, signingKey }) {
  const ecParams = Buffer.alloc(4 + ecdhPublicKey.length)
  ecParams[0] = 0x03 // named_curve
  ecParams.writeUInt16BE(NAMED_CURVE_SECP256R1, 1)
  ecParams[3] = ecdhPublicKey.length
  ecParams.set(ecdhPublicKey, 4)

  const toSign = Buffer.concat([Buffer.from(clientRandom), Buffer.from(serverRandom), ecParams])
  const sig = crypto.sign('sha256', toSign, signingKey)

  const out = Buffer.alloc(ecParams.length + 4 + sig.length)
  out.set(ecParams, 0)
  out.writeUInt16BE(SIG_ECDSA_SECP256R1_SHA256, ecParams.length)
  out.writeUInt16BE(sig.length, ecParams.length + 2)
  out.set(sig, ecParams.length + 4)
  return new Uint8Array(out.buffer, out.byteOffset, out.byteLength)
}

export function decodeAndVerifyServerKeyExchange ({ body, clientRandom, serverRandom, remotePublicKey }) {
  if (body.length < 8) return null
  const curveType = body[0]
  const namedCurve = (body[1] << 8) | body[2]
  const pubLen = body[3]
  if (curveType !== 0x03 || namedCurve !== NAMED_CURVE_SECP256R1) return null
  const paramsLen = 4 + pubLen
  if (paramsLen + 4 > body.length) return null

  const ecParams = body.subarray(0, paramsLen)
  const serverEcdhPublicKey = body.slice(4, paramsLen)
  const hashId = body[paramsLen]
  const sigAlgId = body[paramsLen + 1]
  const sigLen = (body[paramsLen + 2] << 8) | body[paramsLen + 3]
  if (sigAlgId !== 3 || paramsLen + 4 + sigLen > body.length) return null

  const hashName = HASH_BY_TLS_ID[hashId]
  if (!hashName) return null
  const sig = body.subarray(paramsLen + 4, paramsLen + 4 + sigLen)
  const signedPayload = Buffer.concat([Buffer.from(clientRandom), Buffer.from(serverRandom), Buffer.from(ecParams)])

  if (!crypto.verify(hashName, signedPayload, remotePublicKey, sig)) return null
  return { serverEcdhPublicKey }
}

export function encodeCertificateRequest () {
  // certificate_types=[0x40 ecdsa_sign], sig_algs=[0x0403, 0x0503, 0x0603], ca_names=[]
  return new Uint8Array([
    0x01, 0x40,
    0x00, 0x06, 0x04, 0x03, 0x05, 0x03, 0x06, 0x03,
    0x00, 0x00
  ])
}

export function encodeClientKeyExchange (ecdhPublicKey) {
  const out = Buffer.alloc(1 + ecdhPublicKey.length)
  out[0] = ecdhPublicKey.length
  out.set(ecdhPublicKey, 1)
  return new Uint8Array(out.buffer, out.byteOffset, out.byteLength)
}

export function decodeClientKeyExchange (body) {
  if (body.length < 2) return null
  const len = body[0]
  if (1 + len !== body.length) return null
  return { clientEcdhPublicKey: body.slice(1, 1 + len) }
}

export function encodeCertificateVerify (transcriptBytes, signingKey) {
  const sig = crypto.sign('sha256', transcriptBytes, signingKey)
  const out = Buffer.alloc(4 + sig.length)
  out.writeUInt16BE(SIG_ECDSA_SECP256R1_SHA256, 0)
  out.writeUInt16BE(sig.length, 2)
  out.set(sig, 4)
  return new Uint8Array(out.buffer, out.byteOffset, out.byteLength)
}

export function verifyCertificateVerify (body, transcriptBytes, remotePublicKey) {
  if (body.length < 4) return false
  const hashName = HASH_BY_TLS_ID[body[0]]
  const sigAlgId = body[1]
  const sigLen = (body[2] << 8) | body[3]
  if (!hashName || sigAlgId !== 3 || 4 + sigLen > body.length) return false
  const sig = body.subarray(4, 4 + sigLen)
  return crypto.verify(hashName, transcriptBytes, remotePublicKey, sig)
}
