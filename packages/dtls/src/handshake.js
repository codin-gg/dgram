import crypto from 'node:crypto'
import { DTLS_VERSION_1_2, concatBytes, viewOf } from './record.js'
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

const copySlice = (u8, start, end) => new Uint8Array(u8.subarray(start, end))

function parseExtensions (dv, body, off, onExt) {
  if (off + 2 > body.byteLength) return
  const extTotal = dv.getUint16(off, false)
  off += 2
  const extEnd = Math.min(body.byteLength, off + extTotal)
  while (off + 4 <= extEnd) {
    const extType = dv.getUint16(off, false)
    const extLen = dv.getUint16(off + 2, false)
    off += 4
    if (off + extLen > extEnd) break
    onExt(extType, body.subarray(off, off + extLen), dv, off)
    off += extLen
  }
}

function encodeExtension (type, payload) {
  const out = new Uint8Array(4 + payload.byteLength)
  const dv = viewOf(out)
  dv.setUint16(0, type, false)
  dv.setUint16(2, payload.byteLength, false)
  out.set(payload, 4)
  return out
}

export function encodeClientHello ({ clientRandom, cookie = new Uint8Array(0) }) {
  const extensions = concatBytes([
    encodeExtension(EXT_SUPPORTED_GROUPS, new Uint8Array([0x00, 0x02, 0x00, 0x17])),
    encodeExtension(EXT_EC_POINT_FORMATS, new Uint8Array([0x01, 0x00])),
    encodeExtension(EXT_SIGNATURE_ALGORITHMS, new Uint8Array([0x00, 0x02, 0x04, 0x03])),
    encodeExtension(EXT_EXTENDED_MASTER_SECRET, new Uint8Array(0)),
    encodeExtension(EXT_RENEGOTIATION_INFO, new Uint8Array([0x00])),
    encodeExtension(EXT_USE_SRTP, new Uint8Array([0x00, 0x04, 0x00, 0x07, 0x00, 0x01, 0x00]))
  ])

  const out = new Uint8Array(2 + 32 + 1 + 1 + cookie.byteLength + 4 + 2 + 2 + extensions.byteLength)
  const dv = viewOf(out)
  let off = 0
  dv.setUint16(off, DTLS_VERSION_1_2, false); off += 2
  out.set(clientRandom, off); off += 32
  out[off++] = 0
  out[off++] = cookie.byteLength
  out.set(cookie, off); off += cookie.byteLength
  dv.setUint16(off, 2, false); off += 2
  dv.setUint16(off, CIPHER_ECDHE_ECDSA_AES_128_GCM_SHA256, false); off += 2
  out[off++] = 1
  out[off++] = 0
  dv.setUint16(off, extensions.byteLength, false); off += 2
  out.set(extensions, off)
  return out
}

export function decodeClientHello (body) {
  if (body.byteLength < 38) return null
  const dv = viewOf(body)
  let off = 0
  const version = dv.getUint16(off, false); off += 2
  const clientRandom = copySlice(body, off, off + 32); off += 32
  const sidLen = body[off++]
  if (off + sidLen + 1 > body.byteLength) return null
  const sessionId = copySlice(body, off, off + sidLen); off += sidLen

  const cookieLen = body[off++]
  if (off + cookieLen + 2 > body.byteLength) return null
  const cookie = copySlice(body, off, off + cookieLen); off += cookieLen

  const csLen = dv.getUint16(off, false); off += 2
  if (off + csLen + 1 > body.byteLength || (csLen & 1) !== 0) return null
  const cipherSuites = []
  for (let i = 0; i < csLen; i += 2) {
    cipherSuites.push(dv.getUint16(off + i, false))
  }
  off += csLen

  const compLen = body[off++]
  if (off + compLen > body.byteLength) return null
  off += compLen

  let hasExtendedMasterSecret = false
  let hasRenegotiationInfo = cipherSuites.includes(CIPHER_EMPTY_RENEGOTIATION_INFO_SCSV)
  let hasEcPointFormats = false
  const srtpProfiles = []

  parseExtensions(dv, body, off, (extType, extVal) => {
    if (extType === EXT_EXTENDED_MASTER_SECRET) {
      hasExtendedMasterSecret = true
    } else if (extType === EXT_RENEGOTIATION_INFO) {
      hasRenegotiationInfo = true
    } else if (extType === EXT_EC_POINT_FORMATS) {
      hasEcPointFormats = true
    } else if (extType === EXT_USE_SRTP && extVal.byteLength >= 3) {
      const listLen = (extVal[0] << 8) | extVal[1]
      for (let i = 2; i + 1 < 2 + listLen && i + 1 < extVal.byteLength; i += 2) {
        srtpProfiles.push((extVal[i] << 8) | extVal[i + 1])
      }
    }
  })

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
  const out = new Uint8Array(3 + cookie.byteLength)
  viewOf(out).setUint16(0, DTLS_VERSION_1_2, false)
  out[2] = cookie.byteLength
  out.set(cookie, 3)
  return out
}

export function decodeHelloVerifyRequest (body) {
  if (body.byteLength < 3) return null
  const cookieLen = body[2]
  if (3 + cookieLen > body.byteLength) return null
  return { cookie: copySlice(body, 3, 3 + cookieLen) }
}

export function encodeServerHello ({
  serverRandom,
  extendedMasterSecret = true,
  renegotiationInfo = true,
  ecPointFormats = true,
  srtpProfile = null
}) {
  const extChunks = []
  if (extendedMasterSecret) extChunks.push(encodeExtension(EXT_EXTENDED_MASTER_SECRET, new Uint8Array(0)))
  if (renegotiationInfo) extChunks.push(encodeExtension(EXT_RENEGOTIATION_INFO, new Uint8Array([0x00])))
  if (ecPointFormats) extChunks.push(encodeExtension(EXT_EC_POINT_FORMATS, new Uint8Array([0x01, 0x00])))
  if (srtpProfile !== null) {
    const srtp = new Uint8Array([0x00, 0x02, (srtpProfile >>> 8) & 0xff, srtpProfile & 0xff, 0x00])
    extChunks.push(encodeExtension(EXT_USE_SRTP, srtp))
  }
  const extensions = concatBytes(extChunks)

  const out = new Uint8Array(2 + 32 + 1 + 2 + 1 + 2 + extensions.byteLength)
  const dv = viewOf(out)
  let off = 0
  dv.setUint16(off, DTLS_VERSION_1_2, false); off += 2
  out.set(serverRandom, off); off += 32
  out[off++] = 0
  dv.setUint16(off, CIPHER_ECDHE_ECDSA_AES_128_GCM_SHA256, false); off += 2
  out[off++] = 0
  dv.setUint16(off, extensions.byteLength, false); off += 2
  out.set(extensions, off)
  return out
}

export function decodeServerHello (body) {
  if (body.byteLength < 38) return null
  const dv = viewOf(body)
  let off = 0
  const version = dv.getUint16(off, false); off += 2
  const serverRandom = copySlice(body, off, off + 32); off += 32
  const sidLen = body[off++]
  if (off + sidLen + 3 > body.byteLength) return null
  off += sidLen
  const cipherSuite = dv.getUint16(off, false); off += 2
  const compression = body[off++]

  let hasExtendedMasterSecret = false
  let srtpProfile = null
  parseExtensions(dv, body, off, (extType, extVal, extDv, extOff) => {
    if (extType === EXT_EXTENDED_MASTER_SECRET) hasExtendedMasterSecret = true
    else if (extType === EXT_USE_SRTP && extVal.byteLength >= 5) srtpProfile = extDv.getUint16(extOff + 2, false)
  })

  return { version, serverRandom, cipherSuite, compression, hasExtendedMasterSecret, srtpProfile }
}

export function encodeCertificate (certDer) {
  const out = new Uint8Array(6 + certDer.byteLength)
  writeUint24BE(out, 3 + certDer.byteLength, 0)
  writeUint24BE(out, certDer.byteLength, 3)
  out.set(certDer, 6)
  return out
}

export function decodeCertificate (body) {
  if (body.byteLength < 6) return null
  const totalLen = readUint24BE(body, 0)
  if (3 + totalLen > body.byteLength || totalLen < 3) return null
  const leafLen = readUint24BE(body, 3)
  if (6 + leafLen > body.byteLength || leafLen === 0) return null
  return { leafCertDer: copySlice(body, 6, 6 + leafLen) }
}

export function encodeServerKeyExchange ({ ecdhPublicKey, clientRandom, serverRandom, signingKey }) {
  const ecParams = new Uint8Array(4 + ecdhPublicKey.byteLength)
  ecParams[0] = 0x03
  viewOf(ecParams).setUint16(1, NAMED_CURVE_SECP256R1, false)
  ecParams[3] = ecdhPublicKey.byteLength
  ecParams.set(ecdhPublicKey, 4)

  const toSign = concatBytes([clientRandom, serverRandom, ecParams])
  const sig = crypto.sign('sha256', toSign, signingKey)

  const out = new Uint8Array(ecParams.byteLength + 4 + sig.byteLength)
  const dv = viewOf(out)
  out.set(ecParams, 0)
  dv.setUint16(ecParams.byteLength, SIG_ECDSA_SECP256R1_SHA256, false)
  dv.setUint16(ecParams.byteLength + 2, sig.byteLength, false)
  out.set(sig, ecParams.byteLength + 4)
  return out
}

export function decodeAndVerifyServerKeyExchange ({ body, clientRandom, serverRandom, remotePublicKey }) {
  if (body.byteLength < 8) return null
  const curveType = body[0]
  const namedCurve = (body[1] << 8) | body[2]
  const pubLen = body[3]
  if (curveType !== 0x03 || namedCurve !== NAMED_CURVE_SECP256R1) return null
  const paramsLen = 4 + pubLen
  if (paramsLen + 4 > body.byteLength) return null

  const ecParams = body.subarray(0, paramsLen)
  const serverEcdhPublicKey = copySlice(body, 4, paramsLen)
  const hashId = body[paramsLen]
  const sigAlgId = body[paramsLen + 1]
  const sigLen = (body[paramsLen + 2] << 8) | body[paramsLen + 3]
  if (sigAlgId !== 3 || paramsLen + 4 + sigLen > body.byteLength) return null

  const hashName = HASH_BY_TLS_ID[hashId]
  if (!hashName) return null
  const sig = body.subarray(paramsLen + 4, paramsLen + 4 + sigLen)
  const signedPayload = concatBytes([clientRandom, serverRandom, ecParams])

  if (!crypto.verify(hashName, signedPayload, remotePublicKey, sig)) return null
  return { serverEcdhPublicKey }
}

export function encodeCertificateRequest () {
  return new Uint8Array([
    0x01, 0x40,
    0x00, 0x06, 0x04, 0x03, 0x05, 0x03, 0x06, 0x03,
    0x00, 0x00
  ])
}

export function encodeClientKeyExchange (ecdhPublicKey) {
  const out = new Uint8Array(1 + ecdhPublicKey.byteLength)
  out[0] = ecdhPublicKey.byteLength
  out.set(ecdhPublicKey, 1)
  return out
}

export function decodeClientKeyExchange (body) {
  if (body.byteLength < 2) return null
  const len = body[0]
  if (1 + len !== body.byteLength) return null
  return { clientEcdhPublicKey: copySlice(body, 1, 1 + len) }
}

export function encodeCertificateVerify (transcriptBytes, signingKey) {
  const sig = crypto.sign('sha256', transcriptBytes, signingKey)
  const out = new Uint8Array(4 + sig.byteLength)
  const dv = viewOf(out)
  dv.setUint16(0, SIG_ECDSA_SECP256R1_SHA256, false)
  dv.setUint16(2, sig.byteLength, false)
  out.set(sig, 4)
  return out
}

export function verifyCertificateVerify (body, transcriptBytes, remotePublicKey) {
  if (body.byteLength < 4) return false
  const hashName = HASH_BY_TLS_ID[body[0]]
  const sigAlgId = body[1]
  const sigLen = (body[2] << 8) | body[3]
  if (!hashName || sigAlgId !== 3 || 4 + sigLen > body.byteLength) return false
  const sig = body.subarray(4, 4 + sigLen)
  return crypto.verify(hashName, transcriptBytes, remotePublicKey, sig)
}
