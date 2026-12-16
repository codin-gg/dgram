import crypto from 'node:crypto'
import { concatBytes } from './record.js'

// OID 1.2.840.10045.4.3.2 (ecdsa-with-SHA256)
const OID_ECDSA_WITH_SHA256 = new Uint8Array([0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02])
// OID 2.5.4.3 (id-at-commonName)
const OID_COMMON_NAME = new Uint8Array([0x06, 0x03, 0x55, 0x04, 0x03])
const textEncoder = new TextEncoder()

export function encodeDerLength (len) {
  if (len < 0x80) return new Uint8Array([len])
  if (len <= 0xff) return new Uint8Array([0x81, len])
  return new Uint8Array([0x82, (len >>> 8) & 0xff, len & 0xff])
}

function derWrap (tag, content) {
  return concatBytes([new Uint8Array([tag]), encodeDerLength(content.byteLength), content])
}

function derSequence (items) {
  return derWrap(0x30, concatBytes(items))
}

function derSet (items) {
  return derWrap(0x31, concatBytes(items))
}

export function derInteger (positiveBytes) {
  let start = 0
  while (start < positiveBytes.byteLength - 1 && positiveBytes[start] === 0 && (positiveBytes[start + 1] & 0x80) === 0) {
    start++
  }
  const sliced = positiveBytes.subarray(start)
  const payload = (sliced[0] & 0x80) !== 0
    ? concatBytes([new Uint8Array([0x00]), sliced])
    : sliced
  return derWrap(0x02, payload)
}

function derBitString (bytes) {
  return derWrap(0x03, concatBytes([new Uint8Array([0x00]), bytes]))
}

function derUtf8String (str) {
  return derWrap(0x0c, textEncoder.encode(str))
}

function derTime (date) {
  const year = date.getUTCFullYear()
  const pad2 = (n) => String(n).padStart(2, '0')
  const rest = (
    pad2(date.getUTCMonth() + 1) +
    pad2(date.getUTCDate()) +
    pad2(date.getUTCHours()) +
    pad2(date.getUTCMinutes()) +
    pad2(date.getUTCSeconds()) +
    'Z'
  )
  if (year >= 1950 && year <= 2049) {
    return derWrap(0x17, textEncoder.encode(pad2(year % 100) + rest))
  }
  return derWrap(0x18, textEncoder.encode(String(year) + rest))
}

function encodeCommonName (commonName) {
  const attrTypeAndValue = derSequence([OID_COMMON_NAME, derUtf8String(commonName)])
  return derSequence([derSet([attrTypeAndValue])])
}

const HEX_UPPER = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, '0').toUpperCase())

export function computeCertFingerprint (certDer) {
  const digest = crypto.createHash('sha256').update(certDer).digest()
  let out = HEX_UPPER[digest[0]]
  for (let i = 1; i < 32; i++) out += ':' + HEX_UPPER[digest[i]]
  return out
}

export function generateSelfSignedCertificate (options = {}) {
  const {
    commonName = 'WebRTC',
    notBefore = new Date(Date.now() - 86_400_000),
    notAfter = new Date(Date.now() + 30 * 86_400_000)
  } = options

  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', {
    namedCurve: 'prime256v1'
  })

  const spkiDer = new Uint8Array(publicKey.export({ type: 'spki', format: 'der' }))
  const serialBytes = crypto.getRandomValues(new Uint8Array(16))
  serialBytes[0] = (serialBytes[0] & 0x7f) | 0x01

  const versionExplicit = derWrap(0xa0, new Uint8Array([0x02, 0x01, 0x02]))
  const sigAlg = derSequence([OID_ECDSA_WITH_SHA256])
  const name = encodeCommonName(commonName)
  const validity = derSequence([derTime(notBefore), derTime(notAfter)])

  const tbsDer = derSequence([
    versionExplicit,
    derInteger(serialBytes),
    sigAlg,
    name,
    validity,
    name,
    spkiDer
  ])

  const signatureDer = new Uint8Array(crypto.sign('sha256', tbsDer, privateKey))
  const certDer = derSequence([
    tbsDer,
    sigAlg,
    derBitString(signatureDer)
  ])

  return {
    certDer,
    publicKey,
    privateKey,
    fingerprint: computeCertFingerprint(certDer)
  }
}
