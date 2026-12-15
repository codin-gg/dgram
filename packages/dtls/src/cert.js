import crypto from 'node:crypto'
import { Buffer } from 'node:buffer'

// OID 1.2.840.10045.4.3.2 (ecdsa-with-SHA256)
const OID_ECDSA_WITH_SHA256 = Buffer.from([0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02])
// OID 2.5.4.3 (id-at-commonName)
const OID_COMMON_NAME = Buffer.from([0x06, 0x03, 0x55, 0x04, 0x03])

function encodeDerLength (len) {
  if (len < 0x80) return Buffer.from([len])
  if (len <= 0xff) return Buffer.from([0x81, len])
  return Buffer.from([0x82, (len >>> 8) & 0xff, len & 0xff])
}

function derWrap (tag, content) {
  const lenBytes = encodeDerLength(content.length)
  return Buffer.concat([Buffer.from([tag]), lenBytes, content])
}

function derSequence (items) {
  return derWrap(0x30, Buffer.concat(items))
}

function derSet (items) {
  return derWrap(0x31, Buffer.concat(items))
}

function derInteger (positiveBytes) {
  let start = 0
  while (start < positiveBytes.length - 1 && positiveBytes[start] === 0 && (positiveBytes[start + 1] & 0x80) === 0) {
    start++
  }
  const sliced = positiveBytes.subarray(start)
  const payload = (sliced[0] & 0x80) !== 0
    ? Buffer.concat([Buffer.from([0x00]), sliced])
    : sliced
  return derWrap(0x02, payload)
}

function derBitString (bytes) {
  return derWrap(0x03, Buffer.concat([Buffer.from([0x00]), bytes]))
}

function derUtf8String (str) {
  return derWrap(0x0c, Buffer.from(str, 'utf8'))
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
    return derWrap(0x17, Buffer.from(pad2(year % 100) + rest, 'ascii'))
  }
  return derWrap(0x18, Buffer.from(String(year) + rest, 'ascii'))
}

function encodeCommonName (commonName) {
  const attrTypeAndValue = derSequence([OID_COMMON_NAME, derUtf8String(commonName)])
  return derSequence([derSet([attrTypeAndValue])])
}

export function computeCertFingerprint (certDer) {
  const hex = crypto.createHash('sha256').update(certDer).digest('hex').toUpperCase()
  const pairs = []
  for (let i = 0; i < hex.length; i += 2) {
    pairs.push(hex.slice(i, i + 2))
  }
  return pairs.join(':')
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

  const spkiDer = publicKey.export({ type: 'spki', format: 'der' })
  const serialBytes = crypto.randomBytes(16)
  serialBytes[0] = (serialBytes[0] & 0x7f) | 0x01

  const versionExplicit = derWrap(0xa0, Buffer.from([0x02, 0x01, 0x02]))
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

  const signatureDer = crypto.sign('sha256', tbsDer, privateKey)
  const certDer = new Uint8Array(
    derSequence([
      tbsDer,
      sigAlg,
      derBitString(signatureDer)
    ])
  )

  return {
    certDer,
    publicKey,
    privateKey,
    fingerprint: computeCertFingerprint(certDer)
  }
}
