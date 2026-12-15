import crypto from 'node:crypto'

const textEncoder = new TextEncoder()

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

export function pSha256 (secret, seed, outputLength) {
  const out = new Uint8Array(outputLength)
  let a = seed
  let offset = 0

  while (offset < outputLength) {
    a = crypto.createHmac('sha256', secret).update(a).digest()
    const chunk = crypto.createHmac('sha256', secret).update(a).update(seed).digest()
    const toCopy = Math.min(chunk.byteLength, outputLength - offset)
    out.set(chunk.subarray(0, toCopy), offset)
    offset += toCopy
  }

  return out
}

export function tls12Prf (secret, label, seed, outputLength) {
  const labelBytes = textEncoder.encode(label)
  const seedBytes = seed instanceof Uint8Array ? seed : new Uint8Array(seed)
  return pSha256(secret, concatBytes([labelBytes, seedBytes]), outputLength)
}

export function deriveMasterSecret (preMasterSecret, options) {
  const {
    clientRandom,
    serverRandom,
    transcriptHash = null,
    extendedMasterSecret = false
  } = options

  if (extendedMasterSecret) {
    if (!transcriptHash || transcriptHash.byteLength !== 32) {
      throw new TypeError('Extended Master Secret requires a 32-byte SHA-256 transcriptHash')
    }
    return tls12Prf(preMasterSecret, 'extended master secret', transcriptHash, 48)
  }

  return tls12Prf(preMasterSecret, 'master secret', concatBytes([clientRandom, serverRandom]), 48)
}

export function deriveKeyBlock (masterSecret, serverRandom, clientRandom) {
  const block = tls12Prf(masterSecret, 'key expansion', concatBytes([serverRandom, clientRandom]), 40)
  return {
    clientWriteKey: block.slice(0, 16),
    serverWriteKey: block.slice(16, 32),
    clientWriteIv: block.slice(32, 36),
    serverWriteIv: block.slice(36, 40)
  }
}

export function computeVerifyData (masterSecret, role, transcriptHash) {
  const label = role === 'client' ? 'client finished' : 'server finished'
  return tls12Prf(masterSecret, label, transcriptHash, 12)
}

export const SRTP_AES128_CM_HMAC_SHA1_80 = 0x0001
export const SRTP_AEAD_AES_128_GCM = 0x0007

export function exportKeyingMaterial (masterSecret, clientRandom, serverRandom, label, outputLength, context = null) {
  if (!masterSecret || !clientRandom || !serverRandom || clientRandom.byteLength !== 32 || serverRandom.byteLength !== 32) {
    throw new TypeError('exportKeyingMaterial requires masterSecret and 32-byte clientRandom/serverRandom')
  }
  let seed
  if (context === null || context === undefined) {
    seed = concatBytes([clientRandom, serverRandom])
  } else {
    const ctx = context instanceof Uint8Array ? context : new Uint8Array(context)
    const len = new Uint8Array(2)
    new DataView(len.buffer).setUint16(0, ctx.byteLength, false)
    seed = concatBytes([clientRandom, serverRandom, len, ctx])
  }
  return tls12Prf(masterSecret, label, seed, outputLength)
}

export function exportDtlsSrtpKeys ({ masterSecret, clientRandom, serverRandom, profile, role = 'client' }) {
  const keyLen = 16
  const saltLen = profile === SRTP_AEAD_AES_128_GCM ? 12 : (profile === SRTP_AES128_CM_HMAC_SHA1_80 ? 14 : 0)
  if (saltLen === 0) throw new RangeError(`Unsupported DTLS-SRTP protection profile: 0x${(profile ?? 0).toString(16)}`)

  const total = 2 * (keyLen + saltLen)
  const mat = exportKeyingMaterial(masterSecret, clientRandom, serverRandom, 'EXTRACTOR-dtls_srtp', total)
  const clientWriteMasterKey = mat.slice(0, keyLen)
  const serverWriteMasterKey = mat.slice(keyLen, 2 * keyLen)
  const clientWriteMasterSalt = mat.slice(2 * keyLen, (2 * keyLen) + saltLen)
  const serverWriteMasterSalt = mat.slice((2 * keyLen) + saltLen, total)
  const isClient = role === 'client'

  return {
    profile,
    clientWriteMasterKey,
    serverWriteMasterKey,
    clientWriteMasterSalt,
    serverWriteMasterSalt,
    localMasterKey: isClient ? clientWriteMasterKey : serverWriteMasterKey,
    localMasterSalt: isClient ? clientWriteMasterSalt : serverWriteMasterSalt,
    remoteMasterKey: isClient ? serverWriteMasterKey : clientWriteMasterKey,
    remoteMasterSalt: isClient ? serverWriteMasterSalt : clientWriteMasterSalt
  }
}
