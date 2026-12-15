import crypto from 'node:crypto'
import { Buffer } from 'node:buffer'

export function pSha256 (secret, seed, outputLength) {
  const out = Buffer.alloc(outputLength)
  let a = seed
  let offset = 0

  while (offset < outputLength) {
    a = crypto.createHmac('sha256', secret).update(a).digest()
    const chunk = crypto.createHmac('sha256', secret).update(a).update(seed).digest()
    const toCopy = Math.min(chunk.length, outputLength - offset)
    chunk.copy(out, offset, 0, toCopy)
    offset += toCopy
  }

  return new Uint8Array(out.buffer, out.byteOffset, out.byteLength)
}

export function tls12Prf (secret, label, seed, outputLength) {
  const labelBytes = Buffer.from(label, 'ascii')
  const fullSeed = Buffer.concat([labelBytes, Buffer.from(seed)])
  return pSha256(secret, fullSeed, outputLength)
}

export function deriveMasterSecret (preMasterSecret, options) {
  const {
    clientRandom,
    serverRandom,
    transcriptHash = null,
    extendedMasterSecret = false
  } = options

  if (extendedMasterSecret) {
    if (!transcriptHash || transcriptHash.length !== 32) {
      throw new TypeError('Extended Master Secret requires a 32-byte SHA-256 transcriptHash')
    }
    return tls12Prf(preMasterSecret, 'extended master secret', transcriptHash, 48)
  }

  const seed = Buffer.concat([Buffer.from(clientRandom), Buffer.from(serverRandom)])
  return tls12Prf(preMasterSecret, 'master secret', seed, 48)
}

export function deriveKeyBlock (masterSecret, serverRandom, clientRandom) {
  const seed = Buffer.concat([Buffer.from(serverRandom), Buffer.from(clientRandom)])
  const block = tls12Prf(masterSecret, 'key expansion', seed, 40)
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
