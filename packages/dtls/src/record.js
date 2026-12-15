import crypto from 'node:crypto'
import { Buffer } from 'node:buffer'

export const DTLS_VERSION_1_2 = 0xfefd
export const DTLS_VERSION_1_0 = 0xfeff
export const DTLS_RECORD_HEADER_LENGTH = 13

export const CONTENT_CHANGE_CIPHER_SPEC = 20
export const CONTENT_ALERT = 21
export const CONTENT_HANDSHAKE = 22
export const CONTENT_APPLICATION_DATA = 23

export function writeUint48BE (buf, value, offset) {
  const big = BigInt(value)
  buf[offset] = Number((big >> 40n) & 0xffn)
  buf[offset + 1] = Number((big >> 32n) & 0xffn)
  buf[offset + 2] = Number((big >> 24n) & 0xffn)
  buf[offset + 3] = Number((big >> 16n) & 0xffn)
  buf[offset + 4] = Number((big >> 8n) & 0xffn)
  buf[offset + 5] = Number(big & 0xffn)
}

export function readUint48BE (buf, offset) {
  return (
    (BigInt(buf[offset]) << 40n) |
    (BigInt(buf[offset + 1]) << 32n) |
    (BigInt(buf[offset + 2]) << 24n) |
    (BigInt(buf[offset + 3]) << 16n) |
    (BigInt(buf[offset + 4]) << 8n) |
    BigInt(buf[offset + 5])
  )
}

export class ReplayWindow {
  constructor () {
    this.highestSeq = -1n
    this.bitmap = 0n
  }

  check (seq) {
    const s = BigInt(seq)
    if (s < 0n) return false
    if (this.highestSeq < 0n || s > this.highestSeq) return true
    const diff = this.highestSeq - s
    if (diff >= 64n) return false
    return ((this.bitmap >> diff) & 1n) === 0n
  }

  mark (seq) {
    const s = BigInt(seq)
    if (this.highestSeq < 0n) {
      this.highestSeq = s
      this.bitmap = 1n
      return
    }
    if (s > this.highestSeq) {
      const shift = s - this.highestSeq
      this.bitmap = shift >= 64n ? 1n : (((this.bitmap << shift) | 1n) & 0xffffffffffffffffn)
      this.highestSeq = s
      return
    }
    const diff = this.highestSeq - s
    if (diff < 64n) {
      this.bitmap |= (1n << diff)
    }
  }
}

export function serializePlaintextRecord ({ contentType, epoch = 0, sequenceNumber, fragment, version = DTLS_VERSION_1_2 }) {
  const out = Buffer.alloc(DTLS_RECORD_HEADER_LENGTH + fragment.length)
  out[0] = contentType
  out.writeUInt16BE(version, 1)
  out.writeUInt16BE(epoch, 3)
  writeUint48BE(out, sequenceNumber, 5)
  out.writeUInt16BE(fragment.length, 11)
  out.set(fragment, DTLS_RECORD_HEADER_LENGTH)
  return new Uint8Array(out.buffer, out.byteOffset, out.byteLength)
}

export function parseDtlsRecords (datagram) {
  const buf = datagram instanceof Uint8Array ? datagram : new Uint8Array(datagram)
  const view = Buffer.from(buf.buffer, buf.byteOffset, buf.byteLength)
  const records = []
  let offset = 0

  while (offset + DTLS_RECORD_HEADER_LENGTH <= buf.length) {
    const contentType = buf[offset]
    if (contentType < 20 || contentType > 23) break
    const version = view.readUInt16BE(offset + 1)
    if (version !== DTLS_VERSION_1_2 && version !== DTLS_VERSION_1_0) break
    const epoch = view.readUInt16BE(offset + 3)
    const sequenceNumber = readUint48BE(buf, offset + 5)
    const length = view.readUInt16BE(offset + 11)
    const end = offset + DTLS_RECORD_HEADER_LENGTH + length
    if (end > buf.length) break

    records.push({
      contentType,
      version,
      epoch,
      sequenceNumber,
      fragment: buf.subarray(offset + DTLS_RECORD_HEADER_LENGTH, end)
    })
    offset = end
  }

  return records
}

export function buildDtlsAad ({ epoch, sequenceNumber, contentType, version = DTLS_VERSION_1_2, plaintextLength }) {
  const aad = Buffer.alloc(13)
  aad.writeUInt16BE(epoch, 0)
  writeUint48BE(aad, sequenceNumber, 2)
  aad[8] = contentType
  aad.writeUInt16BE(version, 9)
  aad.writeUInt16BE(plaintextLength, 11)
  return aad
}

export function sealRecord ({ contentType, epoch, sequenceNumber, plaintext, writeKey, writeIv }) {
  const explicitNonce = Buffer.alloc(8)
  explicitNonce.writeUInt16BE(epoch, 0)
  writeUint48BE(explicitNonce, sequenceNumber, 2)

  const nonce = Buffer.concat([Buffer.from(writeIv), explicitNonce])
  const aad = buildDtlsAad({
    epoch,
    sequenceNumber,
    contentType,
    version: DTLS_VERSION_1_2,
    plaintextLength: plaintext.length
  })

  const cipher = crypto.createCipheriv('aes-128-gcm', writeKey, nonce, { authTagLength: 16 })
  cipher.setAAD(aad)
  const enc1 = cipher.update(plaintext)
  const enc2 = cipher.final()
  const tag = cipher.getAuthTag()

  const fragment = Buffer.concat([explicitNonce, enc1, enc2, tag])
  return serializePlaintextRecord({
    contentType,
    epoch,
    sequenceNumber,
    fragment,
    version: DTLS_VERSION_1_2
  })
}

export function openRecord ({ record, readKey, readIv, replayWindow = null }) {
  if (!record || record.fragment.length < 24) return null
  if (replayWindow && !replayWindow.check(record.sequenceNumber)) return null

  const explicitNonce = record.fragment.subarray(0, 8)
  const ciphertext = record.fragment.subarray(8, record.fragment.length - 16)
  const tag = record.fragment.subarray(record.fragment.length - 16)

  const nonce = Buffer.concat([Buffer.from(readIv), Buffer.from(explicitNonce)])
  const aad = buildDtlsAad({
    epoch: record.epoch,
    sequenceNumber: record.sequenceNumber,
    contentType: record.contentType,
    version: record.version,
    plaintextLength: ciphertext.length
  })

  try {
    const decipher = crypto.createDecipheriv('aes-128-gcm', readKey, nonce, { authTagLength: 16 })
    decipher.setAAD(aad)
    decipher.setAuthTag(tag)
    const dec1 = decipher.update(ciphertext)
    const dec2 = decipher.final()
    if (replayWindow) replayWindow.mark(record.sequenceNumber)
    const out = Buffer.concat([dec1, dec2])
    return new Uint8Array(out.buffer, out.byteOffset, out.byteLength)
  } catch {
    return null
  }
}
