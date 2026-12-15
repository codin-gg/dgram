import crypto from 'node:crypto'

export const DTLS_VERSION_1_2 = 0xfefd
export const DTLS_VERSION_1_0 = 0xfeff
export const DTLS_RECORD_HEADER_LENGTH = 13
const GCM_EXPLICIT_NONCE_LENGTH = 8
const GCM_TAG_LENGTH = 16

export const CONTENT_CHANGE_CIPHER_SPEC = 20
export const CONTENT_ALERT = 21
export const CONTENT_HANDSHAKE = 22
export const CONTENT_APPLICATION_DATA = 23

const NONCE_SCRATCH = new Uint8Array(12)
const AAD_SCRATCH = new Uint8Array(13)

export const viewOf = (u8) => new DataView(u8.buffer, u8.byteOffset, u8.byteLength)

export function concatBytes (parts) {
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

function writeUint16BE (buf, value, offset) {
  buf[offset] = (value >>> 8) & 0xff
  buf[offset + 1] = value & 0xff
}

function readUint16BE (buf, offset) {
  return ((buf[offset] << 8) | buf[offset + 1]) >>> 0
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
  const out = new Uint8Array(DTLS_RECORD_HEADER_LENGTH + fragment.byteLength)
  out[0] = contentType
  writeUint16BE(out, version, 1)
  writeUint16BE(out, epoch, 3)
  writeUint48BE(out, sequenceNumber, 5)
  writeUint16BE(out, fragment.byteLength, 11)
  out.set(fragment, DTLS_RECORD_HEADER_LENGTH)
  return out
}

export function parseDtlsRecords (datagram) {
  const buf = datagram instanceof Uint8Array ? datagram : new Uint8Array(datagram)
  const records = []
  let offset = 0

  while (offset + DTLS_RECORD_HEADER_LENGTH <= buf.byteLength) {
    const contentType = buf[offset]
    if (contentType < 20 || contentType > 23) break
    const version = readUint16BE(buf, offset + 1)
    if (version !== DTLS_VERSION_1_2 && version !== DTLS_VERSION_1_0) break
    const epoch = readUint16BE(buf, offset + 3)
    const sequenceNumber = readUint48BE(buf, offset + 5)
    const length = readUint16BE(buf, offset + 11)
    const end = offset + DTLS_RECORD_HEADER_LENGTH + length
    if (end > buf.byteLength) break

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

function writeAadInto (target, epoch, sequenceNumber, contentType, version, plaintextLength) {
  writeUint16BE(target, epoch, 0)
  writeUint48BE(target, sequenceNumber, 2)
  target[8] = contentType
  writeUint16BE(target, version, 9)
  writeUint16BE(target, plaintextLength, 11)
  return target
}

export function buildDtlsAad ({ epoch, sequenceNumber, contentType, version = DTLS_VERSION_1_2, plaintextLength }) {
  return writeAadInto(new Uint8Array(13), epoch, sequenceNumber, contentType, version, plaintextLength)
}

export function sealRecord ({ contentType, epoch, sequenceNumber, plaintext, writeKey, writeIv }) {
  const pt = plaintext instanceof Uint8Array ? plaintext : new Uint8Array(plaintext)
  const fragmentLength = GCM_EXPLICIT_NONCE_LENGTH + pt.byteLength + GCM_TAG_LENGTH
  const out = new Uint8Array(DTLS_RECORD_HEADER_LENGTH + fragmentLength)

  // Write 13-byte DTLS record header + copy epoch||seq into 8-byte explicit GCM nonce
  out[0] = contentType
  writeUint16BE(out, DTLS_VERSION_1_2, 1)
  writeUint16BE(out, epoch, 3)
  writeUint48BE(out, sequenceNumber, 5)
  writeUint16BE(out, fragmentLength, 11)
  out.copyWithin(DTLS_RECORD_HEADER_LENGTH, 3, 11)

  NONCE_SCRATCH.set(writeIv, 0)
  NONCE_SCRATCH.set(out.subarray(DTLS_RECORD_HEADER_LENGTH, DTLS_RECORD_HEADER_LENGTH + GCM_EXPLICIT_NONCE_LENGTH), 4)
  writeAadInto(AAD_SCRATCH, epoch, sequenceNumber, contentType, DTLS_VERSION_1_2, pt.byteLength)

  const cipher = crypto.createCipheriv('aes-128-gcm', writeKey, NONCE_SCRATCH, { authTagLength: GCM_TAG_LENGTH })
  cipher.setAAD(AAD_SCRATCH)
  const enc = cipher.update(pt)
  cipher.final()
  const tag = cipher.getAuthTag()

  const ctOffset = DTLS_RECORD_HEADER_LENGTH + GCM_EXPLICIT_NONCE_LENGTH
  out.set(enc, ctOffset)
  out.set(tag, ctOffset + pt.byteLength)
  return out
}

export function openRecord ({ record, readKey, readIv, replayWindow = null }) {
  if (!record || record.fragment.byteLength < GCM_EXPLICIT_NONCE_LENGTH + GCM_TAG_LENGTH) return null
  if (replayWindow && !replayWindow.check(record.sequenceNumber)) return null

  const frag = record.fragment
  const explicitNonce = frag.subarray(0, GCM_EXPLICIT_NONCE_LENGTH)
  const ciphertext = frag.subarray(GCM_EXPLICIT_NONCE_LENGTH, frag.byteLength - GCM_TAG_LENGTH)
  const tag = frag.subarray(frag.byteLength - GCM_TAG_LENGTH)

  NONCE_SCRATCH.set(readIv, 0)
  NONCE_SCRATCH.set(explicitNonce, 4)
  writeAadInto(AAD_SCRATCH, record.epoch, record.sequenceNumber, record.contentType, record.version, ciphertext.byteLength)

  try {
    const decipher = crypto.createDecipheriv('aes-128-gcm', readKey, NONCE_SCRATCH, { authTagLength: GCM_TAG_LENGTH })
    decipher.setAAD(AAD_SCRATCH)
    decipher.setAuthTag(tag)
    const dec = decipher.update(ciphertext)
    decipher.final()
    if (replayWindow) replayWindow.mark(record.sequenceNumber)
    return new Uint8Array(dec.buffer, dec.byteOffset, dec.byteLength)
  } catch {
    return null
  }
}
