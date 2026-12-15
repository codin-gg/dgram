import { Buffer } from 'node:buffer'

export const DTLS_HANDSHAKE_HEADER_LENGTH = 12
export const DEFAULT_MAX_FRAGMENT_BODY = 1000

export function writeUint24BE (buf, val, offset) {
  buf[offset] = (val >>> 16) & 0xff
  buf[offset + 1] = (val >>> 8) & 0xff
  buf[offset + 2] = val & 0xff
}

export function readUint24BE (buf, offset) {
  return ((buf[offset] << 16) | (buf[offset + 1] << 8) | buf[offset + 2]) >>> 0
}

export function encodeHandshakeFragment ({ msgType, totalLength, messageSeq, fragmentOffset, chunk }) {
  const out = Buffer.alloc(DTLS_HANDSHAKE_HEADER_LENGTH + chunk.length)
  out[0] = msgType
  writeUint24BE(out, totalLength, 1)
  out.writeUInt16BE(messageSeq, 4)
  writeUint24BE(out, fragmentOffset, 6)
  writeUint24BE(out, chunk.length, 9)
  out.set(chunk, DTLS_HANDSHAKE_HEADER_LENGTH)
  return new Uint8Array(out.buffer, out.byteOffset, out.byteLength)
}

export function buildUnfragmentedHandshake ({ msgType, messageSeq, body }) {
  return encodeHandshakeFragment({
    msgType,
    totalLength: body.length,
    messageSeq,
    fragmentOffset: 0,
    chunk: body
  })
}

export function sliceHandshakeMessage ({ msgType, messageSeq, body }, maxFragmentBody = DEFAULT_MAX_FRAGMENT_BODY) {
  const unfragmentedBytes = buildUnfragmentedHandshake({ msgType, messageSeq, body })
  if (body.length <= maxFragmentBody) {
    return { unfragmentedBytes, fragments: [unfragmentedBytes] }
  }

  const fragments = []
  let offset = 0
  while (offset < body.length) {
    const end = Math.min(offset + maxFragmentBody, body.length)
    fragments.push(
      encodeHandshakeFragment({
        msgType,
        totalLength: body.length,
        messageSeq,
        fragmentOffset: offset,
        chunk: body.subarray(offset, end)
      })
    )
    offset = end
  }

  return { unfragmentedBytes, fragments }
}

export function parseHandshakeFragments (recordPayload) {
  const out = []
  let offset = 0

  while (offset + DTLS_HANDSHAKE_HEADER_LENGTH <= recordPayload.length) {
    const msgType = recordPayload[offset]
    const totalLength = readUint24BE(recordPayload, offset + 1)
    const messageSeq = (recordPayload[offset + 4] << 8) | recordPayload[offset + 5]
    const fragmentOffset = readUint24BE(recordPayload, offset + 6)
    const fragmentLength = readUint24BE(recordPayload, offset + 9)

    const start = offset + DTLS_HANDSHAKE_HEADER_LENGTH
    const end = start + fragmentLength
    if (end > recordPayload.length || fragmentOffset + fragmentLength > totalLength) {
      break
    }

    out.push({
      msgType,
      totalLength,
      messageSeq,
      fragmentOffset,
      fragmentLength,
      chunk: recordPayload.subarray(start, end)
    })
    offset = end
  }

  return out
}

export class HandshakeReassembler {
  constructor (initialSeq = 0) {
    this.nextSeq = initialSeq
    this.pending = new Map()
  }

  pushRecordPayload (recordPayload, epoch = 0) {
    const rawFragments = parseHandshakeFragments(recordPayload)
    for (const frag of rawFragments) {
      if (frag.messageSeq < this.nextSeq) continue

      let entry = this.pending.get(frag.messageSeq)
      if (!entry) {
        entry = {
          msgType: frag.msgType,
          totalLength: frag.totalLength,
          messageSeq: frag.messageSeq,
          epoch,
          body: Buffer.alloc(frag.totalLength),
          covered: new Uint8Array(frag.totalLength),
          coveredCount: 0
        }
        this.pending.set(frag.messageSeq, entry)
      } else if (entry.msgType !== frag.msgType || entry.totalLength !== frag.totalLength) {
        continue
      }

      entry.body.set(frag.chunk, frag.fragmentOffset)
      for (let i = frag.fragmentOffset; i < frag.fragmentOffset + frag.fragmentLength; i++) {
        if (entry.covered[i] === 0) {
          entry.covered[i] = 1
          entry.coveredCount++
        }
      }
    }

    const ready = []
    while (this.pending.has(this.nextSeq)) {
      const entry = this.pending.get(this.nextSeq)
      if (entry.coveredCount < entry.totalLength) break
      this.pending.delete(this.nextSeq)
      this.nextSeq++

      const body = new Uint8Array(entry.body.buffer, entry.body.byteOffset, entry.body.byteLength)
      ready.push({
        msgType: entry.msgType,
        messageSeq: entry.messageSeq,
        epoch: entry.epoch,
        body,
        unfragmentedBytes: buildUnfragmentedHandshake({
          msgType: entry.msgType,
          messageSeq: entry.messageSeq,
          body
        })
      })
    }

    return ready
  }
}
