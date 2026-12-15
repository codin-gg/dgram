export const DTLS_HANDSHAKE_HEADER_LENGTH = 12
export const DEFAULT_MAX_FRAGMENT_BODY = 1000
export const MAX_HANDSHAKE_LENGTH = 16384
export const MAX_PENDING_HANDSHAKES = 16

export function writeUint24BE (buf, val, offset) {
  buf[offset] = (val >>> 16) & 0xff
  buf[offset + 1] = (val >>> 8) & 0xff
  buf[offset + 2] = val & 0xff
}

export function readUint24BE (buf, offset) {
  return ((buf[offset] << 16) | (buf[offset + 1] << 8) | buf[offset + 2]) >>> 0
}

export function encodeHandshakeFragment ({ msgType, totalLength, messageSeq, fragmentOffset, chunk }) {
  const out = new Uint8Array(DTLS_HANDSHAKE_HEADER_LENGTH + chunk.byteLength)
  out[0] = msgType
  writeUint24BE(out, totalLength, 1)
  out[4] = (messageSeq >>> 8) & 0xff
  out[5] = messageSeq & 0xff
  writeUint24BE(out, fragmentOffset, 6)
  writeUint24BE(out, chunk.byteLength, 9)
  out.set(chunk, DTLS_HANDSHAKE_HEADER_LENGTH)
  return out
}

export function buildUnfragmentedHandshake ({ msgType, messageSeq, body }) {
  return encodeHandshakeFragment({
    msgType,
    totalLength: body.byteLength,
    messageSeq,
    fragmentOffset: 0,
    chunk: body
  })
}

export function sliceHandshakeMessage ({ msgType, messageSeq, body }, maxFragmentBody = DEFAULT_MAX_FRAGMENT_BODY) {
  const unfragmentedBytes = buildUnfragmentedHandshake({ msgType, messageSeq, body })
  if (body.byteLength <= maxFragmentBody) {
    return { unfragmentedBytes, fragments: [unfragmentedBytes] }
  }

  const fragments = []
  let offset = 0
  while (offset < body.byteLength) {
    const end = Math.min(offset + maxFragmentBody, body.byteLength)
    fragments.push(
      encodeHandshakeFragment({
        msgType,
        totalLength: body.byteLength,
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

  while (offset + DTLS_HANDSHAKE_HEADER_LENGTH <= recordPayload.byteLength) {
    const msgType = recordPayload[offset]
    const totalLength = readUint24BE(recordPayload, offset + 1)
    const messageSeq = (recordPayload[offset + 4] << 8) | recordPayload[offset + 5]
    const fragmentOffset = readUint24BE(recordPayload, offset + 6)
    const fragmentLength = readUint24BE(recordPayload, offset + 9)

    const start = offset + DTLS_HANDSHAKE_HEADER_LENGTH
    const end = start + fragmentLength
    if (end > recordPayload.byteLength || fragmentOffset + fragmentLength > totalLength) {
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
  constructor (initialSeq = 0, options = {}) {
    const {
      maxHandshakeLength = MAX_HANDSHAKE_LENGTH,
      maxPendingMessages = MAX_PENDING_HANDSHAKES
    } = options
    this.nextSeq = initialSeq
    this.maxHandshakeLength = maxHandshakeLength
    this.maxPendingMessages = maxPendingMessages
    this.pending = new Map()
  }

  pushRecordPayload (recordPayload, epoch = 0) {
    const rawFragments = parseHandshakeFragments(recordPayload)
    for (const frag of rawFragments) {
      if (frag.messageSeq < this.nextSeq) continue
      if (frag.totalLength > this.maxHandshakeLength) continue

      let entry = this.pending.get(frag.messageSeq)
      if (!entry) {
        if (this.pending.size >= this.maxPendingMessages) continue
        entry = {
          msgType: frag.msgType,
          totalLength: frag.totalLength,
          messageSeq: frag.messageSeq,
          epoch,
          body: new Uint8Array(frag.totalLength),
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

      ready.push({
        msgType: entry.msgType,
        messageSeq: entry.messageSeq,
        epoch: entry.epoch,
        body: entry.body,
        unfragmentedBytes: buildUnfragmentedHandshake({
          msgType: entry.msgType,
          messageSeq: entry.messageSeq,
          body: entry.body
        })
      })
    }

    return ready
  }
}
