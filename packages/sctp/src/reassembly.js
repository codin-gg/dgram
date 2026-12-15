import { encodeSackChunk } from './chunks.js'

export const DEFAULT_MAX_RECEIVE_CHUNKS = 1024

export function tsnLt (a, b) {
  return (((a - b) >>> 0) & 0x80000000) !== 0
}

export function tsnLte (a, b) {
  return (a >>> 0) === (b >>> 0) || tsnLt(a, b)
}

export function tsnAdd (a, delta) {
  return (a + delta) >>> 0
}

export function ssnLt (a, b) {
  return (((a - b) & 0xffff) & 0x8000) !== 0
}

function concatPayloads (parts) {
  if (parts.length === 1) return parts[0].userData
  let total = 0
  for (const p of parts) total += p.userData.byteLength
  const out = new Uint8Array(total)
  let off = 0
  for (const p of parts) {
    out.set(p.userData, off)
    off += p.userData.byteLength
  }
  return out
}

export class SctpReassembler {
  constructor ({ maxReceiveChunks = DEFAULT_MAX_RECEIVE_CHUNKS } = {}) {
    this.maxReceiveChunks = maxReceiveChunks
    this.cumulativeTsnAck = 0
    this.receivedChunks = new Map()
    this.messageStarts = new Set()
    this.deliveredAboveCumAck = new Set()
    this.streamOrderedIn = new Map()
    this.queuedOrderedCount = 0
  }

  initPeerTsn (peerInitialTsn) {
    this.cumulativeTsnAck = tsnAdd(peerInitialTsn, -1)
    this.receivedChunks.clear()
    this.messageStarts.clear()
    this.deliveredAboveCumAck.clear()
    this.streamOrderedIn.clear()
    this.queuedOrderedCount = 0
  }

  resetInboundStream (streamId) {
    const prev = this.streamOrderedIn.get(streamId)
    if (prev) this.queuedOrderedCount -= prev.queue.size
    this.streamOrderedIn.set(streamId, { nextSsn: 0, queue: new Map() })
  }

  pushDataChunk (chunk) {
    if (tsnLte(chunk.tsn, this.cumulativeTsnAck)) return
    if (this.receivedChunks.has(chunk.tsn) || this.deliveredAboveCumAck.has(chunk.tsn)) return

    if (this.receivedChunks.size >= this.maxReceiveChunks) {
      const expectedNext = tsnAdd(this.cumulativeTsnAck, 1)
      if (chunk.tsn !== expectedNext) return
      // Evict first out-of-order gap chunk in O(1) so cumulative TSN progress can never deadlock
      const victimTsn = this.receivedChunks.keys().find((tsn) => !tsnLte(tsn, this.cumulativeTsnAck)) ??
        this.receivedChunks.keys().next().value
      this.receivedChunks.delete(victimTsn)
      this.messageStarts.delete(victimTsn)
    }

    this.receivedChunks.set(chunk.tsn, chunk)
    if (chunk.begin) {
      this.messageStarts.add(chunk.tsn)
    }

    while (true) {
      const next = tsnAdd(this.cumulativeTsnAck, 1)
      if (this.receivedChunks.has(next) || this.deliveredAboveCumAck.has(next)) {
        this.deliveredAboveCumAck.delete(next)
        this.cumulativeTsnAck = next
      } else {
        break
      }
    }
  }

  #consumeParts (parts, ackAboveCum) {
    this.messageStarts.delete(parts[0].tsn)
    for (const p of parts) {
      this.receivedChunks.delete(p.tsn)
      if (ackAboveCum && !tsnLte(p.tsn, this.cumulativeTsnAck)) {
        this.deliveredAboveCumAck.add(p.tsn)
      }
    }
  }

  drainReadyMessages () {
    const ready = []

    for (const startTsn of this.messageStarts) {
      const startChunk = this.receivedChunks.get(startTsn)
      if (!startChunk) {
        this.messageStarts.delete(startTsn)
        continue
      }

      const parts = [startChunk]
      let complete = startChunk.end
      let curTsn = startTsn

      while (!complete) {
        curTsn = tsnAdd(curTsn, 1)
        const nextChunk = this.receivedChunks.get(curTsn)
        if (!nextChunk || nextChunk.begin || nextChunk.streamId !== startChunk.streamId) {
          break
        }
        parts.push(nextChunk)
        if (nextChunk.end) complete = true
      }

      if (!complete) continue

      const payload = concatPayloads(parts)

      if (startChunk.unordered) {
        this.#consumeParts(parts, true)
        ready.push({
          streamId: startChunk.streamId,
          ppid: startChunk.ppid,
          payload,
          unordered: true
        })
      } else {
        let st = this.streamOrderedIn.get(startChunk.streamId)
        if (!st) {
          st = { nextSsn: 0, queue: new Map() }
          this.streamOrderedIn.set(startChunk.streamId, st)
        }
        const seq = startChunk.streamSeq & 0xffff
        if (ssnLt(seq, st.nextSsn) || st.queue.has(seq)) {
          this.#consumeParts(parts, true)
          continue
        }
        if (seq !== st.nextSsn && this.queuedOrderedCount >= this.maxReceiveChunks) {
          this.#consumeParts(parts, false)
          continue
        }
        this.#consumeParts(parts, true)
        const msg = {
          streamId: startChunk.streamId,
          ppid: startChunk.ppid,
          payload,
          unordered: false
        }
        if (seq === st.nextSsn) {
          st.nextSsn = (st.nextSsn + 1) & 0xffff
          ready.push(msg)
          while (st.queue.has(st.nextSsn)) {
            ready.push(st.queue.get(st.nextSsn))
            st.queue.delete(st.nextSsn)
            this.queuedOrderedCount--
            st.nextSsn = (st.nextSsn + 1) & 0xffff
          }
        } else {
          st.queue.set(seq, msg)
          this.queuedOrderedCount++
        }
      }
    }

    return ready
  }

  buildSackChunk () {
    const offsets = []
    for (const tsn of this.receivedChunks.keys()) {
      if (!tsnLte(tsn, this.cumulativeTsnAck)) {
        const d = (tsn - this.cumulativeTsnAck) >>> 0
        if (d >= 1 && d <= 0xffff) offsets.push(d)
      }
    }
    for (const tsn of this.deliveredAboveCumAck) {
      if (!tsnLte(tsn, this.cumulativeTsnAck)) {
        const d = (tsn - this.cumulativeTsnAck) >>> 0
        if (d >= 1 && d <= 0xffff) offsets.push(d)
      }
    }
    offsets.sort((a, b) => a - b)

    const gapAckBlocks = []
    for (const d of offsets) {
      const last = gapAckBlocks[gapAckBlocks.length - 1]
      if (!last || d > last[1] + 1) {
        gapAckBlocks.push([d, d])
      } else if (d === last[1] + 1) {
        last[1] = d
      }
    }

    return encodeSackChunk({
      cumulativeTsnAck: this.cumulativeTsnAck,
      gapAckBlocks: gapAckBlocks.slice(0, 32)
    })
  }
}
