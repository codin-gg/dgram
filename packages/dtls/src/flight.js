import {
  CONTENT_ALERT,
  sealRecord,
  serializePlaintextRecord
} from './record.js'

export const MAX_FLIGHT_DATAGRAM_BYTES = 1150

export const DEFAULT_TIMERS = {
  now: () => Date.now(),
  setTimeout: (fn, ms) => {
    const handle = setTimeout(fn, ms)
    handle?.unref?.()
    return handle
  },
  clearTimeout: (handle) => clearTimeout(handle)
}

export function packRecords (records, maxBytes = MAX_FLIGHT_DATAGRAM_BYTES) {
  const datagrams = []
  let batch = []
  let batchBytes = 0

  const flushBatch = () => {
    if (batch.length === 1) {
      datagrams.push(batch[0])
    } else if (batch.length > 1) {
      const merged = new Uint8Array(batchBytes)
      let offset = 0
      for (const rec of batch) {
        merged.set(rec, offset)
        offset += rec.byteLength
      }
      datagrams.push(merged)
    }
    batch = []
    batchBytes = 0
  }

  for (const rec of records) {
    if (batch.length > 0 && batchBytes + rec.byteLength > maxBytes) {
      flushBatch()
    }
    batch.push(rec)
    batchBytes += rec.byteLength
  }
  flushBatch()
  return datagrams
}

export class FlightController {
  #onFail

  constructor (session, onFail = null) {
    this.session = session
    this.#onFail = onFail
    this.writeSeqByEpoch = [0n, 0n]
    this.lastFlightSpecs = null
    this.retransmitTimer = null
    this.retransmitCount = 0
    this.lastDupRetransmitAt = -Infinity
  }

  #writeMaterial () {
    const { role, keys } = this.session
    return {
      writeKey: role === 'client' ? keys.clientWriteKey : keys.serverWriteKey,
      writeIv: role === 'client' ? keys.clientWriteIv : keys.serverWriteIv
    }
  }

  sendEncryptedRecord (contentType, plaintext) {
    const { writeKey, writeIv } = this.#writeMaterial()
    const seq = this.writeSeqByEpoch[1]++
    const pkt = sealRecord({
      contentType,
      epoch: 1,
      sequenceNumber: seq,
      plaintext,
      writeKey,
      writeIv
    })
    this.session.sendPacket(pkt)
  }

  sendAlert (level, description, encrypted) {
    const alertPayload = new Uint8Array([level, description])
    if (encrypted) {
      this.sendEncryptedRecord(CONTENT_ALERT, alertPayload)
      return
    }
    const seq = this.writeSeqByEpoch[0]++
    this.session.sendPacket(
      serializePlaintextRecord({
        contentType: CONTENT_ALERT,
        epoch: 0,
        sequenceNumber: seq,
        fragment: alertPayload
      })
    )
  }

  transmit (specs, armRetransmit) {
    this.lastFlightSpecs = specs
    const serialized = specs.map((spec) => {
      if (spec.epoch === 0) {
        const seq = this.writeSeqByEpoch[0]++
        return serializePlaintextRecord({
          contentType: spec.contentType,
          epoch: 0,
          sequenceNumber: seq,
          fragment: spec.payload
        })
      }
      const { writeKey, writeIv } = this.#writeMaterial()
      const seq = this.writeSeqByEpoch[1]++
      return sealRecord({
        contentType: spec.contentType,
        epoch: 1,
        sequenceNumber: seq,
        plaintext: spec.payload,
        writeKey,
        writeIv
      })
    })

    for (const pkt of packRecords(serialized)) {
      this.session.sendPacket(pkt)
    }

    if (armRetransmit) {
      this.retransmitCount = 0
      this.#scheduleRetransmit()
    }
  }

  #scheduleRetransmit () {
    this.clearRetransmit()
    const delay = this.session.retransmitTimeoutMs * Math.min(8, 1 << this.retransmitCount)
    this.retransmitTimer = this.session.timers.setTimeout(() => {
      if (this.session.state !== 'handshaking' || !this.lastFlightSpecs) return
      if (this.retransmitCount >= this.session.maxRetransmits) {
        this.#onFail?.(new Error('DTLS handshake timed out after max retransmits'))
        return
      }
      this.retransmitCount++
      this.transmit(this.lastFlightSpecs, false)
      this.#scheduleRetransmit()
    }, delay)
    this.retransmitTimer?.unref?.()
  }

  retransmitOnDuplicate () {
    if (!this.lastFlightSpecs) return
    const now = this.session.timers.now()
    if (now - this.lastDupRetransmitAt < 10) return
    this.lastDupRetransmitAt = now
    this.transmit(this.lastFlightSpecs, false)
  }

  clearRetransmit () {
    if (this.retransmitTimer !== null) {
      this.session.timers.clearTimeout(this.retransmitTimer)
      this.retransmitTimer = null
    }
  }
}
