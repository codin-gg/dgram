import test from 'node:test'
import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import {
  CHANNEL_TYPE_PARTIAL_RELIABLE_REXMIT_UNORDERED,
  CHANNEL_TYPE_PARTIAL_RELIABLE_TIMED,
  CHUNK_ABORT,
  CHUNK_HEARTBEAT,
  CHUNK_HEARTBEAT_ACK,
  CHUNK_RECONFIG,
  CHUNK_SACK,
  CHUNK_SHUTDOWN_ACK,
  DCEP_DATA_CHANNEL_ACK,
  DCEP_DATA_CHANNEL_OPEN,
  DEFAULT_MAX_RECEIVE_CHUNKS,
  DEFAULT_SCTP_TIMERS,
  PARAM_INCOMING_SSN_RESET_REQ,
  PPID_BINARY,
  PPID_BINARY_EMPTY,
  PPID_DCEP,
  PPID_STRING,
  PPID_STRING_EMPTY,
  SctpAssociation,
  SctpReassembler,
  crc32c,
  crc32cSctp,
  decodeDcepMessage,
  decodeReconfigChunk,
  decodeSctpPacket,
  decodeUserPayload,
  encodeDataChannelAck,
  encodeDataChannelOpen,
  encodeDataChunk,
  encodeOutgoingSsnResetChunk,
  encodeSackChunk,
  encodeSctpPacket,
  encodeUserPayload,
  ssnLt,
  tsnAdd,
  tsnLt,
  tsnLte,
  wrapChunk
} from '@dgram/sctp'

const textEncoder = new TextEncoder()

function createFakeTimers (initialNow = 1000) {
  let now = initialNow
  let nextId = 1
  const tasks = new Map()

  return {
    now: () => now,
    setTimeout (fn, delayMs) {
      const id = nextId++
      tasks.set(id, { id, due: now + Math.max(0, delayMs), fn })
      return { id, unref () {} }
    },
    clearTimeout (handle) {
      if (handle && typeof handle.id === 'number') tasks.delete(handle.id)
    },
    advance (ms) {
      const target = now + ms
      while (true) {
        let earliest = null
        for (const task of tasks.values()) {
          if (
            task.due <= target &&
            (!earliest || task.due < earliest.due || (task.due === earliest.due && task.id < earliest.id))
          ) {
            earliest = task
          }
        }
        if (!earliest) break
        tasks.delete(earliest.id)
        now = earliest.due
        earliest.fn()
      }
      now = target
    },
    pendingCount: () => tasks.size
  }
}

test('@dgram/sctp Castagnoli CRC32c, zero-copy crc32cSctp, and serial TSN math', () => {
  assert.equal(crc32c(textEncoder.encode('123456789')), 0xe3069283)
  assert.equal(tsnLt(0xffffffff, 0), true)
  assert.equal(tsnLt(0, 0xffffffff), false)
  assert.equal(tsnLte(5, 5), true)
  assert.equal(tsnAdd(0xffffffff, 2), 1)
  assert.equal(typeof DEFAULT_SCTP_TIMERS.now(), 'number')

  // Verify crc32cSctp ignores bytes 8..11 without mutating or cloning input
  const raw = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 0xde, 0xad, 0xbe, 0xef, 9, 10, 11, 12])
  const zeroed = new Uint8Array(raw)
  zeroed.fill(0, 8, 12)
  assert.equal(crc32cSctp(raw), crc32c(zeroed))
  assert.equal(raw[8], 0xde)
  assert.equal(crc32cSctp(new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 0xff, 0xff])), crc32c(new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 0, 0])))
})

test('@dgram/sctp encodes and decodes packets, SACK gap/dup blocks, RE-CONFIG chunks, and rejects bad checksums', () => {
  const sack = encodeSackChunk({
    cumulativeTsnAck: 100,
    gapAckBlocks: [[2, 4], [7, 9]],
    dupTsns: [99, 100]
  })
  const hb = wrapChunk(CHUNK_HEARTBEAT, 0, textEncoder.encode('ping-cookie'))
  const unknown = wrapChunk(250, 0, new Uint8Array([1, 2, 3]))
  const reconfig = encodeOutgoingSsnResetChunk({
    reconfigRequestSeq: 10,
    reconfigResponseSeq: 9,
    sendNextTsn: 100,
    streams: [0, 2]
  })
  assert.equal(decodeReconfigChunk(reconfig.subarray(4)).params[0].streams.length, 2)

  const pkt = encodeSctpPacket({
    srcPort: 5000,
    dstPort: 5000,
    verificationTag: 0x12345678,
    chunks: [sack, hb, unknown, reconfig]
  })

  const decoded = decodeSctpPacket(pkt)
  assert.ok(decoded)
  assert.equal(decoded.verificationTag, 0x12345678)
  assert.equal(decoded.chunks.length, 4)
  assert.equal(decoded.chunks[0].type, CHUNK_SACK)
  assert.deepEqual(decoded.chunks[0].gapAckBlocks, [[2, 4], [7, 9]])
  assert.deepEqual(decoded.chunks[0].dupTsns, [99, 100])
  assert.equal(decoded.chunks[1].type, CHUNK_HEARTBEAT)

  const tampered = new Uint8Array(pkt)
  tampered[8] ^= 0xff
  assert.equal(decodeSctpPacket(tampered), null)
  assert.equal(decodeSctpPacket(new Uint8Array(8)), null)
})

test('@dgram/sctp O(1) SctpReassembler enforces maxReceiveChunks DoS cap without deadlocking cumulative TSN', () => {
  assert.equal(DEFAULT_MAX_RECEIVE_CHUNKS, 1024)
  const reassembler = new SctpReassembler({ maxReceiveChunks: 4 })
  reassembler.initPeerTsn(100)

  // Flood 12 out-of-order gap chunks (TSNs 102..113) while TSN 100 & 101 are missing
  for (let tsn = 102; tsn < 114; tsn++) {
    const raw = encodeDataChunk({
      tsn,
      streamId: 0,
      streamSeq: tsn - 100,
      ppid: PPID_BINARY,
      userData: new Uint8Array([tsn & 0xff]),
      flags: 0x03
    })
    const pkt = decodeSctpPacket(encodeSctpPacket({ verificationTag: 1, chunks: [raw] }))
    reassembler.pushDataChunk(pkt.chunks[0])
  }
  assert.equal(reassembler.receivedChunks.size, 4)

  // Now deliver TSN 100 (expectedNext = cumAck + 1): must evict a gap entry instead of deadlocking!
  const chunk100 = decodeSctpPacket(encodeSctpPacket({
    verificationTag: 1,
    chunks: [encodeDataChunk({ tsn: 100, streamId: 0, streamSeq: 0, ppid: PPID_BINARY, userData: new Uint8Array([0xaa]), flags: 0x03 })]
  })).chunks[0]
  reassembler.pushDataChunk(chunk100)
  assert.ok(reassembler.receivedChunks.size <= 4)
  assert.equal(reassembler.cumulativeTsnAck, 100)
  const ready = reassembler.drainReadyMessages()
  assert.equal(ready.length, 1)
  assert.deepEqual(ready[0].payload, new Uint8Array([0xaa]))

  // Unterminated multi-chunk fragment flood (end=false across > maxReceiveChunks contiguous TSNs) stays bounded
  const fragFlood = new SctpReassembler({ maxReceiveChunks: 3 })
  fragFlood.initPeerTsn(500)
  for (let tsn = 500; tsn < 506; tsn++) {
    const c = decodeSctpPacket(encodeSctpPacket({
      verificationTag: 1,
      chunks: [encodeDataChunk({ tsn, streamId: 0, streamSeq: 0, ppid: PPID_BINARY, userData: new Uint8Array([1]), flags: tsn === 500 ? 0x02 : 0x00 })]
    })).chunks[0]
    fragFlood.pushDataChunk(c)
  }
  assert.equal(fragFlood.receivedChunks.size, 3)
  assert.equal(fragFlood.cumulativeTsnAck, 505)
})

test('@dgram/sctp SctpReassembler caps ordered SSN-gap floods, drops stale/duplicate SSNs, and wraps SSN 65535 -> 0', () => {
  assert.equal(ssnLt(65535, 0), true)
  assert.equal(ssnLt(0, 65535), false)
  assert.equal(ssnLt(10, 10), false)
  assert.equal(ssnLt(9, 10), true)

  const makeChunk = (tsn, streamId, streamSeq, byteVal) => decodeSctpPacket(encodeSctpPacket({
    verificationTag: 1,
    chunks: [encodeDataChunk({
      tsn,
      streamId,
      streamSeq,
      ppid: PPID_BINARY,
      userData: new Uint8Array([byteVal & 0xff]),
      flags: 0x03
    })]
  })).chunks[0]

  // 1. Adversarial SSN-gap flood: contiguous TSNs 1000..1199 skipping SSN 0 across multiple streams
  const reassembler = new SctpReassembler({ maxReceiveChunks: 6 })
  reassembler.initPeerTsn(1000)
  let tsn = 1000
  for (let i = 1; i <= 100; i++) {
    const sid = (i % 3) * 2
    const ssn = Math.floor((i - 1) / 3) + 1
    reassembler.pushDataChunk(makeChunk(tsn++, sid, ssn, i))
    assert.deepEqual(reassembler.drainReadyMessages(), [])
    assert.ok(reassembler.queuedOrderedCount <= 6)
    assert.equal(reassembler.receivedChunks.size, 0)
  }
  assert.equal(reassembler.queuedOrderedCount, 6)

  // Duplicate of already-queued SSN is ignored without increasing queuedOrderedCount
  reassembler.pushDataChunk(makeChunk(tsn++, 2, 1, 0xee))
  assert.deepEqual(reassembler.drainReadyMessages(), [])
  assert.equal(reassembler.queuedOrderedCount, 6)

  // Missing SSN 0 on stream 2 arrives even while queue is at maxReceiveChunks -> delivers SSN 0 and drains queued SSNs on stream 2!
  reassembler.pushDataChunk(makeChunk(tsn++, 2, 0, 0x77))
  const drainedStream2 = reassembler.drainReadyMessages()
  assert.ok(drainedStream2.length >= 2)
  assert.equal(drainedStream2[0].payload[0], 0x77)

  // Stream reset on remaining flooded stream reclaims its queuedOrderedCount
  reassembler.resetInboundStream(4)
  reassembler.resetInboundStream(0)
  assert.equal(reassembler.queuedOrderedCount, 0)

  // 2. Modular 16-bit SSN 65535 -> 0 wraparound with out-of-order pre-arrival of SSN 0 & 1 and duplicate SSN drops
  const wrapReassembler = new SctpReassembler({ maxReceiveChunks: 8 })
  wrapReassembler.initPeerTsn(10)
  // Fast-forward stream 0 nextSsn to 65534
  wrapReassembler.streamOrderedIn.set(0, { nextSsn: 65534, queue: new Map() })

  // Deliver SSN 65534 in order -> advances nextSsn to 65535
  wrapReassembler.pushDataChunk(makeChunk(10, 0, 65534, 0xfe))
  assert.equal(wrapReassembler.drainReadyMessages().length, 1)

  // Stale duplicate SSN 65534 (ssnLt(65534, 65535) === true) MUST be dropped instead of queued!
  wrapReassembler.pushDataChunk(makeChunk(11, 0, 65534, 0xfe))
  assert.deepEqual(wrapReassembler.drainReadyMessages(), [])
  assert.equal(wrapReassembler.queuedOrderedCount, 0)

  // Out-of-order SSN 0 and SSN 1 arrive BEFORE SSN 65535 (across 16-bit wrap boundary!)
  wrapReassembler.pushDataChunk(makeChunk(12, 0, 0, 0x00))
  wrapReassembler.pushDataChunk(makeChunk(13, 0, 1, 0x01))
  assert.deepEqual(wrapReassembler.drainReadyMessages(), [])
  assert.equal(wrapReassembler.queuedOrderedCount, 2)

  // Now SSN 65535 arrives -> delivers [65535, 0, 1] in exact order and advances nextSsn to 2!
  wrapReassembler.pushDataChunk(makeChunk(14, 0, 65535, 0xff))
  const wrappedMsgs = wrapReassembler.drainReadyMessages()
  assert.deepEqual(wrappedMsgs.map((m) => m.payload[0]), [0xff, 0x00, 0x01])
  assert.equal(wrapReassembler.queuedOrderedCount, 0)
  assert.equal(wrapReassembler.streamOrderedIn.get(0).nextSsn, 2)

  // Late duplicate of SSN 65535 after wraparound to nextSsn=2 (ssnLt(65535, 2) === true) MUST also be dropped!
  wrapReassembler.pushDataChunk(makeChunk(15, 0, 65535, 0xff))
  assert.deepEqual(wrapReassembler.drainReadyMessages(), [])
  assert.equal(wrapReassembler.queuedOrderedCount, 0)
})

test('@dgram/sctp RFC 8832 DCEP and WebRTC PPID (50, 51, 53, 56, 57) payload mappings', () => {
  const openOrdered = encodeDataChannelOpen({
    label: 'chat',
    protocol: 'json',
    ordered: true,
    maxPacketLifeTime: 500,
    priority: 256
  })
  const dec1 = decodeDcepMessage(openOrdered)
  assert.equal(dec1.messageType, DCEP_DATA_CHANNEL_OPEN)
  assert.equal(dec1.channelType, CHANNEL_TYPE_PARTIAL_RELIABLE_TIMED)
  assert.equal(dec1.ordered, true)
  assert.equal(dec1.maxPacketLifeTime, 500)
  assert.equal(dec1.maxRetransmits, null)
  assert.equal(dec1.label, 'chat')
  assert.equal(dec1.protocol, 'json')

  const openUnordered = encodeDataChannelOpen({
    label: 'telemetry',
    ordered: false,
    maxRetransmits: 3
  })
  const dec2 = decodeDcepMessage(openUnordered)
  assert.equal(dec2.channelType, CHANNEL_TYPE_PARTIAL_RELIABLE_REXMIT_UNORDERED)
  assert.equal(dec2.ordered, false)
  assert.equal(dec2.maxRetransmits, 3)

  const ack = encodeDataChannelAck()
  assert.deepEqual(decodeDcepMessage(ack), { messageType: DCEP_DATA_CHANNEL_ACK })
  assert.equal(decodeDcepMessage(new Uint8Array(0)), null)
  assert.equal(decodeDcepMessage(new Uint8Array([0x03, 0, 0])), null)
  assert.equal(decodeDcepMessage(new Uint8Array([0xff])), null)

  const sNonEmpty = encodeUserPayload('hello 🚀')
  assert.equal(sNonEmpty.ppid, PPID_STRING)
  assert.equal(decodeUserPayload(sNonEmpty.ppid, sNonEmpty.payload), 'hello 🚀')

  const sEmpty = encodeUserPayload('')
  assert.equal(sEmpty.ppid, PPID_STRING_EMPTY)
  assert.deepEqual(sEmpty.payload, new Uint8Array([0]))
  assert.equal(sEmpty.byteLength, 0)
  assert.equal(decodeUserPayload(sEmpty.ppid, sEmpty.payload), '')

  const bEmpty = encodeUserPayload(new Uint8Array(0))
  assert.equal(bEmpty.ppid, PPID_BINARY_EMPTY)
  assert.deepEqual(bEmpty.payload, new Uint8Array([0]))
  assert.deepEqual(decodeUserPayload(bEmpty.ppid, bEmpty.payload), new Uint8Array(0))

  const ab = new Uint8Array([10, 20, 30]).buffer
  const bAb = encodeUserPayload(ab)
  assert.equal(bAb.ppid, PPID_BINARY)
  assert.deepEqual(decodeUserPayload(bAb.ppid, bAb.payload), new Uint8Array([10, 20, 30]))

  const view = new DataView(ab, 1, 2)
  assert.deepEqual(decodeUserPayload(PPID_BINARY, encodeUserPayload(view).payload), new Uint8Array([20, 30]))
  assert.equal(decodeUserPayload(999, new Uint8Array([1])), null)
  assert.throws(() => encodeUserPayload(12345), /Unsupported/)
})

test('@dgram/sctp 4-way handshake, even/odd stream parity, progressive 64 KiB drain over lossy/reordered link, and RE-CONFIG', () => {
  assert.throws(() => new SctpAssociation({}))

  // Exercise DEFAULT_SCTP_TIMERS synchronously (0ms sleep)
  {
    using defaultTimerAssoc = new SctpAssociation({ sendPacket: () => {} })
    defaultTimerAssoc.start()
  }

  const clock = createFakeTimers()
  const wireQueue = []
  let clientDropIdx = 0
  const pendingReorder = []

  let serverAssoc = null
  const clientAssoc = new SctpAssociation({
    isDtlsClient: true,
    rtoMs: 200,
    timers: clock,
    sendPacket: (pkt) => {
      clientDropIdx++
      // Drop packet #5 (triggers 3-SACK Fast Retransmit during 64 KiB burst!)
      if (clientDropIdx === 5) return
      // Reorder pairs of DATA packets in transit
      if (clientDropIdx >= 6 && clientDropIdx <= 15) {
        pendingReorder.push(pkt)
        if (pendingReorder.length === 2) {
          const [p1, p2] = pendingReorder.splice(0)
          wireQueue.push({ target: serverAssoc, pkt: p2 })
          wireQueue.push({ target: serverAssoc, pkt: p1 })
        }
        return
      }
      wireQueue.push({ target: serverAssoc, pkt })
    }
  })

  serverAssoc = new SctpAssociation({
    isDtlsClient: false,
    rtoMs: 200,
    timers: clock,
    sendPacket: (pkt) => wireQueue.push({ target: clientAssoc, pkt })
  })

  const pumpWire = () => {
    while (wireQueue.length > 0) {
      const { target, pkt } = wireQueue.shift()
      target.handlePacket(pkt)
    }
  }

  clientAssoc.reserveStreamId(0)
  assert.equal(clientAssoc.allocateStreamId(), 2)
  assert.equal(clientAssoc.allocateStreamId(), 4)
  serverAssoc.reserveStreamId(1)
  assert.equal(serverAssoc.allocateStreamId(), 3)
  assert.equal(serverAssoc.allocateStreamId(), 5)

  clientAssoc.start()
  pumpWire()
  assert.equal(clientAssoc.state, 'established')
  assert.equal(serverAssoc.state, 'established')

  // Verify HEARTBEAT -> HEARTBEAT-ACK roundtrip
  serverAssoc.handlePacket(encodeSctpPacket({
    verificationTag: serverAssoc.localTag,
    chunks: [wrapChunk(CHUNK_HEARTBEAT, 0, textEncoder.encode('hb-probe'))]
  }))
  assert.equal(
    decodeSctpPacket(wireQueue[wireQueue.length - 1].pkt).chunks.some((c) => c.type === CHUNK_HEARTBEAT_ACK),
    true
  )
  pumpWire()

  // Exchange DCEP + empty string + empty binary + unordered message + 64 KiB binary
  const big64k = crypto.getRandomValues(new Uint8Array(65536))
  const serverReceived = []
  serverAssoc.on('message', (msg) => serverReceived.push(msg))

  const drainHistory = []
  clientAssoc.on('bufferedamountchange', ({ streamId, bufferedAmount }) => {
    if (streamId === 2) drainHistory.push(bufferedAmount)
  })

  const dcepOpen = encodeDataChannelOpen({ label: 'primary' })
  clientAssoc.sendMessage(2, PPID_DCEP, dcepOpen, { ordered: true, userByteLength: 0 })

  for (const data of ['', new Uint8Array(0), big64k]) {
    const enc = encodeUserPayload(data)
    clientAssoc.sendMessage(2, enc.ppid, enc.payload, {
      ordered: true,
      userByteLength: enc.byteLength
    })
  }
  assert.equal(clientAssoc.getBufferedAmount(2), 65536)

  const unordEnc = encodeUserPayload('fast-unordered')
  clientAssoc.sendMessage(4, unordEnc.ppid, unordEnc.payload, { ordered: false })

  pumpWire()

  assert.equal(serverReceived.length, 5)
  const orderedMsgs = serverReceived.filter((m) => m.streamId === 2)
  assert.equal(orderedMsgs.length, 4)
  assert.equal(orderedMsgs[0].ppid, PPID_DCEP)
  assert.equal(decodeDcepMessage(orderedMsgs[0].payload).label, 'primary')
  assert.equal(decodeUserPayload(orderedMsgs[1].ppid, orderedMsgs[1].payload), '')
  assert.deepEqual(decodeUserPayload(orderedMsgs[2].ppid, orderedMsgs[2].payload), new Uint8Array(0))
  assert.deepEqual(decodeUserPayload(orderedMsgs[3].ppid, orderedMsgs[3].payload), big64k)

  const unorderedMsg = serverReceived.find((m) => m.streamId === 4)
  assert.equal(unorderedMsg.unordered, true)
  assert.equal(decodeUserPayload(unorderedMsg.ppid, unorderedMsg.payload), 'fast-unordered')

  // Verify progressive per-chunk bufferedAmount draining down to 0
  assert.equal(clientAssoc.getBufferedAmount(2), 0)
  assert.ok(drainHistory.some((amt) => amt > 0 && amt < 65536))
  assert.equal(drainHistory[drainHistory.length - 1], 0)

  // Test RFC 6525 Stream Reset (bi-directional channel close)
  const resetEvents = []
  serverAssoc.on('streamreset', (sid) => resetEvents.push(`S:${sid}`))
  clientAssoc.on('streamreset', (sid) => resetEvents.push(`C:${sid}`))
  clientAssoc.resetStream(2)
  pumpWire()
  assert.deepEqual(resetEvents, ['S:2', 'C:2'])

  // Clean SHUTDOWN -> SHUTDOWN-ACK -> SHUTDOWN-COMPLETE teardown
  let closedCount = 0
  clientAssoc.on('close', () => { closedCount++ })
  serverAssoc.on('close', () => { closedCount++ })
  clientAssoc.close()
  pumpWire()
  assert.equal(closedCount, 2)
  assert.equal(clientAssoc.state, 'closed')
  assert.equal(serverAssoc.state, 'closed')
  assert.equal(clock.pendingCount(), 0)
  assert.throws(() => clientAssoc.sendMessage(2, PPID_STRING, new Uint8Array([65])))
})

test('@dgram/sctp deterministic fake-timer RTO recovery, deferred stream reset, incoming SSN reset, ABORT, and timeouts', () => {
  const hsClock = createFakeTimers()
  const blackhole = new SctpAssociation({
    rtoMs: 200,
    maxRetransmits: 1,
    timers: hsClock,
    sendPacket: () => {}
  })
  let hsErr = null
  blackhole.on('error', (err) => { hsErr = err })
  blackhole.start()
  hsClock.advance(200) // retry 1
  assert.equal(hsErr, null)
  hsClock.advance(400) // exceeds maxRetransmits=1 -> fails!
  assert.ok(hsErr)
  assert.match(hsErr.message, /handshake timed out/)

  // RTO data retransmit + deferred incoming stream reset with fake clock (0ms wall sleep!)
  const clock = createFakeTimers()
  const queue = []
  const pump = () => {
    while (queue.length > 0) {
      const { target, pkt } = queue.shift()
      target.handlePacket(pkt)
    }
  }

  let dropFirstData = true
  let droppedDataPkt = null
  const peers = {}
  peers.a = new SctpAssociation({
    isDtlsClient: true,
    rtoMs: 200,
    maxRetransmits: 1,
    timers: clock,
    sendPacket: (pkt) => {
      const dec = decodeSctpPacket(pkt)
      if (dropFirstData && dec.chunks.some((c) => c.type === 0)) {
        dropFirstData = false
        droppedDataPkt = pkt
        return
      }
      queue.push({ target: peers.b, pkt })
    }
  })
  peers.b = new SctpAssociation({
    isDtlsClient: false,
    rtoMs: 200,
    timers: clock,
    sendPacket: (pkt) => queue.push({ target: peers.a, pkt })
  })

  peers.a.start()
  pump()
  assert.equal(peers.a.state, 'established')
  assert.throws(() => peers.a.sendMessage(0, PPID_STRING, new Uint8Array(0)))

  const receivedByB = []
  const resetsOnB = []
  peers.b.on('message', (m) => receivedByB.push(decodeUserPayload(m.ppid, m.payload)))
  peers.b.on('streamreset', (sid) => resetsOnB.push(sid))

  const enc = encodeUserPayload('recovered-by-rto')
  peers.a.sendMessage(0, enc.ppid, enc.payload)
  assert.ok(droppedDataPkt)
  assert.equal(receivedByB.length, 0)

  // Deliver Outgoing SSN Reset Request BEFORE the dropped DATA chunk arrives -> deferred reset path!
  peers.a.resetStream(0)
  pump()
  assert.deepEqual(resetsOnB, [])

  // Advance fake RTO timer by 200ms -> retransmits dropped DATA -> delivers message AND deferred reset!
  clock.advance(200)
  pump()
  assert.deepEqual(receivedByB, ['recovered-by-rto'])
  assert.deepEqual(resetsOnB, [0])

  // Verify RE-CONFIG RTO retransmission when Outgoing SSN Reset Request is dropped once
  let dropFirstReconfig = true
  const origSendA = peers.a.sendPacket
  peers.a.sendPacket = (pkt) => {
    const dec = decodeSctpPacket(pkt)
    if (dropFirstReconfig && dec.chunks.some((c) => c.type === CHUNK_RECONFIG)) {
      dropFirstReconfig = false
      return
    }
    origSendA(pkt)
  }
  peers.a.resetStream(2)
  pump()
  assert.deepEqual(resetsOnB, [0])
  clock.advance(200)
  pump()
  assert.deepEqual(resetsOnB, [0, 2])

  // Exercise Incoming SSN Reset Request (0x000e) + ABORT + data RTO timeout exhaustion
  const incParam = new Uint8Array(12)
  const incDv = new DataView(incParam.buffer)
  incDv.setUint16(0, PARAM_INCOMING_SSN_RESET_REQ, false)
  incDv.setUint16(2, 10, false)
  incDv.setUint32(4, peers.a.localInitialTsn, false)
  incDv.setUint16(8, 1, false)
  peers.b.handlePacket(encodeSctpPacket({
    verificationTag: peers.b.localTag,
    chunks: [wrapChunk(CHUNK_RECONFIG, 0, incParam)]
  }))

  let bClosed = false
  peers.b.on('close', () => { bClosed = true })
  peers.b.handlePacket(encodeSctpPacket({
    verificationTag: peers.b.localTag,
    chunks: [wrapChunk(CHUNK_ABORT, 0, new Uint8Array(0))]
  }))
  assert.equal(bClosed, true)

  // Blackhole peers.a outbound DATA to verify data RTO timeout exhaustion
  peers.a.sendPacket = () => {}
  let rtxErr = null
  peers.a.on('error', (err) => { rtxErr = err })
  peers.a.sendMessage(2, PPID_BINARY, new Uint8Array([1, 2, 3]))
  clock.advance(200)
  assert.equal(rtxErr, null)
  clock.advance(400)
  assert.ok(rtxErr)
  assert.match(rtxErr.message, /data retransmission timed out/)
  assert.equal(peers.a.state, 'closed')

  // Also cover SHUTDOWN-ACK handling on a second fresh association
  const sPeer = new SctpAssociation({ sendPacket: () => {} })
  sPeer.handlePacket(encodeSctpPacket({
    verificationTag: sPeer.localTag,
    chunks: [wrapChunk(CHUNK_SHUTDOWN_ACK, 0, new Uint8Array(0))]
  }))
  assert.equal(sPeer.state, 'closed')
})
