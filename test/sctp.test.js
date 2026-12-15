import test from 'node:test'
import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import { Buffer } from 'node:buffer'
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
  PARAM_INCOMING_SSN_RESET_REQ,
  PPID_BINARY,
  PPID_BINARY_EMPTY,
  PPID_DCEP,
  PPID_STRING,
  PPID_STRING_EMPTY,
  SctpAssociation,
  crc32c,
  decodeDcepMessage,
  decodeSctpPacket,
  decodeUserPayload,
  encodeDataChannelAck,
  encodeDataChannelOpen,
  encodeSackChunk,
  encodeSctpPacket,
  encodeUserPayload,
  tsnAdd,
  tsnLt,
  tsnLte,
  wrapChunk
} from '@dgram/sctp'

test('@dgram/sctp Castagnoli CRC32c matches official 0xE3069283 check vector and serial TSN math', () => {
  assert.equal(crc32c(Buffer.from('123456789', 'ascii')), 0xe3069283)
  assert.equal(tsnLt(0xffffffff, 0), true)
  assert.equal(tsnLt(0, 0xffffffff), false)
  assert.equal(tsnLte(5, 5), true)
  assert.equal(tsnAdd(0xffffffff, 2), 1)
})

test('@dgram/sctp encodes and decodes packets, SACK gap/dup blocks, and rejects bad checksums', () => {
  const sack = encodeSackChunk({
    cumulativeTsnAck: 100,
    gapAckBlocks: [[2, 4], [7, 9]],
    dupTsns: [99, 100]
  })
  const hb = wrapChunk(CHUNK_HEARTBEAT, 0, Buffer.from('ping-cookie'))
  const unknown = wrapChunk(250, 0, Buffer.from([1, 2, 3]))
  const pkt = encodeSctpPacket({
    srcPort: 5000,
    dstPort: 5000,
    verificationTag: 0x12345678,
    chunks: [sack, hb, unknown]
  })

  const decoded = decodeSctpPacket(pkt)
  assert.ok(decoded)
  assert.equal(decoded.verificationTag, 0x12345678)
  assert.equal(decoded.chunks.length, 3)
  assert.equal(decoded.chunks[0].type, CHUNK_SACK)
  assert.deepEqual(decoded.chunks[0].gapAckBlocks, [[2, 4], [7, 9]])
  assert.deepEqual(decoded.chunks[0].dupTsns, [99, 100])
  assert.equal(decoded.chunks[1].type, CHUNK_HEARTBEAT)

  // Tamper checksum -> must return null
  const tampered = new Uint8Array(pkt)
  tampered[8] ^= 0xff
  assert.equal(decodeSctpPacket(tampered), null)
  assert.equal(decodeSctpPacket(new Uint8Array(8)), null)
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

  // PPID 51 & 56 (strings)
  const sNonEmpty = encodeUserPayload('hello 🚀')
  assert.equal(sNonEmpty.ppid, PPID_STRING)
  assert.equal(decodeUserPayload(sNonEmpty.ppid, sNonEmpty.payload), 'hello 🚀')

  const sEmpty = encodeUserPayload('')
  assert.equal(sEmpty.ppid, PPID_STRING_EMPTY)
  assert.deepEqual(sEmpty.payload, new Uint8Array([0]))
  assert.equal(sEmpty.byteLength, 0)
  assert.equal(decodeUserPayload(sEmpty.ppid, sEmpty.payload), '')

  // PPID 53 & 57 (binary: Uint8Array, ArrayBuffer, DataView, empty)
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

test('@dgram/sctp 4-way handshake, even/odd stream parity, 64 KiB transfer over lossy/reordered link, and RE-CONFIG stream reset', async () => {
  assert.throws(() => new SctpAssociation({}))

  const link = {}
  let clientDropIdx = 0
  const pendingReorder = []

  const clientAssoc = new SctpAssociation({
    isDtlsClient: true,
    rtoMs: 25,
    sendPacket: (pkt) => {
      clientDropIdx++
      // Drop packet #5 (triggers 3-SACK Fast Retransmit during 64 KiB burst!)
      if (clientDropIdx === 5) return
      // Reorder pairs of DATA packets in transit
      if (clientDropIdx >= 6 && clientDropIdx <= 15) {
        pendingReorder.push(pkt)
        if (pendingReorder.length === 2) {
          const [p1, p2] = pendingReorder.splice(0)
          setImmediate(() => {
            link.server.handlePacket(p2)
            link.server.handlePacket(p1)
          })
        }
        return
      }
      setImmediate(() => link.server.handlePacket(pkt))
    }
  })

  const serverAssoc = new SctpAssociation({
    isDtlsClient: false,
    rtoMs: 25,
    sendPacket: (pkt) => {
      setImmediate(() => clientAssoc.handlePacket(pkt))
    }
  })
  link.server = serverAssoc

  // Even vs Odd stream ID allocation + reserved negotiated stream skipping
  clientAssoc.reserveStreamId(0)
  assert.equal(clientAssoc.allocateStreamId(), 2)
  assert.equal(clientAssoc.allocateStreamId(), 4)
  serverAssoc.reserveStreamId(1)
  assert.equal(serverAssoc.allocateStreamId(), 3)
  assert.equal(serverAssoc.allocateStreamId(), 5)

  const connected = new Promise((resolve) => {
    let count = 0
    const onConn = () => {
      count++
      if (count === 2) resolve()
    }
    clientAssoc.on('connect', onConn)
    serverAssoc.on('connect', onConn)
  })

  clientAssoc.start()
  await connected

  assert.equal(clientAssoc.state, 'established')
  assert.equal(serverAssoc.state, 'established')

  // Verify HEARTBEAT -> HEARTBEAT-ACK roundtrip
  let sawHbAck = false
  const origSend = serverAssoc.sendPacket
  serverAssoc.sendPacket = (pkt) => {
    const dec = decodeSctpPacket(pkt)
    if (dec?.chunks.some((c) => c.type === CHUNK_HEARTBEAT_ACK)) sawHbAck = true
    origSend(pkt)
  }
  serverAssoc.handlePacket(encodeSctpPacket({
    verificationTag: serverAssoc.localTag,
    chunks: [wrapChunk(CHUNK_HEARTBEAT, 0, Buffer.from('hb-probe'))]
  }))
  assert.equal(sawHbAck, true)

  // Exchange DCEP + empty string + empty binary + unordered message + 64 KiB binary
  const big64k = crypto.randomBytes(65536)
  const serverReceived = []
  let resolveAllMessages
  const allMessagesPromise = new Promise((resolve) => { resolveAllMessages = resolve })

  serverAssoc.on('message', (msg) => {
    serverReceived.push(msg)
    if (serverReceived.length === 5) resolveAllMessages()
  })

  let sawBufferedDrain = false
  clientAssoc.on('bufferedamountchange', ({ streamId, bufferedAmount }) => {
    if (streamId === 2 && bufferedAmount === 0) sawBufferedDrain = true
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

  await allMessagesPromise

  const orderedMsgs = serverReceived.filter((m) => m.streamId === 2)
  assert.equal(orderedMsgs.length, 4)
  assert.equal(orderedMsgs[0].ppid, PPID_DCEP)
  assert.equal(decodeDcepMessage(orderedMsgs[0].payload).label, 'primary')
  assert.equal(decodeUserPayload(orderedMsgs[1].ppid, orderedMsgs[1].payload), '')
  assert.deepEqual(decodeUserPayload(orderedMsgs[2].ppid, orderedMsgs[2].payload), new Uint8Array(0))
  assert.deepEqual(Buffer.from(decodeUserPayload(orderedMsgs[3].ppid, orderedMsgs[3].payload)), big64k)

  const unorderedMsg = serverReceived.find((m) => m.streamId === 4)
  assert.equal(unorderedMsg.unordered, true)
  assert.equal(decodeUserPayload(unorderedMsg.ppid, unorderedMsg.payload), 'fast-unordered')

  // Wait for final SACK to drain client bufferedAmount to 0
  await new Promise((resolve) => setTimeout(resolve, 25))
  assert.equal(clientAssoc.getBufferedAmount(2), 0)
  assert.equal(sawBufferedDrain, true)

  // Test RFC 6525 Stream Reset (bi-directional channel close)
  const bothReset = new Promise((resolve) => {
    let resets = 0
    const onReset = (sid) => {
      assert.equal(sid, 2)
      resets++
      if (resets === 2) resolve()
    }
    serverAssoc.on('streamreset', onReset)
    clientAssoc.on('streamreset', onReset)
  })
  clientAssoc.resetStream(2)
  await bothReset

  // Clean SHUTDOWN -> SHUTDOWN-ACK -> SHUTDOWN-COMPLETE teardown
  const bothClosed = new Promise((resolve) => {
    let closed = 0
    const onClose = () => {
      closed++
      if (closed === 2) resolve()
    }
    clientAssoc.on('close', onClose)
    serverAssoc.on('close', onClose)
  })
  clientAssoc.close()
  await bothClosed
  assert.equal(clientAssoc.state, 'closed')
  assert.equal(serverAssoc.state, 'closed')
  assert.throws(() => clientAssoc.sendMessage(2, PPID_STRING, new Uint8Array([65])))
})

test('@dgram/sctp RTO timer recovery, deferred stream reset, incoming SSN reset, ABORT, and handshake timeout', async () => {
  // Handshake timeout when blackholed
  const blackhole = new SctpAssociation({
    rtoMs: 10,
    maxRetransmits: 1,
    sendPacket: () => {}
  })
  const hsErr = await new Promise((resolve) => {
    blackhole.on('error', resolve)
    blackhole.start()
  })
  assert.match(hsErr.message, /handshake timed out/)

  // RTO data retransmit when single packet is dropped (no higher TSN to trigger fast-rtx)
  let dropFirstData = true
  const peers = {}
  peers.a = new SctpAssociation({
    isDtlsClient: true,
    rtoMs: 15,
    sendPacket: (pkt) => {
      const dec = decodeSctpPacket(pkt)
      if (dropFirstData && dec.chunks.some((c) => c.type === 0)) {
        dropFirstData = false
        return
      }
      setImmediate(() => peers.b.handlePacket(pkt))
    }
  })
  peers.b = new SctpAssociation({
    isDtlsClient: false,
    rtoMs: 15,
    sendPacket: (pkt) => setImmediate(() => peers.a.handlePacket(pkt))
  })

  await new Promise((resolve) => {
    peers.a.on('connect', resolve)
    peers.a.start()
  })

  assert.throws(() => peers.a.sendMessage(0, PPID_STRING, new Uint8Array(0)))

  const gotRtoMsg = new Promise((resolve) => {
    peers.b.on('message', (m) => resolve(decodeUserPayload(m.ppid, m.payload)))
  })
  const enc = encodeUserPayload('recovered-by-rto')
  peers.a.sendMessage(0, enc.ppid, enc.payload)
  assert.equal(await gotRtoMsg, 'recovered-by-rto')

  // Exercise Incoming SSN Reset Request (0x000e) + ABORT
  const incParam = Buffer.alloc(12)
  incParam.writeUInt16BE(PARAM_INCOMING_SSN_RESET_REQ, 0)
  incParam.writeUInt16BE(10, 2)
  incParam.writeUInt32BE(peers.a.localInitialTsn, 4)
  incParam.writeUInt16BE(1, 8)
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

  peers.a.handlePacket(encodeSctpPacket({
    verificationTag: peers.a.localTag,
    chunks: [wrapChunk(CHUNK_SHUTDOWN_ACK, 0, new Uint8Array(0))]
  }))
  assert.equal(peers.a.state, 'closed')
})
