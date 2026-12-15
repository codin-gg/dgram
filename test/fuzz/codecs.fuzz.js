import assert from 'node:assert/strict'
import { test, fuzz } from 'yieldx'
import { formatCandidate, generateIceCredentials, parseCandidate, parseSdp, serializeSdp } from '@dgram/sdp'
import {
  STUN_BINDING_ERROR_RESPONSE,
  STUN_BINDING_REQUEST,
  STUN_BINDING_RESPONSE,
  STUN_MAGIC_COOKIE,
  decodeStun,
  encodeStun
} from '@dgram/stun'
import {
  CONTENT_APPLICATION_DATA,
  CONTENT_CHANGE_CIPHER_SPEC,
  CONTENT_HANDSHAKE,
  HS_CERTIFICATE,
  HS_CLIENT_HELLO,
  HandshakeReassembler,
  MAX_HANDSHAKE_LENGTH,
  MAX_PENDING_HANDSHAKES,
  encodeClientHello,
  encodeHandshakeFragment,
  generateSelfSignedCertificate,
  parseDtlsRecords,
  parseHandshakeFragments,
  sealRecord,
  serializePlaintextRecord,
  sliceHandshakeMessage
} from '@dgram/dtls'
import {
  CHUNK_ABORT,
  CHUNK_HEARTBEAT,
  CHUNK_RECONFIG,
  crc32cSctp,
  decodeDcepMessage,
  decodeSctpPacket,
  encodeDataChannelAck,
  encodeDataChannelOpen,
  encodeDataChunk,
  encodeInitChunk,
  encodeOutgoingSsnResetChunk,
  encodeSackChunk,
  encodeSctpPacket,
  wrapChunk
} from '@dgram/sctp'
import { classifyPacket } from '@dgram/rtc'
import {
  MAX_TRACKED_SSRCS,
  SRTP_AEAD_AES_128_GCM,
  SRTP_AES128_CM_HMAC_SHA1_80,
  SrtpSession,
  encodeRtpPacket,
  inspectOpusPacket,
  parseRtpPacket
} from '@dgram/srtp'
import {
  TURN_ALLOCATE_RESPONSE,
  TURN_CHANNEL_MIN,
  decodeChannelData,
  decodeTurnMessage,
  deriveLongTermKey,
  encodeChannelData,
  encodeTurnMessage,
  isChannelData
} from '@dgram/turn'
import { createPrng, makeSeeds, mutateBuffer, mutateText } from './prng.js'

const CERT = generateSelfSignedCertificate()
const ICE = generateIceCredentials()

const BASE_SDP = serializeSdp({
  iceUfrag: ICE.iceUfrag,
  icePwd: ICE.icePwd,
  fingerprint: CERT.fingerprint,
  setup: 'actpass',
  candidates: [
    { address: '127.0.0.1', port: 51234, type: 'host' },
    { address: '2001:db8::1', port: 54321, type: 'srflx' }
  ]
})

const BASE_CANDIDATES = [
  formatCandidate({ address: '127.0.0.1', port: 50000, type: 'host' }),
  'a=candidate:2 1 udp 1694498815 203.0.113.9 60123 typ srflx raddr 10.0.0.2 rport 50000',
  'candidate:3 1 udp 16777215 2001:db8::42 3478 typ relay'
]

const STUN_CORPUS = [
  encodeStun({
    type: STUN_BINDING_REQUEST,
    attributes: {
      username: 'remUfrag:locUfrag',
      priority: 0x7effffff,
      iceControlling: 0x0102030405060708n,
      useCandidate: true,
      software: 'dgram-fuzz'
    },
    integrityKey: 'fuzz-secret-key-24-bytes',
    fingerprint: true
  }),
  encodeStun({
    type: STUN_BINDING_RESPONSE,
    attributes: {
      xorMappedAddress: { address: '192.0.2.44', port: 54321, family: 'IPv4' }
    },
    integrityKey: 'fuzz-secret-key-24-bytes',
    fingerprint: true
  }),
  encodeStun({
    type: STUN_BINDING_RESPONSE,
    attributes: {
      xorMappedAddress: { address: '2001:db8::beef', port: 44321, family: 'IPv6' },
      iceControlled: 99n
    },
    fingerprint: true
  }),
  encodeStun({
    type: STUN_BINDING_ERROR_RESPONSE,
    attributes: { errorCode: { code: 401, reason: 'Unauthorized' } },
    fingerprint: false
  })
]

const CH_BODY = encodeClientHello({ clientRandom: new Uint8Array(32).fill(0x42), cookie: new Uint8Array(20).fill(0xaa) })
const CH_FRAGS = sliceHandshakeMessage({ msgType: HS_CLIENT_HELLO, messageSeq: 0, body: CH_BODY }, 48).fragments
const DTLS_KEY = new Uint8Array(16).fill(0x11)
const DTLS_IV = new Uint8Array(4).fill(0x22)
const DTLS_CORPUS = [
  serializePlaintextRecord({ contentType: CONTENT_HANDSHAKE, epoch: 0, sequenceNumber: 0n, fragment: CH_FRAGS[0] }),
  serializePlaintextRecord({ contentType: CONTENT_CHANGE_CIPHER_SPEC, epoch: 0, sequenceNumber: 1n, fragment: new Uint8Array([1]) }),
  sealRecord({
    contentType: CONTENT_APPLICATION_DATA,
    epoch: 1,
    sequenceNumber: 7n,
    plaintext: new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]),
    writeKey: DTLS_KEY,
    writeIv: DTLS_IV
  })
]

const SCTP_CORPUS = [
  encodeSctpPacket({
    verificationTag: 0,
    chunks: [encodeInitChunk({ isAck: false, initiateTag: 0x12345678, initialTsn: 100 })]
  }),
  encodeSctpPacket({
    verificationTag: 0x12345678,
    chunks: [
      encodeInitChunk({
        isAck: true,
        initiateTag: 0x87654321,
        initialTsn: 500,
        stateCookie: new Uint8Array(48).fill(0x5a)
      })
    ]
  }),
  encodeSctpPacket({
    verificationTag: 0x87654321,
    chunks: [
      encodeDataChunk({ tsn: 100, streamId: 2, streamSeq: 0, ppid: 50, userData: encodeDataChannelOpen({ label: 'fuzz', protocol: 'v1' }) }),
      encodeSackChunk({ cumulativeTsnAck: 499, gapAckBlocks: [[2, 4], [7, 9]], dupTsns: [501] }),
      encodeOutgoingSsnResetChunk({ reconfigRequestSeq: 100, reconfigResponseSeq: 499, sendNextTsn: 100, streams: [0, 2] }),
      wrapChunk(CHUNK_HEARTBEAT, 0, new Uint8Array([9, 8, 7, 6])),
      wrapChunk(CHUNK_ABORT, 0, new Uint8Array(0))
    ]
  })
]

const DCEP_CORPUS = [
  encodeDataChannelOpen({ label: 'primary', protocol: 'json', ordered: true, maxPacketLifeTime: 250, priority: 512 }),
  encodeDataChannelOpen({ label: 'unord', protocol: '', ordered: false, maxRetransmits: 2 }),
  encodeDataChannelAck()
]

const TURN_KEY = deriveLongTermKey('fuzz-user', 'turn.codin.gg', 'fuzz-pass')
const TURN_CORPUS = [
  encodeChannelData(0x4000, new Uint8Array([1, 2, 3, 4, 5])),
  encodeChannelData(0x7fff, new Uint8Array(64).fill(0xab), { pad: true }),
  encodeTurnMessage({
    type: TURN_ALLOCATE_RESPONSE,
    attributes: {
      xorRelayedAddress: { address: '203.0.113.7', port: 49152, family: 'IPv4' },
      xorMappedAddress: { address: '198.51.100.4', port: 54321, family: 'IPv4' },
      lifetime: 600
    },
    integrityKey: TURN_KEY,
    fingerprint: true
  })
]

const SRTP_GCM_KEY = new Uint8Array(16).fill(0x33)
const SRTP_GCM_SALT = new Uint8Array(12).fill(0x44)
const SRTP_CM_SALT = new Uint8Array(14).fill(0x55)
const SRTP_SEED_TX_GCM = new SrtpSession({
  profile: SRTP_AEAD_AES_128_GCM,
  localMasterKey: SRTP_GCM_KEY,
  localMasterSalt: SRTP_GCM_SALT
})
const SRTP_SEED_TX_CM = new SrtpSession({
  profile: SRTP_AES128_CM_HMAC_SHA1_80,
  localMasterKey: SRTP_GCM_KEY,
  localMasterSalt: SRTP_CM_SALT
})
const SRTP_CORPUS = [
  SRTP_SEED_TX_GCM.protectRtp(encodeRtpPacket({
    marker: true,
    payloadType: 111,
    sequenceNumber: 42,
    timestamp: 960,
    ssrc: 0xdeadbeef,
    csrcs: [0x11223344],
    extensionProfile: 0xbede,
    extensionData: new Uint8Array([0x10, 0xaa])
  }, new Uint8Array([0xfc, 1, 2, 3, 4, 5, 6]))),
  SRTP_SEED_TX_GCM.protectRtcp(new Uint8Array([0x80, 200, 0, 6, 0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4, 5, 6, 7, 8])),
  SRTP_SEED_TX_CM.protectRtp(encodeRtpPacket({
    payloadType: 111,
    sequenceNumber: 100,
    timestamp: 1920,
    ssrc: 0xcafebabe
  }, new Uint8Array([0x48, 9, 9, 9])))
]

export default function * codecsFuzzSuite () {
  const heapBaseline = process.memoryUsage().heapUsed

  yield test`@dgram/sdp parseSdp & parseCandidate wire fuzzing`(function * () {
    yield * fuzz(
      makeSeeds(40, 0x5d900001),
      (seed) => `sdp/candidate mutation batch seed=0x${seed.toString(16)}`,
      (seed) => {
        const rng = createPrng(seed)
        for (let i = 0; i < 60; i++) {
          const candInput = rng.bool(0.1) ? null : mutateText(rng, rng.pick(BASE_CANDIDATES))
          const cand = parseCandidate(candInput)
          if (cand !== null) {
            assert.ok(cand.port >= 1 && cand.port <= 65535)
            assert.equal(typeof cand.address, 'string')
          }

          const sdpInput = mutateText(rng, BASE_SDP)
          try {
            const parsed = parseSdp(sdpInput)
            assert.equal(typeof parsed.sctpPort, 'number')
            assert.ok(Array.isArray(parsed.candidates))
          } catch (err) {
            assert.ok(err instanceof TypeError)
            assert.match(err.message, /missing v=0/)
          }
        }
      }
    )
  })

  yield test`@dgram/stun decodeStun raw & cookie-aligned TLV wire fuzzing`(function * () {
    yield * fuzz(
      makeSeeds(40, 0x57040001),
      (seed) => `stun mutation batch seed=0x${seed.toString(16)}`,
      (seed) => {
        const rng = createPrng(seed)
        for (let i = 0; i < 60; i++) {
          const raw = mutateBuffer(rng, rng.pick(STUN_CORPUS))
          const res1 = decodeStun(raw, { integrityKey: 'fuzz-secret-key-24-bytes' })
          assert.ok(res1 === null || typeof res1.type === 'number')

          // Also craft header-aligned STUN framing so inner TLV attribute parser is directly hammered
          const bodyLen = rng.int(0, 128) & ~3
          const framed = rng.bytes(20 + bodyLen)
          framed[0] &= 0x3f
          framed[2] = (bodyLen >>> 8) & 0xff
          framed[3] = bodyLen & 0xff
          const dv = new DataView(framed.buffer)
          dv.setUint32(4, STUN_MAGIC_COOKIE, false)
          const res2 = decodeStun(framed, { integrityKey: rng.bool() ? 'fuzz-secret-key-24-bytes' : null })
          assert.ok(res2 === null || typeof res2.attributes === 'object')
        }
      }
    )
  })

  yield test`@dgram/dtls parseDtlsRecords, parseHandshakeFragments & HandshakeReassembler DoS fuzzing`(function * () {
    yield * fuzz(
      makeSeeds(50, 0xd7150001),
      (seed) => `dtls record/fragment/reassembler batch seed=0x${seed.toString(16)}`,
      (seed) => {
        const rng = createPrng(seed)
        const reassembler = new HandshakeReassembler(0)

        for (let i = 0; i < 60; i++) {
          const base = rng.pick(DTLS_CORPUS)
          const mutated = mutateBuffer(rng, base)
          const records = parseDtlsRecords(mutated)
          assert.ok(Array.isArray(records))
          for (const rec of records) {
            const frags = parseHandshakeFragments(rec.fragment)
            assert.ok(Array.isArray(frags))
            reassembler.pushRecordPayload(rec.fragment, rec.epoch & 1)
          }

          // Direct adversarial fragment fuzzing: overlapping offsets, oversized lengths, >16 seq flood
          const rawFrag = mutateBuffer(rng, rng.pick(CH_FRAGS))
          parseHandshakeFragments(rawFrag)
          reassembler.pushRecordPayload(rawFrag, 0)

          const totalLength = rng.pick([0, 1, 64, 512, MAX_HANDSHAKE_LENGTH, MAX_HANDSHAKE_LENGTH + rng.int(1, 50000)])
          const chunkLen = rng.int(0, 96)
          const synth = encodeHandshakeFragment({
            msgType: rng.bool() ? HS_CLIENT_HELLO : HS_CERTIFICATE,
            totalLength,
            messageSeq: rng.int(0, MAX_PENDING_HANDSHAKES + 12),
            fragmentOffset: rng.int(0, 1024),
            chunk: rng.bytes(chunkLen)
          })
          reassembler.pushRecordPayload(synth, rng.int(0, 1))

          // Strict DoS memory caps MUST hold after every adversarial push
          assert.ok(reassembler.pending.size <= MAX_PENDING_HANDSHAKES)
          for (const entry of reassembler.pending.values()) {
            assert.ok(entry.body.byteLength <= MAX_HANDSHAKE_LENGTH)
          }
        }
      }
    )
  })

  yield test`@dgram/sctp decodeSctpPacket (raw + CRC32c-repaired) & decodeDcepMessage fuzzing`(function * () {
    yield * fuzz(
      makeSeeds(50, 0x5c790001),
      (seed) => `sctp/dcep mutation batch seed=0x${seed.toString(16)}`,
      (seed) => {
        const rng = createPrng(seed)
        for (let i = 0; i < 60; i++) {
          const mutated = mutateBuffer(rng, rng.pick(SCTP_CORPUS))
          const rawDecoded = decodeSctpPacket(mutated)
          assert.ok(rawDecoded === null || Array.isArray(rawDecoded.chunks))

          // Repair CRC32c so inner chunk/TLV/gap-ack/RE-CONFIG decoders are thoroughly fuzzed
          if (mutated.byteLength >= 16) {
            const repaired = new Uint8Array(mutated)
            if (rng.bool(0.25)) {
              repaired[12] = CHUNK_RECONFIG
            }
            const dv = new DataView(repaired.buffer)
            dv.setUint32(8, crc32cSctp(repaired), true)
            const repDecoded = decodeSctpPacket(repaired)
            assert.ok(repDecoded === null || Array.isArray(repDecoded.chunks))
          }

          const dcepBuf = mutateBuffer(rng, rng.pick(DCEP_CORPUS))
          const dcep = decodeDcepMessage(dcepBuf)
          assert.ok(dcep === null || typeof dcep.messageType === 'number')
        }
      }
    )
  })

  yield test`@dgram/turn ChannelData (0x4000..0x7fff) & TURN TLV wire fuzzing`(function * () {
    yield * fuzz(
      makeSeeds(40, 0x70440001),
      (seed) => `turn channeldata/tlv mutation batch seed=0x${seed.toString(16)}`,
      (seed) => {
        const rng = createPrng(seed)
        for (let i = 0; i < 60; i++) {
          const mutated = mutateBuffer(rng, rng.pick(TURN_CORPUS))
          const cd = decodeChannelData(mutated)
          if (cd !== null) {
            assert.equal(isChannelData(mutated), true)
            assert.ok(cd.channelNumber >= TURN_CHANNEL_MIN && cd.channelNumber <= 0x7fff)
            assert.equal(cd.data.byteLength, cd.length)
          } else {
            assert.equal(isChannelData(mutated), false)
          }

          const turnMsg = decodeTurnMessage(mutated, { integrityKey: rng.bool() ? TURN_KEY : null })
          assert.ok(turnMsg === null || typeof turnMsg.type === 'number')
        }
      }
    )
  })

  yield test`@dgram/srtp AEAD-AES-128-GCM & AES-CM packet, RTP header/extension & anti-replay DoS fuzzing`(function * () {
    yield * fuzz(
      makeSeeds(50, 0x52790001),
      (seed) => `srtp aead/rtp/rtcp mutation batch seed=0x${seed.toString(16)}`,
      (seed) => {
        const rng = createPrng(seed)
        const rxGcm = new SrtpSession({
          profile: SRTP_AEAD_AES_128_GCM,
          localMasterKey: SRTP_GCM_KEY,
          localMasterSalt: SRTP_GCM_SALT
        })
        const rxCm = new SrtpSession({
          profile: SRTP_AES128_CM_HMAC_SHA1_80,
          localMasterKey: SRTP_GCM_KEY,
          localMasterSalt: SRTP_CM_SALT
        })

        for (let i = 0; i < 60; i++) {
          const mutated = mutateBuffer(rng, rng.pick(SRTP_CORPUS))

          const parsedRtp = parseRtpPacket(mutated)
          if (parsedRtp !== null) {
            assert.equal(parsedRtp.header.version, 2)
            assert.ok(parsedRtp.header.headerLength <= mutated.byteLength)
            const opus = inspectOpusPacket(parsedRtp.payload)
            assert.ok(opus === null || opus.sampleRateHz === 48000)
          }

          const gcmOut = rxGcm.unprotect(mutated)
          assert.ok(gcmOut === null || gcmOut instanceof Uint8Array)
          const cmOut = rxCm.unprotect(mutated)
          assert.ok(cmOut === null || cmOut instanceof Uint8Array)

          // Unauthenticated fuzzed packets MUST NEVER allocate unbounded SSRC tracking state
          assert.ok(rxGcm._rxRtpState.size <= MAX_TRACKED_SSRCS)
          assert.ok(rxGcm._rxRtcpState.size <= MAX_TRACKED_SSRCS)
          assert.ok(rxCm._rxRtpState.size <= MAX_TRACKED_SSRCS)
          assert.ok(rxCm._rxRtcpState.size <= MAX_TRACKED_SSRCS)
        }
      }
    )
  })

  yield test`@dgram/rtc classifyPacket RFC 7983 demux & bounded heap verification`(() => {
    const validClasses = new Set(['stun', 'dtls', 'turn-channel', 'rtp', 'unknown'])
    for (let b = 0; b <= 255; b++) {
      const cls = classifyPacket(new Uint8Array([b]))
      assert.ok(validClasses.has(cls))
    }

    const rng = createPrng(0x79830001)
    for (let i = 0; i < 2000; i++) {
      const pkt = i === 0 ? new Uint8Array(0) : rng.bytes(rng.int(0, 512))
      const cls = classifyPacket(pkt)
      assert.ok(validClasses.has(cls))
    }

    const heapDelta = process.memoryUsage().heapUsed - heapBaseline
    // Assert bounded heap delta (< 64 MiB even without forced GC across > 12,000 fuzzed packets)
    assert.ok(heapDelta < 64 * 1024 * 1024, `Unexpected heap growth: ${heapDelta} bytes`)
  })
}
