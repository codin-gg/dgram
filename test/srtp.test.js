import test from 'node:test'
import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import { EventEmitter } from 'node:events'
import {
  DEFAULT_SRTP_TIMERS,
  SRTP_AEAD_AES_128_GCM,
  SRTP_AES128_CM_HMAC_SHA1_80,
  SrtpSession,
  aesCmPrf,
  buildGcmRtcpIv,
  deriveSrtpSessionKeys,
  encodeRtpPacket,
  inspectOpusPacket,
  isRtcpPacket,
  openSrtpRtcp,
  openSrtpRtp,
  parseRtpHeader,
  parseRtpPacket,
  rewriteRtpHeader,
  sealSrtpRtcp
} from '@dgram/srtp'
import { DtlsSession, exportDtlsSrtpKeys, exportKeyingMaterial, generateSelfSignedCertificate } from '@dgram/dtls'
import { RTCPeerConnection } from '@dgram/rtc'
import { createFakeClock, fromHex, toHex } from './helpers.js'

const textEncoder = new TextEncoder()

function concatBytes (parts) {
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

test('@dgram/srtp matches official IETF RFC 3711 Appendix B.3 KDF and RFC 7714 Section 16.1.1 AEAD-AES-128-GCM vectors', () => {
  // 1. Official RFC 3711 Appendix B.3 AES-128-CM Key Derivation Test Vector
  const rfc3711Key = fromHex('E1F97A0D3E018BE0D64FA32C06DE4139')
  const rfc3711Salt = fromHex('0EC675AD498AFEEBB6960B3AABE6')
  const derived3711 = deriveSrtpSessionKeys(SRTP_AES128_CM_HMAC_SHA1_80, rfc3711Key, rfc3711Salt)

  assert.equal(toHex(derived3711.srtpKey).toUpperCase(), 'C61E7A93744F39EE10734AFE3FF7A087')
  assert.equal(toHex(derived3711.srtpSalt).toUpperCase(), '30CBBC08863D8C85D49DB34A9AE1')
  assert.equal(derived3711.srtpAuthKey.byteLength, 20)

  // 2. Official RFC 7714 Section 16.1.1 SRTP AEAD_AES_128_GCM Test Vector
  const gcmKey = fromHex('000102030405060708090a0b0c0d0e0f')
  const gcmSalt = fromHex('517569642070726f2071756f')
  const rtpHeader = fromHex('8040f17b8041f8d35501a0b2')
  const gallia = textEncoder.encode('Gallia est omnis divisa in partes tres')
  const plainRtp = concatBytes([rtpHeader, gallia])

  const expectedProtectedHex = (
    '8040f17b8041f8d35501a0b2' +
    'f24de3a3fb34de6cacba861c9d7e4bca' +
    'be633bd50d294e6f42a5f47a51c7d19b' +
    '36de3adf8833' +
    '899d7f27beb16a9152cf765ee4390cce'
  )

  const sessionKeys = { srtpKey: gcmKey, srtpSalt: gcmSalt, srtcpKey: gcmKey, srtcpSalt: gcmSalt }
  using tx = new SrtpSession({ profile: SRTP_AEAD_AES_128_GCM, localSessionKeys: sessionKeys, remoteSessionKeys: sessionKeys })
  using rx = new SrtpSession({ profile: SRTP_AEAD_AES_128_GCM, localSessionKeys: sessionKeys, remoteSessionKeys: sessionKeys })

  const protectedPkt = tx.protectRtp(plainRtp)
  assert.equal(toHex(protectedPkt), expectedProtectedHex)
  assert.equal(tx.txKeys, undefined)
  assert.equal(tx.rxKeys, undefined)

  const recovered = rx.unprotectRtp(protectedPkt)
  assert.deepEqual(recovered, plainRtp)

  // Replay of identical seq/ROC MUST be rejected!
  assert.equal(rx.unprotectRtp(protectedPkt), null)
})

test('@dgram/srtp RTP/RTCP codecs, CSRC + header extensions, 48kHz Opus TOC inspector & error guards', () => {
  assert.equal(typeof DEFAULT_SRTP_TIMERS.now(), 'number')
  assert.throws(() => aesCmPrf(new Uint8Array(8), new Uint8Array(12), 0, 16), /TypeError/)
  assert.throws(() => aesCmPrf(new Uint8Array(16), new Uint8Array(8), 0, 16), /TypeError/)
  assert.throws(() => deriveSrtpSessionKeys(0x9999, new Uint8Array(16), new Uint8Array(12)), /RangeError/)
  assert.throws(() => new SrtpSession({}), /TypeError/)
  assert.throws(() => SrtpSession.fromDtls(null), /TypeError/)

  // 48kHz Stereo Fullband 20ms CELT Opus frame: config=31 (0b11111), s=1, c=0 -> 0b11111_1_00 = 0xfc
  const opusPayload = new Uint8Array([0xfc, 0xaa, 0xbb, 0xcc, 0xdd])
  const opusMeta = inspectOpusPacket(opusPayload)
  assert.deepEqual(opusMeta, {
    config: 31,
    mode: 'celt',
    bandwidth: 'FB',
    sampleRateHz: 48000,
    frameSizeMs: 20,
    stereo: true,
    frameCode: 0,
    dtx: false
  })
  // DTX comfort-noise 1-byte Opus TOC (SILK WB 20ms mono: config=9 -> 0b01001_0_00 = 0x48)
  const dtxMeta = inspectOpusPacket(new Uint8Array([0x48]))
  assert.equal(dtxMeta.mode, 'silk')
  assert.equal(dtxMeta.bandwidth, 'WB')
  assert.equal(dtxMeta.dtx, true)
  assert.equal(inspectOpusPacket(null), null)
  assert.equal(inspectOpusPacket(new Uint8Array(0)), null)

  // RTP with 2 CSRCs and 0xbede header extension
  const rtp = encodeRtpPacket({
    marker: true,
    payloadType: 111,
    sequenceNumber: 1234,
    timestamp: 96000,
    ssrc: 0xdeadbeef,
    csrcs: [0x11223344, 0x55667788],
    extensionProfile: 0xbede,
    extensionData: new Uint8Array([0x10, 0xff])
  }, opusPayload)

  const parsed = parseRtpPacket(rtp)
  assert.ok(parsed)
  assert.equal(parsed.header.marker, true)
  assert.equal(parsed.header.payloadType, 111)
  assert.equal(parsed.header.sequenceNumber, 1234)
  assert.equal(parsed.header.timestamp, 96000)
  assert.equal(parsed.header.ssrc, 0xdeadbeef)
  assert.deepEqual(parsed.header.csrcs, [0x11223344, 0x55667788])
  assert.equal(parsed.header.extensionProfile, 0xbede)
  assert.equal(parsed.header.extensionData.byteLength, 4)
  assert.deepEqual(parsed.payload, opusPayload)

  const rewritten = rewriteRtpHeader(rtp, { marker: false, payloadType: 109, sequenceNumber: 77, timestamp: 192000, ssrc: 0x12345678 })
  const reparsed = parseRtpHeader(rewritten)
  assert.equal(reparsed.marker, false)
  assert.equal(reparsed.payloadType, 109)
  assert.equal(reparsed.sequenceNumber, 77)
  assert.equal(reparsed.timestamp, 192000)
  assert.equal(reparsed.ssrc, 0x12345678)

  assert.throws(() => encodeRtpPacket({ csrcs: new Array(16).fill(1) }), /RangeError/)
  assert.throws(() => rewriteRtpHeader(new Uint8Array(4)), /TypeError/)
  assert.equal(parseRtpHeader(null), null)
  assert.equal(parseRtpHeader(new Uint8Array(8)), null)
  assert.equal(parseRtpPacket(null), null)
  // Truncated CSRC / truncated extension rejections
  assert.equal(parseRtpHeader(new Uint8Array([0x85, 111, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1])), null)
  assert.equal(parseRtpHeader(new Uint8Array([0x90, 111, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0xbe, 0xde])), null)
  assert.equal(parseRtpHeader(new Uint8Array([0x90, 111, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0xbe, 0xde, 0, 4])), null)
  assert.equal(isRtcpPacket(new Uint8Array([0x80, 200, 0, 1, 0, 0, 0, 1])), true)
  assert.equal(isRtcpPacket(rtp), false)
})

test('@dgram/srtp ROC rollover, out-of-order window, SRTCP (encrypted & E=0), and SSRC cap across 0x0007 & 0x0001', () => {
  for (const profile of [SRTP_AEAD_AES_128_GCM, SRTP_AES128_CM_HMAC_SHA1_80]) {
    const masterKey = crypto.getRandomValues(new Uint8Array(16))
    const masterSalt = crypto.getRandomValues(new Uint8Array(profile === SRTP_AEAD_AES_128_GCM ? 12 : 14))
    let fakeNow = 2000

    using sender = new SrtpSession({
      profile,
      localMasterKey: masterKey,
      localMasterSalt: masterSalt,
      maxTrackedSsrcs: 4,
      timers: { now: () => fakeNow }
    })
    const receiver = new SrtpSession({
      profile,
      localMasterKey: masterKey,
      localMasterSalt: masterSalt,
      maxTrackedSsrcs: 4,
      timers: { now: () => fakeNow }
    })

    // Sequence wraparound across 65534 -> 65535 -> 0 -> 1 + out-of-order late arrival of 65535 after 0!
    const makePkt = (seq, ssrc = 0x10203040) => encodeRtpPacket({
      payloadType: 111,
      sequenceNumber: seq,
      timestamp: seq * 960,
      ssrc,
      extensionProfile: 0xbede,
      extensionData: new Uint8Array([0x11, 0x22, 0x33, 0x44])
    }, new Uint8Array([0xfc, seq & 0xff, (seq >>> 8) & 0xff]))

    const p65534 = sender.protect(makePkt(65534))
    const p65535 = sender.protect(makePkt(65535))
    const p0 = sender.protect(makePkt(0))
    const p1 = sender.protect(makePkt(1))
    const p100 = sender.protect(makePkt(100)) // Jump > 64 advances window bitmap cleanly

    assert.ok(receiver.unprotect(p65534))
    // Deliver p0 (ROC=1) BEFORE p65535 (ROC=0) to test backward ROC estimation across rollover boundary!
    assert.ok(receiver.unprotect(p0))
    assert.ok(receiver.unprotect(p65535))
    assert.ok(receiver.unprotect(p1))
    assert.ok(receiver.unprotect(p100))
    // Now p1 is > 64 packets behind p100 -> rejected by sliding anti-replay window!
    assert.equal(receiver.unprotect(p1), null)

    // Tampered header AAD or tampered auth tag MUST return null without corrupting state
    const p101 = sender.protect(makePkt(101))
    const tamperedHeader = new Uint8Array(p101)
    tamperedHeader[1] ^= 0x01
    assert.equal(receiver.unprotect(tamperedHeader), null)
    const tamperedTag = new Uint8Array(p101)
    tamperedTag[tamperedTag.length - 1] ^= 0xff
    assert.equal(receiver.unprotect(tamperedTag), null)
    // Authentic p101 still succeeds after tampered attempts!
    fakeNow = 9999
    assert.ok(receiver.unprotect(p101))
    assert.equal(receiver.lastActivityAt, 9999)

    // Underflow check when ROC=0 and s_l < 32768 receiving seq=65500
    const freshRx = new SrtpSession({ profile, localMasterKey: masterKey, localMasterSalt: masterSalt })
    const freshTx = new SrtpSession({ profile, localMasterKey: masterKey, localMasterSalt: masterSalt })
    assert.ok(freshRx.unprotect(freshTx.protect(makePkt(5, 0x55))))
    const bogusWrap = encodeRtpPacket({ payloadType: 111, sequenceNumber: 65500, ssrc: 0x55 }, new Uint8Array([1, 2]))
    assert.equal(freshRx.unprotect(freshTx.protect(bogusWrap)), null)

    // SSRC FIFO cap eviction (> maxTrackedSsrcs = 4)
    for (let s = 1; s <= 6; s++) {
      assert.ok(receiver.unprotect(sender.protect(makePkt(10, s))))
      const rtcp = new Uint8Array([0x80, 200, 0, 6, 0, 0, 0, s, 1, 2, 3, 4, 5, 6, 7, 8])
      const srtcp = sender.protect(rtcp)
      const plainRtcp = receiver.unprotect(srtcp)
      assert.deepEqual(plainRtcp, rtcp)
      // Replay of same SRTCP packet MUST be rejected
      assert.equal(receiver.unprotect(srtcp), null)
    }
    assert.ok(receiver.trackedSsrcCount <= 4)
    receiver[Symbol.dispose]()
    assert.equal(receiver.trackedSsrcCount, 0)

    assert.throws(() => sender.protectRtp(null), /TypeError/)
    assert.throws(() => sender.protectRtp(new Uint8Array(4)), /TypeError/)
    assert.throws(() => sender.protectRtcp(null), /TypeError/)
    assert.throws(() => sender.protectRtcp(new Uint8Array([0x80, 111, 0, 1, 0, 0, 0, 1])), /TypeError/)
    assert.equal(receiver.unprotectRtp(null), null)
    assert.equal(receiver.unprotectRtcp(null), null)
    assert.equal(receiver.unprotectRtcp(new Uint8Array(10)), null)
  }

  // Also test auth-only E=0 SRTCP packet unprotection on both profiles
  const gcmK = crypto.getRandomValues(new Uint8Array(16))
  const gcmS = crypto.getRandomValues(new Uint8Array(12))
  const gcmDerived = deriveSrtpSessionKeys(SRTP_AEAD_AES_128_GCM, gcmK, gcmS)
  using gcmSess = new SrtpSession({ profile: SRTP_AEAD_AES_128_GCM, localMasterKey: gcmK, localMasterSalt: gcmS })
  const rtcpRaw = new Uint8Array([0x80, 201, 0, 1, 0x11, 0x22, 0x33, 0x44, 9, 9, 9, 9])
  const idxBytes = new Uint8Array([0x00, 0x00, 0x00, 0x07]) // E=0, index=7
  const c = crypto.createCipheriv('aes-128-gcm', gcmDerived.srtcpKey, buildGcmRtcpIv(gcmDerived.srtcpSalt, 0x11223344, 7))
  c.setAAD(concatBytes([rtcpRaw, idxBytes]))
  c.final()
  const e0Gcm = concatBytes([rtcpRaw, new Uint8Array(c.getAuthTag()), idxBytes])
  assert.deepEqual(gcmSess.unprotectRtcp(e0Gcm), rtcpRaw)

  const cmK = crypto.getRandomValues(new Uint8Array(16))
  const cmS = crypto.getRandomValues(new Uint8Array(14))
  const cmDerived = deriveSrtpSessionKeys(SRTP_AES128_CM_HMAC_SHA1_80, cmK, cmS)
  using cmSess = new SrtpSession({ profile: SRTP_AES128_CM_HMAC_SHA1_80, localMasterKey: cmK, localMasterSalt: cmS })
  const prefixCm = concatBytes([rtcpRaw, idxBytes])
  const tagCm = new Uint8Array(crypto.createHmac('sha1', cmDerived.srtcpAuthKey).update(prefixCm).digest().subarray(0, 10))
  const e0Cm = concatBytes([prefixCm, tagCm])
  assert.deepEqual(cmSess.unprotectRtcp(e0Cm), rtcpRaw)
})

test('@dgram/dtls EXTRACTOR-dtls_srtp & @dgram/rtc zero-codec 48kHz Opus RTP/RTCP bridge across 3 peers', async () => {
  // 1. Validate DTLS-SRTP key export guards & context export
  const cert1 = generateSelfSignedCertificate()
  const cert2 = generateSelfSignedCertificate()
  let s2 = null
  const s1 = new DtlsSession({
    role: 'client',
    certificate: cert1,
    remoteFingerprint: cert2.fingerprint,
    sendPacket: (p) => s2.handlePacket(p)
  })
  s2 = new DtlsSession({
    role: 'server',
    certificate: cert2,
    remoteFingerprint: cert1.fingerprint,
    sendPacket: (p) => s1.handlePacket(p)
  })
  assert.throws(() => s1.exportKeyingMaterial('test', 32), /before session is connected/)
  assert.throws(() => s1.exportSrtpKeys(), /before session is connected/)
  assert.throws(() => exportKeyingMaterial(null, new Uint8Array(10), new Uint8Array(32), 'x', 16), /TypeError/)
  assert.throws(() => exportDtlsSrtpKeys({ masterSecret: new Uint8Array(48), clientRandom: new Uint8Array(32), serverRandom: new Uint8Array(32), profile: 0x9999 }), /RangeError/)

  s1.start()
  assert.equal(s1.state, 'connected')
  assert.equal(s2.state, 'connected')
  assert.equal(s1.srtpProfile, SRTP_AEAD_AES_128_GCM)
  assert.equal(s2.srtpProfile, SRTP_AEAD_AES_128_GCM)

  const ctx1 = s1.exportKeyingMaterial('EXPORTER-custom', 24, textEncoder.encode('ctx'))
  const ctx2 = s2.exportKeyingMaterial('EXPORTER-custom', 24, textEncoder.encode('ctx'))
  assert.deepEqual(ctx1, ctx2)

  const k0001 = s1.exportSrtpKeys(SRTP_AES128_CM_HMAC_SHA1_80)
  assert.equal(k0001.localMasterSalt.byteLength, 14)

  s1.close()
  s2.close()

  // 2. Pure-Node Zero-Codec 48kHz Opus Audio Relay Bridge:
  //    pcPublisher --(SRTP Opus + DataChannel)--> [pcBridgeIn -> Node Relay -> pcBridgeOut] --(re-encrypted SRTP Opus)--> pcSubscriber
  const bus = new Map()
  let nextPort = 48000
  const clock = createFakeClock(1000)

  const makeSocket = (ip) => () => {
    const sock = new EventEmitter()
    let port = 0
    let closed = false
    sock.bind = (_p, _a, cb) => {
      port = ++nextPort
      bus.set(`${ip}:${port}`, sock)
      queueMicrotask(cb)
    }
    sock.address = () => ({ address: ip, port, family: 'IPv4' })
    sock.send = (bytes, dstPort, dstAddr) => {
      if (closed) return
      const dst = bus.get(`${dstAddr}:${dstPort}`)
      if (dst) queueMicrotask(() => dst.emit('message', new Uint8Array(bytes), { address: ip, port, family: 'IPv4' }))
    }
    sock.close = () => {
      closed = true
      bus.delete(`${ip}:${port}`)
    }
    return sock
  }

  const mkPc = (ip) => new RTCPeerConnection({
    createSocket: makeSocket(ip),
    discoverAddresses: () => [ip],
    timers: clock
  })

  const pcPublisher = mkPc('10.50.0.1')
  const pcBridgeIn = mkPc('10.50.0.2')
  const pcBridgeOut = mkPc('10.50.0.3')
  const pcSubscriber = mkPc('10.50.0.4')

  assert.throws(() => pcPublisher.sendRtp({ sequenceNumber: 1 }), /InvalidStateError/)
  assert.throws(() => pcPublisher.sendRtcp(new Uint8Array([0x80, 200, 0, 1, 0, 0, 0, 1])), /InvalidStateError/)

  const connectPair = async (a, b, earlyRtpDstIp = null) => {
    const dc = a.createDataChannel('ctrl')
    const openPromise = new Promise((resolve) => { dc.onopen = resolve })
    const offer = await a.createOffer()
    await a.setLocalDescription(offer)
    await b.setRemoteDescription(offer)
    if (earlyRtpDstIp) {
      // Early pre-DTLS RTP packet on bound UDP socket is buffered and dropped if unauthenticated once SRTP starts
      const match = bus.entries().find(([ep]) => ep.startsWith(earlyRtpDstIp))
      if (match) {
        match[1].emit('message', new Uint8Array([0x80, 111, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1]), { address: '10.50.0.1', port: 48001 })
      }
    }
    const answer = await b.createAnswer()
    await b.setLocalDescription(answer)
    await a.setRemoteDescription(answer)
    await openPromise
    return dc
  }

  await connectPair(pcPublisher, pcBridgeIn, '10.50.0.2:')
  await connectPair(pcBridgeOut, pcSubscriber)
  assert.ok(pcPublisher.srtp)
  assert.ok(pcBridgeIn.srtp)

  // Wire zero-codec Opus relay bridge: inspect 48kHz Opus TOC, rewrite SSRC to 0xfeedface, and forward over pcBridgeOut!
  const bridgeInspected = []
  pcBridgeIn.onrtp = (ev) => {
    bridgeInspected.push(ev.opus)
    const relayedPkt = rewriteRtpHeader(ev.packet, {
      ssrc: 0xfeedface,
      sequenceNumber: ev.header.sequenceNumber + 1000
    })
    pcBridgeOut.sendRtp(relayedPkt)
  }
  assert.equal(typeof pcBridgeIn.onrtp, 'function')

  const subscriberFrames = []
  const subscriberRtcp = []
  pcSubscriber.onrtp = (ev) => subscriberFrames.push(ev)
  pcSubscriber.onrtcp = (ev) => subscriberRtcp.push(ev.packet)
  assert.equal(typeof pcSubscriber.onrtcp, 'function')

  // Transmit 3 encrypted 48kHz stereo CELT Fullband 20ms Opus frames + 1 RTCP Sender Report!
  for (let seq = 1; seq <= 3; seq++) {
    const fakeOpusFrame = new Uint8Array([0xfc, seq, 0xde, 0xad, 0xbe, 0xef])
    pcPublisher.sendRtp({
      marker: seq === 1,
      payloadType: 111,
      sequenceNumber: seq,
      timestamp: seq * 960,
      ssrc: 0x11112222
    }, fakeOpusFrame)
  }
  const srRtcp = new Uint8Array([0x80, 200, 0, 6, 0xfe, 0xed, 0xfa, 0xce, 0, 1, 2, 3, 4, 5, 6, 7])
  pcBridgeOut.sendRtcp(srRtcp)

  await new Promise((resolve) => setImmediate(resolve))
  await new Promise((resolve) => setImmediate(resolve))

  assert.equal(bridgeInspected.length, 3)
  assert.equal(bridgeInspected[0].sampleRateHz, 48000)
  assert.equal(bridgeInspected[0].bandwidth, 'FB')
  assert.equal(bridgeInspected[0].frameSizeMs, 20)
  assert.equal(bridgeInspected[0].stereo, true)

  assert.equal(subscriberFrames.length, 3)
  assert.equal(subscriberFrames[0].header.ssrc, 0xfeedface)
  assert.equal(subscriberFrames[0].header.sequenceNumber, 1001)
  assert.deepEqual(subscriberFrames[2].payload, new Uint8Array([0xfc, 3, 0xde, 0xad, 0xbe, 0xef]))
  assert.equal(subscriberRtcp.length, 1)
  assert.deepEqual(subscriberRtcp[0], srRtcp)

  pcPublisher[Symbol.dispose]()
  pcBridgeIn[Symbol.dispose]()
  pcBridgeOut[Symbol.dispose]()
  pcSubscriber[Symbol.dispose]()
  assert.equal(clock.pendingCount(), 0)

  // 3. Additional RTP/RTCP & SRTP KDF boundary branches
  const abPayload = new Uint8Array([1, 2, 3, 4]).buffer
  const paddedRtp = encodeRtpPacket({ padding: true, marker: true, payloadType: 111 }, abPayload)
  assert.equal(parseRtpPacket(paddedRtp.buffer).header.padding, true)
  assert.equal(parseRtpPacket(null), null)
  assert.equal(parseRtpPacket(new Uint8Array(4)), null)
  const rewrittenA = rewriteRtpHeader(paddedRtp.buffer, { marker: false })
  assert.equal(parseRtpHeader(rewrittenA).marker, false)
  const rewrittenB = rewriteRtpHeader(rewrittenA, { payloadType: 96 })
  assert.equal(parseRtpHeader(rewrittenB).payloadType, 96)
  const rewrittenC = rewriteRtpHeader(rewrittenB, { marker: true })
  assert.equal(parseRtpHeader(rewrittenC).marker, true)
  assert.deepEqual(encodeRtpPacket().subarray(0, 2), new Uint8Array([0x80, 111]))

  const cmKeys = deriveSrtpSessionKeys(SRTP_AES128_CM_HMAC_SHA1_80, new Uint8Array(16), new Uint8Array(14))
  const gcmKeys = deriveSrtpSessionKeys(SRTP_AEAD_AES_128_GCM, new Uint8Array(16), new Uint8Array(12))
  assert.equal(openSrtpRtcp(cmKeys, new Uint8Array(10)), null)
  assert.equal(openSrtpRtcp(gcmKeys, new Uint8Array(10)), null)
  const rtcpSample = new Uint8Array([0x80, 200, 0, 1, 1, 2, 3, 4, 9, 9, 9, 9])
  assert.deepEqual(openSrtpRtcp(cmKeys, sealSrtpRtcp(cmKeys, rtcpSample, 0x01020304, 1)).packet, rtcpSample)
  assert.deepEqual(openSrtpRtcp(gcmKeys, sealSrtpRtcp(gcmKeys, rtcpSample, 0x01020304, 1)).packet, rtcpSample)

  // Tampered auth tags & truncated packets across AEAD-GCM and AES-CM + ArrayBuffer / allowReplay branches
  assert.equal(openSrtpRtp(cmKeys, new Uint8Array(12), new Uint8Array(4), 1, 0, 1), null)
  const sealedGcmRtcp = sealSrtpRtcp(gcmKeys, rtcpSample, 0x01020304, 2)
  const badGcmRtcp = new Uint8Array(sealedGcmRtcp); badGcmRtcp[10] ^= 0xff
  assert.equal(openSrtpRtcp(gcmKeys, badGcmRtcp), null)
  const sealedCmRtcp = sealSrtpRtcp(cmKeys, rtcpSample, 0x01020304, 2)
  const badCmRtcp = new Uint8Array(sealedCmRtcp); badCmRtcp[badCmRtcp.byteLength - 1] ^= 0xff
  assert.equal(openSrtpRtcp(cmKeys, badCmRtcp), null)

  assert.equal(parseRtpHeader(new Uint8Array([0x00, 111, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1])), null)
  assert.equal(parseRtpHeader(rtcpSample), null)

  using abSession = new SrtpSession({
    profile: SRTP_AEAD_AES_128_GCM,
    localMasterKey: new Uint8Array(16),
    localMasterSalt: new Uint8Array(12),
    allowReplay: true
  })
  const encAbRtp = abSession.protectRtp(paddedRtp.buffer)
  assert.ok(abSession.unprotectRtp(encAbRtp.buffer))
  const encAbRtcp = abSession.protectRtcp(rtcpSample.buffer)
  assert.ok(abSession.unprotectRtcp(encAbRtcp.buffer))
  assert.ok(abSession.unprotectRtcp(encAbRtcp.buffer))
})
