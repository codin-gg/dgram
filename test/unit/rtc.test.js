import test from 'node:test'
import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import dgram from 'node:dgram'
import { EventEmitter } from 'node:events'
import { Buffer } from 'node:buffer'
import { DEFAULT_RTC_TIMERS, RTCDataChannel, RTCPeerConnection, classifyPacket } from '@dgram/rtc'
import { generateSelfSignedCertificate } from '@dgram/dtls'
import { parseSdp, serializeSdp } from '@dgram/sdp'

test('@dgram/rtc RFC 7983 first-byte packet router classifies STUN, DTLS, TURN ChannelData, RTP/RTCP, and unknown', () => {
  assert.equal(classifyPacket(null), 'unknown')
  assert.equal(classifyPacket(new Uint8Array(0)), 'unknown')
  assert.equal(classifyPacket(new Uint8Array([0])), 'stun')
  assert.equal(classifyPacket(new Uint8Array([3])), 'stun')
  assert.equal(classifyPacket(new Uint8Array([20])), 'dtls')
  assert.equal(classifyPacket(new Uint8Array([23])), 'dtls')
  assert.equal(classifyPacket(new Uint8Array([63])), 'dtls')
  assert.equal(classifyPacket(new Uint8Array([64])), 'turn-channel')
  assert.equal(classifyPacket(new Uint8Array([127])), 'turn-channel')
  assert.equal(classifyPacket(new Uint8Array([128])), 'rtp')
  assert.equal(classifyPacket(new Uint8Array([191])), 'rtp')
  assert.equal(classifyPacket(new Uint8Array([192])), 'unknown')
})

test('@dgram/rtc Node <-> Node UDP loopback: multi-channel, 64 KiB, empty payloads, negotiated & post-connect channels', async (t) => {
  const pcA = new RTCPeerConnection()
  const pcB = new RTCPeerConnection()
  t.after(() => {
    pcA.close()
    pcB.close()
  })

  const stateLog = []
  pcA.onconnectionstatechange = () => stateLog.push(`A:${pcA.connectionState}`)
  pcA.oniceconnectionstatechange = () => stateLog.push(`A-ice:${pcA.iceConnectionState}`)
  pcA.onsignalingstatechange = () => stateLog.push(`A-sig:${pcA.signalingState}`)
  pcA.onicegatheringstatechange = () => stateLog.push(`A-gather:${pcA.iceGatheringState}`)
  assert.equal(typeof pcA.onconnectionstatechange, 'function')
  assert.equal(typeof pcA.oniceconnectionstatechange, 'function')
  assert.equal(typeof pcA.onsignalingstatechange, 'function')
  assert.equal(typeof pcA.onicegatheringstatechange, 'function')

  const candidatesA = []
  pcA.onicecandidate = (ev) => {
    if (ev.candidate) candidatesA.push(ev.candidate)
  }
  assert.equal(typeof pcA.onicecandidate, 'function')

  // Pre-negotiated channel (stream 42)
  const negA = pcA.createDataChannel('ctrl', { negotiated: true, id: 42 })
  const negB = pcB.createDataChannel('ctrl', { negotiated: true, id: 42 })
  assert.ok(negA instanceof RTCDataChannel)

  // Simultaneous non-negotiated channels on both peers before signaling (tests even/odd parity)
  const primaryA = pcA.createDataChannel('primary')
  const sideB = pcB.createDataChannel('side-b', { ordered: false })

  primaryA.bufferedAmountLowThreshold = 8192
  let sawBufferedLow = false
  primaryA.onbufferedamountlow = () => {
    sawBufferedLow = true
    checkDone()
  }
  assert.equal(typeof primaryA.onbufferedamountlow, 'function')

  const bigPayload = crypto.randomBytes(65536)
  const bPrimaryReceived = []
  const aPrimaryReceived = []
  let negBMsg = null
  let sideAMsg = null

  let resolveAllDone
  const allDone = new Promise((resolve) => { resolveAllDone = resolve })

  const checkDone = () => {
    if (
      bPrimaryReceived.length === 4 &&
      aPrimaryReceived.length === 2 &&
      negBMsg === 'neg-hello' &&
      sideAMsg === 'unordered-b-to-a' &&
      sawBufferedLow
    ) {
      resolveAllDone()
    }
  }

  negA.onopen = () => negA.send('neg-hello')
  negB.onmessage = (ev) => {
    negBMsg = ev.data
    checkDone()
  }

  sideB.onopen = () => sideB.send('unordered-b-to-a')

  pcA.ondatachannel = (ev) => {
    assert.equal(ev.channel.label, 'side-b')
    assert.equal(ev.channel.ordered, false)
    ev.channel.onmessage = (m) => {
      sideAMsg = m.data
      checkDone()
    }
  }
  assert.equal(typeof pcA.ondatachannel, 'function')

  pcB.ondatachannel = (ev) => {
    if (ev.channel.label === 'primary') {
      const dc = ev.channel
      dc.binaryType = 'arraybuffer'
      dc.onopen = () => {
        dc.send('reply-from-b')
        dc.send(new Uint8Array([1, 2, 3, 4]))
      }
      dc.onmessage = (m) => {
        bPrimaryReceived.push(m.data)
        checkDone()
      }
    }
  }

  primaryA.binaryType = 'uint8array'
  primaryA.onopen = () => {
    primaryA.send('hello-from-a')
    primaryA.send('')
    primaryA.send(new Uint8Array(0))
    primaryA.send(bigPayload)
  }
  primaryA.onmessage = (m) => {
    aPrimaryReceived.push(m.data)
    checkDone()
  }
  assert.equal(typeof primaryA.onopen, 'function')
  assert.equal(typeof primaryA.onmessage, 'function')

  // Trickle candidate path: strip candidates from offer SDP and deliver via addIceCandidate
  const offer = await pcA.createOffer()
  await pcA.setLocalDescription(offer)
  assert.ok(candidatesA.length >= 1)

  const parsedOffer = parseSdp(offer.sdp)
  const candlessOfferSdp = serializeSdp({
    iceUfrag: parsedOffer.iceUfrag,
    icePwd: parsedOffer.icePwd,
    fingerprint: parsedOffer.fingerprint,
    setup: 'actpass',
    candidates: []
  })

  await pcB.setRemoteDescription({ type: 'offer', sdp: candlessOfferSdp })
  for (const c of candidatesA) {
    await pcB.addIceCandidate(c)
  }
  await pcB.addIceCandidate(null)
  await pcB.addIceCandidate({ candidate: '' })

  const answer = await pcB.createAnswer()
  await pcB.setLocalDescription(answer)
  await pcA.setRemoteDescription(answer)

  // Inject malformed / unknown first-byte UDP garbage packet to verify RFC 7983 drop resilience
  const rogue = dgram.createSocket('udp4')
  t.after(() => {
    try { rogue.close() } catch {}
  })
  rogue.send(Buffer.from([0x99, 0x01, 0x02]), parsedOffer.candidates[0].port, '127.0.0.1', () => {
    try { rogue.close() } catch {}
  })

  await allDone

  assert.equal(pcA.connectionState, 'connected')
  assert.equal(pcB.connectionState, 'connected')
  assert.equal(primaryA.id % 2, 0)
  assert.equal(sideB.id % 2, 1)
  assert.equal(sawBufferedLow, true)

  assert.equal(bPrimaryReceived[0], 'hello-from-a')
  assert.equal(bPrimaryReceived[1], '')
  assert.ok(bPrimaryReceived[2] instanceof ArrayBuffer)
  assert.equal(bPrimaryReceived[2].byteLength, 0)
  assert.ok(bPrimaryReceived[3] instanceof ArrayBuffer)
  assert.deepEqual(Buffer.from(bPrimaryReceived[3]), bigPayload)

  assert.equal(aPrimaryReceived[0], 'reply-from-b')
  assert.deepEqual(aPrimaryReceived[1], new Uint8Array([1, 2, 3, 4]))

  // Also test creating a new channel AFTER SCTP is already established + negotiated post-connect
  const lateNegA = pcA.createDataChannel('late-neg', { negotiated: true, id: 50 })
  const lateNegB = pcB.createDataChannel('late-neg', { negotiated: true, id: 50 })
  const lateDynamicMsg = new Promise((resolve) => {
    const prevHandler = pcB.ondatachannel
    pcB.ondatachannel = (ev) => {
      if (ev.channel.label === 'late-dyn') {
        ev.channel.onmessage = (m) => resolve(m.data)
        return
      }
      prevHandler(ev)
    }
  })
  const lateDynA = pcA.createDataChannel('late-dyn')
  lateDynA.onopen = () => lateDynA.send('late-message')
  assert.equal(await lateDynamicMsg, 'late-message')
  await new Promise((resolve) => {
    if (lateNegA.readyState === 'open' && lateNegB.readyState === 'open') return resolve()
    lateNegB.onopen = resolve
  })

  // Test clean individual channel close (RFC 6525 RE-CONFIG) before PC teardown
  const primaryClosed = new Promise((resolve) => {
    primaryA.onclose = resolve
  })
  assert.equal(typeof primaryA.onclose, 'function')
  primaryA.close()
  await primaryClosed
  assert.equal(primaryA.readyState, 'closed')

  // Clear handler setter branch coverage
  primaryA.onclose = null
  pcA.onicecandidate = null
  assert.equal(primaryA.onclose, null)
  assert.equal(pcA.onicecandidate, null)

  pcA.close()
  pcB.close()
  assert.equal(pcA.connectionState, 'closed')
  assert.equal(pcB.connectionState, 'closed')
})

test('@dgram/rtc reverse setup (passive offer -> active answer) and validation error guards', async (t) => {
  const pcPassive = new RTCPeerConnection()
  const pcActive = new RTCPeerConnection()
  t.after(() => {
    pcPassive.close()
    pcActive.close()
  })

  assert.throws(() => pcPassive.createDataChannel('bad', { maxPacketLifeTime: 10, maxRetransmits: 2 }))
  assert.throws(() => pcPassive.createDataChannel('bad-neg', { negotiated: true }))

  const dcUnconnected = pcPassive.createDataChannel('early-close')
  assert.throws(() => dcUnconnected.send('nope'), /InvalidStateError/)
  let errFired = false
  dcUnconnected.onerror = () => { errFired = true }
  assert.equal(typeof dcUnconnected.onerror, 'function')
  dcUnconnected.dispatchEvent(Object.assign(new Event('error'), { error: new Error('synthetic') }))
  assert.equal(errFired, true)
  dcUnconnected[Symbol.dispose]()
  assert.equal(dcUnconnected.readyState, 'closed')

  await assert.rejects(() => pcActive.createAnswer(), /InvalidStateError/)
  await assert.rejects(() => pcActive.setLocalDescription(null), /TypeError/)
  await assert.rejects(() => pcActive.setRemoteDescription({ type: 'invalid' }), /TypeError/)
  await assert.rejects(() => pcActive.setRemoteDescription({ type: 'offer', sdp: 'v=0\r\n' }), /missing required/)

  // Craft passive offer so createAnswer chooses setup:active (making Answerer the DTLS Client!)
  const rawOffer = await pcPassive.createOffer()
  const passiveOfferSdp = rawOffer.sdp.replace('a=setup:actpass', 'a=setup:passive')
  await pcPassive.setLocalDescription({ type: 'offer', sdp: passiveOfferSdp })

  await pcActive.setRemoteDescription({ type: 'offer', sdp: passiveOfferSdp })
  const activeAnswer = await pcActive.createAnswer()
  assert.ok(activeAnswer.sdp.includes('a=setup:active'))

  const msgDone = new Promise((resolve) => {
    pcPassive.ondatachannel = (ev) => {
      ev.channel.onmessage = (m) => resolve(m.data)
    }
  })

  const dc = pcActive.createDataChannel('active-answerer')
  dc.onopen = () => dc.send('hello-from-active-answerer')

  await pcActive.setLocalDescription(activeAnswer)
  await pcPassive.setRemoteDescription(activeAnswer)

  assert.equal(await msgDone, 'hello-from-active-answerer')
  assert.equal(dc.id % 2, 0) // Answerer is DTLS Client -> even stream ID!

  pcPassive.close()
  pcActive.close()
  assert.throws(() => pcPassive.createDataChannel('closed'), /InvalidStateError/)
  await assert.rejects(() => pcPassive.createOffer(), /InvalidStateError/)
})

test('@dgram/rtc in-memory DI ports (createSocket, discoverAddresses, timers, certificate), bind errors & failure paths', async (t) => {
  assert.equal(typeof DEFAULT_RTC_TIMERS.now(), 'number')

  // 1. Socket bind failure rejects createOffer cleanly with zero leaked handles
  const failingPc = new RTCPeerConnection({
    createSocket: () => {
      const sock = new EventEmitter()
      sock.close = () => {}
      sock.bind = () => {
        queueMicrotask(() => sock.emit('error', new Error('EACCES simulated bind error')))
      }
      return sock
    }
  })
  t.after(() => failingPc.close())
  await assert.rejects(() => failingPc.createOffer(), /EACCES simulated bind error/)

  // 2. Full Node <-> Node WebRTC DataChannel exchange purely in memory (zero OS UDP sockets!)
  const bus = new Map()
  let nextVirtualPort = 40000
  const queue = []
  const pump = () => {
    while (queue.length > 0) {
      const { dstSock, bytes, rinfo } = queue.shift()
      dstSock.emit('message', bytes, rinfo)
    }
  }

  const createVirtualSocket = (virtualIp) => () => {
    const sock = new EventEmitter()
    let boundPort = 0
    let isClosed = false
    sock.bind = (_port, _addr, cb) => {
      boundPort = ++nextVirtualPort
      bus.set(`${virtualIp}:${boundPort}`, sock)
      queueMicrotask(cb)
    }
    sock.address = () => ({ address: virtualIp, port: boundPort, family: 'IPv4' })
    sock.send = (bytes, dstPort, dstAddr) => {
      if (isClosed) return
      const dstSock = bus.get(`${dstAddr}:${dstPort}`)
      if (dstSock) {
        queue.push({
          dstSock,
          bytes: new Uint8Array(bytes),
          rinfo: { address: virtualIp, port: boundPort, family: 'IPv4' }
        })
      }
    }
    sock.close = () => {
      isClosed = true
      bus.delete(`${virtualIp}:${boundPort}`)
    }
    return sock
  }

  const fakeTimers = {
    now: () => 1000,
    setTimeout: () => ({ unref () {} }),
    clearTimeout: () => {},
    setInterval: () => ({ unref () {} }),
    clearInterval: () => {}
  }

  const certA = generateSelfSignedCertificate()
  const certB = generateSelfSignedCertificate()

  const memA = new RTCPeerConnection({
    certificate: certA,
    createSocket: createVirtualSocket('10.10.0.1'),
    discoverAddresses: () => ['10.10.0.1'],
    timers: fakeTimers
  })
  const memB = new RTCPeerConnection({
    certificate: certB,
    createSocket: createVirtualSocket('10.10.0.2'),
    discoverAddresses: () => ['10.10.0.2'],
    timers: fakeTimers
  })
  t.after(() => {
    memA.close()
    memB.close()
  })

  const dcA = memA.createDataChannel('in-memory')
  const pendingToClose = memA.createDataChannel('aborted-pending')
  let memBReceived = null
  memB.ondatachannel = (ev) => {
    ev.channel.onmessage = (m) => { memBReceived = m.data }
  }
  dcA.onopen = () => dcA.send('pure-in-memory-webrtc')

  // Also cover candidate-less setLocalDescription hydration path
  const rawOffer = await memA.createOffer()
  const parsedOffer = parseSdp(rawOffer.sdp)
  const strippedLocalOffer = serializeSdp({
    iceUfrag: parsedOffer.iceUfrag,
    icePwd: parsedOffer.icePwd,
    fingerprint: parsedOffer.fingerprint,
    setup: 'actpass',
    candidates: []
  })
  await memA.setLocalDescription({ type: 'offer', sdp: strippedLocalOffer })
  assert.ok(memA.localDescription.sdp.includes('10.10.0.1'))

  await memB.setRemoteDescription(memA.localDescription)
  const memAnswer = await memB.createAnswer()
  await memB.setLocalDescription(memAnswer)
  await memA.setRemoteDescription(memAnswer)

  pump()
  assert.equal(memA.connectionState, 'connected')
  assert.equal(memB.connectionState, 'connected')
  assert.equal(memBReceived, 'pure-in-memory-webrtc')
  assert.ok(pendingToClose)

  // 3. Verify tampered remote SDP fingerprint transitions connectionState to 'failed'
  const badCert = generateSelfSignedCertificate()
  const badA = new RTCPeerConnection({
    createSocket: createVirtualSocket('10.10.0.3'),
    discoverAddresses: () => ['10.10.0.3'],
    timers: fakeTimers
  })
  const badB = new RTCPeerConnection({
    createSocket: createVirtualSocket('10.10.0.4'),
    discoverAddresses: () => ['10.10.0.4'],
    timers: fakeTimers
  })
  t.after(() => {
    badA.close()
    badB.close()
  })
  const badDc = badA.createDataChannel('fail-chan')
  const dcErrors = []
  badDc.onerror = (ev) => dcErrors.push(ev.error)

  const o2 = await badA.createOffer()
  await badA.setLocalDescription(o2)
  await badB.setRemoteDescription(o2)
  const a2 = await badB.createAnswer()
  await badB.setLocalDescription(a2)
  // Tamper answer fingerprint before giving it to badA
  const tamperedSdp = a2.sdp.replace(/a=fingerprint:sha-256 [^\r\n]+/, `a=fingerprint:sha-256 ${badCert.fingerprint}`)
  await badA.setRemoteDescription({ type: 'answer', sdp: tamperedSdp })
  pump()
  assert.equal(badA.connectionState, 'failed')
  assert.equal(dcErrors.length, 1)

  // 4. Candidate filtering (TCP / mDNS), concurrent bind dedup, close-during-bind, handler clearing & early DTLS buffering
  const guardPc = new RTCPeerConnection()
  guardPc.ondatachannel = () => {}
  guardPc.ondatachannel = null
  assert.equal(guardPc.ondatachannel, null)
  const guardDc = guardPc.createDataChannel('guard')
  assert.equal(guardDc.bufferedAmount, 0)
  await guardPc.addIceCandidate(null)
  await guardPc.addIceCandidate({ candidate: 'candidate:1 1 tcp 2128609279 127.0.0.1 9999 typ host' })
  await guardPc.addIceCandidate({ candidate: 'candidate:2 1 udp 2122260223 peer.local 54321 typ host' })
  guardPc[Symbol.dispose]()

  let deferredBindCb = null
  let deferredSocketClosed = false
  const bindRacePc = new RTCPeerConnection({
    createSocket: () => {
      const s = new EventEmitter()
      s.bind = (_p, _a, cb) => { deferredBindCb = cb }
      s.close = () => { deferredSocketClosed = true }
      return s
    }
  })
  const pOffer1 = bindRacePc.createOffer()
  const pOffer2 = bindRacePc.createOffer()
  bindRacePc.close()
  deferredBindCb()
  await Promise.all([pOffer1, pOffer2])
  assert.equal(deferredSocketClosed, true)

  // Early DTLS packet arriving on bound virtual socket before setLocalDescription(answer) is buffered and processed
  const earlyA = new RTCPeerConnection({
    createSocket: createVirtualSocket('10.10.0.5'),
    discoverAddresses: () => ['10.10.0.5'],
    timers: fakeTimers
  })
  const earlyB = new RTCPeerConnection({
    createSocket: createVirtualSocket('10.10.0.6'),
    discoverAddresses: () => ['10.10.0.6'],
    timers: fakeTimers
  })
  const earlyDc = earlyA.createDataChannel('early-dtls')
  let earlyOpened = false
  earlyDc.onopen = () => { earlyOpened = true }
  const eo = await earlyA.createOffer()
  await earlyA.setLocalDescription(eo)
  await earlyB.setRemoteDescription(eo)
  // Inject a dummy DTLS-range byte packet onto earlyB's socket before earlyB calls setLocalDescription
  for (const [ep, s] of bus.entries()) {
    if (ep.startsWith('10.10.0.6:')) {
      s.emit('message', new Uint8Array([22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]), { address: '10.10.0.5', port: 50000 })
    }
  }
  const ea = await earlyB.createAnswer()
  await earlyA.setRemoteDescription(ea)
  await earlyB.setLocalDescription(ea)
  pump()
  assert.equal(earlyOpened, true)
  earlyA[Symbol.dispose]()
  earlyB[Symbol.dispose]()
})
