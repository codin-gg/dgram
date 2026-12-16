import test from 'node:test'
import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import dgram from 'node:dgram'
import { EventEmitter } from 'node:events'
import { DEFAULT_RTC_TIMERS, DataChannelRegistry, RTCDataChannel, RTCPeerConnection, RtcTransport, classifyPacket } from '@dgram/rtc'
import { PPID_BINARY, PPID_DCEP } from '@dgram/sctp'
import { encodeStun, STUN_BINDING_REQUEST } from '@dgram/stun'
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
  using pcA = new RTCPeerConnection()
  using pcB = new RTCPeerConnection()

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

  const bigPayload = crypto.getRandomValues(new Uint8Array(65536))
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
  rogue.send(new Uint8Array([0x99, 0x01, 0x02]), parsedOffer.candidates[0].port, '127.0.0.1', () => {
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
  assert.deepEqual(new Uint8Array(bPrimaryReceived[3]), bigPayload)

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

test('@dgram/rtc reverse setup (passive offer -> active answer) and validation error guards', async () => {
  using pcPassive = new RTCPeerConnection()
  using pcActive = new RTCPeerConnection()

  assert.throws(() => pcPassive.createDataChannel('bad', { maxPacketLifeTime: 10, maxRetransmits: 2 }))
  assert.throws(() => pcPassive.createDataChannel('bad-neg', { negotiated: true }))

  const dcUnconnected = pcPassive.createDataChannel('early-close', { id: 99 })
  assert.equal(dcUnconnected.id, null)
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

test('@dgram/rtc in-memory DI ports (createSocket, discoverAddresses, timers, certificate), bind errors & failure paths', async () => {
  assert.equal(typeof DEFAULT_RTC_TIMERS.now(), 'number')

  // 1. Socket bind failure rejects createOffer cleanly with zero leaked handles
  using failingPc = new RTCPeerConnection({
    createSocket: () => {
      const sock = new EventEmitter()
      sock.close = () => {}
      sock.bind = () => {
        queueMicrotask(() => sock.emit('error', new Error('EACCES simulated bind error')))
      }
      return sock
    }
  })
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

  using memA = new RTCPeerConnection({
    certificate: certA,
    createSocket: createVirtualSocket('10.10.0.1'),
    discoverAddresses: () => ['10.10.0.1'],
    timers: fakeTimers
  })
  using memB = new RTCPeerConnection({
    certificate: certB,
    createSocket: createVirtualSocket('10.10.0.2'),
    discoverAddresses: () => ['10.10.0.2'],
    timers: fakeTimers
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
  using badA = new RTCPeerConnection({
    createSocket: createVirtualSocket('10.10.0.3'),
    discoverAddresses: () => ['10.10.0.3'],
    timers: fakeTimers
  })
  using badB = new RTCPeerConnection({
    createSocket: createVirtualSocket('10.10.0.4'),
    discoverAddresses: () => ['10.10.0.4'],
    timers: fakeTimers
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
  using earlyA = new RTCPeerConnection({
    createSocket: createVirtualSocket('10.10.0.5'),
    discoverAddresses: () => ['10.10.0.5'],
    timers: fakeTimers
  })
  using earlyB = new RTCPeerConnection({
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
  const earlyMatch = bus.entries().find(([ep]) => ep.startsWith('10.10.0.6:'))
  if (earlyMatch) {
    earlyMatch[1].emit('message', new Uint8Array([22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]), { address: '10.10.0.5', port: 50000 })
  }
  const ea = await earlyB.createAnswer()
  await earlyA.setRemoteDescription(ea)
  await earlyB.setLocalDescription(ea)
  pump()
  assert.equal(earlyOpened, true)
  earlyA[Symbol.dispose]()
  earlyB[Symbol.dispose]()

  // 5. Targeted coverage for DataChannelRegistry, RtcTransport, RTCDataChannel & RTCPeerConnection edge branches
  using nullCfgPc = new RTCPeerConnection(null)
  const emptyLabelDc = nullCfgPc.createDataChannel(null)
  assert.equal(emptyLabelDc.label, '')
  emptyLabelDc.close()
  emptyLabelDc.close() // idempotent when already closed

  // Direct DataChannelRegistry unit checks: sendData before SCTP established, malformed DCEP, unknown stream/PPID, auto-open on data, closeChannel while connecting
  let mockSctp = null
  const reg = new DataChannelRegistry(new EventTarget(), () => mockSctp)
  const regDc = reg.create('reg-test')
  assert.throws(() => reg.sendData(regDc, 'boom'), /SCTP transport is not connected/)
  reg.closeChannel(regDc)
  mockSctp = {
    state: 'cookie-wait',
    allocateStreamId: () => 4,
    reserveStreamId: () => {},
    sendMessage: () => {},
    resetStream: () => {},
    getBufferedAmount: () => 0
  }
  const midHandshakeDc = reg.create('mid-hs')
  midHandshakeDc.close() // closes while sctp exists but state !== 'established' (remains in #byStream as 'closed')
  assert.equal(midHandshakeDc.readyState, 'closed')

  mockSctp.state = 'established'
  reg.onSctpMessage({ streamId: 4, ppid: PPID_BINARY, payload: new Uint8Array([9]) }) // ignored because readyState === 'closed' (channel.js:102)
  const negAutoOpen = reg.create('neg-auto', { negotiated: true, id: 8 })
  // Deliver message while negotiated channel is still 'connecting' (before microtask markOpen) -> auto-opens!
  reg.onSctpMessage({ streamId: 8, ppid: PPID_BINARY, payload: new Uint8Array([1, 2]) })
  assert.equal(negAutoOpen.readyState, 'open')
  reg.onSctpMessage({ streamId: 8, ppid: PPID_DCEP, payload: new Uint8Array([0xff]) }) // malformed DCEP ignored
  reg.onSctpMessage({ streamId: 999, ppid: PPID_BINARY, payload: new Uint8Array([1]) }) // unknown streamId ignored
  reg.onSctpMessage({ streamId: 8, ppid: 999, payload: new Uint8Array([1]) }) // unknown PPID ignored
  negAutoOpen.close()
  reg.onSctpMessage({ streamId: 8, ppid: PPID_BINARY, payload: new Uint8Array([3]) }) // ignored when closing/closed after markClosed
  reg.onStreamReset(8)
  reg.onSctpMessage({ streamId: 8, ppid: PPID_BINARY, payload: new Uint8Array([4]) })

  // Direct RtcTransport unit checks: post-bind socket error swallow, throwing send/close, pre-latched DTLS client start,
  // probing with remoteEndpoint fallback, full-ICE sendToPeer fallback, and [Symbol.dispose]()
  let capturedTransportSock = null
  let probeCb = null
  using directTr = new RtcTransport({
    iceUfrag: 'trLocUfr',
    icePwd: 'trLocPassword00000000000',
    createSocket: () => {
      const s = new EventEmitter()
      s.bind = (_p, _a, cb) => { capturedTransportSock = s; cb() }
      s.address = () => ({ address: '127.0.0.1', port: 49999, family: 'IPv4' })
      s.send = () => { throw new Error('EPERM send') }
      s.close = () => { throw new Error('EBADF close') }
      return s
    },
    discoverAddresses: () => ['127.0.0.1'],
    timers: {
      ...fakeTimers,
      setInterval: (fn) => { probeCb = fn; return { unref () {} } }
    },
    onIceConnected: () => {},
    onIceFailed: () => {}
  })
  await directTr.ensureSocketBound()
  await directTr.ensureSocketBound() // already bound fast-return
  // Emit post-bind UDP error -> swallowed cleanly by `socket.on('error', () => {})`!
  capturedTransportSock.emit('error', new Error('ECONNREFUSED post-bind'))
  // Pre-latch IceLite selectedPeer via incoming STUN Binding Request BEFORE startProtocols(dtlsRole: 'client')
  directTr.setRemoteCredentials({ remoteUfrag: 'remUfr00', remotePwd: 'remPassword0000000000000' })
  capturedTransportSock.emit('message', encodeStun({
    type: STUN_BINDING_REQUEST,
    attributes: { username: 'trLocUfr:remUfr00', useCandidate: true },
    integrityKey: 'trLocPassword00000000000',
    fingerprint: true
  }), { address: '127.0.0.1', port: 51111 })
  assert.ok(directTr.selectedPeer)

  // Exercise startIceProbing remoteEndpoint fallback & closed probe tick
  const probeTr = new RtcTransport({
    iceUfrag: 'prLocUfr',
    icePwd: 'prLocPassword00000000000',
    timers: {
      ...fakeTimers,
      setInterval: (fn) => { probeCb = fn; return { unref () {} } }
    },
    onIceConnected: () => {},
    onIceFailed: () => {}
  })
  probeTr.setRemoteCredentials({ remoteUfrag: 'prRemUfr', remotePwd: 'prRemPassword00000000000' })
  probeTr.sendToPeer(new Uint8Array([1])) // no target no-op
  probeTr.startIceProbing() // empty targets
  probeTr.remoteEndpoint = { address: '127.0.0.1', port: 52222 }
  probeTr.startIceProbing() // remoteEndpoint fallback target
  probeTr.registerRemoteCandidate({ protocol: 'udp', address: '10.0.0.5', port: 5000 })
  probeTr.registerRemoteCandidate({ protocol: 'udp', address: '127.0.0.1', port: 5001 }) // 127.0.0.1 preference override!
  assert.equal(probeTr.remoteEndpoint.address, '127.0.0.1')
  probeTr.close()
  if (probeCb) probeCb() // tick after close stops probing cleanly

  // Full-ICE transport sendToPeer fallback (with and without remoteEndpoint before pair selection) + bind error throwing close
  using fullTr = new RtcTransport({
    iceUfrag: 'flLocUfr',
    icePwd: 'flLocPassword00000000000',
    useFullIce: true,
    timers: fakeTimers,
    onIceConnected: () => {},
    onIceFailed: () => {}
  })
  fullTr.sendToPeer(new Uint8Array([1])) // neither selectedPeer nor remoteEndpoint
  fullTr.remoteEndpoint = { address: '127.0.0.1', port: 53333 }
  fullTr.sendToPeer(new Uint8Array([1])) // falls back to sendUdp

  await assert.rejects(() => new RtcTransport({
    iceUfrag: 'erLocUfr',
    icePwd: 'erLocPassword00000000000',
    createSocket: () => {
      const s = new EventEmitter()
      s.close = () => { throw new Error('close boom') }
      s.bind = () => queueMicrotask(() => s.emit('error', new Error('bind boom')))
      return s
    },
    onIceConnected: () => {},
    onIceFailed: () => {}
  }).ensureSocketBound(), /bind boom/)

  // Start protocols on directTr with selectedPeer already latched -> immediately starts DTLS client!
  directTr.startProtocols({
    dtlsRole: 'client',
    certificate: certA,
    remoteFingerprint: certB.fingerprint,
    localSctpPort: 5000,
    remoteSctpPort: 5000,
    remoteIceLite: true,
    reservedStreams: [],
    callbacks: {
      onInitSctp: () => {},
      onError: () => {},
      onDtlsClose: () => {},
      onSctpConnect: () => {},
      onSctpMessage: () => {},
      onBufferedAmountChange: () => {},
      onStreamReset: () => {},
      onSctpClose: () => {},
      onRtp: () => {},
      onRtcp: () => {}
    }
  })
  assert.equal(directTr.dtls.state, 'handshaking')
  directTr[Symbol.dispose]()
  capturedTransportSock.emit('message', new Uint8Array([22]), { address: '127.0.0.1', port: 51111 }) // post-close packet ignored

  // Offerer explicitly setting `a=setup:active` in setLocalDescription (pc.js line 228 branch)
  using activeOfferPc = new RTCPeerConnection({
    certificate: certA,
    createSocket: createVirtualSocket('10.10.0.91'),
    discoverAddresses: () => ['10.10.0.91'],
    timers: fakeTimers
  })
  using passiveAnswerPc = new RTCPeerConnection({
    certificate: certB,
    createSocket: createVirtualSocket('10.10.0.92'),
    discoverAddresses: () => ['10.10.0.92'],
    timers: fakeTimers
  })
  const ao = await activeOfferPc.createOffer()
  const activeOfferSdp = ao.sdp.replace('a=setup:actpass', 'a=setup:active')
  await activeOfferPc.setLocalDescription({ type: 'offer', sdp: activeOfferSdp })
  await passiveAnswerPc.setRemoteDescription({ type: 'offer', sdp: activeOfferSdp })
  const pa = await passiveAnswerPc.createAnswer()
  await passiveAnswerPc.setLocalDescription(pa)
  await activeOfferPc.setRemoteDescription(pa)
  pump()
  assert.equal(activeOfferPc.connectionState, 'connected')

  // Offer with empty `a=mid:` (falls back to '0'), remote Answer with `a=setup:active` against `actpass` Offer (dtlsRole = 'server'),
  // and pre-latched IceLite selectedPeer before setLocalDescription(answer) (iceConnectionState = 'connected')
  using actpassSrvPc = new RTCPeerConnection({
    certificate: certA,
    createSocket: createVirtualSocket('10.10.0.93'),
    discoverAddresses: () => ['10.10.0.93'],
    timers: fakeTimers
  })
  using preLatchedAnsPc = new RTCPeerConnection({
    certificate: certB,
    createSocket: createVirtualSocket('10.10.0.94'),
    discoverAddresses: () => ['10.10.0.94'],
    timers: fakeTimers
  })
  const emptyMidOffer = (await actpassSrvPc.createOffer()).sdp.replace('a=mid:0', 'a=mid:')
  await actpassSrvPc.setLocalDescription({ type: 'offer', sdp: emptyMidOffer })
  await preLatchedAnsPc.setRemoteDescription({ type: 'offer', sdp: emptyMidOffer })
  const parsed93 = parseSdp(emptyMidOffer)
  const rawAns94 = await preLatchedAnsPc.createAnswer()
  assert.ok(rawAns94.sdp.includes('a=mid:0'))
  const parsed94 = parseSdp(rawAns94.sdp)
  // Pre-latch selectedPeer on preLatchedAnsPc's bound socket BEFORE preLatchedAnsPc.setLocalDescription!
  const sock94 = bus.entries().find(([ep]) => ep.startsWith('10.10.0.94:'))[1]
  sock94.emit('message', encodeStun({
    type: STUN_BINDING_REQUEST,
    attributes: { username: `${parsed94.iceUfrag}:${parsed93.iceUfrag}`, useCandidate: true },
    integrityKey: parsed94.icePwd,
    fingerprint: true
  }), { address: '10.10.0.93', port: parsed93.candidates[0].port })
  const activeAnsSdp = rawAns94.sdp.replace('a=setup:passive', 'a=setup:active')
  await preLatchedAnsPc.setLocalDescription({ type: 'answer', sdp: activeAnsSdp })
  await actpassSrvPc.setRemoteDescription({ type: 'answer', sdp: activeAnsSdp })
  pump()
  assert.equal(actpassSrvPc.connectionState, 'connected')
})
