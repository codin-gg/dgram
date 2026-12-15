import test from 'node:test'
import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import dgram from 'node:dgram'
import { Buffer } from 'node:buffer'
import { RTCDataChannel, RTCPeerConnection, classifyPacket } from '@dgram/rtc'
import { parseSdp, serializeSdp } from '@dgram/sdp'

test('@dgram/rtc RFC 7983 first-byte packet router classifies STUN, DTLS, and unknown', () => {
  assert.equal(classifyPacket(null), 'unknown')
  assert.equal(classifyPacket(new Uint8Array(0)), 'unknown')
  assert.equal(classifyPacket(new Uint8Array([0])), 'stun')
  assert.equal(classifyPacket(new Uint8Array([3])), 'stun')
  assert.equal(classifyPacket(new Uint8Array([20])), 'dtls')
  assert.equal(classifyPacket(new Uint8Array([23])), 'dtls')
  assert.equal(classifyPacket(new Uint8Array([63])), 'dtls')
  assert.equal(classifyPacket(new Uint8Array([128])), 'unknown')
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
  dcUnconnected._emitError(new Error('synthetic'))
  assert.equal(errFired, true)
  dcUnconnected.close()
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
