import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { RTCPeerConnection } from '@dgram/rtc'
import { rewriteRtpHeader } from '@dgram/srtp'

// Virtual UDP fabric connecting Publisher -> [BridgeIn -> BridgeOut] -> Subscriber
const bus = new Map()
let nextPort = 52000

function makeVirtualPeer (ip) {
  return new RTCPeerConnection({
    discoverAddresses: () => [ip],
    createSocket: () => {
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
  })
}

async function connectLeg (offerer, answerer) {
  const dc = offerer.createDataChannel('control')
  const { promise: ready, resolve } = Promise.withResolvers()
  dc.onopen = resolve
  const offer = await offerer.createOffer()
  await offerer.setLocalDescription(offer)
  await answerer.setRemoteDescription(offer)
  const answer = await answerer.createAnswer()
  await answerer.setLocalDescription(answer)
  await offerer.setRemoteDescription(answer)
  await ready
}

using publisher = makeVirtualPeer('10.80.0.1')
using bridgeIn = makeVirtualPeer('10.80.0.2')
using bridgeOut = makeVirtualPeer('10.80.0.3')
using subscriber = makeVirtualPeer('10.80.0.4')

await connectLeg(publisher, bridgeIn)
await connectLeg(bridgeOut, subscriber)

const relayedSSRC = 0xcafef00d
const bridgeTocLog = []
const subscriberFrames = []
const { promise: allFramesDelivered, resolve: resolveDelivered } = Promise.withResolvers()

// Zero-codec relay: decrypt SRTP on bridgeIn, inspect 48 kHz Opus TOC, rewrite SSRC/seq, re-encrypt on bridgeOut
bridgeIn.onrtp = ({ packet, header, opus }) => {
  bridgeTocLog.push(`${opus.mode}/${opus.bandwidth}/${opus.frameSizeMs}ms/${opus.stereo ? 'stereo' : 'mono'}`)
  const forwarded = rewriteRtpHeader(packet, {
    ssrc: relayedSSRC,
    sequenceNumber: header.sequenceNumber + 500
  })
  bridgeOut.sendRtp(forwarded)
}

subscriber.onrtp = (ev) => {
  subscriberFrames.push(ev)
  if (subscriberFrames.length === 3) resolveDelivered()
}

// Send 3 encrypted 48 kHz Fullband stereo 20ms CELT Opus frames (TOC byte 0xfc)
for (let seq = 1; seq <= 3; seq++) {
  const opusFrame = new Uint8Array([0xfc, seq, 0xaa, 0xbb, 0xcc, 0xdd])
  publisher.sendRtp({
    marker: seq === 1,
    payloadType: 111,
    sequenceNumber: seq,
    timestamp: seq * 960,
    ssrc: 0x11223344
  }, opusFrame)
}

await allFramesDelivered

assert.equal(subscriberFrames.length, 3)
assert.equal(subscriberFrames[0].header.ssrc, relayedSSRC)
assert.equal(subscriberFrames[0].header.sequenceNumber, 501)
assert.deepEqual(subscriberFrames[2].payload, new Uint8Array([0xfc, 0x03, 0xaa, 0xbb, 0xcc, 0xdd]))

console.log(`[04-opus-srtp-bridge] Relayed ${subscriberFrames.length} DTLS-SRTP Opus frames (${bridgeTocLog[0]}) -> SSRC 0x${relayedSSRC.toString(16)}`)
