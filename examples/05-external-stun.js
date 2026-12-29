import assert from 'node:assert/strict'
import { RTCPeerConnection } from '@dgram/rtc'
import { parseSdp } from '@dgram/sdp'

const startedAt = performance.now()
const stunUrls = process.env.STUN_URL
  ? [process.env.STUN_URL]
  : ['stun:stun.cloudflare.com:3478', 'stun:stun.l.google.com:19302']

const iceServers = [{ urls: stunUrls }]

// Passing `iceServers` automatically upgrades RTCPeerConnection from ice-lite to Full ICE (@dgram/ice)
using offerer = new RTCPeerConnection({ iceServers })
using answerer = new RTCPeerConnection({ iceServers })

const trickled = []
offerer.onicecandidate = ({ candidate }) => {
  if (candidate) trickled.push(candidate.candidate)
}

const dc = offerer.createDataChannel('stun-probe', { ordered: true })
const { promise: done, resolve } = Promise.withResolvers()
let reply = null

answerer.ondatachannel = ({ channel }) => {
  channel.onmessage = (ev) => channel.send(`pong:${ev.data}`)
}

dc.onopen = () => dc.send('ping-over-full-ice')
dc.onmessage = (ev) => {
  reply = ev.data
  resolve()
}

const offer = await offerer.createOffer()
await offerer.setLocalDescription(offer)

const offerParsed = parseSdp(offerer.localDescription.sdp)
const srflx = offerParsed.candidates.find((c) => c.type === 'srflx')
assert.ok(srflx, `Expected at least one srflx candidate from ${stunUrls.join(', ')}`)
assert.ok(trickled.some((line) => line.includes('typ srflx')))

await answerer.setRemoteDescription(offerer.localDescription)
const answer = await answerer.createAnswer()
await answerer.setLocalDescription(answer)
await offerer.setRemoteDescription(answerer.localDescription)

await done
assert.equal(reply, 'pong:ping-over-full-ice')

const elapsedMs = (performance.now() - startedAt).toFixed(1)
console.log(
  `[05-external-stun] Gathered srflx ${srflx.address}:${srflx.port} (raddr ${srflx.raddr}:${srflx.rport}) ` +
  `across ${offerParsed.candidates.length} candidates & completed Full-ICE DataChannel roundtrip in ${elapsedMs}ms`
)
