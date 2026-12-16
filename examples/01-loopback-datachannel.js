import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import { RTCPeerConnection } from '@dgram/rtc'

const startedAt = performance.now()

using offerer = new RTCPeerConnection()
using answerer = new RTCPeerConnection()

// Pre-negotiated low-latency control channel (stream ID 0, zero DCEP roundtrip)
const ctrlOfferer = offerer.createDataChannel('ctrl', { negotiated: true, id: 0 })
const ctrlAnswerer = answerer.createDataChannel('ctrl', { negotiated: true, id: 0 })

// Dynamic DCEP-negotiated channel carrying both UTF-8 text and binary Uint8Array
const chatOfferer = offerer.createDataChannel('telemetry', { ordered: true })
const binarySample = crypto.getRandomValues(new Uint8Array(32))

const { promise: done, resolve } = Promise.withResolvers()
const received = []
let ctrlPing = null

const maybeDone = () => {
  if (received.length === 2 && ctrlPing === 'ready') resolve()
}

ctrlOfferer.onopen = () => ctrlOfferer.send('ready')
ctrlAnswerer.onmessage = (ev) => {
  ctrlPing = ev.data
  maybeDone()
}

answerer.ondatachannel = ({ channel }) => {
  channel.binaryType = 'uint8array'
  channel.onmessage = (ev) => {
    if (typeof ev.data === 'string') {
      channel.send(`ack:${ev.data}`)
    } else {
      const u8 = ev.data instanceof Uint8Array ? ev.data : new Uint8Array(ev.data)
      channel.send(u8)
    }
  }
}

chatOfferer.binaryType = 'uint8array'
chatOfferer.onopen = () => {
  chatOfferer.send('hello over node:dgram')
  chatOfferer.send(binarySample)
}
chatOfferer.onmessage = (ev) => {
  received.push(ev.data)
  maybeDone()
}

const offer = await offerer.createOffer()
await offerer.setLocalDescription(offer)
await answerer.setRemoteDescription(offer)

const answer = await answerer.createAnswer()
await answerer.setLocalDescription(answer)
await offerer.setRemoteDescription(answer)

await done

assert.equal(received[0], 'ack:hello over node:dgram')
const echoedBytes = received[1] instanceof Uint8Array ? received[1] : new Uint8Array(received[1])
assert.deepEqual(echoedBytes, binarySample)

const hexPreview = Array.from(echoedBytes.subarray(0, 6), (b) => b.toString(16).padStart(2, '0')).join('')
const elapsedMs = (performance.now() - startedAt).toFixed(1)
console.log(`[01-loopback-datachannel] exchanged UTF-8 + ${echoedBytes.byteLength}B (${hexPreview}...) in ${elapsedMs}ms`)
