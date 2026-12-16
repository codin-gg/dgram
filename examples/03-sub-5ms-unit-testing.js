import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { generateSelfSignedCertificate } from '@dgram/dtls'
import { RTCPeerConnection } from '@dgram/rtc'

// Pre-generate reusable P-256 test fixture certificates once per suite
const CERT_A = generateSelfSignedCertificate()
const CERT_B = generateSelfSignedCertificate()

function createInMemoryNetwork () {
  const endpoints = new Map()
  const queue = []
  let nextPort = 40000

  const createSocket = (ip) => () => {
    const sock = new EventEmitter()
    let port = 0
    let closed = false
    sock.bind = (_p, _a, cb) => {
      port = ++nextPort
      endpoints.set(`${ip}:${port}`, sock)
      queueMicrotask(cb)
    }
    sock.address = () => ({ address: ip, port, family: 'IPv4' })
    sock.send = (bytes, dstPort, dstAddr) => {
      if (closed) return
      const dst = endpoints.get(`${dstAddr}:${dstPort}`)
      if (dst) {
        queue.push({
          dst,
          bytes: new Uint8Array(bytes),
          rinfo: { address: ip, port, family: 'IPv4' }
        })
      }
    }
    sock.close = () => {
      closed = true
      endpoints.delete(`${ip}:${port}`)
    }
    return sock
  }

  const pump = () => {
    while (queue.length > 0) {
      const { dst, bytes, rinfo } = queue.shift()
      dst.emit('message', bytes, rinfo)
    }
  }

  const timers = {
    now: () => 1000,
    setTimeout: () => ({ unref () {} }),
    clearTimeout: () => {},
    setInterval: () => ({ unref () {} }),
    clearInterval: () => {}
  }

  return { createSocket, pump, timers }
}

async function runDeterministicPeerTest (payload) {
  const net = createInMemoryNetwork()

  using pcA = new RTCPeerConnection({
    certificate: CERT_A,
    createSocket: net.createSocket('10.0.0.1'),
    discoverAddresses: () => ['10.0.0.1'],
    timers: net.timers
  })

  using pcB = new RTCPeerConnection({
    certificate: CERT_B,
    createSocket: net.createSocket('10.0.0.2'),
    discoverAddresses: () => ['10.0.0.2'],
    timers: net.timers
  })

  const dcA = pcA.createDataChannel('rpc')
  const inboxB = []
  const inboxA = []

  pcB.ondatachannel = ({ channel }) => {
    channel.onmessage = (ev) => {
      inboxB.push(ev.data)
      channel.send(`echo:${ev.data}`)
    }
  }
  dcA.onopen = () => dcA.send(payload)
  dcA.onmessage = (ev) => inboxA.push(ev.data)

  const offer = await pcA.createOffer()
  await pcA.setLocalDescription(offer)
  await pcB.setRemoteDescription(offer)
  const answer = await pcB.createAnswer()
  await pcB.setLocalDescription(answer)
  await pcA.setRemoteDescription(answer)

  net.pump()

  assert.equal(pcA.connectionState, 'connected')
  assert.equal(pcB.connectionState, 'connected')
  assert.deepEqual(inboxB, [payload])
  assert.deepEqual(inboxA, [`echo:${payload}`])
}

// Warm V8 JIT once, then measure a full end-to-end WebRTC DataChannel unit test
await runDeterministicPeerTest('warmup')

const t0 = performance.now()
await runDeterministicPeerTest('zero-socket-deterministic-test')
const elapsedMs = performance.now() - t0

console.log(`[03-sub-5ms-unit-testing] Full DTLS 1.2 + SCTP + DataChannel handshake ran in ${elapsedMs.toFixed(2)}ms (0 OS sockets, 0 timers)`)
