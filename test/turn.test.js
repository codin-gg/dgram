import test from 'node:test'
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import {
  DEFAULT_TURN_TIMERS,
  MAX_PENDING_TURN_TX,
  TURN_ALLOCATE_ERROR_RESPONSE,
  TURN_ALLOCATE_REQUEST,
  TURN_ALLOCATE_RESPONSE,
  TURN_CHANNEL_BIND_ERROR_RESPONSE,
  TURN_CHANNEL_BIND_REQUEST,
  TURN_CHANNEL_BIND_RESPONSE,
  TURN_CHANNEL_MAX,
  TURN_CHANNEL_MIN,
  TURN_CREATE_PERMISSION_REQUEST,
  TURN_CREATE_PERMISSION_RESPONSE,
  TURN_DATA_INDICATION,
  TURN_REFRESH_ERROR_RESPONSE,
  TURN_REFRESH_REQUEST,
  TURN_REFRESH_RESPONSE,
  TURN_SEND_INDICATION,
  TURN_TRANSPORT_UDP,
  TurnClient,
  bindTurnSocket,
  decodeChannelData,
  decodeTurnMessage,
  defaultCreateTurnSocket,
  deriveLongTermKey,
  encodeChannelData,
  encodeTurnMessage,
  isChannelData,
  parseTurnServer
} from '@dgram/turn'
import { createFakeClock, fromHex, toHex } from './helpers.js'

function createMockTurnServer ({ realm = 'turn.codin.gg', users = { alice: 's3cr3tPass' }, clock }) {
  let currentNonce = 'nonce-v1'
  let dropNextAuthenticatedAllocate = false
  let rejectWithCode = null
  let omitRelayedAddress = false
  const relayed = { family: 'IPv4', address: '203.0.113.50', port: 49152 }
  const sentToClient = []
  const peerTraffic = []

  function onClientPacket (pkt, clientAddr = { family: 'IPv4', address: '198.51.100.7', port: 54321 }, deliver) {
    if (isChannelData(pkt)) {
      const cd = decodeChannelData(pkt)
      peerTraffic.push({ mode: 'channel', channelNumber: cd.channelNumber, data: new Uint8Array(cd.data) })
      return
    }

    const msg = decodeTurnMessage(pkt)
    if (!msg) return

    if (msg.type === TURN_SEND_INDICATION) {
      peerTraffic.push({
        mode: 'indication',
        peer: msg.attributes.xorPeerAddress,
        data: new Uint8Array(msg.attributes.data)
      })
      return
    }

    const errType = (msg.type | 0x0110)

    if (rejectWithCode !== null) {
      const code = rejectWithCode
      rejectWithCode = null
      const errPkt = encodeTurnMessage({
        type: errType,
        transactionId: msg.transactionId,
        attributes: { errorCode: { code, reason: 'Rejected' } }
      })
      sentToClient.push(errPkt)
      deliver(errPkt)
      return
    }

    const user = msg.attributes.username
    const nonce = msg.attributes.nonce
    if (!user || !msg.hasMessageIntegrity) {
      const challenge = encodeTurnMessage({
        type: errType,
        transactionId: msg.transactionId,
        attributes: {
          errorCode: { code: 401, reason: 'Unauthorized' },
          realm,
          nonce: currentNonce
        }
      })
      sentToClient.push(challenge)
      deliver(challenge)
      return
    }

    if (nonce !== currentNonce) {
      const stale = encodeTurnMessage({
        type: errType,
        transactionId: msg.transactionId,
        attributes: {
          errorCode: { code: 438, reason: 'Stale Nonce' },
          realm,
          nonce: currentNonce
        }
      })
      sentToClient.push(stale)
      deliver(stale)
      return
    }

    const password = users[user]
    const ha1 = deriveLongTermKey(user, realm, password || '')
    const verified = decodeTurnMessage(pkt, { integrityKey: ha1 })
    if (!password || !verified?.integrityValid) {
      const unauth = encodeTurnMessage({
        type: errType,
        transactionId: msg.transactionId,
        attributes: { errorCode: { code: 401, reason: 'Bad Credentials' }, realm, nonce: currentNonce }
      })
      deliver(unauth)
      return
    }

    if (msg.type === TURN_ALLOCATE_REQUEST) {
      if (dropNextAuthenticatedAllocate) {
        dropNextAuthenticatedAllocate = false
        return
      }
      const attrs = omitRelayedAddress
        ? { lifetime: msg.attributes.lifetime ?? 600 }
        : {
            xorRelayedAddress: relayed,
            xorMappedAddress: clientAddr,
            lifetime: msg.attributes.lifetime ?? 600
          }
      const res = encodeTurnMessage({
        type: TURN_ALLOCATE_RESPONSE,
        transactionId: msg.transactionId,
        attributes: attrs,
        integrityKey: ha1
      })
      sentToClient.push(res)
      deliver(res)
      return
    }

    if (msg.type === TURN_REFRESH_REQUEST) {
      const res = encodeTurnMessage({
        type: TURN_REFRESH_RESPONSE,
        transactionId: msg.transactionId,
        attributes: { lifetime: msg.attributes.lifetime ?? 600 },
        integrityKey: ha1
      })
      deliver(res)
      return
    }

    if (msg.type === TURN_CREATE_PERMISSION_REQUEST) {
      const res = encodeTurnMessage({
        type: TURN_CREATE_PERMISSION_RESPONSE,
        transactionId: msg.transactionId,
        attributes: {},
        integrityKey: ha1
      })
      deliver(res)
      return
    }

    if (msg.type === TURN_CHANNEL_BIND_REQUEST) {
      const res = encodeTurnMessage({
        type: TURN_CHANNEL_BIND_RESPONSE,
        transactionId: msg.transactionId,
        attributes: {},
        integrityKey: ha1
      })
      deliver(res)
    }
  }

  return {
    relayed,
    peerTraffic,
    sentToClient,
    clock,
    rotateNonce (next) { currentNonce = next },
    dropNextAllocate () { dropNextAuthenticatedAllocate = true },
    rejectNext (code) { rejectWithCode = code },
    setOmitRelayed (flag) { omitRelayedAddress = flag },
    onClientPacket
  }
}

test('@dgram/turn RFC 5769 Section 2.4 long-term credential HA1 MD5 & TURN message codec', () => {
  // Official RFC 5769 Section 2.4 Long-Term Credential parameters
  const user = '\u30de\u30c8\u30ea\u30c3\u30af\u30b9'
  const realm = 'example.org'
  const pass = 'TheMatrIX'
  const ha1 = deriveLongTermKey(user, realm, pass)
  assert.equal(toHex(ha1), 'e8ca7ad59d5eb0518e312911d2dab2a9')

  const rfc5769LtHex = (
    '00010060' +
    '2112a442' +
    '78ad3433c6ad72c029da412e' +
    '00060012' + 'e3839ee38388e383aae38383e382afe382b90000' +
    '0015001c' + '662f2f3439396b39353464364f4c33346f4c39465354767936347341' +
    '0014000b' + '6578616d706c652e6f726700' +
    '00080014' + 'f67024656dd64a3e02b8e0712e85c9a28ca89666'
  )
  const decodedVec = decodeTurnMessage(fromHex(rfc5769LtHex), { integrityKey: ha1 })
  assert.ok(decodedVec)
  assert.equal(decodedVec.attributes.username, user)
  assert.equal(decodedVec.attributes.realm, 'example.org')
  assert.equal(decodedVec.attributes.nonce, 'f//499k954d6OL34oL9FSTvy64sA')
  assert.equal(decodedVec.integrityValid, true)

  assert.throws(() => deriveLongTermKey(123, 'r', 'p'), /TypeError/)
  assert.throws(() => encodeTurnMessage({ type: TURN_ALLOCATE_REQUEST, transactionId: new Uint8Array(4) }), /TypeError/)
  assert.throws(() => encodeTurnMessage({ type: TURN_CHANNEL_BIND_REQUEST, attributes: { channelNumber: 0x3fff } }), /RangeError/)

  const full = encodeTurnMessage({
    type: TURN_CREATE_PERMISSION_REQUEST,
    attributes: {
      username: 'alice',
      realm: 'turn.codin.gg',
      nonce: 'n1',
      requestedTransport: TURN_TRANSPORT_UDP,
      lifetime: 600,
      channelNumber: 0x4001,
      xorPeerAddresses: [
        { address: '192.0.2.10', port: 5000, family: 'IPv4' },
        { address: '2001:db8::9', port: 6000, family: 'IPv6' }
      ],
      xorRelayedAddress: { address: '203.0.113.1', port: 49152 },
      xorMappedAddress: { address: '198.51.100.2', port: 51111 },
      data: new Uint8Array([1, 2, 3]),
      errorCode: { code: 438, reason: 'Stale Nonce' },
      software: '@dgram/turn'
    },
    integrityKey: deriveLongTermKey('alice', 'turn.codin.gg', 'pw'),
    fingerprint: true
  })

  const dec = decodeTurnMessage(full, { integrityKey: deriveLongTermKey('alice', 'turn.codin.gg', 'pw') })
  assert.ok(dec)
  assert.equal(dec.integrityValid, true)
  assert.equal(dec.fingerprintValid, true)
  assert.equal(dec.attributes.requestedTransport, TURN_TRANSPORT_UDP)
  assert.equal(dec.attributes.lifetime, 600)
  assert.equal(dec.attributes.channelNumber, 0x4001)
  assert.equal(dec.attributes.xorPeerAddresses.length, 2)
  assert.equal(dec.attributes.xorPeerAddress.address, '192.0.2.10')
  assert.equal(dec.attributes.xorRelayedAddress.port, 49152)
  assert.equal(dec.attributes.xorMappedAddress.port, 51111)
  assert.deepEqual(dec.attributes.data, new Uint8Array([1, 2, 3]))
  assert.deepEqual(dec.attributes.errorCode, { code: 438, reason: 'Stale Nonce' })
  assert.equal(dec.attributes.software, '@dgram/turn')

  const noFp = encodeTurnMessage({ type: TURN_REFRESH_ERROR_RESPONSE, attributes: { errorCode: { code: 401 } }, fingerprint: false })
  assert.equal(decodeTurnMessage(noFp).hasFingerprint, false)
  assert.equal(decodeTurnMessage(null), null)
  assert.equal(decodeTurnMessage(new Uint8Array(8)), null)
})

test('@dgram/turn 4-byte ChannelData framing (0x4000..0x7fff) unpadded, padded, and boundary rejections', () => {
  assert.equal(TURN_CHANNEL_MIN, 0x4000)
  assert.equal(TURN_CHANNEL_MAX, 0x7fff)

  const payload = new Uint8Array([0xde, 0xad, 0xbe, 0xef, 0x42])
  const unpadded = encodeChannelData(0x4000, payload)
  assert.equal(unpadded.byteLength, 9)
  assert.equal(isChannelData(unpadded), true)
  const dec1 = decodeChannelData(unpadded)
  assert.equal(dec1.channelNumber, 0x4000)
  assert.equal(dec1.length, 5)
  assert.deepEqual(dec1.data, payload)

  const padded = encodeChannelData(0x7fff, payload.buffer, { pad: true })
  assert.equal(padded.byteLength, 12)
  assert.equal(isChannelData(padded), true)
  const dec2 = decodeChannelData(padded.buffer)
  assert.equal(dec2.channelNumber, 0x7fff)
  assert.equal(dec2.length, 5)
  assert.deepEqual(dec2.data, payload)

  assert.equal(decodeChannelData(encodeChannelData(0x4abc, new Uint8Array(0))).length, 0)
  assert.equal(isChannelData(null), false)
  assert.equal(isChannelData(new Uint8Array(3)), false)
  assert.equal(isChannelData(new Uint8Array([0x3f, 0xff, 0x00, 0x00])), false)
  assert.equal(isChannelData(new Uint8Array([0x80, 0x00, 0x00, 0x00])), false)
  assert.equal(isChannelData(new Uint8Array([0x40, 0x00, 0x00, 0x05, 1, 2])), false)
  assert.equal(isChannelData(new Uint8Array([0x40, 0x00, 0x00, 0x01, 1, 0, 0, 0, 99])), false)
  assert.equal(decodeChannelData(null), null)
  assert.equal(decodeChannelData(new Uint8Array([0x00, 0x01, 0x00, 0x00])), null)

  assert.throws(() => encodeChannelData(0x3fff, payload), /RangeError/)
  assert.throws(() => encodeChannelData(0x8000, payload), /RangeError/)
  assert.throws(() => encodeChannelData(0x4000, new Uint8Array(65536)), /RangeError/)
})

test('@dgram/turn parseTurnServer URL parser and default port adapters', () => {
  assert.deepEqual(parseTurnServer('turn:turn.example.org'), { address: 'turn.example.org', port: 3478 })
  assert.deepEqual(parseTurnServer('TURN:198.51.100.9:5349?transport=udp'), { address: '198.51.100.9', port: 5349 })
  assert.deepEqual(parseTurnServer('turn:[2001:db8::1]:4444'), { address: '2001:db8::1', port: 4444 })
  assert.deepEqual(parseTurnServer('turn:[2001:db8::2]'), { address: '2001:db8::2', port: 3478 })
  assert.deepEqual(parseTurnServer({ address: '10.0.0.1', port: 3479 }), { address: '10.0.0.1', port: 3479 })
  assert.deepEqual(parseTurnServer({ address: '10.0.0.1' }), { address: '10.0.0.1', port: 3478 })

  assert.throws(() => parseTurnServer({ address: '10.0.0.1', port: 0 }), /RangeError/)
  assert.throws(() => parseTurnServer('stun:example.org:3478'), /TypeError/)
  assert.throws(() => parseTurnServer('turn:example.org:3478?transport=tcp'), /TypeError/)
  assert.throws(() => parseTurnServer('turn:[2001:db8::1:3478'), /TypeError/)
  assert.throws(() => parseTurnServer('turn:example.org:99999'), /TypeError/)

  assert.equal(typeof DEFAULT_TURN_TIMERS.now(), 'number')
  const h = DEFAULT_TURN_TIMERS.setTimeout(() => {}, 10_000)
  DEFAULT_TURN_TIMERS.clearTimeout(h)
  const sock = defaultCreateTurnSocket()
  sock.close()
})

test('@dgram/turn TurnClient Allocate (401 + loss RTO), 438 Stale Nonce Refresh, CreatePermission, ChannelBind & ChannelData', async () => {
  const clock = createFakeClock(10_000)
  const server = createMockTurnServer({ clock })

  assert.throws(() => new TurnClient({ server: 'turn:127.0.0.1:3478' }), /TypeError/)

  const outbox = []
  using client = new TurnClient({
    server: 'turn:203.0.113.10:3478?transport=udp',
    username: 'alice',
    credential: 's3cr3tPass',
    lifetime: 600,
    rtoMs: 200,
    maxRetransmits: 4,
    timers: clock,
    sendPacket: (bytes) => {
      outbox.push(bytes)
      queueMicrotask(() => {
        server.onClientPacket(bytes, undefined, (reply) => client.handlePacket(reply))
      })
    }
  })

  // Drop first authenticated Allocate to verify fake-clock RTO retransmission!
  server.dropNextAllocate()
  const allocPromise = client.allocate()
  await Promise.resolve()
  await Promise.resolve()
  // Advance fake clock 200ms to trigger retransmit of authenticated Allocate
  clock.advance(200)
  const alloc = await allocPromise

  assert.equal(client.state, 'allocated')
  assert.deepEqual(alloc.relayedAddress, { family: 'IPv4', address: '203.0.113.50', port: 49152 })
  assert.deepEqual(alloc.mappedAddress, { family: 'IPv4', address: '198.51.100.7', port: 54321 })
  assert.equal(alloc.lifetime, 600)

  // Rotate server nonce and trigger automatic scheduled Refresh at 80% of 600s (480_000ms) -> tests 438 Stale Nonce retry!
  server.rotateNonce('nonce-v2')
  clock.advance(480_000)
  await new Promise((resolve) => queueMicrotask(resolve))
  await new Promise((resolve) => queueMicrotask(resolve))
  assert.equal(client.nonce, 'nonce-v2')

  // CreatePermission deduplicates peer IPs and enables Send / Data indications
  const peerA = { address: '192.0.2.88', port: 60000, family: 'IPv4' }
  const peerA2 = { address: '192.0.2.88', port: 60001, family: 'IPv4' }
  await client.createPermission([peerA, peerA2])
  client.sendToPeer(peerA, new Uint8Array([1, 2, 3, 4]))
  await new Promise((resolve) => queueMicrotask(resolve))
  assert.equal(server.peerTraffic.length, 1)
  assert.equal(server.peerTraffic[0].mode, 'indication')
  assert.deepEqual(server.peerTraffic[0].data, new Uint8Array([1, 2, 3, 4]))

  const received = []
  client.on('data', (data, peer, ch) => received.push({ data: new Uint8Array(data), peer, ch }))

  // Incoming Data Indication from permitted vs unpermitted peer
  const dataIndOk = encodeTurnMessage({
    type: TURN_DATA_INDICATION,
    attributes: { xorPeerAddress: peerA, data: new Uint8Array([9, 8, 7]) }
  })
  const dataIndBlocked = encodeTurnMessage({
    type: TURN_DATA_INDICATION,
    attributes: { xorPeerAddress: { address: '198.51.100.250', port: 9999 }, data: new Uint8Array([0]) }
  })
  assert.equal(client.handlePacket(dataIndBlocked), null)
  assert.equal(client.handlePacket(dataIndOk).type, 'data')
  assert.equal(received.length, 1)
  assert.equal(received[0].ch, null)
  assert.deepEqual(received[0].data, new Uint8Array([9, 8, 7]))

  // ChannelBind allocates 0x4000, reuses 0x4000 for same peer, and upgrades sendToPeer to 4-byte ChannelData!
  const ch1 = await client.bindChannel(peerA)
  const ch1Again = await client.bindChannel(peerA)
  assert.equal(ch1, 0x4000)
  assert.equal(ch1Again, 0x4000)

  client.sendToPeer(peerA, new Uint8Array([0xaa, 0xbb, 0xcc]))
  await new Promise((resolve) => queueMicrotask(resolve))
  assert.equal(server.peerTraffic[1].mode, 'channel')
  assert.equal(server.peerTraffic[1].channelNumber, 0x4000)
  assert.deepEqual(server.peerTraffic[1].data, new Uint8Array([0xaa, 0xbb, 0xcc]))

  // Incoming ChannelData on bound vs unbound channel
  assert.equal(client.handlePacket(encodeChannelData(0x4001, new Uint8Array([1]))), null)
  const cdRes = client.handlePacket(encodeChannelData(0x4000, new Uint8Array([0x11, 0x22])))
  assert.equal(cdRes.channelNumber, 0x4000)
  assert.equal(received.length, 2)
  assert.equal(received[1].ch, 0x4000)
  assert.deepEqual(received[1].data, new Uint8Array([0x11, 0x22]))

  // Automatic channel refresh timer at 480_000ms refreshes binding cleanly; also verify error emission on failed background refresh
  const bgErrors = []
  client.on('error', (err) => bgErrors.push(err.message))
  clock.advance(480_000)
  await new Promise((resolve) => queueMicrotask(resolve))
  await new Promise((resolve) => queueMicrotask(resolve))

  server.rejectNext(500)
  clock.advance(480_000)
  await new Promise((resolve) => queueMicrotask(resolve))
  await new Promise((resolve) => queueMicrotask(resolve))
  assert.equal(bgErrors.length, 1)

  // Deallocate via refresh(0) and close with 0 leaked fake timers
  const zeroLife = await client.refresh(0)
  assert.equal(zeroLife, 0)
  assert.equal(client.state, 'new')
  client.close()
  assert.equal(client.state, 'closed')
  assert.equal(clock.pendingCount(), 0)
})

test('@dgram/turn TurnClient virtual socket DI, error responses, timeouts, forged MI, and pending queue cap', async () => {
  const clock = createFakeClock(1000)
  const server = createMockTurnServer({ clock })

  // 1. Virtual socket bind failure
  using failBind = new TurnClient({
    server: { address: '203.0.113.10', port: 3478 },
    username: 'alice',
    password: 's3cr3tPass',
    timers: clock,
    createSocket: () => {
      const s = new EventEmitter()
      s.close = () => {}
      s.bind = () => queueMicrotask(() => s.emit('error', new Error('EPERM bind denied')))
      return s
    }
  })
  await assert.rejects(() => failBind.allocate(), /EPERM bind denied/)
  failBind.close()

  // 2. Virtual socket full path + forged MI drop + tampered fingerprint + 403 error + missing relayed addr
  let virtualSock = null
  const sockClient = new TurnClient({
    server: 'turn:203.0.113.10:3478',
    username: 'alice',
    password: 's3cr3tPass',
    timers: clock,
    createSocket: () => {
      const s = new EventEmitter()
      s.close = () => {}
      s.bind = (_p, _a, cb) => queueMicrotask(cb)
      s.send = (bytes) => {
        queueMicrotask(() => {
          server.onClientPacket(bytes, undefined, (reply) => s.emit('message', reply))
        })
      }
      virtualSock = s
      return s
    }
  })

  server.rejectNext(403)
  await assert.rejects(() => sockClient.allocate(), /TURN error 403/)
  assert.equal(sockClient.state, 'failed')

  server.setOmitRelayed(true)
  await assert.rejects(() => sockClient.allocate(), /missing XOR-RELAYED-ADDRESS/)
  server.setOmitRelayed(false)

  await sockClient.allocate()
  assert.ok(virtualSock)
  // Post-bind UDP socket error should be swallowed safely without uncaught exception
  virtualSock.emit('error', new Error('ENETUNREACH transient'))

  // Closing while bind is still pending closes late socket cleanly
  let lateBindCb = null
  let lateClosed = false
  const raceClient = new TurnClient({
    server: 'turn:203.0.113.10:3478',
    username: 'alice',
    password: 'pw',
    timers: clock,
    createSocket: () => {
      const s = new EventEmitter()
      s.close = () => { lateClosed = true }
      s.bind = (_p, _a, cb) => { lateBindCb = cb }
      return s
    }
  })
  const raceAlloc = raceClient.allocate()
  raceClient.close()
  lateBindCb()
  await assert.rejects(() => raceAlloc)
  assert.equal(lateClosed, true)

  // Tampered fingerprint packet & forged MI response ignored
  const badFp = new Uint8Array(encodeTurnMessage({ type: TURN_ALLOCATE_ERROR_RESPONSE, attributes: { errorCode: { code: 500 } } }))
  badFp[badFp.length - 1] ^= 0xff
  assert.equal(sockClient.handlePacket(badFp), null)

  // Exhausted channel range check via constructor DI
  const exhaustedClient = new TurnClient({
    server: 'turn:203.0.113.99:3478',
    username: 'alice',
    password: 'pw',
    initialChannelNumber: TURN_CHANNEL_MAX + 1,
    timers: clock,
    sendPacket: () => {}
  })
  await assert.rejects(() => exhaustedClient.bindChannel({ address: '192.0.2.1', port: 9000 }), /Exhausted TURN channel space/)
  exhaustedClient[Symbol.dispose]()
  sockClient.close()
  await assert.rejects(() => sockClient.allocate(), /TurnClient is closed/)
  await assert.rejects(() => sockClient.refresh(), /TurnClient is closed/)

  // 3. RTO timeout exhaustion & MAX_PENDING_TURN_TX FIFO eviction on silent blackhole network
  const blackhole = new TurnClient({
    server: 'turn:203.0.113.99:3478',
    username: 'alice',
    password: 'pw',
    rtoMs: 100,
    maxRetransmits: 2,
    timers: clock,
    sendPacket: () => {}
  })
  const timeoutAlloc = blackhole.allocate()
  await Promise.resolve()
  clock.advance(100 + 200 + 400)
  await assert.rejects(() => timeoutAlloc, /timed out/)
  assert.equal(blackhole.state, 'failed')

  const pendingPromises = []
  for (let i = 0; i < MAX_PENDING_TURN_TX + 2; i++) {
    pendingPromises.push(blackhole.refresh(600).catch((e) => e.message))
  }
  assert.equal(blackhole.pendingTxCount, MAX_PENDING_TURN_TX)
  blackhole[Symbol.dispose]()
  const results = await Promise.all(pendingPromises)
  assert.ok(results.some((m) => m.includes('evicted')))
  assert.ok(results.some((m) => m.includes('closed')))
  assert.equal(clock.pendingCount(), 0)

  // 4. Channel refresh failure error emission, re-bind timer replacement, IPv6/single permission, lifetime=0 & guard branches
  const defClient = new TurnClient({ server: 'turn:127.0.0.1:3478', username: 'u', password: 'p' })
  assert.equal(defClient.handlePacket(null), null)
  defClient.sendToPeer({ address: '192.0.2.1', port: 9000 }, new Uint8Array([1]).buffer) // socket === null no-op + ArrayBuffer DATA
  defClient.socket = { send () { throw new Error('send err') }, close () { throw new Error('close err') } }
  defClient.sendToPeer({ address: '192.0.2.1', port: 9000 }, new Uint8Array([1])) // throwing socket.send swallowed
  defClient.close()
  defClient.sendToPeer({ address: '192.0.2.1', port: 9000 }, new Uint8Array([1])) // closed #sendRaw early return
  assert.equal(defClient.handlePacket(new Uint8Array([0x40, 0x00, 0x00, 0x00])), null)

  await assert.rejects(() => bindTurnSocket(() => {
    const s = new EventEmitter()
    s.close = () => { throw new Error('close boom') }
    s.bind = () => queueMicrotask(() => s.emit('error', new Error('bind boom')))
    return s
  }, () => {}), /bind boom/)

  let lastSentTx = null
  const edgeSent = []
  const edgeClient = new TurnClient({
    server: 'turn:203.0.113.10:3478',
    username: 'alice',
    password: 's3cr3tPass',
    timers: clock,
    sendPacket: (pkt) => {
      edgeSent.push(pkt)
      const dec = decodeTurnMessage(pkt)
      if (dec) lastSentTx = dec.transactionId
    }
  })
  // Truncated / unbound ChannelData & stray responses
  assert.equal(edgeClient.handlePacket(new Uint8Array([0x40, 0x00])), null)
  assert.equal(edgeClient.handlePacket(encodeChannelData(0x4005, new Uint8Array([1]))), null)
  assert.equal(edgeClient.handlePacket(encodeTurnMessage({ type: TURN_ALLOCATE_RESPONSE })), null)

  // Drive manual Allocate with lifetime=0 & no mappedAddress (exercises lifetime<=0 scheduleRefresh guard & mappedAddress fallback)
  const allocZeroP = edgeClient.allocate()
  await Promise.resolve()
  edgeClient.handlePacket(encodeTurnMessage({
    type: TURN_ALLOCATE_RESPONSE,
    transactionId: lastSentTx,
    attributes: { xorRelayedAddress: { address: '203.0.113.50', port: 50000 }, lifetime: 0 }
  }))
  const allocZeroRes = await allocZeroP
  assert.equal(allocZeroRes.mappedAddress, null)
  assert.equal(allocZeroRes.lifetime, 0)

  // Refresh without lifetime attribute in response falls back to requested lifetime
  const refNoLifeP = edgeClient.refresh(120)
  edgeClient.handlePacket(encodeTurnMessage({ type: TURN_REFRESH_RESPONSE, transactionId: lastSentTx }))
  assert.equal(await refNoLifeP, 120)

  // Single peer object (non-array, omitted port) & duplicate peer IP deduplication
  const permP = edgeClient.createPermission({ address: '198.51.100.88' })
  edgeClient.handlePacket(encodeTurnMessage({ type: TURN_CREATE_PERMISSION_RESPONSE, transactionId: lastSentTx }))
  await permP
  const permDupP = edgeClient.createPermission([{ address: '198.51.100.88', port: 9 }, { address: '198.51.100.88', port: 10 }])
  edgeClient.handlePacket(encodeTurnMessage({ type: TURN_CREATE_PERMISSION_RESPONSE, transactionId: lastSentTx }))
  await permDupP

  // Bind IPv6 peer channel twice (replaces existing channel refresh timer), then fail scheduled channel refresh at 480s
  const v6Peer = { address: '2001:db8::77', port: 6000 }
  const bind1 = edgeClient.bindChannel(v6Peer, 0x4001)
  edgeClient.handlePacket(encodeTurnMessage({ type: TURN_CHANNEL_BIND_RESPONSE, transactionId: lastSentTx }))
  await bind1
  const bind2 = edgeClient.bindChannel(v6Peer, 0x4001)
  // Non-response/non-error packet with matching txId is ignored before real response
  assert.equal(edgeClient.handlePacket(encodeTurnMessage({ type: TURN_CHANNEL_BIND_REQUEST, transactionId: lastSentTx })), null)
  edgeClient.handlePacket(encodeTurnMessage({ type: TURN_CHANNEL_BIND_RESPONSE, transactionId: lastSentTx }))
  await bind2

  const chRefreshErrs = []
  edgeClient.on('error', (e) => chRefreshErrs.push(e))
  clock.advance(480_000)
  // Reject scheduled channel refresh without errorCode attribute (exercises code ?? 0 and reason || 'Error')
  edgeClient.handlePacket(encodeTurnMessage({ type: TURN_CHANNEL_BIND_ERROR_RESPONSE, transactionId: lastSentTx }))
  await new Promise((resolve) => queueMicrotask(resolve))
  assert.ok(chRefreshErrs.some((e) => /TURN error 0: Error/.test(e.message)))

  // Authenticated request rejects forged MESSAGE-INTEGRITY response
  edgeClient.realm = 'turn.codin.gg'
  edgeClient.nonce = 'n1'
  edgeClient.ha1 = deriveLongTermKey('alice', 'turn.codin.gg', 's3cr3tPass')
  const forgedRefP = edgeClient.refresh(60)
  assert.equal(edgeClient.handlePacket(encodeTurnMessage({
    type: TURN_REFRESH_RESPONSE,
    transactionId: lastSentTx,
    integrityKey: deriveLongTermKey('alice', 'turn.codin.gg', 'wrongPass')
  })), null)
  edgeClient.socket = { send () { throw new Error('send err') }, close () { throw new Error('close err') } }
  edgeClient.close()
  await assert.rejects(() => forgedRefP, /TurnClient closed/)
})
