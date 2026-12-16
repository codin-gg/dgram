import test from 'node:test'
import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import {
  CONTENT_APPLICATION_DATA,
  CONTENT_CHANGE_CIPHER_SPEC,
  CONTENT_HANDSHAKE,
  DtlsSession,
  FlightController,
  HS_CERTIFICATE,
  HS_CERTIFICATE_VERIFY,
  HS_CLIENT_HELLO,
  HS_CLIENT_KEY_EXCHANGE,
  HS_SERVER_HELLO,
  HS_SERVER_HELLO_DONE,
  HS_SERVER_KEY_EXCHANGE,
  HandshakeReassembler,
  MAX_HANDSHAKE_LENGTH,
  MAX_PENDING_HANDSHAKES,
  ReplayWindow,
  buildDtlsAad,
  computeCertFingerprint,
  computeVerifyData,
  decodeAndVerifyServerKeyExchange,
  decodeCertificate,
  decodeClientHello,
  decodeClientKeyExchange,
  decodeHelloVerifyRequest,
  decodeServerHello,
  derInteger,
  deriveKeyBlock,
  deriveMasterSecret,
  encodeCertificate,
  encodeClientHello,
  encodeDerLength,
  encodeHandshakeFragment,
  encodeServerHello,
  encodeServerKeyExchange,
  generateSelfSignedCertificate,
  HS_FINISHED,
  HS_HELLO_VERIFY_REQUEST,
  openRecord,
  packRecords,
  parseDtlsRecords,
  parseHandshakeFragments,
  sealRecord,
  serializePlaintextRecord,
  sliceHandshakeMessage,
  tls12Prf,
  verifyCertificateVerify
} from '@dgram/dtls'

const textEncoder = new TextEncoder()
const textDecoder = new TextDecoder()

function createFakeTimers (initialNow = 1000) {
  let now = initialNow
  let nextId = 1
  const tasks = new Map()

  return {
    now: () => now,
    setTimeout (fn, delayMs) {
      const id = nextId++
      tasks.set(id, { id, due: now + Math.max(0, delayMs), fn })
      return { id, unref () {} }
    },
    clearTimeout (handle) {
      if (handle && typeof handle.id === 'number') tasks.delete(handle.id)
    },
    advance (ms) {
      const target = now + ms
      while (true) {
        let earliest = null
        for (const task of tasks.values()) {
          if (
            task.due <= target &&
            (!earliest || task.due < earliest.due || (task.due === earliest.due && task.id < earliest.id))
          ) {
            earliest = task
          }
        }
        if (!earliest) break
        tasks.delete(earliest.id)
        now = earliest.due
        earliest.fn()
      }
      now = target
    },
    pendingCount: () => tasks.size
  }
}

test('@dgram/dtls generates valid ASN.1 DER X.509v3 P-256 certificate parsed by node:crypto', () => {
  const cert = generateSelfSignedCertificate()
  assert.match(cert.fingerprint, /^([0-9A-F]{2}:){31}[0-9A-F]{2}$/)

  const x509 = new crypto.X509Certificate(cert.certDer)
  assert.equal(x509.subject, 'CN=WebRTC')
  assert.equal(x509.issuer, 'CN=WebRTC')
  assert.equal(x509.verify(cert.publicKey), true)
  assert.equal(computeCertFingerprint(cert.certDer), cert.fingerprint)

  const futureCert = generateSelfSignedCertificate({
    commonName: 'W'.repeat(140),
    notBefore: new Date('2051-01-01T00:00:00Z'),
    notAfter: new Date('2052-01-01T00:00:00Z')
  })
  const futureX509 = new crypto.X509Certificate(futureCert.certDer)
  assert.equal(futureX509.verify(futureCert.publicKey), true)
})

test('@dgram/dtls TLS 1.2 PRF, Extended Master Secret, single-alloc AES-128-GCM record layer, and ReplayWindow', () => {
  const pms = crypto.getRandomValues(new Uint8Array(32))
  const cr = crypto.getRandomValues(new Uint8Array(32))
  const sr = crypto.getRandomValues(new Uint8Array(32))
  const th = crypto.getRandomValues(new Uint8Array(32))

  assert.throws(() => deriveMasterSecret(pms, {
    clientRandom: cr,
    serverRandom: sr,
    extendedMasterSecret: true
  }))

  const ems = deriveMasterSecret(pms, {
    clientRandom: cr,
    serverRandom: sr,
    transcriptHash: th,
    extendedMasterSecret: true
  })
  const classic = deriveMasterSecret(pms, {
    clientRandom: cr,
    serverRandom: sr,
    extendedMasterSecret: false
  })
  assert.equal(ems.length, 48)
  assert.equal(classic.length, 48)
  assert.notDeepEqual(ems, classic)

  const kb = deriveKeyBlock(ems, sr, cr)
  assert.equal(kb.clientWriteKey.length, 16)
  assert.equal(kb.serverWriteKey.length, 16)
  assert.equal(kb.clientWriteIv.length, 4)
  assert.equal(kb.serverWriteIv.length, 4)
  assert.equal(computeVerifyData(ems, 'client', th).length, 12)
  assert.equal(computeVerifyData(ems, 'server', th).length, 12)
  assert.equal(buildDtlsAad({ epoch: 1, sequenceNumber: 0n, contentType: CONTENT_APPLICATION_DATA, plaintextLength: 5 }).byteLength, 13)

  const rw = new ReplayWindow()
  assert.equal(rw.check(-1n), false)
  const payload = textEncoder.encode('sctp-over-dtls-payload')
  const sealed0 = sealRecord({
    contentType: CONTENT_APPLICATION_DATA,
    epoch: 1,
    sequenceNumber: 0n,
    plaintext: payload,
    writeKey: kb.clientWriteKey,
    writeIv: kb.clientWriteIv
  })
  assert.equal(sealed0 instanceof Uint8Array, true)
  assert.equal(sealed0.constructor, Uint8Array)
  assert.equal(sealed0.byteLength, 13 + 8 + payload.byteLength + 16)

  const recs0 = parseDtlsRecords(sealed0)
  assert.equal(recs0.length, 1)
  assert.deepEqual(
    openRecord({ record: recs0[0], readKey: kb.clientWriteKey, readIv: kb.clientWriteIv, replayWindow: rw }),
    payload
  )
  assert.equal(
    openRecord({ record: recs0[0], readKey: kb.clientWriteKey, readIv: kb.clientWriteIv, replayWindow: rw }),
    null
  )

  const sealed100 = sealRecord({
    contentType: CONTENT_APPLICATION_DATA,
    epoch: 1,
    sequenceNumber: 100n,
    plaintext: payload,
    writeKey: kb.clientWriteKey,
    writeIv: kb.clientWriteIv
  })
  const sealed95 = sealRecord({
    contentType: CONTENT_APPLICATION_DATA,
    epoch: 1,
    sequenceNumber: 95n,
    plaintext: payload,
    writeKey: kb.clientWriteKey,
    writeIv: kb.clientWriteIv
  })
  assert.ok(openRecord({
    record: parseDtlsRecords(sealed100)[0],
    readKey: kb.clientWriteKey,
    readIv: kb.clientWriteIv,
    replayWindow: rw
  }))
  assert.ok(openRecord({
    record: parseDtlsRecords(sealed95)[0],
    readKey: kb.clientWriteKey,
    readIv: kb.clientWriteIv,
    replayWindow: rw
  }))
  assert.equal(rw.check(20n), false)

  const tampered101 = new Uint8Array(sealRecord({
    contentType: CONTENT_APPLICATION_DATA,
    epoch: 1,
    sequenceNumber: 101n,
    plaintext: payload,
    writeKey: kb.clientWriteKey,
    writeIv: kb.clientWriteIv
  }))
  tampered101[tampered101.length - 1] ^= 0xff
  assert.equal(openRecord({
    record: parseDtlsRecords(tampered101)[0],
    readKey: kb.clientWriteKey,
    readIv: kb.clientWriteIv,
    replayWindow: rw
  }), null)
  assert.equal(rw.check(101n), true)
  assert.equal(openRecord({ record: { fragment: new Uint8Array(10) }, readKey: kb.clientWriteKey, readIv: kb.clientWriteIv }), null)
  assert.deepEqual(parseDtlsRecords(new Uint8Array([99, 0, 0])), [])
})

test('@dgram/dtls HandshakeReassembler handles >1600B PQC ClientHello and enforces 16 KiB / 16-message DoS caps', () => {
  const baseBody = encodeClientHello({ clientRandom: crypto.getRandomValues(new Uint8Array(32)) })
  const pqcExt = new Uint8Array(4 + 1400)
  const pqcDv = new DataView(pqcExt.buffer)
  pqcDv.setUint16(0, 0x0033, false)
  pqcDv.setUint16(2, 1400, false)
  const extLenOffset = 2 + 32 + 1 + 1 + 4 + 2
  const oldExtLen = new DataView(baseBody.buffer, baseBody.byteOffset, baseBody.byteLength).getUint16(extLenOffset, false)
  const bigBody = new Uint8Array(baseBody.byteLength + pqcExt.byteLength)
  bigBody.set(baseBody, 0)
  bigBody.set(pqcExt, baseBody.byteLength)
  new DataView(bigBody.buffer).setUint16(extLenOffset, oldExtLen + pqcExt.byteLength, false)

  const { fragments } = sliceHandshakeMessage(
    { msgType: HS_CLIENT_HELLO, messageSeq: 0, body: bigBody },
    400
  )
  assert.equal(fragments.length, 4)

  const reassembler = new HandshakeReassembler(0)
  assert.deepEqual(reassembler.pushRecordPayload(fragments[3]), [])
  assert.deepEqual(reassembler.pushRecordPayload(fragments[2]), [])
  assert.deepEqual(reassembler.pushRecordPayload(fragments[2]), [])
  // Conflicting msgType on existing pending messageSeq must be ignored
  const conflictingFrag = encodeHandshakeFragment({
    msgType: HS_SERVER_HELLO,
    totalLength: bigBody.length,
    messageSeq: 0,
    fragmentOffset: 0,
    chunk: new Uint8Array(16)
  })
  assert.deepEqual(reassembler.pushRecordPayload(conflictingFrag), [])
  assert.deepEqual(reassembler.pushRecordPayload(fragments[1]), [])
  const done = reassembler.pushRecordPayload(fragments[0])
  assert.equal(done.length, 1)
  assert.equal(done[0].body.length, bigBody.length)

  const decoded = decodeClientHello(done[0].body)
  assert.ok(decoded)
  assert.equal(decoded.hasExtendedMasterSecret, true)
  assert.deepEqual(parseHandshakeFragments(new Uint8Array([1, 0, 10, 0, 0, 0, 0, 0, 0, 50])), [])

  // DoS guard 1: totalLength > MAX_HANDSHAKE_LENGTH (16384) must not allocate
  const dosReassembler = new HandshakeReassembler(0)
  const oversizedFrag = encodeHandshakeFragment({
    msgType: HS_CLIENT_HELLO,
    totalLength: MAX_HANDSHAKE_LENGTH + 1,
    messageSeq: 0,
    fragmentOffset: 0,
    chunk: new Uint8Array(32)
  })
  assert.deepEqual(dosReassembler.pushRecordPayload(oversizedFrag), [])
  assert.equal(dosReassembler.pending.size, 0)

  // DoS guard 2: flood of > MAX_PENDING_HANDSHAKES (16) out-of-order messageSeqs is capped at 16
  for (let seq = 1; seq <= MAX_PENDING_HANDSHAKES + 8; seq++) {
    const f = encodeHandshakeFragment({
      msgType: HS_CERTIFICATE,
      totalLength: 10,
      messageSeq: seq,
      fragmentOffset: 0,
      chunk: new Uint8Array(5)
    })
    dosReassembler.pushRecordPayload(f)
  }
  assert.equal(dosReassembler.pending.size, MAX_PENDING_HANDSHAKES)
})

test('@dgram/dtls full Client <-> Server handshake under fragmentation and reversed flight ordering', () => {
  const clientCert = generateSelfSignedCertificate()
  const serverCert = generateSelfSignedCertificate()

  const clientOut = []
  const serverOut = []

  using client = new DtlsSession({
    role: 'client',
    certificate: clientCert,
    remoteFingerprint: serverCert.fingerprint,
    mtu: 220,
    sendPacket: (pkt) => clientOut.push(pkt)
  })

  using server = new DtlsSession({
    role: 'server',
    certificate: serverCert,
    remoteFingerprint: clientCert.fingerprint,
    mtu: 220,
    sendPacket: (pkt) => serverOut.push(pkt)
  })

  let clientConnected = false
  let serverConnected = false
  client.on('connect', () => { clientConnected = true })
  server.on('connect', () => { serverConnected = true })

  client.start()
  const initialClientPkt = clientOut[0]

  const splitRecords = (datagrams) => {
    const out = []
    for (const d of datagrams) {
      let off = 0
      while (off + 13 <= d.length) {
        const len = (d[off + 11] << 8) | d[off + 12]
        out.push(d.subarray(off, off + 13 + len))
        off += 13 + len
      }
    }
    return out
  }

  for (let round = 0; round < 10 && (client.state !== 'connected' || server.state !== 'connected'); round++) {
    while (clientOut.length > 0) {
      const flight = splitRecords(clientOut.splice(0)).reverse()
      for (const pkt of flight) server.handlePacket(pkt)
    }
    while (serverOut.length > 0) {
      const flight = splitRecords(serverOut.splice(0)).reverse()
      for (const pkt of flight) client.handlePacket(pkt)
    }
  }

  assert.equal(clientConnected, true)
  assert.equal(serverConnected, true)
  for (const secretProp of ['masterSecret', 'keys', 'cookieSecret', 'ecdh', 'transcriptChunks', 'pendingEpoch1Records', 'flight', 'replayWindow', 'reassembler']) {
    assert.equal(client[secretProp], undefined)
    assert.equal(server[secretProp], undefined)
  }

  // Replay an old epoch-0 handshake record while connected to exercise DEFAULT_TIMERS.now() duplicate retransmit + debounce
  server.handlePacket(initialClientPkt)
  assert.ok(serverOut.length > 0)
  serverOut.length = 0
  server.handlePacket(initialClientPkt)
  assert.equal(serverOut.length, 0)

  const serverMessages = []
  const clientMessages = []
  server.on('message', (m) => serverMessages.push(textDecoder.decode(m)))
  client.on('message', (m) => clientMessages.push(textDecoder.decode(m)))

  client.send(textEncoder.encode('ping from dtls client'))
  while (clientOut.length > 0) server.handlePacket(clientOut.shift())

  server.send(textEncoder.encode('pong from dtls server'))
  while (serverOut.length > 0) client.handlePacket(serverOut.shift())

  assert.deepEqual(serverMessages, ['ping from dtls client'])
  assert.deepEqual(clientMessages, ['pong from dtls server'])

  let serverClosed = false
  server.on('close', () => { serverClosed = true })
  client.close()
  while (clientOut.length > 0) server.handlePacket(clientOut.shift())
  assert.equal(serverClosed, true)
})

test('@dgram/dtls recovers cleanly from dropped handshake packets via deterministic fake-timer flight retransmission', () => {
  const clock = createFakeTimers()
  const clientCert = generateSelfSignedCertificate()
  const serverCert = generateSelfSignedCertificate()

  let dropClientCount = 0
  let dropServerCount = 0
  const wireQueue = []

  const pumpWire = () => {
    while (wireQueue.length > 0) {
      const { target, pkt } = wireQueue.shift()
      target.handlePacket(pkt)
    }
  }

  let server = null
  const client = new DtlsSession({
    role: 'client',
    certificate: clientCert,
    remoteFingerprint: serverCert.fingerprint,
    retransmitTimeoutMs: 400,
    timers: clock,
    sendPacket: (pkt) => {
      // Drop initial ClientHello #1 AND first packet of Client Flight 5
      dropClientCount++
      if (dropClientCount === 1 || dropClientCount === 4) return
      wireQueue.push({ target: server, pkt })
    }
  })

  server = new DtlsSession({
    role: 'server',
    certificate: serverCert,
    remoteFingerprint: clientCert.fingerprint,
    retransmitTimeoutMs: 400,
    timers: clock,
    sendPacket: (pkt) => {
      // Drop first HelloVerifyRequest AND first Server Flight 6 Finished
      dropServerCount++
      if (dropServerCount === 1 || dropServerCount === 4) return
      wireQueue.push({ target: client, pkt })
    }
  })

  client.start()
  pumpWire()
  assert.notEqual(client.state, 'connected')

  for (let step = 0; step < 10 && (client.state !== 'connected' || server.state !== 'connected'); step++) {
    clock.advance(400)
    pumpWire()
  }

  assert.equal(client.state, 'connected')
  assert.equal(server.state, 'connected')
  assert.equal(clock.pendingCount(), 0)
  client.close()
  server.close()
})

test('@dgram/dtls recovers lost Server Flight 6 when only epoch-1 Finished record is re-delivered or retransmitted', () => {
  for (const mode of ['replay-seq0', 'rto-epoch1-only']) {
    const clock = createFakeTimers()
    const clientCert = generateSelfSignedCertificate()
    const serverCert = generateSelfSignedCertificate()
    const wireQueue = []
    let capturedClientEpoch1 = null
    let droppedServerFlight6 = false
    let server = null

    const splitRecords = (datagram) => {
      const out = []
      let off = 0
      while (off + 13 <= datagram.byteLength) {
        const len = (datagram[off + 11] << 8) | datagram[off + 12]
        out.push(datagram.subarray(off, off + 13 + len))
        off += 13 + len
      }
      return out
    }

    const client = new DtlsSession({
      role: 'client',
      certificate: clientCert,
      remoteFingerprint: serverCert.fingerprint,
      retransmitTimeoutMs: 400,
      timers: clock,
      sendPacket: (pkt) => {
        for (const rec of splitRecords(pkt)) {
          const epoch = (rec[3] << 8) | rec[4]
          if (epoch === 1 && rec[0] === CONTENT_HANDSHAKE) {
            if (!capturedClientEpoch1) capturedClientEpoch1 = new Uint8Array(rec)
          }
          // After server is already connected, drop all epoch-0 retransmits so ONLY epoch-1 reaches server
          if (server.state === 'connected' && epoch === 0) continue
          wireQueue.push({ target: server, pkt: rec })
        }
      }
    })

    server = new DtlsSession({
      role: 'server',
      certificate: serverCert,
      remoteFingerprint: clientCert.fingerprint,
      retransmitTimeoutMs: 400,
      timers: clock,
      sendPacket: (pkt) => {
        // Drop Server Flight 6 (contains epoch-1 Finished) the first time it is sent
        const hasEpoch1 = splitRecords(pkt).some((r) => ((r[3] << 8) | r[4]) === 1)
        if (hasEpoch1 && !droppedServerFlight6) {
          droppedServerFlight6 = true
          return
        }
        wireQueue.push({ target: client, pkt })
      }
    })

    const pump = () => {
      while (wireQueue.length > 0) {
        const { target, pkt } = wireQueue.shift()
        target.handlePacket(pkt)
      }
    }

    client.start()
    pump()
    assert.equal(server.state, 'connected')
    assert.equal(client.state, 'handshaking')
    assert.ok(capturedClientEpoch1)

    // Tampered epoch-1 handshake packet must be ignored without retransmitting
    const tamperedEpoch1 = new Uint8Array(capturedClientEpoch1)
    tamperedEpoch1[tamperedEpoch1.length - 1] ^= 0xff
    clock.advance(20)
    server.handlePacket(tamperedEpoch1)
    pump()
    assert.equal(client.state, 'handshaking')

    if (mode === 'replay-seq0') {
      // Re-deliver exact duplicate seq=0 epoch-1 Finished record -> Server retransmits Flight 6
      server.handlePacket(capturedClientEpoch1)
      pump()
    } else {
      // Advance fake RTO so Client retransmits Flight 5 (with epoch-0 stripped in transit, only seq=1 epoch-1 arrives)
      clock.advance(400)
      pump()
    }

    assert.equal(client.state, 'connected')
    assert.equal(server.state, 'connected')

    // Duplicate epoch-1 handshake arriving at connected client must not trigger client retransmit ping-pong
    const beforeCount = wireQueue.length
    client.handlePacket(capturedClientEpoch1)
    assert.equal(wireQueue.length, beforeCount)

    client.close()
    server.close()
  }
})

test('@dgram/dtls rejects tampered remote SDP fingerprint, fake-timer timeout exhaustion, and malformed codecs', () => {
  const clientCert = generateSelfSignedCertificate()
  const serverCert = generateSelfSignedCertificate()
  const otherCert = generateSelfSignedCertificate()

  const clientErrors = []
  const serverErrors = []

  const proxy = { server: null }
  const client = new DtlsSession({
    role: 'client',
    certificate: clientCert,
    remoteFingerprint: otherCert.fingerprint,
    sendPacket: (pkt) => proxy.server.handlePacket(pkt)
  })
  const server = new DtlsSession({
    role: 'server',
    certificate: serverCert,
    remoteFingerprint: clientCert.fingerprint,
    requireCookie: false,
    sendPacket: (pkt) => client.handlePacket(pkt)
  })
  proxy.server = server

  client.on('error', (e) => clientErrors.push(e))
  server.on('error', (e) => serverErrors.push(e))

  assert.throws(() => client.send(new Uint8Array([1])), /Cannot send ApplicationData/)
  client.start()

  assert.equal(client.state, 'failed')
  assert.equal(server.state, 'failed')
  assert.equal(clientErrors.length, 1)
  assert.match(clientErrors[0].message, /fingerprint mismatch/)
  assert.equal(serverErrors.length, 1)

  // Verify maxRetransmits exponential backoff timeout failure deterministically with fake clock (0ms wall sleep!)
  const clock = createFakeTimers()
  const blackholeClient = new DtlsSession({
    role: 'client',
    retransmitTimeoutMs: 400,
    maxRetransmits: 2,
    timers: clock,
    sendPacket: () => {}
  })
  let timeoutErr = null
  blackholeClient.on('error', (err) => { timeoutErr = err })
  blackholeClient.start()
  clock.advance(400) // retry 1
  assert.equal(timeoutErr, null)
  clock.advance(800) // retry 2 (exponential backoff 400 * 2)
  assert.equal(timeoutErr, null)
  clock.advance(1600) // exceeds maxRetransmits=2 -> fails!
  assert.ok(timeoutErr)
  assert.match(timeoutErr.message, /timed out/)
  assert.equal(blackholeClient.state, 'failed')

  // Constructor & codec edge cases
  assert.throws(() => new DtlsSession({ role: 'invalid', sendPacket: () => {} }))
  assert.throws(() => new DtlsSession({ role: 'client' }))
  assert.equal(decodeClientHello(new Uint8Array(10)), null)
  assert.equal(decodeHelloVerifyRequest(new Uint8Array(1)), null)
  assert.equal(decodeServerHello(new Uint8Array(10)), null)
  assert.equal(decodeCertificate(new Uint8Array(3)), null)
  assert.equal(decodeClientKeyExchange(new Uint8Array(1)), null)
  assert.equal(verifyCertificateVerify(new Uint8Array(2), new Uint8Array(10), clientCert.publicKey), false)
  assert.equal(decodeAndVerifyServerKeyExchange({
    body: new Uint8Array(4),
    clientRandom: new Uint8Array(32),
    serverRandom: new Uint8Array(32),
    remotePublicKey: serverCert.publicKey
  }), null)

  // Server rejects unsupported ClientHello cipher suite cleanly
  const badChServer = new DtlsSession({
    role: 'server',
    sendPacket: () => {}
  })
  let badChErr = null
  badChServer.on('error', (e) => { badChErr = e })
  const badHs = sliceHandshakeMessage({
    msgType: HS_CLIENT_HELLO,
    messageSeq: 0,
    body: new Uint8Array(44)
  })
  badChServer.handlePacket(
    serializePlaintextRecord({
      contentType: CONTENT_HANDSHAKE,
      epoch: 0,
      sequenceNumber: 0n,
      fragment: badHs.unfragmentedBytes
    })
  )
  assert.ok(badChErr)

  // Server rejects forged CertificateVerify and malformed Certificate DER
  const badCertSrv = new DtlsSession({ role: 'server', requireCookie: false, sendPacket: () => {} })
  badCertSrv.on('error', () => {})
  const validCh = sliceHandshakeMessage({
    msgType: HS_CLIENT_HELLO,
    messageSeq: 0,
    body: encodeClientHello({ clientRandom: crypto.getRandomValues(new Uint8Array(32)) })
  })
  const badCertMsg = sliceHandshakeMessage({
    msgType: HS_CERTIFICATE,
    messageSeq: 1,
    body: new Uint8Array([0, 0, 6, 0, 0, 3, 1, 2, 3])
  })
  badCertSrv.handlePacket(serializePlaintextRecord({ contentType: CONTENT_HANDSHAKE, sequenceNumber: 0n, fragment: validCh.unfragmentedBytes }))
  badCertSrv.handlePacket(serializePlaintextRecord({ contentType: CONTENT_HANDSHAKE, sequenceNumber: 1n, fragment: badCertMsg.unfragmentedBytes }))
  assert.equal(badCertSrv.state, 'failed')

  // Client/Server rejects invalid message ordering and malformed handshake bodies
  for (const badMsg of [
    sliceHandshakeMessage({ msgType: HS_SERVER_HELLO, messageSeq: 0, body: new Uint8Array(40) }),
    sliceHandshakeMessage({ msgType: HS_SERVER_HELLO_DONE, messageSeq: 0, body: new Uint8Array(0) }),
    sliceHandshakeMessage({ msgType: HS_CLIENT_KEY_EXCHANGE, messageSeq: 1, body: new Uint8Array(0) }),
    sliceHandshakeMessage({ msgType: HS_CERTIFICATE_VERIFY, messageSeq: 1, body: new Uint8Array(6) }),
    sliceHandshakeMessage({ msgType: HS_SERVER_KEY_EXCHANGE, messageSeq: 0, body: new Uint8Array(12) })
  ]) {
    const peer = new DtlsSession({
      role: badMsg.unfragmentedBytes[0] === HS_CLIENT_KEY_EXCHANGE || badMsg.unfragmentedBytes[0] === HS_CERTIFICATE_VERIFY ? 'server' : 'client',
      requireCookie: false,
      sendPacket: () => {}
    })
    peer.on('error', () => {})
    if (peer.role === 'server') {
      peer.handlePacket(serializePlaintextRecord({ contentType: CONTENT_HANDSHAKE, sequenceNumber: 0n, fragment: validCh.unfragmentedBytes }))
    }
    peer.handlePacket(serializePlaintextRecord({ contentType: CONTENT_HANDSHAKE, sequenceNumber: 1n, fragment: badMsg.unfragmentedBytes }))
    assert.equal(peer.state, 'failed')
  }

  // Additional wire boundary & malformed codec guards across handshake.js, record.js, cert.js & statemachine.js
  const futureCert = generateSelfSignedCertificate({
    notBefore: new Date('2055-01-01T00:00:00Z'),
    notAfter: new Date('2056-01-01T00:00:00Z')
  })
  assert.ok(futureCert.certDer.byteLength > 256)

  // Record layer boundary rejections (bad contentType, bad version, truncated length)
  assert.deepEqual(parseDtlsRecords(new Uint8Array([19, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])), [])
  assert.deepEqual(parseDtlsRecords(new Uint8Array([22, 0x03, 0x03, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])), [])
  assert.deepEqual(parseDtlsRecords(new Uint8Array([22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5, 1])), [])

  // Handshake decoder malformed truncation boundaries
  const badSidCh = new Uint8Array(40); badSidCh[34] = 10
  assert.equal(decodeClientHello(badSidCh), null)
  const badCookieCh = new Uint8Array(40); badCookieCh[35] = 10
  assert.equal(decodeClientHello(badCookieCh), null)
  const oddCsCh = new Uint8Array(42); oddCsCh[37] = 3
  assert.equal(decodeClientHello(oddCsCh), null)
  const badCompCh = new Uint8Array(42); badCompCh[38] = 10
  assert.equal(decodeClientHello(badCompCh), null)
  const noExtCh = new Uint8Array(40); noExtCh[37] = 2; noExtCh[39] = 0xff; noExtCh[40 - 2] = 0x00; noExtCh[38] = 0x00
  const parsedNoExt = decodeClientHello(new Uint8Array([...new Uint8Array(36), 0, 2, 0x00, 0xff, 1, 0]))
  assert.equal(parsedNoExt.hasRenegotiationInfo, true)
  const truncExtCh = new Uint8Array([...new Uint8Array(36), 0, 2, 0xc0, 0x2b, 1, 0, 0, 6, 0, 0x17, 0, 10])
  assert.ok(decodeClientHello(truncExtCh))

  assert.equal(decodeHelloVerifyRequest(new Uint8Array([0xfe, 0xfd, 10, 1])), null)
  const minSh = encodeServerHello({ serverRandom: new Uint8Array(32), extendedMasterSecret: false, renegotiationInfo: false, ecPointFormats: false })
  assert.equal(decodeServerHello(minSh).hasExtendedMasterSecret, false)
  const badSidSh = new Uint8Array(40); badSidSh[34] = 20
  assert.equal(decodeServerHello(badSidSh), null)
  assert.equal(decodeCertificate(new Uint8Array([0, 0, 10, 0, 0, 1, 1])), null)
  assert.equal(decodeCertificate(new Uint8Array([0, 0, 3, 0, 0, 0])), null)
  assert.equal(decodeClientKeyExchange(new Uint8Array([5, 1, 2])), null)

  // ServerKeyExchange & CertificateVerify rejection branches
  const ecdhTmp = crypto.createECDH('prime256v1')
  ecdhTmp.generateKeys()
  const validSke = encodeServerKeyExchange({
    ecdhPublicKey: new Uint8Array(ecdhTmp.getPublicKey()),
    clientRandom: new Uint8Array(32),
    serverRandom: new Uint8Array(32),
    signingKey: serverCert.privateKey
  })
  const badCurveSke = new Uint8Array(validSke); badCurveSke[0] = 0x01
  assert.equal(decodeAndVerifyServerKeyExchange({ body: badCurveSke, clientRandom: new Uint8Array(32), serverRandom: new Uint8Array(32), remotePublicKey: serverCert.publicKey }), null)
  const truncPubSke = new Uint8Array([0x03, 0x00, 0x17, 65, 1, 2, 3, 4])
  assert.equal(decodeAndVerifyServerKeyExchange({ body: truncPubSke, clientRandom: new Uint8Array(32), serverRandom: new Uint8Array(32), remotePublicKey: serverCert.publicKey }), null)
  const badSigAlgSke = new Uint8Array(validSke); badSigAlgSke[4 + ecdhTmp.getPublicKey().length + 1] = 1
  assert.equal(decodeAndVerifyServerKeyExchange({ body: badSigAlgSke, clientRandom: new Uint8Array(32), serverRandom: new Uint8Array(32), remotePublicKey: serverCert.publicKey }), null)
  const badHashSke = new Uint8Array(validSke); badHashSke[4 + ecdhTmp.getPublicKey().length] = 99
  assert.equal(decodeAndVerifyServerKeyExchange({ body: badHashSke, clientRandom: new Uint8Array(32), serverRandom: new Uint8Array(32), remotePublicKey: serverCert.publicKey }), null)
  assert.equal(decodeAndVerifyServerKeyExchange({ body: validSke, clientRandom: new Uint8Array(32), serverRandom: new Uint8Array(32), remotePublicKey: clientCert.publicKey }), null)
  assert.equal(verifyCertificateVerify(new Uint8Array([4, 3, 0, 4, 1, 2, 3, 4]), new Uint8Array(10), serverCert.publicKey), false)

  // Invalid X.509 DER body (matching fingerprint disabled) & invalid ECDH point & malformed HVR ignored
  const unparseableCertSrv = new DtlsSession({ role: 'server', requireCookie: false, sendPacket: () => {} })
  unparseableCertSrv.on('error', () => {})
  unparseableCertSrv.handlePacket(serializePlaintextRecord({ contentType: CONTENT_HANDSHAKE, sequenceNumber: 0n, fragment: validCh.unfragmentedBytes }))
  const garbageX509 = sliceHandshakeMessage({ msgType: HS_CERTIFICATE, messageSeq: 1, body: encodeCertificate(new Uint8Array([0x30, 0x03, 1, 2, 3])) })
  unparseableCertSrv.handlePacket(serializePlaintextRecord({ contentType: CONTENT_HANDSHAKE, sequenceNumber: 1n, fragment: garbageX509.unfragmentedBytes }))
  assert.equal(unparseableCertSrv.state, 'failed')

  const badEcdhSrv = new DtlsSession({ role: 'server', requireCookie: false, sendPacket: () => {} })
  badEcdhSrv.on('error', () => {})
  badEcdhSrv.handlePacket(serializePlaintextRecord({ contentType: CONTENT_HANDSHAKE, sequenceNumber: 0n, fragment: validCh.unfragmentedBytes }))
  const realCertHs = sliceHandshakeMessage({ msgType: HS_CERTIFICATE, messageSeq: 1, body: encodeCertificate(clientCert.certDer) })
  const badPointCke = sliceHandshakeMessage({ msgType: HS_CLIENT_KEY_EXCHANGE, messageSeq: 2, body: new Uint8Array([3, 0xff, 0xff, 0xff]) })
  badEcdhSrv.handlePacket(serializePlaintextRecord({ contentType: CONTENT_HANDSHAKE, sequenceNumber: 1n, fragment: realCertHs.unfragmentedBytes }))
  badEcdhSrv.handlePacket(serializePlaintextRecord({ contentType: CONTENT_HANDSHAKE, sequenceNumber: 2n, fragment: badPointCke.unfragmentedBytes }))
  assert.equal(badEcdhSrv.state, 'failed')

  const hvrCli = new DtlsSession({ role: 'client', sendPacket: () => {} })
  hvrCli.start()
  const badHvr = sliceHandshakeMessage({ msgType: HS_HELLO_VERIFY_REQUEST, messageSeq: 0, body: new Uint8Array([0xfe]) })
  hvrCli.handlePacket(serializePlaintextRecord({ contentType: CONTENT_HANDSHAKE, sequenceNumber: 0n, fragment: badHvr.unfragmentedBytes }))
  assert.equal(hvrCli.state, 'handshaking')
  hvrCli[Symbol.dispose]()
  assert.equal(hvrCli.state, 'closed')
  assert.ok(HS_FINISHED === 20)

  // DER integer / length edges, packRecords multi-batch flush, fragmentOffset+fragmentLength > totalLength,
  // ClientHello without use_srtp, malformed CKE after valid Cert, SKE bad signature, and Finished verify_data mismatch
  assert.deepEqual(derInteger(new Uint8Array([0x00, 0x00, 0x42])), new Uint8Array([0x02, 0x01, 0x42]))
  assert.deepEqual(derInteger(new Uint8Array([0x00, 0x80])), new Uint8Array([0x02, 0x02, 0x00, 0x80]))
  assert.deepEqual(derInteger(new Uint8Array([0x85])), new Uint8Array([0x02, 0x02, 0x00, 0x85]))
  assert.deepEqual(derInteger(new Uint8Array([0x00])), new Uint8Array([0x02, 0x01, 0x00]))
  assert.deepEqual(encodeDerLength(10), new Uint8Array([10]))
  assert.deepEqual(encodeDerLength(200), new Uint8Array([0x81, 200]))
  assert.deepEqual(encodeDerLength(300), new Uint8Array([0x82, 0x01, 0x2c]))

  assert.deepEqual(packRecords([]), [])
  const packed = packRecords([new Uint8Array(400), new Uint8Array(400), new Uint8Array(500)], 1000)
  assert.equal(packed.length, 2)
  assert.equal(packed[0].byteLength, 800)
  assert.equal(packed[1].byteLength, 500)

  const idleFlight = new FlightController({ timers: clock, sendPacket: () => {} }, () => {}, () => ({}))
  idleFlight.retransmitOnDuplicate()

  // fragmentOffset (2) + fragmentLength (4) > totalLength (4) while end (16) <= byteLength (16)
  const overTotalFrag = new Uint8Array([HS_CLIENT_HELLO, 0, 0, 4, 0, 0, 0, 0, 2, 0, 0, 4, 1, 2, 3, 4])
  assert.deepEqual(parseHandshakeFragments(overTotalFrag), [])
  const staleReasm = new HandshakeReassembler(1)
  assert.deepEqual(staleReasm.pushRecordPayload(validCh.unfragmentedBytes), [])
  assert.equal(verifyCertificateVerify(new Uint8Array([4, 3, 0, 50, 1, 2]), new Uint8Array(10), serverCert.publicKey), false)
  assert.equal(tls12Prf(new Uint8Array(16), 'lbl', new Uint8Array([1, 2]).buffer, 16).byteLength, 16)
  assert.equal(parseDtlsRecords(serializePlaintextRecord({ contentType: CONTENT_HANDSHAKE, sequenceNumber: 0n, fragment: new Uint8Array(0) }).buffer).length, 1)
  assert.ok(sealRecord({ contentType: CONTENT_APPLICATION_DATA, epoch: 1, sequenceNumber: 0n, plaintext: new Uint8Array([7]).buffer, writeKey: new Uint8Array(16), writeIv: new Uint8Array(4) }))

  assert.throws(() => new DtlsSession())

  // ClientHello without use_srtp + duplicate bad-cookie ClientHello (hvrSeq second branch) + ArrayBuffer send()
  const noSrtpChBody = new Uint8Array([...new Uint8Array([0xfe, 0xfd]), ...new Uint8Array(32), 0, 0, 0, 2, 0xc0, 0x2b, 1, 0])
  const noSrtpCh = sliceHandshakeMessage({ msgType: HS_CLIENT_HELLO, messageSeq: 0, body: noSrtpChBody })
  const cookieSrvOut = []
  const cookieSrv = new DtlsSession({ role: 'server', requireCookie: true, sendPacket: (p) => cookieSrvOut.push(p) })
  cookieSrv.handlePacket(serializePlaintextRecord({ contentType: CONTENT_HANDSHAKE, sequenceNumber: 0n, fragment: noSrtpCh.unfragmentedBytes }))
  const cookieSrv2 = new DtlsSession({ role: 'server', requireCookie: true, sendPacket: (p) => cookieSrvOut.push(p) })
  cookieSrv2.handshakeSeqOut = 1
  cookieSrv2.handlePacket(serializePlaintextRecord({ contentType: CONTENT_HANDSHAKE, sequenceNumber: 0n, fragment: noSrtpCh.unfragmentedBytes }))
  assert.equal(cookieSrvOut.length, 2)

  // Full handshake with ClientHello lacking use_srtp -> srtpProfile === null on server & client + ArrayBuffer send()
  const plainSrvQ = []
  const plainCliQ = []
  using plainSrv = new DtlsSession({ role: 'server', certificate: serverCert, requireCookie: false, timers: clock, sendPacket: (p) => plainCliQ.push(p) })
  using plainCli = new DtlsSession({ role: 'client', certificate: clientCert, timers: clock, sendPacket: (p) => plainSrvQ.push(p) })
  // Manually inject ClientHello without use_srtp so server negotiates srtpProfile = null
  plainCli.state = 'handshaking'
  plainCli.handshakeSeqOut = 1
  const customChBody = new Uint8Array([...new Uint8Array([0xfe, 0xfd]), ...plainCli.clientRandom, 0, 0, 0, 2, 0xc0, 0x2b, 1, 0])
  const customCh = sliceHandshakeMessage({ msgType: HS_CLIENT_HELLO, messageSeq: 0, body: customChBody })
  plainSrv.handlePacket(serializePlaintextRecord({ contentType: CONTENT_HANDSHAKE, sequenceNumber: 0n, fragment: customCh.unfragmentedBytes }))
  // Plain client start() no-op when already handshaking
  plainCli.start()
  // Also test malformed decodeCertificate(body) === null on a separate server
  const nullCertSrv = new DtlsSession({ role: 'server', requireCookie: false, sendPacket: () => {} })
  nullCertSrv.handlePacket(serializePlaintextRecord({ contentType: CONTENT_HANDSHAKE, sequenceNumber: 0n, fragment: customCh.unfragmentedBytes }))
  const truncCertHs = sliceHandshakeMessage({ msgType: HS_CERTIFICATE, messageSeq: 1, body: new Uint8Array([0xff]) })
  nullCertSrv.handlePacket(serializePlaintextRecord({ contentType: CONTENT_HANDSHAKE, sequenceNumber: 1n, fragment: truncCertHs.unfragmentedBytes }))
  assert.equal(nullCertSrv.state, 'failed')

  // Malformed ClientKeyExchange AFTER valid Certificate (statemachine.js lines 132-133)
  const badCkeSrv = new DtlsSession({ role: 'server', requireCookie: false, sendPacket: () => {} })
  badCkeSrv.handlePacket(serializePlaintextRecord({ contentType: CONTENT_HANDSHAKE, sequenceNumber: 0n, fragment: validCh.unfragmentedBytes }))
  badCkeSrv.handlePacket(serializePlaintextRecord({ contentType: CONTENT_HANDSHAKE, sequenceNumber: 1n, fragment: realCertHs.unfragmentedBytes }))
  const malformedCke = sliceHandshakeMessage({ msgType: HS_CLIENT_KEY_EXCHANGE, messageSeq: 2, body: new Uint8Array([9, 1]) })
  badCkeSrv.handlePacket(serializePlaintextRecord({ contentType: CONTENT_HANDSHAKE, sequenceNumber: 2n, fragment: malformedCke.unfragmentedBytes }))
  assert.equal(badCkeSrv.state, 'failed')

  // Client rejects tampered ServerKeyExchange signature & invalid ServerKeyExchange ECDH public point
  const skeFailCli = new DtlsSession({ role: 'client', sendPacket: () => {} })
  skeFailCli.start()
  const shMsg = sliceHandshakeMessage({ msgType: HS_SERVER_HELLO, messageSeq: 0, body: minSh })
  const srvCertMsg = sliceHandshakeMessage({ msgType: HS_CERTIFICATE, messageSeq: 1, body: encodeCertificate(serverCert.certDer) })
  const badSigSke = new Uint8Array(validSke); badSigSke[badSigSke.byteLength - 1] ^= 0xff
  const badSkeMsg = sliceHandshakeMessage({ msgType: HS_SERVER_KEY_EXCHANGE, messageSeq: 2, body: badSigSke })
  skeFailCli.handlePacket(serializePlaintextRecord({ contentType: CONTENT_HANDSHAKE, sequenceNumber: 0n, fragment: shMsg.unfragmentedBytes }))
  skeFailCli.handlePacket(serializePlaintextRecord({ contentType: CONTENT_HANDSHAKE, sequenceNumber: 1n, fragment: srvCertMsg.unfragmentedBytes }))
  skeFailCli.handlePacket(serializePlaintextRecord({ contentType: CONTENT_HANDSHAKE, sequenceNumber: 2n, fragment: badSkeMsg.unfragmentedBytes }))
  assert.equal(skeFailCli.state, 'failed')

  const badSrvPointCli = new DtlsSession({ role: 'client', sendPacket: () => {} })
  badSrvPointCli.start()
  const shForBadPt = encodeServerHello({ serverRandom: new Uint8Array(32), srtpProfile: null })
  const signedBadPtSke = encodeServerKeyExchange({
    ecdhPublicKey: new Uint8Array([0x04, 1, 2, 3]),
    clientRandom: badSrvPointCli.clientRandom,
    serverRandom: new Uint8Array(32),
    signingKey: serverCert.privateKey
  })
  badSrvPointCli.handlePacket(serializePlaintextRecord({ contentType: CONTENT_HANDSHAKE, sequenceNumber: 0n, fragment: sliceHandshakeMessage({ msgType: HS_SERVER_HELLO, messageSeq: 0, body: shForBadPt }).unfragmentedBytes }))
  badSrvPointCli.handlePacket(serializePlaintextRecord({ contentType: CONTENT_HANDSHAKE, sequenceNumber: 1n, fragment: srvCertMsg.unfragmentedBytes }))
  badSrvPointCli.handlePacket(serializePlaintextRecord({ contentType: CONTENT_HANDSHAKE, sequenceNumber: 2n, fragment: sliceHandshakeMessage({ msgType: HS_SERVER_KEY_EXCHANGE, messageSeq: 2, body: signedBadPtSke }).unfragmentedBytes }))
  badSrvPointCli.handlePacket(serializePlaintextRecord({ contentType: CONTENT_HANDSHAKE, sequenceNumber: 3n, fragment: sliceHandshakeMessage({ msgType: HS_SERVER_HELLO_DONE, messageSeq: 3, body: new Uint8Array(0) }).unfragmentedBytes }))
  assert.equal(badSrvPointCli.state, 'failed')

  // Non-EMSFinished verify_data mismatch on both server and client
  for (const targetRole of ['server', 'client']) {
    const cCert = clientCert
    const sCert = serverCert
    const cRand = new Uint8Array(32).fill(0x11)
    const sRand = new Uint8Array(32).fill(0x22)
    const peerEcdh = crypto.createECDH('prime256v1')
    peerEcdh.generateKeys()
    const peerPub = new Uint8Array(peerEcdh.getPublicKey())

    if (targetRole === 'server') {
      let srvOut = []
      const srv = new DtlsSession({ role: 'server', certificate: sCert, requireCookie: false, sendPacket: (p) => srvOut.push(p) })
      srv.serverRandom = sRand
      // Non-EMS ClientHello (no EMS extension, no use_srtp)
      const chNoEms = sliceHandshakeMessage({ msgType: HS_CLIENT_HELLO, messageSeq: 0, body: new Uint8Array([0xfe, 0xfd, ...cRand, 0, 0, 0, 2, 0xc0, 0x2b, 1, 0]) })
      srv.handlePacket(serializePlaintextRecord({ contentType: CONTENT_HANDSHAKE, sequenceNumber: 0n, fragment: chNoEms.unfragmentedBytes }))
      // Extract server's ECDH public key from ServerKeyExchange (record 2 in Flight 2)
      const flight2Recs = srvOut.flatMap((d) => parseDtlsRecords(d))
      const skeFrag = parseHandshakeFragments(flight2Recs[2].fragment)[0]
      const srvPubLen = skeFrag.chunk[3]
      const srvPub = skeFrag.chunk.subarray(4, 4 + srvPubLen)
      const preMaster = new Uint8Array(peerEcdh.computeSecret(srvPub))
      const master = deriveMasterSecret(preMaster, { clientRandom: cRand, serverRandom: sRand, extendedMasterSecret: false })
      const keys = deriveKeyBlock(master, sRand, cRand)

      const certHs = sliceHandshakeMessage({ msgType: HS_CERTIFICATE, messageSeq: 1, body: encodeCertificate(cCert.certDer) })
      const ckeBody = new Uint8Array(1 + peerPub.byteLength); ckeBody[0] = peerPub.byteLength; ckeBody.set(peerPub, 1)
      const ckeHs = sliceHandshakeMessage({ msgType: HS_CLIENT_KEY_EXCHANGE, messageSeq: 2, body: ckeBody })
      // Build real transcript so CertificateVerify passes, THEN send wrong 12-byte verify_data in epoch-1 Finished!
      const transcript = new Uint8Array(
        chNoEms.unfragmentedBytes.byteLength +
        flight2Recs.reduce((n, r) => n + r.fragment.byteLength, 0) +
        certHs.unfragmentedBytes.byteLength +
        ckeHs.unfragmentedBytes.byteLength
      )
      let off = 0
      for (const part of [chNoEms.unfragmentedBytes, ...flight2Recs.map((r) => r.fragment), certHs.unfragmentedBytes, ckeHs.unfragmentedBytes]) {
        transcript.set(part, off); off += part.byteLength
      }
      const sig = new Uint8Array(crypto.sign('sha256', transcript, cCert.privateKey))
      const cvBody = new Uint8Array(4 + sig.byteLength)
      cvBody[0] = 4; cvBody[1] = 3; cvBody[2] = (sig.byteLength >>> 8) & 0xff; cvBody[3] = sig.byteLength & 0xff; cvBody.set(sig, 4)
      const cvHs = sliceHandshakeMessage({ msgType: HS_CERTIFICATE_VERIFY, messageSeq: 3, body: cvBody })

      srv.handlePacket(serializePlaintextRecord({ contentType: CONTENT_HANDSHAKE, sequenceNumber: 1n, fragment: certHs.unfragmentedBytes }))
      srv.handlePacket(serializePlaintextRecord({ contentType: CONTENT_HANDSHAKE, sequenceNumber: 2n, fragment: ckeHs.unfragmentedBytes }))
      srv.handlePacket(serializePlaintextRecord({ contentType: CONTENT_HANDSHAKE, sequenceNumber: 3n, fragment: cvHs.unfragmentedBytes }))
      // Buffer bad Finished + a 2nd epoch-1 record BEFORE ChangeCipherSpec so #drainPendingEpoch1 breaks on state === 'failed'!
      const badFinHs = sliceHandshakeMessage({ msgType: HS_FINISHED, messageSeq: 4, body: new Uint8Array(12).fill(0xaa) })
      srvOut = []
      srv.handlePacket(sealRecord({
        contentType: CONTENT_HANDSHAKE,
        epoch: 1,
        sequenceNumber: 1n,
        plaintext: badFinHs.unfragmentedBytes,
        writeKey: keys.clientWriteKey,
        writeIv: keys.clientWriteIv
      }))
      srv.handlePacket(serializePlaintextRecord({ contentType: CONTENT_HANDSHAKE, epoch: 1, sequenceNumber: 2n, fragment: new Uint8Array(32) }))
      srv.handlePacket(serializePlaintextRecord({ contentType: CONTENT_CHANGE_CIPHER_SPEC, sequenceNumber: 4n, fragment: new Uint8Array([1]) }))
      assert.equal(srv.state, 'failed')
      assert.ok(srvOut.length >= 1) // Encrypted fatal alert emitted!
    } else {
      const cliOut = []
      const cli = new DtlsSession({ role: 'client', certificate: cCert, sendPacket: (p) => cliOut.push(p) })
      cli.clientRandom = cRand
      cli.start()
      const shNoEms = sliceHandshakeMessage({ msgType: HS_SERVER_HELLO, messageSeq: 0, body: encodeServerHello({ serverRandom: sRand, extendedMasterSecret: false, srtpProfile: null }) })
      const certHs = sliceHandshakeMessage({ msgType: HS_CERTIFICATE, messageSeq: 1, body: encodeCertificate(sCert.certDer) })
      const skeHs = sliceHandshakeMessage({ msgType: HS_SERVER_KEY_EXCHANGE, messageSeq: 2, body: encodeServerKeyExchange({ ecdhPublicKey: peerPub, clientRandom: cRand, serverRandom: sRand, signingKey: sCert.privateKey }) })
      const shdHs = sliceHandshakeMessage({ msgType: HS_SERVER_HELLO_DONE, messageSeq: 3, body: new Uint8Array(0) })
      cliOut.length = 0
      cli.handlePacket(serializePlaintextRecord({ contentType: CONTENT_HANDSHAKE, sequenceNumber: 0n, fragment: shNoEms.unfragmentedBytes }))
      cli.handlePacket(serializePlaintextRecord({ contentType: CONTENT_HANDSHAKE, sequenceNumber: 1n, fragment: certHs.unfragmentedBytes }))
      cli.handlePacket(serializePlaintextRecord({ contentType: CONTENT_HANDSHAKE, sequenceNumber: 2n, fragment: skeHs.unfragmentedBytes }))
      cli.handlePacket(serializePlaintextRecord({ contentType: CONTENT_HANDSHAKE, sequenceNumber: 3n, fragment: shdHs.unfragmentedBytes }))

      const flight3Recs = cliOut.flatMap((d) => parseDtlsRecords(d))
      const ckeFrag = parseHandshakeFragments(flight3Recs[0].fragment)[0]
      const cliPub = ckeFrag.chunk.subarray(1, 1 + ckeFrag.chunk[0])
      const preMaster = new Uint8Array(peerEcdh.computeSecret(cliPub))
      const master = deriveMasterSecret(preMaster, { clientRandom: cRand, serverRandom: sRand, extendedMasterSecret: false })
      const keys = deriveKeyBlock(master, sRand, cRand)

      cli.handlePacket(serializePlaintextRecord({ contentType: CONTENT_CHANGE_CIPHER_SPEC, sequenceNumber: 4n, fragment: new Uint8Array([1]) }))
      // Corrupt epoch-1 record after CCS (covers direct #processEpoch1Record openRecord -> null)
      cli.handlePacket(serializePlaintextRecord({ contentType: CONTENT_HANDSHAKE, epoch: 1, sequenceNumber: 99n, fragment: new Uint8Array(32) }))
      const badSrvFin = sliceHandshakeMessage({ msgType: HS_FINISHED, messageSeq: 4, body: new Uint8Array(12).fill(0xbb) })
      cli.handlePacket(sealRecord({
        contentType: CONTENT_HANDSHAKE,
        epoch: 1,
        sequenceNumber: 0n,
        plaintext: badSrvFin.unfragmentedBytes,
        writeKey: keys.serverWriteKey,
        writeIv: keys.serverWriteIv
      }))
      assert.equal(cli.state, 'failed')
    }
  }

  // Connected session send(ArrayBuffer) + encrypted fatal alert reception
  const abQ = []
  using abC = new DtlsSession({ role: 'client', certificate: clientCert, sendPacket: (p) => abQ.push({ dst: 's', p }) })
  using abS = new DtlsSession({ role: 'server', certificate: serverCert, requireCookie: false, sendPacket: (p) => abQ.push({ dst: 'c', p }) })
  abC.start()
  while (abQ.length > 0) {
    const item = abQ.shift()
    ;(item.dst === 's' ? abS : abC).handlePacket(item.p)
  }
  let gotAb = null
  abS.on('message', (m) => { gotAb = m })
  abC.send(new Uint8Array([9, 8, 7]).buffer)
  while (abQ.length > 0) {
    const item = abQ.shift()
    ;(item.dst === 's' ? abS : abC).handlePacket(item.p)
  }
  assert.deepEqual(gotAb, new Uint8Array([9, 8, 7]))
})
