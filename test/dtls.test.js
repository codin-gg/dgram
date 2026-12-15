import test from 'node:test'
import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import { Buffer } from 'node:buffer'
import {
  CONTENT_APPLICATION_DATA,
  CONTENT_HANDSHAKE,
  DtlsSession,
  HS_CERTIFICATE,
  HS_CERTIFICATE_VERIFY,
  HS_CLIENT_HELLO,
  HS_CLIENT_KEY_EXCHANGE,
  HS_SERVER_HELLO,
  HS_SERVER_HELLO_DONE,
  HS_SERVER_KEY_EXCHANGE,
  HandshakeReassembler,
  ReplayWindow,
  computeCertFingerprint,
  computeVerifyData,
  decodeAndVerifyServerKeyExchange,
  decodeCertificate,
  decodeClientHello,
  decodeClientKeyExchange,
  decodeHelloVerifyRequest,
  decodeServerHello,
  deriveKeyBlock,
  deriveMasterSecret,
  encodeClientHello,
  generateSelfSignedCertificate,
  openRecord,
  parseDtlsRecords,
  parseHandshakeFragments,
  sealRecord,
  serializePlaintextRecord,
  sliceHandshakeMessage,
  verifyCertificateVerify
} from '@dgram/dtls'

test('@dgram/dtls generates valid ASN.1 DER X.509v3 P-256 certificate parsed by node:crypto', () => {
  const cert = generateSelfSignedCertificate()
  assert.match(cert.fingerprint, /^([0-9A-F]{2}:){31}[0-9A-F]{2}$/)

  const x509 = new crypto.X509Certificate(cert.certDer)
  assert.equal(x509.subject, 'CN=WebRTC')
  assert.equal(x509.issuer, 'CN=WebRTC')
  assert.equal(x509.verify(cert.publicKey), true)
  assert.equal(computeCertFingerprint(cert.certDer), cert.fingerprint)

  // Also test GeneralizedTime (>2050) and >128B commonName DER multi-byte length encoding
  const futureCert = generateSelfSignedCertificate({
    commonName: 'W'.repeat(140),
    notBefore: new Date('2051-01-01T00:00:00Z'),
    notAfter: new Date('2052-01-01T00:00:00Z')
  })
  const futureX509 = new crypto.X509Certificate(futureCert.certDer)
  assert.equal(futureX509.verify(futureCert.publicKey), true)
})

test('@dgram/dtls TLS 1.2 PRF, Extended Master Secret, AES-128-GCM record layer, and ReplayWindow', () => {
  const pms = crypto.randomBytes(32)
  const cr = crypto.randomBytes(32)
  const sr = crypto.randomBytes(32)
  const th = crypto.randomBytes(32)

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

  const rw = new ReplayWindow()
  assert.equal(rw.check(-1n), false)
  const payload = Buffer.from('sctp-over-dtls-payload')
  const sealed0 = sealRecord({
    contentType: CONTENT_APPLICATION_DATA,
    epoch: 1,
    sequenceNumber: 0n,
    plaintext: payload,
    writeKey: kb.clientWriteKey,
    writeIv: kb.clientWriteIv
  })
  const recs0 = parseDtlsRecords(sealed0)
  assert.equal(recs0.length, 1)
  assert.deepEqual(
    openRecord({ record: recs0[0], readKey: kb.clientWriteKey, readIv: kb.clientWriteIv, replayWindow: rw }),
    new Uint8Array(payload)
  )
  // Replay of seq 0 must be rejected
  assert.equal(
    openRecord({ record: recs0[0], readKey: kb.clientWriteKey, readIv: kb.clientWriteIv, replayWindow: rw }),
    null
  )

  // Jump ahead > 64 sequence numbers and verify older window eviction + intermediate out-of-order mark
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

  // Tampered GCM tag must fail without marking replay window
  const sealed101 = new Uint8Array(sealRecord({
    contentType: CONTENT_APPLICATION_DATA,
    epoch: 1,
    sequenceNumber: 101n,
    plaintext: payload,
    writeKey: kb.clientWriteKey,
    writeIv: kb.clientWriteIv
  }))
  const tampered101 = new Uint8Array(sealed101)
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

test('@dgram/dtls HandshakeReassembler handles multi-packet >1600B PQC ClientHello out-of-order & duplicates', () => {
  const baseBody = encodeClientHello({ clientRandom: crypto.randomBytes(32) })
  // Append simulated 1400-byte X25519MLKEM768 key_share extension into ClientHello extensions block
  const pqcExt = Buffer.alloc(4 + 1400)
  pqcExt.writeUInt16BE(0x0033, 0)
  pqcExt.writeUInt16BE(1400, 2)
  const view = Buffer.from(baseBody)
  const extLenOffset = 2 + 32 + 1 + 1 + 4 + 2
  const oldExtLen = view.readUInt16BE(extLenOffset)
  const bigBody = Buffer.concat([view, pqcExt])
  bigBody.writeUInt16BE(oldExtLen + pqcExt.length, extLenOffset)

  const { fragments } = sliceHandshakeMessage(
    { msgType: HS_CLIENT_HELLO, messageSeq: 0, body: bigBody },
    400
  )
  assert.equal(fragments.length, 4)

  const reassembler = new HandshakeReassembler(0)
  // Deliver reversed + duplicate fragment 2
  assert.deepEqual(reassembler.pushRecordPayload(fragments[3]), [])
  assert.deepEqual(reassembler.pushRecordPayload(fragments[2]), [])
  assert.deepEqual(reassembler.pushRecordPayload(fragments[2]), [])
  assert.deepEqual(reassembler.pushRecordPayload(fragments[1]), [])
  const done = reassembler.pushRecordPayload(fragments[0])
  assert.equal(done.length, 1)
  assert.equal(done[0].body.length, bigBody.length)

  const decoded = decodeClientHello(done[0].body)
  assert.ok(decoded)
  assert.equal(decoded.hasExtendedMasterSecret, true)
  assert.deepEqual(parseHandshakeFragments(new Uint8Array([1, 0, 10, 0, 0, 0, 0, 0, 0, 50])), [])
})

test('@dgram/dtls full Client <-> Server handshake under fragmentation and reversed flight ordering', async () => {
  const clientCert = generateSelfSignedCertificate()
  const serverCert = generateSelfSignedCertificate()

  const clientOut = []
  const serverOut = []

  const client = new DtlsSession({
    role: 'client',
    certificate: clientCert,
    remoteFingerprint: serverCert.fingerprint,
    mtu: 220,
    sendPacket: (pkt) => clientOut.push(pkt)
  })

  const server = new DtlsSession({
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

  // Split compound datagrams into single DTLS records and reverse each flight to test epoch 0 / epoch 1 reordering!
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

  const serverMessages = []
  const clientMessages = []
  server.on('message', (m) => serverMessages.push(Buffer.from(m).toString('utf8')))
  client.on('message', (m) => clientMessages.push(Buffer.from(m).toString('utf8')))

  client.send(Buffer.from('ping from dtls client'))
  while (clientOut.length > 0) server.handlePacket(clientOut.shift())

  server.send(Buffer.from('pong from dtls server'))
  while (serverOut.length > 0) client.handlePacket(serverOut.shift())

  assert.deepEqual(serverMessages, ['ping from dtls client'])
  assert.deepEqual(clientMessages, ['pong from dtls server'])

  let serverClosed = false
  server.on('close', () => { serverClosed = true })
  client.close()
  while (clientOut.length > 0) server.handlePacket(clientOut.shift())
  assert.equal(serverClosed, true)
})

test('@dgram/dtls recovers cleanly from dropped handshake packets via flight retransmission timer', async () => {
  const clientCert = generateSelfSignedCertificate()
  const serverCert = generateSelfSignedCertificate()

  let dropClientCount = 0
  let dropServerCount = 0

  let client
  let server

  const connectedPromise = new Promise((resolve, reject) => {
    let count = 0
    const onDone = () => {
      count++
      if (count === 2) resolve()
    }

    client = new DtlsSession({
      role: 'client',
      certificate: clientCert,
      remoteFingerprint: serverCert.fingerprint,
      retransmitTimeoutMs: 25,
      sendPacket: (pkt) => {
        // Drop initial ClientHello #1 AND first packet of Client Flight 5
        dropClientCount++
        if (dropClientCount === 1 || dropClientCount === 4) return
        setImmediate(() => server.handlePacket(pkt))
      }
    })

    server = new DtlsSession({
      role: 'server',
      certificate: serverCert,
      remoteFingerprint: clientCert.fingerprint,
      retransmitTimeoutMs: 25,
      sendPacket: (pkt) => {
        // Drop first HelloVerifyRequest AND first Server Flight 6 Finished
        dropServerCount++
        if (dropServerCount === 1 || dropServerCount === 4) return
        setImmediate(() => client.handlePacket(pkt))
      }
    })

    client.on('connect', onDone)
    server.on('connect', onDone)
    client.on('error', reject)
    server.on('error', reject)
    client.start()
  })

  await connectedPromise
  assert.equal(client.state, 'connected')
  assert.equal(server.state, 'connected')
  client.close()
  server.close()
})

test('@dgram/dtls rejects tampered remote SDP fingerprint, timeout exhaustion, and malformed codecs', async () => {
  const clientCert = generateSelfSignedCertificate()
  const serverCert = generateSelfSignedCertificate()
  const otherCert = generateSelfSignedCertificate()

  const clientErrors = []
  const serverErrors = []

  const proxy = { server: null }
  const client = new DtlsSession({
    role: 'client',
    certificate: clientCert,
    remoteFingerprint: otherCert.fingerprint, // wrong expected fingerprint!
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

  // Verify maxRetransmits timeout failure when remote peer is blackholed
  const blackholeClient = new DtlsSession({
    role: 'client',
    retransmitTimeoutMs: 10,
    maxRetransmits: 1,
    sendPacket: () => {}
  })
  const timeoutErr = await new Promise((resolve) => {
    blackholeClient.on('error', resolve)
    blackholeClient.start()
  })
  assert.match(timeoutErr.message, /timed out/)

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
    body: encodeClientHello({ clientRandom: crypto.randomBytes(32) })
  })
  const badCertMsg = sliceHandshakeMessage({
    msgType: HS_CERTIFICATE,
    messageSeq: 1,
    body: new Uint8Array([0, 0, 6, 0, 0, 3, 1, 2, 3])
  })
  badCertSrv.handlePacket(serializePlaintextRecord({ contentType: CONTENT_HANDSHAKE, sequenceNumber: 0n, fragment: validCh.unfragmentedBytes }))
  badCertSrv.handlePacket(serializePlaintextRecord({ contentType: CONTENT_HANDSHAKE, sequenceNumber: 1n, fragment: badCertMsg.unfragmentedBytes }))
  assert.equal(badCertSrv.state, 'failed')

  // Client rejects unsupported ServerHello, missing ServerKeyExchange, or invalid ServerKeyExchange signature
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
})
