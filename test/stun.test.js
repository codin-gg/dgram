import test from 'node:test'
import assert from 'node:assert/strict'
import {
  IceLiteAgent,
  MAX_PENDING_TX_IDS,
  STUN_BINDING_ERROR_RESPONSE,
  STUN_BINDING_INDICATION,
  STUN_BINDING_REQUEST,
  STUN_BINDING_RESPONSE,
  crc32,
  bytesToIpv6,
  decodeStun,
  decodeXorMappedAddress,
  encodeStun,
  encodeStunFrame,
  ipv4ToBytes,
  ipv6ToBytes,
  isStunPacket,
  stunFingerprint,
  verifyMessageIntegrity
} from '@dgram/stun'
import { fromHex } from './helpers.js'

const textEncoder = new TextEncoder()

test('@dgram/stun IEEE 802.3 CRC32 and STUN FINGERPRINT mask', () => {
  const digits = textEncoder.encode('123456789')
  const check = crc32(digits)
  assert.equal(check, 0xcbf43926)
  assert.equal(stunFingerprint(digits), (0xcbf43926 ^ 0x5354554e) >>> 0)
})

test('@dgram/stun matches official RFC 5769 Section 2.1 Binding Request vector', () => {
  // Official RFC 5769 Section 2.1 Sample Request with Short-Term Credentials
  const rfc5769ReqHex = (
    '00010058' +
    '2112a442' +
    'b7e7a701bc34d686fa87dfae' +
    '80220010' + '5354554e207465737420636c69656e74' +
    '00240004' + '6e0001ff' +
    '80290008' + '932ff9b151263b36' +
    '00060009' + '6576746a3a68367659202020' +
    '00080014' + '9aeaa70cbfd8cb56781ef2b5b2d3f249c1b571a2' +
    '80280004' + 'e57a3bcf'
  )
  const wire = fromHex(rfc5769ReqHex)
  const key = 'VOkJxbRl1RmTxUk/WvJxBt'

  const decoded = decodeStun(wire, { integrityKey: key })
  assert.ok(decoded)
  assert.equal(decoded.type, STUN_BINDING_REQUEST)
  assert.equal(decoded.attributes.software, 'STUN test client')
  assert.equal(decoded.attributes.priority, 0x6e0001ff)
  assert.equal(decoded.attributes.iceControlled, 0x932ff9b151263b36n)
  assert.equal(decoded.attributes.username, 'evtj:h6vY')
  assert.equal(decoded.integrityValid, true)
  assert.equal(decoded.fingerprintValid, true)
})

test('@dgram/stun matches official RFC 5769 Section 2.2 IPv4 & Section 2.3 IPv6 Response vectors', () => {
  const key = 'VOkJxbRl1RmTxUk/WvJxBt'

  // RFC 5769 Section 2.2 IPv4 Response (192.0.2.1:32853)
  const rfc5769V4Hex = (
    '0101003c' +
    '2112a442' +
    'b7e7a701bc34d686fa87dfae' +
    '8022000b' + '7465737420766563746f7220' +
    '00200008' + '0001a147e112a643' +
    '00080014' + '2b91f599fd9e90c38c7489f92af9ba53f06be7d7' +
    '80280004' + 'c07d4c96'
  )
  const v4 = decodeStun(fromHex(rfc5769V4Hex), { integrityKey: key })
  assert.ok(v4)
  assert.equal(v4.type, STUN_BINDING_RESPONSE)
  assert.deepEqual(v4.attributes.xorMappedAddress, {
    family: 'IPv4',
    address: '192.0.2.1',
    port: 32853
  })
  assert.equal(v4.integrityValid, true)
  assert.equal(v4.fingerprintValid, true)

  // RFC 5769 Section 2.3 IPv6 Response (2001:db8:1234:5678:11:2233:4455:6677 : 32853)
  const rfc5769V6Hex = (
    '01010048' +
    '2112a442' +
    'b7e7a701bc34d686fa87dfae' +
    '8022000b' + '7465737420766563746f7220' +
    '00200014' + '0002a1470113a9faa5d3f179bc25f4b5bed2b9d9' +
    '00080014' + 'a382954e4be67bf11784c97c8292c275bfe3ed41' +
    '80280004' + 'c8fb0b4c'
  )
  const v6 = decodeStun(fromHex(rfc5769V6Hex), { integrityKey: key })
  assert.ok(v6)
  assert.deepEqual(v6.attributes.xorMappedAddress, {
    family: 'IPv6',
    address: '2001:db8:1234:5678:11:2233:4455:6677',
    port: 32853
  })
  assert.equal(v6.integrityValid, true)
  assert.equal(v6.fingerprintValid, true)
})

test('@dgram/stun roundtrips all STUN attributes including IPv6, ERROR-CODE, and optional flags', () => {
  const txId = fromHex('00112233445566778899aabb')
  const pkt = encodeStun({
    type: STUN_BINDING_REQUEST,
    transactionId: txId,
    attributes: {
      username: 'locUfrag:remUfrag',
      priority: 2130706431,
      iceControlling: 0x0102030405060708n,
      iceControlled: 0x1122334455667788n,
      useCandidate: true,
      xorMappedAddress: { address: '2001:db8::1', port: 50000, family: 'IPv6' },
      software: '@dgram/stun'
    },
    integrityKey: 'secretIcePassword1234567',
    fingerprint: true
  })

  const decoded = decodeStun(pkt, { integrityKey: 'secretIcePassword1234567' })
  assert.ok(decoded)
  assert.equal(decoded.integrityValid, true)
  assert.equal(decoded.fingerprintValid, true)
  assert.equal(decoded.attributes.username, 'locUfrag:remUfrag')
  assert.equal(decoded.attributes.useCandidate, true)
  assert.equal(decoded.attributes.iceControlling, 0x0102030405060708n)
  assert.equal(decoded.attributes.iceControlled, 0x1122334455667788n)
  assert.equal(decoded.attributes.xorMappedAddress.address, '2001:db8:0:0:0:0:0:1')
  assert.equal(decoded.attributes.xorMappedAddress.port, 50000)

  const errPkt = encodeStun({
    type: STUN_BINDING_ERROR_RESPONSE,
    attributes: { errorCode: { code: 401, reason: 'Unauthorized' } },
    integrityKey: null,
    fingerprint: false
  })
  const errDecoded = decodeStun(errPkt)
  assert.equal(errDecoded.type, STUN_BINDING_ERROR_RESPONSE)
  assert.deepEqual(errDecoded.attributes.errorCode, { code: 401, reason: 'Unauthorized' })
  assert.equal(errDecoded.hasFingerprint, false)
  assert.equal(errDecoded.hasMessageIntegrity, false)
})

test('@dgram/stun rejects malformed packets and invalid addresses', () => {
  assert.equal(isStunPacket(null), false)
  assert.equal(isStunPacket(new Uint8Array(10)), false)
  assert.equal(isStunPacket(new Uint8Array([0x80, ...new Array(19).fill(0)])), false)
  assert.equal(decodeStun(new Uint8Array(20)), null)
  assert.equal(decodeXorMappedAddress(new Uint8Array(2), new Uint8Array(12)), null)
  assert.equal(decodeXorMappedAddress(new Uint8Array([0, 9, 0, 0]), new Uint8Array(12)), null)
  assert.equal(verifyMessageIntegrity(new Uint8Array(20), 'pw', 10), false)
  assert.equal(verifyMessageIntegrity(new Uint8Array(44), 'pw', 20), false)

  assert.throws(() => encodeStun({ type: STUN_BINDING_REQUEST, transactionId: new Uint8Array(4) }))
  assert.throws(() => ipv4ToBytes('127.0.1'))
  assert.throws(() => ipv4ToBytes('999.0.0.1'))
  assert.throws(() => ipv6ToBytes('2001::db8::1'))
  assert.throws(() => ipv6ToBytes('2001:db8:1'))
  assert.throws(() => ipv6ToBytes('zzzz::1'))
})

test('@dgram/stun IceLiteAgent validates credentials, latches peer, and answers consent pings', () => {
  const selected = []
  using serverIce = new IceLiteAgent({
    localUfrag: 'srvUfrag',
    localPwd: 'srvPassword1234567890123',
    onPeerSelected: (peer) => selected.push(peer)
  })

  // Early STUN Binding Request before remoteUfrag is configured
  const earlyReq = encodeStun({
    type: STUN_BINDING_REQUEST,
    attributes: {
      username: 'srvUfrag:cliUfrag',
      priority: 12345
    },
    integrityKey: 'srvPassword1234567890123',
    fingerprint: true
  })

  const earlyRes = serverIce.handlePacket(earlyReq, { address: '127.0.0.1', port: 60001 })
  assert.ok(earlyRes)
  assert.deepEqual(serverIce.selectedPeer, { address: '127.0.0.1', port: 60001, family: 'IPv4' })
  assert.equal(selected.length, 1)

  const parsedRes = decodeStun(earlyRes, { integrityKey: 'srvPassword1234567890123' })
  assert.equal(parsedRes.type, STUN_BINDING_RESPONSE)
  assert.equal(parsedRes.integrityValid, true)
  assert.equal(parsedRes.fingerprintValid, true)
  assert.deepEqual(parsedRes.attributes.xorMappedAddress, {
    family: 'IPv4',
    address: '127.0.0.1',
    port: 60001
  })

  // Configure remote credentials and nominate a new candidate port with USE-CANDIDATE
  serverIce.setRemoteCredentials({
    remoteUfrag: 'cliUfrag',
    remotePwd: 'cliPassword1234567890123'
  })

  const nominatedReq = encodeStun({
    type: STUN_BINDING_REQUEST,
    attributes: {
      username: 'srvUfrag:cliUfrag',
      useCandidate: true
    },
    integrityKey: 'srvPassword1234567890123',
    fingerprint: true
  })
  const nomRes = serverIce.handlePacket(nominatedReq, { address: '127.0.0.1', port: 60002 })
  assert.ok(nomRes)
  assert.equal(serverIce.nominated, true)
  assert.equal(serverIce.selectedPeer.port, 60002)
  assert.equal(selected.length, 2)

  // Consent freshness ping keeps working
  const prevConsent = serverIce.lastConsentAt
  const pingRes = serverIce.handlePacket(nominatedReq, { address: '127.0.0.1', port: 60002 })
  assert.ok(pingRes)
  assert.ok(serverIce.lastConsentAt >= prevConsent)

  // Reject wrong password, wrong username, missing fingerprint, indication, tampered fingerprint
  const wrongPw = encodeStun({
    type: STUN_BINDING_REQUEST,
    attributes: { username: 'srvUfrag:cliUfrag' },
    integrityKey: 'wrongPassword00000000000',
    fingerprint: true
  })
  assert.equal(serverIce.handlePacket(wrongPw, { address: '127.0.0.1', port: 60002 }), null)

  const wrongUser = encodeStun({
    type: STUN_BINDING_REQUEST,
    attributes: { username: 'srvUfrag:otherPeer' },
    integrityKey: 'srvPassword1234567890123',
    fingerprint: true
  })
  assert.equal(serverIce.handlePacket(wrongUser, { address: '127.0.0.1', port: 60002 }), null)

  const noFp = encodeStun({
    type: STUN_BINDING_REQUEST,
    attributes: { username: 'srvUfrag:cliUfrag' },
    integrityKey: 'srvPassword1234567890123',
    fingerprint: false
  })
  assert.equal(serverIce.handlePacket(noFp, { address: '127.0.0.1', port: 60002 }), null)

  const indication = encodeStun({
    type: STUN_BINDING_INDICATION,
    attributes: {},
    fingerprint: true
  })
  assert.equal(serverIce.handlePacket(indication, { address: '127.0.0.1', port: 60002 }), null)

  const tampered = new Uint8Array(nominatedReq)
  tampered[tampered.length - 1] ^= 0xff
  assert.equal(serverIce.handlePacket(tampered, { address: '127.0.0.1', port: 60002 }), null)
})

test('@dgram/stun IceLiteAgent active Binding Request <-> Response handshake (Node <-> Node)', () => {
  assert.throws(() => new IceLiteAgent({}))

  using a = new IceLiteAgent({ localUfrag: 'ufragAAA', localPwd: 'pwdAAAAAAAAAAAAAAAAAAAAA' })
  using b = new IceLiteAgent({
    localUfrag: 'ufragBBB',
    localPwd: 'pwdBBBBBBBBBBBBBBBBBBBBB',
    remoteUfrag: 'ufragAAA',
    remotePwd: 'pwdAAAAAAAAAAAAAAAAAAAAA'
  })

  assert.throws(() => a.buildBindingRequest())
  a.setRemoteCredentials({
    remoteUfrag: 'ufragBBB',
    remotePwd: 'pwdBBBBBBBBBBBBBBBBBBBBB'
  })

  const req = a.buildBindingRequest()
  const res = b.handlePacket(req, { address: '127.0.0.1', port: 41000 })
  assert.ok(res)
  assert.equal(b.selectedPeer.port, 41000)

  // Reject Binding Response signed with wrong remote password
  const reqDec = decodeStun(req)
  const forgedRes = encodeStun({
    type: STUN_BINDING_RESPONSE,
    transactionId: reqDec.transactionId,
    attributes: { xorMappedAddress: { address: '127.0.0.1', port: 41000 } },
    integrityKey: 'wrongRemotePwd0000000000',
    fingerprint: true
  })
  assert.equal(a.handlePacket(forgedRes, { address: '127.0.0.1', port: 42000 }), null)
  assert.equal(a.selectedPeer, null)

  const out = a.handlePacket(res, { address: '127.0.0.1', port: 42000 })
  assert.equal(out, null)
  assert.equal(a.selectedPeer.port, 42000)
})

test('@dgram/stun IceLiteAgent enforces <= 64 FIFO cap on pendingTxCount and accepts injected timers', () => {
  assert.equal(MAX_PENDING_TX_IDS, 64)
  let fakeNow = 5000
  const agent = new IceLiteAgent({
    localUfrag: 'locUfrag',
    localPwd: 'locPassword1234567890123',
    remoteUfrag: 'remUfrag',
    remotePwd: 'remPassword1234567890123',
    timers: { now: () => fakeNow }
  })
  const peer = new IceLiteAgent({
    localUfrag: 'remUfrag',
    localPwd: 'remPassword1234567890123',
    remoteUfrag: 'locUfrag',
    remotePwd: 'locPassword1234567890123'
  })

  const reqs = []
  for (let i = 0; i < 70; i++) {
    reqs.push(agent.buildBindingRequest())
    assert.ok(agent.pendingTxCount <= 64)
  }
  assert.equal(agent.pendingTxCount, 64)

  // Oldest 6 transaction IDs (0..5) must have been FIFO-evicted
  for (let i = 0; i < 6; i++) {
    const lateRes = peer.handlePacket(reqs[i], { address: '127.0.0.1', port: 43000 })
    assert.equal(agent.handlePacket(lateRes, { address: '127.0.0.1', port: 44000 }), null)
    assert.equal(agent.selectedPeer, null)
  }

  // Entry #6 (7th request) is still valid and latches peer using injected fake clock
  fakeNow = 9876
  const validRes = peer.handlePacket(reqs[6], { address: '127.0.0.1', port: 43000 })
  agent.handlePacket(validRes, { address: '127.0.0.1', port: 44000 })
  assert.equal(agent.selectedPeer.port, 44000)
  assert.equal(agent.lastConsentAt, 9876)
  assert.equal(agent.pendingTxCount, 63)
  agent[Symbol.dispose]()
  assert.equal(agent.pendingTxCount, 0)

  // Additional IPv6 shorthand, ArrayBuffer input, truncated TLV & IceLiteAgent guard branches
  assert.equal(bytesToIpv6(ipv6ToBytes('::1').buffer), '0:0:0:0:0:0:0:1')
  assert.equal(bytesToIpv6(ipv6ToBytes('2001:db8::')), '2001:db8:0:0:0:0:0:0')
  const stunWire = encodeStun({ type: STUN_BINDING_REQUEST })
  assert.equal(decodeStun(stunWire.buffer).type, STUN_BINDING_REQUEST)
  // Valid 20B STUN header + 8B body claiming a 12B attribute (truncated TLV body)
  const truncAttr = new Uint8Array(28)
  truncAttr[1] = 1; truncAttr[3] = 8
  truncAttr.set([0x21, 0x12, 0xa4, 0x42], 4)
  truncAttr[21] = 0x06; truncAttr[23] = 12
  assert.equal(decodeStun(truncAttr), null)

  assert.throws(() => new IceLiteAgent())
  using v6Lite = new IceLiteAgent({ localUfrag: 'v6LocUfr', localPwd: 'v6LocPassword12345678901' })
  assert.equal(v6Lite.handlePacket(new Uint8Array([0xff, 0x00]), { address: '::1', port: 5000 }), null)
  assert.equal(v6Lite.handlePacket(encodeStun({ type: STUN_BINDING_RESPONSE }), { address: '::1', port: 5000 }), null)
  assert.equal(v6Lite.handlePacket(encodeStun({ type: STUN_BINDING_REQUEST }), { address: '::1', port: 5000 }), null)
  const noUserReq = encodeStunFrame({ type: STUN_BINDING_REQUEST, integrityKey: 'v6LocPassword12345678901', fingerprint: true })
  assert.equal(v6Lite.handlePacket(noUserReq, { address: '::1', port: 5000 }), null)
  const v6ValidReq = encodeStun({
    type: STUN_BINDING_REQUEST,
    attributes: { username: 'v6LocUfr:remUfr', useCandidate: true },
    integrityKey: 'v6LocPassword12345678901',
    fingerprint: true
  })
  assert.ok(v6Lite.handlePacket(v6ValidReq, { address: '2001:db8::5', port: 5005 }))
  assert.equal(v6Lite.selectedPeer.family, 'IPv6')
})
