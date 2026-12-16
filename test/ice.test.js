import test from 'node:test'
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import {
  DEFAULT_FULL_ICE_TIMERS,
  IceAgent,
  MAX_PENDING_ICE_CHECKS,
  bindIceSocket,
  candidateFamily,
  candidateTypePreference,
  computeFoundation,
  computeIcePriority,
  computePairPriority,
  defaultCreateIceSocket,
  defaultDiscoverIceAddresses,
  formChecklist,
  getSocketFamily,
  normalizeRemoteCandidate,
  parseIceServers,
  parseStunServer,
  sendConnectivityCheck,
  transmitOnPair
} from '@dgram/ice'
import { formatCandidate, parseCandidate, parseSdp } from '@dgram/sdp'
import {
  STUN_BINDING_ERROR_RESPONSE,
  STUN_BINDING_INDICATION,
  STUN_BINDING_REQUEST,
  STUN_BINDING_RESPONSE,
  decodeStun,
  encodeStun
} from '@dgram/stun'
import {
  TURN_ALLOCATE_REQUEST,
  TURN_ALLOCATE_RESPONSE,
  TURN_CHANNEL_BIND_REQUEST,
  TURN_CHANNEL_BIND_RESPONSE,
  TURN_CREATE_PERMISSION_REQUEST,
  TURN_CREATE_PERMISSION_RESPONSE,
  TURN_DATA_INDICATION,
  TURN_REFRESH_REQUEST,
  TURN_REFRESH_RESPONSE,
  TURN_SEND_INDICATION,
  decodeChannelData,
  decodeTurnMessage,
  deriveLongTermKey,
  encodeChannelData,
  encodeTurnMessage,
  isChannelData
} from '@dgram/turn'
import { RTCPeerConnection } from '@dgram/rtc'
import { createFakeClock } from './helpers.js'

function createVirtualNatNetwork () {
  const endpoints = new Map()
  const blockedPairs = new Set()
  const natMap = new Map() // internal "ip:port" -> public "ip:port"
  let nextPort = 45000
  let nextRelayPort = 55000
  let pumpScheduled = false
  const queue = []

  function schedulePump () {
    if (!pumpScheduled) {
      pumpScheduled = true
      queueMicrotask(() => {
        pumpScheduled = false
        pump()
      })
    }
  }

  function blockDirect (ipA, ipB) {
    blockedPairs.add(`${ipA}->${ipB}`)
    blockedPairs.add(`${ipB}->${ipA}`)
  }

  function setNatMapping (internalIp, publicIp) {
    natMap.set(internalIp, publicIp)
  }

  function pump () {
    let steps = 0
    while (queue.length > 0 && steps++ < 5000) {
      const { dstKey, bytes, rinfo } = queue.shift()
      const fn = endpoints.get(dstKey)
      if (fn) fn(bytes, rinfo)
    }
  }

  async function drainAsync (clock, ticks = 12, advanceMs = 25) {
    for (let i = 0; i < ticks; i++) {
      pump()
      await Promise.resolve()
      await Promise.resolve()
      pump()
      if (clock) clock.advance(advanceMs)
      pump()
      await Promise.resolve()
    }
  }

  function sendPacket (srcIp, srcPort, dstIp, dstPort, bytes) {
    if (blockedPairs.has(`${srcIp}->${dstIp}`)) return
    const mappedSrcIp = (natMap.get(srcIp) && !dstIp.startsWith('10.')) ? natMap.get(srcIp) : srcIp
    queue.push({
      dstKey: `${dstIp}:${dstPort}`,
      bytes: new Uint8Array(bytes),
      rinfo: { address: mappedSrcIp, port: srcPort, family: 'IPv4' }
    })
    schedulePump()
  }

  function createSocketFactory (hostIp) {
    return () => {
      const sock = new EventEmitter()
      let boundPort = 0
      let closed = false
      let publicAliasKey = null
      sock.bind = (_p, _a, cb) => {
        boundPort = ++nextPort
        const handler = (bytes, rinfo) => {
          if (!closed) sock.emit('message', bytes, rinfo)
        }
        endpoints.set(`${hostIp}:${boundPort}`, handler)
        if (natMap.has(hostIp)) {
          publicAliasKey = `${natMap.get(hostIp)}:${boundPort}`
          endpoints.set(publicAliasKey, handler)
        }
        queueMicrotask(cb)
      }
      sock.address = () => ({ address: hostIp, port: boundPort, family: 'IPv4' })
      sock.send = (bytes, dstPort, dstAddr) => {
        if (closed) return
        sendPacket(hostIp, boundPort, dstAddr, dstPort, bytes)
      }
      sock.close = () => {
        closed = true
        endpoints.delete(`${hostIp}:${boundPort}`)
        if (publicAliasKey) endpoints.delete(publicAliasKey)
      }
      return sock
    }
  }

  function mountStunServer (stunIp, stunPort = 3478, { dropFirst = false } = {}) {
    let dropped = false
    endpoints.set(`${stunIp}:${stunPort}`, (bytes, rinfo) => {
      const msg = decodeStun(bytes)
      if (!msg || msg.type !== STUN_BINDING_REQUEST) return
      if (dropFirst && !dropped) {
        dropped = true
        return
      }
      const res = encodeStun({
        type: STUN_BINDING_RESPONSE,
        transactionId: msg.transactionId,
        attributes: { xorMappedAddress: rinfo },
        fingerprint: true
      })
      sendPacket(stunIp, stunPort, rinfo.address, rinfo.port, res)
    })
  }

  function mountTurnRelayServer (turnIp, turnPort = 3478, users = { turnuser: 'turnsecret' }) {
    const realm = 'turn.codin.gg'
    const nonce = 'turn-nonce-1'
    const allocations = new Map() // clientKey -> alloc

    endpoints.set(`${turnIp}:${turnPort}`, (bytes, rinfo) => {
      const clientKey = `${rinfo.address}:${rinfo.port}`
      const alloc = allocations.get(clientKey)

      if (isChannelData(bytes)) {
        if (!alloc) return
        const cd = decodeChannelData(bytes)
        const peer = alloc.channels.get(cd.channelNumber)
        if (peer) sendPacket(turnIp, alloc.relayPort, peer.address, peer.port, cd.data)
        return
      }

      const msg = decodeTurnMessage(bytes)
      if (!msg) return

      if (msg.type === TURN_SEND_INDICATION) {
        if (!alloc || !msg.attributes.xorPeerAddress || !msg.attributes.data) return
        const peer = msg.attributes.xorPeerAddress
        sendPacket(turnIp, alloc.relayPort, peer.address, peer.port, msg.attributes.data)
        return
      }

      const user = msg.attributes.username
      if (!user || !msg.hasMessageIntegrity) {
        const chall = encodeTurnMessage({
          type: msg.type | 0x0110,
          transactionId: msg.transactionId,
          attributes: { errorCode: { code: 401, reason: 'Unauthorized' }, realm, nonce }
        })
        sendPacket(turnIp, turnPort, rinfo.address, rinfo.port, chall)
        return
      }

      const ha1 = deriveLongTermKey(user, realm, users[user] || '')
      const verified = decodeTurnMessage(bytes, { integrityKey: ha1 })
      if (!users[user] || !verified?.integrityValid) return

      if (msg.type === TURN_ALLOCATE_REQUEST) {
        const relayPort = ++nextRelayPort
        const record = {
          clientAddr: rinfo,
          relayPort,
          permissions: new Set(),
          channels: new Map(),
          peerToCh: new Map()
        }
        allocations.set(clientKey, record)

        endpoints.set(`${turnIp}:${relayPort}`, (peerBytes, peerRinfo) => {
          if (!record.permissions.has(peerRinfo.address)) return
          const ch = record.peerToCh.get(`${peerRinfo.address}:${peerRinfo.port}`)
          if (ch !== undefined) {
            sendPacket(turnIp, turnPort, record.clientAddr.address, record.clientAddr.port, encodeChannelData(ch, peerBytes))
          } else {
            const ind = encodeTurnMessage({
              type: TURN_DATA_INDICATION,
              attributes: { xorPeerAddress: peerRinfo, data: peerBytes }
            })
            sendPacket(turnIp, turnPort, record.clientAddr.address, record.clientAddr.port, ind)
          }
        })

        const res = encodeTurnMessage({
          type: TURN_ALLOCATE_RESPONSE,
          transactionId: msg.transactionId,
          attributes: {
            xorRelayedAddress: { address: turnIp, port: relayPort, family: 'IPv4' },
            xorMappedAddress: rinfo,
            lifetime: 600
          },
          integrityKey: ha1
        })
        sendPacket(turnIp, turnPort, rinfo.address, rinfo.port, res)
      } else if (msg.type === TURN_CREATE_PERMISSION_REQUEST && alloc) {
        for (const p of msg.attributes.xorPeerAddresses || []) alloc.permissions.add(p.address)
        const res = encodeTurnMessage({
          type: TURN_CREATE_PERMISSION_RESPONSE,
          transactionId: msg.transactionId,
          integrityKey: ha1
        })
        sendPacket(turnIp, turnPort, rinfo.address, rinfo.port, res)
      } else if (msg.type === TURN_CHANNEL_BIND_REQUEST && alloc) {
        const ch = msg.attributes.channelNumber
        const peer = msg.attributes.xorPeerAddress
        alloc.permissions.add(peer.address)
        alloc.channels.set(ch, peer)
        alloc.peerToCh.set(`${peer.address}:${peer.port}`, ch)
        const res = encodeTurnMessage({
          type: TURN_CHANNEL_BIND_RESPONSE,
          transactionId: msg.transactionId,
          integrityKey: ha1
        })
        sendPacket(turnIp, turnPort, rinfo.address, rinfo.port, res)
      } else if (msg.type === TURN_REFRESH_REQUEST && alloc) {
        const res = encodeTurnMessage({
          type: TURN_REFRESH_RESPONSE,
          transactionId: msg.transactionId,
          attributes: { lifetime: msg.attributes.lifetime ?? 600 },
          integrityKey: ha1
        })
        sendPacket(turnIp, turnPort, rinfo.address, rinfo.port, res)
      }
    })
  }

  return { blockDirect, setNatMapping, pump, drainAsync, createSocketFactory, mountStunServer, mountTurnRelayServer }
}

test('@dgram/ice RFC 8445 candidate priorities, pair priority sorting, pruning, URL parsing & SDP raddr/rport', () => {
  assert.ok(computeIcePriority('host') > computeIcePriority('prflx'))
  assert.ok(computeIcePriority('prflx') > computeIcePriority('srflx'))
  assert.ok(computeIcePriority('srflx') > computeIcePriority('relay'))
  assert.equal(candidateTypePreference('unknown'), 0)
  assert.equal(candidateFamily('2001:db8::1'), 'IPv6')
  assert.equal(candidateFamily('192.0.2.1'), 'IPv4')
  assert.equal(computeFoundation('host', '10.0.0.1'), computeFoundation('host', '10.0.0.1'))

  // RFC 8445 Section 6.1.2.3 tie-bit verification: G > D adds +1
  const pControlHigh = computePairPriority(2000, 1000)
  const pControlLow = computePairPriority(1000, 2000)
  assert.equal(pControlHigh - pControlLow, 1n)

  const formatted = formatCandidate({
    foundation: 'f1',
    priority: computeIcePriority('srflx'),
    address: '203.0.113.5',
    port: 54321,
    type: 'srflx',
    raddr: '10.0.0.2',
    rport: 50000
  })
  assert.ok(formatted.includes('typ srflx raddr 10.0.0.2 rport 50000'))
  const reparsed = parseCandidate(formatted)
  assert.equal(reparsed.type, 'srflx')
  assert.equal(reparsed.raddr, '10.0.0.2')
  assert.equal(reparsed.rport, 50000)

  // Candidate pruning: local host + local srflx sharing same base prune to 1 pair per remote candidate
  const locals = [
    { foundation: 'h1', protocol: 'udp', priority: computeIcePriority('host'), address: '10.0.0.2', port: 50000, type: 'host' },
    { foundation: 's1', protocol: 'udp', priority: computeIcePriority('srflx'), address: '203.0.113.5', port: 54321, type: 'srflx', baseAddress: '10.0.0.2', basePort: 50000 },
    { foundation: 'r1', protocol: 'udp', priority: computeIcePriority('relay'), address: '198.51.100.9', port: 49152, type: 'relay' },
    { foundation: 't1', protocol: 'tcp', priority: 100, address: '10.0.0.2', port: 9000, type: 'host' }
  ]
  const remotes = [
    { foundation: 'rh1', protocol: 'udp', priority: computeIcePriority('host'), address: '10.0.0.3', port: 50001, type: 'host' },
    { foundation: 'rv6', protocol: 'udp', priority: computeIcePriority('host'), address: '2001:db8::1', port: 50001, type: 'host' }
  ]
  const list = formChecklist(locals, remotes, true, 10)
  assert.equal(list.length, 2) // host+srflx pruned into 1 pair, plus 1 relay pair; IPv6 & TCP skipped!
  assert.equal(list[0].local.type, 'host')
  assert.equal(list[1].local.type, 'relay')
  assert.equal(list[0].state, 'waiting')
  assert.equal(list[1].state, 'waiting')

  assert.deepEqual(parseStunServer('stun:stun.example.org'), { address: 'stun.example.org', port: 3478 })
  assert.deepEqual(parseStunServer('stun:[2001:db8::1]:19302'), { address: '2001:db8::1', port: 19302 })
  assert.deepEqual(parseStunServer({ address: '1.2.3.4' }), { address: '1.2.3.4', port: 3478 })
  assert.throws(() => parseStunServer({ address: '1.2.3.4', port: 70000 }), /RangeError/)
  assert.throws(() => parseStunServer('http://bad'), /TypeError/)
  assert.throws(() => parseStunServer('stun:[::1'), /TypeError/)
  assert.throws(() => parseStunServer('stun:host:0'), /TypeError/)

  const parsedServers = parseIceServers([
    null,
    { urls: ['stun:203.0.113.1:3478', 'stun:bad:99999'] },
    { url: 'turn:203.0.113.2:3478?transport=udp', username: 'u', credential: 'p' },
    { urls: 'turn:203.0.113.2:3478?transport=tcp', username: 'u', credential: 'p' }
  ])
  assert.equal(parsedServers.stunServers.length, 1)
  assert.equal(parsedServers.turnServers.length, 1)
  assert.deepEqual(parseIceServers(null), { stunServers: [], turnServers: [] })

  assert.equal(typeof DEFAULT_FULL_ICE_TIMERS.now(), 'number')
  const t1 = DEFAULT_FULL_ICE_TIMERS.setTimeout(() => {}, 10_000)
  DEFAULT_FULL_ICE_TIMERS.clearTimeout(t1)
  const i1 = DEFAULT_FULL_ICE_TIMERS.setInterval(() => {}, 10_000)
  DEFAULT_FULL_ICE_TIMERS.clearInterval(i1)
  const s = defaultCreateIceSocket()
  s.close()
  assert.ok(defaultDiscoverIceAddresses().includes('127.0.0.1'))
})

test('@dgram/ice srflx + relay gathering, RFC 8445 487 Role Conflict resolution (both directions) & nomination', async () => {
  assert.throws(() => new IceAgent({}), /TypeError/)
  assert.throws(() => new IceAgent({ localUfrag: 'u', localPwd: 'p', role: 'invalid' }), /TypeError/)

  const clock = createFakeClock(5000)
  const net = createVirtualNatNetwork()
  net.setNatMapping('10.1.0.1', '198.51.100.11')
  net.setNatMapping('10.2.0.2', '198.51.100.22')
  net.mountStunServer('203.0.113.1', 3478, { dropFirst: true }) // Tests STUN gather RTO retransmission!
  net.mountTurnRelayServer('203.0.113.2', 3478)

  // Both agents mistakenly start as 'controlling' to force RFC 8445 Section 7.3.1.1 487 Role Conflict!
  using agentA = new IceAgent({
    role: 'controlling',
    tieBreaker: 900n,
    localUfrag: 'ufragAAA',
    localPwd: 'pwdAAAAAAAAAAAAAAAAAAAAA',
    iceServers: [
      { urls: ['stun:203.0.113.1:3478', 'stun:203.0.113.99:3478'] }, // .99 blackholes -> tests gather timeout resilience!
      { urls: 'turn:203.0.113.2:3478', username: 'turnuser', credential: 'turnsecret' }
    ],
    rtoMs: 100,
    maxRetransmits: 2,
    createSocket: net.createSocketFactory('10.1.0.1'),
    discoverAddresses: () => ['10.1.0.1'],
    timers: clock
  })

  using agentB = new IceAgent({
    role: 'controlling',
    tieBreaker: 100n, // Lower tie-breaker -> must switch to 'controlled' on 487 Role Conflict!
    localUfrag: 'ufragBBB',
    localPwd: 'pwdBBBBBBBBBBBBBBBBBBBBB',
    iceServers: [{ urls: 'stun:203.0.113.1:3478' }],
    rtoMs: 100,
    maxRetransmits: 2,
    createSocket: net.createSocketFactory('10.2.0.2'),
    discoverAddresses: () => ['10.2.0.2'],
    timers: clock
  })

  const gatherA = agentA.gatherCandidates()
  const gatherB = agentB.gatherCandidates()
  await net.drainAsync(clock, 20, 100)
  const [candsA, candsB] = await Promise.all([gatherA, gatherB])

  assert.ok(candsA.some((c) => c.type === 'host' && c.address === '10.1.0.1'))
  assert.ok(candsA.some((c) => c.type === 'srflx' && c.address === '198.51.100.11'))
  assert.ok(candsA.some((c) => c.type === 'relay' && c.address === '203.0.113.2'))
  assert.ok(candsB.some((c) => c.type === 'srflx' && c.address === '198.51.100.22'))

  const roleChangesB = []
  agentB.on('rolechange', (r) => roleChangesB.push(r))

  agentA.setRemoteCredentials({ remoteUfrag: 'ufragBBB', remotePwd: 'pwdBBBBBBBBBBBBBBBBBBBBB' })
  agentB.setRemoteCredentials({ remoteUfrag: 'ufragAAA', remotePwd: 'pwdAAAAAAAAAAAAAAAAAAAAA' })
  for (const c of candsB) agentA.addRemoteCandidate(c)
  for (const c of candsA) agentB.addRemoteCandidate(c)

  await net.drainAsync(clock, 20, 25)

  assert.equal(agentA.role, 'controlling')
  assert.equal(agentB.role, 'controlled')
  assert.ok(roleChangesB.includes('controlled'))
  assert.equal(agentA.state, 'completed')
  assert.equal(agentB.state, 'completed')
  assert.ok(agentA.nominatedPair)
  assert.ok(agentB.nominatedPair)

  const inboxB = []
  agentB.on('data', (buf) => inboxB.push(new Uint8Array(buf)))
  agentA.sendToPeer(new Uint8Array([0x16, 0xfe, 0xfd, 0x01]))
  net.pump()
  assert.equal(inboxB.length, 1)

  // Also test controlled-vs-controlled 487 Role Conflict + non-487 error + pending check FIFO cap + invalid STUN drops
  const ctrl1 = new IceAgent({
    role: 'controlled',
    tieBreaker: 10n,
    localUfrag: 'c1Ufrag0',
    localPwd: 'c1Password00000000000000',
    remoteUfrag: 'c2Ufrag0',
    remotePwd: 'c2Password00000000000000',
    createSocket: net.createSocketFactory('10.3.0.1'),
    discoverAddresses: () => ['10.3.0.1'],
    timers: clock
  })
  const ctrl2 = new IceAgent({
    role: 'controlled',
    tieBreaker: 50n,
    localUfrag: 'c2Ufrag0',
    localPwd: 'c2Password00000000000000',
    remoteUfrag: 'c1Ufrag0',
    remotePwd: 'c1Password00000000000000',
    createSocket: net.createSocketFactory('10.3.0.2'),
    discoverAddresses: () => ['10.3.0.2'],
    timers: clock
  })
  await ctrl1.gatherCandidates()
  await ctrl2.gatherCandidates()
  for (const c of ctrl2.localCandidates) ctrl1.addRemoteCandidate(c)
  for (const c of ctrl1.localCandidates) ctrl2.addRemoteCandidate(c)
  await net.drainAsync(clock, 20, 25)

  assert.equal(ctrl1.role, 'controlled')
  assert.equal(ctrl2.role, 'controlling')
  assert.equal(ctrl1.state, 'completed')
  assert.equal(ctrl2.state, 'completed')

  // Invalid STUN packet checks (indication, bad fingerprint, wrong username, non-487 error, FIFO cap)
  assert.equal(ctrl1.handlePacket(encodeStun({ type: STUN_BINDING_INDICATION })), null)
  const badFp = new Uint8Array(encodeStun({ type: STUN_BINDING_REQUEST, attributes: { username: 'c1Ufrag0:c2Ufrag0' }, integrityKey: 'c1Password00000000000000' }))
  badFp[badFp.length - 1] ^= 0xff
  assert.equal(ctrl1.handlePacket(badFp, { address: '10.3.0.2', port: 9999 }), null)
  const badUser = encodeStun({ type: STUN_BINDING_REQUEST, attributes: { username: 'wrong:user' }, integrityKey: 'c1Password00000000000000' })
  assert.equal(ctrl1.handlePacket(badUser, { address: '10.3.0.2', port: 9999 }), null)

  // Exercise MAX_PENDING_ICE_CHECKS FIFO cap & non-487 error response via black-box timer pacing
  const fifoSent = []
  const fifoAgent = new IceAgent({
    role: 'controlling',
    localUfrag: 'fifoLoc0',
    localPwd: 'fifoLocPassword000000000',
    remoteUfrag: 'fifoRem0',
    remotePwd: 'fifoRemPassword000000000',
    taMs: 5,
    rtoMs: 10_000,
    timers: clock,
    createSocket: () => {
      const s = new EventEmitter()
      s.close = () => {}
      s.address = () => ({ address: '10.9.0.1', port: 49000, family: 'IPv4' })
      s.bind = (_p, _a, cb) => queueMicrotask(cb)
      s.send = (bytes) => fifoSent.push(bytes)
      return s
    },
    discoverAddresses: () => ['10.9.0.1']
  })
  await fifoAgent.gatherCandidates()
  for (let i = 0; i < MAX_PENDING_ICE_CHECKS + 4; i++) {
    fifoAgent.addRemoteCandidate({ foundation: String(i), component: 1, protocol: 'udp', priority: 1000 + i, address: '10.9.1.1', port: 50000 + i, type: 'host' })
  }
  for (let i = 0; i < MAX_PENDING_ICE_CHECKS + 4; i++) {
    clock.advance(5)
  }
  assert.equal(fifoAgent.pendingCheckCount, MAX_PENDING_ICE_CHECKS)
  const latestStun = decodeStun(fifoSent.at(-1))
  const err400 = encodeStun({
    type: STUN_BINDING_ERROR_RESPONSE,
    transactionId: latestStun.transactionId,
    attributes: { errorCode: { code: 400, reason: 'Bad Request' } },
    integrityKey: 'fifoRemPassword000000000'
  })
  fifoAgent.handlePacket(err400, { address: '10.9.1.1', port: 50010 })
  assert.equal(fifoAgent.pendingCheckCount, MAX_PENDING_ICE_CHECKS - 1)
  fifoAgent[Symbol.dispose]()

  agentA.close()
  agentB.close()
  ctrl1.close()
  ctrl2.close()
  assert.equal(clock.pendingCount(), 0)
})

test('@dgram/rtc seamless full-ICE upgrade with iceServers relays DataChannel over TURN ChannelData across blocked NAT', async () => {
  const clock = createFakeClock(20_000)
  const net = createVirtualNatNetwork()
  // Firewall completely blocks direct peer-to-peer UDP between 10.10.1.1 and 10.20.2.2!
  net.blockDirect('10.10.1.1', '10.20.2.2')
  net.mountStunServer('203.0.113.1', 3478)
  net.mountTurnRelayServer('203.0.113.2', 3478)

  const iceServers = [
    { urls: 'stun:203.0.113.1:3478' },
    { urls: 'turn:203.0.113.2:3478?transport=udp', username: 'turnuser', credential: 'turnsecret' }
  ]

  using pcA = new RTCPeerConnection({
    iceServers,
    iceTransportPolicy: 'relay',
    createSocket: net.createSocketFactory('10.10.1.1'),
    discoverAddresses: () => ['10.10.1.1'],
    timers: clock
  })
  using pcB = new RTCPeerConnection({
    iceServers,
    iceTransportPolicy: 'relay',
    createSocket: net.createSocketFactory('10.20.2.2'),
    discoverAddresses: () => ['10.20.2.2'],
    timers: clock
  })

  const dcA = pcA.createDataChannel('turn-relayed-dc')
  const receivedByB = []
  const receivedByA = []
  pcB.ondatachannel = (ev) => {
    ev.channel.onopen = () => ev.channel.send('pong-over-turn-channeldata')
    ev.channel.onmessage = (m) => receivedByB.push(m.data)
  }
  dcA.onopen = () => dcA.send('ping-over-turn-channeldata')
  dcA.onmessage = (m) => receivedByA.push(m.data)

  const offerPromise = pcA.createOffer()
  await net.drainAsync(clock, 12, 25)
  const offer = await offerPromise
  const parsedOffer = parseSdp(offer.sdp)
  assert.equal(parsedOffer.iceLite, false)
  assert.ok(parsedOffer.candidates.some((c) => c.type === 'relay' && c.address === '203.0.113.2'))

  await pcA.setLocalDescription(offer)
  await pcB.setRemoteDescription(offer)

  const answerPromise = pcB.createAnswer()
  await net.drainAsync(clock, 12, 25)
  const answer = await answerPromise
  assert.equal(parseSdp(answer.sdp).iceLite, false)

  await pcB.setLocalDescription(answer)
  await pcA.setRemoteDescription(answer)

  await net.drainAsync(clock, 40, 25)

  assert.equal(pcA.connectionState, 'connected')
  assert.equal(pcB.connectionState, 'connected')
  assert.deepEqual(receivedByB, ['ping-over-turn-channeldata'])
  assert.deepEqual(receivedByA, ['pong-over-turn-channeldata'])

  pcA.close()
  pcB.close()

  // Also verify full-ICE checklist exhaustion transitions RTCPeerConnection to 'failed'
  const deadPc = new RTCPeerConnection({
    iceMode: 'full',
    createSocket: net.createSocketFactory('10.99.0.1'),
    discoverAddresses: () => ['10.99.0.1'],
    timers: clock
  })
  const peerGhost = new RTCPeerConnection({
    iceMode: 'full',
    createSocket: net.createSocketFactory('10.99.0.2'),
    discoverAddresses: () => ['10.99.0.2'],
    timers: clock
  })
  net.blockDirect('10.99.0.1', '10.99.0.2')
  const oDead = await deadPc.createOffer()
  await deadPc.setLocalDescription(oDead)
  await peerGhost.setRemoteDescription(oDead)
  const aDead = await peerGhost.createAnswer()
  await deadPc.setRemoteDescription(aDead)
  await net.drainAsync(clock, 30, 500)
  assert.equal(deadPc.iceConnectionState, 'failed')
  assert.equal(deadPc.connectionState, 'failed')

  deadPc.close()
  peerGhost.close()
  assert.equal(clock.pendingCount(), 0)
})

test('@dgram/ice peer-reflexive (prflx) symmetric NAT discovery, bind errors, TURN gather failure & FIFO cap', async () => {
  const clock = createFakeClock(50_000)

  // 1. Socket bind failure & close-during-bind + unreachable TURN server resilience
  const bindErrAgent = new IceAgent({
    localUfrag: 'bindErrU',
    localPwd: 'bindErrPassword000000000',
    createSocket: () => {
      const s = new EventEmitter()
      s.close = () => {}
      s.bind = () => queueMicrotask(() => s.emit('error', new Error('EACCES ice bind')))
      return s
    },
    timers: clock
  })
  await assert.rejects(() => bindErrAgent.gatherCandidates(), /EACCES ice bind/)
  bindErrAgent.close()

  let pendingBindCb = null
  const closeDuringBind = new IceAgent({
    localUfrag: 'raceUfrg',
    localPwd: 'racePassword000000000000',
    createSocket: () => {
      const s = new EventEmitter()
      s.close = () => {}
      s.bind = (_p, _a, cb) => { pendingBindCb = cb }
      return s
    },
    timers: clock
  })
  const pBound = closeDuringBind.ensureSocketBound()
  closeDuringBind.close()
  pendingBindCb()
  await pBound

  // Unreachable TURN server fails gracefully while host candidate still gathers
  const turnFailAgent = new IceAgent({
    localUfrag: 'tfUfrag0',
    localPwd: 'tfPassword00000000000000',
    iceServers: [{ urls: 'turn:203.0.113.254:3478', username: 'u', credential: 'p' }],
    rtoMs: 50,
    maxRetransmits: 1,
    createSocket: () => {
      const s = new EventEmitter()
      s.close = () => {}
      s.address = () => ({ address: '10.0.0.5', port: 41111, family: 'IPv4' })
      s.send = () => {}
      s.bind = (_p, _a, cb) => queueMicrotask(() => {
        cb()
        s.emit('error', new Error('post-bind transient'))
      })
      return s
    },
    discoverAddresses: () => ['10.0.0.5'],
    timers: clock
  })
  const tfPromise = turnFailAgent.gatherCandidates()
  await new Promise((resolve) => setImmediate(resolve))
  clock.advance(300)
  await new Promise((resolve) => setImmediate(resolve))
  const tfCands = await tfPromise
  assert.equal(tfCands.length, 1)
  assert.equal(tfCands[0].type, 'host')

  // Duplicate local candidate registration returns false
  assert.equal(turnFailAgent.addLocalCandidate(tfCands[0]), false)

  // 2. Peer-reflexive (prflx) discovery when NAT rewrites ephemeral port + remoteIceLite role upgrade + >64 FIFO cap
  let sockA = null
  let sockB = null
  const prflxA = new IceAgent({
    role: 'controlled',
    localUfrag: 'prfA0000',
    localPwd: 'prfAPassword000000000000',
    createSocket: () => {
      const s = new EventEmitter()
      s.close = () => {}
      s.address = () => ({ address: '10.0.1.1', port: 40001, family: 'IPv4' })
      s.bind = (_p, _a, cb) => queueMicrotask(cb)
      s.send = (bytes) => {
        // Symmetric NAT rewrites A's port 40001 -> 62001 when delivering to B!
        if (sockB) queueMicrotask(() => sockB.emit('message', bytes, { address: '198.51.100.77', port: 62001, family: 'IPv4' }))
      }
      sockA = s
      return s
    },
    discoverAddresses: () => ['10.0.1.1'],
    timers: clock
  })

  const prflxB = new IceAgent({
    role: 'controlled',
    localUfrag: 'prfB0000',
    localPwd: 'prfBPassword000000000000',
    remoteUfrag: 'prfA0000',
    remotePwd: 'prfAPassword000000000000',
    createSocket: () => {
      const s = new EventEmitter()
      s.close = () => {}
      s.address = () => ({ address: '203.0.113.88', port: 50002, family: 'IPv4' })
      s.bind = (_p, _a, cb) => queueMicrotask(cb)
      s.send = (bytes) => {
        if (sockA) queueMicrotask(() => sockA.emit('message', bytes, { address: '203.0.113.88', port: 50002, family: 'IPv4' }))
      }
      sockB = s
      return s
    },
    discoverAddresses: () => ['203.0.113.88'],
    timers: clock
  })

  await prflxA.gatherCandidates()
  await prflxB.gatherCandidates()
  // remoteIceLite upgrades prflxA from 'controlled' to 'controlling' automatically!
  prflxA.setRemoteCredentials({ remoteUfrag: 'prfB0000', remotePwd: 'prfBPassword000000000000', remoteIceLite: true })
  assert.equal(prflxA.role, 'controlling')

  // Only A knows B's address; B does NOT have A's candidate in SDP -> B discovers A as remote prflx, A discovers its own NAT mapping as local prflx!
  prflxA.addRemoteCandidate(prflxB.localCandidates[0])
  for (let i = 0; i < 6; i++) {
    await new Promise((resolve) => setImmediate(resolve))
    clock.advance(25)
  }

  assert.ok(prflxB.remoteCandidates.some((c) => c.type === 'prflx' && c.port === 62001))
  assert.ok(prflxA.localCandidates.some((c) => c.type === 'prflx' && c.port === 62001))
  assert.equal(prflxA.state, 'completed')

  turnFailAgent.close()
  prflxA.close()
  prflxB.close()
  assert.equal(clock.pendingCount(), 0)

  // 3. Additional RFC 8445 edge cases: parseIceServers/formChecklist filters, close-during-gather/bind, forged MI & post-success controlled nomination
  assert.deepEqual(parseIceServers(null), { stunServers: [], turnServers: [] })
  assert.deepEqual(parseIceServers([null, { url: 'stun:203.0.113.5:3478' }, { urls: [123, 'stun:[bad', 'turn:[bad', 'turn:203.0.113.6'] }]), {
    stunServers: [{ address: '203.0.113.5', port: 3478 }],
    turnServers: []
  })
  assert.deepEqual(formChecklist(
    [
      { foundation: '1', protocol: 'tcp', priority: 100, address: '10.0.0.1', port: 5000, type: 'host' },
      { foundation: '2', protocol: 'udp', priority: 100, address: '10.0.0.1', port: 5000, type: 'host' }
    ],
    [
      { foundation: '3', protocol: 'tcp', priority: 100, address: '10.0.0.2', port: 5000, type: 'host' },
      { foundation: '4', protocol: 'udp', priority: 100, address: '2001:db8::1', port: 5000, type: 'host' }
    ],
    true
  ), [])

  assert.throws(() => new IceAgent({ role: 'controlling' }), /TypeError/)
  assert.throws(() => new IceAgent({ role: 'bogus', localUfrag: 'u', localPwd: 'p' }), /TypeError/)

  let lateIceBind = null
  let lateIceClosed = false
  const raceIce = new IceAgent({
    localUfrag: 'raceUfr0',
    localPwd: 'racePwd00000000000000000',
    createSocket: () => {
      const s = new EventEmitter()
      s.bind = (_p, _a, cb) => { lateIceBind = cb }
      s.close = () => { lateIceClosed = true; throw new Error('close err') }
      return s
    },
    timers: clock
  })
  const gatherRace = raceIce.gatherCandidates()
  raceIce.close()
  lateIceBind()
  assert.deepEqual(await gatherRace, [])
  assert.equal(lateIceClosed, true)

  // Close while STUN gather is in flight rejects pending gather cleanly
  const hangGather = new IceAgent({
    localUfrag: 'hangUfr0',
    localPwd: 'hangPwd00000000000000000',
    iceServers: [{ urls: 'stun:203.0.113.250:3478' }],
    createSocket: () => {
      const s = new EventEmitter()
      s.bind = (_p, _a, cb) => queueMicrotask(cb)
      s.address = () => ({ address: '10.0.9.1', port: 44444, family: 'IPv4' })
      s.send = () => {}
      s.close = () => {}
      return s
    },
    discoverAddresses: () => ['10.0.9.1'],
    timers: clock
  })
  const hangP = hangGather.gatherCandidates()
  await new Promise((resolve) => setImmediate(resolve))
  hangGather.setRole('controlling')
  hangGather.setRole('invalid-role')
  hangGather.addRemoteCandidate(null)
  hangGather.addRemoteCandidate({ protocol: 'tcp', address: '10.0.9.2', port: 9000 })
  hangGather.selectedPeer = { address: '10.0.9.2', port: 9000 }
  hangGather.sendToPeer(new Uint8Array([1, 2, 3]))
  // Forged MI on STUN Binding Request is rejected
  const forgedReq = encodeStun({
    type: STUN_BINDING_REQUEST,
    attributes: { username: 'hangUfr0:rem' },
    integrityKey: 'wrongPassword00000000000'
  })
  assert.equal(hangGather.handlePacket(forgedReq, { address: '10.0.9.2', port: 9000 }), null)
  assert.equal(hangGather.handlePacket(encodeStun({ type: STUN_BINDING_REQUEST }), { address: '10.0.9.2', port: 9000 }), null)
  hangGather.close()
  hangGather.close()
  await hangP
  assert.equal(hangGather.handlePacket(forgedReq, { address: '10.0.9.2', port: 9000 }), null)

  // Default timers + external socket ownership + minimal remote candidate defaults + frozen foundation unfreezing + unknown/forged responses
  const extSock = new EventEmitter()
  extSock.send = () => {}
  const extAgent = new IceAgent({ localUfrag: 'extUfrag', localPwd: 'extPassword0000000000000', socket: extSock })
  await extAgent.ensureSocketBound()
  extAgent.addLocalCandidate({ foundation: 'f1', component: 1, protocol: 'udp', priority: 2000, address: '10.8.0.1', port: 4000, type: 'host' })
  extAgent.addLocalCandidate({ foundation: 'f6', component: 1, protocol: 'udp', priority: 1900, address: '2001:db8::1', port: 4000, type: 'host' })
  extAgent.addRemoteCandidate({ address: '10.8.0.2', port: 5000 })
  extAgent.addRemoteCandidate({ foundation: '1', address: '10.8.0.3', port: 5001 })
  extAgent.addRemoteCandidate({ foundation: 'v6', address: '2001:db8::2', port: 5002 })
  // Unknown txId and forged MI BindingResponse / ErrorResponse are ignored
  assert.equal(extAgent.handlePacket(encodeStun({ type: STUN_BINDING_RESPONSE }), { address: '10.8.0.2', port: 5000 }), null)
  assert.equal(extAgent.handlePacket(encodeStun({ type: STUN_BINDING_ERROR_RESPONSE, attributes: { errorCode: { code: 400 } } }), { address: '10.8.0.2', port: 5000 }), null)
  // Incoming BindingRequest without PRIORITY attribute synthesizes prflx default priority
  const noPrioReq = encodeStun({
    type: STUN_BINDING_REQUEST,
    attributes: { username: 'extUfrag:peerUfr' },
    integrityKey: 'extPassword0000000000000'
  })
  assert.ok(extAgent.handlePacket(noPrioReq, { address: '10.8.0.9', port: 5999 }))
  extAgent.close()

  // Frozen foundation unfreezing in paceTick when primary pair times out
  const fzAgent = new IceAgent({
    localUfrag: 'fzUfrag0',
    localPwd: 'fzPassword00000000000000',
    remoteUfrag: 'fzRem000',
    remotePwd: 'fzRemPassword00000000000',
    taMs: 10,
    rtoMs: 20,
    maxRetransmits: 0,
    socket: extSock,
    timers: clock
  })
  fzAgent.sendUdp(new Uint8Array([0]), '10.8.0.2', 5000)
  fzAgent.addLocalCandidate({ foundation: 'f1', component: 1, protocol: 'udp', priority: 2000, address: '10.8.0.1', port: 4000, type: 'host' })
  fzAgent.addRemoteCandidate({ foundation: 'same', address: '10.8.0.2', port: 5000, priority: 2000 })
  fzAgent.addRemoteCandidate({ foundation: 'same', address: '10.8.0.3', port: 5001, priority: 1000 })
  clock.advance(25)
  assert.equal(fzAgent.checklist[0].state, 'failed')
  assert.equal(fzAgent.checklist[1].state, 'in-progress')
  fzAgent.close()

  // Bound socket IP family filtering: udp4 drops IPv6 & .local mDNS (both pre-bind and post-bind); udp6 drops IPv4
  using v4Agent = new IceAgent({
    localUfrag: 'v4Ufrag0',
    localPwd: 'v4Password00000000000000',
    createSocket: () => {
      const s = new EventEmitter()
      s.type = 'udp4'
      s.bind = (_p, _a, cb) => queueMicrotask(cb)
      s.address = () => ({ address: '0.0.0.0', port: 42000, family: 'IPv4' })
      s.send = () => {}
      s.close = () => {}
      return s
    },
    discoverAddresses: () => ['127.0.0.1'],
    timers: clock
  })
  // Pre-bind IPv6 and mDNS remote candidates added before socket binds
  v4Agent.addRemoteCandidate({ address: '2001:db8::99', port: 5000 })
  v4Agent.addRemoteCandidate({ address: 'obfuscated.local', port: 5000 })
  v4Agent.addRemoteCandidate({ address: '127.0.0.1', port: 5001 })
  await v4Agent.gatherCandidates()
  // Post-bind IPv6 candidate on udp4 socket is ignored immediately
  v4Agent.addRemoteCandidate({ address: '::1', port: 5002 })
  assert.equal(v4Agent.remoteCandidates.length, 1)
  assert.equal(v4Agent.remoteCandidates[0].address, '127.0.0.1')

  const v6Sock = Object.assign(new EventEmitter(), { type: 'udp6', send: () => {}, close: () => {} })
  using v6Agent = new IceAgent({ localUfrag: 'v6Ufrag0', localPwd: 'v6Password00000000000000', socket: v6Sock, timers: clock })
  v6Agent.addRemoteCandidate({ address: '127.0.0.1', port: 5000 })
  v6Agent.addRemoteCandidate({ address: '2001:db8::1', port: 5000 })
  assert.equal(v6Agent.remoteCandidates.length, 1)
  assert.equal(v6Agent.remoteCandidates[0].address, '2001:db8::1')

  // Additional deterministic edge coverage across gather.js, checks.js, agent.js, and candidate.js:
  // 1) getSocketFamily, parseIceServers, normalizeRemoteCandidate & formChecklist relay-replacement branches
  assert.equal(getSocketFamily(null), null)
  assert.equal(getSocketFamily({ address: () => ({ family: 'IPv6' }) }), 'IPv6')
  assert.equal(getSocketFamily({ address: () => null, type: 'udp4' }), 'IPv4')
  assert.equal(getSocketFamily({}), null)
  assert.deepEqual(parseIceServers([{ urls: 123 }, { urls: [null, 'stun:127.0.0.1:3478'] }]).stunServers.length, 1)
  assert.equal(normalizeRemoteCandidate({ address: 123, port: 5000 }), null)
  const relayUpgrade = formChecklist(
    [
      { foundation: 'h1', priority: 100, address: '203.0.113.50', port: 50000, type: 'srflx', baseAddress: '203.0.113.50', basePort: 50000 },
      { foundation: 'r1', priority: 10, address: '203.0.113.50', port: 50000, type: 'relay', baseAddress: '203.0.113.50', basePort: 50000 }
    ],
    [{ foundation: 'rem', priority: 100, address: '198.51.100.2', port: 6000, type: 'host' }],
    true
  )
  assert.equal(relayUpgrade[0].local.type, 'relay')

  // 2) True frozen pair unfreezing in #paceTick (lines 214-216) when both same-foundation pairs exist before startChecks()
  const fz2 = new IceAgent({
    localUfrag: 'fz2Loc00',
    localPwd: 'fz2LocPwd000000000000000',
    taMs: 10,
    rtoMs: 100,
    socket: extSock,
    timers: clock
  })
  fz2.remoteCandidates.push(
    { foundation: 'same', component: 1, protocol: 'udp', priority: 2000, address: '10.8.0.2', port: 5000, type: 'host' },
    { foundation: 'same', component: 1, protocol: 'udp', priority: 1000, address: '10.8.0.3', port: 5001, type: 'host' }
  )
  fz2.addLocalCandidate({ foundation: 'f1', component: 1, protocol: 'udp', priority: 2000, address: '10.8.0.1', port: 4000, type: 'host' })
  fz2.setRemoteCredentials({ remoteUfrag: 'fz2Rem00', remotePwd: 'fz2RemPwd000000000000000' })
  // Tick 1 put pair[0] in-progress while pair[1] remained 'frozen'; advancing taMs=10 unfreezes pair[1] in #paceTick!
  assert.equal(fz2.checklist[0].state, 'in-progress')
  assert.equal(fz2.checklist[1].state, 'frozen')
  clock.advance(10)
  assert.equal(fz2.checklist[1].state, 'in-progress')
  fz2.close()
  fz2.startChecks() // no-op when closed

  // 3) Direct 487 Role Conflict error responses (both directions while agent.role === check.sentRole),
  //    forged MI on check response, non-487 error response clearing nominatingPair, & foundation unfreezing on BindingResponse
  for (const startRole of ['controlling', 'controlled']) {
    let lastCheckWire = null
    const rcSock = Object.assign(new EventEmitter(), {
      send: (bytes) => { lastCheckWire = bytes },
      close: () => {}
    })
    using rcAgent = new IceAgent({
      role: startRole,
      localUfrag: 'rcLocUfr',
      localPwd: 'rcLocPassword00000000000',
      remoteUfrag: 'rcRemUfr',
      remotePwd: 'rcRemPassword00000000000',
      socket: rcSock,
      timers: clock
    })
    rcAgent.remoteCandidates.push(
      { foundation: 'same', component: 1, protocol: 'udp', priority: 2000, address: '10.9.0.2', port: 5000, type: 'host' },
      { foundation: 'same', component: 1, protocol: 'udp', priority: 1000, address: '10.9.0.3', port: 5001, type: 'host' },
      { foundation: 'other', component: 1, protocol: 'udp', priority: 500, address: '10.9.0.4', port: 5002, type: 'host' }
    )
    rcAgent.addLocalCandidate({ foundation: 'f1', component: 1, protocol: 'udp', priority: 2000, address: '10.9.0.1', port: 4000, type: 'host' })
    // Make pair for 'other' frozen too so BindingResponse tests both matching & non-matching frozen foundations!
    rcAgent.setRemoteCredentials({ remoteUfrag: 'rcRemUfr', remotePwd: 'rcRemPassword00000000000' })
    rcAgent.checklist[2].state = 'frozen'

    const sentDec = decodeStun(lastCheckWire)
    // Forged MI response for active txId is rejected by consumePendingCheck
    assert.equal(rcAgent.handlePacket(encodeStun({
      type: STUN_BINDING_RESPONSE,
      transactionId: sentDec.transactionId,
      integrityKey: 'wrongRemotePassword00000',
      fingerprint: true
    }), { address: '10.9.0.2', port: 5000 }), null)

    // Genuine 487 Role Conflict flips agent.role inside handleErrorResponse (lines 187-188)!
    rcAgent.handlePacket(encodeStun({
      type: STUN_BINDING_ERROR_RESPONSE,
      transactionId: sentDec.transactionId,
      attributes: { errorCode: { code: 487, reason: 'Role Conflict' } },
      integrityKey: 'rcRemPassword00000000000',
      fingerprint: true
    }), { address: '10.9.0.2', port: 5000 })
    assert.equal(rcAgent.role, startRole === 'controlling' ? 'controlled' : 'controlling')

    // Complete the re-queued check -> unfreezes 'same' foundation pair, leaves 'other' frozen, and if controlling sends nominating check
    const retriedDec = decodeStun(lastCheckWire)
    rcAgent.handlePacket(encodeStun({
      type: STUN_BINDING_RESPONSE,
      transactionId: retriedDec.transactionId,
      attributes: { xorMappedAddress: { address: '10.9.0.1', port: 4000 } },
      integrityKey: 'rcRemPassword00000000000',
      fingerprint: true
    }), { address: '10.9.0.2', port: 5000 })
    assert.equal(rcAgent.checklist.find((p) => p.remote.port === 5001).state, 'waiting')

    if (rcAgent.role === 'controlling') {
      // Fail the nominating check with a non-487 error (400) so clearNominatingIf clears #nominatingPair!
      const nomDec = decodeStun(lastCheckWire)
      rcAgent.handlePacket(encodeStun({
        type: STUN_BINDING_ERROR_RESPONSE,
        transactionId: nomDec.transactionId,
        attributes: { errorCode: { code: 400, reason: 'Bad Request' } },
        integrityKey: 'rcRemPassword00000000000',
        fingerprint: true
      }), { address: '10.9.0.2', port: 5000 })
    }
  }

  // 4) Close-during-TURN-allocate (gather.js lines 173-175), TURN allocate without mappedAddress,
  //    STUN gather response without xorMappedAddress, empty discoverAddresses, TURN channel-bind failure (.catch) & viaTurn role conflict
  for (const closeDuringTurn of [true, false]) {
    let sockIdx = 0
    let turnAllocatedHook = null
    const turnGatherAgent = new IceAgent({
      localUfrag: 'tgLocUfr',
      localPwd: 'tgLocPassword00000000000',
      tieBreaker: 999n,
      iceServers: [
        { urls: 'stun:203.0.113.1:3478' },
        { urls: 'turn:203.0.113.2:3478', username: 'alice', credential: 'pw' }
      ],
      discoverAddresses: () => [],
      timers: clock,
      createSocket: () => {
        const idx = sockIdx++
        const s = new EventEmitter()
        s.bind = (_p, _a, cb) => queueMicrotask(cb)
        s.address = () => ({ address: '0.0.0.0', port: 45000 + idx, family: 'IPv4' })
        s.close = () => { throw new Error('close ignored') }
        s.send = (bytes, port) => {
          if (port === 3478 && idx === 0) {
            // STUN gather response WITHOUT xorMappedAddress
            const req = decodeStun(bytes)
            queueMicrotask(() => s.emit('message', encodeStun({ type: STUN_BINDING_RESPONSE, transactionId: req.transactionId }), { address: '203.0.113.1', port: 3478 }))
          } else if (idx > 0) {
            const msg = decodeTurnMessage(bytes)
            if (msg && msg.type === TURN_ALLOCATE_REQUEST) {
              queueMicrotask(() => {
                // Allocate response WITHOUT xorMappedAddress (tests mappedAddress fallback in gather.js:176-177)
                s.emit('message', encodeTurnMessage({
                  type: TURN_ALLOCATE_RESPONSE,
                  transactionId: msg.transactionId,
                  attributes: { xorRelayedAddress: { address: '203.0.113.99', port: 55000 }, lifetime: 60 }
                }))
                if (turnAllocatedHook) turnAllocatedHook()
              })
            } else if (msg && msg.type === TURN_CHANNEL_BIND_REQUEST) {
              // Fail ChannelBind with 403 to cover checks.js line 39 `.catch(() => {})`!
              queueMicrotask(() => {
                s.emit('message', encodeTurnMessage({
                  type: 0x0119,
                  transactionId: msg.transactionId,
                  attributes: { errorCode: { code: 403, reason: 'Forbidden' } }
                }))
              })
            }
          }
        }
        return s
      }
    })
    if (closeDuringTurn) {
      turnAllocatedHook = () => turnGatherAgent.close()
      await turnGatherAgent.gatherCandidates()
      assert.equal(turnGatherAgent.state, 'closed')
    } else {
      const cands = await turnGatherAgent.gatherCandidates()
      assert.equal(cands.length, 1)
      assert.equal(cands[0].raddr, '127.0.0.1')
      // Add a high-priority host candidate so checklist checks host pair (getRelayTurn -> null) before relay pair!
      turnGatherAgent.addLocalCandidate({ foundation: 'h1', component: 1, protocol: 'udp', priority: computeIcePriority('host'), address: '127.0.0.1', port: 45000, type: 'host' })
      turnGatherAgent.setRemoteCredentials({ remoteUfrag: 'remU', remotePwd: 'remPassword0000000000000' })
      turnGatherAgent.addRemoteCandidate({ address: '198.51.100.77', port: 7777 })
      const turn = turnGatherAgent.turnClients[0]
      // Role conflict over viaTurn (controlling agent with tieBreaker 999n >= peer 100n) -> replyRoleConflict viaTurn!
      const conflictReq = encodeStun({
        type: STUN_BINDING_REQUEST,
        attributes: { username: 'tgLocUfr:remU', iceControlling: 100n },
        integrityKey: 'tgLocPassword00000000000',
        fingerprint: true
      })
      assert.ok(turnGatherAgent.handlePacket(conflictReq, { address: '198.51.100.77', port: 7777 }, turn))
      // Valid request viaTurn (hits getRelayTurn returning null for host pair and matching relay pair!)
      const okViaTurn = encodeStun({
        type: STUN_BINDING_REQUEST,
        attributes: { username: 'tgLocUfr:remU', iceControlled: 100n, useCandidate: true },
        integrityKey: 'tgLocPassword00000000000',
        fingerprint: true
      })
      assert.ok(turnGatherAgent.handlePacket(okViaTurn, { address: '198.51.100.77', port: 7777 }, turn))
      // Back-to-back transmitOnPair over relay exercises concurrent bindingPromises dedup + failed ChannelBind .catch()!
      const relayPair = turnGatherAgent.checklist.find((p) => p.local.type === 'relay')
      turnGatherAgent.nominatedPair = relayPair
      turnGatherAgent.sendToPeer(new Uint8Array([1, 2]))
      turnGatherAgent.sendToPeer(new Uint8Array([3, 4]))
      await new Promise((resolve) => setImmediate(resolve))
      turnGatherAgent.close()
      // Post-close guards on transmitOnPair, sendConnectivityCheck & sendUdp
      transmitOnPair({ agent: turnGatherAgent, bindingPromises: new Map() }, relayPair, new Uint8Array([1]))
      sendConnectivityCheck({ agent: turnGatherAgent, pendingChecks: new Map() }, relayPair, false)
      turnGatherAgent.sendUdp(new Uint8Array([1]), '127.0.0.1', 9000)
    }
  }

  // IPv6 pair selection, bindIceSocket close-throw error guard, checklist maxPairs eviction resolvePair fallback,
  // direct BindingResponse same-vs-different frozen foundation unfreezing, & post-completed error response paceTick stop
  await assert.rejects(() => bindIceSocket(() => {
    const s = new EventEmitter()
    s.close = () => { throw new Error('close boom') }
    s.bind = () => queueMicrotask(() => s.emit('error', new Error('bind boom')))
    return s
  }, () => {}), /bind boom/)

  let v6SentCnt = 0
  let v6LastWire = null
  const throwSock = Object.assign(new EventEmitter(), {
    type: 'udp6',
    send: (bytes) => {
      v6LastWire = bytes
      if (v6SentCnt++ === 0) throw new Error('EHOSTUNREACH')
    },
    close: () => {}
  })
  using v6Sel = new IceAgent({
    role: 'controlled',
    localUfrag: 'v6SelLoc',
    localPwd: 'v6SelLocPwd0000000000000',
    remoteUfrag: 'v6SelRem',
    remotePwd: 'v6SelRemPwd0000000000000',
    socket: throwSock,
    timers: clock
  })
  v6Sel.addLocalCandidate({ foundation: 'v6h', component: 1, protocol: 'udp', priority: 2000, address: '2001:db8::1', port: 4000, type: 'host' })
  v6Sel.addRemoteCandidate({ foundation: 'v6r', address: '2001:db8::2', port: 5000 })
  v6Sel.handlePacket(encodeStun({
    type: STUN_BINDING_REQUEST,
    attributes: { username: 'v6SelLoc:v6SelRem', iceControlling: 1n, useCandidate: true },
    integrityKey: 'v6SelLocPwd0000000000000',
    fingerprint: true
  }), { address: '2001:db8::2', port: 5000, family: 'IPv6' })
  // Complete triggered outbound check on v6Sel so selectPair runs on IPv6 remote candidate!
  clock.advance(200) // retransmit v6 check (v6SentCnt === 1 succeeds!)
  const v6CheckTx = decodeStun(v6LastWire).transactionId
  v6Sel.handlePacket(encodeStun({
    type: STUN_BINDING_RESPONSE,
    transactionId: v6CheckTx,
    attributes: { xorMappedAddress: { address: '2001:db8::1', port: 4000 } },
    integrityKey: 'v6SelRemPwd0000000000000',
    fingerprint: true
  }), { address: '2001:db8::2', port: 5000, family: 'IPv6' })
  assert.equal(v6Sel.selectedPeer.family, 'IPv6')

  // Direct BindingResponse with frozen same-foundation & frozen different-foundation pairs, plus late error after completed + resolvePair fallback
  const multiWires = []
  const multiSock = Object.assign(new EventEmitter(), {
    send: (bytes) => multiWires.push(bytes),
    close: () => {}
  })
  using multiIce = new IceAgent({
    role: 'controlling',
    aggressiveNomination: true,
    localUfrag: 'mLocUfr0',
    localPwd: 'mLocPassword000000000000',
    remoteUfrag: 'mRemUfr0',
    remotePwd: 'mRemPassword000000000000',
    taMs: 10,
    socket: multiSock,
    timers: clock
  })
  multiIce.remoteCandidates.push(
    { foundation: 'fA', component: 1, protocol: 'udp', priority: 4000, address: '10.7.0.2', port: 5000, type: 'host' },
    { foundation: 'fA', component: 1, protocol: 'udp', priority: 3000, address: '10.7.0.3', port: 5001, type: 'host' },
    { foundation: 'fB', component: 1, protocol: 'udp', priority: 2000, address: '10.7.0.4', port: 5002, type: 'host' },
    { foundation: 'fB', component: 1, protocol: 'udp', priority: 1000, address: '10.7.0.5', port: 5003, type: 'host' }
  )
  multiIce.addLocalCandidate({ foundation: 'L1', component: 1, protocol: 'udp', priority: 5000, address: '10.7.0.1', port: 4000, type: 'host' })
  multiIce.startChecks() // starts check #1 on port 5000 (fA), while port 5001 (fA) & port 5003 (fB) remain frozen!
  clock.advance(10) // starts check #2 on port 5002 (fB)
  assert.equal(multiIce.checklist[1].state, 'frozen')
  assert.equal(multiIce.checklist[3].state, 'frozen')
  // Succeed check #1 (aggressiveNomination -> state becomes 'completed', unfreezing port 5001 'fA' while skipping port 5003 'fB'!)
  const tx1 = decodeStun(multiWires[0]).transactionId
  multiIce.handlePacket(encodeStun({
    type: STUN_BINDING_RESPONSE,
    transactionId: tx1,
    attributes: { xorMappedAddress: { address: '10.7.0.1', port: 4000 } },
    integrityKey: 'mRemPassword000000000000',
    fingerprint: true
  }), { address: '10.7.0.2', port: 5000 })
  assert.equal(multiIce.checklist[1].state, 'waiting')
  assert.equal(multiIce.checklist[3].state, 'frozen')
  assert.equal(multiIce.state, 'completed')
  // Evict check #2's pair from checklist (simulating maxPairs pruning) and deliver 400 Error Response while state === 'completed'
  // -> exercises both resolvePair `|| pair` fallback (checks.js:15) AND `#paceTick` `state === 'completed'` return (agent.js:203)!
  multiIce.checklist.length = 1
  const tx2 = decodeStun(multiWires[1]).transactionId
  multiIce.handlePacket(encodeStun({
    type: STUN_BINDING_ERROR_RESPONSE,
    transactionId: tx2,
    attributes: { errorCode: { code: 400, reason: 'Bad Request' } },
    integrityKey: 'mRemPassword000000000000',
    fingerprint: true
  }), { address: '10.7.0.4', port: 5002 })
})
