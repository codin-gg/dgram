import assert from 'node:assert/strict'
import { Buffer } from 'node:buffer'
import { test, fuzz, wrap } from 'yieldx'
import { DtlsSession, generateSelfSignedCertificate } from '@dgram/dtls'
import { IceAgent, MAX_PENDING_ICE_CHECKS, computeFoundation, computeIcePriority } from '@dgram/ice'
import {
  PPID_DCEP,
  SctpAssociation,
  decodeDcepMessage,
  decodeUserPayload,
  encodeDataChannelOpen,
  encodeUserPayload
} from '@dgram/sctp'
import { createFakeClock, createPrng, makeSeeds } from './prng.js'

const CLIENT_CERT = generateSelfSignedCertificate()
const SERVER_CERT = generateSelfSignedCertificate()

function createChaosHarness (seed, clock) {
  const rng = createPrng(seed)
  const lossRate = 0.10 + rng.nextFloat() * 0.25 // 10% - 35% packet loss
  const dupRate = 0.05 + rng.nextFloat() * 0.20 // 5% - 25% duplicates
  const reorderRate = 0.15 + rng.nextFloat() * 0.35 // 15% - 50% out-of-order delay
  const queue = []
  let chaosEnabled = true

  function send (target, rawPkt) {
    const copy = new Uint8Array(rawPkt)
    if (!chaosEnabled) {
      queue.push({ due: clock.now(), target, pkt: copy })
      return
    }

    if (rng.bool(lossRate)) {
      return
    }

    const delay = rng.bool(reorderRate) ? rng.int(5, 75) : rng.int(0, 4)
    queue.push({ due: clock.now() + delay, target, pkt: copy })

    if (rng.bool(dupRate)) {
      const dupDelay = delay + rng.int(1, 55)
      queue.push({ due: clock.now() + dupDelay, target, pkt: new Uint8Array(copy) })
    }
  }

  function drainReady () {
    let delivered = 0
    let guard = 0
    while (guard++ < 5000) {
      const now = clock.now()
      const readyIndices = []
      for (let i = 0; i < queue.length; i++) {
        if (queue[i].due <= now) readyIndices.push(i)
      }
      if (readyIndices.length === 0) break

      // Shuffle simultaneously ready packets to maximize out-of-order arrival permutations
      if (readyIndices.length > 1) rng.shuffle(readyIndices)
      const pickedIdx = readyIndices[0]
      const [item] = queue.splice(pickedIdx, 1)
      item.target.handlePacket(item.pkt)
      delivered++
    }
    return delivered
  }

  function nextPacketDelay () {
    if (queue.length === 0) return null
    let earliest = Infinity
    for (const item of queue) {
      if (item.due < earliest) earliest = item.due
    }
    return Math.max(1, earliest - clock.now())
  }

  function stepSimulation (defaultJumpMs = 150) {
    drainReady()
    const pktDelay = nextPacketDelay()
    const timerDelay = clock.nextDueDelay()
    let jump = defaultJumpMs
    if (pktDelay !== null && timerDelay !== null) {
      jump = Math.min(pktDelay, timerDelay)
    } else if (pktDelay !== null) {
      jump = pktDelay
    } else if (timerDelay !== null) {
      jump = timerDelay
    }
    // Add deterministic fake-clock RTO jitter jumps
    if (rng.bool(0.25)) {
      jump += rng.int(1, 45)
    }
    clock.advance(jump)
    drainReady()
  }

  return {
    rng,
    lossRate,
    queue,
    send,
    drainReady,
    stepSimulation,
    setChaos (enabled) {
      chaosEnabled = enabled
    }
  }
}

const withChaosContext = (tests) => wrap(
  tests,
  () => {
    const clock = createFakeClock(1000)
    const disposers = []
    return {
      clock,
      registerTeardown (fn) {
        disposers.push(fn)
      },
      _disposers: disposers
    }
  },
  ({ clock, _disposers }) => {
    for (let i = _disposers.length - 1; i >= 0; i--) {
      _disposers[i]()
    }
    assert.equal(clock.pendingCount(), 0, 'Expected zero leaked fake timers after lexical teardown')
  }
)

export default function * chaosFuzzSuite () {
  const dtlsSeeds = makeSeeds(110, 0xd715c4a0)
  const sctpSeeds = makeSeeds(110, 0x5c79c4a0)
  const iceSeeds = makeSeeds(80, 0x1ce0c4a0)

  yield test`@dgram/dtls 110 seeded adversarial chaos permutations (10-35% loss, dup, reorder, RTO jumps)`(function * () {
    yield * withChaosContext(
      fuzz(
        dtlsSeeds,
        (seed) => `dtls chaos handshake convergence seed=0x${seed.toString(16)}`,
        (seed, { clock, registerTeardown }) => {
          const net = createChaosHarness(seed, clock)
          const mtu = net.rng.pick([220, 340, 520, 800, 1000])
          const rto = net.rng.pick([200, 300, 400])

          let server = null
          const client = new DtlsSession({
            role: 'client',
            certificate: CLIENT_CERT,
            remoteFingerprint: SERVER_CERT.fingerprint,
            mtu,
            retransmitTimeoutMs: rto,
            maxRetransmits: 18,
            timers: clock,
            sendPacket: (pkt) => net.send(server, pkt)
          })

          server = new DtlsSession({
            role: 'server',
            certificate: SERVER_CERT,
            remoteFingerprint: CLIENT_CERT.fingerprint,
            mtu,
            retransmitTimeoutMs: rto,
            maxRetransmits: 18,
            timers: clock,
            sendPacket: (pkt) => net.send(client, pkt)
          })

          registerTeardown(() => {
            net.queue.length = 0
            client.close()
            server.close()
          })

          let clientErr = null
          let serverErr = null
          client.on('error', (err) => { clientErr = err })
          server.on('error', (err) => { serverErr = err })

          client.start()
          net.drainReady()

          for (let tick = 0; tick < 400 && (client.state !== 'connected' || server.state !== 'connected'); tick++) {
            net.stepSimulation(rto)
            if (clientErr || serverErr) break
          }

          assert.equal(clientErr, null, `DTLS client failed under seed=0x${seed.toString(16)}: ${clientErr?.message}`)
          assert.equal(serverErr, null, `DTLS server failed under seed=0x${seed.toString(16)}: ${serverErr?.message}`)
          assert.equal(client.state, 'connected', `DTLS client did not converge under seed=0x${seed.toString(16)}`)
          assert.equal(server.state, 'connected', `DTLS server did not converge under seed=0x${seed.toString(16)}`)
          assert.equal(clock.pendingCount(), 0, `DTLS leaked handshake timers under seed=0x${seed.toString(16)}`)

          // Drain any delayed duplicate handshake packets still in transit and verify encrypted bidirectional data
          net.setChaos(false)
          clock.advance(200)
          net.drainReady()
          assert.equal(clock.pendingCount(), 0)

          const serverInbox = []
          const clientInbox = []
          server.on('message', (m) => serverInbox.push(Buffer.from(m).toString('utf8')))
          client.on('message', (m) => clientInbox.push(Buffer.from(m).toString('utf8')))

          client.send(Buffer.from(`c2s-${seed.toString(16)}`))
          server.send(Buffer.from(`s2c-${seed.toString(16)}`))
          net.drainReady()

          assert.deepEqual(serverInbox, [`c2s-${seed.toString(16)}`])
          assert.deepEqual(clientInbox, [`s2c-${seed.toString(16)}`])
        }
      )
    )
  })

  yield test`@dgram/sctp 110 seeded adversarial chaos permutations (multi-stream, fragmentation & stream reset)`(function * () {
    yield * withChaosContext(
      fuzz(
        sctpSeeds,
        (seed) => `sctp chaos multi-stream + fragmentation + reset seed=0x${seed.toString(16)}`,
        (seed, { clock, registerTeardown }) => {
          const net = createChaosHarness(seed, clock)
          const maxPayloadSize = net.rng.pick([256, 384, 512, 768])
          const rtoMs = net.rng.pick([120, 180, 240])

          let server = null
          const client = new SctpAssociation({
            isDtlsClient: true,
            maxPayloadSize,
            rtoMs,
            maxRetransmits: 18,
            timers: clock,
            sendPacket: (pkt) => net.send(server, pkt)
          })

          server = new SctpAssociation({
            isDtlsClient: false,
            maxPayloadSize,
            rtoMs,
            maxRetransmits: 18,
            timers: clock,
            sendPacket: (pkt) => net.send(client, pkt)
          })

          registerTeardown(() => {
            net.queue.length = 0
            client.close()
            server.close()
          })

          let clientErr = null
          let serverErr = null
          client.on('error', (err) => { clientErr = err })
          server.on('error', (err) => { serverErr = err })

          const s0 = client.allocateStreamId() // 0 (even)
          const s2 = client.allocateStreamId() // 2 (even, unordered)
          const s1 = server.allocateStreamId() // 1 (odd)
          const s3 = server.allocateStreamId() // 3 (odd, unordered)

          const serverReceived = new Map([[s0, []], [s2, []]])
          const clientReceived = new Map([[s1, []], [s3, []]])
          const resets = []

          server.on('message', (m) => {
            const list = serverReceived.get(m.streamId)
            if (list) list.push(m)
          })
          client.on('message', (m) => {
            const list = clientReceived.get(m.streamId)
            if (list) list.push(m)
          })
          server.on('streamreset', (sid) => resets.push(`S:${sid}`))
          client.on('streamreset', (sid) => resets.push(`C:${sid}`))

          // Phase 1: 4-way handshake under 10-35% packet loss, duplicates & reordering
          client.start()
          net.drainReady()
          for (let tick = 0; tick < 300 && (client.state !== 'established' || server.state !== 'established'); tick++) {
            net.stepSimulation(rtoMs)
            if (clientErr || serverErr) break
          }
          assert.equal(clientErr, null)
          assert.equal(serverErr, null)
          assert.equal(client.state, 'established')
          assert.equal(server.state, 'established')

          // Phase 2: Multi-stream fragmented binary + UTF-8 + DCEP + unordered + immediate stream resets
          const bigClientBin = net.rng.bytes(net.rng.int(1800, 4600))
          const bigServerStr = `🚀-chaos-${seed.toString(16)}-`.repeat(net.rng.int(80, 160))

          client.sendMessage(s0, PPID_DCEP, encodeDataChannelOpen({ label: 'c-primary' }), { ordered: true, userByteLength: 0 })
          const cStr = encodeUserPayload(`hello-ordered-${seed}`)
          client.sendMessage(s0, cStr.ppid, cStr.payload, { ordered: true })
          const cBin = encodeUserPayload(bigClientBin)
          client.sendMessage(s0, cBin.ppid, cBin.payload, { ordered: true })
          const cUnord = encodeUserPayload('client-unordered-burst')
          client.sendMessage(s2, cUnord.ppid, cUnord.payload, { ordered: false })

          const sBig = encodeUserPayload(bigServerStr)
          server.sendMessage(s1, sBig.ppid, sBig.payload, { ordered: true })
          const sEmpty = encodeUserPayload('')
          server.sendMessage(s1, sEmpty.ppid, sEmpty.payload, { ordered: true, userByteLength: 0 })
          const sUnord = encodeUserPayload(new Uint8Array([0xde, 0xad, 0xbe, 0xef]))
          server.sendMessage(s3, sUnord.ppid, sUnord.payload, { ordered: false })

          // Trigger concurrent RFC 6525 stream resets while fragmented DATA chunks are still in flight!
          client.resetStream(s0)
          server.resetStream(s1)
          net.drainReady()

          const isConverged = () => (
            serverReceived.get(s0).length === 3 &&
            serverReceived.get(s2).length === 1 &&
            clientReceived.get(s1).length === 2 &&
            clientReceived.get(s3).length === 1 &&
            resets.length === 4 &&
            client.getBufferedAmount(s0) === 0 &&
            server.getBufferedAmount(s1) === 0 &&
            clock.pendingCount() === 0
          )

          for (let tick = 0; tick < 600 && !isConverged(); tick++) {
            net.stepSimulation(rtoMs)
            if (clientErr || serverErr) break
          }

          assert.equal(clientErr, null, `SCTP client failed under seed=0x${seed.toString(16)}: ${clientErr?.message}`)
          assert.equal(serverErr, null, `SCTP server failed under seed=0x${seed.toString(16)}: ${serverErr?.message}`)
          assert.equal(isConverged(), true, `SCTP failed to converge under seed=0x${seed.toString(16)} (resets=${resets.join(',')}, pendingTimers=${clock.pendingCount()})`)

          const s0Msgs = serverReceived.get(s0)
          assert.equal(decodeDcepMessage(s0Msgs[0].payload).label, 'c-primary')
          assert.equal(decodeUserPayload(s0Msgs[1].ppid, s0Msgs[1].payload), `hello-ordered-${seed}`)
          assert.deepEqual(decodeUserPayload(s0Msgs[2].ppid, s0Msgs[2].payload), bigClientBin)
          assert.equal(decodeUserPayload(serverReceived.get(s2)[0].ppid, serverReceived.get(s2)[0].payload), 'client-unordered-burst')

          const s1Msgs = clientReceived.get(s1)
          assert.equal(decodeUserPayload(s1Msgs[0].ppid, s1Msgs[0].payload), bigServerStr)
          assert.equal(decodeUserPayload(s1Msgs[1].ppid, s1Msgs[1].payload), '')
          assert.deepEqual(decodeUserPayload(clientReceived.get(s3)[0].ppid, clientReceived.get(s3)[0].payload), new Uint8Array([0xde, 0xad, 0xbe, 0xef]))

          assert.deepEqual([...resets].sort(), [`C:${s0}`, `C:${s1}`, `S:${s0}`, `S:${s1}`])
          assert.equal(clock.pendingCount(), 0)
        }
      )
    )
  })

  yield test`@dgram/ice 80 seeded checklist role-conflict (487), trickle & loss/reorder chaos permutations`(function * () {
    yield * withChaosContext(
      fuzz(
        iceSeeds,
        (seed) => `ice checklist 487 conflict + loss/reorder convergence seed=0x${seed.toString(16)}`,
        (seed, { clock, registerTeardown }) => {
          const net = createChaosHarness(seed, clock)
          const rng = net.rng

          // Deliberately provoke 487 Role Conflict in ~75% of runs (both controlling or both controlled)
          const roleMode = rng.int(0, 3)
          const roleA = roleMode === 0 ? 'controlling' : (roleMode === 1 ? 'controlled' : 'controlling')
          const roleB = roleMode === 0 ? 'controlling' : (roleMode === 1 ? 'controlled' : 'controlled')

          const tieA = (BigInt(rng.nextU32()) << 32n) | BigInt(rng.nextU32())
          let tieB = (BigInt(rng.nextU32()) << 32n) | BigInt(rng.nextU32())
          if (tieA === tieB) tieB ^= 1n

          const sockets = new Map()
          const makeVirtualSock = (ip, port) => {
            const handlers = new Map()
            const sock = {
              address: () => ({ address: ip, port, family: 'IPv4' }),
              on (ev, fn) { handlers.set(ev, fn) },
              once (ev, fn) { handlers.set(ev, fn) },
              removeListener (ev) { handlers.delete(ev) },
              bind (_p, _a, cb) { cb() },
              close () {},
              send (bytes, dstPort, dstAddr) {
                const dst = sockets.get(`${dstAddr}:${dstPort}`)
                if (!dst) return
                net.send({
                  handlePacket (pkt) {
                    const onMsg = dst.handlers.get('message')
                    if (onMsg) onMsg(pkt, { address: ip, port, family: 'IPv4' })
                  }
                }, bytes)
              }
            }
            sockets.set(`${ip}:${port}`, { sock, handlers })
            return sock
          }

          const ipA1 = '10.10.0.1'
          const ipA2 = '198.51.100.10'
          const portA = 41000 + rng.int(1, 500)
          const ipB1 = '10.20.0.2'
          const ipB2 = '203.0.113.20'
          const portB = 51000 + rng.int(1, 500)

          const sockA = makeVirtualSock(ipA1, portA)
          sockets.set(`${ipA2}:${portA}`, sockets.get(`${ipA1}:${portA}`))
          const sockB = makeVirtualSock(ipB1, portB)
          sockets.set(`${ipB2}:${portB}`, sockets.get(`${ipB1}:${portB}`))

          const rtoMs = rng.pick([80, 120, 160])
          const taMs = rng.pick([15, 20, 30])

          const agentA = new IceAgent({
            role: roleA,
            tieBreaker: tieA,
            localUfrag: 'fuzzUfrA',
            localPwd: 'fuzzPasswordAAAAAAAAAAAA',
            aggressiveNomination: rng.bool(0.4),
            taMs,
            rtoMs,
            maxRetransmits: 12,
            socket: sockA,
            timers: clock
          })
          sockA.on('message', (pkt, rinfo) => agentA.handlePacket(pkt, rinfo))

          const agentB = new IceAgent({
            role: roleB,
            tieBreaker: tieB,
            localUfrag: 'fuzzUfrB',
            localPwd: 'fuzzPasswordBBBBBBBBBBBB',
            aggressiveNomination: rng.bool(0.4),
            taMs,
            rtoMs,
            maxRetransmits: 12,
            socket: sockB,
            timers: clock
          })
          sockB.on('message', (pkt, rinfo) => agentB.handlePacket(pkt, rinfo))

          registerTeardown(() => {
            net.queue.length = 0
            agentA.close()
            agentB.close()
          })

          const candsA = [
            { foundation: computeFoundation('host', ipA1), component: 1, protocol: 'udp', priority: computeIcePriority('host', 65535), address: ipA1, port: portA, type: 'host', baseAddress: ipA1, basePort: portA },
            { foundation: computeFoundation('srflx', ipA1, '203.0.113.1'), component: 1, protocol: 'udp', priority: computeIcePriority('srflx', 65535), address: ipA2, port: portA, type: 'srflx', raddr: ipA1, rport: portA, baseAddress: ipA1, basePort: portA }
          ]
          const candsB = [
            { foundation: computeFoundation('host', ipB1), component: 1, protocol: 'udp', priority: computeIcePriority('host', 65535), address: ipB1, port: portB, type: 'host', baseAddress: ipB1, basePort: portB },
            { foundation: computeFoundation('srflx', ipB1, '203.0.113.1'), component: 1, protocol: 'udp', priority: computeIcePriority('srflx', 65535), address: ipB2, port: portB, type: 'srflx', raddr: ipB1, rport: portB, baseAddress: ipB1, basePort: portB }
          ]
          for (const c of candsA) agentA._registerLocalCandidate(c)
          for (const c of candsB) agentB._registerLocalCandidate(c)

          agentA.setRemoteCredentials({ remoteUfrag: 'fuzzUfrB', remotePwd: 'fuzzPasswordBBBBBBBBBBBB' })
          agentB.setRemoteCredentials({ remoteUfrag: 'fuzzUfrA', remotePwd: 'fuzzPasswordAAAAAAAAAAAA' })

          // Shuffle remote candidate trickle order
          for (const c of rng.shuffle([...candsB])) agentA.addRemoteCandidate(c)
          for (const c of rng.shuffle([...candsA])) agentB.addRemoteCandidate(c)

          net.drainReady()
          for (let tick = 0; tick < 400 && (agentA.state !== 'completed' || agentB.state !== 'completed'); tick++) {
            assert.ok(agentA._pendingChecks.size <= MAX_PENDING_ICE_CHECKS)
            assert.ok(agentB._pendingChecks.size <= MAX_PENDING_ICE_CHECKS)
            net.stepSimulation(taMs)
          }

          assert.equal(agentA.state, 'completed', `ICE agentA failed to complete under seed=0x${seed.toString(16)}`)
          assert.equal(agentB.state, 'completed', `ICE agentB failed to complete under seed=0x${seed.toString(16)}`)
          assert.notEqual(agentA.role, agentB.role, `ICE role conflict unresolved under seed=0x${seed.toString(16)}`)
          if (roleA === roleB) {
            const expectedControlling = tieA > tieB ? agentA : agentB
            assert.equal(expectedControlling.role, 'controlling')
          }
          assert.ok(agentA.nominatedPair)
          assert.ok(agentB.nominatedPair)

          // Verify post-nomination bidirectional application payload delivery
          net.setChaos(false)
          const inboxA = []
          const inboxB = []
          agentA.on('data', (b) => inboxA.push(Buffer.from(b).toString('utf8')))
          agentB.on('data', (b) => inboxB.push(Buffer.from(b).toString('utf8')))
          agentA.sendToPeer(Buffer.from('ice-a2b'))
          agentB.sendToPeer(Buffer.from('ice-b2a'))
          net.drainReady()
          assert.deepEqual(inboxB, ['ice-a2b'])
          assert.deepEqual(inboxA, ['ice-b2a'])
        }
      )
    )
  })
}
