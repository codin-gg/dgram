import crypto from 'node:crypto'
import dgram from 'node:dgram'
import os from 'node:os'
import { Buffer } from 'node:buffer'
import { STUN_BINDING_REQUEST, encodeStun } from '@dgram/stun'
import { TurnClient } from '@dgram/turn'
import { computeFoundation, computeIcePriority, parseIceServers } from './candidate.js'

export const DEFAULT_FULL_ICE_TIMERS = {
  now: () => Date.now(),
  setTimeout: (fn, ms) => {
    const h = setTimeout(fn, ms)
    h?.unref?.()
    return h
  },
  clearTimeout: (h) => clearTimeout(h),
  setInterval: (fn, ms) => {
    const h = setInterval(fn, ms)
    h?.unref?.()
    return h
  },
  clearInterval: (h) => clearInterval(h)
}

export function defaultCreateIceSocket () {
  return dgram.createSocket('udp4')
}

export function defaultDiscoverIceAddresses () {
  const addrs = ['127.0.0.1']
  const nets = os.networkInterfaces()
  for (const list of Object.values(nets)) {
    if (!list) continue
    for (const info of list) {
      if (info.family === 'IPv4' && !info.internal && !addrs.includes(info.address)) {
        addrs.push(info.address)
      }
    }
  }
  return addrs
}

export function bindIceSocket (createSocket, onMessage) {
  return new Promise((resolve, reject) => {
    const sock = createSocket()
    const onErr = (err) => {
      try { sock.close() } catch {}
      reject(err)
    }
    sock.once('error', onErr)
    sock.on('message', onMessage)
    sock.bind(0, '0.0.0.0', () => {
      sock.removeListener('error', onErr)
      sock.on('error', () => {})
      resolve(sock)
    })
  })
}

export function queryStunBinding ({ server, sendUdp, timers, rtoMs, maxRetransmits, pendingStun, isClosed }) {
  return new Promise((resolve, reject) => {
    const transactionId = crypto.randomBytes(12)
    const txHex = Buffer.from(transactionId).toString('hex')
    const wire = encodeStun({ type: STUN_BINDING_REQUEST, transactionId, fingerprint: true })
    const entry = { attempt: 0, timer: null, resolve, reject }

    const schedule = () => {
      entry.timer = timers.setTimeout(() => {
        if (!pendingStun.has(txHex) || isClosed()) return
        if (entry.attempt >= maxRetransmits) {
          pendingStun.delete(txHex)
          reject(new Error(`STUN gather timed out for ${server.address}:${server.port}`))
          return
        }
        entry.attempt++
        sendUdp(wire, server.address, server.port)
        schedule()
      }, rtoMs * (1 << entry.attempt))
    }

    pendingStun.set(txHex, entry)
    sendUdp(wire, server.address, server.port)
    schedule()
  })
}

export async function gatherAgentCandidates (agent) {
  await agent.ensureSocketBound()
  if (agent.state === 'closed') return agent.localCandidates

  const localPort = agent.socket.address().port
  const hostIps = agent.discoverAddresses()
  const primaryHost = hostIps[0] || '127.0.0.1'
  const relayOnly = agent.iceTransportPolicy === 'relay'

  if (!relayOnly && agent.localCandidates.length === 0) {
    hostIps.forEach((address, idx) => {
      const cand = {
        foundation: computeFoundation('host', address),
        component: 1,
        protocol: 'udp',
        priority: computeIcePriority('host', 65535 - idx, 1),
        address,
        port: localPort,
        type: 'host',
        baseAddress: address,
        basePort: localPort
      }
      agent._registerLocalCandidate(cand)
    })
  }

  const { stunServers, turnServers } = parseIceServers(agent.iceServers)
  const tasks = []

  if (!relayOnly) {
    for (const srv of stunServers) {
      tasks.push(
        queryStunBinding({
          server: srv,
          sendUdp: (bytes, addr, port) => agent.sendUdp(bytes, addr, port),
          timers: agent.timers,
          rtoMs: agent.rtoMs,
          maxRetransmits: Math.min(2, agent.maxRetransmits),
          pendingStun: agent._pendingGather,
          isClosed: () => agent.state === 'closed'
        }).then((mapped) => {
          if (!mapped || agent.state === 'closed') return
          agent._registerLocalCandidate({
            foundation: computeFoundation('srflx', primaryHost, srv.address),
            component: 1,
            protocol: 'udp',
            priority: computeIcePriority('srflx', 65535, 1),
            address: mapped.address,
            port: mapped.port,
            type: 'srflx',
            raddr: primaryHost,
            rport: localPort,
            baseAddress: primaryHost,
            basePort: localPort
          })
        }).catch(() => {})
      )
    }
  }

  for (const srv of turnServers) {
    tasks.push((async () => {
      const turn = new TurnClient({
        server: { address: srv.address, port: srv.port },
        username: srv.username,
        credential: srv.credential,
        rtoMs: agent.rtoMs,
        maxRetransmits: agent.maxRetransmits,
        createSocket: agent.createSocket,
        timers: agent.timers
      })
      agent.turnClients.push(turn)
      turn.on('data', (data, peer) => agent.handlePacket(data, peer, turn))
      try {
        const alloc = await turn.allocate()
        if (agent.state === 'closed') {
          turn.close()
          return
        }
        const raddr = alloc.mappedAddress?.address || primaryHost
        const rport = alloc.mappedAddress?.port ?? localPort
        agent._registerLocalCandidate({
          foundation: computeFoundation('relay', alloc.relayedAddress.address, srv.address),
          component: 1,
          protocol: 'udp',
          priority: computeIcePriority('relay', 65535, 1),
          address: alloc.relayedAddress.address,
          port: alloc.relayedAddress.port,
          type: 'relay',
          raddr,
          rport,
          baseAddress: alloc.relayedAddress.address,
          basePort: alloc.relayedAddress.port,
          _turn: turn
        })
      } catch {
        turn.close()
      }
    })())
  }

  if (tasks.length > 0) await Promise.all(tasks)
  return agent.localCandidates
}
