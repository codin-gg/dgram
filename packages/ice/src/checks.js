import crypto from 'node:crypto'
import { Buffer } from 'node:buffer'
import {
  STUN_BINDING_ERROR_RESPONSE,
  STUN_BINDING_REQUEST,
  STUN_BINDING_RESPONSE,
  encodeStun,
  verifyMessageIntegrity
} from '@dgram/stun'
import { computeFoundation, computeIcePriority } from './candidate.js'

export const MAX_PENDING_ICE_CHECKS = 64

export function sendConnectivityCheck (agent, pair, useCandidate) {
  if (agent.state === 'closed' || !agent.remoteUfrag || !agent.remotePwd) return
  if (agent._pendingChecks.size >= MAX_PENDING_ICE_CHECKS) {
    const [oldHex, old] = agent._pendingChecks.entries().next().value
    agent.timers.clearTimeout(old.timer)
    agent._pendingChecks.delete(oldHex)
  }

  pair.state = 'in-progress'
  const transactionId = crypto.randomBytes(12)
  const txHex = Buffer.from(transactionId).toString('hex')
  const sentRole = agent.role
  const roleAttr = sentRole === 'controlling'
    ? { iceControlling: agent.tieBreaker }
    : { iceControlled: agent.tieBreaker }
  const nominating = Boolean(sentRole === 'controlling' && useCandidate)

  const wire = encodeStun({
    type: STUN_BINDING_REQUEST,
    transactionId,
    attributes: {
      username: `${agent.remoteUfrag}:${agent.localUfrag}`,
      priority: computeIcePriority('prflx', 65535, 1),
      ...roleAttr,
      useCandidate: nominating
    },
    integrityKey: agent.remotePwd,
    fingerprint: true
  })

  const entry = { pair, sentRole, useCandidate: nominating, wire, attempt: 0, timer: null }
  const schedule = () => {
    entry.timer = agent.timers.setTimeout(() => {
      if (!agent._pendingChecks.has(txHex) || agent.state === 'closed') return
      if (entry.attempt >= agent.maxRetransmits) {
        agent._pendingChecks.delete(txHex)
        const target = agent.checklist.find((p) => p.key === pair.key) || pair
        if (target.state === 'in-progress') target.state = 'failed'
        if (agent._nominatingPair === target) agent._nominatingPair = null
        agent._paceTick()
        return
      }
      entry.attempt++
      agent._transmitOnPair(pair, entry.wire)
      schedule()
    }, agent.rtoMs * (1 << entry.attempt))
  }

  agent._pendingChecks.set(txHex, entry)
  agent._transmitOnPair(pair, wire)
  schedule()
}

export function replyRoleConflict (agent, msg, rinfo, viaTurn) {
  const err = encodeStun({
    type: STUN_BINDING_ERROR_RESPONSE,
    transactionId: msg.transactionId,
    attributes: { errorCode: { code: 487, reason: 'Role Conflict' } },
    integrityKey: agent.localPwd,
    fingerprint: true
  })
  if (viaTurn) viaTurn.sendToPeer(rinfo, err)
  else agent.sendUdp(err, rinfo.address, rinfo.port)
  return err
}

export function handleBindingRequest (agent, buf, msg, rinfo, viaTurn) {
  if (!msg.hasMessageIntegrity || typeof msg.attributes.username !== 'string') return null
  const expectedPrefix = `${agent.localUfrag}:`
  const validUser = agent.remoteUfrag
    ? msg.attributes.username === `${agent.localUfrag}:${agent.remoteUfrag}`
    : msg.attributes.username.startsWith(expectedPrefix) && msg.attributes.username.length > expectedPrefix.length
  if (!validUser) return null
  if (!verifyMessageIntegrity(buf, agent.localPwd, msg.messageIntegrityOffset)) return null

  if (agent.role === 'controlling' && msg.attributes.iceControlling !== undefined) {
    if (agent.tieBreaker >= msg.attributes.iceControlling) return replyRoleConflict(agent, msg, rinfo, viaTurn)
    agent.setRole('controlled')
  } else if (agent.role === 'controlled' && msg.attributes.iceControlled !== undefined) {
    if (agent.tieBreaker < msg.attributes.iceControlled) return replyRoleConflict(agent, msg, rinfo, viaTurn)
    agent.setRole('controlling')
  }

  let remoteCand = agent.remoteCandidates.find((c) => c.address === rinfo.address && c.port === rinfo.port)
  if (!remoteCand) {
    remoteCand = {
      foundation: computeFoundation('prflx', rinfo.address),
      component: 1,
      protocol: 'udp',
      priority: msg.attributes.priority || computeIcePriority('prflx'),
      address: rinfo.address,
      port: rinfo.port,
      type: 'prflx'
    }
    agent.remoteCandidates.push(remoteCand)
    agent._rebuildChecklist()
  }

  const pair = agent.checklist.find((p) => (
    p.remote.address === rinfo.address &&
    p.remote.port === rinfo.port &&
    (viaTurn ? p.local._turn === viaTurn : p.local.type !== 'relay')
  ))
  if (pair) {
    if (pair.state !== 'succeeded' && pair.state !== 'in-progress') {
      pair.state = 'waiting'
      agent.triggeredQueue.push(pair)
      if (agent.remoteUfrag && agent.remotePwd) agent.startChecks()
    }
    if (agent.role === 'controlled' && msg.attributes.useCandidate) {
      pair.nominated = true
      if (pair.state === 'succeeded') agent._selectPair(pair, true)
      else pair._nominateOnSuccess = true
    }
  }

  agent.lastConsentAt = agent.timers.now()
  const reply = encodeStun({
    type: STUN_BINDING_RESPONSE,
    transactionId: msg.transactionId,
    attributes: { xorMappedAddress: { address: rinfo.address, port: rinfo.port, family: rinfo.family } },
    integrityKey: agent.localPwd,
    fingerprint: true
  })
  if (viaTurn) viaTurn.sendToPeer(rinfo, reply)
  else agent.sendUdp(reply, rinfo.address, rinfo.port)
  return reply
}

export function handleErrorResponse (agent, buf, msg, txHex) {
  const check = agent._pendingChecks.get(txHex)
  if (!check || !agent.remotePwd || !msg.hasMessageIntegrity) return null
  if (!verifyMessageIntegrity(buf, agent.remotePwd, msg.messageIntegrityOffset)) return null
  agent.timers.clearTimeout(check.timer)
  agent._pendingChecks.delete(txHex)

  if (msg.attributes.errorCode?.code === 487) {
    if (agent.role === check.sentRole) {
      agent.setRole(check.sentRole === 'controlling' ? 'controlled' : 'controlling')
    }
    const updated = agent.checklist.find((p) => p.key === check.pair.key) || check.pair
    updated.state = 'waiting'
    agent.triggeredQueue.unshift(updated)
    agent._paceTick()
  } else {
    const target = agent.checklist.find((p) => p.key === check.pair.key) || check.pair
    target.state = 'failed'
    if (agent._nominatingPair === target) agent._nominatingPair = null
    agent._paceTick()
  }
  return null
}

export function handleBindingResponse (agent, buf, msg, txHex) {
  const check = agent._pendingChecks.get(txHex)
  if (!check || !agent.remotePwd || !msg.hasMessageIntegrity) return null
  if (!verifyMessageIntegrity(buf, agent.remotePwd, msg.messageIntegrityOffset)) return null
  agent.timers.clearTimeout(check.timer)
  agent._pendingChecks.delete(txHex)

  const mapped = msg.attributes.xorMappedAddress
  if (mapped && check.pair.local.type !== 'relay') {
    const known = agent.localCandidates.some((c) => c.address === mapped.address && c.port === mapped.port)
    if (!known) {
      agent._registerLocalCandidate({
        foundation: computeFoundation('prflx', mapped.address),
        component: 1,
        protocol: 'udp',
        priority: computeIcePriority('prflx', 65535, 1),
        address: mapped.address,
        port: mapped.port,
        type: 'prflx',
        raddr: check.pair.baseAddress,
        rport: check.pair.basePort,
        baseAddress: check.pair.baseAddress,
        basePort: check.pair.basePort
      })
    }
  }

  const pair = agent.checklist.find((p) => p.key === check.pair.key) || check.pair
  pair.state = 'succeeded'
  agent.lastConsentAt = agent.timers.now()
  for (const other of agent.checklist) {
    if (other.state === 'frozen' && other.foundation === pair.foundation) other.state = 'waiting'
  }

  if (!agent._bestSucceededPair || pair.priority > agent._bestSucceededPair.priority) {
    agent._bestSucceededPair = pair
  }
  if (agent.state === 'checking' || agent.state === 'new') {
    agent._selectPair(pair, false)
  }

  if (pair.nominated || pair._nominateOnSuccess || (agent.role === 'controlling' && check.useCandidate)) {
    pair.nominated = true
    agent._selectPair(pair, true)
  } else if (agent.role === 'controlling' && !agent.nominatedPair && !agent._nominatingPair) {
    agent._nominatingPair = pair
    sendConnectivityCheck(agent, pair, true)
  }
  return null
}
