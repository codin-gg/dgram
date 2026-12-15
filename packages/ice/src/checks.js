import crypto from 'node:crypto'
import {
  STUN_BINDING_ERROR_RESPONSE,
  STUN_BINDING_REQUEST,
  STUN_BINDING_RESPONSE,
  encodeStun,
  stunTxKey,
  verifyMessageIntegrity
} from '@dgram/stun'
import { computeFoundation, computeIcePriority } from './candidate.js'

export const MAX_PENDING_ICE_CHECKS = 64

export function transmitOnPair (ctx, pair, bytes) {
  const { agent, bindingPromises } = ctx
  if (agent.state === 'closed') return
  const turn = pair.local.type === 'relay' ? ctx.getRelayTurn(pair.local) : null
  if (turn) {
    if (!turn.hasChannel(pair.remote)) {
      let pending = bindingPromises.get(pair.key)
      if (!pending) {
        pending = turn.bindChannel(pair.remote).finally(() => bindingPromises.delete(pair.key))
        bindingPromises.set(pair.key, pending)
      }
      pending.then(() => turn.sendToPeer(pair.remote, bytes)).catch(() => {})
    } else {
      turn.sendToPeer(pair.remote, bytes)
    }
    return
  }
  agent.sendUdp(bytes, pair.remote.address, pair.remote.port)
}

export function sendConnectivityCheck (ctx, pair, useCandidate) {
  const { agent, pendingChecks } = ctx
  if (agent.state === 'closed' || !agent.remoteUfrag || !agent.remotePwd) return
  if (pendingChecks.size >= MAX_PENDING_ICE_CHECKS) {
    const [oldKey, old] = pendingChecks.entries().next().value
    agent.timers.clearTimeout(old.timer)
    pendingChecks.delete(oldKey)
  }

  pair.state = 'in-progress'
  const transactionId = crypto.getRandomValues(new Uint8Array(12))
  const txKey = stunTxKey(transactionId)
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
      if (!pendingChecks.has(txKey) || agent.state === 'closed') return
      if (entry.attempt >= agent.maxRetransmits) {
        pendingChecks.delete(txKey)
        const target = agent.checklist.find((p) => p.key === pair.key) || pair
        if (target.state === 'in-progress') target.state = 'failed'
        ctx.clearNominatingIf(target)
        ctx.paceTick()
        return
      }
      entry.attempt++
      transmitOnPair(ctx, pair, entry.wire)
      schedule()
    }, agent.rtoMs * (1 << entry.attempt))
  }

  pendingChecks.set(txKey, entry)
  transmitOnPair(ctx, pair, wire)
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

export function handleBindingRequest (ctx, buf, msg, rinfo, viaTurn) {
  const { agent } = ctx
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
    ctx.rebuildChecklist()
  }

  const pair = agent.checklist.find((p) => (
    p.remote.address === rinfo.address &&
    p.remote.port === rinfo.port &&
    (viaTurn ? ctx.getRelayTurn(p.local) === viaTurn : p.local.type !== 'relay')
  ))
  if (pair) {
    if (pair.state !== 'succeeded' && pair.state !== 'in-progress') {
      pair.state = 'waiting'
      agent.triggeredQueue.push(pair)
      if (agent.remoteUfrag && agent.remotePwd) agent.startChecks()
    }
    if (agent.role === 'controlled' && msg.attributes.useCandidate) {
      pair.nominated = true
      if (pair.state === 'succeeded') ctx.selectPair(pair, true)
      else pair.nominateOnSuccess = true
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

export function handleErrorResponse (ctx, buf, msg, txKey) {
  const { agent, pendingChecks } = ctx
  const check = pendingChecks.get(txKey)
  if (!check || !agent.remotePwd || !msg.hasMessageIntegrity) return null
  if (!verifyMessageIntegrity(buf, agent.remotePwd, msg.messageIntegrityOffset)) return null
  agent.timers.clearTimeout(check.timer)
  pendingChecks.delete(txKey)

  if (msg.attributes.errorCode?.code === 487) {
    if (agent.role === check.sentRole) {
      agent.setRole(check.sentRole === 'controlling' ? 'controlled' : 'controlling')
    }
    const updated = agent.checklist.find((p) => p.key === check.pair.key) || check.pair
    updated.state = 'waiting'
    agent.triggeredQueue.unshift(updated)
    ctx.paceTick()
  } else {
    const target = agent.checklist.find((p) => p.key === check.pair.key) || check.pair
    target.state = 'failed'
    ctx.clearNominatingIf(target)
    ctx.paceTick()
  }
  return null
}

export function handleBindingResponse (ctx, buf, msg, txKey) {
  const { agent, pendingChecks } = ctx
  const check = pendingChecks.get(txKey)
  if (!check || !agent.remotePwd || !msg.hasMessageIntegrity) return null
  if (!verifyMessageIntegrity(buf, agent.remotePwd, msg.messageIntegrityOffset)) return null
  agent.timers.clearTimeout(check.timer)
  pendingChecks.delete(txKey)

  const mapped = msg.attributes.xorMappedAddress
  if (mapped && check.pair.local.type !== 'relay') {
    const known = agent.localCandidates.some((c) => c.address === mapped.address && c.port === mapped.port)
    if (!known) {
      agent.addLocalCandidate({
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

  ctx.updateBestSucceeded(pair)
  if (agent.state === 'checking' || agent.state === 'new') {
    ctx.selectPair(pair, false)
  }

  if (pair.nominated || pair.nominateOnSuccess || (agent.role === 'controlling' && check.useCandidate)) {
    pair.nominated = true
    ctx.selectPair(pair, true)
  } else if (agent.role === 'controlling' && !agent.nominatedPair && !ctx.getNominatingPair()) {
    ctx.setNominatingPair(pair)
    sendConnectivityCheck(ctx, pair, true)
  }
  return null
}
