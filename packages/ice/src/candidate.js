import net from 'node:net'
import { computeCandidatePriority } from '@dgram/sdp'
import { parseTurnServer } from '@dgram/turn'

export const ICE_TYPE_PREFS = {
  host: 126,
  prflx: 110,
  srflx: 100,
  relay: 0
}

export function candidateTypePreference (type) {
  return ICE_TYPE_PREFS[type] ?? 0
}

export function computeIcePriority (type, localPreference = 65535, component = 1) {
  return computeCandidatePriority(localPreference, component, candidateTypePreference(type))
}

export function computeFoundation (type, baseAddress, serverAddress = '', protocol = 'udp') {
  const str = `${type}|${baseAddress}|${serverAddress}|${protocol}`
  let h = 0x811c9dc5
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i)
    h = Math.imul(h, 0x01000193) >>> 0
  }
  const b = new Uint8Array(4)
  new DataView(b.buffer).setUint32(0, h, false)
  return b.toHex()
}

export function parseStunServer (url) {
  if (url && typeof url === 'object' && typeof url.address === 'string') {
    const port = url.port ?? 3478
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new RangeError(`Invalid STUN server port: ${port}`)
    }
    return { address: url.address, port }
  }
  if (typeof url !== 'string' || !url.toLowerCase().startsWith('stun:')) {
    throw new TypeError(`Invalid STUN URL: ${url}`)
  }
  const hostPort = url.slice(5).split('?')[0]
  let address = hostPort
  let port = 3478
  if (hostPort.startsWith('[')) {
    const end = hostPort.indexOf(']')
    if (end === -1) throw new TypeError(`Invalid IPv6 STUN URL: ${url}`)
    address = hostPort.slice(1, end)
    if (hostPort[end + 1] === ':') port = Number(hostPort.slice(end + 2))
  } else {
    const idx = hostPort.lastIndexOf(':')
    if (idx !== -1) {
      address = hostPort.slice(0, idx)
      port = Number(hostPort.slice(idx + 1))
    }
  }
  if (!address || !Number.isInteger(port) || port < 1 || port > 65535) {
    throw new TypeError(`Invalid STUN URL: ${url}`)
  }
  return { address, port }
}

export function parseIceServers (iceServers = []) {
  const stunServers = []
  const turnServers = []
  if (!Array.isArray(iceServers)) return { stunServers, turnServers }

  for (const entry of iceServers) {
    if (!entry) continue
    const rawUrls = entry.urls ?? entry.url
    const urls = Array.isArray(rawUrls) ? rawUrls : (typeof rawUrls === 'string' ? [rawUrls] : [])
    for (const u of urls) {
      if (typeof u !== 'string') continue
      const lower = u.toLowerCase()
      if (lower.startsWith('stun:')) {
        try { stunServers.push(parseStunServer(u)) } catch {}
      } else if (lower.startsWith('turn:')) {
        const secret = entry.credential ?? entry.password
        if (entry.username && typeof secret === 'string') {
          try {
            const parsed = parseTurnServer(u)
            turnServers.push({ ...parsed, username: entry.username, credential: secret })
          } catch {}
        }
      }
    }
  }
  return { stunServers, turnServers }
}

export function computePairPriority (controllingPriority, controlledPriority) {
  const g = BigInt(controllingPriority >>> 0)
  const d = BigInt(controlledPriority >>> 0)
  const min = g < d ? g : d
  const max = g > d ? g : d
  return ((1n << 32n) * min) + (2n * max) + (g > d ? 1n : 0n)
}

export function candidateFamily (address) {
  return typeof address === 'string' && address.includes(':') ? 'IPv6' : 'IPv4'
}

export function normalizeRemoteCandidate (cand, sockFamily = null) {
  if (!cand || (cand.protocol && cand.protocol.toLowerCase() !== 'udp')) return null
  const ipVer = typeof cand.address === 'string' ? net.isIP(cand.address) : 0
  if (ipVer === 0) return null
  if (sockFamily && (ipVer === 6 ? 'IPv6' : 'IPv4') !== sockFamily) return null
  return {
    foundation: cand.foundation || '1',
    component: cand.component || 1,
    protocol: 'udp',
    priority: cand.priority || computeIcePriority(cand.type || 'host'),
    address: cand.address,
    port: cand.port,
    type: cand.type || 'host'
  }
}

export function buildCandidatePair (local, remote, isControlling) {
  const baseAddress = local.baseAddress || local.raddr || local.address
  const basePort = local.basePort ?? local.rport ?? local.port
  const g = isControlling ? local.priority : remote.priority
  const d = isControlling ? remote.priority : local.priority
  return {
    key: `${baseAddress}:${basePort}->${remote.address}:${remote.port}`,
    foundation: `${local.foundation}:${remote.foundation}`,
    local,
    remote,
    baseAddress,
    basePort,
    priority: computePairPriority(g, d),
    state: 'frozen',
    nominated: false,
    nominateOnSuccess: false
  }
}

export function formChecklist (localCandidates, remoteCandidates, isControlling, maxPairs = 100, existingPairs = new Map()) {
  const byKey = new Map()

  for (const local of localCandidates) {
    if ((local.protocol || 'udp') !== 'udp') continue
    const locFam = candidateFamily(local.address)
    for (const remote of remoteCandidates) {
      if ((remote.protocol || 'udp') !== 'udp') continue
      if (candidateFamily(remote.address) !== locFam) continue
      const pair = buildCandidatePair(local, remote, isControlling)
      const prev = byKey.get(pair.key)
      // Prefer keeping relay or higher-priority base representation; preserve existing check state
      if (!prev || pair.priority > prev.priority || (pair.local.type === 'relay' && prev.local.type !== 'relay')) {
        const old = existingPairs.get(pair.key)
        if (old) {
          pair.state = old.state
          pair.nominated = old.nominated
          pair.nominateOnSuccess = old.nominateOnSuccess
        }
        byKey.set(pair.key, pair)
      }
    }
  }

  const sorted = byKey.values().toArray().sort((a, b) => (b.priority > a.priority ? 1 : (b.priority < a.priority ? -1 : 0)))
  const capped = sorted.slice(0, maxPairs)
  const unfrozenFoundations = new Set()
  for (const p of capped) {
    if (p.state === 'frozen' && !unfrozenFoundations.has(p.foundation)) {
      p.state = 'waiting'
      unfrozenFoundations.add(p.foundation)
    }
  }
  return capped
}
