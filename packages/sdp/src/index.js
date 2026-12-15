import crypto from 'node:crypto'

const ALPHANUM = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'

export function randomIceString (length) {
  const bytes = crypto.getRandomValues(new Uint8Array(length))
  let out = ''
  for (let i = 0; i < length; i++) {
    out += ALPHANUM[bytes[i] % ALPHANUM.length]
  }
  return out
}

function randomSessionId () {
  const dv = new DataView(crypto.getRandomValues(new Uint8Array(6)).buffer)
  return ((BigInt(dv.getUint32(0, false)) << 16n) | BigInt(dv.getUint16(4, false))).toString(10)
}

export function generateIceCredentials () {
  return {
    iceUfrag: randomIceString(8),
    icePwd: randomIceString(24)
  }
}

export function computeCandidatePriority (localPreference = 65535, component = 1, typePreference = 126) {
  return (typePreference * 0x1000000) + (localPreference * 0x100) + (256 - component)
}

export function parseCandidate (input) {
  if (typeof input !== 'string') return null
  let raw = input.trim()
  if (raw.startsWith('a=')) raw = raw.slice(2)
  if (raw.startsWith('candidate:')) raw = raw.slice('candidate:'.length)
  if (!raw) return null

  const tokens = raw.split(/\s+/)
  if (tokens.length < 8 || tokens[6] !== 'typ') return null

  const component = Number(tokens[1])
  const priority = Number(tokens[3])
  const port = Number(tokens[5])
  if (!Number.isInteger(component) || !Number.isInteger(priority) || !Number.isInteger(port)) {
    return null
  }
  if (port < 1 || port > 65535) return null

  const out = {
    foundation: tokens[0],
    component,
    protocol: tokens[2].toLowerCase(),
    priority,
    address: tokens[4],
    port,
    type: tokens[7].toLowerCase(),
    raw: `candidate:${raw}`
  }
  for (let i = 8; i + 1 < tokens.length; i += 2) {
    if (tokens[i] === 'raddr') out.raddr = tokens[i + 1]
    else if (tokens[i] === 'rport') {
      const rp = Number(tokens[i + 1])
      if (Number.isInteger(rp) && rp >= 0 && rp <= 65535) out.rport = rp
    }
  }
  return out
}

export function formatCandidate (cand) {
  if (typeof cand === 'string') {
    const trimmed = cand.trim()
    if (trimmed.startsWith('a=')) return trimmed.slice(2)
    return trimmed.startsWith('candidate:') ? trimmed : `candidate:${trimmed}`
  }
  const foundation = cand.foundation ?? '1'
  const component = cand.component ?? 1
  const protocol = (cand.protocol ?? 'udp').toLowerCase()
  const priority = cand.priority ?? computeCandidatePriority(65535, component)
  const type = (cand.type ?? 'host').toLowerCase()
  let line = `candidate:${foundation} ${component} ${protocol} ${priority} ${cand.address} ${cand.port} typ ${type}`
  if (cand.raddr !== undefined && cand.rport !== undefined) {
    line += ` raddr ${cand.raddr} rport ${cand.rport}`
  }
  return line
}

export function parseSdp (sdp) {
  if (typeof sdp !== 'string' || !sdp.includes('v=0')) {
    throw new TypeError('Invalid SDP: missing v=0 header')
  }

  const lines = sdp.split(/\r?\n/).filter(Boolean)
  let inMedia = false
  let iceUfrag = null
  let icePwd = null
  let iceLite = false
  let fingerprint = null
  let setup = null
  let mid = '0'
  let sctpPort = 5000
  let maxMessageSize = 262144
  let hasApplicationMedia = false
  const candidates = []

  for (const line of lines) {
    if (line.startsWith('m=')) {
      inMedia = true
      const parts = line.slice(2).trim().split(/\s+/)
      if (parts[0] === 'application') {
        hasApplicationMedia = true
        if (parts[2] === 'DTLS/SCTP' && parts[3]) {
          const legacyPort = Number(parts[3])
          if (Number.isInteger(legacyPort) && legacyPort > 0) sctpPort = legacyPort
        }
      }
      continue
    }

    if (!line.startsWith('a=')) continue
    const attr = line.slice(2)

    if (attr === 'ice-lite') {
      iceLite = true
    } else if (attr.startsWith('ice-ufrag:')) {
      iceUfrag = attr.slice('ice-ufrag:'.length).trim()
    } else if (attr.startsWith('ice-pwd:')) {
      icePwd = attr.slice('ice-pwd:'.length).trim()
    } else if (attr.startsWith('fingerprint:')) {
      const spaceIdx = attr.indexOf(' ')
      if (spaceIdx !== -1) {
        const algorithm = attr.slice('fingerprint:'.length, spaceIdx).trim().toLowerCase()
        const value = attr.slice(spaceIdx + 1).trim().toUpperCase()
        if (algorithm && value) fingerprint = { algorithm, value }
      }
    } else if (attr.startsWith('setup:')) {
      setup = attr.slice('setup:'.length).trim().toLowerCase()
    } else if (inMedia && attr.startsWith('mid:')) {
      mid = attr.slice('mid:'.length).trim()
    } else if (attr.startsWith('sctp-port:')) {
      const parsed = Number(attr.slice('sctp-port:'.length).trim())
      if (Number.isInteger(parsed) && parsed > 0) sctpPort = parsed
    } else if (attr.startsWith('sctpmap:')) {
      const parts = attr.slice('sctpmap:'.length).trim().split(/\s+/)
      const parsed = Number(parts[0])
      if (Number.isInteger(parsed) && parsed > 0) sctpPort = parsed
    } else if (attr.startsWith('max-message-size:')) {
      const parsed = Number(attr.slice('max-message-size:'.length).trim())
      if (Number.isInteger(parsed) && parsed > 0) maxMessageSize = parsed
    } else if (attr.startsWith('candidate:')) {
      const cand = parseCandidate(attr)
      if (cand) candidates.push(cand)
    }
  }

  return {
    hasApplicationMedia,
    iceUfrag,
    icePwd,
    iceLite,
    fingerprint,
    setup,
    mid,
    sctpPort,
    maxMessageSize,
    candidates
  }
}

export function serializeSdp (options) {
  const {
    iceUfrag,
    icePwd,
    fingerprint,
    setup = 'actpass',
    mid = '0',
    sctpPort = 5000,
    maxMessageSize = 262144,
    iceLite = true,
    candidates = [],
    endOfCandidates = candidates.length > 0,
    sessionId = randomSessionId(),
    sessionVersion = 2
  } = options

  if (!iceUfrag || !icePwd) {
    throw new TypeError('serializeSdp requires iceUfrag and icePwd')
  }

  const fpAlgo = typeof fingerprint === 'object' && fingerprint !== null
    ? (fingerprint.algorithm ?? 'sha-256').toLowerCase()
    : 'sha-256'
  const fpValue = typeof fingerprint === 'object' && fingerprint !== null
    ? fingerprint.value
    : fingerprint

  if (!fpValue || typeof fpValue !== 'string') {
    throw new TypeError('serializeSdp requires a SHA-256 fingerprint')
  }

  const lines = [
    'v=0',
    `o=- ${sessionId} ${sessionVersion} IN IP4 127.0.0.1`,
    's=-',
    't=0 0',
    `a=group:BUNDLE ${mid}`
  ]

  if (iceLite) {
    lines.push('a=ice-lite')
  }

  lines.push(
    'm=application 9 UDP/DTLS/SCTP webrtc-datachannel',
    'c=IN IP4 0.0.0.0',
    `a=ice-ufrag:${iceUfrag}`,
    `a=ice-pwd:${icePwd}`,
    `a=fingerprint:${fpAlgo} ${fpValue.toUpperCase()}`,
    `a=setup:${setup}`,
    `a=mid:${mid}`,
    `a=sctp-port:${sctpPort}`,
    `a=max-message-size:${maxMessageSize}`
  )

  for (const cand of candidates) {
    lines.push(`a=${formatCandidate(cand)}`)
  }

  if (endOfCandidates) {
    lines.push('a=end-of-candidates')
  }

  return lines.join('\r\n') + '\r\n'
}
