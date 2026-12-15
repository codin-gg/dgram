import dgram from 'node:dgram'

export const DEFAULT_TURN_TIMERS = {
  now: () => Date.now(),
  setTimeout: (fn, ms) => {
    const h = setTimeout(fn, ms)
    h?.unref?.()
    return h
  },
  clearTimeout: (h) => clearTimeout(h)
}

export function defaultCreateTurnSocket () {
  return dgram.createSocket('udp4')
}

export function bindTurnSocket (createSocket, onMessage) {
  const { promise, resolve, reject } = Promise.withResolvers()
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
  return promise
}

export function parseTurnServer (server) {
  if (server && typeof server === 'object' && typeof server.address === 'string') {
    const port = server.port ?? 3478
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new RangeError(`Invalid TURN server port: ${port}`)
    }
    return { address: server.address, port }
  }
  if (typeof server !== 'string' || !server.toLowerCase().startsWith('turn:')) {
    throw new TypeError('TURN server must be a "turn:host[:port]" URL or { address, port }')
  }
  const rest = server.slice(5)
  const [hostPort, query = ''] = rest.split('?')
  if (/(?:^|&)transport=(?!udp(?:&|$))/i.test(query)) {
    throw new TypeError('Only UDP TURN transport is supported')
  }
  let address = hostPort
  let port = 3478
  if (hostPort.startsWith('[')) {
    const end = hostPort.indexOf(']')
    if (end === -1) throw new TypeError(`Invalid IPv6 TURN URL: ${server}`)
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
    throw new TypeError(`Invalid TURN URL: ${server}`)
  }
  return { address, port }
}
