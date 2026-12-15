export const STUN_MAGIC_COOKIE = 0x2112a442
const COOKIE_BYTES = new Uint8Array([0x21, 0x12, 0xa4, 0x42])

export function ipv4ToBytes (ip) {
  const parts = ip.split('.')
  if (parts.length !== 4) throw new TypeError(`Invalid IPv4 address: ${ip}`)
  const out = new Uint8Array(4)
  for (let i = 0; i < 4; i++) {
    const n = Number(parts[i])
    if (!Number.isInteger(n) || n < 0 || n > 255) {
      throw new TypeError(`Invalid IPv4 address: ${ip}`)
    }
    out[i] = n
  }
  return out
}

export function ipv6ToBytes (ip) {
  const halves = ip.split('::')
  if (halves.length > 2) throw new TypeError(`Invalid IPv6 address: ${ip}`)
  const left = halves[0] ? halves[0].split(':') : []
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : []
  const missing = halves.length === 2 ? 8 - (left.length + right.length) : 0
  if ((halves.length === 1 && left.length !== 8) || missing < 0) {
    throw new TypeError(`Invalid IPv6 address: ${ip}`)
  }
  const groups = [...left, ...Array(missing).fill('0'), ...right]
  const out = new Uint8Array(16)
  const dv = new DataView(out.buffer)
  for (let i = 0; i < 8; i++) {
    const val = parseInt(groups[i], 16)
    if (Number.isNaN(val) || val < 0 || val > 0xffff) {
      throw new TypeError(`Invalid IPv6 address: ${ip}`)
    }
    dv.setUint16(i * 2, val, false)
  }
  return out
}

export function bytesToIpv6 (bytes) {
  const parts = []
  for (let i = 0; i < 16; i += 2) {
    parts.push(((bytes[i] << 8) | bytes[i + 1]).toString(16))
  }
  return parts.join(':')
}

export function encodeXorMappedAddress ({ address, port, family }, transactionId) {
  const isV6 = family === 'IPv6' || address.includes(':')
  const xport = (port ^ (STUN_MAGIC_COOKIE >>> 16)) & 0xffff

  if (!isV6) {
    const ipBytes = ipv4ToBytes(address)
    const val = new Uint8Array(8)
    val[0] = 0x00
    val[1] = 0x01
    val[2] = (xport >>> 8) & 0xff
    val[3] = xport & 0xff
    for (let i = 0; i < 4; i++) {
      val[4 + i] = ipBytes[i] ^ COOKIE_BYTES[i]
    }
    return val
  }

  const ipBytes = ipv6ToBytes(address)
  const val = new Uint8Array(20)
  val[0] = 0x00
  val[1] = 0x02
  val[2] = (xport >>> 8) & 0xff
  val[3] = xport & 0xff
  for (let i = 0; i < 4; i++) {
    val[4 + i] = ipBytes[i] ^ COOKIE_BYTES[i]
  }
  for (let i = 0; i < 12; i++) {
    val[8 + i] = ipBytes[4 + i] ^ transactionId[i]
  }
  return val
}

export function decodeXorMappedAddress (val, transactionId) {
  if (val.byteLength < 4) return null
  const familyByte = val[1]
  const port = (((val[2] << 8) | val[3]) ^ (STUN_MAGIC_COOKIE >>> 16)) & 0xffff

  if (familyByte === 0x01 && val.byteLength >= 8) {
    const octets = [
      val[4] ^ COOKIE_BYTES[0],
      val[5] ^ COOKIE_BYTES[1],
      val[6] ^ COOKIE_BYTES[2],
      val[7] ^ COOKIE_BYTES[3]
    ]
    return { family: 'IPv4', port, address: octets.join('.') }
  }

  if (familyByte === 0x02 && val.byteLength >= 20) {
    const raw = new Uint8Array(16)
    for (let i = 0; i < 4; i++) raw[i] = val[4 + i] ^ COOKIE_BYTES[i]
    for (let i = 0; i < 12; i++) raw[4 + i] = val[8 + i] ^ transactionId[i]
    return { family: 'IPv6', port, address: bytesToIpv6(raw) }
  }

  return null
}
