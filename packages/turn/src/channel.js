export const TURN_CHANNEL_MIN = 0x4000
export const TURN_CHANNEL_MAX = 0x7fff

function pad4 (len) {
  return (len + 3) & ~3
}

export function isChannelData (buf) {
  if (!buf || buf.length < 4) return false
  const ch = ((buf[0] << 8) | buf[1]) >>> 0
  if (ch < TURN_CHANNEL_MIN || ch > TURN_CHANNEL_MAX) return false
  const len = ((buf[2] << 8) | buf[3]) >>> 0
  return buf.length >= 4 + len && buf.length <= 4 + pad4(len)
}

export function encodeChannelData (channelNumber, payload, options = {}) {
  if (
    !Number.isInteger(channelNumber) ||
    channelNumber < TURN_CHANNEL_MIN ||
    channelNumber > TURN_CHANNEL_MAX
  ) {
    throw new RangeError('TURN channelNumber must be an integer in 0x4000..0x7fff')
  }
  const data = payload instanceof Uint8Array ? payload : new Uint8Array(payload)
  if (data.byteLength > 0xffff) {
    throw new RangeError('TURN ChannelData payload exceeds 65535 bytes')
  }
  const bodyLen = options.pad ? pad4(data.byteLength) : data.byteLength
  const out = new Uint8Array(4 + bodyLen)
  const dv = new DataView(out.buffer)
  dv.setUint16(0, channelNumber, false)
  dv.setUint16(2, data.byteLength, false)
  out.set(data, 4)
  return out
}

export function decodeChannelData (input) {
  if (!input) return null
  const buf = input instanceof Uint8Array ? input : new Uint8Array(input)
  if (!isChannelData(buf)) return null
  const channelNumber = ((buf[0] << 8) | buf[1]) >>> 0
  const length = ((buf[2] << 8) | buf[3]) >>> 0
  return {
    channelNumber,
    length,
    data: buf.subarray(4, 4 + length)
  }
}
