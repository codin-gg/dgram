import { Buffer } from 'node:buffer'

export const PPID_DCEP = 50
export const PPID_STRING = 51
export const PPID_BINARY = 53
export const PPID_STRING_EMPTY = 56
export const PPID_BINARY_EMPTY = 57

export const DCEP_DATA_CHANNEL_ACK = 0x02
export const DCEP_DATA_CHANNEL_OPEN = 0x03

export const CHANNEL_TYPE_RELIABLE = 0x00
export const CHANNEL_TYPE_RELIABLE_UNORDERED = 0x80
export const CHANNEL_TYPE_PARTIAL_RELIABLE_REXMIT = 0x01
export const CHANNEL_TYPE_PARTIAL_RELIABLE_REXMIT_UNORDERED = 0x81
export const CHANNEL_TYPE_PARTIAL_RELIABLE_TIMED = 0x02
export const CHANNEL_TYPE_PARTIAL_RELIABLE_TIMED_UNORDERED = 0x82

const textEncoder = new TextEncoder()
const textDecoder = new TextDecoder()

export function encodeDataChannelOpen (options = {}) {
  const {
    label = '',
    protocol = '',
    ordered = true,
    maxPacketLifeTime = null,
    maxRetransmits = null,
    priority = 0
  } = options

  let channelType = ordered ? CHANNEL_TYPE_RELIABLE : CHANNEL_TYPE_RELIABLE_UNORDERED
  let reliabilityParameter = 0

  if (maxRetransmits !== null && maxRetransmits !== undefined) {
    channelType = ordered
      ? CHANNEL_TYPE_PARTIAL_RELIABLE_REXMIT
      : CHANNEL_TYPE_PARTIAL_RELIABLE_REXMIT_UNORDERED
    reliabilityParameter = maxRetransmits >>> 0
  } else if (maxPacketLifeTime !== null && maxPacketLifeTime !== undefined) {
    channelType = ordered
      ? CHANNEL_TYPE_PARTIAL_RELIABLE_TIMED
      : CHANNEL_TYPE_PARTIAL_RELIABLE_TIMED_UNORDERED
    reliabilityParameter = maxPacketLifeTime >>> 0
  }

  const labelBytes = textEncoder.encode(label)
  const protoBytes = textEncoder.encode(protocol)
  const out = Buffer.alloc(12 + labelBytes.length + protoBytes.length)

  out[0] = DCEP_DATA_CHANNEL_OPEN
  out[1] = channelType
  out.writeUInt16BE(priority & 0xffff, 2)
  out.writeUInt32BE(reliabilityParameter, 4)
  out.writeUInt16BE(labelBytes.length, 8)
  out.writeUInt16BE(protoBytes.length, 10)
  out.set(labelBytes, 12)
  out.set(protoBytes, 12 + labelBytes.length)

  return new Uint8Array(out.buffer, out.byteOffset, out.byteLength)
}

export function encodeDataChannelAck () {
  return new Uint8Array([DCEP_DATA_CHANNEL_ACK])
}

export function decodeDcepMessage (bytes) {
  if (!bytes || bytes.length < 1) return null
  const msgType = bytes[0]

  if (msgType === DCEP_DATA_CHANNEL_ACK) {
    return { messageType: DCEP_DATA_CHANNEL_ACK }
  }

  if (msgType === DCEP_DATA_CHANNEL_OPEN) {
    if (bytes.length < 12) return null
    const view = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength)
    const channelType = bytes[1]
    const priority = view.readUInt16BE(2)
    const reliabilityParameter = view.readUInt32BE(4)
    const labelLen = view.readUInt16BE(8)
    const protoLen = view.readUInt16BE(10)
    if (12 + labelLen + protoLen > bytes.length) return null

    const ordered = (channelType & 0x80) === 0
    const mode = channelType & 0x7f
    const maxRetransmits = mode === 0x01 ? reliabilityParameter : null
    const maxPacketLifeTime = mode === 0x02 ? reliabilityParameter : null
    const label = textDecoder.decode(bytes.subarray(12, 12 + labelLen))
    const protocol = textDecoder.decode(bytes.subarray(12 + labelLen, 12 + labelLen + protoLen))

    return {
      messageType: DCEP_DATA_CHANNEL_OPEN,
      channelType,
      ordered,
      priority,
      maxRetransmits,
      maxPacketLifeTime,
      label,
      protocol
    }
  }

  return null
}

export function encodeUserPayload (data) {
  if (typeof data === 'string') {
    if (data.length === 0) {
      return { ppid: PPID_STRING_EMPTY, payload: new Uint8Array([0]), byteLength: 0 }
    }
    const payload = textEncoder.encode(data)
    return { ppid: PPID_STRING, payload, byteLength: payload.byteLength }
  }

  let bytes
  if (data instanceof Uint8Array) {
    bytes = data
  } else if (data instanceof ArrayBuffer) {
    bytes = new Uint8Array(data)
  } else if (ArrayBuffer.isView(data)) {
    bytes = new Uint8Array(data.buffer, data.byteOffset, data.byteLength)
  } else {
    throw new TypeError(`Unsupported RTCDataChannel payload type: ${typeof data}`)
  }

  if (bytes.byteLength === 0) {
    return { ppid: PPID_BINARY_EMPTY, payload: new Uint8Array([0]), byteLength: 0 }
  }
  return { ppid: PPID_BINARY, payload: bytes, byteLength: bytes.byteLength }
}

export function decodeUserPayload (ppid, payload) {
  if (ppid === PPID_STRING_EMPTY) return ''
  if (ppid === PPID_STRING) return textDecoder.decode(payload)
  if (ppid === PPID_BINARY_EMPTY) return new Uint8Array(0)
  if (ppid === PPID_BINARY) return new Uint8Array(payload)
  return null
}
