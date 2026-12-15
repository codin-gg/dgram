export const RTP_FIXED_HEADER_LENGTH = 12
export const RTCP_HEADER_LENGTH = 8

// RFC 6716 Section 3.1 Table 2: Opus TOC configuration table (configs 0..31)
const OPUS_CONFIG_TABLE = [
  ['silk', 'NB', 10], ['silk', 'NB', 20], ['silk', 'NB', 40], ['silk', 'NB', 60],
  ['silk', 'MB', 10], ['silk', 'MB', 20], ['silk', 'MB', 40], ['silk', 'MB', 60],
  ['silk', 'WB', 10], ['silk', 'WB', 20], ['silk', 'WB', 40], ['silk', 'WB', 60],
  ['hybrid', 'SWB', 10], ['hybrid', 'SWB', 20], ['hybrid', 'FB', 10], ['hybrid', 'FB', 20],
  ['celt', 'NB', 2.5], ['celt', 'NB', 5], ['celt', 'NB', 10], ['celt', 'NB', 20],
  ['celt', 'WB', 2.5], ['celt', 'WB', 5], ['celt', 'WB', 10], ['celt', 'WB', 20],
  ['celt', 'SWB', 2.5], ['celt', 'SWB', 5], ['celt', 'SWB', 10], ['celt', 'SWB', 20],
  ['celt', 'FB', 2.5], ['celt', 'FB', 5], ['celt', 'FB', 10], ['celt', 'FB', 20]
]

export function isRtcpPacket (buf) {
  if (!buf || buf.byteLength < RTCP_HEADER_LENGTH) return false
  if ((buf[0] & 0xc0) !== 0x80) return false
  return buf[1] >= 192 && buf[1] <= 223
}

export function parseRtpHeader (input) {
  if (!input) return null
  const buf = input instanceof Uint8Array ? input : new Uint8Array(input)
  if (buf.byteLength < RTP_FIXED_HEADER_LENGTH) return null
  if ((buf[0] & 0xc0) !== 0x80 || isRtcpPacket(buf)) return null

  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength)
  const padding = (buf[0] & 0x20) !== 0
  const extension = (buf[0] & 0x10) !== 0
  const csrcCount = buf[0] & 0x0f
  const marker = (buf[1] & 0x80) !== 0
  const payloadType = buf[1] & 0x7f
  const sequenceNumber = dv.getUint16(2, false)
  const timestamp = dv.getUint32(4, false)
  const ssrc = dv.getUint32(8, false)

  let headerLength = RTP_FIXED_HEADER_LENGTH + (csrcCount * 4)
  if (headerLength > buf.byteLength) return null

  const csrcs = new Array(csrcCount)
  for (let i = 0; i < csrcCount; i++) {
    csrcs[i] = dv.getUint32(12 + (i * 4), false)
  }

  let extensionProfile = null
  let extensionData = null
  if (extension) {
    if (headerLength + 4 > buf.byteLength) return null
    extensionProfile = dv.getUint16(headerLength, false)
    const extWords = dv.getUint16(headerLength + 2, false)
    const extBytes = extWords * 4
    if (headerLength + 4 + extBytes > buf.byteLength) return null
    extensionData = buf.subarray(headerLength + 4, headerLength + 4 + extBytes)
    headerLength += 4 + extBytes
  }

  return {
    version: 2,
    padding,
    extension,
    csrcCount,
    marker,
    payloadType,
    sequenceNumber,
    timestamp,
    ssrc,
    csrcs,
    extensionProfile,
    extensionData,
    headerLength
  }
}

export function parseRtpPacket (input) {
  if (!input) return null
  const buf = input instanceof Uint8Array ? input : new Uint8Array(input)
  const header = parseRtpHeader(buf)
  if (!header) return null
  return {
    header,
    headerBytes: buf.subarray(0, header.headerLength),
    payload: buf.subarray(header.headerLength)
  }
}

export function encodeRtpPacket (header, payload = new Uint8Array(0)) {
  const {
    padding = false,
    marker = false,
    payloadType = 111,
    sequenceNumber = 0,
    timestamp = 0,
    ssrc = 0,
    csrcs = [],
    extensionProfile = null,
    extensionData = null
  } = header || {}

  if (csrcs.length > 15) throw new RangeError('RTP CSRC count cannot exceed 15')
  const body = payload instanceof Uint8Array ? payload : new Uint8Array(payload)
  const hasExt = extensionProfile !== null && extensionData !== null
  const extRaw = hasExt ? (extensionData instanceof Uint8Array ? extensionData : new Uint8Array(extensionData)) : null
  const extPaddedLen = hasExt ? ((extRaw.byteLength + 3) & ~3) : 0
  const headerLen = RTP_FIXED_HEADER_LENGTH + (csrcs.length * 4) + (hasExt ? 4 + extPaddedLen : 0)

  const out = new Uint8Array(headerLen + body.byteLength)
  const dv = new DataView(out.buffer)
  out[0] = 0x80 | (padding ? 0x20 : 0) | (hasExt ? 0x10 : 0) | (csrcs.length & 0x0f)
  out[1] = (marker ? 0x80 : 0) | (payloadType & 0x7f)
  dv.setUint16(2, sequenceNumber & 0xffff, false)
  dv.setUint32(4, timestamp >>> 0, false)
  dv.setUint32(8, ssrc >>> 0, false)

  let offset = 12
  for (let i = 0; i < csrcs.length; i++) {
    dv.setUint32(offset, csrcs[i] >>> 0, false)
    offset += 4
  }
  if (hasExt) {
    dv.setUint16(offset, extensionProfile & 0xffff, false)
    dv.setUint16(offset + 2, extPaddedLen / 4, false)
    out.set(extRaw, offset + 4)
    offset += 4 + extPaddedLen
  }
  out.set(body, offset)
  return out
}

export function rewriteRtpHeader (packet, overrides = {}) {
  const src = packet instanceof Uint8Array ? packet : new Uint8Array(packet)
  if (!parseRtpHeader(src)) throw new TypeError('Invalid RTP packet for header rewrite')
  const out = new Uint8Array(src)
  const dv = new DataView(out.buffer)
  if (overrides.marker !== undefined || overrides.payloadType !== undefined) {
    const marker = overrides.marker !== undefined ? Boolean(overrides.marker) : (out[1] & 0x80) !== 0
    const pt = overrides.payloadType !== undefined ? (overrides.payloadType & 0x7f) : (out[1] & 0x7f)
    out[1] = (marker ? 0x80 : 0) | pt
  }
  if (overrides.sequenceNumber !== undefined) dv.setUint16(2, overrides.sequenceNumber & 0xffff, false)
  if (overrides.timestamp !== undefined) dv.setUint32(4, overrides.timestamp >>> 0, false)
  if (overrides.ssrc !== undefined) dv.setUint32(8, overrides.ssrc >>> 0, false)
  return out
}

export function inspectOpusPacket (payload) {
  if (!payload || payload.byteLength === 0) return null
  const toc = payload[0]
  const config = (toc >>> 3) & 0x1f
  const stereo = (toc & 0x04) !== 0
  const frameCode = toc & 0x03
  const [mode, bandwidth, frameSizeMs] = OPUS_CONFIG_TABLE[config]
  return {
    config,
    mode,
    bandwidth,
    sampleRateHz: 48000,
    frameSizeMs,
    stereo,
    frameCode,
    dtx: payload.byteLength <= 2
  }
}
