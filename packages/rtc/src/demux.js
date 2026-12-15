// RFC 7983 Section 7: Multiplexing Scheme Updates for QUIC / WebRTC UDP
// [0..3]     -> STUN / ICE
// [20..63]   -> DTLS
// [64..127]  -> TURN ChannelData
// [128..191] -> RTP / RTCP (SRTP / SRTCP)
// all else   -> ignored / dropped cleanly

export function classifyPacket (buf) {
  if (!buf || buf.length === 0) return 'unknown'
  const first = buf[0]
  if (first >= 0 && first <= 3) return 'stun'
  if (first >= 20 && first <= 63) return 'dtls'
  if (first >= 64 && first <= 127) return 'turn-channel'
  if (first >= 128 && first <= 191) return 'rtp'
  return 'unknown'
}
