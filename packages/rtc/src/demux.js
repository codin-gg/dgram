// RFC 7983 Section 7: Multiplexing Scheme Updates for QUIC / WebRTC UDP
// [0..3]    -> STUN / ICE
// [20..63]  -> DTLS
// all else  -> ignored / dropped cleanly

export function classifyPacket (buf) {
  if (!buf || buf.length === 0) return 'unknown'
  const first = buf[0]
  if (first >= 0 && first <= 3) return 'stun'
  if (first >= 20 && first <= 63) return 'dtls'
  return 'unknown'
}
