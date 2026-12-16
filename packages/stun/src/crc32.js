const CRC32_TABLE = new Uint32Array(256)

for (let i = 0; i < 256; i++) {
  let c = i
  for (let bit = 0; bit < 8; bit++) {
    c = (c & 1) !== 0 ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1)
  }
  CRC32_TABLE[i] = c >>> 0
}

export const STUN_FINGERPRINT_XOR = 0x5354554e

export function crc32 (...chunks) {
  let crc = 0xffffffff
  for (const bytes of chunks) {
    for (let i = 0; i < bytes.byteLength; i++) {
      crc = CRC32_TABLE[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8)
    }
  }
  return (crc ^ 0xffffffff) >>> 0
}

export function stunFingerprint (...chunks) {
  return (crc32(...chunks) ^ STUN_FINGERPRINT_XOR) >>> 0
}
