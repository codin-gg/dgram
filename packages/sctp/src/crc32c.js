// Castagnoli CRC-32c (polynomial 0x1EDC6F41, reflected 0x82F63B78)
const CRC32C_TABLE = new Uint32Array(256)

for (let i = 0; i < 256; i++) {
  let c = i
  for (let bit = 0; bit < 8; bit++) {
    c = (c & 1) !== 0 ? (0x82f63b78 ^ (c >>> 1)) : (c >>> 1)
  }
  CRC32C_TABLE[i] = c >>> 0
}

export function crc32c (bytes) {
  let crc = 0xffffffff
  for (let i = 0; i < bytes.byteLength; i++) {
    crc = CRC32C_TABLE[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8)
  }
  return (crc ^ 0xffffffff) >>> 0
}

export function crc32cSctp (bytes) {
  let crc = 0xffffffff
  const len = bytes.byteLength
  const headEnd = Math.min(len, 8)
  const zeroEnd = Math.min(len, 12)
  for (let i = 0; i < headEnd; i++) {
    crc = CRC32C_TABLE[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8)
  }
  for (let i = headEnd; i < zeroEnd; i++) {
    crc = CRC32C_TABLE[crc & 0xff] ^ (crc >>> 8)
  }
  for (let i = 12; i < len; i++) {
    crc = CRC32C_TABLE[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8)
  }
  return (crc ^ 0xffffffff) >>> 0
}
