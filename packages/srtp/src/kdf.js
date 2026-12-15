import crypto from 'node:crypto'
import { Buffer } from 'node:buffer'
import { RTCP_HEADER_LENGTH } from './rtp.js'

export const SRTP_AES128_CM_HMAC_SHA1_80 = 0x0001
export const SRTP_AEAD_AES_128_GCM = 0x0007

export const GCM_TAG_LENGTH = 16
export const SHA1_80_TAG_LENGTH = 10

export const LABEL_SRTP_CIPHER_KEY = 0x00
export const LABEL_SRTP_AUTH_KEY = 0x01
export const LABEL_SRTP_SALT = 0x02
export const LABEL_SRTCP_CIPHER_KEY = 0x03
export const LABEL_SRTCP_AUTH_KEY = 0x04
export const LABEL_SRTCP_SALT = 0x05

export function aesCmPrf (masterKey, masterSalt, label, outputLength, indexDivKdr = 0n) {
  if (!masterKey || masterKey.byteLength !== 16) {
    throw new TypeError('SRTP AES-128-CM PRF requires a 16-byte masterKey')
  }
  if (!masterSalt || (masterSalt.byteLength !== 12 && masterSalt.byteLength !== 14)) {
    throw new TypeError('SRTP masterSalt must be 12 bytes (AEAD-GCM) or 14 bytes (AES-CM)')
  }

  const iv = new Uint8Array(16)
  iv.set(masterSalt, 0)
  iv[7] ^= (label & 0xff)
  let r = BigInt(indexDivKdr)
  for (let i = 13; i >= 8; i--) {
    iv[i] ^= Number(r & 0xffn)
    r >>= 8n
  }

  const cipher = crypto.createCipheriv('aes-128-ctr', masterKey, iv)
  const out = Buffer.concat([cipher.update(Buffer.alloc(outputLength)), cipher.final()])
  return new Uint8Array(out.buffer, out.byteOffset, out.byteLength)
}

export function deriveSrtpSessionKeys (profile, masterKey, masterSalt) {
  if (profile === SRTP_AEAD_AES_128_GCM) {
    return {
      profile,
      srtpKey: aesCmPrf(masterKey, masterSalt, LABEL_SRTP_CIPHER_KEY, 16),
      srtpSalt: aesCmPrf(masterKey, masterSalt, LABEL_SRTP_SALT, 12),
      srtpAuthKey: null,
      srtcpKey: aesCmPrf(masterKey, masterSalt, LABEL_SRTCP_CIPHER_KEY, 16),
      srtcpSalt: aesCmPrf(masterKey, masterSalt, LABEL_SRTCP_SALT, 12),
      srtcpAuthKey: null
    }
  }
  if (profile === SRTP_AES128_CM_HMAC_SHA1_80) {
    return {
      profile,
      srtpKey: aesCmPrf(masterKey, masterSalt, LABEL_SRTP_CIPHER_KEY, 16),
      srtpAuthKey: aesCmPrf(masterKey, masterSalt, LABEL_SRTP_AUTH_KEY, 20),
      srtpSalt: aesCmPrf(masterKey, masterSalt, LABEL_SRTP_SALT, 14),
      srtcpKey: aesCmPrf(masterKey, masterSalt, LABEL_SRTCP_CIPHER_KEY, 16),
      srtcpAuthKey: aesCmPrf(masterKey, masterSalt, LABEL_SRTCP_AUTH_KEY, 20),
      srtcpSalt: aesCmPrf(masterKey, masterSalt, LABEL_SRTCP_SALT, 14)
    }
  }
  throw new RangeError(`Unsupported SRTP profile: 0x${(profile ?? 0).toString(16)}`)
}

export function buildGcmRtpIv (salt12, ssrc, roc, seq) {
  const iv = new Uint8Array(12)
  const dv = new DataView(iv.buffer)
  dv.setUint32(2, ssrc >>> 0, false)
  dv.setUint32(6, roc >>> 0, false)
  dv.setUint16(10, seq & 0xffff, false)
  for (let i = 0; i < 12; i++) iv[i] ^= salt12[i]
  return iv
}

export function buildGcmRtcpIv (salt12, ssrc, srtcpIndex) {
  const iv = new Uint8Array(12)
  const dv = new DataView(iv.buffer)
  dv.setUint32(2, ssrc >>> 0, false)
  dv.setUint32(8, srtcpIndex & 0x7fffffff, false)
  for (let i = 0; i < 12; i++) iv[i] ^= salt12[i]
  return iv
}

export function buildAesCmRtpIv (salt14, ssrc, roc, seq) {
  const iv = new Uint8Array(16)
  iv.set(salt14, 0)
  iv[4] ^= (ssrc >>> 24) & 0xff
  iv[5] ^= (ssrc >>> 16) & 0xff
  iv[6] ^= (ssrc >>> 8) & 0xff
  iv[7] ^= ssrc & 0xff
  iv[8] ^= (roc >>> 24) & 0xff
  iv[9] ^= (roc >>> 16) & 0xff
  iv[10] ^= (roc >>> 8) & 0xff
  iv[11] ^= roc & 0xff
  iv[12] ^= (seq >>> 8) & 0xff
  iv[13] ^= seq & 0xff
  return iv
}

export function buildAesCmRtcpIv (salt14, ssrc, srtcpIndex) {
  const idx = srtcpIndex & 0x7fffffff
  const iv = new Uint8Array(16)
  iv.set(salt14, 0)
  iv[4] ^= (ssrc >>> 24) & 0xff
  iv[5] ^= (ssrc >>> 16) & 0xff
  iv[6] ^= (ssrc >>> 8) & 0xff
  iv[7] ^= ssrc & 0xff
  iv[10] ^= (idx >>> 24) & 0xff
  iv[11] ^= (idx >>> 16) & 0xff
  iv[12] ^= (idx >>> 8) & 0xff
  iv[13] ^= idx & 0xff
  return iv
}

export function sealSrtpRtp (keys, headerBytes, plaintext, ssrc, roc, seq) {
  if (keys.profile === SRTP_AEAD_AES_128_GCM) {
    const iv = buildGcmRtpIv(keys.srtpSalt, ssrc, roc, seq)
    const cipher = crypto.createCipheriv('aes-128-gcm', keys.srtpKey, iv)
    cipher.setAAD(headerBytes)
    const ct = cipher.update(plaintext)
    const fin = cipher.final()
    const tag = cipher.getAuthTag()
    const out = new Uint8Array(headerBytes.byteLength + ct.byteLength + fin.byteLength + GCM_TAG_LENGTH)
    out.set(headerBytes, 0)
    out.set(ct, headerBytes.byteLength)
    out.set(fin, headerBytes.byteLength + ct.byteLength)
    out.set(tag, out.byteLength - GCM_TAG_LENGTH)
    return out
  }

  const iv = buildAesCmRtpIv(keys.srtpSalt, ssrc, roc, seq)
  const cipher = crypto.createCipheriv('aes-128-ctr', keys.srtpKey, iv)
  const ct = cipher.update(plaintext)
  const fin = cipher.final()
  const out = new Uint8Array(headerBytes.byteLength + ct.byteLength + fin.byteLength + SHA1_80_TAG_LENGTH)
  out.set(headerBytes, 0)
  out.set(ct, headerBytes.byteLength)
  out.set(fin, headerBytes.byteLength + ct.byteLength)

  const rocBuf = Buffer.alloc(4)
  rocBuf.writeUInt32BE(roc >>> 0, 0)
  const authPrefix = out.subarray(0, out.byteLength - SHA1_80_TAG_LENGTH)
  const mac = crypto.createHmac('sha1', keys.srtpAuthKey).update(authPrefix).update(rocBuf).digest()
  out.set(mac.subarray(0, SHA1_80_TAG_LENGTH), out.byteLength - SHA1_80_TAG_LENGTH)
  return out
}

export function openSrtpRtp (keys, headerBytes, bodyAndTag, ssrc, roc, seq) {
  if (keys.profile === SRTP_AEAD_AES_128_GCM) {
    if (bodyAndTag.byteLength < GCM_TAG_LENGTH) return null
    const ct = bodyAndTag.subarray(0, bodyAndTag.byteLength - GCM_TAG_LENGTH)
    const tag = bodyAndTag.subarray(bodyAndTag.byteLength - GCM_TAG_LENGTH)
    try {
      const decipher = crypto.createDecipheriv('aes-128-gcm', keys.srtpKey, buildGcmRtpIv(keys.srtpSalt, ssrc, roc, seq))
      decipher.setAAD(headerBytes)
      decipher.setAuthTag(tag)
      const p1 = decipher.update(ct)
      const p2 = decipher.final()
      const out = new Uint8Array(headerBytes.byteLength + p1.byteLength + p2.byteLength)
      out.set(headerBytes, 0)
      out.set(p1, headerBytes.byteLength)
      out.set(p2, headerBytes.byteLength + p1.byteLength)
      return out
    } catch {
      return null
    }
  }

  if (bodyAndTag.byteLength < SHA1_80_TAG_LENGTH) return null
  const ct = bodyAndTag.subarray(0, bodyAndTag.byteLength - SHA1_80_TAG_LENGTH)
  const actualTag = bodyAndTag.subarray(bodyAndTag.byteLength - SHA1_80_TAG_LENGTH)
  const rocBuf = Buffer.alloc(4)
  rocBuf.writeUInt32BE(roc >>> 0, 0)
  const expected = crypto.createHmac('sha1', keys.srtpAuthKey).update(headerBytes).update(ct).update(rocBuf).digest().subarray(0, SHA1_80_TAG_LENGTH)
  if (!crypto.timingSafeEqual(expected, actualTag)) return null

  const decipher = crypto.createDecipheriv('aes-128-ctr', keys.srtpKey, buildAesCmRtpIv(keys.srtpSalt, ssrc, roc, seq))
  const p1 = decipher.update(ct)
  const p2 = decipher.final()
  const out = new Uint8Array(headerBytes.byteLength + p1.byteLength + p2.byteLength)
  out.set(headerBytes, 0)
  out.set(p1, headerBytes.byteLength)
  out.set(p2, headerBytes.byteLength + p1.byteLength)
  return out
}

export function sealSrtpRtcp (keys, rtcpPacket, ssrc, srtcpIndex) {
  const header = rtcpPacket.subarray(0, RTCP_HEADER_LENGTH)
  const body = rtcpPacket.subarray(RTCP_HEADER_LENGTH)
  const eIndex = ((0x80000000 | (srtcpIndex & 0x7fffffff)) >>> 0)
  const trailer = Buffer.alloc(4)
  trailer.writeUInt32BE(eIndex, 0)

  if (keys.profile === SRTP_AEAD_AES_128_GCM) {
    const aad = Buffer.concat([Buffer.from(header), trailer])
    const cipher = crypto.createCipheriv('aes-128-gcm', keys.srtcpKey, buildGcmRtcpIv(keys.srtcpSalt, ssrc, srtcpIndex))
    cipher.setAAD(aad)
    const ct = cipher.update(body)
    const fin = cipher.final()
    const tag = cipher.getAuthTag()
    const out = new Uint8Array(8 + ct.byteLength + fin.byteLength + GCM_TAG_LENGTH + 4)
    out.set(header, 0)
    out.set(ct, 8)
    out.set(fin, 8 + ct.byteLength)
    out.set(tag, out.byteLength - 20)
    out.set(trailer, out.byteLength - 4)
    return out
  }

  const cipher = crypto.createCipheriv('aes-128-ctr', keys.srtcpKey, buildAesCmRtcpIv(keys.srtcpSalt, ssrc, srtcpIndex))
  const ct = cipher.update(body)
  const fin = cipher.final()
  const out = new Uint8Array(8 + ct.byteLength + fin.byteLength + 4 + SHA1_80_TAG_LENGTH)
  out.set(header, 0)
  out.set(ct, 8)
  out.set(fin, 8 + ct.byteLength)
  out.set(trailer, out.byteLength - 14)
  const prefix = out.subarray(0, out.byteLength - SHA1_80_TAG_LENGTH)
  const mac = crypto.createHmac('sha1', keys.srtcpAuthKey).update(prefix).digest()
  out.set(mac.subarray(0, SHA1_80_TAG_LENGTH), out.byteLength - SHA1_80_TAG_LENGTH)
  return out
}

export function openSrtpRtcp (keys, srtcpPacket, checkReplay) {
  const dv = new DataView(srtcpPacket.buffer, srtcpPacket.byteOffset, srtcpPacket.byteLength)
  const ssrc = dv.getUint32(4, false)

  if (keys.profile === SRTP_AEAD_AES_128_GCM) {
    if (srtcpPacket.byteLength < 8 + GCM_TAG_LENGTH + 4) return null
    const eIndex = dv.getUint32(srtcpPacket.byteLength - 4, false)
    const encrypted = (eIndex & 0x80000000) !== 0
    const index = eIndex & 0x7fffffff
    if (checkReplay && !checkReplay(ssrc, BigInt(index))) return null

    const header = srtcpPacket.subarray(0, 8)
    const body = srtcpPacket.subarray(8, srtcpPacket.byteLength - 20)
    const tag = srtcpPacket.subarray(srtcpPacket.byteLength - 20, srtcpPacket.byteLength - 4)
    const idxBytes = srtcpPacket.subarray(srtcpPacket.byteLength - 4)
    try {
      const decipher = crypto.createDecipheriv('aes-128-gcm', keys.srtcpKey, buildGcmRtcpIv(keys.srtcpSalt, ssrc, index))
      if (encrypted) {
        decipher.setAAD(Buffer.concat([Buffer.from(header), Buffer.from(idxBytes)]))
        decipher.setAuthTag(tag)
        const p1 = decipher.update(body)
        const p2 = decipher.final()
        const out = new Uint8Array(8 + p1.byteLength + p2.byteLength)
        out.set(header, 0)
        out.set(p1, 8)
        out.set(p2, 8 + p1.byteLength)
        return { packet: out, ssrc, index }
      }
      decipher.setAAD(Buffer.concat([Buffer.from(header), Buffer.from(body), Buffer.from(idxBytes)]))
      decipher.setAuthTag(tag)
      decipher.final()
      const out = new Uint8Array(8 + body.byteLength)
      out.set(header, 0)
      out.set(body, 8)
      return { packet: out, ssrc, index }
    } catch {
      return null
    }
  }

  if (srtcpPacket.byteLength < 8 + 4 + SHA1_80_TAG_LENGTH) return null
  const authLen = srtcpPacket.byteLength - SHA1_80_TAG_LENGTH
  const actualTag = srtcpPacket.subarray(authLen)
  const expected = crypto.createHmac('sha1', keys.srtcpAuthKey).update(srtcpPacket.subarray(0, authLen)).digest().subarray(0, SHA1_80_TAG_LENGTH)
  if (!crypto.timingSafeEqual(expected, actualTag)) return null

  const eIndex = dv.getUint32(authLen - 4, false)
  const encrypted = (eIndex & 0x80000000) !== 0
  const index = eIndex & 0x7fffffff
  if (checkReplay && !checkReplay(ssrc, BigInt(index))) return null

  const header = srtcpPacket.subarray(0, 8)
  const body = srtcpPacket.subarray(8, authLen - 4)
  if (!encrypted) {
    const out = new Uint8Array(8 + body.byteLength)
    out.set(header, 0)
    out.set(body, 8)
    return { packet: out, ssrc, index }
  }
  const decipher = crypto.createDecipheriv('aes-128-ctr', keys.srtcpKey, buildAesCmRtcpIv(keys.srtcpSalt, ssrc, index))
  const p1 = decipher.update(body)
  const p2 = decipher.final()
  const out = new Uint8Array(8 + p1.byteLength + p2.byteLength)
  out.set(header, 0)
  out.set(p1, 8)
  out.set(p2, 8 + p1.byteLength)
  return { packet: out, ssrc, index }
}
