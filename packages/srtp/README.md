# `@dgram/srtp`

Zero-dependency SRTP & SRTCP cryptographic engine, RTP header codec/rewriter, and 48 kHz Opus TOC frame inspector for Node.js `>= 24.0.0`.

## Implemented Specifications

- [RFC 3711](https://datatracker.ietf.org/doc/html/rfc3711) — The Secure Real-time Transport Protocol (SRTP): AES-128-CM PRF key derivation, 32-bit Rollover Counter (`ROC`) estimation, `SRTP_AES128_CM_HMAC_SHA1_80` (`0x0001`), and 64-packet anti-replay window
- [RFC 5764](https://datatracker.ietf.org/doc/html/rfc5764) — DTLS-SRTP protection profile identifiers (`0x0001`, `0x0007`)
- [RFC 7714](https://datatracker.ietf.org/doc/html/rfc7714) — AES-GCM Authenticated Encryption in the Secure Real-time Transport Protocol (`SRTP_AEAD_AES_128_GCM` `0x0007`)
- [RFC 3550](https://datatracker.ietf.org/doc/html/rfc3550) — RTP: A Transport Protocol for Real-Time Applications (fixed header, CSRC list, header extensions, RTCP demux)
- [RFC 6716](https://datatracker.ietf.org/doc/html/rfc6716) — Definition of the Opus Audio Codec (`Section 3.1` TOC configuration table)

## Public API

### `SrtpSession`
```js
import { SrtpSession, SRTP_AEAD_AES_128_GCM } from '@dgram/srtp'

// Direct instantiation from master keys or derived from a connected @dgram/dtls DtlsSession:
using srtp = SrtpSession.fromDtls(dtlsSession, {
  allowReplay: false,
  maxTrackedSsrcs: 64, // bounded FIFO SSRC map cap
  timers: DEFAULT_SRTP_TIMERS
})
```
- `new SrtpSession({ profile = SRTP_AEAD_AES_128_GCM, localMasterKey, localMasterSalt, remoteMasterKey?, remoteMasterSalt?, localSessionKeys?, remoteSessionKeys?, allowReplay = false, maxTrackedSsrcs = 64, timers = DEFAULT_SRTP_TIMERS })`
- `SrtpSession.fromDtls(dtlsSession, options?)`
- `srtp.protectRtp(rtpBytes)` / `srtp.unprotectRtp(srtpBytes)` — Seals or authenticates/decrypts RTP packets (returns `null` on replay or authentication failure before mutating SSRC state).
- `srtp.protectRtcp(rtcpBytes)` / `srtp.unprotectRtcp(srtcpBytes)` — Seals or authenticates/decrypts SRTCP packets (supports both `E=1` encrypted and `E=0` auth-only SRTCP).
- `srtp.protect(packet)` / `srtp.unprotect(packet)` — Auto-dispatches RTP vs RTCP via `isRtcpPacket(packet)`.
- `srtp.trackedSsrcCount` — Read-only maximum tracked SSRC table size (bounded by `maxTrackedSsrcs`).
- `srtp.close()` / `srtp[Symbol.dispose]()`

### RTP & Opus Helpers
- `isRtcpPacket(buf)` — Distinguishes RTCP (`PT 192..223`) from RTP.
- `parseRtpHeader(buf)` / `parseRtpPacket(buf)` — Parses RTP v2 header, CSRCs, and header extensions.
- `encodeRtpPacket(header, payload)` — Serializes an RTP v2 packet (`Uint8Array`).
- `rewriteRtpHeader(packet, { marker?, payloadType?, sequenceNumber?, timestamp?, ssrc? })` — Clones and rewrites RTP header fields for zero-codec SFU/bridge forwarding.
- `inspectOpusPacket(payload)` — Parses the RFC 6716 Opus TOC byte into `{ config, mode, bandwidth, sampleRateHz: 48000, frameSizeMs, stereo, frameCode, dtx }`.

## Limitations

- Packet protection and header inspection only — no audio/video codec DSP, jitter buffering, or RTCP NACK/TWCC feedback generation.

## License

[MIT](https://github.com/codin-gg/dgram/blob/main/LICENSE) © Ivo von Putzer Reibegg <ivo.putzer@gmail.com>
