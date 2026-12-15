# `@dgram/*`

Zero-dependency, pure Node.js v26 ESM datagram & WebRTC DataChannel protocol stack built straight on `node:dgram` and `node:crypto`.

No `libwebrtc`. No `libdatachannel`. No C++/Rust addons. No `node-gyp`. No TypeScript build step. Wire-compatible with real Chromium, Safari, and Firefox out of the box.

---

## Packages

| Package | Layer & RFCs | Role |
| :--- | :--- | :--- |
| `@dgram/sdp` | RFC 8866, RFC 8839, RFC 8841 | Minimal WebRTC SDP parser & serializer (`a=ice-lite`, `a=fingerprint:sha-256`, `a=sctp-port:5000`, `raddr`/`rport`). |
| `@dgram/stun` | RFC 8489, RFC 8445 | STUN `Binding` codec (`XOR-MAPPED-ADDRESS`, `MESSAGE-INTEGRITY` HMAC-SHA1, `FINGERPRINT` CRC32) & `ice-lite` responder. |
| `@dgram/turn` | RFC 8656 | TURN UDP client (`Allocate` `401`/`438` MD5 `HA1`, `Refresh`, `CreatePermission`, `ChannelBind` `0x4000..0x7FFF`, 4-byte `ChannelData`). |
| `@dgram/ice` | RFC 8445 | Full ICE agent (`host`/`srflx`/`prflx`/`relay` gathering, pair priority pruning, paced checklist, `487 Role Conflict`, `USE-CANDIDATE`). |
| `@dgram/dtls` | RFC 6347, RFC 5764, RFC 8827 | DTLS 1.2 (`TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256` on `P-256`), X.509 DER cert generator, mutual `CertificateVerify`, and `EXTRACTOR-dtls_srtp`. |
| `@dgram/srtp` | RFC 3711, RFC 5764, RFC 7714 | `SRTP_AEAD_AES_128_GCM` (`0x0007`) & `SRTP_AES128_CM_HMAC_SHA1_80` (`0x0001`) SRTP/SRTCP engine & zero-codec 48kHz Opus frame inspector. |
| `@dgram/sctp` | RFC 4960, RFC 8261, RFC 6525, RFC 8831, RFC 8832 | Userland SCTP over DTLS (`CRC32c` Castagnoli, 4-way `COOKIE-ECHO`, ordered/fragmented `TSN` chunks, Stream Reset) + DCEP (`PPID 50/51/53/56/57`). |
| `@dgram/rtc` | W3C WebRTC 1.0, RFC 7983 | Drop-in `RTCPeerConnection` and `RTCDataChannel` (`EventTarget`) multiplexing STUN/ICE/TURN + DTLS + SRTP + SCTP over `node:dgram`. |

---

## Quickstart

Requires **Node.js v26+** (`0` runtime npm dependencies).

```js
import { RTCPeerConnection } from '@dgram/rtc'

const pc = new RTCPeerConnection()
const dc = pc.createDataChannel('chat')

dc.addEventListener('open', () => {
  dc.send('hello from pure node:dgram')
})

dc.addEventListener('message', (event) => {
  console.log('received:', event.data)
})

const offer = await pc.createOffer()
await pc.setLocalDescription(offer)
// Exchange offer.sdp / answer.sdp with Chrome, Safari, Firefox, or another Node peer
```

---

## Development & Verification

```bash
# Lint with neostandard
npm run lint

# Run unit + Node-to-Node wire protocol suites (>= 95% line coverage gate)
npm test

# Run real browser wire-interop test against headless Chrome / Chromium
npm run test:browser
```

---

## License

`0BSD` — `codin.gg`
