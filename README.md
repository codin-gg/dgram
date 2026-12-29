# `@dgram/*`

Zero-dependency, pure ES2026 Node.js datagram & WebRTC protocol stack built directly on `node:dgram` and `node:crypto`.

No `libwebrtc`. No `libdatachannel`. No C++ or Rust addons. No `node-gyp`. No build step. Pure `Uint8Array` + `DataView` wire codecs (`0` `node:buffer` imports anywhere in the repository), ES2025 Iterator Helpers, real `#private` encapsulation, `Promise.withResolvers()`, `using` (`[Symbol.dispose]()`) lifecycle management, and deterministic dependency-injection ports.


## Requirements

- **Runtime:** Node.js `>= 24.0.0`
- **External Runtime Dependencies:** `0`


## Architecture & Packages

| Package | Specifications | Responsibility |
| :--- | :--- | :--- |
| [`@dgram/sdp`](./packages/sdp) | [RFC 8866](https://datatracker.ietf.org/doc/html/rfc8866), [RFC 8839](https://datatracker.ietf.org/doc/html/rfc8839), [RFC 8841](https://datatracker.ietf.org/doc/html/rfc8841), [RFC 8122](https://datatracker.ietf.org/doc/html/rfc8122) | WebRTC DataChannel SDP parser, serializer, ICE credential generator, and `a=candidate` codec (`raddr`/`rport`, `sctp-port`). |
| [`@dgram/stun`](./packages/stun) | [RFC 8489](https://datatracker.ietf.org/doc/html/rfc8489), [RFC 8445](https://datatracker.ietf.org/doc/html/rfc8445), [RFC 5769](https://datatracker.ietf.org/doc/html/rfc5769) | STUN `Binding` codec (`XOR-MAPPED-ADDRESS` IPv4/IPv6, `MESSAGE-INTEGRITY` HMAC-SHA1, `FINGERPRINT` CRC-32), shared TLV framing, and `IceLiteAgent`. |
| [`@dgram/turn`](./packages/turn) | [RFC 8656](https://datatracker.ietf.org/doc/html/rfc8656), [RFC 8489](https://datatracker.ietf.org/doc/html/rfc8489) | TURN UDP client (`Allocate` with `401`/`438` long-term MD5 credential challenge, `Refresh`, `CreatePermission`, `ChannelBind` `0x4000..0x7FFF`, 4-byte `ChannelData`). |
| [`@dgram/ice`](./packages/ice) | [RFC 8445](https://datatracker.ietf.org/doc/html/rfc8445), [RFC 8838](https://datatracker.ietf.org/doc/html/rfc8838) | Full ICE agent (`host`, `srflx`, `prflx`, `relay` gathering, socket-family filtering, pair priority sorting/pruning, `Ta`-paced checklist, `487 Role Conflict` resolution, `USE-CANDIDATE` nomination). |
| [`@dgram/dtls`](./packages/dtls) | [RFC 6347](https://datatracker.ietf.org/doc/html/rfc6347), [RFC 7627](https://datatracker.ietf.org/doc/html/rfc7627), [RFC 5764](https://datatracker.ietf.org/doc/html/rfc5764), [RFC 8827](https://datatracker.ietf.org/doc/html/rfc8827) | DTLS 1.2 record/flight/reassembly engine (`TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256` on `P-256`), ASN.1 DER X.509v3 certificate generator, mutual `CertificateVerify`, and `EXTRACTOR-dtls_srtp`. |
| [`@dgram/srtp`](./packages/srtp) | [RFC 3711](https://datatracker.ietf.org/doc/html/rfc3711), [RFC 5764](https://datatracker.ietf.org/doc/html/rfc5764), [RFC 7714](https://datatracker.ietf.org/doc/html/rfc7714), [RFC 6716](https://datatracker.ietf.org/doc/html/rfc6716) | `SRTP_AEAD_AES_128_GCM` (`0x0007`) & `SRTP_AES128_CM_HMAC_SHA1_80` (`0x0001`) SRTP/SRTCP engine with 64-packet anti-replay windows, ROC estimation, RTP header rewriter, and 48 kHz Opus TOC inspector. |
| [`@dgram/sctp`](./packages/sctp) | [RFC 9260](https://datatracker.ietf.org/doc/html/rfc9260), [RFC 8261](https://datatracker.ietf.org/doc/html/rfc8261), [RFC 6525](https://datatracker.ietf.org/doc/html/rfc6525), [RFC 8831](https://datatracker.ietf.org/doc/html/rfc8831), [RFC 8832](https://datatracker.ietf.org/doc/html/rfc8832) | Userland SCTP over DTLS (`CRC-32c` Castagnoli, signed 4-way `COOKIE-ECHO`, bounded `TSN`/`SSN` fragmentation & `SACK` fast-retransmit, stream reset `RE-CONFIG`) and DCEP (`PPID 50/51/53/56/57`). |
| [`@dgram/rtc`](./packages/rtc) | [W3C WebRTC 1.0](https://www.w3.org/TR/webrtc/), [RFC 7983](https://datatracker.ietf.org/doc/html/rfc7983) | `RTCPeerConnection` and `RTCDataChannel` (`EventTarget`) multiplexing STUN/ICE/TURN, DTLS 1.2, SCTP DataChannels, and DTLS-SRTP RTP/RTCP packets over `node:dgram`. |


## Quickstart

```js
import { RTCPeerConnection } from '@dgram/rtc'

using pc = new RTCPeerConnection({
  iceServers: [{ urls: 'stun:stun.l.google.com:19302' }]
})

const dc = pc.createDataChannel('telemetry', { ordered: true })

dc.onopen = () => {
  dc.send('hello from pure node:dgram')
}

dc.onmessage = (event) => {
  console.log('received:', event.data)
}

const offer = await pc.createOffer()
await pc.setLocalDescription(offer)
// Exchange offer.sdp / answer.sdp + ICE candidates with a browser or Node peer.
// Exiting the lexical `using` block automatically disposes sockets, timers, and DTLS/SCTP state.
```

## When to Choose `@dgram/*` (vs. Alternatives)

| Requirement | `@dgram/*` | `node-datachannel` / `@roamhq/wrtc` | `werift` | `ws` (WebSockets) |
| :--- | :--- | :--- | :--- | :--- |
| **Install & CI Footprint** | **`0` deps, pure ESM, `0` native builds** | C++ prebuilds / `node-gyp` / CMake | ~45k LOC TypeScript + npm deps | Pure JS (TCP only) |
| **Browser P2P Wire Interop** | **Yes** (Chrome, Firefox, Safari) | Yes | Yes | No (requires server; no P2P NAT punch) |
| **Unordered / Unreliable UDP Semantics** | **Yes** (`{ ordered: false }`, zero TCP HOL blocking) | Yes | Yes | No (TCP head-of-line blocking) |
| **Standalone Protocol Layers** | **Yes** (`sdp`, `stun`, `turn`, `ice`, `dtls`, `srtp`, `sctp`, `rtc`) | No (monolithic native binding) | Partial (monorepo internals) | N/A |
| **Deterministic In-Memory Unit Testing** | **Yes** (`< 2ms`, fake clocks, `0` OS sockets) | No (real OS threads & sockets) | Partial | No (TCP loopback) |
| **Audio / Video Codec Transcoding & High-Density SFU (`>1k` peers)** | **No** (raw SRTP/Opus packet relay only) | Yes (`libwebrtc` / C++ throughput) | Partial (JS RTP/VP8) | N/A |

### Choose `@dgram/*` when:
- **You want zero `node-gyp` and zero C++ prebuild fragility** across Alpine containers, Windows/macOS/Linux CI runners, serverless workers, and new Node.js majors just to speak `RTCDataChannel` or DTLS-SRTP.
- **You are testing WebRTC protocols in CI** and want full DTLS 1.2 + SCTP + ICE state-machine tests running deterministically in `< 2ms` in memory (plus headless browser verification) instead of spinning up multi-tab Playwright fleets.
- **You are building CLI peers, headless bots, MCP/agent bridges, or IoT gateways** that punch through NATs via STUN/TURN (`@dgram/ice`, `@dgram/turn`) to talk directly P2P with browsers.
- **You only need a single protocol layer** — e.g. standalone `@dgram/stun`, `@dgram/turn`, `@dgram/dtls`, `@dgram/srtp`, or userland `@dgram/sctp` over custom datagram transports.

### Choose something else when:
- **You need video encoding/decoding, jitter buffers, or a 2,000-peer media SFU:** use [`mediasoup`](https://mediasoup.org/), [`LiveKit`](https://livekit.io/), or [`Pion`](https://github.com/pion/webrtc) (C++/Rust/Go).
- **You are saturating `> 100 MB/s` per core of sustained DataChannel bulk transfers:** use C++ [`node-datachannel`](https://github.com/murat-dogan/node-datachannel).
- **Both endpoints already talk to a central HTTP server and don't care about TCP head-of-line blocking:** use standard WebSockets.


## Runnable Examples

Each example is a self-contained script demonstrating a distinct `@dgram/*` workload without native addons:

- **Node-to-Node UDP DataChannels & CLI/Agent Peers:** Zero-build P2P messaging, binary telemetry, and pre-negotiated control streams over `node:dgram` — see [`examples/01-loopback-datachannel.js`](./examples/01-loopback-datachannel.js).
- **Browser-to-CLI / Local Devtools & IoT Gateways:** Stream low-latency browser `RTCDataChannel` messages directly into a Node.js process over Full ICE (`@dgram/ice`) without WebSocket TCP head-of-line blocking — see [`examples/02-browser-to-terminal.js`](./examples/02-browser-to-terminal.js).
- **Sub-5ms Deterministic WebRTC Unit & Chaos Testing:** Inject virtual in-memory sockets and fake clocks to run full DTLS 1.2 + SCTP + DataChannel handshakes in `< 2ms` with zero OS sockets or wall-clock sleeps — see [`examples/03-sub-5ms-unit-testing.js`](./examples/03-sub-5ms-unit-testing.js).
- **Zero-Codec Encrypted Opus / RTP Packet Bridges:** Terminate DTLS-SRTP, inspect 48 kHz Opus TOC headers, rewrite SSRC/sequence numbers, and forward encrypted audio packets across peers without transcoding — see [`examples/04-opus-srtp-bridge.js`](./examples/04-opus-srtp-bridge.js).
- **External STUN `srflx` NAT Discovery & Full-ICE DataChannels:** Query live public STUN servers (`stun.cloudflare.com`, `stun.l.google.com`) to gather `srflx` public address mappings (`raddr`/`rport`) and complete a Full-ICE DataChannel roundtrip — see [`examples/05-external-stun.js`](./examples/05-external-stun.js).

```bash
node examples/01-loopback-datachannel.js
node examples/02-browser-to-terminal.js
node examples/03-sub-5ms-unit-testing.js
node examples/04-opus-srtp-bridge.js
node examples/05-external-stun.js
```


## Key Engineering Strengths

- **Zero Native Build Chain:** Installs instantaneously across Linux, macOS, Windows, containers, and CI runners without `node-gyp`, Python, CMake, or prebuilt binary downloads.
- **Composable Protocol Layers:** Every package has strict layer boundaries and zero upward dependencies; use `@dgram/stun`, `@dgram/turn`, `@dgram/dtls`, `@dgram/srtp`, or `@dgram/sctp` independently in custom UDP protocols.
- **Modern ES2026 Encapsulation:** Pure `Uint8Array`/`DataView` wire buffers (zero `node:buffer`), ES2025 Iterator Helpers, real `#private` fields and methods (including DTLS/SRTP key material), `Promise.withResolvers()`, and `using` (`[Symbol.dispose]()`) on all lifecycle classes (`IceLiteAgent`, `TurnClient`, `IceAgent`, `DtlsSession`, `SrtpSession`, `SctpAssociation`, `RTCDataChannel`, `RTCPeerConnection`).
- **Deterministic Dependency Injection (`0ms` Sleeps):** Sockets (`createSocket`), network interface discovery (`discoverAddresses`), and clocks (`timers`, with `setTimeout`/`setInterval` returning `{ unref () {} }` handles matching Node's `Timeout`) are injectable across every stateful class, allowing unit and chaos suites to simulate NATs, blackholes, packet loss, and exponential RTO backoff in milliseconds without real wall-clock timers.
- **Multi-Tier Verification:**
  - Deterministic unit & wire-vector tests (`100%` line, function, and branch coverage across all packages).
  - Seeded `yieldx` wire-mutation and adversarial loss/reorder/duplication chaos fuzzers (`yieldx -p 2 test/*.fuzz.js`, `571` permutations).
  - Live wire-interop tests against real headless Chromium (`ice-lite` Browser/Node Offers and `{ iceMode: 'full' }` Full ICE, dynamic + negotiated channels, 64 KiB fragmented binary transfers).


## Scope, Non-Goals & Limitations

`@dgram/*` is deliberately scoped as a compact, auditable userland protocol stack. Know its boundaries before choosing it:

1. **No Media Codecs, Jitter Buffer, or Transcoding:** `@dgram/srtp` and `@dgram/rtc` (`pc.sendRtp`, `pc.onrtp`) encrypt, decrypt, inspect (48 kHz Opus TOC), and forward raw RTP/RTCP packets. There is no built-in audio/video encoder/decoder (VP8/VP9/H.264/AV1/Opus DSP), jitter buffer, NACK/PLI/TWCC congestion loop, or `MediaStreamTrack` API.
2. **Single-Cipher DTLS 1.2 Baseline:** `@dgram/dtls` implements the mandatory WebRTC cipher suite `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256` (`0xC02B`) on `P-256` ([RFC 8827 Section 6.5](https://datatracker.ietf.org/doc/html/rfc8827#section-6.5)) with Extended Master Secret ([RFC 7627](https://datatracker.ietf.org/doc/html/rfc7627)) and mutual X.509 `CertificateVerify`. RSA certificates, additional cipher suites, session resumption, and DTLS 1.3 ([RFC 9147](https://datatracker.ietf.org/doc/html/rfc9147)) are not implemented.
3. **UDP-Only Transport (`udp4` Default Sockets):** ICE-TCP ([RFC 6544](https://datatracker.ietf.org/doc/html/rfc6544)), TURN-over-TCP, and TURN-over-TLS (`turns:`) are not supported. Default socket factories bind IPv4 UDP (`dgram.createSocket('udp4')`), and `.local` mDNS hostnames are not resolved internally.
4. **DataChannel-Focused SDP Codec:** `@dgram/sdp` parses and emits single-bundle `m=application` (`UDP/DTLS/SCTP webrtc-datachannel`) descriptions. Full multi-`m=` Unified Plan audio/video SDP negotiation (`a=rtpmap`, `a=fmtp`, `a=ssrc`, simulcast) is out of scope.
5. **Userland V8 Throughput & GC Trade-Offs:** All packet framing, CRC-32/CRC-32c checksumming, and `node:crypto` calls execute in JavaScript on a single Node.js thread. `@dgram/*` is well suited for WebRTC DataChannel services, CLI/IoT agents, bot peers, protocol fuzzing, and lightweight RTP relays, whereas high-density media routing (`> 1,000` concurrent peers) belongs on native C++/Rust SFUs (`mediasoup`, `livekit`, `ion`).
6. **Browser CI Matrix:** Automated wire-interop runs against headless Chromium. Firefox and Safari implement the same underlying IETF standards, though they are not executed in CI.


## Verification

```bash
# Lint with neostandard (ES2026)
npm run lint

# Run unit & in-memory wire suite with 100% line, function & branch coverage gate
npm run test

# Run seeded yieldx codec-mutation & adversarial network chaos fuzzers ("yieldx -p 2 test/*.fuzz.js")
npm run fuzz

# Run live headless Chromium WebRTC DataChannel wire-interop suite (ice-lite + Full ICE)
npm run test:browser
```


## License

[MIT](./LICENSE)
