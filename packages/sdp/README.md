# `@dgram/sdp`

Zero-dependency WebRTC DataChannel SDP parser, serializer, ICE credential generator, and candidate line formatter for Node.js `>= 26.0.0`.

## Implemented Specifications

- [RFC 8866](https://datatracker.ietf.org/doc/html/rfc8866) — SDP: Session Description Protocol
- [RFC 8839](https://datatracker.ietf.org/doc/html/rfc8839) — Session Description Protocol (SDP) Offer/Answer Procedures for Interactive Connectivity Establishment (ICE)
- [RFC 8841](https://datatracker.ietf.org/doc/html/rfc8841) — Session Description Protocol (SDP) Offer/Answer Procedures for Stream Control Transmission Protocol (SCTP) over Datagram Transport Layer Security (DTLS) Transport
- [RFC 8122](https://datatracker.ietf.org/doc/html/rfc8122) — Connection-Oriented Media Transport over the Transport Layer Security (TLS) Protocol in SDP (`a=setup`, `a=fingerprint`)

## Public API

- `generateIceCredentials()` — Generates `{ iceUfrag, icePwd }` (`8`-char alphanumeric `ufrag`, `24`-char `pwd`) using `crypto.getRandomValues`.
- `randomIceString(length)` — Generates an alphanumeric ICE token of `length` characters.
- `computeCandidatePriority(localPreference = 65535, component = 1, typePreference = 126)` — Computes 32-bit candidate priority per [RFC 8445 Section 5.1.2.1](https://datatracker.ietf.org/doc/html/rfc8445#section-5.1.2.1).
- `parseCandidate(line)` — Parses `candidate:...` or `a=candidate:...` lines (including optional `raddr` and `rport`) into `{ foundation, component, protocol, priority, address, port, type, raddr?, rport?, raw }`, or returns `null` if malformed.
- `formatCandidate(candidate)` — Formats a candidate object (or normalizes a candidate string) into `candidate:<foundation> <component> <protocol> <priority> <address> <port> typ <type>[ raddr <ip> rport <port>]`.
- `parseSdp(sdp)` — Parses an SDP offer or answer into `{ hasApplicationMedia, iceUfrag, icePwd, iceLite, fingerprint, setup, mid, sctpPort, maxMessageSize, candidates }`. Supports both `a=sctp-port` and legacy `a=sctpmap` / `DTLS/SCTP` port syntax.
- `serializeSdp(options)` — Serializes a `BUNDLE`d `m=application 9 UDP/DTLS/SCTP webrtc-datachannel` SDP block.
  - Options: `{ iceUfrag, icePwd, fingerprint, setup = 'actpass', mid = '0', sctpPort = 5000, maxMessageSize = 262144, iceLite = true, candidates = [], endOfCandidates = candidates.length > 0, sessionId, sessionVersion = 2 }`.

## Usage

```js
import { generateIceCredentials, parseSdp, serializeSdp } from '@dgram/sdp'

const { iceUfrag, icePwd } = generateIceCredentials()

const offerSdp = serializeSdp({
  iceUfrag,
  icePwd,
  fingerprint: 'AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99',
  setup: 'actpass',
  iceLite: false,
  candidates: [
    { foundation: '1', component: 1, protocol: 'udp', address: '192.168.1.10', port: 54321, type: 'host' }
  ]
})

const parsed = parseSdp(offerSdp)
console.log(parsed.sctpPort, parsed.candidates[0])
```

## Limitations

- Scoped to single-media `m=application` WebRTC DataChannel SDP (`UDP/DTLS/SCTP`). Audio/video `m=audio` and `m=video` codec negotiation (`a=rtpmap`, `a=fmtp`, `a=ssrc`) is not modeled.

## License

[MIT](https://github.com/codin-gg/dgram/blob/main/LICENSE) © Ivo von Putzer Reibegg <ivo.putzer@gmail.com>
