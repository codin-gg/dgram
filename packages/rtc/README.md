# `@dgram/rtc`

Zero-dependency `RTCPeerConnection` and `RTCDataChannel` built on `EventTarget`, `node:dgram`, and `node:crypto` for Node.js `>= 24.0.0`.

## Implemented Specifications

- [W3C WebRTC 1.0](https://www.w3.org/TR/webrtc/) — `RTCPeerConnection` & `RTCDataChannel` (`EventTarget` API subset)
- [RFC 7983](https://datatracker.ietf.org/doc/html/rfc7983) — Multiplexing Scheme Updates for Secure Real-time Transport Protocol (SRTP) Extension for Datagram Transport Layer Security (DTLS) (`[0..3]` STUN, `[20..63]` DTLS, `[64..127]` TURN ChannelData, `[128..191]` RTP/RTCP)
- [RFC 8831](https://datatracker.ietf.org/doc/html/rfc8831) & [RFC 8832](https://datatracker.ietf.org/doc/html/rfc8832) — WebRTC DataChannels & DCEP (dynamic in-band and pre-negotiated `negotiated: true, id` channels)

## Public API

### `RTCPeerConnection` (`EventTarget`)
```js
import { RTCPeerConnection } from '@dgram/rtc'

using pc = new RTCPeerConnection({
  certificate: null, // optional pre-generated @dgram/dtls certificate
  iceServers: [], // e.g. [{ urls: 'stun:...' }, { urls: 'turn:...', username, credential }]
  iceTransportPolicy: 'all', // 'all' | 'relay'
  iceMode: null, // defaults to 'lite' when iceServers is empty, 'full' when iceServers is non-empty or iceMode === 'full'
  aggressiveNomination: false,
  createSocket: defaultCreateSocket, // DI UDP socket factory
  discoverAddresses: defaultDiscoverAddresses, // DI local IPv4 list discovery
  timers: DEFAULT_RTC_TIMERS // DI clock ({ now, setTimeout, clearTimeout, setInterval, clearInterval }; handles expose { unref () {} })
})
```

- **Signaling & ICE:**
  - `await pc.createOffer()` / `await pc.createAnswer()`
  - `await pc.setLocalDescription(desc)` / `await pc.setRemoteDescription(desc)`
  - `await pc.addIceCandidate(candidateInit)`
  - States: `signalingState`, `iceGatheringState`, `iceConnectionState`, `connectionState`, `localDescription`, `remoteDescription`, `sctp`
  - Events / Handlers: `ondatachannel`, `onicecandidate`, `onicegatheringstatechange`, `oniceconnectionstatechange`, `onconnectionstatechange`, `onsignalingstatechange`
- **DataChannels (`RTCDataChannel`):**
  - `const dc = pc.createDataChannel(label, { ordered = true, maxPacketLifeTime = null, maxRetransmits = null, protocol = '', negotiated = false, id = null })`
  - Properties: `label`, `ordered`, `maxPacketLifeTime`, `maxRetransmits`, `protocol`, `negotiated`, `id`, `readyState`, `binaryType` (`'arraybuffer'`), `bufferedAmount`, `bufferedAmountLowThreshold`
  - Methods: `dc.send(stringOrArrayBufferOrView)`, `dc.close()`, `dc[Symbol.dispose]()`
  - Events / Handlers: `onopen`, `onmessage`, `onclose`, `onerror`, `onbufferedamountlow`
- **Raw DTLS-SRTP Relay Hooks:**
  - `pc.srtp` — Connected `@dgram/srtp` `SrtpSession` (available once DTLS negotiates `use_srtp`).
  - `pc.sendRtp(packetOrHeader, payload?)` / `pc.sendRtcp(rtcpPacket)` — Encrypts and transmits SRTP/SRTCP over the active ICE path.
  - `onrtp` (`{ packet, header, payload, opus }`) / `onrtcp` (`{ packet }`) — Emitted when authenticated SRTP/SRTCP packets arrive.
- **Lifecycle:**
  - `pc.close()` / `pc[Symbol.dispose]()`
- **Demux Helper:**
  - `classifyPacket(uint8Array)` — Classifies a UDP datagram into `'stun' | 'dtls' | 'turn-channel' | 'rtp' | 'unknown'`.

## Usage: Deterministic In-Memory Testing (Zero OS Sockets)

```js
import { EventEmitter } from 'node:events'
import { RTCPeerConnection } from '@dgram/rtc'

using pc = new RTCPeerConnection({
  createSocket: () => {
    const sock = new EventEmitter()
    sock.bind = (_port, _addr, cb) => queueMicrotask(cb)
    sock.address = () => ({ address: '10.0.0.1', port: 40000, family: 'IPv4' })
    sock.send = (bytes, port, addr) => { /* route in memory */ }
    sock.close = () => {}
    return sock
  },
  discoverAddresses: () => ['10.0.0.1'],
  timers: {
    now: () => 1000,
    setTimeout: () => ({ unref () {} }),
    clearTimeout: () => {},
    setInterval: () => ({ unref () {} }),
    clearInterval: () => {}
  }
})
```

## Limitations

- `RTCDataChannel` and raw `sendRtp`/`onrtp` packet relay only; W3C `MediaStream`, `MediaStreamTrack`, `RTCRtpTransceiver`, and audio/video transcoding are not implemented.
- UDP-only transport (`udp4` default socket factory); ICE-TCP and `turns:` are not supported.

## License

[MIT](https://github.com/codin-gg/dgram/blob/main/LICENSE) © Ivo von Putzer Reibegg <ivo.putzer@gmail.com>
