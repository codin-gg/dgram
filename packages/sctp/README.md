# `@dgram/sctp`

Zero-dependency userland SCTP association engine over DTLS and WebRTC DataChannel Establishment Protocol (DCEP) codec for Node.js `>= 24.0.0`.

## Implemented Specifications

- [RFC 9260](https://datatracker.ietf.org/doc/html/rfc9260) (obsoletes [RFC 4960](https://datatracker.ietf.org/doc/html/rfc4960)) — Stream Control Transmission Protocol (Castagnoli `CRC-32c`, HMAC-signed 4-way `INIT` / `INIT-ACK` / `COOKIE-ECHO` / `COOKIE-ACK`, `DATA` fragmentation/reassembly, `SACK` gap-ack blocks + 3-gap fast retransmit, `HEARTBEAT`, `SHUTDOWN`)
- [RFC 8261](https://datatracker.ietf.org/doc/html/rfc8261) — Datagram Transport Layer Security (DTLS) Encapsulation of SCTP Packets
- [RFC 6525](https://datatracker.ietf.org/doc/html/rfc6525) — Stream Control Transmission Protocol (SCTP) Stream Reconfiguration (`RE-CONFIG` chunk `130`, outgoing/incoming SSN reset)
- [RFC 8831](https://datatracker.ietf.org/doc/html/rfc8831) — WebRTC Data Channels (`PPID 51` UTF-8, `53` Binary, `56` Empty UTF-8, `57` Empty Binary, even/odd stream ID parity)
- [RFC 8832](https://datatracker.ietf.org/doc/html/rfc8832) — WebRTC Data Channel Establishment Protocol (`PPID 50`, `DATA_CHANNEL_OPEN`, `DATA_CHANNEL_ACK`)

## Public API

### `SctpAssociation` (`EventEmitter`)
```js
import { SctpAssociation, PPID_STRING, encodeUserPayload } from '@dgram/sctp'

using sctp = new SctpAssociation({
  isDtlsClient: true, // even (0, 2, ...) vs odd (1, 3, ...) stream allocation parity
  localPort: 5000,
  remotePort: 5000,
  maxPayloadSize: 1024,
  maxInFlightChunks: 32,
  maxReceiveChunks: 1024, // bounded receive buffer cap with deadlock-free eviction
  rtoMs: 200,
  maxRetransmits: 8,
  timers: DEFAULT_SCTP_TIMERS, // DI clock ({ now, setTimeout, clearTimeout }; timer handles expose { unref () {} })
  sendPacket: (sctpBytes) => dtls.send(sctpBytes)
})

sctp.on('connect', () => {
  const sid = sctp.allocateStreamId()
  const { ppid, payload, byteLength } = encodeUserPayload('hello over sctp')
  sctp.sendMessage(sid, ppid, payload, { ordered: true, userByteLength: byteLength })
})

sctp.on('message', ({ streamId, ppid, payload, unordered }) => {})
sctp.start()
```
- `sctp.start()` — Initiates 4-way `INIT` handshake with exponential RTO backoff.
- `sctp.handlePacket(bytes)` — Validates Castagnoli `CRC-32c` (zero-copy over bytes `8..11`), processes chunks, emits `'connect'`, `'message'`, `'bufferedamountchange'`, `'streamreset'`, `'error'`, and `'close'`.
- `sctp.allocateStreamId()` / `sctp.reserveStreamId(streamId)` — Manages stream IDs respecting DTLS role parity.
- `sctp.sendMessage(streamId, ppid, payload, { ordered = true, userByteLength? })` — Fragments and queues outbound user messages.
- `sctp.getBufferedAmount(streamId)` — Returns queued + unacknowledged user byte count for `streamId`.
- `sctp.resetStream(streamId)` — Drains queued chunks on `streamId` and performs RFC 6525 `RE-CONFIG` Outgoing SSN Reset.
- `sctp.close()` / `sctp[Symbol.dispose]()`

### DCEP & Chunk Codecs
- `encodeDataChannelOpen(options)`, `encodeDataChannelAck()`, `decodeDcepMessage(bytes)`
- `encodeUserPayload(data)`, `decodeUserPayload(ppid, payload)`
- `crc32c(bytes)`, `crc32cSctp(bytes)`, `encodeSctpPacket`, `decodeSctpPacket`, `SctpReassembler`

## Limitations

- Partial reliability (`PR-SCTP` `FORWARD-TSN` sender-side expiry/retransmit skipping) is advertised during `INIT` for browser compatibility, while outbound chunks are delivered reliably until acknowledged or association timeout.

## License

[MIT](https://github.com/codin-gg/dgram/blob/main/LICENSE) © Ivo von Putzer Reibegg <ivo.putzer@gmail.com>
