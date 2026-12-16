# `@dgram/stun`

Zero-dependency STUN `Binding` wire codec, shared TLV/integrity/fingerprint primitives, and `IceLiteAgent` responder for Node.js `>= 26.0.0`.

## Implemented Specifications

- [RFC 8489](https://datatracker.ietf.org/doc/html/rfc8489) — Session Traversal Utilities for NAT (STUN)
- [RFC 8445](https://datatracker.ietf.org/doc/html/rfc8445) — Interactive Connectivity Establishment (ICE): ICE-Lite (`Section 4.2`) & STUN ICE attributes (`PRIORITY`, `USE-CANDIDATE`, `ICE-CONTROLLING`, `ICE-CONTROLLED`)
- [RFC 5769](https://datatracker.ietf.org/doc/html/rfc5769) — Test Vectors for STUN (IPv4, IPv6, HMAC-SHA1 `MESSAGE-INTEGRITY`, CRC-32 `FINGERPRINT`)

## Public API

### Wire Codec & Primitives
- `isStunPacket(buf)` — Fast header/cookie/padding check (`0x2112A442`).
- `encodeStun({ type, transactionId?, attributes?, integrityKey?, fingerprint = true })` — Encodes a STUN message into a `Uint8Array`. Supported `attributes`: `{ username, priority, iceControlling, iceControlled, useCandidate, xorMappedAddress, errorCode, software }`.
- `decodeStun(input, { integrityKey? })` — Decodes a STUN packet and validates `FINGERPRINT` (and `MESSAGE-INTEGRITY` when `integrityKey` is supplied). Returns `null` on malformed packets.
- `verifyMessageIntegrity(packet, integrityKey, miOffset)` — Constant-time HMAC-SHA1 verification (`crypto.timingSafeEqual`).
- `encodeXorMappedAddress(addr, transactionId)` / `decodeXorMappedAddress(bytes, transactionId)` — IPv4 and IPv6 `XOR-MAPPED-ADDRESS` codec.
- `crc32(bytes)` / `stunFingerprint(bytes)` — IEEE 802.3 CRC-32 and `0x5354554E` XOR mask.
- `encodeStunTlv`, `encodeStunUint32Tlv`, `encodeStunUint64Tlv`, `encodeStunErrorCode`, `decodeStunErrorCode`, `encodeStunFrame`, `decodeStunFrame`, `stunTxKey`, `pad4` — Shared STUN framing primitives reused by `@dgram/turn`.

### `IceLiteAgent`
Lightweight ICE-Lite responder and active connectivity probe helper with bounded FIFO transaction tracking (`MAX_PENDING_TX_IDS = 64`) and `[Symbol.dispose]()`.

- `new IceLiteAgent({ localUfrag, localPwd, remoteUfrag?, remotePwd?, requireFingerprint = true, maxPendingTxIds = 64, timers = DEFAULT_ICE_TIMERS, onPeerSelected? })`
- `agent.setRemoteCredentials({ remoteUfrag, remotePwd })`
- `agent.buildBindingRequest({ useCandidate = true, priority = 0x7effffff })`
- `agent.handlePacket(buf, rinfo)` — Validates incoming `Binding Request` / `Binding Response`, latches nominated peer, updates `lastConsentAt`, and returns a `Uint8Array` `Binding Success Response` (or `null`).
- `agent.pendingTxCount` — Read-only count of in-flight outbound transaction IDs.
- `agent.close()` / `agent[Symbol.dispose]()`

## Usage

```js
import { IceLiteAgent } from '@dgram/stun'

using agent = new IceLiteAgent({
  localUfrag: 'nodeUfrg',
  localPwd: 'nodePassword0123456789ab',
  onPeerSelected: (peer) => console.log('latched peer:', peer)
})

// Feed incoming UDP packets (first byte 0..3):
const reply = agent.handlePacket(udpBytes, rinfo)
if (reply) socket.send(reply, rinfo.port, rinfo.address)
```

## License

[MIT](https://github.com/codin-gg/dgram/blob/main/LICENSE) © Ivo von Putzer Reibegg <ivo.putzer@gmail.com>
