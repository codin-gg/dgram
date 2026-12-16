# `@dgram/turn`

Zero-dependency TURN UDP client and 4-byte `ChannelData` wire codec for Node.js `>= 24.0.0`, built on shared STUN framing primitives from `@dgram/stun`.

## Implemented Specifications

- [RFC 8656](https://datatracker.ietf.org/doc/html/rfc8656) — Traversal Using Relays around NAT (TURN): Relay Extensions to STUN (`Allocate`, `Refresh`, `CreatePermission`, `ChannelBind`, `Send`/`Data` Indications, `ChannelData` `0x4000..0x7FFF`)
- [RFC 8489](https://datatracker.ietf.org/doc/html/rfc8489) — Long-term credential mechanism (`MD5(username:realm:password)`, `401 Unauthorized` & `438 Stale Nonce` challenge-response)

## Public API

### `TurnClient` (`EventEmitter`)
```js
using turn = new TurnClient({
  server: 'turn:203.0.113.2:3478?transport=udp', // or { address, port }
  username: 'alice',
  credential: 'secret', // or password: 'secret'
  lifetime: 600,
  rtoMs: 250,
  maxRetransmits: 5,
  fingerprint: true,
  initialChannelNumber: 0x4000,
  sendPacket: null, // optional custom transport function (bytes, addr, port) => void
  createSocket: defaultCreateTurnSocket, // DI socket factory
  timers: DEFAULT_TURN_TIMERS // DI clock ({ now, setTimeout, clearTimeout }; timer handles expose { unref () {} })
})
```
- `await turn.allocate()` — Performs `Allocate` (automatically answering `401`/`438` digest challenges), schedules lifetime refresh, and resolves `{ relayedAddress, mappedAddress, lifetime }`.
- `await turn.refresh(lifetime?)` — Refreshes allocation (`refresh(0)` deallocates).
- `await turn.createPermission(peers)` — Installs 5-minute TURN permissions for one or more `{ address, port }` peers.
- `await turn.bindChannel(peer, explicitChannel?)` — Allocates and binds a channel in `0x4000..0x7FFF` with automatic 8-minute background refresh.
- `turn.hasChannel(peer)` / `turn.hasPermission(address)` — Checks active non-expired channel binding or permission state.
- `turn.sendToPeer(peer, payload, { pad = false })` — Sends 4-byte `ChannelData` when a bound channel is active, or falls back to a `Send` indication (`0x0016`).
- `turn.handlePacket(buf)` — Processes incoming `ChannelData`, `Data` indications (emitting `'data', payload, peer, channelNumber`), or pending TURN transaction responses.
- `turn.pendingTxCount` — Read-only count of active TURN transactions (capped at `MAX_PENDING_TURN_TX = 32`).
- `turn.close()` / `turn[Symbol.dispose]()`

### Wire Helpers
- `encodeChannelData(channelNumber, payload, { pad = false })` / `decodeChannelData(buf)` / `isChannelData(buf)`
- `encodeTurnMessage(options)` / `decodeTurnMessage(buf, options)` / `deriveLongTermKey(username, realm, password)`
- `parseTurnServer(urlOrObject)`

## Limitations

- UDP TURN allocations only (`?transport=udp`). TURN over TCP and TURN over TLS (`turns:`) are not supported.

## License

[MIT](https://github.com/codin-gg/dgram/blob/main/LICENSE) © Ivo von Putzer Reibegg <ivo.putzer@gmail.com>
