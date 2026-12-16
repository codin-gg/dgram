# `@dgram/ice`

Zero-dependency Full ICE agent for Node.js `>= 24.0.0` implementing candidate gathering (`host`, `srflx`, `prflx`, `relay`), socket-family filtering, pair priority pruning, `Ta`-paced connectivity checks, `487 Role Conflict` resolution, and `USE-CANDIDATE` nomination.

## Implemented Specifications

- [RFC 8445](https://datatracker.ietf.org/doc/html/rfc8445) — Interactive Connectivity Establishment (ICE): A Protocol for Network Address Translator (NAT) Traversal
- [RFC 8838](https://datatracker.ietf.org/doc/html/rfc8838) — Trickle ICE: Incremental Provisioning of Candidates for the Interactive Connectivity Establishment (ICE) Protocol

## Public API

### `IceAgent` (`EventEmitter`)
```js
using ice = new IceAgent({
  role: 'controlling', // 'controlling' | 'controlled'
  localUfrag,
  localPwd,
  remoteUfrag: null,
  remotePwd: null,
  iceServers: [
    { urls: 'stun:203.0.113.1:3478' },
    { urls: 'turn:203.0.113.2:3478', username: 'u', credential: 'p' }
  ],
  iceTransportPolicy: 'all', // 'all' | 'relay'
  aggressiveNomination: false,
  remoteIceLite: false,
  taMs: 20,
  rtoMs: 200,
  maxRetransmits: 4,
  maxPairs: 100,
  socket: null, // optional pre-bound UDP socket
  createSocket: defaultCreateIceSocket, // DI socket factory
  discoverAddresses: defaultDiscoverIceAddresses, // DI local IPv4 discovery
  timers: DEFAULT_FULL_ICE_TIMERS, // DI clock ({ now, setTimeout, clearTimeout, setInterval, clearInterval }; handles expose { unref () {} })
  onPeerSelected: (peer, pair) => {},
  onData: (bytes, rinfo) => {}
})
```

- `await ice.gatherCandidates()` — Binds the UDP socket, gathers `host` candidates, queries configured STUN servers for `srflx` mappings, and allocates TURN `relay` candidates via `@dgram/turn`. Emits `'candidate'` for each local candidate.
- `ice.setRemoteCredentials({ remoteUfrag, remotePwd, remoteIceLite })` — Configures remote ICE credentials (auto-upgrading to `'controlling'` when `remoteIceLite` is `true`).
- `ice.addRemoteCandidate(candidate)` / `ice.addLocalCandidate(candidate, turnClient?)` — Trickle-adds candidates and rebuilds/unfreezes the candidate-pair checklist.
- `ice.startChecks()` / `ice.stopChecks()` — Starts or halts `Ta`-paced STUN connectivity checks (`MAX_PENDING_ICE_CHECKS = 64`).
- `ice.setRole(role)` — Switches between `'controlling'` and `'controlled'` (emits `'rolechange'`).
- `ice.sendToPeer(bytes)` — Transmits non-STUN payload bytes over the nominated (or best succeeded) direct UDP or TURN `ChannelData` path.
- `ice.handlePacket(buf, rinfo, viaTurn?)` — Demultiplexes STUN checks/responses (including `prflx` discovery and `487` tie-breaker flips) from upper-layer payloads (`'data'`).
- `ice.pendingCheckCount` — Read-only count of in-flight STUN connectivity checks.
- `ice.close()` / `ice[Symbol.dispose]()` — Cancels timers, closes owned UDP sockets and `TurnClient` allocations.

### Candidate & Checklist Utilities
- `computeIcePriority(type, localPreference?, component?)`
- `computePairPriority(controllingPriority, controlledPriority)` (`BigInt` 64-bit pair priority)
- `computeFoundation(type, baseAddress, serverAddress?, protocol?)`
- `parseStunServer(url)` / `parseIceServers(iceServers)` / `buildCandidatePair(local, remote, isControlling)` / `formChecklist(...)`

## Limitations

- Default socket gathering binds IPv4 UDP (`udp4`). ICE-TCP ([RFC 6544](https://datatracker.ietf.org/doc/html/rfc6544)) and `.local` mDNS hostname resolution are not implemented.

## License

[MIT](https://github.com/codin-gg/dgram/blob/main/LICENSE) © Ivo von Putzer Reibegg <ivo.putzer@gmail.com>
