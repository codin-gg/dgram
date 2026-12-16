# `@dgram/dtls`

Zero-dependency DTLS 1.2 WebRTC cryptographic transport over UDP for Node.js `>= 24.0.0`, built strictly on `node:crypto` and `Uint8Array`.

## Implemented Specifications

- [RFC 6347](https://datatracker.ietf.org/doc/html/rfc6347) — Datagram Transport Layer Security Version 1.2 (stateless `HelloVerifyRequest` cookie, handshake fragmentation/reassembly, flight retransmission, 64-bit sliding replay window)
- [RFC 5288](https://datatracker.ietf.org/doc/html/rfc5288) / [RFC 5289](https://datatracker.ietf.org/doc/html/rfc5289) — AES-GCM Cipher Suites for TLS (`TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256` `0xC02B`)
- [RFC 7627](https://datatracker.ietf.org/doc/html/rfc7627) — Transport Layer Security (TLS) Session Hash and Extended Master Secret Extension (`0x0017`)
- [RFC 5705](https://datatracker.ietf.org/doc/html/rfc5705) — Keying Material Exporters for Transport Layer Security (TLS)
- [RFC 5764](https://datatracker.ietf.org/doc/html/rfc5764) — Datagram Transport Layer Security (DTLS) Extension to Establish Keys for the Secure Real-time Transport Protocol (`use_srtp` `0x000e` & `EXTRACTOR-dtls_srtp`)
- [RFC 8827](https://datatracker.ietf.org/doc/html/rfc8827) — WebRTC Security Architecture (self-signed `P-256` X.509v3 certificate & SDP `sha-256` fingerprint verification)

## Public API

### Certificate Generation
- `generateSelfSignedCertificate({ commonName = 'WebRTC', notBefore?, notAfter? })` — Generates an ASN.1 DER X.509v3 `prime256v1` (`P-256`) certificate using `node:crypto`, returning `{ certDer, publicKey, privateKey, fingerprint }`.
- `computeCertFingerprint(certDer)` — Computes uppercase colon-delimited `SHA-256` fingerprint (`AA:BB:...`).

### `DtlsSession` (`EventEmitter`)
```js
using dtls = new DtlsSession({
  role: 'client', // 'client' | 'server'
  certificate: generateSelfSignedCertificate(),
  remoteFingerprint: 'AA:BB:...', // verified against peer Certificate in constant-format SHA-256 check
  sendPacket: (datagram) => socket.send(datagram, peerPort, peerAddress),
  mtu: 1000,
  retransmitTimeoutMs: 400,
  maxRetransmits: 6,
  requireCookie: true,
  timers: DEFAULT_TIMERS // DI clock ({ now, setTimeout, clearTimeout }; timer handles expose { unref () {} })
})
```
- `dtls.start()` — Initiates `ClientHello` when `role === 'client'` (or prepares `role === 'server'`).
- `dtls.handlePacket(datagram)` — Processes incoming DTLS records, buffers early epoch-1 packets across out-of-order flights, completes mutual `CertificateVerify` + `Finished`, and emits `'connect'`, `'message'` (`Uint8Array`), `'error'`, and `'close'`.
- `dtls.send(plaintext)` — Encrypts and sends an epoch-1 `ApplicationData` record.
- `dtls.exportKeyingMaterial(label, outputLength, context = null)` — Exports RFC 5705 keying material.
- `dtls.exportSrtpKeys(profile = dtls.srtpProfile)` — Exports `{ profile, localMasterKey, localMasterSalt, remoteMasterKey, remoteMasterSalt, ... }` for `@dgram/srtp`.
- `dtls.close()` / `dtls[Symbol.dispose]()` — Sends encrypted `close_notify` alert if connected and cancels retransmit timers.

### Lower-Level Primitives
- `ReplayWindow`, `HandshakeReassembler` (`MAX_HANDSHAKE_LENGTH = 16384`, `MAX_PENDING_HANDSHAKES = 16`), `FlightController`
- `pSha256`, `tls12Prf`, `deriveMasterSecret`, `deriveKeyBlock`, `computeVerifyData`, `exportKeyingMaterial`, `exportDtlsSrtpKeys`
- `sealRecord`, `openRecord`, `parseDtlsRecords`, `serializePlaintextRecord`

## Limitations

- Single cipher suite: `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256` (`0xC02B`) on `P-256` (`secp256r1`). RSA certificates, session tickets/resumption, and DTLS 1.3 ([RFC 9147](https://datatracker.ietf.org/doc/html/rfc9147)) are not supported.

## License

[MIT](https://github.com/codin-gg/dgram/blob/main/LICENSE) © Ivo von Putzer Reibegg <ivo.putzer@gmail.com>
