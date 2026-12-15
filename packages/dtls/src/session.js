import crypto from 'node:crypto'
import { EventEmitter } from 'node:events'
import { Buffer } from 'node:buffer'
import { computeCertFingerprint, generateSelfSignedCertificate } from './cert.js'
import { computeVerifyData, deriveKeyBlock, deriveMasterSecret } from './prf.js'
import {
  CONTENT_ALERT,
  CONTENT_APPLICATION_DATA,
  CONTENT_CHANGE_CIPHER_SPEC,
  CONTENT_HANDSHAKE,
  ReplayWindow,
  openRecord,
  parseDtlsRecords,
  sealRecord,
  serializePlaintextRecord
} from './record.js'
import {
  DEFAULT_MAX_FRAGMENT_BODY,
  HandshakeReassembler,
  parseHandshakeFragments,
  sliceHandshakeMessage
} from './fragment.js'
import {
  CIPHER_ECDHE_ECDSA_AES_128_GCM_SHA256,
  HS_CERTIFICATE,
  HS_CERTIFICATE_REQUEST,
  HS_CERTIFICATE_VERIFY,
  HS_CLIENT_HELLO,
  HS_CLIENT_KEY_EXCHANGE,
  HS_FINISHED,
  HS_HELLO_VERIFY_REQUEST,
  HS_SERVER_HELLO,
  HS_SERVER_HELLO_DONE,
  HS_SERVER_KEY_EXCHANGE,
  decodeAndVerifyServerKeyExchange,
  decodeCertificate,
  decodeClientHello,
  decodeClientKeyExchange,
  decodeHelloVerifyRequest,
  decodeServerHello,
  encodeCertificate,
  encodeCertificateRequest,
  encodeCertificateVerify,
  encodeClientHello,
  encodeClientKeyExchange,
  encodeHelloVerifyRequest,
  encodeServerHello,
  encodeServerKeyExchange,
  verifyCertificateVerify
} from './handshake.js'

const ALERT_BAD_CERTIFICATE = 42
const ALERT_HANDSHAKE_FAILURE = 40
const ALERT_DECRYPT_ERROR = 51

export class DtlsSession extends EventEmitter {
  constructor (options) {
    super()
    const {
      role,
      certificate = generateSelfSignedCertificate(),
      remoteFingerprint = null,
      sendPacket,
      mtu = 1000,
      retransmitTimeoutMs = 400,
      maxRetransmits = 6,
      requireCookie = true
    } = options || {}

    if (role !== 'client' && role !== 'server') {
      throw new TypeError('DtlsSession role must be "client" or "server"')
    }
    if (typeof sendPacket !== 'function') {
      throw new TypeError('DtlsSession requires a sendPacket(Uint8Array) callback')
    }

    this.role = role
    this.certificate = certificate
    this.remoteFingerprint = remoteFingerprint ? remoteFingerprint.toUpperCase() : null
    this.sendPacket = sendPacket
    this.maxFragmentBody = Math.min(mtu, DEFAULT_MAX_FRAGMENT_BODY)
    this.retransmitTimeoutMs = retransmitTimeoutMs
    this.maxRetransmits = maxRetransmits
    this.requireCookie = requireCookie

    this.state = 'new'
    this.extendedMasterSecret = false
    this.clientRandom = role === 'client' ? crypto.randomBytes(32) : null
    this.serverRandom = role === 'server' ? crypto.randomBytes(32) : null
    this.cookieSecret = crypto.randomBytes(32)
    this.ecdh = crypto.createECDH('prime256v1')
    this.ecdh.generateKeys()

    this.writeSeqByEpoch = [0n, 0n]
    this.replayWindow = new ReplayWindow()
    this.reassembler = new HandshakeReassembler(0)
    this.handshakeSeqOut = 0

    this.transcriptChunks = []
    this.remotePublicKey = null
    this.remoteCertDer = null
    this.certificateRequested = false
    this.masterSecret = null
    this.keys = null
    this.peerSentCcs = false
    this.pendingEpoch1Records = []

    this._lastFlightSpecs = null
    this._retransmitTimer = null
    this._retransmitCount = 0
    this._lastDupRetransmitAt = 0
  }

  start () {
    if (this.state !== 'new') return
    this.state = 'handshaking'
    if (this.role === 'client') {
      this._sendClientHello(new Uint8Array(0))
    }
  }

  close () {
    if (this.state === 'closed') return
    this._clearRetransmit()
    if (this.state === 'connected' && this.keys) {
      const alert = new Uint8Array([1, 0]) // warning, close_notify
      this._sendEncryptedRecord(CONTENT_ALERT, alert)
    }
    this.state = 'closed'
    this.emit('close')
  }

  send (plaintext) {
    if (this.state !== 'connected' || !this.keys) {
      throw new Error('Cannot send ApplicationData before DTLS session is connected')
    }
    const bytes = plaintext instanceof Uint8Array ? plaintext : new Uint8Array(plaintext)
    this._sendEncryptedRecord(CONTENT_APPLICATION_DATA, bytes)
  }

  handlePacket (datagram) {
    if (this.state === 'closed' || this.state === 'failed') return
    if (this.state === 'new') this.state = 'handshaking'

    const records = parseDtlsRecords(datagram)
    for (const rec of records) {
      if (this.state === 'closed' || this.state === 'failed') break

      if (rec.epoch === 0) {
        if (rec.contentType === CONTENT_CHANGE_CIPHER_SPEC) {
          if (rec.fragment.length === 1 && rec.fragment[0] === 1) {
            this.peerSentCcs = true
            this._drainPendingEpoch1()
          }
        } else if (rec.contentType === CONTENT_HANDSHAKE) {
          if (this.state === 'connected') {
            // Peer missed our final flight (e.g. Server Flight 6); retransmit last flight
            this._retransmitOnDuplicate()
            continue
          }
          const rawFrags = parseHandshakeFragments(rec.fragment)
          if (
            rawFrags.length > 0 &&
            rawFrags.every((f) => f.messageSeq < this.reassembler.nextSeq) &&
            rawFrags[0].fragmentOffset === 0
          ) {
            this._retransmitOnDuplicate()
            continue
          }
          const messages = this.reassembler.pushRecordPayload(rec.fragment, 0)
          for (const msg of messages) {
            this._handleHandshakeMessage(msg)
            if (this.state === 'failed' || this.state === 'closed') break
          }
          this._drainPendingEpoch1()
        } else if (rec.contentType === CONTENT_ALERT && rec.fragment.length >= 2) {
          if (rec.fragment[0] === 2) {
            this._fail(new Error(`Received fatal DTLS alert ${rec.fragment[1]}`))
          }
        }
      } else if (rec.epoch === 1) {
        if (!this.peerSentCcs || !this.keys) {
          this.pendingEpoch1Records.push(rec)
        } else {
          this._processEpoch1Record(rec)
        }
      }
    }
  }

  _drainPendingEpoch1 () {
    if (!this.peerSentCcs || !this.keys || this.pendingEpoch1Records.length === 0) return
    const queued = this.pendingEpoch1Records.splice(0)
    for (const rec of queued) {
      this._processEpoch1Record(rec)
      if (this.state === 'failed' || this.state === 'closed') break
    }
  }

  _processEpoch1Record (rec) {
    const readKey = this.role === 'client' ? this.keys.serverWriteKey : this.keys.clientWriteKey
    const readIv = this.role === 'client' ? this.keys.serverWriteIv : this.keys.clientWriteIv
    const plaintext = openRecord({
      record: rec,
      readKey,
      readIv,
      replayWindow: this.replayWindow
    })
    if (!plaintext) return

    if (rec.contentType === CONTENT_HANDSHAKE) {
      const msgs = this.reassembler.pushRecordPayload(plaintext, 1)
      for (const msg of msgs) {
        this._handleHandshakeMessage(msg)
      }
    } else if (rec.contentType === CONTENT_APPLICATION_DATA) {
      if (this.state === 'connected') {
        this.emit('message', plaintext)
      }
    } else if (rec.contentType === CONTENT_ALERT && plaintext.length >= 2) {
      if (plaintext[1] === 0) {
        this.close()
      } else if (plaintext[0] === 2) {
        this._fail(new Error(`Received encrypted fatal DTLS alert ${plaintext[1]}`))
      }
    }
  }

  _transcriptHash () {
    const hash = crypto.createHash('sha256')
    for (const chunk of this.transcriptChunks) hash.update(chunk)
    return hash.digest()
  }

  _transcriptBytes () {
    return Buffer.concat(this.transcriptChunks)
  }

  _computeCookie (clientRandom) {
    return crypto.createHmac('sha256', this.cookieSecret).update(clientRandom).digest().subarray(0, 20)
  }

  _sendClientHello (cookie) {
    const msgSeq = this.handshakeSeqOut++
    const body = encodeClientHello({ clientRandom: this.clientRandom, cookie })
    const sliced = sliceHandshakeMessage(
      { msgType: HS_CLIENT_HELLO, messageSeq: msgSeq, body },
      this.maxFragmentBody
    )
    this.transcriptChunks = [Buffer.from(sliced.unfragmentedBytes)]
    const specs = sliced.fragments.map((f) => ({ epoch: 0, contentType: CONTENT_HANDSHAKE, payload: f }))
    this._transmitFlightSpecs(specs, true)
  }

  _handleHandshakeMessage (msg) {
    if (this.role === 'server') {
      this._handleServerHandshake(msg)
    } else {
      this._handleClientHandshake(msg)
    }
  }

  _handleServerHandshake (msg) {
    if (msg.msgType === HS_CLIENT_HELLO) {
      const ch = decodeClientHello(msg.body)
      if (!ch || !ch.cipherSuites.includes(CIPHER_ECDHE_ECDSA_AES_128_GCM_SHA256)) {
        return this._abortWithAlert(ALERT_HANDSHAKE_FAILURE, 'Unsupported ClientHello cipher suites')
      }

      const expectedCookie = this._computeCookie(ch.clientRandom)
      const cookieValid = (
        ch.cookie.length === expectedCookie.length &&
        crypto.timingSafeEqual(ch.cookie, expectedCookie)
      )

      if (this.requireCookie && !cookieValid) {
        const hvrBody = encodeHelloVerifyRequest(expectedCookie)
        const hvrSeq = this.handshakeSeqOut === 0 ? this.handshakeSeqOut++ : 0
        const { fragments } = sliceHandshakeMessage(
          { msgType: HS_HELLO_VERIFY_REQUEST, messageSeq: hvrSeq, body: hvrBody },
          this.maxFragmentBody
        )
        const specs = fragments.map((f) => ({ epoch: 0, contentType: CONTENT_HANDSHAKE, payload: f }))
        this._transmitFlightSpecs(specs, false)
        return
      }

      // Valid cookie-bearing ClientHello starts the handshake transcript
      this.clientRandom = ch.clientRandom
      this.extendedMasterSecret = ch.hasExtendedMasterSecret
      this.transcriptChunks = [Buffer.from(msg.unfragmentedBytes)]

      let srtpProfile = null
      for (const preferred of [0x0007, 0x0001, 0x0008]) {
        if (ch.srtpProfiles.includes(preferred)) {
          srtpProfile = preferred
          break
        }
      }
      if (srtpProfile === null && ch.srtpProfiles.length > 0) {
        srtpProfile = ch.srtpProfiles[0]
      }

      const specs = []
      const appendHs = (msgType, body) => {
        const seq = this.handshakeSeqOut++
        const sliced = sliceHandshakeMessage({ msgType, messageSeq: seq, body }, this.maxFragmentBody)
        this.transcriptChunks.push(Buffer.from(sliced.unfragmentedBytes))
        for (const f of sliced.fragments) {
          specs.push({ epoch: 0, contentType: CONTENT_HANDSHAKE, payload: f })
        }
      }

      appendHs(HS_SERVER_HELLO, encodeServerHello({
        serverRandom: this.serverRandom,
        extendedMasterSecret: this.extendedMasterSecret,
        renegotiationInfo: ch.hasRenegotiationInfo,
        ecPointFormats: ch.hasEcPointFormats,
        srtpProfile
      }))
      appendHs(HS_CERTIFICATE, encodeCertificate(this.certificate.certDer))
      appendHs(HS_SERVER_KEY_EXCHANGE, encodeServerKeyExchange({
        ecdhPublicKey: this.ecdh.getPublicKey(),
        clientRandom: this.clientRandom,
        serverRandom: this.serverRandom,
        signingKey: this.certificate.privateKey
      }))
      appendHs(HS_CERTIFICATE_REQUEST, encodeCertificateRequest())
      appendHs(HS_SERVER_HELLO_DONE, new Uint8Array(0))

      this._transmitFlightSpecs(specs, true)
      return
    }

    if (msg.msgType === HS_CERTIFICATE) {
      if (!this._acceptPeerCertificate(msg.body)) return
      this.transcriptChunks.push(Buffer.from(msg.unfragmentedBytes))
      return
    }

    if (msg.msgType === HS_CLIENT_KEY_EXCHANGE) {
      if (!this.remotePublicKey) {
        return this._abortWithAlert(ALERT_BAD_CERTIFICATE, 'Missing client Certificate before ClientKeyExchange')
      }
      const cke = decodeClientKeyExchange(msg.body)
      if (!cke) {
        return this._abortWithAlert(ALERT_HANDSHAKE_FAILURE, 'Malformed ClientKeyExchange')
      }
      this.transcriptChunks.push(Buffer.from(msg.unfragmentedBytes))

      let preMaster
      try {
        preMaster = this.ecdh.computeSecret(cke.clientEcdhPublicKey)
      } catch {
        return this._abortWithAlert(ALERT_HANDSHAKE_FAILURE, 'Invalid ECDH public point')
      }
      this.masterSecret = deriveMasterSecret(preMaster, {
        clientRandom: this.clientRandom,
        serverRandom: this.serverRandom,
        transcriptHash: this._transcriptHash(),
        extendedMasterSecret: this.extendedMasterSecret
      })
      this.keys = deriveKeyBlock(this.masterSecret, this.serverRandom, this.clientRandom)
      return
    }

    if (msg.msgType === HS_CERTIFICATE_VERIFY) {
      if (!this.remotePublicKey || !verifyCertificateVerify(msg.body, this._transcriptBytes(), this.remotePublicKey)) {
        return this._abortWithAlert(ALERT_DECRYPT_ERROR, 'Client CertificateVerify signature verification failed')
      }
      this.transcriptChunks.push(Buffer.from(msg.unfragmentedBytes))
      return
    }

    if (msg.msgType === HS_FINISHED && msg.epoch === 1) {
      if (!this.masterSecret) {
        return this._abortWithAlert(ALERT_HANDSHAKE_FAILURE, 'Unexpected Finished')
      }
      const expectedClientVerify = computeVerifyData(this.masterSecret, 'client', this._transcriptHash())
      if (msg.body.length !== 12 || !crypto.timingSafeEqual(msg.body, expectedClientVerify)) {
        return this._abortWithAlert(ALERT_DECRYPT_ERROR, 'Client Finished verify_data mismatch')
      }
      this.transcriptChunks.push(Buffer.from(msg.unfragmentedBytes))
      this._clearRetransmit()

      // Send Server Flight 6: ChangeCipherSpec + Server Finished
      const serverVerifyData = computeVerifyData(this.masterSecret, 'server', this._transcriptHash())
      const finSeq = this.handshakeSeqOut++
      const finSliced = sliceHandshakeMessage(
        { msgType: HS_FINISHED, messageSeq: finSeq, body: serverVerifyData },
        this.maxFragmentBody
      )
      this.transcriptChunks.push(Buffer.from(finSliced.unfragmentedBytes))

      const specs = [
        { epoch: 0, contentType: CONTENT_CHANGE_CIPHER_SPEC, payload: new Uint8Array([1]) },
        ...finSliced.fragments.map((f) => ({ epoch: 1, contentType: CONTENT_HANDSHAKE, payload: f }))
      ]
      this._transmitFlightSpecs(specs, false)

      this.state = 'connected'
      this.emit('connect')
    }
  }

  _handleClientHandshake (msg) {
    if (msg.msgType === HS_HELLO_VERIFY_REQUEST) {
      const hvr = decodeHelloVerifyRequest(msg.body)
      if (!hvr) return
      // Initial ClientHello & HelloVerifyRequest are NOT part of transcript
      this._clearRetransmit()
      this._sendClientHello(hvr.cookie)
      return
    }

    if (msg.msgType === HS_SERVER_HELLO) {
      const sh = decodeServerHello(msg.body)
      if (!sh || sh.cipherSuite !== CIPHER_ECDHE_ECDSA_AES_128_GCM_SHA256) {
        return this._abortWithAlert(ALERT_HANDSHAKE_FAILURE, 'Unsupported ServerHello cipher suite')
      }
      this.serverRandom = sh.serverRandom
      this.extendedMasterSecret = sh.hasExtendedMasterSecret
      this.transcriptChunks.push(Buffer.from(msg.unfragmentedBytes))
      return
    }

    if (msg.msgType === HS_CERTIFICATE) {
      if (!this._acceptPeerCertificate(msg.body)) return
      this.transcriptChunks.push(Buffer.from(msg.unfragmentedBytes))
      return
    }

    if (msg.msgType === HS_SERVER_KEY_EXCHANGE) {
      if (!this.remotePublicKey) {
        return this._abortWithAlert(ALERT_BAD_CERTIFICATE, 'Missing server Certificate')
      }
      const ske = decodeAndVerifyServerKeyExchange({
        body: msg.body,
        clientRandom: this.clientRandom,
        serverRandom: this.serverRandom,
        remotePublicKey: this.remotePublicKey
      })
      if (!ske) {
        return this._abortWithAlert(ALERT_DECRYPT_ERROR, 'ServerKeyExchange signature verification failed')
      }
      this.serverEcdhPublicKey = ske.serverEcdhPublicKey
      this.transcriptChunks.push(Buffer.from(msg.unfragmentedBytes))
      return
    }

    if (msg.msgType === HS_CERTIFICATE_REQUEST) {
      this.certificateRequested = true
      this.transcriptChunks.push(Buffer.from(msg.unfragmentedBytes))
      return
    }

    if (msg.msgType === HS_SERVER_HELLO_DONE) {
      if (!this.serverEcdhPublicKey) {
        return this._abortWithAlert(ALERT_HANDSHAKE_FAILURE, 'Missing ServerKeyExchange before ServerHelloDone')
      }
      this.transcriptChunks.push(Buffer.from(msg.unfragmentedBytes))
      this._clearRetransmit()

      const specs = []
      const appendHsEpoch0 = (msgType, body) => {
        const seq = this.handshakeSeqOut++
        const sliced = sliceHandshakeMessage({ msgType, messageSeq: seq, body }, this.maxFragmentBody)
        this.transcriptChunks.push(Buffer.from(sliced.unfragmentedBytes))
        for (const f of sliced.fragments) {
          specs.push({ epoch: 0, contentType: CONTENT_HANDSHAKE, payload: f })
        }
      }

      if (this.certificateRequested) {
        appendHsEpoch0(HS_CERTIFICATE, encodeCertificate(this.certificate.certDer))
      }

      appendHsEpoch0(HS_CLIENT_KEY_EXCHANGE, encodeClientKeyExchange(this.ecdh.getPublicKey()))

      let preMaster
      try {
        preMaster = this.ecdh.computeSecret(this.serverEcdhPublicKey)
      } catch {
        return this._abortWithAlert(ALERT_HANDSHAKE_FAILURE, 'Invalid server ECDH public point')
      }
      this.masterSecret = deriveMasterSecret(preMaster, {
        clientRandom: this.clientRandom,
        serverRandom: this.serverRandom,
        transcriptHash: this._transcriptHash(),
        extendedMasterSecret: this.extendedMasterSecret
      })
      this.keys = deriveKeyBlock(this.masterSecret, this.serverRandom, this.clientRandom)

      if (this.certificateRequested) {
        const cvBody = encodeCertificateVerify(this._transcriptBytes(), this.certificate.privateKey)
        appendHsEpoch0(HS_CERTIFICATE_VERIFY, cvBody)
      }

      specs.push({ epoch: 0, contentType: CONTENT_CHANGE_CIPHER_SPEC, payload: new Uint8Array([1]) })

      const clientVerifyData = computeVerifyData(this.masterSecret, 'client', this._transcriptHash())
      const finSeq = this.handshakeSeqOut++
      const finSliced = sliceHandshakeMessage(
        { msgType: HS_FINISHED, messageSeq: finSeq, body: clientVerifyData },
        this.maxFragmentBody
      )
      this.transcriptChunks.push(Buffer.from(finSliced.unfragmentedBytes))
      for (const f of finSliced.fragments) {
        specs.push({ epoch: 1, contentType: CONTENT_HANDSHAKE, payload: f })
      }

      this._transmitFlightSpecs(specs, true)
      return
    }

    if (msg.msgType === HS_FINISHED && msg.epoch === 1) {
      if (!this.masterSecret) {
        return this._abortWithAlert(ALERT_HANDSHAKE_FAILURE, 'Unexpected server Finished')
      }
      const expectedServerVerify = computeVerifyData(this.masterSecret, 'server', this._transcriptHash())
      if (msg.body.length !== 12 || !crypto.timingSafeEqual(msg.body, expectedServerVerify)) {
        return this._abortWithAlert(ALERT_DECRYPT_ERROR, 'Server Finished verify_data mismatch')
      }
      this.transcriptChunks.push(Buffer.from(msg.unfragmentedBytes))
      this._clearRetransmit()
      this.state = 'connected'
      this.emit('connect')
    }
  }

  _acceptPeerCertificate (body) {
    const certMsg = decodeCertificate(body)
    if (!certMsg) {
      this._abortWithAlert(ALERT_BAD_CERTIFICATE, 'Malformed peer Certificate message')
      return false
    }
    const actualFp = computeCertFingerprint(certMsg.leafCertDer)
    if (this.remoteFingerprint && actualFp !== this.remoteFingerprint) {
      this._abortWithAlert(
        ALERT_BAD_CERTIFICATE,
        `Remote certificate SHA-256 fingerprint mismatch: expected ${this.remoteFingerprint}, got ${actualFp}`
      )
      return false
    }
    try {
      const x509 = new crypto.X509Certificate(certMsg.leafCertDer)
      this.remotePublicKey = x509.publicKey
      this.remoteCertDer = certMsg.leafCertDer
      return true
    } catch {
      this._abortWithAlert(ALERT_BAD_CERTIFICATE, 'Failed to parse peer X.509 DER certificate')
      return false
    }
  }

  _sendEncryptedRecord (contentType, plaintext) {
    const writeKey = this.role === 'client' ? this.keys.clientWriteKey : this.keys.serverWriteKey
    const writeIv = this.role === 'client' ? this.keys.clientWriteIv : this.keys.serverWriteIv
    const seq = this.writeSeqByEpoch[1]++
    const pkt = sealRecord({
      contentType,
      epoch: 1,
      sequenceNumber: seq,
      plaintext,
      writeKey,
      writeIv
    })
    this.sendPacket(pkt)
  }

  _transmitFlightSpecs (specs, armRetransmit) {
    this._lastFlightSpecs = specs
    // Pack multiple records into <= 1150B UDP datagrams to match real DTLS flight packing while staying MTU-safe
    const serializedRecords = specs.map((spec) => {
      if (spec.epoch === 0) {
        const seq = this.writeSeqByEpoch[0]++
        return serializePlaintextRecord({
          contentType: spec.contentType,
          epoch: 0,
          sequenceNumber: seq,
          fragment: spec.payload
        })
      }
      const writeKey = this.role === 'client' ? this.keys.clientWriteKey : this.keys.serverWriteKey
      const writeIv = this.role === 'client' ? this.keys.clientWriteIv : this.keys.serverWriteIv
      const seq = this.writeSeqByEpoch[1]++
      return sealRecord({
        contentType: spec.contentType,
        epoch: 1,
        sequenceNumber: seq,
        plaintext: spec.payload,
        writeKey,
        writeIv
      })
    })

    let batch = []
    let batchBytes = 0
    for (const rec of serializedRecords) {
      if (batch.length > 0 && batchBytes + rec.length > 1150) {
        const pkt = Buffer.concat(batch)
        this.sendPacket(new Uint8Array(pkt.buffer, pkt.byteOffset, pkt.byteLength))
        batch = []
        batchBytes = 0
      }
      batch.push(rec)
      batchBytes += rec.length
    }
    if (batch.length > 0) {
      const pkt = Buffer.concat(batch)
      this.sendPacket(new Uint8Array(pkt.buffer, pkt.byteOffset, pkt.byteLength))
    }

    if (armRetransmit) {
      this._retransmitCount = 0
      this._scheduleRetransmit()
    }
  }

  _scheduleRetransmit () {
    this._clearRetransmit()
    const delay = this.retransmitTimeoutMs * Math.min(8, 1 << this._retransmitCount)
    this._retransmitTimer = setTimeout(() => {
      if (this.state !== 'handshaking' || !this._lastFlightSpecs) return
      if (this._retransmitCount >= this.maxRetransmits) {
        this._fail(new Error('DTLS handshake timed out after max retransmits'))
        return
      }
      this._retransmitCount++
      this._transmitFlightSpecs(this._lastFlightSpecs, false)
      this._scheduleRetransmit()
    }, delay)
    this._retransmitTimer.unref?.()
  }

  _retransmitOnDuplicate () {
    if (!this._lastFlightSpecs) return
    const now = Date.now()
    if (now - this._lastDupRetransmitAt < 10) return
    this._lastDupRetransmitAt = now
    this._transmitFlightSpecs(this._lastFlightSpecs, false)
  }

  _clearRetransmit () {
    if (this._retransmitTimer !== null) {
      clearTimeout(this._retransmitTimer)
      this._retransmitTimer = null
    }
  }

  _abortWithAlert (alertDescription, message) {
    this._clearRetransmit()
    const alertPayload = new Uint8Array([2, alertDescription])
    if (this.keys && this.peerSentCcs) {
      this._sendEncryptedRecord(CONTENT_ALERT, alertPayload)
    } else {
      const seq = this.writeSeqByEpoch[0]++
      this.sendPacket(
        serializePlaintextRecord({
          contentType: CONTENT_ALERT,
          epoch: 0,
          sequenceNumber: seq,
          fragment: alertPayload
        })
      )
    }
    this._fail(new Error(message))
  }

  _fail (err) {
    this._clearRetransmit()
    this.state = 'failed'
    if (this.listenerCount('error') > 0) {
      this.emit('error', err)
    }
  }
}
