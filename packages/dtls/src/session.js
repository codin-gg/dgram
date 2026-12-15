import crypto from 'node:crypto'
import { EventEmitter } from 'node:events'
import { computeCertFingerprint, generateSelfSignedCertificate } from './cert.js'
import {
  CONTENT_ALERT,
  CONTENT_APPLICATION_DATA,
  CONTENT_CHANGE_CIPHER_SPEC,
  CONTENT_HANDSHAKE,
  ReplayWindow,
  concatBytes,
  openRecord,
  parseDtlsRecords
} from './record.js'
import {
  DEFAULT_MAX_FRAGMENT_BODY,
  HandshakeReassembler,
  parseHandshakeFragments
} from './fragment.js'
import { decodeCertificate } from './handshake.js'
import { DEFAULT_TIMERS, FlightController } from './flight.js'
import { computeVerifyData, exportDtlsSrtpKeys, exportKeyingMaterial } from './prf.js'
import {
  ALERT_BAD_CERTIFICATE,
  deriveEcdheSessionKeys,
  handleClientHandshake,
  handleServerHandshake,
  sendClientHello
} from './statemachine.js'

export class DtlsSession extends EventEmitter {
  #cookieSecret = crypto.getRandomValues(new Uint8Array(32))
  #ecdh = crypto.createECDH('prime256v1')
  #flight
  #replayWindow = new ReplayWindow()
  #reassembler = new HandshakeReassembler(0)
  #transcriptChunks = []
  #masterSecret = null
  #keys = null
  #pendingEpoch1Records = []
  #ctx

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
      requireCookie = true,
      timers = DEFAULT_TIMERS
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
    this.timers = timers === DEFAULT_TIMERS ? DEFAULT_TIMERS : { ...DEFAULT_TIMERS, ...timers }

    this.state = 'new'
    this.extendedMasterSecret = false
    this.srtpProfile = null
    this.clientRandom = role === 'client' ? crypto.getRandomValues(new Uint8Array(32)) : null
    this.serverRandom = role === 'server' ? crypto.getRandomValues(new Uint8Array(32)) : null
    this.#ecdh.generateKeys()

    this.#flight = new FlightController(
      this,
      (err) => this.#fail(err),
      () => ({
        writeKey: this.role === 'client' ? this.#keys.clientWriteKey : this.#keys.serverWriteKey,
        writeIv: this.role === 'client' ? this.#keys.clientWriteIv : this.#keys.serverWriteIv
      })
    )
    this.handshakeSeqOut = 0
    this.remotePublicKey = null
    this.remoteCertDer = null
    this.serverEcdhPublicKey = null
    this.certificateRequested = false
    this.peerSentCcs = false

    this.#ctx = {
      session: this,
      flight: this.#flight,
      getEcdhPublicKey: () => new Uint8Array(this.#ecdh.getPublicKey()),
      computeEcdhSecret: (peerPub) => new Uint8Array(this.#ecdh.computeSecret(peerPub)),
      setSessionSecrets: (masterSecret, keys) => {
        this.#masterSecret = masterSecret
        this.#keys = keys
      },
      computeVerifyData: (roleLabel) => computeVerifyData(this.#masterSecret, roleLabel, this.#transcriptHash()),
      resetTranscript: (bytes) => { this.#transcriptChunks = [bytes] },
      pushTranscript: (bytes) => this.#transcriptChunks.push(bytes),
      abortWithAlert: (desc, message) => this.#abortWithAlert(desc, message),
      acceptPeerCertificate: (body) => this.#acceptPeerCertificate(body),
      computeCookie: (clientRandom) => this.#computeCookie(clientRandom),
      deriveSessionKeys: (peerPub) => deriveEcdheSessionKeys(this.#ctx, peerPub),
      transcriptBytes: () => this.#transcriptBytes(),
      transcriptHash: () => this.#transcriptHash()
    }
  }

  start () {
    if (this.state !== 'new') return
    this.state = 'handshaking'
    if (this.role === 'client') {
      sendClientHello(this.#ctx, new Uint8Array(0))
    }
  }

  close () {
    if (this.state === 'closed') return
    const shouldAlert = this.state === 'connected' && Boolean(this.#keys)
    this.state = 'closed'
    this.#flight.clearRetransmit()
    if (shouldAlert) {
      this.#flight.sendAlert(1, 0, true)
    }
    this.emit('close')
  }

  [Symbol.dispose] () {
    this.close()
  }

  send (plaintext) {
    if (this.state !== 'connected' || !this.#keys) {
      throw new Error('Cannot send ApplicationData before DTLS session is connected')
    }
    const bytes = plaintext instanceof Uint8Array ? plaintext : new Uint8Array(plaintext)
    this.#flight.sendEncryptedRecord(CONTENT_APPLICATION_DATA, bytes)
  }

  exportKeyingMaterial (label, outputLength, context = null) {
    if (this.state !== 'connected' || !this.#masterSecret) {
      throw new Error('Cannot export DTLS keying material before session is connected')
    }
    return exportKeyingMaterial(this.#masterSecret, this.clientRandom, this.serverRandom, label, outputLength, context)
  }

  exportSrtpKeys (profile = this.srtpProfile) {
    if (this.state !== 'connected' || !this.#masterSecret) {
      throw new Error('Cannot export DTLS-SRTP keys before session is connected')
    }
    return exportDtlsSrtpKeys({
      masterSecret: this.#masterSecret,
      clientRandom: this.clientRandom,
      serverRandom: this.serverRandom,
      profile,
      role: this.role
    })
  }

  handlePacket (datagram) {
    if (this.state === 'closed' || this.state === 'failed') return
    if (this.state === 'new') this.state = 'handshaking'

    const records = parseDtlsRecords(datagram)
    for (const rec of records) {
      if (this.state === 'closed' || this.state === 'failed') break

      if (rec.epoch === 0) {
        this.#processEpoch0Record(rec)
      } else if (rec.epoch === 1) {
        if (!this.peerSentCcs || !this.#keys) {
          if (this.#pendingEpoch1Records.length < 32) {
            this.#pendingEpoch1Records.push(rec)
          }
        } else {
          this.#processEpoch1Record(rec)
        }
      }
    }
  }

  #processEpoch0Record (rec) {
    if (rec.contentType === CONTENT_CHANGE_CIPHER_SPEC) {
      if (rec.fragment.byteLength === 1 && rec.fragment[0] === 1) {
        this.peerSentCcs = true
        this.#drainPendingEpoch1()
      }
      return
    }

    if (rec.contentType === CONTENT_HANDSHAKE) {
      if (this.state === 'connected') {
        if (this.role === 'server') this.#flight.retransmitOnDuplicate()
        return
      }
      const rawFrags = parseHandshakeFragments(rec.fragment)
      if (
        rawFrags.length > 0 &&
        rawFrags.every((f) => f.messageSeq < this.#reassembler.nextSeq) &&
        rawFrags[0].fragmentOffset === 0
      ) {
        this.#flight.retransmitOnDuplicate()
        return
      }
      for (const msg of this.#reassembler.pushRecordPayload(rec.fragment, 0)) {
        this.#dispatchHandshake(msg)
        if (this.state === 'failed' || this.state === 'closed') break
      }
      this.#drainPendingEpoch1()
      return
    }

    if (rec.contentType === CONTENT_ALERT && rec.fragment.byteLength >= 2 && rec.fragment[0] === 2) {
      this.#fail(new Error(`Received fatal DTLS alert ${rec.fragment[1]}`))
    }
  }

  #drainPendingEpoch1 () {
    if (!this.peerSentCcs || !this.#keys || this.#pendingEpoch1Records.length === 0) return
    for (const rec of this.#pendingEpoch1Records.splice(0)) {
      this.#processEpoch1Record(rec)
      if (this.state === 'failed' || this.state === 'closed') break
    }
  }

  #processEpoch1Record (rec) {
    const readKey = this.role === 'client' ? this.#keys.serverWriteKey : this.#keys.clientWriteKey
    const readIv = this.role === 'client' ? this.#keys.serverWriteIv : this.#keys.clientWriteIv
    if (rec.contentType === CONTENT_HANDSHAKE && this.state === 'connected') {
      if (this.role === 'server') {
        const dupPlain = openRecord({ record: rec, readKey, readIv, replayWindow: null })
        if (dupPlain) {
          this.#replayWindow.mark(rec.sequenceNumber)
          const frags = parseHandshakeFragments(dupPlain)
          if (frags.length > 0 && frags.every((f) => f.messageSeq < this.#reassembler.nextSeq)) {
            this.#flight.retransmitOnDuplicate()
          }
        }
      }
      return
    }
    const plaintext = openRecord({ record: rec, readKey, readIv, replayWindow: this.#replayWindow })
    if (!plaintext) return

    if (rec.contentType === CONTENT_HANDSHAKE) {
      for (const msg of this.#reassembler.pushRecordPayload(plaintext, 1)) {
        this.#dispatchHandshake(msg)
      }
    } else if (rec.contentType === CONTENT_APPLICATION_DATA && this.state === 'connected') {
      this.emit('message', plaintext)
    } else if (rec.contentType === CONTENT_ALERT && plaintext.byteLength >= 2) {
      if (plaintext[1] === 0) this.close()
      else if (plaintext[0] === 2) this.#fail(new Error(`Received encrypted fatal DTLS alert ${plaintext[1]}`))
    }
  }

  #dispatchHandshake (msg) {
    if (this.role === 'server') handleServerHandshake(this.#ctx, msg)
    else handleClientHandshake(this.#ctx, msg)
  }

  #transcriptHash () {
    const hash = crypto.createHash('sha256')
    for (const chunk of this.#transcriptChunks) hash.update(chunk)
    return new Uint8Array(hash.digest())
  }

  #transcriptBytes () {
    return concatBytes(this.#transcriptChunks)
  }

  #computeCookie (clientRandom) {
    return new Uint8Array(crypto.createHmac('sha256', this.#cookieSecret).update(clientRandom).digest().subarray(0, 20))
  }

  #acceptPeerCertificate (body) {
    const certMsg = decodeCertificate(body)
    if (!certMsg) {
      this.#abortWithAlert(ALERT_BAD_CERTIFICATE, 'Malformed peer Certificate message')
      return false
    }
    const actualFp = computeCertFingerprint(certMsg.leafCertDer)
    if (this.remoteFingerprint && actualFp !== this.remoteFingerprint) {
      this.#abortWithAlert(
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
      this.#abortWithAlert(ALERT_BAD_CERTIFICATE, 'Failed to parse peer X.509 DER certificate')
      return false
    }
  }

  #abortWithAlert (alertDescription, message) {
    this.#flight.clearRetransmit()
    this.#flight.sendAlert(2, alertDescription, Boolean(this.#keys && this.peerSentCcs))
    this.#fail(new Error(message))
  }

  #fail (err) {
    this.#flight.clearRetransmit()
    this.state = 'failed'
    if (this.listenerCount('error') > 0) this.emit('error', err)
  }
}
