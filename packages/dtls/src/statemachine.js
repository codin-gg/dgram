import crypto from 'node:crypto'
import { computeVerifyData, deriveKeyBlock, deriveMasterSecret } from './prf.js'
import { CONTENT_CHANGE_CIPHER_SPEC, CONTENT_HANDSHAKE } from './record.js'
import { sliceHandshakeMessage } from './fragment.js'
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

export const ALERT_HANDSHAKE_FAILURE = 40
export const ALERT_BAD_CERTIFICATE = 42
export const ALERT_DECRYPT_ERROR = 51

function appendHandshakeSpecs (session, specs, epoch, msgType, body) {
  const seq = session.handshakeSeqOut++
  const sliced = sliceHandshakeMessage({ msgType, messageSeq: seq, body }, session.maxFragmentBody)
  session.transcriptChunks.push(sliced.unfragmentedBytes)
  for (const payload of sliced.fragments) {
    specs.push({ epoch, contentType: CONTENT_HANDSHAKE, payload })
  }
}

function selectSrtpProfile (profiles) {
  for (const preferred of [0x0007, 0x0001, 0x0008]) {
    if (profiles.includes(preferred)) return preferred
  }
  return profiles.length > 0 ? profiles[0] : null
}

export function sendClientHello (session, cookie) {
  const msgSeq = session.handshakeSeqOut++
  const body = encodeClientHello({ clientRandom: session.clientRandom, cookie })
  const sliced = sliceHandshakeMessage(
    { msgType: HS_CLIENT_HELLO, messageSeq: msgSeq, body },
    session.maxFragmentBody
  )
  session.transcriptChunks = [sliced.unfragmentedBytes]
  const specs = sliced.fragments.map((payload) => ({ epoch: 0, contentType: CONTENT_HANDSHAKE, payload }))
  session.flight.transmit(specs, true)
}

export function handleServerHandshake (ctx, msg) {
  const { session } = ctx
  if (msg.msgType === HS_CLIENT_HELLO) {
    const ch = decodeClientHello(msg.body)
    if (!ch || !ch.cipherSuites.includes(CIPHER_ECDHE_ECDSA_AES_128_GCM_SHA256)) {
      return ctx.abortWithAlert(ALERT_HANDSHAKE_FAILURE, 'Unsupported ClientHello cipher suites')
    }

    const expectedCookie = ctx.computeCookie(ch.clientRandom)
    const cookieValid = (
      ch.cookie.byteLength === expectedCookie.byteLength &&
      crypto.timingSafeEqual(ch.cookie, expectedCookie)
    )

    if (session.requireCookie && !cookieValid) {
      const hvrBody = encodeHelloVerifyRequest(expectedCookie)
      const hvrSeq = session.handshakeSeqOut === 0 ? session.handshakeSeqOut++ : 0
      const { fragments } = sliceHandshakeMessage(
        { msgType: HS_HELLO_VERIFY_REQUEST, messageSeq: hvrSeq, body: hvrBody },
        session.maxFragmentBody
      )
      const specs = fragments.map((payload) => ({ epoch: 0, contentType: CONTENT_HANDSHAKE, payload }))
      session.flight.transmit(specs, false)
      return
    }

    session.clientRandom = ch.clientRandom
    session.extendedMasterSecret = ch.hasExtendedMasterSecret
    session.srtpProfile = selectSrtpProfile(ch.srtpProfiles)
    session.transcriptChunks = [msg.unfragmentedBytes]

    const specs = []
    appendHandshakeSpecs(session, specs, 0, HS_SERVER_HELLO, encodeServerHello({
      serverRandom: session.serverRandom,
      extendedMasterSecret: session.extendedMasterSecret,
      renegotiationInfo: ch.hasRenegotiationInfo,
      ecPointFormats: ch.hasEcPointFormats,
      srtpProfile: session.srtpProfile
    }))
    appendHandshakeSpecs(session, specs, 0, HS_CERTIFICATE, encodeCertificate(session.certificate.certDer))
    appendHandshakeSpecs(session, specs, 0, HS_SERVER_KEY_EXCHANGE, encodeServerKeyExchange({
      ecdhPublicKey: new Uint8Array(session.ecdh.getPublicKey()),
      clientRandom: session.clientRandom,
      serverRandom: session.serverRandom,
      signingKey: session.certificate.privateKey
    }))
    appendHandshakeSpecs(session, specs, 0, HS_CERTIFICATE_REQUEST, encodeCertificateRequest())
    appendHandshakeSpecs(session, specs, 0, HS_SERVER_HELLO_DONE, new Uint8Array(0))

    session.flight.transmit(specs, true)
    return
  }

  if (msg.msgType === HS_CERTIFICATE) {
    if (!ctx.acceptPeerCertificate(msg.body)) return
    session.transcriptChunks.push(msg.unfragmentedBytes)
    return
  }

  if (msg.msgType === HS_CLIENT_KEY_EXCHANGE) {
    if (!session.remotePublicKey) {
      return ctx.abortWithAlert(ALERT_BAD_CERTIFICATE, 'Missing client Certificate before ClientKeyExchange')
    }
    const cke = decodeClientKeyExchange(msg.body)
    if (!cke) {
      return ctx.abortWithAlert(ALERT_HANDSHAKE_FAILURE, 'Malformed ClientKeyExchange')
    }
    session.transcriptChunks.push(msg.unfragmentedBytes)
    ctx.deriveSessionKeys(cke.clientEcdhPublicKey)
    return
  }

  if (msg.msgType === HS_CERTIFICATE_VERIFY) {
    if (!session.remotePublicKey || !verifyCertificateVerify(msg.body, ctx.transcriptBytes(), session.remotePublicKey)) {
      return ctx.abortWithAlert(ALERT_DECRYPT_ERROR, 'Client CertificateVerify signature verification failed')
    }
    session.transcriptChunks.push(msg.unfragmentedBytes)
    return
  }

  if (msg.msgType === HS_FINISHED && msg.epoch === 1) {
    if (!session.masterSecret) {
      return ctx.abortWithAlert(ALERT_HANDSHAKE_FAILURE, 'Unexpected Finished')
    }
    const expected = computeVerifyData(session.masterSecret, 'client', ctx.transcriptHash())
    if (msg.body.byteLength !== 12 || !crypto.timingSafeEqual(msg.body, expected)) {
      return ctx.abortWithAlert(ALERT_DECRYPT_ERROR, 'Client Finished verify_data mismatch')
    }
    session.transcriptChunks.push(msg.unfragmentedBytes)
    session.flight.clearRetransmit()

    const specs = [{ epoch: 0, contentType: CONTENT_CHANGE_CIPHER_SPEC, payload: new Uint8Array([1]) }]
    const serverVerifyData = computeVerifyData(session.masterSecret, 'server', ctx.transcriptHash())
    appendHandshakeSpecs(session, specs, 1, HS_FINISHED, serverVerifyData)
    session.flight.transmit(specs, false)

    session.state = 'connected'
    session.emit('connect')
  }
}

export function handleClientHandshake (ctx, msg) {
  const { session } = ctx
  if (msg.msgType === HS_HELLO_VERIFY_REQUEST) {
    const hvr = decodeHelloVerifyRequest(msg.body)
    if (!hvr) return
    session.flight.clearRetransmit()
    sendClientHello(session, hvr.cookie)
    return
  }

  if (msg.msgType === HS_SERVER_HELLO) {
    const sh = decodeServerHello(msg.body)
    if (!sh || sh.cipherSuite !== CIPHER_ECDHE_ECDSA_AES_128_GCM_SHA256) {
      return ctx.abortWithAlert(ALERT_HANDSHAKE_FAILURE, 'Unsupported ServerHello cipher suite')
    }
    session.serverRandom = sh.serverRandom
    session.extendedMasterSecret = sh.hasExtendedMasterSecret
    session.srtpProfile = sh.srtpProfile ?? null
    session.transcriptChunks.push(msg.unfragmentedBytes)
    return
  }

  if (msg.msgType === HS_CERTIFICATE) {
    if (!ctx.acceptPeerCertificate(msg.body)) return
    session.transcriptChunks.push(msg.unfragmentedBytes)
    return
  }

  if (msg.msgType === HS_SERVER_KEY_EXCHANGE) {
    if (!session.remotePublicKey) {
      return ctx.abortWithAlert(ALERT_BAD_CERTIFICATE, 'Missing server Certificate')
    }
    const ske = decodeAndVerifyServerKeyExchange({
      body: msg.body,
      clientRandom: session.clientRandom,
      serverRandom: session.serverRandom,
      remotePublicKey: session.remotePublicKey
    })
    if (!ske) {
      return ctx.abortWithAlert(ALERT_DECRYPT_ERROR, 'ServerKeyExchange signature verification failed')
    }
    session.serverEcdhPublicKey = ske.serverEcdhPublicKey
    session.transcriptChunks.push(msg.unfragmentedBytes)
    return
  }

  if (msg.msgType === HS_CERTIFICATE_REQUEST) {
    session.certificateRequested = true
    session.transcriptChunks.push(msg.unfragmentedBytes)
    return
  }

  if (msg.msgType === HS_SERVER_HELLO_DONE) {
    if (!session.serverEcdhPublicKey) {
      return ctx.abortWithAlert(ALERT_HANDSHAKE_FAILURE, 'Missing ServerKeyExchange before ServerHelloDone')
    }
    session.transcriptChunks.push(msg.unfragmentedBytes)
    session.flight.clearRetransmit()

    const specs = []
    if (session.certificateRequested) {
      appendHandshakeSpecs(session, specs, 0, HS_CERTIFICATE, encodeCertificate(session.certificate.certDer))
    }
    appendHandshakeSpecs(session, specs, 0, HS_CLIENT_KEY_EXCHANGE, encodeClientKeyExchange(new Uint8Array(session.ecdh.getPublicKey())))
    if (!ctx.deriveSessionKeys(session.serverEcdhPublicKey)) return

    if (session.certificateRequested) {
      const cvBody = encodeCertificateVerify(ctx.transcriptBytes(), session.certificate.privateKey)
      appendHandshakeSpecs(session, specs, 0, HS_CERTIFICATE_VERIFY, cvBody)
    }

    specs.push({ epoch: 0, contentType: CONTENT_CHANGE_CIPHER_SPEC, payload: new Uint8Array([1]) })
    const clientVerifyData = computeVerifyData(session.masterSecret, 'client', ctx.transcriptHash())
    appendHandshakeSpecs(session, specs, 1, HS_FINISHED, clientVerifyData)
    session.flight.transmit(specs, true)
    return
  }

  if (msg.msgType === HS_FINISHED && msg.epoch === 1) {
    if (!session.masterSecret) {
      return ctx.abortWithAlert(ALERT_HANDSHAKE_FAILURE, 'Unexpected server Finished')
    }
    const expected = computeVerifyData(session.masterSecret, 'server', ctx.transcriptHash())
    if (msg.body.byteLength !== 12 || !crypto.timingSafeEqual(msg.body, expected)) {
      return ctx.abortWithAlert(ALERT_DECRYPT_ERROR, 'Server Finished verify_data mismatch')
    }
    session.transcriptChunks.push(msg.unfragmentedBytes)
    session.flight.clearRetransmit()
    session.state = 'connected'
    session.emit('connect')
  }
}

export function deriveEcdheSessionKeys (ctx, peerEcdhPublicKey) {
  const { session } = ctx
  let preMaster
  try {
    preMaster = new Uint8Array(session.ecdh.computeSecret(peerEcdhPublicKey))
  } catch {
    ctx.abortWithAlert(ALERT_HANDSHAKE_FAILURE, 'Invalid ECDH public point')
    return false
  }
  session.masterSecret = deriveMasterSecret(preMaster, {
    clientRandom: session.clientRandom,
    serverRandom: session.serverRandom,
    transcriptHash: ctx.transcriptHash(),
    extendedMasterSecret: session.extendedMasterSecret
  })
  session.keys = deriveKeyBlock(session.masterSecret, session.serverRandom, session.clientRandom)
  return true
}
