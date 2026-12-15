import { formatCandidate, generateIceCredentials, parseCandidate, parseSdp, serializeSdp } from '@dgram/sdp'
import { generateSelfSignedCertificate } from '@dgram/dtls'
import { encodeRtpPacket, inspectOpusPacket, parseRtpPacket } from '@dgram/srtp'
import { getEventHandler, setEventHandler } from './ports.js'
import { DataChannelRegistry } from './registry.js'
import { RtcTransport } from './transport.js'

export class RTCPeerConnection extends EventTarget {
  #useFullIce
  #iceLite
  #cert
  #iceUfrag
  #icePwd
  #localParsed = null
  #remoteParsed = null
  #handlers = new Map()
  #channels
  #transport

  constructor (configuration = {}) {
    super()
    const {
      certificate = null, iceServers = [], iceTransportPolicy = 'all', iceMode = null,
      aggressiveNomination = false, createSocket, discoverAddresses, timers
    } = configuration || {}

    this.#useFullIce = iceMode === 'full' || (Array.isArray(iceServers) && iceServers.length > 0)
    this.#iceLite = !this.#useFullIce
    this.#cert = certificate || generateSelfSignedCertificate()
    const creds = generateIceCredentials()
    this.#iceUfrag = creds.iceUfrag
    this.#icePwd = creds.icePwd
    this.signalingState = 'stable'
    this.iceGatheringState = 'new'
    this.iceConnectionState = 'new'
    this.connectionState = 'new'
    this.localDescription = null
    this.remoteDescription = null
    this.sctp = null
    this.#channels = new DataChannelRegistry(this, () => this.#transport.sctp)

    this.#transport = new RtcTransport({
      iceUfrag: this.#iceUfrag,
      icePwd: this.#icePwd,
      iceServers,
      iceTransportPolicy,
      useFullIce: this.#useFullIce,
      aggressiveNomination,
      createSocket,
      discoverAddresses,
      timers,
      onIceConnected: () => this.#setIceConnectionState('connected'),
      onIceFailed: () => {
        this.#setIceConnectionState('failed')
        this.#setConnectionState('failed')
      }
    })
  }

  get ondatachannel () { return getEventHandler(this.#handlers, 'datachannel') }
  set ondatachannel (fn) { setEventHandler(this, this.#handlers, 'datachannel', fn) }

  get onicecandidate () { return getEventHandler(this.#handlers, 'icecandidate') }
  set onicecandidate (fn) { setEventHandler(this, this.#handlers, 'icecandidate', fn) }

  get onicegatheringstatechange () { return getEventHandler(this.#handlers, 'icegatheringstatechange') }
  set onicegatheringstatechange (fn) { setEventHandler(this, this.#handlers, 'icegatheringstatechange', fn) }

  get oniceconnectionstatechange () { return getEventHandler(this.#handlers, 'iceconnectionstatechange') }
  set oniceconnectionstatechange (fn) { setEventHandler(this, this.#handlers, 'iceconnectionstatechange', fn) }

  get onconnectionstatechange () { return getEventHandler(this.#handlers, 'connectionstatechange') }
  set onconnectionstatechange (fn) { setEventHandler(this, this.#handlers, 'connectionstatechange', fn) }

  get onsignalingstatechange () { return getEventHandler(this.#handlers, 'signalingstatechange') }
  set onsignalingstatechange (fn) { setEventHandler(this, this.#handlers, 'signalingstatechange', fn) }

  get onrtp () { return getEventHandler(this.#handlers, 'rtp') }
  set onrtp (fn) { setEventHandler(this, this.#handlers, 'rtp', fn) }

  get onrtcp () { return getEventHandler(this.#handlers, 'rtcp') }
  set onrtcp (fn) { setEventHandler(this, this.#handlers, 'rtcp', fn) }

  get srtp () { return this.#transport.srtp }

  sendRtp (packetOrHeader, payload = null) {
    this.#ensureOpen()
    const pkt = packetOrHeader instanceof Uint8Array
      ? packetOrHeader
      : encodeRtpPacket(packetOrHeader, payload || new Uint8Array(0))
    this.#transport.sendRtp(pkt)
    return pkt
  }

  sendRtcp (rtcpPacket) {
    this.#ensureOpen()
    this.#transport.sendRtcp(rtcpPacket)
  }

  createDataChannel (label, options = {}) {
    this.#ensureOpen()
    return this.#channels.create(label, options)
  }

  async createOffer () {
    this.#ensureOpen()
    await this.#transport.ensureSocketBound()
    const sdp = serializeSdp({
      iceUfrag: this.#iceUfrag,
      icePwd: this.#icePwd,
      fingerprint: this.#cert.fingerprint,
      setup: 'actpass',
      mid: '0',
      sctpPort: 5000,
      maxMessageSize: 262144,
      iceLite: this.#iceLite,
      candidates: this.#transport.localCandidates
    })
    return { type: 'offer', sdp }
  }

  async createAnswer () {
    this.#ensureOpen()
    if (!this.#remoteParsed) {
      throw new Error('InvalidStateError: createAnswer requires remote offer description')
    }
    await this.#transport.ensureSocketBound()
    const sdp = serializeSdp({
      iceUfrag: this.#iceUfrag,
      icePwd: this.#icePwd,
      fingerprint: this.#cert.fingerprint,
      setup: this.#remoteParsed.setup === 'passive' ? 'active' : 'passive',
      mid: this.#remoteParsed.mid || '0',
      sctpPort: 5000,
      maxMessageSize: 262144,
      iceLite: this.#iceLite,
      candidates: this.#transport.localCandidates
    })
    return { type: 'answer', sdp }
  }

  async setLocalDescription (description) {
    this.#ensureOpen()
    if (!description || (description.type !== 'offer' && description.type !== 'answer')) {
      throw new TypeError('setLocalDescription requires an offer or answer RTCSessionDescription')
    }

    await this.#transport.ensureSocketBound()
    let sdp = description.sdp
    const parsed = parseSdp(sdp)

    if (parsed.candidates.length === 0 && this.#transport.localCandidates.length > 0) {
      sdp = serializeSdp({
        iceUfrag: parsed.iceUfrag || this.#iceUfrag,
        icePwd: parsed.icePwd || this.#icePwd,
        fingerprint: parsed.fingerprint || this.#cert.fingerprint,
        setup: parsed.setup || (description.type === 'offer' ? 'actpass' : 'passive'),
        mid: parsed.mid || '0',
        sctpPort: parsed.sctpPort || 5000,
        maxMessageSize: parsed.maxMessageSize || 262144,
        iceLite: this.#iceLite,
        candidates: this.#transport.localCandidates
      })
    }

    this.#localParsed = parseSdp(sdp)
    this.localDescription = { type: description.type, sdp }
    this.#setSignalingState(description.type === 'offer' ? 'have-local-offer' : 'stable')

    if (this.iceGatheringState !== 'complete') {
      this.#setIceGatheringState('gathering')
      for (const cand of this.#transport.localCandidates) {
        this.dispatchEvent(Object.assign(new Event('icecandidate'), {
          candidate: { candidate: formatCandidate(cand), sdpMid: this.#localParsed.mid, sdpMLineIndex: 0 }
        }))
      }
      this.#setIceGatheringState('complete')
      this.dispatchEvent(Object.assign(new Event('icecandidate'), { candidate: null }))
    }

    this.#maybeStartTransport()
  }

  async setRemoteDescription (description) {
    this.#ensureOpen()
    if (!description || (description.type !== 'offer' && description.type !== 'answer')) {
      throw new TypeError('setRemoteDescription requires an offer or answer RTCSessionDescription')
    }

    const parsed = parseSdp(description.sdp)
    if (!parsed.iceUfrag || !parsed.icePwd || !parsed.fingerprint) {
      throw new Error('Remote SDP missing required ICE credentials or DTLS fingerprint')
    }

    this.#remoteParsed = parsed
    this.remoteDescription = { type: description.type, sdp: description.sdp }
    this.#transport.setRemoteCredentials({ remoteUfrag: parsed.iceUfrag, remotePwd: parsed.icePwd })
    for (const cand of parsed.candidates) this.#transport.registerRemoteCandidate(cand)

    this.#setSignalingState(description.type === 'offer' ? 'have-remote-offer' : 'stable')
    await this.#transport.ensureSocketBound()
    this.#maybeStartTransport()
  }

  async addIceCandidate (candidateInit) {
    if (!candidateInit || !candidateInit.candidate) return
    const cand = parseCandidate(candidateInit.candidate)
    if (cand) this.#transport.registerRemoteCandidate(cand)
  }

  close () {
    if (this.signalingState === 'closed') return
    this.#channels.closeAll()
    this.#transport.close()
    this.signalingState = 'closed'
    this.iceConnectionState = 'closed'
    this.#setConnectionState('closed')
  }

  [Symbol.dispose] () {
    this.close()
  }

  #maybeStartTransport () {
    if (this.#transport.dtls || !this.#localParsed || !this.#remoteParsed) return

    let dtlsRole
    if (this.#localParsed.setup === 'active') dtlsRole = 'client'
    else if (this.#localParsed.setup === 'passive') dtlsRole = 'server'
    else dtlsRole = this.#remoteParsed.setup === 'passive' ? 'client' : 'server'

    this.#setIceConnectionState(this.#transport.selectedPeer ? 'connected' : 'checking')
    this.#setConnectionState('connecting')
    this.sctp = { state: 'connecting', maxMessageSize: this.#remoteParsed.maxMessageSize || 262144 }

    this.#transport.startProtocols({
      dtlsRole,
      isOfferer: this.localDescription?.type === 'offer',
      certificate: this.#cert,
      remoteFingerprint: this.#remoteParsed.fingerprint.value,
      localSctpPort: this.#localParsed.sctpPort || 5000,
      remoteSctpPort: this.#remoteParsed.sctpPort || 5000,
      remoteIceLite: this.#remoteParsed.iceLite,
      reservedStreams: this.#channels.reservedStreamIds(),
      callbacks: {
        onInitSctp: (sctp) => this.#channels.initSctpStreams(sctp),
        onError: (err) => {
          this.#channels.emitErrorAll(err)
          this.#setConnectionState('failed')
        },
        onDtlsClose: () => {
          if (this.signalingState !== 'closed') this.close()
        },
        onSctpConnect: () => {
          if (this.sctp) this.sctp.state = 'connected'
          this.#setIceConnectionState('connected')
          this.#setConnectionState('connected')
          this.#channels.onSctpConnect()
        },
        onSctpMessage: (msg) => this.#channels.onSctpMessage(msg),
        onBufferedAmountChange: (ev) => this.#channels.onBufferedAmountChange(ev),
        onStreamReset: (sid) => this.#channels.onStreamReset(sid),
        onSctpClose: () => this.#channels.closeAll(),
        onRtp: (packet) => {
          const parsed = parseRtpPacket(packet)
          if (!parsed) return
          const opus = inspectOpusPacket(parsed.payload)
          this.dispatchEvent(Object.assign(new Event('rtp'), { packet, header: parsed.header, payload: parsed.payload, opus }))
        },
        onRtcp: (packet) => this.dispatchEvent(Object.assign(new Event('rtcp'), { packet }))
      }
    })
  }

  #ensureOpen () {
    if (this.signalingState === 'closed') throw new Error('InvalidStateError: RTCPeerConnection is closed')
  }

  #setIceGatheringState (next) {
    if (this.iceGatheringState !== next) {
      this.iceGatheringState = next
      this.dispatchEvent(new Event('icegatheringstatechange'))
    }
  }

  #setSignalingState (next) {
    if (this.signalingState !== next) {
      this.signalingState = next
      this.dispatchEvent(new Event('signalingstatechange'))
    }
  }

  #setIceConnectionState (next) {
    if (this.iceConnectionState !== next) {
      this.iceConnectionState = next
      this.dispatchEvent(new Event('iceconnectionstatechange'))
    }
  }

  #setConnectionState (next) {
    if (this.connectionState !== next) {
      this.connectionState = next
      this.dispatchEvent(new Event('connectionstatechange'))
    }
  }
}
