import { formatCandidate, generateIceCredentials, parseCandidate, parseSdp, serializeSdp } from '@dgram/sdp'
import { generateSelfSignedCertificate } from '@dgram/dtls'
import { encodeRtpPacket, inspectOpusPacket, parseRtpPacket } from '@dgram/srtp'
import { DataChannelRegistry } from './registry.js'
import { RtcTransport } from './transport.js'

export class RTCPeerConnection extends EventTarget {
  constructor (configuration = {}) {
    super()
    const {
      certificate = null, iceServers = [], iceTransportPolicy = 'all', iceMode = null,
      aggressiveNomination = false, createSocket, discoverAddresses, timers
    } = configuration || {}

    this._config = configuration
    this._useFullIce = iceMode === 'full' || (Array.isArray(iceServers) && iceServers.length > 0)
    this._iceLite = !this._useFullIce
    this._cert = certificate || generateSelfSignedCertificate()
    const creds = generateIceCredentials()
    this._iceUfrag = creds.iceUfrag
    this._icePwd = creds.icePwd
    this.signalingState = 'stable'
    this.iceGatheringState = 'new'
    this.iceConnectionState = 'new'
    this.connectionState = 'new'
    this.localDescription = null
    this.remoteDescription = null
    this.sctp = null
    this._localParsed = null
    this._remoteParsed = null
    this._handlers = new Map()
    this._channels = new DataChannelRegistry(this)

    this._transport = new RtcTransport({
      iceUfrag: this._iceUfrag,
      icePwd: this._icePwd,
      iceServers,
      iceTransportPolicy,
      useFullIce: this._useFullIce,
      aggressiveNomination,
      createSocket,
      discoverAddresses,
      timers,
      onIceConnected: () => this._setIceConnectionState('connected'),
      onIceFailed: () => {
        this._setIceConnectionState('failed')
        this._setConnectionState('failed')
      }
    })
  }

  get ondatachannel () { return this._getHandler('datachannel') }
  set ondatachannel (fn) { this._setHandler('datachannel', fn) }

  get onicecandidate () { return this._getHandler('icecandidate') }
  set onicecandidate (fn) { this._setHandler('icecandidate', fn) }

  get onicegatheringstatechange () { return this._getHandler('icegatheringstatechange') }
  set onicegatheringstatechange (fn) { this._setHandler('icegatheringstatechange', fn) }

  get oniceconnectionstatechange () { return this._getHandler('iceconnectionstatechange') }
  set oniceconnectionstatechange (fn) { this._setHandler('iceconnectionstatechange', fn) }

  get onconnectionstatechange () { return this._getHandler('connectionstatechange') }
  set onconnectionstatechange (fn) { this._setHandler('connectionstatechange', fn) }

  get onsignalingstatechange () { return this._getHandler('signalingstatechange') }
  set onsignalingstatechange (fn) { this._setHandler('signalingstatechange', fn) }

  get onrtp () { return this._getHandler('rtp') }
  set onrtp (fn) { this._setHandler('rtp', fn) }

  get onrtcp () { return this._getHandler('rtcp') }
  set onrtcp (fn) { this._setHandler('rtcp', fn) }

  get srtp () { return this._transport.srtp }

  sendRtp (packetOrHeader, payload = null) {
    this._ensureOpen()
    const pkt = packetOrHeader instanceof Uint8Array
      ? packetOrHeader
      : encodeRtpPacket(packetOrHeader, payload || new Uint8Array(0))
    this._transport.sendRtp(pkt)
    return pkt
  }

  sendRtcp (rtcpPacket) {
    this._ensureOpen()
    this._transport.sendRtcp(rtcpPacket)
  }

  createDataChannel (label, options = {}) {
    this._ensureOpen()
    return this._channels.create(label, options)
  }

  async createOffer () {
    this._ensureOpen()
    await this._transport.ensureSocketBound()
    const sdp = serializeSdp({
      iceUfrag: this._iceUfrag,
      icePwd: this._icePwd,
      fingerprint: this._cert.fingerprint,
      setup: 'actpass',
      mid: '0',
      sctpPort: 5000,
      maxMessageSize: 262144,
      iceLite: this._iceLite,
      candidates: this._transport.localCandidates
    })
    return { type: 'offer', sdp }
  }

  async createAnswer () {
    this._ensureOpen()
    if (!this._remoteParsed) {
      throw new Error('InvalidStateError: createAnswer requires remote offer description')
    }
    await this._transport.ensureSocketBound()
    const sdp = serializeSdp({
      iceUfrag: this._iceUfrag,
      icePwd: this._icePwd,
      fingerprint: this._cert.fingerprint,
      setup: this._remoteParsed.setup === 'passive' ? 'active' : 'passive',
      mid: this._remoteParsed.mid || '0',
      sctpPort: 5000,
      maxMessageSize: 262144,
      iceLite: this._iceLite,
      candidates: this._transport.localCandidates
    })
    return { type: 'answer', sdp }
  }

  async setLocalDescription (description) {
    this._ensureOpen()
    if (!description || (description.type !== 'offer' && description.type !== 'answer')) {
      throw new TypeError('setLocalDescription requires an offer or answer RTCSessionDescription')
    }

    await this._transport.ensureSocketBound()
    let sdp = description.sdp
    const parsed = parseSdp(sdp)

    if (parsed.candidates.length === 0 && this._transport.localCandidates.length > 0) {
      sdp = serializeSdp({
        iceUfrag: parsed.iceUfrag || this._iceUfrag,
        icePwd: parsed.icePwd || this._icePwd,
        fingerprint: parsed.fingerprint || this._cert.fingerprint,
        setup: parsed.setup || (description.type === 'offer' ? 'actpass' : 'passive'),
        mid: parsed.mid || '0',
        sctpPort: parsed.sctpPort || 5000,
        maxMessageSize: parsed.maxMessageSize || 262144,
        iceLite: this._iceLite,
        candidates: this._transport.localCandidates
      })
    }

    this._localParsed = parseSdp(sdp)
    this.localDescription = { type: description.type, sdp }
    this._setSignalingState(description.type === 'offer' ? 'have-local-offer' : 'stable')

    if (this.iceGatheringState !== 'complete') {
      this._setIceGatheringState('gathering')
      for (const cand of this._transport.localCandidates) {
        this.dispatchEvent(Object.assign(new Event('icecandidate'), {
          candidate: { candidate: formatCandidate(cand), sdpMid: this._localParsed.mid, sdpMLineIndex: 0 }
        }))
      }
      this._setIceGatheringState('complete')
      this.dispatchEvent(Object.assign(new Event('icecandidate'), { candidate: null }))
    }

    this._maybeStartTransport()
  }

  async setRemoteDescription (description) {
    this._ensureOpen()
    if (!description || (description.type !== 'offer' && description.type !== 'answer')) {
      throw new TypeError('setRemoteDescription requires an offer or answer RTCSessionDescription')
    }

    const parsed = parseSdp(description.sdp)
    if (!parsed.iceUfrag || !parsed.icePwd || !parsed.fingerprint) {
      throw new Error('Remote SDP missing required ICE credentials or DTLS fingerprint')
    }

    this._remoteParsed = parsed
    this.remoteDescription = { type: description.type, sdp: description.sdp }
    this._transport.setRemoteCredentials({ remoteUfrag: parsed.iceUfrag, remotePwd: parsed.icePwd })
    for (const cand of parsed.candidates) this._transport.registerRemoteCandidate(cand)

    this._setSignalingState(description.type === 'offer' ? 'have-remote-offer' : 'stable')
    await this._transport.ensureSocketBound()
    this._maybeStartTransport()
  }

  async addIceCandidate (candidateInit) {
    if (!candidateInit || !candidateInit.candidate) return
    const cand = parseCandidate(candidateInit.candidate)
    if (cand) this._transport.registerRemoteCandidate(cand)
  }

  close () {
    if (this.signalingState === 'closed') return
    this._channels.closeAll()
    this._transport.close()
    this.signalingState = 'closed'
    this.iceConnectionState = 'closed'
    this._setConnectionState('closed')
  }

  _maybeStartTransport () {
    if (this._transport.dtls || !this._localParsed || !this._remoteParsed) return

    let dtlsRole
    if (this._localParsed.setup === 'active') dtlsRole = 'client'
    else if (this._localParsed.setup === 'passive') dtlsRole = 'server'
    else dtlsRole = this._remoteParsed.setup === 'passive' ? 'client' : 'server'

    this._setIceConnectionState(this._transport.selectedPeer ? 'connected' : 'checking')
    this._setConnectionState('connecting')
    this.sctp = { state: 'connecting', maxMessageSize: this._remoteParsed.maxMessageSize || 262144 }

    this._transport.startProtocols({
      dtlsRole,
      isOfferer: this.localDescription?.type === 'offer',
      certificate: this._cert,
      remoteFingerprint: this._remoteParsed.fingerprint.value,
      localSctpPort: this._localParsed.sctpPort || 5000,
      remoteSctpPort: this._remoteParsed.sctpPort || 5000,
      remoteIceLite: this._remoteParsed.iceLite,
      reservedStreams: this._channels.reservedStreamIds(),
      callbacks: {
        onInitSctp: (sctp) => this._channels.initSctpStreams(sctp),
        onError: (err) => {
          this._channels.emitErrorAll(err)
          this._setConnectionState('failed')
        },
        onDtlsClose: () => {
          if (this.signalingState !== 'closed') this.close()
        },
        onSctpConnect: () => {
          if (this.sctp) this.sctp.state = 'connected'
          this._setIceConnectionState('connected')
          this._setConnectionState('connected')
          this._channels.onSctpConnect()
        },
        onSctpMessage: (msg) => this._channels.onSctpMessage(msg),
        onBufferedAmountChange: (ev) => this._channels.onBufferedAmountChange(ev),
        onStreamReset: (sid) => this._channels.onStreamReset(sid),
        onSctpClose: () => this._channels.closeAll(),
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

  _sctpEstablished () { return Boolean(this._transport.sctp && this._transport.sctp.state === 'established') }
  _getChannelBufferedAmount (dc) { return this._channels.getBufferedAmount(dc) }
  _sendChannelData (dc, data) { this._channels.sendData(dc, data) }
  _closeChannel (dc) { this._channels.closeChannel(dc) }

  _ensureOpen () {
    if (this.signalingState === 'closed') throw new Error('InvalidStateError: RTCPeerConnection is closed')
  }

  _setIceGatheringState (next) {
    if (this.iceGatheringState !== next) {
      this.iceGatheringState = next
      this.dispatchEvent(new Event('icegatheringstatechange'))
    }
  }

  _setSignalingState (next) {
    if (this.signalingState !== next) {
      this.signalingState = next
      this.dispatchEvent(new Event('signalingstatechange'))
    }
  }

  _setIceConnectionState (next) {
    if (this.iceConnectionState !== next) {
      this.iceConnectionState = next
      this.dispatchEvent(new Event('iceconnectionstatechange'))
    }
  }

  _setConnectionState (next) {
    if (this.connectionState !== next) {
      this.connectionState = next
      this.dispatchEvent(new Event('connectionstatechange'))
    }
  }

  _getHandler (type) { return this._handlers.get(type) || null }
  _setHandler (type, fn) {
    const prev = this._handlers.get(type)
    if (prev) this.removeEventListener(type, prev)
    if (typeof fn === 'function') {
      this._handlers.set(type, fn)
      this.addEventListener(type, fn)
    } else {
      this._handlers.delete(type)
    }
  }
}
