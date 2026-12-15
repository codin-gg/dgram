import dgram from 'node:dgram'
import os from 'node:os'
import {
  computeCandidatePriority,
  formatCandidate,
  generateIceCredentials,
  parseCandidate,
  parseSdp,
  serializeSdp
} from '@dgram/sdp'
import { IceLiteAgent } from '@dgram/stun'
import { DtlsSession, generateSelfSignedCertificate } from '@dgram/dtls'
import {
  DCEP_DATA_CHANNEL_ACK,
  DCEP_DATA_CHANNEL_OPEN,
  PPID_DCEP,
  SctpAssociation,
  decodeDcepMessage,
  decodeUserPayload,
  encodeDataChannelAck,
  encodeDataChannelOpen,
  encodeUserPayload
} from '@dgram/sctp'
import { classifyPacket } from './demux.js'
import { RTCDataChannel } from './channel.js'

function discoverLocalIpv4Addresses () {
  const addrs = ['127.0.0.1']
  const nets = os.networkInterfaces()
  for (const list of Object.values(nets)) {
    if (!list) continue
    for (const info of list) {
      if (info.family === 'IPv4' && !info.internal && !addrs.includes(info.address)) {
        addrs.push(info.address)
      }
    }
  }
  return addrs
}

function isIpv4Literal (addr) {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(addr)
}

export class RTCPeerConnection extends EventTarget {
  constructor (configuration = {}) {
    super()
    this._config = configuration
    this._cert = generateSelfSignedCertificate()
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
    this._localCandidates = []
    this._remoteCandidates = []
    this._remoteEndpoint = null

    this._socket = null
    this._bindPromise = null
    this._dtls = null
    this._sctp = null
    this._earlyDtlsPackets = []
    this._iceProbeTimer = null

    this._channelsByStream = new Map()
    this._pendingLocalChannels = []
    this._handlers = new Map()

    this._ice = new IceLiteAgent({
      localUfrag: this._iceUfrag,
      localPwd: this._icePwd,
      onPeerSelected: (peer) => {
        this._remoteEndpoint = { address: peer.address, port: peer.port }
        this._stopIceProbing()
        this._setIceConnectionState('connected')
        if (this._dtls && this._dtls.role === 'client' && this._dtls.state === 'new') {
          this._dtls.start()
        }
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

  createDataChannel (label, options = {}) {
    if (this.signalingState === 'closed') {
      throw new Error('InvalidStateError: RTCPeerConnection is closed')
    }
    const dc = new RTCDataChannel(this, label, options)

    if (dc.negotiated) {
      this._channelsByStream.set(dc.id, dc)
      if (this._sctp) {
        this._sctp.reserveStreamId(dc.id)
        if (this._sctp.state === 'established') {
          queueMicrotask(() => dc._markOpen())
        }
      }
      return dc
    }

    if (this._sctp) {
      const sid = this._sctp.allocateStreamId()
      dc._assignId(sid)
      this._channelsByStream.set(sid, dc)
      if (this._sctp.state === 'established') {
        this._sendDcepOpen(dc)
      } else {
        this._pendingLocalChannels.push(dc)
      }
    } else {
      this._pendingLocalChannels.push(dc)
    }

    return dc
  }

  async createOffer () {
    this._ensureOpen()
    await this._ensureSocketBound()
    const sdp = serializeSdp({
      iceUfrag: this._iceUfrag,
      icePwd: this._icePwd,
      fingerprint: this._cert.fingerprint,
      setup: 'actpass',
      mid: '0',
      sctpPort: 5000,
      maxMessageSize: 262144,
      iceLite: true,
      candidates: this._localCandidates
    })
    return { type: 'offer', sdp }
  }

  async createAnswer () {
    this._ensureOpen()
    if (!this._remoteParsed) {
      throw new Error('InvalidStateError: createAnswer requires remote offer description')
    }
    await this._ensureSocketBound()
    const answerSetup = this._remoteParsed.setup === 'passive' ? 'active' : 'passive'
    const sdp = serializeSdp({
      iceUfrag: this._iceUfrag,
      icePwd: this._icePwd,
      fingerprint: this._cert.fingerprint,
      setup: answerSetup,
      mid: this._remoteParsed.mid || '0',
      sctpPort: 5000,
      maxMessageSize: 262144,
      iceLite: true,
      candidates: this._localCandidates
    })
    return { type: 'answer', sdp }
  }

  async setLocalDescription (description) {
    this._ensureOpen()
    if (!description || (description.type !== 'offer' && description.type !== 'answer')) {
      throw new TypeError('setLocalDescription requires an offer or answer RTCSessionDescription')
    }

    await this._ensureSocketBound()
    let sdp = description.sdp
    const parsed = parseSdp(sdp)

    if (parsed.candidates.length === 0 && this._localCandidates.length > 0) {
      sdp = serializeSdp({
        iceUfrag: parsed.iceUfrag || this._iceUfrag,
        icePwd: parsed.icePwd || this._icePwd,
        fingerprint: parsed.fingerprint || this._cert.fingerprint,
        setup: parsed.setup || (description.type === 'offer' ? 'actpass' : 'passive'),
        mid: parsed.mid || '0',
        sctpPort: parsed.sctpPort || 5000,
        maxMessageSize: parsed.maxMessageSize || 262144,
        iceLite: true,
        candidates: this._localCandidates
      })
    }

    this._localParsed = parseSdp(sdp)
    this.localDescription = { type: description.type, sdp }

    if (description.type === 'offer') {
      this._setSignalingState('have-local-offer')
    } else {
      this._setSignalingState('stable')
    }

    if (this.iceGatheringState !== 'complete') {
      this.iceGatheringState = 'gathering'
      this.dispatchEvent(new Event('icegatheringstatechange'))
      for (const cand of this._localCandidates) {
        const candidateStr = formatCandidate(cand)
        this.dispatchEvent(Object.assign(new Event('icecandidate'), {
          candidate: { candidate: candidateStr, sdpMid: this._localParsed.mid, sdpMLineIndex: 0 }
        }))
      }
      this.iceGatheringState = 'complete'
      this.dispatchEvent(new Event('icegatheringstatechange'))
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
    this._ice.setRemoteCredentials({
      remoteUfrag: parsed.iceUfrag,
      remotePwd: parsed.icePwd
    })

    for (const cand of parsed.candidates) {
      this._registerRemoteCandidate(cand)
    }

    if (description.type === 'offer') {
      this._setSignalingState('have-remote-offer')
    } else {
      this._setSignalingState('stable')
    }

    await this._ensureSocketBound()
    this._maybeStartTransport()
  }

  async addIceCandidate (candidateInit) {
    if (!candidateInit || !candidateInit.candidate) return
    const cand = parseCandidate(candidateInit.candidate)
    if (!cand) return
    this._registerRemoteCandidate(cand)
  }

  close () {
    if (this.signalingState === 'closed') return
    this._stopIceProbing()

    for (const dc of this._channelsByStream.values()) {
      dc._markClosed()
    }
    for (const dc of this._pendingLocalChannels) {
      dc._markClosed()
    }
    this._channelsByStream.clear()
    this._pendingLocalChannels.length = 0

    if (this._sctp) {
      this._sctp.close()
      this._sctp = null
    }
    if (this._dtls) {
      this._dtls.close()
      this._dtls = null
    }
    if (this._socket) {
      try { this._socket.close() } catch {}
      this._socket = null
    }

    this.signalingState = 'closed'
    this.iceConnectionState = 'closed'
    this._setConnectionState('closed')
  }

  _registerRemoteCandidate (cand) {
    if (cand.protocol !== 'udp' || !isIpv4Literal(cand.address)) return
    this._remoteCandidates.push(cand)
    if (!this._remoteEndpoint) {
      this._remoteEndpoint = { address: cand.address, port: cand.port }
    } else if (cand.address === '127.0.0.1' && this._remoteEndpoint.address !== '127.0.0.1') {
      this._remoteEndpoint = { address: cand.address, port: cand.port }
    }
  }

  async _ensureSocketBound () {
    if (this._socket && this._localCandidates.length > 0) return
    if (this._bindPromise) return this._bindPromise

    this._bindPromise = new Promise((resolve, reject) => {
      const socket = dgram.createSocket('udp4')
      this._socket = socket

      socket.once('error', reject)
      socket.on('message', (msg, rinfo) => this._onUdpPacket(msg, rinfo))

      socket.bind(0, '0.0.0.0', () => {
        socket.removeListener('error', reject)
        socket.on('error', () => {})
        const { port } = socket.address()
        const ips = discoverLocalIpv4Addresses()
        this._localCandidates = ips.map((address, idx) => ({
          foundation: String(idx + 1),
          component: 1,
          protocol: 'udp',
          priority: computeCandidatePriority(65535 - idx, 1, 126),
          address,
          port,
          type: 'host'
        }))
        resolve()
      })
    })

    return this._bindPromise
  }

  _onUdpPacket (msg, rinfo) {
    if (this.signalingState === 'closed') return
    const kind = classifyPacket(msg)

    if (kind === 'stun') {
      const reply = this._ice.handlePacket(msg, rinfo)
      if (reply) {
        this._sendUdp(reply, rinfo.address, rinfo.port)
      }
      return
    }

    if (kind === 'dtls') {
      if (!this._remoteEndpoint || this._ice.selectedPeer === null) {
        this._remoteEndpoint = { address: rinfo.address, port: rinfo.port }
      }
      if (!this._dtls) {
        if (this._earlyDtlsPackets.length < 32) {
          this._earlyDtlsPackets.push(new Uint8Array(msg))
        }
        return
      }
      this._dtls.handlePacket(msg)
    }
  }

  _maybeStartTransport () {
    if (this._dtls || !this._localParsed || !this._remoteParsed) return

    // Resolve DTLS role from SDP a=setup negotiation (RFC 5763 / RFC 8842)
    let dtlsRole
    if (this._localParsed.setup === 'active') {
      dtlsRole = 'client'
    } else if (this._localParsed.setup === 'passive') {
      dtlsRole = 'server'
    } else {
      // We offered actpass -> peer's answer decides!
      dtlsRole = this._remoteParsed.setup === 'passive' ? 'client' : 'server'
    }

    const isDtlsClient = dtlsRole === 'client'
    this._setIceConnectionState(this._ice.selectedPeer ? 'connected' : 'checking')
    this._setConnectionState('connecting')

    this._dtls = new DtlsSession({
      role: dtlsRole,
      certificate: this._cert,
      remoteFingerprint: this._remoteParsed.fingerprint.value,
      sendPacket: (pkt) => this._sendToPeer(pkt)
    })

    this._sctp = new SctpAssociation({
      isDtlsClient,
      localPort: this._localParsed.sctpPort || 5000,
      remotePort: this._remoteParsed.sctpPort || 5000,
      sendPacket: (pkt) => {
        if (this._dtls && this._dtls.state === 'connected') {
          this._dtls.send(pkt)
        }
      }
    })
    this.sctp = {
      state: 'connecting',
      maxMessageSize: this._remoteParsed.maxMessageSize || 262144
    }

    // Reserve pre-registered negotiated stream IDs first, then allocate even/odd IDs for pending local channels
    for (const sid of this._channelsByStream.keys()) {
      this._sctp.reserveStreamId(sid)
    }
    for (const dc of this._pendingLocalChannels) {
      if (dc.id === null) {
        const sid = this._sctp.allocateStreamId()
        dc._assignId(sid)
      } else {
        this._sctp.reserveStreamId(dc.id)
      }
      this._channelsByStream.set(dc.id, dc)
    }

    this._wireDtlsAndSctp(isDtlsClient)

    // Replay any early DTLS packets that arrived from Browser before setRemoteDescription completed
    if (this._earlyDtlsPackets.length > 0) {
      const early = this._earlyDtlsPackets.splice(0)
      for (const pkt of early) {
        this._dtls.handlePacket(pkt)
      }
    }

    // When talking to another ice-lite peer (Node <-> Node), actively probe via STUN Binding Request
    if (this._remoteParsed.iceLite && isDtlsClient && !this._ice.selectedPeer) {
      this._startIceProbing()
    }

    if (isDtlsClient && this._ice.selectedPeer) {
      this._dtls.start()
    }
  }

  _wireDtlsAndSctp (isDtlsClient) {
    this._dtls.on('connect', () => {
      if (isDtlsClient && this._sctp) {
        this._sctp.start()
      }
    })

    this._dtls.on('message', (sctpBytes) => {
      if (this._sctp) this._sctp.handlePacket(sctpBytes)
    })

    this._dtls.on('error', (err) => {
      for (const dc of this._channelsByStream.values()) dc._emitError(err)
      this._setConnectionState('failed')
    })

    this._dtls.on('close', () => {
      if (this.signalingState !== 'closed') this.close()
    })

    this._sctp.on('connect', () => {
      if (this.sctp) this.sctp.state = 'connected'
      this._setIceConnectionState('connected')
      this._setConnectionState('connected')

      // Open negotiated channels immediately; send DCEP DATA_CHANNEL_OPEN for non-negotiated pending channels
      for (const dc of this._channelsByStream.values()) {
        if (dc.negotiated) dc._markOpen()
      }
      const pending = this._pendingLocalChannels.splice(0)
      for (const dc of pending) {
        this._sendDcepOpen(dc)
      }
    })

    this._sctp.on('message', (msg) => this._onSctpMessage(msg))

    this._sctp.on('bufferedamountchange', ({ streamId, bufferedAmount }) => {
      const dc = this._channelsByStream.get(streamId)
      if (dc) dc._notifyBufferedAmount(bufferedAmount)
    })

    this._sctp.on('streamreset', (streamId) => {
      const dc = this._channelsByStream.get(streamId)
      if (dc) {
        this._channelsByStream.delete(streamId)
        dc._markClosed()
      }
    })

    this._sctp.on('error', (err) => {
      for (const dc of this._channelsByStream.values()) dc._emitError(err)
      this._setConnectionState('failed')
    })

    this._sctp.on('close', () => {
      for (const dc of this._channelsByStream.values()) dc._markClosed()
      this._channelsByStream.clear()
    })
  }

  _sendDcepOpen (dc) {
    if (!this._sctp || this._sctp.state !== 'established') return
    const openBytes = encodeDataChannelOpen({
      label: dc.label,
      protocol: dc.protocol,
      ordered: dc.ordered,
      maxPacketLifeTime: dc.maxPacketLifeTime,
      maxRetransmits: dc.maxRetransmits
    })
    this._sctp.sendMessage(dc.id, PPID_DCEP, openBytes, {
      ordered: true,
      userByteLength: 0
    })
  }

  _onSctpMessage ({ streamId, ppid, payload }) {
    if (ppid === PPID_DCEP) {
      const dcep = decodeDcepMessage(payload)
      if (!dcep) return

      if (dcep.messageType === DCEP_DATA_CHANNEL_ACK) {
        const dc = this._channelsByStream.get(streamId)
        if (dc) dc._markOpen()
        return
      }

      if (dcep.messageType === DCEP_DATA_CHANNEL_OPEN) {
        const dc = new RTCDataChannel(this, dcep.label, {
          ordered: dcep.ordered,
          maxPacketLifeTime: dcep.maxPacketLifeTime,
          maxRetransmits: dcep.maxRetransmits,
          protocol: dcep.protocol,
          negotiated: false,
          id: streamId
        })
        this._sctp.reserveStreamId(streamId)
        this._channelsByStream.set(streamId, dc)
        this._sctp.sendMessage(streamId, PPID_DCEP, encodeDataChannelAck(), {
          ordered: true,
          userByteLength: 0
        })

        // Dispatch 'datachannel' FIRST so user attaches 'open'/'message' listeners, then mark open
        this.dispatchEvent(Object.assign(new Event('datachannel'), { channel: dc }))
        dc._markOpen()
      }
      return
    }

    const dc = this._channelsByStream.get(streamId)
    if (!dc) return
    const decoded = decodeUserPayload(ppid, payload)
    if (decoded === null) return
    if (dc.readyState === 'connecting') {
      // RFC 8832 allows peer to send data before ACK arrives or on pre-negotiated channels
      dc._markOpen()
    }
    dc._deliverMessage(decoded)
  }

  _sctpEstablished () {
    return Boolean(this._sctp && this._sctp.state === 'established')
  }

  _getChannelBufferedAmount (dc) {
    if (!this._sctp || dc.id === null) return 0
    return this._sctp.getBufferedAmount(dc.id)
  }

  _sendChannelData (dc, data) {
    if (!this._sctp || this._sctp.state !== 'established' || dc.id === null) {
      throw new Error('InvalidStateError: SCTP transport is not connected')
    }
    const encoded = encodeUserPayload(data)
    this._sctp.sendMessage(dc.id, encoded.ppid, encoded.payload, {
      ordered: dc.ordered,
      userByteLength: encoded.byteLength
    })
  }

  _closeChannel (dc) {
    if (!this._sctp || dc.id === null || this._sctp.state !== 'established') {
      dc._markClosed()
      return
    }
    this._sctp.resetStream(dc.id)
  }

  _startIceProbing () {
    this._stopIceProbing()
    const sendProbe = () => {
      if (this._ice.selectedPeer || this.signalingState === 'closed') {
        this._stopIceProbing()
        return
      }
      const targets = this._remoteCandidates.length > 0
        ? this._remoteCandidates
        : (this._remoteEndpoint ? [this._remoteEndpoint] : [])
      for (const t of targets) {
        const req = this._ice.buildBindingRequest()
        this._sendUdp(req, t.address, t.port)
      }
    }
    sendProbe()
    this._iceProbeTimer = setInterval(sendProbe, 30)
    this._iceProbeTimer.unref?.()
  }

  _stopIceProbing () {
    if (this._iceProbeTimer !== null) {
      clearInterval(this._iceProbeTimer)
      this._iceProbeTimer = null
    }
  }

  _sendToPeer (bytes) {
    const target = this._ice.selectedPeer || this._remoteEndpoint
    if (!target) return
    this._sendUdp(bytes, target.address, target.port)
  }

  _sendUdp (bytes, address, port) {
    if (!this._socket || this.signalingState === 'closed') return
    try {
      this._socket.send(bytes, port, address)
    } catch {}
  }

  _ensureOpen () {
    if (this.signalingState === 'closed') {
      throw new Error('InvalidStateError: RTCPeerConnection is closed')
    }
  }

  _setSignalingState (next) {
    if (this.signalingState === next) return
    this.signalingState = next
    this.dispatchEvent(new Event('signalingstatechange'))
  }

  _setIceConnectionState (next) {
    if (this.iceConnectionState === next) return
    this.iceConnectionState = next
    this.dispatchEvent(new Event('iceconnectionstatechange'))
  }

  _setConnectionState (next) {
    if (this.connectionState === next) return
    this.connectionState = next
    this.dispatchEvent(new Event('connectionstatechange'))
  }

  _getHandler (type) {
    return this._handlers.get(type) || null
  }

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
