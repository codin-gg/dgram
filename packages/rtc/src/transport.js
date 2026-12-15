import { computeCandidatePriority } from '@dgram/sdp'
import { IceLiteAgent } from '@dgram/stun'
import { IceAgent } from '@dgram/ice'
import { DtlsSession } from '@dgram/dtls'
import { SctpAssociation } from '@dgram/sctp'
import { SrtpSession, isRtcpPacket } from '@dgram/srtp'
import { classifyPacket } from './demux.js'
import { DEFAULT_RTC_TIMERS, defaultCreateSocket, defaultDiscoverAddresses, isIpv4Literal } from './ports.js'

export class RtcTransport {
  #bindPromise = null
  #callbacks = null
  #earlyDtlsPackets = []
  #earlyRtpPackets = []
  #iceProbeTimer = null

  constructor ({
    iceUfrag, icePwd, iceServers = [], iceTransportPolicy = 'all', useFullIce = false,
    aggressiveNomination = false, createSocket = defaultCreateSocket,
    discoverAddresses = defaultDiscoverAddresses, timers = DEFAULT_RTC_TIMERS,
    onIceConnected, onIceFailed
  }) {
    this.useFullIce = Boolean(useFullIce)
    this.createSocket = createSocket
    this.discoverAddresses = discoverAddresses
    this.timers = timers === DEFAULT_RTC_TIMERS ? DEFAULT_RTC_TIMERS : { ...DEFAULT_RTC_TIMERS, ...timers }
    this.onIceFailed = onIceFailed
    this.localCandidates = []
    this.remoteCandidates = []
    this.remoteEndpoint = null
    this.closed = false
    this.socket = null
    this.dtls = null
    this.sctp = null
    this.srtp = null

    const handleSelected = (peer) => {
      this.remoteEndpoint = { address: peer.address, port: peer.port }
      this.stopIceProbing()
      onIceConnected()
      if (this.dtls && this.dtls.role === 'client' && this.dtls.state === 'new') {
        this.dtls.start()
      }
    }

    if (this.useFullIce) {
      this.ice = new IceAgent({
        localUfrag: iceUfrag,
        localPwd: icePwd,
        iceServers,
        iceTransportPolicy,
        aggressiveNomination,
        createSocket: this.createSocket,
        discoverAddresses: this.discoverAddresses,
        timers: this.timers,
        onPeerSelected: handleSelected,
        onData: (msg, rinfo) => this.#onPayloadPacket(msg, rinfo)
      })
      this.ice.on('statechange', (state) => {
        if (state === 'failed') this.onIceFailed?.()
      })
    } else {
      this.ice = new IceLiteAgent({
        localUfrag: iceUfrag,
        localPwd: icePwd,
        timers: this.timers,
        onPeerSelected: handleSelected
      })
    }
  }

  get selectedPeer () {
    return this.ice.selectedPeer
  }

  setRemoteCredentials (creds) {
    this.ice.setRemoteCredentials(creds)
  }

  registerRemoteCandidate (cand) {
    if (cand.protocol !== 'udp') return
    if (this.useFullIce) {
      this.remoteCandidates.push(cand)
      this.ice.addRemoteCandidate(cand)
      return
    }
    if (!isIpv4Literal(cand.address)) return
    this.remoteCandidates.push(cand)
    if (!this.remoteEndpoint) {
      this.remoteEndpoint = { address: cand.address, port: cand.port }
    } else if (cand.address === '127.0.0.1' && this.remoteEndpoint.address !== '127.0.0.1') {
      this.remoteEndpoint = { address: cand.address, port: cand.port }
    }
  }

  async ensureSocketBound () {
    if (this.useFullIce) {
      this.localCandidates = await this.ice.gatherCandidates()
      this.socket = this.ice.socket
      return
    }
    if (this.socket && this.localCandidates.length > 0) return
    if (this.#bindPromise) return this.#bindPromise

    const { promise, resolve, reject } = Promise.withResolvers()
    this.#bindPromise = promise
    const socket = this.createSocket()
    this.socket = socket

    const onBindError = (err) => {
      this.#bindPromise = null
      this.socket = null
      try { socket.close() } catch {}
      reject(err)
    }

    socket.once('error', onBindError)
    socket.on('message', (msg, rinfo) => this.#onUdpPacket(msg, rinfo))

    socket.bind(0, '0.0.0.0', () => {
      socket.removeListener('error', onBindError)
      socket.on('error', () => {})
      if (this.closed) {
        try { socket.close() } catch {}
        resolve()
        return
      }
      const { port } = socket.address()
      const ips = this.discoverAddresses()
      this.localCandidates = ips.map((address, idx) => ({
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

    return this.#bindPromise
  }

  startProtocols ({
    dtlsRole, isOfferer = dtlsRole === 'server', certificate, remoteFingerprint,
    localSctpPort, remoteSctpPort, remoteIceLite, reservedStreams, callbacks
  }) {
    const isDtlsClient = dtlsRole === 'client'

    this.dtls = new DtlsSession({
      role: dtlsRole,
      certificate,
      remoteFingerprint,
      timers: this.timers,
      sendPacket: (pkt) => this.sendToPeer(pkt)
    })

    this.sctp = new SctpAssociation({
      isDtlsClient,
      localPort: localSctpPort,
      remotePort: remoteSctpPort,
      timers: this.timers,
      sendPacket: (pkt) => {
        if (this.dtls && this.dtls.state === 'connected') this.dtls.send(pkt)
      }
    })

    for (const sid of reservedStreams) this.sctp.reserveStreamId(sid)
    this.#callbacks = callbacks
    callbacks.onInitSctp?.(this.sctp)

    this.dtls.on('connect', () => {
      if (this.dtls.srtpProfile && !this.srtp) {
        this.srtp = SrtpSession.fromDtls(this.dtls, { timers: this.timers })
        for (const pkt of this.#earlyRtpPackets.splice(0)) this.#handleSrtpPacket(pkt)
      }
      if (isDtlsClient) this.sctp?.start()
    })
    this.dtls.on('message', (sctpBytes) => this.sctp?.handlePacket(sctpBytes))
    this.dtls.on('error', callbacks.onError)
    this.dtls.on('close', callbacks.onDtlsClose)

    this.sctp.on('connect', callbacks.onSctpConnect)
    this.sctp.on('message', callbacks.onSctpMessage)
    this.sctp.on('bufferedamountchange', callbacks.onBufferedAmountChange)
    this.sctp.on('streamreset', callbacks.onStreamReset)
    this.sctp.on('error', callbacks.onError)
    this.sctp.on('close', callbacks.onSctpClose)

    for (const pkt of this.#earlyDtlsPackets.splice(0)) this.dtls.handlePacket(pkt)

    if (this.useFullIce) {
      this.ice.setRole(remoteIceLite || isOfferer ? 'controlling' : 'controlled')
      this.ice.setRemoteCredentials({
        remoteUfrag: this.ice.remoteUfrag,
        remotePwd: this.ice.remotePwd,
        remoteIceLite
      })
      this.ice.startChecks()
    } else if (remoteIceLite && isDtlsClient && !this.ice.selectedPeer) {
      this.startIceProbing()
    }
    if (isDtlsClient && this.ice.selectedPeer) this.dtls.start()
  }

  #onUdpPacket (msg, rinfo) {
    if (this.closed) return
    const kind = classifyPacket(msg)
    if (kind === 'stun') {
      const reply = this.ice.handlePacket(msg, rinfo)
      if (reply) this.sendUdp(reply, rinfo.address, rinfo.port)
      return
    }
    this.#onPayloadPacket(msg, rinfo)
  }

  #onPayloadPacket (msg, rinfo) {
    if (this.closed) return
    const kind = classifyPacket(msg)
    if (kind === 'dtls') {
      if (!this.remoteEndpoint || this.ice.selectedPeer === null) {
        this.remoteEndpoint = { address: rinfo.address, port: rinfo.port }
      }
      if (!this.dtls) {
        if (this.#earlyDtlsPackets.length < 32) this.#earlyDtlsPackets.push(new Uint8Array(msg))
        return
      }
      this.dtls.handlePacket(msg)
    } else if (kind === 'rtp') {
      this.#handleSrtpPacket(msg)
    }
  }

  #handleSrtpPacket (msg) {
    if (!this.srtp) {
      if (this.#earlyRtpPackets.length < 32) this.#earlyRtpPackets.push(new Uint8Array(msg))
      return
    }
    if (isRtcpPacket(msg)) {
      const plain = this.srtp.unprotectRtcp(msg)
      if (plain) this.#callbacks.onRtcp?.(plain)
    } else {
      const plain = this.srtp.unprotectRtp(msg)
      if (plain) this.#callbacks.onRtp?.(plain)
    }
  }

  sendRtp (rtpPacket) {
    if (!this.srtp) throw new Error('InvalidStateError: DTLS-SRTP session is not connected')
    this.sendToPeer(this.srtp.protectRtp(rtpPacket))
  }

  sendRtcp (rtcpPacket) {
    if (!this.srtp) throw new Error('InvalidStateError: DTLS-SRTP session is not connected')
    this.sendToPeer(this.srtp.protectRtcp(rtcpPacket))
  }

  startIceProbing () {
    this.stopIceProbing()
    const sendProbe = () => {
      if (this.ice.selectedPeer || this.closed) return this.stopIceProbing()
      const targets = this.remoteCandidates.length > 0
        ? this.remoteCandidates
        : (this.remoteEndpoint ? [this.remoteEndpoint] : [])
      for (const t of targets) this.sendUdp(this.ice.buildBindingRequest(), t.address, t.port)
    }
    sendProbe()
    this.#iceProbeTimer = this.timers.setInterval(sendProbe, 30)
    this.#iceProbeTimer?.unref?.()
  }

  stopIceProbing () {
    if (this.#iceProbeTimer !== null) {
      this.timers.clearInterval(this.#iceProbeTimer)
      this.#iceProbeTimer = null
    }
  }

  sendToPeer (bytes) {
    if (this.useFullIce) {
      if (this.ice.selectedPeer) return this.ice.sendToPeer(bytes)
      if (this.remoteEndpoint) return this.sendUdp(bytes, this.remoteEndpoint.address, this.remoteEndpoint.port)
      return
    }
    const target = this.ice.selectedPeer || this.remoteEndpoint
    if (target) this.sendUdp(bytes, target.address, target.port)
  }

  sendUdp (bytes, address, port) {
    if (!this.socket || this.closed) return
    try { this.socket.send(bytes, port, address) } catch {}
  }

  close () {
    if (this.closed) return
    this.closed = true
    this.stopIceProbing()
    if (this.sctp) {
      this.sctp.close()
      this.sctp = null
    }
    if (this.dtls) {
      this.dtls.close()
      this.dtls = null
    }
    this.srtp = null
    if (this.useFullIce) {
      this.ice.close()
      this.socket = null
    } else if (this.socket) {
      try { this.socket.close() } catch {}
      this.socket = null
    }
  }

  [Symbol.dispose] () {
    this.close()
  }
}
