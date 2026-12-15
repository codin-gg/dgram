import dgram from 'node:dgram'
import os from 'node:os'
import { computeCandidatePriority } from '@dgram/sdp'
import { IceLiteAgent } from '@dgram/stun'
import { DtlsSession } from '@dgram/dtls'
import { SctpAssociation } from '@dgram/sctp'
import { classifyPacket } from './demux.js'

export const DEFAULT_RTC_TIMERS = {
  now: () => Date.now(),
  setTimeout: (fn, ms) => {
    const h = setTimeout(fn, ms)
    h?.unref?.()
    return h
  },
  clearTimeout: (h) => clearTimeout(h),
  setInterval: (fn, ms) => {
    const h = setInterval(fn, ms)
    h?.unref?.()
    return h
  },
  clearInterval: (h) => clearInterval(h)
}

export function defaultDiscoverAddresses () {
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

export function defaultCreateSocket () {
  return dgram.createSocket('udp4')
}

function isIpv4Literal (addr) {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(addr)
}

export class RtcTransport {
  constructor ({
    iceUfrag,
    icePwd,
    createSocket = defaultCreateSocket,
    discoverAddresses = defaultDiscoverAddresses,
    timers = DEFAULT_RTC_TIMERS,
    onIceConnected
  }) {
    this.createSocket = createSocket
    this.discoverAddresses = discoverAddresses
    this.timers = timers === DEFAULT_RTC_TIMERS ? DEFAULT_RTC_TIMERS : { ...DEFAULT_RTC_TIMERS, ...timers }

    this.localCandidates = []
    this.remoteCandidates = []
    this.remoteEndpoint = null
    this.closed = false

    this.socket = null
    this._bindPromise = null
    this.dtls = null
    this.sctp = null
    this._earlyDtlsPackets = []
    this._iceProbeTimer = null

    this.ice = new IceLiteAgent({
      localUfrag: iceUfrag,
      localPwd: icePwd,
      onPeerSelected: (peer) => {
        this.remoteEndpoint = { address: peer.address, port: peer.port }
        this.stopIceProbing()
        onIceConnected()
        if (this.dtls && this.dtls.role === 'client' && this.dtls.state === 'new') {
          this.dtls.start()
        }
      }
    })
  }

  get selectedPeer () {
    return this.ice.selectedPeer
  }

  setRemoteCredentials (creds) {
    this.ice.setRemoteCredentials(creds)
  }

  registerRemoteCandidate (cand) {
    if (cand.protocol !== 'udp' || !isIpv4Literal(cand.address)) return
    this.remoteCandidates.push(cand)
    if (!this.remoteEndpoint) {
      this.remoteEndpoint = { address: cand.address, port: cand.port }
    } else if (cand.address === '127.0.0.1' && this.remoteEndpoint.address !== '127.0.0.1') {
      this.remoteEndpoint = { address: cand.address, port: cand.port }
    }
  }

  async ensureSocketBound () {
    if (this.socket && this.localCandidates.length > 0) return
    if (this._bindPromise) return this._bindPromise

    this._bindPromise = new Promise((resolve, reject) => {
      const socket = this.createSocket()
      this.socket = socket

      const onBindError = (err) => {
        this._bindPromise = null
        this.socket = null
        try { socket.close() } catch {}
        reject(err)
      }

      socket.once('error', onBindError)
      socket.on('message', (msg, rinfo) => this._onUdpPacket(msg, rinfo))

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
    })

    return this._bindPromise
  }

  startProtocols ({
    dtlsRole,
    certificate,
    remoteFingerprint,
    localSctpPort,
    remoteSctpPort,
    remoteIceLite,
    reservedStreams,
    callbacks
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
        if (this.dtls && this.dtls.state === 'connected') {
          this.dtls.send(pkt)
        }
      }
    })

    for (const sid of reservedStreams) {
      this.sctp.reserveStreamId(sid)
    }
    callbacks.onInitSctp?.(this.sctp)

    this.dtls.on('connect', () => {
      if (isDtlsClient && this.sctp) this.sctp.start()
    })
    this.dtls.on('message', (sctpBytes) => {
      if (this.sctp) this.sctp.handlePacket(sctpBytes)
    })
    this.dtls.on('error', callbacks.onError)
    this.dtls.on('close', callbacks.onDtlsClose)

    this.sctp.on('connect', callbacks.onSctpConnect)
    this.sctp.on('message', callbacks.onSctpMessage)
    this.sctp.on('bufferedamountchange', callbacks.onBufferedAmountChange)
    this.sctp.on('streamreset', callbacks.onStreamReset)
    this.sctp.on('error', callbacks.onError)
    this.sctp.on('close', callbacks.onSctpClose)

    if (this._earlyDtlsPackets.length > 0) {
      for (const pkt of this._earlyDtlsPackets.splice(0)) {
        this.dtls.handlePacket(pkt)
      }
    }

    if (remoteIceLite && isDtlsClient && !this.ice.selectedPeer) {
      this.startIceProbing()
    }
    if (isDtlsClient && this.ice.selectedPeer) {
      this.dtls.start()
    }
  }

  _onUdpPacket (msg, rinfo) {
    if (this.closed) return
    const kind = classifyPacket(msg)

    if (kind === 'stun') {
      const reply = this.ice.handlePacket(msg, rinfo)
      if (reply) this.sendUdp(reply, rinfo.address, rinfo.port)
      return
    }

    if (kind === 'dtls') {
      if (!this.remoteEndpoint || this.ice.selectedPeer === null) {
        this.remoteEndpoint = { address: rinfo.address, port: rinfo.port }
      }
      if (!this.dtls) {
        if (this._earlyDtlsPackets.length < 32) {
          this._earlyDtlsPackets.push(new Uint8Array(msg))
        }
        return
      }
      this.dtls.handlePacket(msg)
    }
  }

  startIceProbing () {
    this.stopIceProbing()
    const sendProbe = () => {
      if (this.ice.selectedPeer || this.closed) {
        this.stopIceProbing()
        return
      }
      const targets = this.remoteCandidates.length > 0
        ? this.remoteCandidates
        : (this.remoteEndpoint ? [this.remoteEndpoint] : [])
      for (const t of targets) {
        this.sendUdp(this.ice.buildBindingRequest(), t.address, t.port)
      }
    }
    sendProbe()
    this._iceProbeTimer = this.timers.setInterval(sendProbe, 30)
    this._iceProbeTimer?.unref?.()
  }

  stopIceProbing () {
    if (this._iceProbeTimer !== null) {
      this.timers.clearInterval(this._iceProbeTimer)
      this._iceProbeTimer = null
    }
  }

  sendToPeer (bytes) {
    const target = this.ice.selectedPeer || this.remoteEndpoint
    if (target) this.sendUdp(bytes, target.address, target.port)
  }

  sendUdp (bytes, address, port) {
    if (!this.socket || this.closed) return
    try {
      this.socket.send(bytes, port, address)
    } catch {}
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
    if (this.socket) {
      try { this.socket.close() } catch {}
      this.socket = null
    }
  }
}
