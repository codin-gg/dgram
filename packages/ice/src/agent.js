import crypto from 'node:crypto'
import { Buffer } from 'node:buffer'
import { EventEmitter } from 'node:events'
import {
  STUN_BINDING_ERROR_RESPONSE,
  STUN_BINDING_REQUEST,
  STUN_BINDING_RESPONSE,
  decodeStun
} from '@dgram/stun'
import { computeIcePriority, formChecklist } from './candidate.js'
import {
  handleBindingRequest,
  handleBindingResponse,
  handleErrorResponse,
  sendConnectivityCheck
} from './checks.js'
import {
  DEFAULT_FULL_ICE_TIMERS,
  bindIceSocket,
  defaultCreateIceSocket,
  defaultDiscoverIceAddresses,
  gatherAgentCandidates
} from './gather.js'

export class IceAgent extends EventEmitter {
  constructor (options = {}) {
    super()
    const {
      role = 'controlling', localUfrag, localPwd, remoteUfrag = null, remotePwd = null,
      iceServers = [], iceTransportPolicy = 'all', aggressiveNomination = false,
      remoteIceLite = false, taMs = 20, rtoMs = 200, maxRetransmits = 4, maxPairs = 100,
      tieBreaker = crypto.randomBytes(8).readBigUInt64BE(0), socket = null,
      createSocket = defaultCreateIceSocket, discoverAddresses = defaultDiscoverIceAddresses,
      timers = DEFAULT_FULL_ICE_TIMERS, onPeerSelected = null, onData = null
    } = options

    if (!localUfrag || !localPwd) throw new TypeError('IceAgent requires localUfrag and localPwd')
    if (role !== 'controlling' && role !== 'controlled') {
      throw new TypeError('IceAgent role must be "controlling" or "controlled"')
    }

    this.role = role
    this.localUfrag = localUfrag
    this.localPwd = localPwd
    this.remoteUfrag = remoteUfrag
    this.remotePwd = remotePwd
    this.iceServers = iceServers
    this.iceTransportPolicy = iceTransportPolicy
    this.aggressiveNomination = aggressiveNomination
    this.remoteIceLite = remoteIceLite
    this.taMs = taMs
    this.rtoMs = rtoMs
    this.maxRetransmits = maxRetransmits
    this.maxPairs = maxPairs
    this.tieBreaker = BigInt(tieBreaker)
    this.createSocket = createSocket
    this.discoverAddresses = discoverAddresses
    this.timers = timers === DEFAULT_FULL_ICE_TIMERS ? DEFAULT_FULL_ICE_TIMERS : { ...DEFAULT_FULL_ICE_TIMERS, ...timers }
    this.onPeerSelected = onPeerSelected
    this.onData = onData

    this.socket = socket
    this._ownsSocket = !socket
    this._bindPromise = null
    this._gatherPromise = null
    this.state = 'new'
    this.localCandidates = []
    this.remoteCandidates = []
    this.checklist = []
    this.triggeredQueue = []
    this.turnClients = []
    this.nominatedPair = null
    this._nominatingPair = null
    this._bestSucceededPair = null
    this.selectedPeer = null
    this.lastConsentAt = 0
    this._pendingGather = new Map()
    this._pendingChecks = new Map()
    this._taTimer = null
  }

  async ensureSocketBound () {
    if (this.socket) return
    if (!this._bindPromise) {
      this._bindPromise = bindIceSocket(this.createSocket, (msg, rinfo) => this.handlePacket(msg, rinfo)).then((sock) => {
        if (this.state === 'closed') {
          try { sock.close() } catch {}
          return
        }
        this.socket = sock
      }, (err) => {
        this._bindPromise = null
        throw err
      })
    }
    return this._bindPromise
  }

  gatherCandidates () {
    if (!this._gatherPromise) this._gatherPromise = gatherAgentCandidates(this)
    return this._gatherPromise
  }

  _registerLocalCandidate (cand) {
    if (this.localCandidates.some((c) => c.address === cand.address && c.port === cand.port && c.type === cand.type)) {
      return false
    }
    this.localCandidates.push(cand)
    this.emit('candidate', cand)
    this._rebuildChecklist()
    return true
  }

  setRole (role) {
    if (role === this.role || (role !== 'controlling' && role !== 'controlled')) return
    this.role = role
    this._nominatingPair = null
    this._rebuildChecklist()
    this.emit('rolechange', role)
  }

  setRemoteCredentials ({ remoteUfrag, remotePwd = null, remoteIceLite = this.remoteIceLite }) {
    if (remoteUfrag) this.remoteUfrag = remoteUfrag
    if (remotePwd) this.remotePwd = remotePwd
    this.remoteIceLite = Boolean(remoteIceLite)
    if (this.remoteIceLite && this.role !== 'controlling') this.setRole('controlling')
    if (this.remoteUfrag && this.remotePwd && this.checklist.length > 0) this.startChecks()
  }

  addRemoteCandidate (cand) {
    if (!cand || (cand.protocol && cand.protocol.toLowerCase() !== 'udp')) return
    if (!this.remoteCandidates.some((c) => c.address === cand.address && c.port === cand.port)) {
      this.remoteCandidates.push({
        foundation: cand.foundation || '1',
        component: cand.component || 1,
        protocol: 'udp',
        priority: cand.priority || computeIcePriority(cand.type || 'host'),
        address: cand.address,
        port: cand.port,
        type: cand.type || 'host'
      })
    }
    this._rebuildChecklist()
    if (this.remoteUfrag && this.remotePwd && this.checklist.length > 0) this.startChecks()
  }

  _rebuildChecklist () {
    if (this.localCandidates.length === 0 || this.remoteCandidates.length === 0) return
    const existing = new Map(this.checklist.map((p) => [p.key, p]))
    this.checklist = formChecklist(this.localCandidates, this.remoteCandidates, this.role === 'controlling', this.maxPairs, existing)
  }

  startChecks () {
    if (this.state === 'closed' || this.state === 'completed' || !this.remoteUfrag || !this.remotePwd) return
    if (this.state === 'new') this._setState('checking')
    if (this._taTimer !== null) return
    this._paceTick()
    if (this.state !== 'closed' && this.state !== 'completed') {
      this._taTimer = this.timers.setInterval(() => this._paceTick(), this.taMs)
      this._taTimer?.unref?.()
    }
  }

  stopChecks () {
    if (this._taTimer !== null) {
      this.timers.clearInterval(this._taTimer)
      this._taTimer = null
    }
  }

  _paceTick () {
    if (this.state === 'closed' || this.state === 'completed') return this.stopChecks()
    let pair = null
    while (this.triggeredQueue.length > 0 && !pair) {
      const next = this.triggeredQueue.shift()
      if (next.state !== 'in-progress') pair = next
    }
    if (!pair) pair = this.checklist.find((p) => p.state === 'waiting')
    if (!pair) {
      const frozen = this.checklist.find((p) => p.state === 'frozen')
      if (frozen) {
        frozen.state = 'waiting'
        pair = frozen
      }
    }
    if (pair) {
      const nominate = this.role === 'controlling' && (this.aggressiveNomination || this.remoteIceLite)
      sendConnectivityCheck(this, pair, Boolean(nominate))
    } else if (this.checklist.length > 0 && this._pendingChecks.size === 0 && this.checklist.every((p) => p.state === 'failed')) {
      this.stopChecks()
      this._setState('failed')
    }
  }

  _transmitOnPair (pair, bytes) {
    if (this.state === 'closed') return
    if (pair.local.type === 'relay' && pair.local._turn) {
      const turn = pair.local._turn
      const key = `${pair.remote.address}:${pair.remote.port}`
      if (!turn.peerToChannel.has(key)) {
        if (!pair._bindingPromise) {
          pair._bindingPromise = turn.bindChannel(pair.remote).finally(() => { pair._bindingPromise = null })
        }
        pair._bindingPromise.then(() => turn.sendToPeer(pair.remote, bytes)).catch(() => {})
      } else {
        turn.sendToPeer(pair.remote, bytes)
      }
      return
    }
    this.sendUdp(bytes, pair.remote.address, pair.remote.port)
  }

  handlePacket (buf, rinfo, viaTurn = null) {
    if (this.state === 'closed' || !buf) return null
    const msg = decodeStun(buf)
    if (!msg) {
      if (typeof this.onData === 'function') this.onData(buf, rinfo)
      this.emit('data', buf, rinfo)
      return null
    }
    if (msg.hasFingerprint && !msg.fingerprintValid) return null

    const txHex = Buffer.from(msg.transactionId).toString('hex')
    if (msg.type === STUN_BINDING_RESPONSE && this._pendingGather.has(txHex)) {
      const g = this._pendingGather.get(txHex)
      this.timers.clearTimeout(g.timer)
      this._pendingGather.delete(txHex)
      g.resolve(msg.attributes.xorMappedAddress || null)
      return null
    }

    if (msg.type === STUN_BINDING_REQUEST) return handleBindingRequest(this, buf, msg, rinfo, viaTurn)
    if (msg.type === STUN_BINDING_ERROR_RESPONSE) return handleErrorResponse(this, buf, msg, txHex)
    if (msg.type === STUN_BINDING_RESPONSE) return handleBindingResponse(this, buf, msg, txHex)
    return null
  }

  _selectPair (pair, nominated) {
    const peer = {
      address: pair.remote.address,
      port: pair.remote.port,
      family: pair.remote.address.includes(':') ? 'IPv6' : 'IPv4',
      transportType: pair.local.type
    }
    const changed = !this.selectedPeer ||
      this.selectedPeer.address !== peer.address ||
      this.selectedPeer.port !== peer.port ||
      this.selectedPeer.transportType !== peer.transportType

    this.selectedPeer = peer
    if (nominated) {
      this.nominatedPair = pair
      this.stopChecks()
      this._setState('completed')
    } else if (this.state !== 'connected' && this.state !== 'completed') {
      this._setState('connected')
    }
    if (changed && typeof this.onPeerSelected === 'function') this.onPeerSelected(peer, pair)
  }

  _setState (next) {
    if (this.state !== next) {
      this.state = next
      this.emit('statechange', next)
    }
  }

  sendToPeer (bytes) {
    const pair = this.nominatedPair || this._bestSucceededPair
    if (pair) return this._transmitOnPair(pair, bytes)
    if (this.selectedPeer) this.sendUdp(bytes, this.selectedPeer.address, this.selectedPeer.port)
  }

  sendUdp (bytes, address, port) {
    if (!this.socket || this.state === 'closed') return
    try { this.socket.send(bytes, port, address) } catch {}
  }

  close () {
    if (this.state === 'closed') return
    this.state = 'closed'
    this.stopChecks()
    for (const g of this._pendingGather.values()) {
      this.timers.clearTimeout(g.timer)
      g.reject(new Error('IceAgent closed'))
    }
    this._pendingGather.clear()
    for (const c of this._pendingChecks.values()) this.timers.clearTimeout(c.timer)
    this._pendingChecks.clear()
    for (const t of this.turnClients) t.close()
    this.turnClients.length = 0
    if (this._ownsSocket && this.socket) {
      try { this.socket.close() } catch {}
      this.socket = null
    }
    this.emit('close')
  }
}
