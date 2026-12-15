import crypto from 'node:crypto'
import { EventEmitter } from 'node:events'
import {
  STUN_BINDING_ERROR_RESPONSE,
  STUN_BINDING_REQUEST,
  STUN_BINDING_RESPONSE,
  decodeStun,
  stunTxKey
} from '@dgram/stun'
import { candidateFamily, formChecklist, normalizeRemoteCandidate } from './candidate.js'
import {
  handleBindingRequest,
  handleBindingResponse,
  handleErrorResponse,
  sendConnectivityCheck,
  transmitOnPair
} from './checks.js'
import {
  DEFAULT_FULL_ICE_TIMERS,
  bindIceSocket,
  defaultCreateIceSocket,
  defaultDiscoverIceAddresses,
  gatherAgentCandidates,
  getSocketFamily
} from './gather.js'

const defaultTieBreaker = () => new DataView(crypto.getRandomValues(new Uint8Array(8)).buffer).getBigUint64(0, false)

export class IceAgent extends EventEmitter {
  #ownsSocket
  #bindPromise = null
  #gatherPromise = null
  #nominatingPair = null
  #bestSucceededPair = null
  #pendingGather = new Map()
  #pendingChecks = new Map()
  #relayTurns = new Map()
  #bindingPromises = new Map()
  #taTimer = null
  #ctx

  constructor (options = {}) {
    super()
    const {
      role = 'controlling', localUfrag, localPwd, remoteUfrag = null, remotePwd = null,
      iceServers = [], iceTransportPolicy = 'all', aggressiveNomination = false,
      remoteIceLite = false, taMs = 20, rtoMs = 200, maxRetransmits = 4, maxPairs = 100,
      tieBreaker = defaultTieBreaker(), socket = null,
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
    this.#ownsSocket = !socket
    this.state = 'new'
    this.localCandidates = []
    this.remoteCandidates = []
    this.checklist = []
    this.triggeredQueue = []
    this.turnClients = []
    this.nominatedPair = null
    this.selectedPeer = null
    this.lastConsentAt = 0

    this.#ctx = {
      agent: this,
      pendingGather: this.#pendingGather,
      pendingChecks: this.#pendingChecks,
      bindingPromises: this.#bindingPromises,
      registerTurnClient: (turn) => this.turnClients.push(turn),
      getRelayTurn: (cand) => this.#relayTurns.get(`${cand.address}:${cand.port}`) || null,
      getNominatingPair: () => this.#nominatingPair,
      setNominatingPair: (pair) => { this.#nominatingPair = pair },
      clearNominatingIf: (pair) => { if (this.#nominatingPair === pair) this.#nominatingPair = null },
      updateBestSucceeded: (pair) => {
        if (!this.#bestSucceededPair || pair.priority > this.#bestSucceededPair.priority) {
          this.#bestSucceededPair = pair
        }
      },
      selectPair: (pair, nominated) => this.#selectPair(pair, nominated),
      rebuildChecklist: () => this.#rebuildChecklist(),
      paceTick: () => this.#paceTick()
    }
  }

  get pendingCheckCount () {
    return this.#pendingChecks.size
  }

  async ensureSocketBound () {
    if (this.socket) return
    if (!this.#bindPromise) {
      this.#bindPromise = bindIceSocket(this.createSocket, (msg, rinfo) => this.handlePacket(msg, rinfo)).then((sock) => {
        if (this.state === 'closed') {
          try { sock.close() } catch {}
          return
        }
        this.socket = sock
        const fam = getSocketFamily(sock)
        if (fam && this.remoteCandidates.some((c) => candidateFamily(c.address) !== fam)) {
          this.remoteCandidates = this.remoteCandidates.filter((c) => candidateFamily(c.address) === fam)
          this.#rebuildChecklist()
        }
      }, (err) => {
        this.#bindPromise = null
        throw err
      })
    }
    return this.#bindPromise
  }

  gatherCandidates () {
    if (!this.#gatherPromise) this.#gatherPromise = gatherAgentCandidates(this.#ctx)
    return this.#gatherPromise
  }

  addLocalCandidate (cand, turnClient = null) {
    if (this.localCandidates.some((c) => c.address === cand.address && c.port === cand.port && c.type === cand.type)) {
      return false
    }
    if (turnClient) this.#relayTurns.set(`${cand.address}:${cand.port}`, turnClient)
    this.localCandidates.push(cand)
    this.emit('candidate', cand)
    this.#rebuildChecklist()
    return true
  }

  setRole (role) {
    if (role === this.role || (role !== 'controlling' && role !== 'controlled')) return
    this.role = role
    this.#nominatingPair = null
    this.#rebuildChecklist()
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
    const norm = normalizeRemoteCandidate(cand, getSocketFamily(this.socket))
    if (!norm) return
    if (!this.remoteCandidates.some((c) => c.address === norm.address && c.port === norm.port)) {
      this.remoteCandidates.push(norm)
    }
    this.#rebuildChecklist()
    if (this.remoteUfrag && this.remotePwd && this.checklist.length > 0) this.startChecks()
  }

  #rebuildChecklist () {
    if (this.localCandidates.length === 0 || this.remoteCandidates.length === 0) return
    const existing = new Map(this.checklist.map((p) => [p.key, p]))
    this.checklist = formChecklist(this.localCandidates, this.remoteCandidates, this.role === 'controlling', this.maxPairs, existing)
  }

  startChecks () {
    if (this.state === 'closed' || this.state === 'completed' || !this.remoteUfrag || !this.remotePwd) return
    if (this.state === 'new') this.#setState('checking')
    if (this.#taTimer !== null) return
    this.#paceTick()
    if (this.state !== 'closed' && this.state !== 'completed') {
      this.#taTimer = this.timers.setInterval(() => this.#paceTick(), this.taMs)
      this.#taTimer?.unref?.()
    }
  }

  stopChecks () {
    if (this.#taTimer !== null) {
      this.timers.clearInterval(this.#taTimer)
      this.#taTimer = null
    }
  }

  #paceTick () {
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
      sendConnectivityCheck(this.#ctx, pair, Boolean(nominate))
    } else if (this.checklist.length > 0 && this.#pendingChecks.size === 0 && this.checklist.every((p) => p.state === 'failed')) {
      this.stopChecks()
      this.#setState('failed')
    }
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

    const txKey = stunTxKey(msg.transactionId)
    if (msg.type === STUN_BINDING_RESPONSE && this.#pendingGather.has(txKey)) {
      const g = this.#pendingGather.get(txKey)
      this.timers.clearTimeout(g.timer)
      this.#pendingGather.delete(txKey)
      g.resolve(msg.attributes.xorMappedAddress || null)
      return null
    }

    if (msg.type === STUN_BINDING_REQUEST) return handleBindingRequest(this.#ctx, buf, msg, rinfo, viaTurn)
    if (msg.type === STUN_BINDING_ERROR_RESPONSE) return handleErrorResponse(this.#ctx, buf, msg, txKey)
    if (msg.type === STUN_BINDING_RESPONSE) return handleBindingResponse(this.#ctx, buf, msg, txKey)
    return null
  }

  #selectPair (pair, nominated) {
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
      this.#setState('completed')
    } else if (this.state !== 'connected' && this.state !== 'completed') {
      this.#setState('connected')
    }
    if (changed && typeof this.onPeerSelected === 'function') this.onPeerSelected(peer, pair)
  }

  #setState (next) {
    if (this.state !== next) {
      this.state = next
      this.emit('statechange', next)
    }
  }

  sendToPeer (bytes) {
    const pair = this.nominatedPair || this.#bestSucceededPair
    if (pair) return transmitOnPair(this.#ctx, pair, bytes)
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
    for (const g of this.#pendingGather.values()) {
      this.timers.clearTimeout(g.timer)
      g.reject(new Error('IceAgent closed'))
    }
    this.#pendingGather.clear()
    for (const c of this.#pendingChecks.values()) this.timers.clearTimeout(c.timer)
    this.#pendingChecks.clear()
    this.#bindingPromises.clear()
    this.#relayTurns.clear()
    for (const t of this.turnClients) t.close()
    this.turnClients.length = 0
    if (this.#ownsSocket && this.socket) {
      try { this.socket.close() } catch {}
      this.socket = null
    }
    this.emit('close')
  }

  [Symbol.dispose] () {
    this.close()
  }
}
