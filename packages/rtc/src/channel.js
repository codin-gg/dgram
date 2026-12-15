export class RTCDataChannel extends EventTarget {
  constructor (pc, label, options = {}) {
    super()
    const {
      ordered = true,
      maxPacketLifeTime = null,
      maxRetransmits = null,
      protocol = '',
      negotiated = false,
      id = null
    } = options

    if (maxPacketLifeTime !== null && maxRetransmits !== null) {
      throw new TypeError('RTCDataChannel cannot set both maxPacketLifeTime and maxRetransmits')
    }
    if (negotiated && (typeof id !== 'number' || !Number.isInteger(id) || id < 0 || id > 65534)) {
      throw new TypeError('Negotiated RTCDataChannel requires an integer id in [0..65534]')
    }

    this._pc = pc
    this.label = String(label ?? '')
    this.ordered = Boolean(ordered)
    this.maxPacketLifeTime = maxPacketLifeTime
    this.maxRetransmits = maxRetransmits
    this.protocol = String(protocol)
    this.negotiated = Boolean(negotiated)
    this.id = negotiated ? id : (typeof id === 'number' ? id : null)
    this.readyState = 'connecting'
    this.binaryType = 'arraybuffer'
    this.bufferedAmountLowThreshold = 0

    this._lastBufferedAmount = 0
    this._handlers = new Map()
  }

  get bufferedAmount () {
    return this._pc._getChannelBufferedAmount(this)
  }

  get onopen () { return this._getHandler('open') }
  set onopen (fn) { this._setHandler('open', fn) }

  get onmessage () { return this._getHandler('message') }
  set onmessage (fn) { this._setHandler('message', fn) }

  get onclose () { return this._getHandler('close') }
  set onclose (fn) { this._setHandler('close', fn) }

  get onerror () { return this._getHandler('error') }
  set onerror (fn) { this._setHandler('error', fn) }

  get onbufferedamountlow () { return this._getHandler('bufferedamountlow') }
  set onbufferedamountlow (fn) { this._setHandler('bufferedamountlow', fn) }

  send (data) {
    if (this.readyState !== 'open') {
      throw new Error('InvalidStateError: RTCDataChannel.readyState is not "open"')
    }
    this._pc._sendChannelData(this, data)
    this._lastBufferedAmount = this.bufferedAmount
  }

  close () {
    if (this.readyState === 'closing' || this.readyState === 'closed') return
    if (this.readyState === 'connecting' && !this._pc._sctpEstablished()) {
      this._markClosed()
      return
    }
    this.readyState = 'closing'
    this._pc._closeChannel(this)
  }

  _assignId (streamId) {
    this.id = streamId
  }

  _markOpen () {
    if (this.readyState !== 'connecting') return
    this.readyState = 'open'
    this.dispatchEvent(new Event('open'))
  }

  _markClosed () {
    if (this.readyState === 'closed') return
    this.readyState = 'closed'
    this.dispatchEvent(new Event('close'))
  }

  _deliverMessage (decodedPayload) {
    if (this.readyState !== 'open' && this.readyState !== 'closing') return
    let data = decodedPayload
    if (decodedPayload instanceof Uint8Array && this.binaryType === 'arraybuffer') {
      data = decodedPayload.buffer.slice(
        decodedPayload.byteOffset,
        decodedPayload.byteOffset + decodedPayload.byteLength
      )
    }
    this.dispatchEvent(new MessageEvent('message', { data }))
  }

  _notifyBufferedAmount (currentAmount) {
    const prev = this._lastBufferedAmount
    this._lastBufferedAmount = currentAmount
    if (prev > this.bufferedAmountLowThreshold && currentAmount <= this.bufferedAmountLowThreshold) {
      this.dispatchEvent(new Event('bufferedamountlow'))
    }
  }

  _emitError (err) {
    const ev = Object.assign(new Event('error'), { error: err })
    this.dispatchEvent(ev)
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
