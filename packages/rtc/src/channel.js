import { getEventHandler, setEventHandler } from './ports.js'

export class RTCDataChannel extends EventTarget {
  #ops
  #lastBufferedAmount = 0
  #handlers = new Map()

  constructor (ops, label, options = {}, registerController = null) {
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

    this.#ops = ops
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

    registerController?.({
      assignId: (streamId) => { this.id = streamId },
      markOpen: () => this.#markOpen(),
      markClosed: () => this.#markClosed(),
      deliverMessage: (payload) => this.#deliverMessage(payload),
      notifyBufferedAmount: (amount) => this.#notifyBufferedAmount(amount),
      emitError: (err) => this.#emitError(err)
    })
  }

  get bufferedAmount () {
    return this.#ops.getBufferedAmount(this)
  }

  get onopen () { return getEventHandler(this.#handlers, 'open') }
  set onopen (fn) { setEventHandler(this, this.#handlers, 'open', fn) }

  get onmessage () { return getEventHandler(this.#handlers, 'message') }
  set onmessage (fn) { setEventHandler(this, this.#handlers, 'message', fn) }

  get onclose () { return getEventHandler(this.#handlers, 'close') }
  set onclose (fn) { setEventHandler(this, this.#handlers, 'close', fn) }

  get onerror () { return getEventHandler(this.#handlers, 'error') }
  set onerror (fn) { setEventHandler(this, this.#handlers, 'error', fn) }

  get onbufferedamountlow () { return getEventHandler(this.#handlers, 'bufferedamountlow') }
  set onbufferedamountlow (fn) { setEventHandler(this, this.#handlers, 'bufferedamountlow', fn) }

  send (data) {
    if (this.readyState !== 'open') {
      throw new Error('InvalidStateError: RTCDataChannel.readyState is not "open"')
    }
    this.#ops.sendData(this, data)
    this.#lastBufferedAmount = this.bufferedAmount
  }

  close () {
    if (this.readyState === 'closing' || this.readyState === 'closed') return
    if (this.readyState === 'connecting' && !this.#ops.isSctpEstablished()) {
      this.#markClosed()
      return
    }
    this.readyState = 'closing'
    this.#ops.closeChannel(this)
  }

  [Symbol.dispose] () {
    this.close()
  }

  #markOpen () {
    if (this.readyState !== 'connecting') return
    this.readyState = 'open'
    this.dispatchEvent(new Event('open'))
  }

  #markClosed () {
    if (this.readyState === 'closed') return
    this.readyState = 'closed'
    this.dispatchEvent(new Event('close'))
  }

  #deliverMessage (decodedPayload) {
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

  #notifyBufferedAmount (currentAmount) {
    const prev = this.#lastBufferedAmount
    this.#lastBufferedAmount = currentAmount
    if (prev > this.bufferedAmountLowThreshold && currentAmount <= this.bufferedAmountLowThreshold) {
      this.dispatchEvent(new Event('bufferedamountlow'))
    }
  }

  #emitError (err) {
    this.dispatchEvent(Object.assign(new Event('error'), { error: err }))
  }
}
