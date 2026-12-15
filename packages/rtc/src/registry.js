import {
  DCEP_DATA_CHANNEL_ACK,
  DCEP_DATA_CHANNEL_OPEN,
  PPID_DCEP,
  decodeDcepMessage,
  decodeUserPayload,
  encodeDataChannelAck,
  encodeDataChannelOpen,
  encodeUserPayload
} from '@dgram/sctp'
import { RTCDataChannel } from './channel.js'

export class DataChannelRegistry {
  #pc
  #getSctp
  #byStream = new Map()
  #pendingLocal = []
  #controllers = new WeakMap()
  #ops

  constructor (pc, getSctp) {
    this.#pc = pc
    this.#getSctp = getSctp
    this.#ops = {
      isSctpEstablished: () => Boolean(this.sctp && this.sctp.state === 'established'),
      getBufferedAmount: (dc) => this.getBufferedAmount(dc),
      sendData: (dc, data) => this.sendData(dc, data),
      closeChannel: (dc) => this.closeChannel(dc)
    }
  }

  get sctp () {
    return this.#getSctp()
  }

  #buildChannel (label, options) {
    let ctrl
    const dc = new RTCDataChannel(this.#ops, label, options, (c) => { ctrl = c })
    this.#controllers.set(dc, ctrl)
    return { dc, ctrl }
  }

  create (label, options = {}) {
    const { dc, ctrl } = this.#buildChannel(label, options)
    const sctp = this.sctp

    if (dc.negotiated) {
      this.#byStream.set(dc.id, dc)
      if (sctp) {
        sctp.reserveStreamId(dc.id)
        if (sctp.state === 'established') queueMicrotask(() => ctrl.markOpen())
      }
      return dc
    }

    if (sctp) {
      const sid = sctp.allocateStreamId()
      ctrl.assignId(sid)
      this.#byStream.set(sid, dc)
      if (sctp.state === 'established') {
        this.sendDcepOpen(dc)
      } else {
        this.#pendingLocal.push(dc)
      }
    } else {
      this.#pendingLocal.push(dc)
    }
    return dc
  }

  reservedStreamIds () {
    return this.#byStream.keys()
  }

  initSctpStreams (sctp) {
    for (const dc of this.#pendingLocal) {
      if (dc.id === null) this.#controllers.get(dc).assignId(sctp.allocateStreamId())
      else sctp.reserveStreamId(dc.id)
      this.#byStream.set(dc.id, dc)
    }
  }

  onSctpConnect () {
    for (const dc of this.#byStream.values()) {
      if (dc.negotiated) this.#controllers.get(dc).markOpen()
    }
    for (const dc of this.#pendingLocal.splice(0)) {
      this.sendDcepOpen(dc)
    }
  }

  sendDcepOpen (dc) {
    const sctp = this.sctp
    if (!sctp || sctp.state !== 'established') return
    const openBytes = encodeDataChannelOpen({
      label: dc.label,
      protocol: dc.protocol,
      ordered: dc.ordered,
      maxPacketLifeTime: dc.maxPacketLifeTime,
      maxRetransmits: dc.maxRetransmits
    })
    sctp.sendMessage(dc.id, PPID_DCEP, openBytes, { ordered: true, userByteLength: 0 })
  }

  onSctpMessage ({ streamId, ppid, payload }) {
    const sctp = this.sctp
    if (ppid === PPID_DCEP) {
      const dcep = decodeDcepMessage(payload)
      if (!dcep) return
      if (dcep.messageType === DCEP_DATA_CHANNEL_ACK) {
        const dc = this.#byStream.get(streamId)
        if (dc) this.#controllers.get(dc).markOpen()
      } else if (dcep.messageType === DCEP_DATA_CHANNEL_OPEN && sctp) {
        const { dc, ctrl } = this.#buildChannel(dcep.label, {
          ordered: dcep.ordered,
          maxPacketLifeTime: dcep.maxPacketLifeTime,
          maxRetransmits: dcep.maxRetransmits,
          protocol: dcep.protocol,
          negotiated: false,
          id: streamId
        })
        sctp.reserveStreamId(streamId)
        this.#byStream.set(streamId, dc)
        sctp.sendMessage(streamId, PPID_DCEP, encodeDataChannelAck(), { ordered: true, userByteLength: 0 })
        this.#pc.dispatchEvent(Object.assign(new Event('datachannel'), { channel: dc }))
        ctrl.markOpen()
      }
      return
    }

    const dc = this.#byStream.get(streamId)
    if (!dc) return
    const decoded = decodeUserPayload(ppid, payload)
    if (decoded === null) return
    const ctrl = this.#controllers.get(dc)
    if (dc.readyState === 'connecting') ctrl.markOpen()
    ctrl.deliverMessage(decoded)
  }

  onBufferedAmountChange ({ streamId, bufferedAmount }) {
    const dc = this.#byStream.get(streamId)
    if (dc) this.#controllers.get(dc).notifyBufferedAmount(bufferedAmount)
  }

  onStreamReset (streamId) {
    const dc = this.#byStream.get(streamId)
    if (dc) {
      this.#byStream.delete(streamId)
      this.#controllers.get(dc).markClosed()
    }
  }

  emitErrorAll (err) {
    for (const dc of this.#byStream.values()) this.#controllers.get(dc).emitError(err)
  }

  closeAll () {
    for (const dc of this.#byStream.values()) this.#controllers.get(dc).markClosed()
    for (const dc of this.#pendingLocal) this.#controllers.get(dc).markClosed()
    this.#byStream.clear()
    this.#pendingLocal.length = 0
  }

  getBufferedAmount (dc) {
    return (!this.sctp || dc.id === null) ? 0 : this.sctp.getBufferedAmount(dc.id)
  }

  sendData (dc, data) {
    const sctp = this.sctp
    if (!sctp || sctp.state !== 'established' || dc.id === null) {
      throw new Error('InvalidStateError: SCTP transport is not connected')
    }
    const encoded = encodeUserPayload(data)
    sctp.sendMessage(dc.id, encoded.ppid, encoded.payload, {
      ordered: dc.ordered,
      userByteLength: encoded.byteLength
    })
  }

  closeChannel (dc) {
    const sctp = this.sctp
    if (!sctp || dc.id === null || sctp.state !== 'established') this.#controllers.get(dc).markClosed()
    else sctp.resetStream(dc.id)
  }
}
