import dgram from 'node:dgram'
import os from 'node:os'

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

export function isIpv4Literal (addr) {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(addr)
}

export function getEventHandler (map, type) {
  return map.get(type) || null
}

export function setEventHandler (target, map, type, fn) {
  const prev = map.get(type)
  if (prev) target.removeEventListener(type, prev)
  if (typeof fn === 'function') {
    map.set(type, fn)
    target.addEventListener(type, fn)
  } else {
    map.delete(type)
  }
}
