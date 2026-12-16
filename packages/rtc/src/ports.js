import {
  DEFAULT_FULL_ICE_TIMERS,
  defaultCreateIceSocket,
  defaultDiscoverIceAddresses
} from '@dgram/ice'

export const DEFAULT_RTC_TIMERS = DEFAULT_FULL_ICE_TIMERS
export const defaultCreateSocket = defaultCreateIceSocket
export const defaultDiscoverAddresses = defaultDiscoverIceAddresses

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
