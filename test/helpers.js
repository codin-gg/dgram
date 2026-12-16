// Deterministic Mulberry32 PRNG, packet mutators, hex codecs, and fake clock for reproducible testing

export function toHex (bytes) {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes)
  let out = ''
  for (let i = 0; i < u8.byteLength; i++) {
    out += u8[i].toString(16).padStart(2, '0')
  }
  return out
}

export function fromHex (hex) {
  if (typeof hex !== 'string' || hex.length % 2 !== 0) {
    throw new TypeError('Invalid hex string')
  }
  const out = new Uint8Array(hex.length / 2)
  for (let i = 0; i < out.byteLength; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16)
  }
  return out
}

export function createPrng (seed) {
  let state = (seed >>> 0) || 0x9e3779b9

  function nextU32 () {
    state = (state + 0x6d2b79f5) >>> 0
    let z = state
    z = Math.imul(z ^ (z >>> 15), z | 1)
    z ^= z + Math.imul(z ^ (z >>> 7), z | 61)
    return (z ^ (z >>> 14)) >>> 0
  }

  function nextFloat () {
    return nextU32() / 0x100000000
  }

  function int (min, max) {
    if (max <= min) return min
    return min + (nextU32() % (max - min + 1))
  }

  function bool (probability = 0.5) {
    return nextFloat() < probability
  }

  function pick (items) {
    return items[nextU32() % items.length]
  }

  function shuffle (items) {
    for (let i = items.length - 1; i > 0; i--) {
      const j = nextU32() % (i + 1)
      const tmp = items[i]
      items[i] = items[j]
      items[j] = tmp
    }
    return items
  }

  function bytes (length) {
    const out = new Uint8Array(length)
    let i = 0
    while (i + 4 <= length) {
      const w = nextU32()
      out[i] = w & 0xff
      out[i + 1] = (w >>> 8) & 0xff
      out[i + 2] = (w >>> 16) & 0xff
      out[i + 3] = (w >>> 24) & 0xff
      i += 4
    }
    if (i < length) {
      let w = nextU32()
      for (; i < length; i++) {
        out[i] = w & 0xff
        w >>>= 8
      }
    }
    return out
  }

  return { seed: seed >>> 0, nextU32, nextFloat, int, bool, pick, shuffle, bytes }
}

export function makeSeeds (count, baseSeed = 0x5eed0001) {
  const out = new Array(count)
  for (let i = 0; i < count; i++) {
    out[i] = ((baseSeed + Math.imul(i, 0x9e3779b1)) >>> 0)
  }
  return out
}

const INTERESTING_BYTES = [0x00, 0x01, 0x02, 0x03, 0x04, 0x0c, 0x0d, 0x14, 0x15, 0x16, 0x17, 0x7f, 0x80, 0xfe, 0xff]
const INTERESTING_U16 = [0x0000, 0x0001, 0x0003, 0x0004, 0x000c, 0x0014, 0x03ff, 0x4000, 0x4001, 0x7fff, 0x8000, 0xfffc, 0xffff]

export function mutateBuffer (rng, source, mode = null) {
  const strategy = mode || rng.pick([
    'bitflip',
    'interesting-bytes',
    'truncate',
    'oversize-length',
    'overlap-splice',
    'random'
  ])

  if (strategy === 'random' || !source || source.byteLength === 0) {
    return rng.bytes(rng.int(0, 1500))
  }

  if (strategy === 'truncate') {
    const cut = rng.int(0, source.byteLength)
    return source.slice(0, cut)
  }

  if (strategy === 'overlap-splice') {
    const startA = rng.int(0, source.byteLength - 1)
    const endA = rng.int(startA, source.byteLength)
    const slice = source.subarray(startA, endA)
    const extra = rng.bytes(rng.int(0, 48))
    const insertAt = rng.int(0, source.byteLength)
    const out = new Uint8Array(source.byteLength + slice.byteLength + extra.byteLength)
    out.set(source.subarray(0, insertAt), 0)
    out.set(slice, insertAt)
    out.set(extra, insertAt + slice.byteLength)
    out.set(source.subarray(insertAt), insertAt + slice.byteLength + extra.byteLength)
    return out
  }

  const out = new Uint8Array(source)

  if (strategy === 'bitflip') {
    const flips = rng.int(1, 8)
    for (let i = 0; i < flips; i++) {
      const idx = rng.int(0, out.byteLength - 1)
      out[idx] ^= (1 << rng.int(0, 7))
    }
    return out
  }

  if (strategy === 'interesting-bytes') {
    const writes = rng.int(1, 6)
    for (let i = 0; i < writes; i++) {
      out[rng.int(0, out.byteLength - 1)] = rng.pick(INTERESTING_BYTES)
    }
    return out
  }

  // oversize-length: corrupt 16-bit / 24-bit big-endian length/offset fields
  if (out.byteLength >= 2) {
    const writes = rng.int(1, 4)
    for (let i = 0; i < writes; i++) {
      const off = rng.int(0, out.byteLength - 2)
      const val = rng.pick(INTERESTING_U16)
      out[off] = (val >>> 8) & 0xff
      out[off + 1] = val & 0xff
      if (off + 2 < out.byteLength && rng.bool(0.5)) {
        out[off + 2] = rng.pick(INTERESTING_BYTES)
      }
    }
  }
  return out
}

const MUTATION_TOKENS = [
  '',
  '\0',
  '\r\n',
  'v=0',
  'm=application 9 DTLS/SCTP 99999999',
  'a=fingerprint:sha-256 ',
  'a=sctp-port:-1',
  'a=sctp-port:NaN',
  'a=sctpmap:0 webrtc-datachannel 1024',
  'a=max-message-size:9999999999999',
  'a=candidate:1 1 udp 2130706431 127.0.0.1 0 typ host',
  'a=candidate:1 1 udp 2130706431 ::1 70000 typ srflx',
  'a=candidate:bad tokens typ'
]

const utf8Decoder = new TextDecoder('utf-8', { fatal: false })
const latin1Decoder = new TextDecoder('latin1')

export function mutateText (rng, base) {
  const mode = rng.int(0, 4)
  if (mode === 0) {
    return base.slice(0, rng.int(0, base.length))
  }
  if (mode === 1) {
    const lines = base.split(/\r?\n/)
    rng.shuffle(lines)
    lines.push(rng.pick(MUTATION_TOKENS))
    return lines.join(rng.bool() ? '\r\n' : '\n')
  }
  if (mode === 2) {
    const pos = rng.int(0, base.length)
    return base.slice(0, pos) + rng.pick(MUTATION_TOKENS) + base.slice(pos)
  }
  if (mode === 3) {
    return utf8Decoder.decode(rng.bytes(rng.int(0, 256)))
  }
  return 'v=0\r\n' + latin1Decoder.decode(rng.bytes(rng.int(0, 320)))
}

export function createFakeClock (initialNow = 1000) {
  let now = initialNow
  let nextId = 1
  const timers = new Map()

  return {
    now: () => now,
    setTimeout (fn, delayMs) {
      const id = nextId++
      timers.set(id, { due: now + Math.max(0, delayMs), fn })
      return { id, unref () {} }
    },
    clearTimeout (handle) {
      if (handle && typeof handle.id === 'number') {
        timers.delete(handle.id)
      }
    },
    setInterval (fn, intervalMs) {
      const id = nextId++
      const step = Math.max(1, intervalMs)
      timers.set(id, { due: now + step, interval: step, fn })
      return { id, unref () {} }
    },
    clearInterval (handle) {
      if (handle && typeof handle.id === 'number') {
        timers.delete(handle.id)
      }
    },
    pendingCount () {
      return timers.size
    },
    nextDueDelay () {
      let earliest = Infinity
      for (const task of timers.values()) {
        if (task.due < earliest) earliest = task.due
      }
      return earliest === Infinity ? null : Math.max(1, earliest - now)
    },
    advance (ms) {
      const target = now + ms
      let guard = 0
      while (guard++ < 10000) {
        let nextIdToRun = null
        let earliest = Infinity
        for (const [id, task] of timers) {
          if (task.due <= target && task.due < earliest) {
            earliest = task.due
            nextIdToRun = id
          }
        }
        if (nextIdToRun === null) break
        const task = timers.get(nextIdToRun)
        now = task.due
        if (task.interval) {
          task.due = now + task.interval
        } else {
          timers.delete(nextIdToRun)
        }
        task.fn()
      }
      now = target
    },
    clearAll () {
      timers.clear()
    }
  }
}
