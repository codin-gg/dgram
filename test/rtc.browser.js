import test from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import crypto from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { spawn, execFileSync } from 'node:child_process'
import { RTCPeerConnection } from '@dgram/rtc'

const CHROME_CANDIDATES = [
  process.env.CHROME_BIN,
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  '/Applications/Chromium.app/Contents/MacOS/Chromium',
  '/Applications/Brave Browser.app/Contents/MacOS/Brave Browser',
  'google-chrome',
  'google-chrome-stable',
  'chromium',
  'chromium-browser'
].filter(Boolean)

function resolveChromeBinary () {
  for (const bin of CHROME_CANDIDATES) {
    if (bin.startsWith('/')) {
      if (fs.existsSync(bin)) return bin
      continue
    }
    try {
      const resolved = execFileSync('which', [bin], { encoding: 'utf8' }).trim()
      if (resolved) return resolved
    } catch {}
  }
  throw new Error('No Chrome/Chromium binary found. Set CHROME_BIN or install Google Chrome.')
}

function makeDeterministicPayload (byteLength) {
  const buf = new Uint8Array(byteLength)
  for (let i = 0; i < byteLength; i++) {
    buf[i] = (i * 73 + 19) & 0xff
  }
  return buf
}

function makeFragmentedUtf8 () {
  return '₿€🚀äöü—codin.gg—'.repeat(180)
}

function sha256Hex (bytes) {
  return crypto.createHash('sha256').update(bytes).digest('hex')
}

async function waitForIceGathering (pc, timeoutMs = 3000) {
  if (pc.iceGatheringState === 'complete' || pc.localDescription?.sdp?.includes('a=candidate:')) return

  const { promise, resolve } = Promise.withResolvers()
  const timer = setTimeout(() => {
    cleanup()
    resolve()
  }, timeoutMs)

  const onChange = () => {
    if (pc.iceGatheringState === 'complete' || pc.localDescription?.sdp?.includes('a=candidate:')) {
      cleanup()
      resolve()
    }
  }

  const onCandidate = (ev) => {
    if (!ev || !ev.candidate) {
      cleanup()
      resolve()
    }
  }

  function cleanup () {
    clearTimeout(timer)
    pc.removeEventListener('icegatheringstatechange', onChange)
    pc.removeEventListener('icecandidate', onCandidate)
  }

  pc.addEventListener('icegatheringstatechange', onChange)
  pc.addEventListener('icecandidate', onCandidate)
  await promise
}

function normalizeBinary (data) {
  if (data instanceof Uint8Array) return data
  if (data instanceof ArrayBuffer) return new Uint8Array(data)
  if (ArrayBuffer.isView(data)) {
    return new Uint8Array(data.buffer, data.byteOffset, data.byteLength)
  }
  throw new TypeError(`Expected binary payload, received ${typeof data}`)
}

function buildBrowserHtml (mode) {
  return `<!doctype html>
<meta charset="utf-8">
<title>@dgram/rtc browser interop</title>
<script type="module">
const MODE = ${JSON.stringify(mode)}
const UTF8_STRESS = '₿€🚀äöü—codin.gg—'.repeat(180)

async function sha256Hex (u8) {
  const digest = await crypto.subtle.digest('SHA-256', u8)
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('')
}

function waitIceComplete (pc) {
  if (pc.iceGatheringState === 'complete') return Promise.resolve()
  const { promise, resolve } = Promise.withResolvers()
  const t = setTimeout(resolve, 2500)
  pc.addEventListener('icegatheringstatechange', () => {
    if (pc.iceGatheringState === 'complete') {
      clearTimeout(t)
      resolve()
    }
  })
  pc.addEventListener('icecandidate', (e) => {
    if (!e.candidate) {
      clearTimeout(t)
      resolve()
    }
  })
  return promise
}

async function report (payload) {
  await fetch('/report', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(payload)
  })
}

async function run () {
  const pc = new RTCPeerConnection({ iceServers: [] })
  const receivedPrimary = []
  let negotiatedMsg = null
  let sideChannelMsg = null
  let primaryClosed = false
  let primaryId = null

  const maybeFinish = async () => {
    if (
      receivedPrimary.length === 5 &&
      negotiatedMsg === 'neg-from-node' &&
      sideChannelMsg === 'unordered-from-node' &&
      primaryClosed
    ) {
      await report({
        ok: true,
        primaryId,
        negotiatedMsg,
        sideChannelMsg,
        received: receivedPrimary
      })
      pc.close()
    }
  }

  const negDc = pc.createDataChannel('ctrl', { negotiated: true, id: 42 })
  negDc.addEventListener('open', () => negDc.send('neg-from-chromium'))
  negDc.addEventListener('message', (ev) => {
    negotiatedMsg = ev.data
    maybeFinish()
  })

  const unorderedSide = pc.createDataChannel('telemetry', { ordered: false })
  unorderedSide.addEventListener('open', () => unorderedSide.send('unordered-from-chromium'))

  const wirePrimary = (dc) => {
    dc.binaryType = 'arraybuffer'

    dc.addEventListener('open', () => {
      primaryId = dc.id
      dc.send('hello from real chromium')
      dc.send('')
      dc.send(UTF8_STRESS)
      dc.send(new Uint8Array(0))
      const big = new Uint8Array(65536)
      for (let i = 0; i < big.length; i++) big[i] = (i * 73 + 19) & 0xff
      dc.send(big)
    })

    dc.addEventListener('message', async (ev) => {
      if (typeof ev.data === 'string') {
        receivedPrimary.push({ kind: 'string', len: ev.data.length, val: ev.data })
      } else {
        const u8 = new Uint8Array(ev.data)
        const hash = u8.byteLength > 0 ? await sha256Hex(u8) : 'empty'
        receivedPrimary.push({ kind: 'binary', len: u8.byteLength, hash })
      }
      if (receivedPrimary.length === 5) dc.close()
    })

    dc.addEventListener('close', () => {
      primaryClosed = true
      maybeFinish()
    })

    dc.addEventListener('error', async (err) => {
      await report({ ok: false, error: String(err?.error || err?.message || 'dc error') })
    })
  }

  pc.addEventListener('datachannel', (ev) => {
    if (ev.channel.label === 'telemetry-node') {
      ev.channel.addEventListener('message', (m) => {
        sideChannelMsg = m.data
        maybeFinish()
      })
      return
    }
    wirePrimary(ev.channel)
  })

  if (MODE === 'browser-offers') {
    const dc = pc.createDataChannel('wire-b2n')
    wirePrimary(dc)
    const offer = await pc.createOffer()
    await pc.setLocalDescription(offer)
    await waitIceComplete(pc)

    const res = await fetch('/signal-offer', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(pc.localDescription)
    })
    const answer = await res.json()
    await pc.setRemoteDescription(answer)
  } else {
    const res = await fetch('/signal-get-offer')
    const offer = await res.json()
    await pc.setRemoteDescription(offer)
    const answer = await pc.createAnswer()
    await pc.setLocalDescription(answer)
    await waitIceComplete(pc)

    await fetch('/signal-answer', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(pc.localDescription)
    })
  }
}

run().catch(async (err) => {
  await report({ ok: false, error: String(err?.stack || err) })
})
</script>`
}

function readJson (req) {
  const { promise, resolve, reject } = Promise.withResolvers()
  let body = ''
  req.setEncoding('utf8')
  req.on('data', (chunk) => { body += chunk })
  req.on('end', () => {
    try { resolve(JSON.parse(body)) } catch (err) { reject(err) }
  })
  req.on('error', reject)
  return promise
}

async function runBrowserHandshake (mode, { iceMode = 'lite' } = {}) {
  const chromeBin = resolveChromeBinary()
  const bigPayload = makeDeterministicPayload(65536)
  const utf8Stress = makeFragmentedUtf8()
  const expectedHash = sha256Hex(bigPayload)

  using pc = new RTCPeerConnection(iceMode === 'full' ? { iceMode: 'full' } : { iceServers: [] })
  const nodeReceived = []
  let nodeNegotiatedMsg = null
  let nodeUnorderedMsg = null
  let sawConnectedState = false
  let sawBufferedLow = false
  let nodePrimaryId = null
  let nodePrimaryClosed = false

  pc.addEventListener('connectionstatechange', () => {
    if (pc.connectionState === 'connected') sawConnectedState = true
  })

  const { promise: nodeDonePromise, resolve: resolveNodeDone, reject: rejectNode } = Promise.withResolvers()
  const { promise: browserReportPromise, resolve: resolveBrowserReport } = Promise.withResolvers()

  const checkNodeComplete = () => {
    if (
      nodeReceived.length === 5 &&
      nodeNegotiatedMsg === 'neg-from-chromium' &&
      nodeUnorderedMsg === 'unordered-from-chromium' &&
      nodePrimaryClosed
    ) {
      resolveNodeDone()
    }
  }

  const negDc = pc.createDataChannel('ctrl', { negotiated: true, id: 42 })
  negDc.addEventListener('open', () => negDc.send('neg-from-node'))
  negDc.addEventListener('message', (ev) => {
    nodeNegotiatedMsg = ev.data
    checkNodeComplete()
  })

  const nodeSide = pc.createDataChannel('telemetry-node', { ordered: false })
  nodeSide.addEventListener('open', () => nodeSide.send('unordered-from-node'))

  function attachNodePrimary (dc) {
    dc.binaryType = 'arraybuffer'
    dc.bufferedAmountLowThreshold = 16384
    dc.addEventListener('bufferedamountlow', () => { sawBufferedLow = true })

    dc.addEventListener('open', () => {
      nodePrimaryId = dc.id
      if (pc.connectionState === 'connected') sawConnectedState = true
      dc.send('hello from pure node:dgram')
      dc.send('')
      dc.send(utf8Stress)
      dc.send(new Uint8Array(0))
      dc.send(bigPayload)
      if (dc.bufferedAmount === 0) sawBufferedLow = true
    })

    dc.addEventListener('message', (ev) => {
      if (typeof ev.data === 'string') {
        nodeReceived.push({ kind: 'string', len: ev.data.length, val: ev.data })
      } else {
        const u8 = normalizeBinary(ev.data)
        const hash = u8.byteLength > 0 ? sha256Hex(u8) : 'empty'
        nodeReceived.push({ kind: 'binary', len: u8.byteLength, hash })
      }
      checkNodeComplete()
    })

    dc.addEventListener('close', () => {
      nodePrimaryClosed = true
      checkNodeComplete()
    })

    dc.addEventListener('error', (err) => {
      rejectNode(err?.error || new Error('Node RTCDataChannel error'))
    })
  }

  pc.addEventListener('datachannel', (ev) => {
    if (ev.channel.label === 'telemetry') {
      assert.equal(ev.channel.ordered, false)
      ev.channel.addEventListener('message', (m) => {
        nodeUnorderedMsg = m.data
        checkNodeComplete()
      })
      return
    }
    attachNodePrimary(ev.channel)
  })

  let nodeOffer = null
  if (mode === 'node-offers') {
    const dc = pc.createDataChannel('wire-n2b')
    attachNodePrimary(dc)
    const offer = await pc.createOffer()
    await pc.setLocalDescription(offer)
    await waitForIceGathering(pc)
    assert.equal(pc.localDescription.sdp.includes('a=ice-lite'), iceMode !== 'full')
    nodeOffer = { type: pc.localDescription.type, sdp: pc.localDescription.sdp }
  }

  const server = http.createServer(async (req, res) => {
    try {
      if (req.method === 'GET' && req.url === '/') {
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
        res.end(buildBrowserHtml(mode))
        return
      }

      if (req.method === 'POST' && req.url === '/signal-offer') {
        const browserOffer = await readJson(req)
        await pc.setRemoteDescription(browserOffer)
        const answer = await pc.createAnswer()
        await pc.setLocalDescription(answer)
        await waitForIceGathering(pc)
        assert.equal(pc.localDescription.sdp.includes('a=ice-lite'), iceMode !== 'full')
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify({
          type: pc.localDescription.type,
          sdp: pc.localDescription.sdp
        }))
        return
      }

      if (req.method === 'GET' && req.url === '/signal-get-offer') {
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify(nodeOffer))
        return
      }

      if (req.method === 'POST' && req.url === '/signal-answer') {
        const browserAnswer = await readJson(req)
        await pc.setRemoteDescription(browserAnswer)
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ ok: true }))
        return
      }

      if (req.method === 'POST' && req.url === '/report') {
        const report = await readJson(req)
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ ok: true }))
        resolveBrowserReport(report)
        return
      }

      res.writeHead(404)
      res.end()
    } catch (err) {
      res.writeHead(500, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ error: String(err?.stack || err) }))
      rejectNode(err)
    }
  })

  const { promise: listenPromise, resolve: resolveListen } = Promise.withResolvers()
  server.listen(0, '127.0.0.1', resolveListen)
  await listenPromise

  const { port } = server.address()
  const profileDir = fs.mkdtempSync(path.join(os.tmpdir(), 'dgram-rtc-chrome-'))

  const chrome = spawn(chromeBin, [
    '--headless=new',
    '--no-sandbox',
    '--disable-gpu',
    '--disable-dev-shm-usage',
    '--no-first-run',
    '--no-default-browser-check',
    '--allow-loopback-in-peer-connection',
    `--user-data-dir=${profileDir}`,
    `http://127.0.0.1:${port}/`
  ], { stdio: 'ignore' })

  try {
    const { promise: timeout, reject: rejectTimeout } = Promise.withResolvers()
    const t = setTimeout(() => {
      rejectTimeout(new Error(`Timed out waiting for ${mode} (${iceMode}) real browser WebRTC handshake`))
    }, 12000)
    t.unref()

    const [browserReport] = await Promise.race([
      Promise.all([browserReportPromise, nodeDonePromise]),
      timeout
    ])
    clearTimeout(t)

    assert.equal(browserReport.ok, true, `Browser reported failure: ${browserReport.error}`)
    assert.equal(sawConnectedState, true, 'Expected pc.connectionState to reach connected')
    assert.equal(sawBufferedLow, true, 'Expected bufferedAmount drain / bufferedamountlow')
    assert.equal(typeof nodePrimaryId, 'number')
    assert.equal(nodePrimaryId, browserReport.primaryId)
    assert.notEqual(
      nodeSide.id % 2,
      mode === 'browser-offers' ? browserReport.primaryId % 2 : 1 - (nodePrimaryId % 2),
      'DTLS Client (even) and DTLS Server (odd) must allocate opposite SCTP stream parities'
    )

    assert.deepEqual(nodeReceived, [
      { kind: 'string', len: 24, val: 'hello from real chromium' },
      { kind: 'string', len: 0, val: '' },
      { kind: 'string', len: utf8Stress.length, val: utf8Stress },
      { kind: 'binary', len: 0, hash: 'empty' },
      { kind: 'binary', len: 65536, hash: expectedHash }
    ])

    assert.deepEqual(browserReport.received, [
      { kind: 'string', len: 26, val: 'hello from pure node:dgram' },
      { kind: 'string', len: 0, val: '' },
      { kind: 'string', len: utf8Stress.length, val: utf8Stress },
      { kind: 'binary', len: 0, hash: 'empty' },
      { kind: 'binary', len: 65536, hash: expectedHash }
    ])
  } finally {
    chrome.kill('SIGKILL')
    const { promise: closedServer, resolve: resolveClosed } = Promise.withResolvers()
    server.close(resolveClosed)
    await closedServer
    fs.rmSync(profileDir, { recursive: true, force: true })
  }
}

test('real headless Chrome <-> pure Node @dgram/rtc (Browser Offers / Node DTLS Server, ice-lite)', async () => {
  await runBrowserHandshake('browser-offers', { iceMode: 'lite' })
})

test('real headless Chrome <-> pure Node @dgram/rtc (Node Offers / Node DTLS Client, ice-lite)', async () => {
  await runBrowserHandshake('node-offers', { iceMode: 'lite' })
})

test('real headless Chrome <-> pure Node @dgram/rtc (Full ICE via @dgram/ice, Browser Offers & Node Offers)', async () => {
  await runBrowserHandshake('browser-offers', { iceMode: 'full' })
  await runBrowserHandshake('node-offers', { iceMode: 'full' })
})
