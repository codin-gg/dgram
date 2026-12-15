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
  throw new Error(
    'No Chrome/Chromium binary found. Set CHROME_BIN or install Google Chrome.'
  )
}

function makeDeterministicPayload (byteLength) {
  const buf = new Uint8Array(byteLength)
  for (let i = 0; i < byteLength; i++) {
    buf[i] = (i * 73 + 19) & 0xff
  }
  return buf
}

function sha256Hex (bytes) {
  return crypto.createHash('sha256').update(bytes).digest('hex')
}

async function waitForIceGathering (pc, timeoutMs = 3000) {
  if (pc.iceGatheringState === 'complete') return
  if (pc.localDescription?.sdp?.includes('a=candidate:')) return

  await new Promise((resolve) => {
    const timer = setTimeout(() => {
      cleanup()
      resolve()
    }, timeoutMs)

    const onChange = () => {
      if (
        pc.iceGatheringState === 'complete' ||
        pc.localDescription?.sdp?.includes('a=candidate:')
      ) {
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
      pc.removeEventListener?.('icegatheringstatechange', onChange)
      pc.removeEventListener?.('icecandidate', onCandidate)
    }

    pc.addEventListener?.('icegatheringstatechange', onChange)
    pc.addEventListener?.('icecandidate', onCandidate)
  })
}

function normalizeBinary (data) {
  if (data instanceof Uint8Array) return data
  if (data instanceof ArrayBuffer) return new Uint8Array(data)
  if (ArrayBuffer.isView(data)) {
    return new Uint8Array(data.buffer, data.byteOffset, data.byteLength)
  }
  throw new TypeError(`Expected binary payload, received ${typeof data}`)
}

function buildBrowserHtml (mode, expectedHash) {
  return `<!doctype html>
<meta charset="utf-8">
<title>@dgram/rtc browser interop</title>
<script type="module">
const MODE = ${JSON.stringify(mode)}
const EXPECTED_HASH = ${JSON.stringify(expectedHash)}

async function sha256Hex (u8) {
  const digest = await crypto.subtle.digest('SHA-256', u8)
  return Array.from(new Uint8Array(digest))
    .map(b => b.toString(16).padStart(2, '0'))
    .join('')
}

function waitIceComplete (pc) {
  if (pc.iceGatheringState === 'complete') return Promise.resolve()
  return new Promise((resolve) => {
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
  })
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
  const received = []

  const wireChannel = (dc) => {
    dc.binaryType = 'arraybuffer'

    dc.addEventListener('open', () => {
      dc.send('hello from real chromium')
      dc.send('')
      dc.send(new Uint8Array(0))
      const big = new Uint8Array(65536)
      for (let i = 0; i < big.length; i++) big[i] = (i * 73 + 19) & 0xff
      dc.send(big)
    })

    dc.addEventListener('message', async (ev) => {
      if (typeof ev.data === 'string') {
        received.push({ kind: 'string', len: ev.data.length, val: ev.data })
      } else {
        const u8 = new Uint8Array(ev.data)
        const hash = u8.byteLength > 0 ? await sha256Hex(u8) : 'empty'
        received.push({ kind: 'binary', len: u8.byteLength, hash })
      }

      if (received.length === 4) {
        dc.close()
      }
    })

    dc.addEventListener('close', async () => {
      await report({ ok: true, label: dc.label, received })
      pc.close()
    })

    dc.addEventListener('error', async (err) => {
      await report({ ok: false, error: String(err?.error || err?.message || 'dc error') })
    })
  }

  if (MODE === 'browser-offers') {
    const dc = pc.createDataChannel('wire-b2n')
    wireChannel(dc)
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
    pc.addEventListener('datachannel', (ev) => wireChannel(ev.channel))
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

async function runBrowserHandshake (mode) {
  const chromeBin = resolveChromeBinary()
  const bigPayload = makeDeterministicPayload(65536)
  const expectedHash = sha256Hex(bigPayload)

  const pc = new RTCPeerConnection({ iceServers: [] })
  const nodeReceived = []
  let resolveNodeClosed
  let rejectNode
  const nodeClosedPromise = new Promise((resolve, reject) => {
    resolveNodeClosed = resolve
    rejectNode = reject
  })

  let resolveBrowserReport
  const browserReportPromise = new Promise((resolve) => {
    resolveBrowserReport = resolve
  })

  function attachNodeChannel (dc) {
    dc.binaryType = 'arraybuffer'

    dc.addEventListener('open', () => {
      dc.send('hello from pure node:dgram')
      dc.send('')
      dc.send(new Uint8Array(0))
      dc.send(bigPayload)
    })

    dc.addEventListener('message', (ev) => {
      if (typeof ev.data === 'string') {
        nodeReceived.push({ kind: 'string', len: ev.data.length, val: ev.data })
      } else {
        const u8 = normalizeBinary(ev.data)
        const hash = u8.byteLength > 0 ? sha256Hex(u8) : 'empty'
        nodeReceived.push({ kind: 'binary', len: u8.byteLength, hash })
      }
    })

    dc.addEventListener('close', () => {
      resolveNodeClosed(dc.label)
    })

    dc.addEventListener('error', (err) => {
      rejectNode(err?.error || new Error('Node RTCDataChannel error'))
    })
  }

  let nodeOffer = null
  if (mode === 'node-offers') {
    const dc = pc.createDataChannel('wire-n2b')
    attachNodeChannel(dc)
    const offer = await pc.createOffer()
    await pc.setLocalDescription(offer)
    await waitForIceGathering(pc)
    nodeOffer = { type: pc.localDescription.type, sdp: pc.localDescription.sdp }
  } else {
    pc.addEventListener('datachannel', (ev) => attachNodeChannel(ev.channel))
  }

  const readJson = (req) => new Promise((resolve, reject) => {
    let body = ''
    req.setEncoding('utf8')
    req.on('data', (chunk) => { body += chunk })
    req.on('end', () => {
      try { resolve(JSON.parse(body)) } catch (e) { reject(e) }
    })
    req.on('error', reject)
  })

  const server = http.createServer(async (req, res) => {
    try {
      if (req.method === 'GET' && req.url === '/') {
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
        res.end(buildBrowserHtml(mode, expectedHash))
        return
      }

      if (req.method === 'POST' && req.url === '/signal-offer') {
        const browserOffer = await readJson(req)
        await pc.setRemoteDescription(browserOffer)
        const answer = await pc.createAnswer()
        await pc.setLocalDescription(answer)
        await waitForIceGathering(pc)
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

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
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
    const timeout = new Promise((_resolve, reject) => {
      const t = setTimeout(() => {
        reject(new Error(`Timed out waiting for ${mode} real browser WebRTC handshake`))
      }, 12000)
      t.unref()
    })

    const [browserReport, closedLabel] = await Promise.race([
      Promise.all([browserReportPromise, nodeClosedPromise]),
      timeout
    ])

    assert.equal(browserReport.ok, true, `Browser reported failure: ${browserReport.error}`)
    assert.equal(closedLabel, mode === 'browser-offers' ? 'wire-b2n' : 'wire-n2b')

    assert.deepEqual(nodeReceived, [
      { kind: 'string', len: 24, val: 'hello from real chromium' },
      { kind: 'string', len: 0, val: '' },
      { kind: 'binary', len: 0, hash: 'empty' },
      { kind: 'binary', len: 65536, hash: expectedHash }
    ])

    assert.deepEqual(browserReport.received, [
      { kind: 'string', len: 26, val: 'hello from pure node:dgram' },
      { kind: 'string', len: 0, val: '' },
      { kind: 'binary', len: 0, hash: 'empty' },
      { kind: 'binary', len: 65536, hash: expectedHash }
    ])
  } finally {
    pc.close()
    chrome.kill('SIGKILL')
    await new Promise((resolve) => server.close(resolve))
    fs.rmSync(profileDir, { recursive: true, force: true })
  }
}

test('real headless Chrome <-> pure Node @dgram/rtc (Browser Offers / Node DTLS Server)', async () => {
  await runBrowserHandshake('browser-offers')
})

test('real headless Chrome <-> pure Node @dgram/rtc (Node Offers / Node DTLS Client)', async () => {
  await runBrowserHandshake('node-offers')
})
