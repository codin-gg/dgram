import http from 'node:http'
import readline from 'node:readline'
import { RTCPeerConnection } from '@dgram/rtc'

const HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>@dgram/rtc — Browser ↔ Terminal</title>
<style>
  :root { --paper: #fafafa; --ink: #0a0a0a; --muted: #737373; --wash: #efefef; }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    background: var(--paper);
    color: var(--ink);
    font: 13px/1.5 ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    min-height: 100vh;
    display: grid;
    place-items: center;
    padding: 24px;
  }
  .frame {
    width: 100%;
    max-width: 720px;
    border: 2px solid var(--ink);
    background: #fff;
  }
  header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    padding: 12px 16px;
    border-bottom: 2px solid var(--ink);
    background: var(--paper);
  }
  .badge {
    background: var(--ink);
    color: var(--paper);
    font-weight: 700;
    padding: 2px 7px;
    margin-right: 10px;
    letter-spacing: 0.05em;
  }
  .title { font-weight: 700; letter-spacing: 0.03em; text-transform: uppercase; }
  .meta {
    display: flex;
    justify-content: space-between;
    padding: 6px 16px;
    border-bottom: 1px solid var(--ink);
    background: var(--wash);
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    font-variant-numeric: tabular-nums;
  }
  .dot { display: inline-block; width: 7px; height: 7px; background: var(--muted); margin-right: 6px; }
  .dot.live { background: var(--ink); }
  #log {
    height: 340px;
    overflow-y: auto;
    padding: 14px 16px;
    font-variant-numeric: tabular-nums;
  }
  .row {
    display: grid;
    grid-template-columns: 74px 86px 1fr;
    gap: 10px;
    padding: 4px 0;
    border-bottom: 1px dotted #d4d4d4;
    word-break: break-word;
  }
  .ts { color: var(--muted); }
  .who { font-weight: 700; text-transform: uppercase; }
  .who.sys { color: var(--muted); font-weight: 400; }
  form {
    display: flex;
    border-top: 2px solid var(--ink);
  }
  input {
    flex: 1;
    border: 0;
    padding: 12px 16px;
    font: inherit;
    color: var(--ink);
    background: #fff;
    outline: none;
  }
  input::placeholder { color: var(--muted); }
  input:disabled { background: var(--wash); cursor: not-allowed; }
  button {
    border: 0;
    border-left: 2px solid var(--ink);
    padding: 0 22px;
    background: var(--ink);
    color: var(--paper);
    font: inherit;
    font-weight: 700;
    letter-spacing: 0.06em;
    text-transform: uppercase;
    cursor: pointer;
  }
  button:hover:not(:disabled) { background: #262626; }
  button:disabled { opacity: 0.35; cursor: not-allowed; }
</style>
</head>
<body>
  <div class="frame">
    <header>
      <div><span class="badge">@DGRAM/RTC</span><span class="title">Browser ↔ Node.js Terminal</span></div>
      <div style="font-size:11px;color:var(--muted)">0 DEPS · NODE:DGRAM</div>
    </header>
    <div class="meta">
      <span><i class="dot" id="dot"></i><span id="state">HANDSHAKING (UDP / DTLS 1.2 / SCTP)</span></span>
      <span id="stream">STREAM: —</span>
    </div>
    <div id="log"></div>
    <form id="form">
      <input id="msg" placeholder="Type message to Node.js terminal and press Enter..." autocomplete="off" disabled>
      <button id="btn" type="submit" disabled>Send</button>
    </form>
  </div>

<script type="module">
const logEl = document.querySelector('#log')
const stateEl = document.querySelector('#state')
const streamEl = document.querySelector('#stream')
const dotEl = document.querySelector('#dot')
const inputEl = document.querySelector('#msg')
const btnEl = document.querySelector('#btn')

const stamp = () => new Date().toISOString().slice(11, 19)

function append (who, text, isSys = false) {
  const row = document.createElement('div')
  row.className = 'row'
  const ts = document.createElement('span')
  ts.className = 'ts'
  ts.textContent = stamp()
  const actor = document.createElement('span')
  actor.className = isSys ? 'who sys' : 'who'
  actor.textContent = who
  const body = document.createElement('span')
  body.textContent = text
  row.append(ts, actor, body)
  logEl.appendChild(row)
  logEl.scrollTop = logEl.scrollHeight
}

append('system', 'negotiating STUN + DTLS 1.2 + SCTP over localhost UDP...', true)

const pc = new RTCPeerConnection({ iceServers: [] })
const dc = pc.createDataChannel('terminal')

dc.onopen = () => {
  dotEl.classList.add('live')
  stateEl.textContent = 'CONNECTED · AES-128-GCM / SCTP'
  streamEl.textContent = 'STREAM #' + dc.id
  inputEl.disabled = false
  btnEl.disabled = false
  inputEl.focus()
  append('system', 'direct UDP DataChannel open — zero WebSockets', true)
  dc.send('hello from browser!')
  append('browser', 'hello from browser!')
}

dc.onmessage = (ev) => append('terminal', ev.data)

dc.onclose = () => {
  dotEl.classList.remove('live')
  stateEl.textContent = 'CLOSED'
  inputEl.disabled = true
  btnEl.disabled = true
  append('system', 'datachannel closed', true)
}

document.querySelector('#form').addEventListener('submit', (ev) => {
  ev.preventDefault()
  if (inputEl.value && dc.readyState === 'open') {
    dc.send(inputEl.value)
    append('browser', inputEl.value)
    inputEl.value = ''
  }
})

const offer = await pc.createOffer()
await pc.setLocalDescription(offer)
if (pc.iceGatheringState !== 'complete') {
  const { promise, resolve } = Promise.withResolvers()
  pc.addEventListener('icecandidate', (e) => { if (!e.candidate) resolve() })
  setTimeout(resolve, 1500)
  await promise
}

const res = await fetch('/offer', {
  method: 'POST',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify(pc.localDescription)
})
await pc.setRemoteDescription(await res.json())
</script>
</body>
</html>`

let activePc = null
let activeChannel = null

const rl = readline.createInterface({
  input: process.stdin,
  output: process.stdout,
  prompt: '\x1b[1mterminal >\x1b[0m '
})

function printClean (line) {
  readline.clearLine(process.stdout, 0)
  readline.cursorTo(process.stdout, 0)
  console.log(line)
  if (activeChannel?.readyState === 'open') rl.prompt(true)
}

async function readJson (req) {
  let body = ''
  req.setEncoding('utf8')
  for await (const chunk of req) body += chunk
  return JSON.parse(body)
}

const server = http.createServer(async (req, res) => {
  if (req.method === 'GET' && req.url === '/') {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
    res.end(HTML)
    return
  }
  if (req.method === 'POST' && req.url === '/offer') {
    activePc?.close()
    const pc = new RTCPeerConnection({ iceMode: 'full' })
    activePc = pc
    pc.ondatachannel = ({ channel }) => {
      activeChannel = channel
      channel.onopen = () => {
        printClean(`\x1b[1m[open]\x1b[0m RTCDataChannel "${channel.label}" (stream #${channel.id}) connected over UDP.`)
      }
      channel.onmessage = (ev) => printClean(`\x1b[2mbrowser  >\x1b[0m ${ev.data}`)
      channel.onclose = () => printClean('\x1b[2m[closed] Browser DataChannel closed.\x1b[0m')
    }
    const offer = await readJson(req)
    await pc.setRemoteDescription(offer)
    const answer = await pc.createAnswer()
    await pc.setLocalDescription(answer)
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify(pc.localDescription))
    return
  }
  res.writeHead(404).end()
})

rl.on('line', (line) => {
  const text = line.trim()
  if (!text) {
    if (activeChannel?.readyState === 'open') rl.prompt()
    return
  }
  if (activeChannel?.readyState === 'open') {
    activeChannel.send(text)
    rl.prompt()
  } else {
    console.log('(waiting for browser tab to connect...)')
  }
})

const port = Number(process.env.PORT || 0)
server.listen(port, '127.0.0.1', () => {
  const bound = server.address()
  console.log(`\n\x1b[7m\x1b[1m @DGRAM/RTC \x1b[0m \x1b[1mhttp://127.0.0.1:${bound.port}\x1b[0m \x1b[2m(open in Chrome / Safari / Firefox · Ctrl+C to exit)\x1b[0m\n`)
})

process.on('SIGINT', () => {
  activePc?.close()
  rl.close()
  server.close(() => process.exit(0))
})
