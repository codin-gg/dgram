import http from 'node:http'
import readline from 'node:readline'
import { RTCPeerConnection } from '@dgram/rtc'

const HTML = `<!doctype html>
<meta charset="utf-8">
<title>@dgram/rtc Browser <-> Terminal</title>
<style>
  body { font: 14px/1.5 ui-monospace, monospace; max-width: 680px; margin: 2rem auto; padding: 0 1rem; background: #0d1117; color: #e6edf3; }
  pre { background: #161b22; border: 1px solid #30363d; padding: 1rem; height: 280px; overflow-y: auto; border-radius: 6px; }
  form { display: flex; gap: 0.5rem; }
  input { flex: 1; padding: 0.5rem; background: #0d1117; color: #e6edf3; border: 1px solid #30363d; border-radius: 6px; font: inherit; }
  button { padding: 0.5rem 1rem; background: #238636; color: #fff; border: 0; border-radius: 6px; cursor: pointer; font: inherit; }
</style>
<h2>@dgram/rtc Browser &lt;-&gt; Node Terminal</h2>
<pre id="log">Connecting WebRTC DataChannel over UDP...</pre>
<form id="form">
  <input id="msg" placeholder="Type a message to send to your Node.js terminal..." autocomplete="off">
  <button type="submit">Send</button>
</form>
<script type="module">
const logEl = document.querySelector('#log')
const append = (line) => { logEl.textContent += '\\n' + line; logEl.scrollTop = logEl.scrollHeight }

const pc = new RTCPeerConnection({ iceServers: [] })
const dc = pc.createDataChannel('terminal')
dc.onopen = () => {
  append('[open] Direct UDP DataChannel established with Node.js!')
  dc.send('hello from browser!')
}
dc.onmessage = (ev) => append('terminal > ' + ev.data)
dc.onclose = () => append('[closed] DataChannel closed')

document.querySelector('#form').addEventListener('submit', (ev) => {
  ev.preventDefault()
  const input = document.querySelector('#msg')
  if (input.value && dc.readyState === 'open') {
    dc.send(input.value)
    append('browser  > ' + input.value)
    input.value = ''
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
</script>`

let activePc = null
let activeChannel = null

function readJson (req) {
  const { promise, resolve, reject } = Promise.withResolvers()
  let body = ''
  req.setEncoding('utf8')
  req.on('data', (c) => { body += c })
  req.on('end', () => {
    try { resolve(JSON.parse(body)) } catch (err) { reject(err) }
  })
  req.on('error', reject)
  return promise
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
      console.log(`\n[open] Browser DataChannel "${channel.label}" connected! Type lines below to message the browser.`)
      channel.onmessage = (ev) => console.log(`browser > ${ev.data}`)
      channel.onclose = () => console.log('[close] Browser DataChannel closed.')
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

const rl = readline.createInterface({ input: process.stdin, output: process.stdout })
rl.on('line', (line) => {
  if (activeChannel?.readyState === 'open') activeChannel.send(line)
  else console.log('(waiting for browser tab to connect...)')
})

const port = Number(process.env.PORT || 0)
server.listen(port, '127.0.0.1', () => {
  const bound = server.address()
  console.log(`[02-browser-to-terminal] Open http://127.0.0.1:${bound.port} in Chrome/Firefox/Safari (Ctrl+C to exit)`)
})

process.on('SIGINT', () => {
  activePc?.close()
  rl.close()
  server.close(() => process.exit(0))
})
