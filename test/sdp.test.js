import test from 'node:test'
import assert from 'node:assert/strict'
import {
  computeCandidatePriority,
  formatCandidate,
  generateIceCredentials,
  parseCandidate,
  parseSdp,
  randomIceString,
  serializeSdp
} from '@dgram/sdp'

test('@dgram/sdp generates valid ICE ufrag (8 chars) and pwd (24 chars)', () => {
  const creds = generateIceCredentials()
  assert.match(creds.iceUfrag, /^[A-Za-z0-9]{8}$/)
  assert.match(creds.icePwd, /^[A-Za-z0-9]{24}$/)
  assert.equal(randomIceString(12).length, 12)
})

test('@dgram/sdp serializes and parses WebRTC DataChannel offer and answer SDP', () => {
  const fp = 'aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99'
  const sdp = serializeSdp({
    iceUfrag: 'ufrag123',
    icePwd: 'password1234567890123456',
    fingerprint: fp,
    setup: 'actpass',
    mid: '0',
    sctpPort: 5000,
    maxMessageSize: 262144,
    candidates: [
      { foundation: '1', address: '127.0.0.1', port: 51234 },
      'a=candidate:2 1 udp 2122194687 192.168.1.10 51234 typ host'
    ]
  })

  assert.ok(sdp.endsWith('\r\n'))
  assert.ok(sdp.includes('a=ice-lite\r\n'))
  assert.ok(sdp.includes('m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n'))
  assert.ok(sdp.includes('a=end-of-candidates\r\n'))

  const parsed = parseSdp(sdp)
  assert.equal(parsed.hasApplicationMedia, true)
  assert.equal(parsed.iceLite, true)
  assert.equal(parsed.iceUfrag, 'ufrag123')
  assert.equal(parsed.icePwd, 'password1234567890123456')
  assert.deepEqual(parsed.fingerprint, {
    algorithm: 'sha-256',
    value: fp.toUpperCase()
  })
  assert.equal(parsed.setup, 'actpass')
  assert.equal(parsed.mid, '0')
  assert.equal(parsed.sctpPort, 5000)
  assert.equal(parsed.maxMessageSize, 262144)
  assert.equal(parsed.candidates.length, 2)
  assert.equal(parsed.candidates[0].address, '127.0.0.1')
  assert.equal(parsed.candidates[0].port, 51234)
  assert.equal(parsed.candidates[0].protocol, 'udp')
  assert.equal(parsed.candidates[1].address, '192.168.1.10')
})

test('@dgram/sdp parses real browser offer SDP including legacy sctpmap and object fingerprint', () => {
  const sdp = serializeSdp({
    iceUfrag: 'nodeUfrg',
    icePwd: 'nodePassword123456789012',
    fingerprint: { algorithm: 'SHA-256', value: '11:22:33:44' },
    setup: 'passive',
    mid: 'data',
    iceLite: false,
    candidates: ['candidate:9 1 udp 2113937151 127.0.0.1 40000 typ host']
  })
  const parsed = parseSdp(sdp)
  assert.equal(parsed.iceLite, false)
  assert.equal(parsed.setup, 'passive')
  assert.equal(parsed.mid, 'data')
  assert.equal(parsed.fingerprint.value, '11:22:33:44')

  const legacySdp = [
    'v=0',
    'o=- 1 2 IN IP4 127.0.0.1',
    's=-',
    't=0 0',
    'a=fingerprint:sha-256 AA:BB',
    'm=application 54321 DTLS/SCTP 5002',
    'a=ice-ufrag:abcd1234',
    'a=ice-pwd:abcdefghijklmnopqrstuvwx',
    'a=sctpmap:5004 webrtc-datachannel 1024',
    'a=setup:active'
  ].join('\n')

  const legacy = parseSdp(legacySdp)
  assert.equal(legacy.sctpPort, 5004)
  assert.equal(legacy.setup, 'active')
})

test('@dgram/sdp validates invalid inputs and candidate edge cases', () => {
  assert.equal(computeCandidatePriority(65535, 1, 126), 2130706431)
  assert.equal(parseCandidate(null), null)
  assert.equal(parseCandidate(''), null)
  assert.equal(parseCandidate('candidate:'), null)
  assert.equal(parseCandidate('candidate:1 1 udp 100 127.0.0.1 9999 nottyp host'), null)
  assert.equal(parseCandidate('candidate:1 x udp 100 127.0.0.1 9999 typ host'), null)
  assert.equal(parseCandidate('candidate:1 1 udp 100 127.0.0.1 0 typ host'), null)
  assert.equal(parseCandidate('candidate:1 1 udp 100 127.0.0.1 70000 typ host'), null)
  assert.equal(
    formatCandidate('1 1 udp 2130706431 127.0.0.1 9000 typ host'),
    'candidate:1 1 udp 2130706431 127.0.0.1 9000 typ host'
  )
  assert.equal(parseCandidate('a=candidate:1 1 udp 2130706431 127.0.0.1 9000 typ host').port, 9000)
  assert.ok(formatCandidate({ address: '127.0.0.1', port: 9000 }).startsWith('candidate:1 1 udp '))

  assert.throws(() => parseSdp('not-sdp'), /Invalid SDP/)
  assert.throws(() => serializeSdp({ iceUfrag: '', icePwd: 'abc', fingerprint: 'AA' }), /iceUfrag/)
  assert.throws(() => serializeSdp({ iceUfrag: 'u', icePwd: 'p', fingerprint: null }), /fingerprint/)
})
