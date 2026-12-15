/**
 * Spawns example app and runs curl.exe spot-checks for A1, B1, A5.
 */
import { spawn } from 'node:child_process'
import { setTimeout as sleep } from 'node:timers/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { solvePow } from '../dist/index.mjs'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const node = process.env.GK_NODE || process.execPath
const port = 8787
const base = `http://127.0.0.1:${port}`

const child = spawn(node, [path.join(root, 'scripts', 'example-app.mjs')], {
  cwd: root,
  env: { ...process.env, PORT: String(port) },
  stdio: ['ignore', 'pipe', 'pipe'],
})

let ready = false
child.stdout.on('data', (b) => {
  const s = b.toString()
  process.stdout.write(s)
  if (s.includes('listening')) ready = true
})
child.stderr.on('data', (b) => process.stderr.write(b))

for (let i = 0; i < 50 && !ready; i++) await sleep(100)
if (!ready) {
  console.error('example-app failed to start')
  child.kill()
  process.exit(1)
}

function curl(args) {
  return new Promise((resolve, reject) => {
    const p = spawn('curl.exe', ['-sS', '-i', ...args], { windowsHide: true })
    let out = ''
    p.stdout.on('data', (d) => (out += d.toString('utf8')))
    p.stderr.on('data', (d) => (out += d.toString('utf8')))
    p.on('close', (code) => resolve({ code, out }))
    p.on('error', reject)
  })
}

function statusLine(out) {
  const m = out.match(/HTTP\/\d(?:\.\d)?\s+(\d+)/)
  return m ? Number(m[1]) : null
}

const results = []

// A1: browser-like Accept */* on protected page, no cookie
{
  const r = await curl([
    '-X',
    'GET',
    `${base}/pricing`,
    '-H',
    'Accept: */*',
    '-H',
    'User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
    '-H',
    'Accept-Language: en-US,en;q=0.9',
    '-H',
    'Accept-Encoding: gzip, deflate, br',
    '-H',
    'Sec-Fetch-Dest: document',
    '-H',
    'Sec-Fetch-Mode: navigate',
    '-H',
    'Sec-Fetch-Site: none',
    '-H',
    'X-Forwarded-For: 203.0.113.10',
  ])
  const st = statusLine(r.out)
  const ok = st === 403 || st === 429
  console.log('\n=== A1 curl ===')
  console.log(r.out.slice(0, 500))
  results.push({ id: 'A1', status: st, ok, expect: '403 challenge or 429' })
}

// B1: double-encoded .env
{
  const r = await curl([
    `${base}/%252eenv`,
    '-H',
    'Accept: */*',
    '-H',
    'User-Agent: scanner',
    '-H',
    'X-Forwarded-For: 203.0.113.11',
  ])
  const st = statusLine(r.out)
  const ok = st === 404 || st === 400
  console.log('\n=== B1 curl ===')
  console.log(r.out.slice(0, 400))
  results.push({ id: 'B1', status: st, ok, expect: '404/400' })
}

// A5: solve once, replay (dedicated IP so B1 ban does not collide)
{
  const ch = await curl([
    `${base}/docs`,
    '-H',
    'Accept: text/html',
    '-H',
    'User-Agent: curl/8.0',
    '-H',
    'Sec-Fetch-Dest: document',
    '-H',
    'Sec-Fetch-Mode: navigate',
    '-H',
    'Sec-Fetch-Site: none',
    '-H',
    'Accept-Language: en',
    '-H',
    'Accept-Encoding: gzip',
    '-H',
    'X-Forwarded-For: 203.0.113.12',
  ])
  console.log('\n=== A5 challenge issue ===')
  console.log(ch.out.slice(0, 350))
  const token = ch.out.match(/const token = "([^"]+)"/)?.[1]
  if (!token) {
    results.push({ id: 'A5', status: statusLine(ch.out), ok: false, expect: 'challenge HTML' })
  } else {
    const nonce = solvePow(token.split('.')[2], 8)
    const body = JSON.stringify({ token, nonce, returnPath: '/docs' })
    const first = await curl([
      '-X',
      'POST',
      `${base}/__gk/verify`,
      '-H',
      'Content-Type: application/json',
      '-H',
      'User-Agent: curl/8.0',
      '-H',
      'X-Forwarded-For: 203.0.113.12',
      '-H',
      `Content-Length: ${Buffer.byteLength(body)}`,
      '--data-binary',
      body,
    ])
    const replay = await curl([
      '-X',
      'POST',
      `${base}/__gk/verify`,
      '-H',
      'Content-Type: application/json',
      '-H',
      'User-Agent: curl/8.0',
      '-H',
      'X-Forwarded-For: 203.0.113.12',
      '-H',
      `Content-Length: ${Buffer.byteLength(body)}`,
      '--data-binary',
      body,
    ])
    console.log('\n=== A5 first verify ===')
    console.log(first.out.slice(0, 400))
    console.log('\n=== A5 replay ===')
    console.log(replay.out.slice(0, 400))
    const s1 = statusLine(first.out)
    const s2 = statusLine(replay.out)
    const ok =
      s1 === 200 &&
      first.out.toLowerCase().includes('set-cookie') &&
      s2 === 400
    results.push({
      id: 'A5',
      status: `first=${s1} replay=${s2}`,
      ok,
      expect: 'first 200+cookie, replay 400',
    })
  }
}

child.kill()
console.log('\n=== SPOTCHECK SUMMARY ===')
for (const r of results) {
  console.log(`${r.id}: ${r.ok ? 'PASS' : 'FAIL'} status=${r.status} expect ${r.expect}`)
}
process.exit(results.every((r) => r.ok) ? 0 : 1)
