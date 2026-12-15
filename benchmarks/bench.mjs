import { performance } from 'node:perf_hooks'
import { createGatekeeper } from '../dist/index.mjs'
import os from 'node:os'

const SECRET = 'b'.repeat(32)
const ITER = 5_000

const g = createGatekeeper({
  secret: SECRET,
  logging: { enabled: false },
})

const req = new Request('https://example.com/products/42', {
  method: 'GET',
  headers: {
    accept: 'text/html',
    'user-agent':
      'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
    'accept-language': 'en-US,en;q=0.9',
    'accept-encoding': 'gzip, deflate, br',
    'sec-fetch-dest': 'document',
    'sec-fetch-mode': 'navigate',
    'sec-fetch-site': 'none',
  },
})

// warmup
for (let i = 0; i < 200; i++) {
  await g.decide(req, { ip: '203.0.113.100' })
}

const samples = []
for (let i = 0; i < ITER; i++) {
  const t0 = performance.now()
  await g.decide(req, { ip: `203.0.113.${i % 200}` })
  samples.push(performance.now() - t0)
}

samples.sort((a, b) => a - b)
const pct = (p) => samples[Math.min(samples.length - 1, Math.floor((p / 100) * samples.length))]

const report = {
  platform: `${os.platform()} ${os.release()}`,
  arch: os.arch(),
  node: process.version,
  iterations: ITER,
  p50_ms: Number(pct(50).toFixed(4)),
  p95_ms: Number(pct(95).toFixed(4)),
  p99_ms: Number(pct(99).toFixed(4)),
  max_ms: Number(samples[samples.length - 1].toFixed(4)),
}

console.log(JSON.stringify(report, null, 2))
await g.dispose()
