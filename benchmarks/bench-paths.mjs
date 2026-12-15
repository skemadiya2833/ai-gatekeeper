import http from 'node:http'
import { performance } from 'node:perf_hooks'
import os from 'node:os'
import { createServer } from '../dist/node.mjs'
import { solvePow } from '../dist/index.mjs'

const SECRET = 'b'.repeat(32)

function pct(samples, p) {
  const s = [...samples].sort((a, b) => a - b)
  return s[Math.min(s.length - 1, Math.floor((p / 100) * s.length))]
}

async function measure(label, fn, iterations) {
  for (let i = 0; i < Math.min(50, iterations); i++) await fn(i)
  const samples = []
  for (let i = 0; i < iterations; i++) {
    const t0 = performance.now()
    await fn(i)
    samples.push(performance.now() - t0)
  }
  return {
    label,
    iterations,
    p50_ms: Number(pct(samples, 50).toFixed(4)),
    p95_ms: Number(pct(samples, 95).toFixed(4)),
    p99_ms: Number(pct(samples, 99).toFixed(4)),
    max_ms: Number(samples[samples.length - 1] !== undefined
      ? Math.max(...samples).toFixed(4)
      : 0),
  }
}

/** Raw HTTP — Undici fetch rewrites Sec-Fetch-Mode to cors and skips challenges. */
function httpGet(port, path, headers = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      { host: '127.0.0.1', port, path, method: 'GET', headers },
      (res) => {
        res.resume()
        res.on('end', () => resolve(res.statusCode ?? 0))
      },
    )
    req.on('error', reject)
    req.end()
  })
}

async function runSuite(trackedClients) {
  const server = createServer({
    secret: SECRET,
    logging: { enabled: false },
    trustProxy: { hops: 1 },
    challenge: { difficulty: 8 },
    challengeThreshold: 10,
    blockThreshold: 90,
    protectedPages: ['/checkout'],
    apiPaths: ['/api'],
    handler: (req, res) => {
      res.end('ok')
    },
  })
  await new Promise((r) => server.listen(0, '127.0.0.1', r))
  const port = server.address().port

  // Prime tracked clients
  for (let i = 0; i < trackedClients; i++) {
    await server.gatekeeper.decideFromNode({
      method: 'GET',
      url: '/prime',
      headers: {
        host: '127.0.0.1',
        accept: 'application/json',
        'user-agent': 'Mozilla/5.0',
        'x-forwarded-for': `198.51.${(i >> 8) & 255}.${i & 255}`,
      },
      remoteAddress: '10.0.0.1',
      canDrop: true,
    })
  }

  const browser = {
    accept: 'text/html',
    'user-agent':
      'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
    'accept-language': 'en-US,en;q=0.9',
    'accept-encoding': 'gzip, deflate, br',
    'sec-fetch-dest': 'document',
    'sec-fetch-mode': 'navigate',
    'sec-fetch-site': 'none',
  }

  const iters = trackedClients >= 10_000 ? 200 : 1000

  const results = []
  results.push(
    await measure(
      'allow',
      (i) =>
        httpGet(port, '/ok', {
          ...browser,
          'x-forwarded-for': `203.0.113.${i % 200}`,
        }),
      iters,
    ),
  )

  results.push(
    await measure(
      'trap',
      (i) =>
        httpGet(port, '/.env', {
          accept: '*/*',
          'user-agent': 'scanner',
          'x-forwarded-for': `198.51.100.${i % 200}`,
        }),
      iters,
    ),
  )

  results.push(
    await measure(
      'scored',
      (i) =>
        httpGet(port, '/page', {
          accept: 'text/html',
          'user-agent': 'python-requests/2.31.0',
          'x-forwarded-for': `203.0.114.${i % 200}`,
        }),
      Math.min(iters, 300),
    ),
  )

  results.push(
    await measure(
      'block-protected-automation',
      (i) =>
        httpGet(port, '/checkout', {
          accept: '*/*',
          'user-agent': 'curl/8.0',
          'x-forwarded-for': `203.0.115.${i % 200}`,
        }),
      iters,
    ),
  )

  // Challenge path: issue one challenge via decide, reuse HTML cost via HTTP
  results.push(
    await measure(
      'challenge',
      (i) =>
        httpGet(port, '/docs', {
          accept: 'text/html',
          'user-agent': 'curl/8.0',
          'sec-fetch-dest': 'document',
          'sec-fetch-mode': 'navigate',
          'sec-fetch-site': 'none',
          'accept-language': 'en',
          'accept-encoding': 'gzip',
          'x-forwarded-for': `203.0.116.${i % 50}`,
        }),
      Math.min(iters, 200),
    ),
  )

  // Cookie path: solve once, then reuse cookie
  const challenged = await server.gatekeeper.decide(
    new Request('http://127.0.0.1/docs', {
      headers: {
        accept: 'text/html',
        'user-agent': 'curl/8.0',
        'sec-fetch-dest': 'document',
        'sec-fetch-mode': 'navigate',
        'sec-fetch-site': 'none',
        'accept-language': 'en',
        'accept-encoding': 'gzip',
      },
    }),
    { ip: '203.0.113.9' },
  )
  let cookieHeader = ''
  if (challenged.action === 'challenge') {
    const token = String(challenged.body).match(/const token = "([^"]+)"/)[1]
    const nonce = solvePow(token.split('.')[2], 8)
    const verified = await server.gatekeeper.handleVerify(
      new Request('http://127.0.0.1/__gk/verify', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'user-agent': 'curl/8.0',
        },
      }),
      { ip: '203.0.113.9' },
      JSON.stringify({ token, nonce, returnPath: '/docs' }),
    )
    cookieHeader = verified.headers['Set-Cookie']?.split(';')[0] ?? ''
  }

  results.push(
    await measure(
      'cookie-clearance',
      (i) =>
        httpGet(port, '/docs', {
          accept: 'text/html',
          'user-agent': 'curl/8.0',
          'sec-fetch-dest': 'document',
          'sec-fetch-mode': 'navigate',
          'sec-fetch-site': 'none',
          'accept-language': 'en',
          'accept-encoding': 'gzip',
          cookie: cookieHeader,
          'x-forwarded-for': '203.0.113.9',
        }),
      Math.min(iters, 500),
    ),
  )

  await new Promise((r) => server.close(() => r()))
  return results
}

const report = {
  platform: `${os.platform()} ${os.release()}`,
  arch: os.arch(),
  node: process.version,
  via: 'real HTTP createServer (ai-gatekeeper/node)',
  suites: {},
}

report.suites.clients_1 = await runSuite(1)
report.suites.clients_50000 = await runSuite(50_000)

console.log(JSON.stringify(report, null, 2))
