import { createServer } from '../dist/node.mjs'
import { solvePow } from '../dist/index.mjs'
import http from 'node:http'

const SECRET = 'attack-demo-secret-32bytes-min!!'

const server = createServer({
  secret: SECRET,
  logging: { enabled: false },
  trustProxy: { hops: 1 },
  challenge: { difficulty: 6 },
  challengeThreshold: 1,
  blockThreshold: 100,
  protectedPages: ['/checkout'],
  handler: (req, res) => {
    res.end('app-ok')
  },
})

await new Promise((r) => server.listen(0, '127.0.0.1', r))
const port = server.address().port
const base = `http://127.0.0.1:${port}`

/** Raw HTTP so Undici cannot rewrite Sec-Fetch-* headers. */
function request(init) {
  return new Promise((resolve, reject) => {
    const headers = { ...(init.headers ?? {}) }
    const req = http.request(
      {
        host: '127.0.0.1',
        port,
        path: init.path,
        method: init.method ?? 'GET',
        headers,
      },
      (res) => {
        const chunks = []
        res.on('data', (c) => chunks.push(c))
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8')
          const headerObj = {}
          for (const [k, v] of Object.entries(res.headers)) {
            headerObj[k] = Array.isArray(v) ? v.join(', ') : v
          }
          resolve({ status: res.statusCode, headers: headerObj, text })
        })
      },
    )
    req.on('error', reject)
    if (init.body) req.write(init.body)
    req.end()
  })
}

async function show(title, init) {
  const res = await request(init)
  console.log('\n=== ' + title + ' ===')
  console.log('REQUEST', init.method ?? 'GET', init.path)
  console.log('REQUEST headers', JSON.stringify(init.headers ?? {}, null, 2))
  console.log('RESPONSE status', res.status)
  console.log('RESPONSE headers', JSON.stringify(res.headers, null, 2))
  console.log('RESPONSE body', res.text.slice(0, 240))
  return res
}

await show('encoded env path', {
  path: '/app/%2e%65%6e%76',
  headers: {
    accept: '*/*',
    'user-agent': 'scanner',
    'x-forwarded-for': '198.51.100.10',
  },
})

await show('prefixed env path', {
  path: '/config/_.env.prod',
  headers: {
    accept: '*/*',
    'user-agent': 'scanner',
    'x-forwarded-for': '198.51.100.11',
  },
})

await show('spoofed X-Forwarded-For (trustProxy hops=1 uses XFF)', {
  path: '/.env',
  headers: {
    accept: '*/*',
    'user-agent': 'scanner',
    'x-forwarded-for': '198.51.100.66',
  },
})

const ch = await show('challenge issue (curl HTML)', {
  path: '/docs',
  headers: {
    accept: 'text/html',
    'user-agent': 'curl/8.0',
    'sec-fetch-dest': 'document',
    'sec-fetch-mode': 'navigate',
    'sec-fetch-site': 'none',
    'accept-language': 'en',
    'accept-encoding': 'gzip',
    'x-forwarded-for': '203.0.113.40',
  },
})
const token = ch.text.match(/const token = "([^"]+)"/)?.[1]
if (!token) {
  console.log('\nFAIL: expected challenge HTML with token; got status', ch.status)
} else {
  const nonce = solvePow(token.split('.')[2], 6)
  const body = JSON.stringify({ token, nonce, returnPath: '/docs' })
  const first = await show('challenge verify (first)', {
    method: 'POST',
    path: '/__gk/verify',
    headers: {
      'content-type': 'application/json',
      'content-length': Buffer.byteLength(body),
      'user-agent': 'curl/8.0',
      accept: 'application/json',
      'x-forwarded-for': '203.0.113.40',
    },
    body,
  })
  await show('challenge replay (same body)', {
    method: 'POST',
    path: '/__gk/verify',
    headers: {
      'content-type': 'application/json',
      'content-length': Buffer.byteLength(body),
      'user-agent': 'curl/8.0',
      accept: 'application/json',
      'x-forwarded-for': '203.0.113.40',
    },
    body,
  })

  const setCookie = first.headers['set-cookie']
  const cookie = String(setCookie ?? '').split(';')[0]
  // Same automation family, different UA string — cookie uaHash must not match
  await show('cookie reuse from another User-Agent', {
    path: '/docs',
    headers: {
      accept: 'text/html',
      'user-agent': 'curl/8.9.0-other',
      cookie,
      'sec-fetch-dest': 'document',
      'sec-fetch-mode': 'navigate',
      'sec-fetch-site': 'none',
      'accept-language': 'en',
      'accept-encoding': 'gzip',
      'x-forwarded-for': '203.0.113.40',
    },
  })
}

await show('cross-site image request to trap', {
  path: '/.env',
  headers: {
    accept: 'image/*',
    'user-agent': 'Mozilla/5.0',
    'sec-fetch-site': 'cross-site',
    'sec-fetch-dest': 'image',
    'sec-fetch-mode': 'no-cors',
    'x-forwarded-for': '198.51.100.99',
  },
})

await new Promise((r) => server.close(() => r()))
console.log('\nAttack demo finished on', base)
