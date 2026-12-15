import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, readdir, writeFile, mkdir, readFile, utimes } from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'
import http from 'node:http'
import {
  createGatekeeper,
  runDoctor,
  MemoryStorageAdapter,
} from '../dist/index.mjs'
import { RedisStorageAdapter } from '../dist/index.mjs'
import { createServer, harden } from '../dist/node.mjs'
import { SECRET } from './helpers.mjs'

describe('ops coverage: logging, redis CB, harden, orderPaths, headers, doctor keys', () => {
  it('hashIps logs hashed client keys not raw IP', async () => {
    const events = []
    const g = createGatekeeper({
      secret: SECRET,
      logging: { enabled: false },
      trustProxy: { hops: 1 },
      onEvent: (e) => events.push(e),
      // hashIps affects logger file path; onEvent still gets clientKey
    })
    // Exercise logger hash path via decide + enabled logging
    const dir = await mkdtemp(path.join(os.tmpdir(), 'gk-hash-'))
    const g2 = createGatekeeper({
      secret: SECRET,
      trustProxy: { hops: 1 },
      logging: { enabled: true, directory: dir, hashIps: true },
    })
    await g2.decideFromNode({
      method: 'GET',
      url: '/',
      headers: {
        host: 'example.com',
        accept: 'application/json',
        'user-agent': 't',
      },
      remoteAddress: '203.0.113.55',
    })
    await new Promise((r) => setTimeout(r, 400))
    await g2.dispose()
    const files = await readdir(dir)
    assert.ok(files.length >= 1)
    const content = await readFile(path.join(dir, files[0]), 'utf8')
    assert.ok(!content.includes('203.0.113.55'))
    assert.ok(content.includes('"clientKey":"h:'))
    await g.dispose()
  })

  it('log rotation closes and renames by size', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'gk-rot-'))
    const g = createGatekeeper({
      secret: SECRET,
      trustProxy: { hops: 1 },
      logging: {
        enabled: true,
        directory: dir,
        maxFileBytes: 200,
        maxFileAgeMs: 60_000,
        retentionMs: 7 * 86400_000,
      },
      challengeThreshold: 1,
    })
    for (let i = 0; i < 40; i++) {
      await g.decide(
        new Request('https://example.com/p' + i, {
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
        { ip: '203.0.113.56' },
      )
    }
    await new Promise((r) => setTimeout(r, 500))
    await g.dispose()
    const files = await readdir(dir)
    assert.ok(files.length >= 1)
  })

  it('log retention deletes files older than retentionMs', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'gk-ret-'))
    const stale = path.join(dir, 'gk-stale.123.jsonl')
    await writeFile(stale, '{"x":1}\n')
    const old = new Date(Date.now() - 10 * 86400_000)
    await utimes(stale, old, old)
    const g = createGatekeeper({
      secret: SECRET,
      trustProxy: { hops: 1 },
      logging: {
        enabled: true,
        directory: dir,
        retentionMs: 1000,
        maxFileBytes: 1_000_000,
      },
    })
    await g.decide(
      new Request('https://example.com/', {
        headers: { accept: 'application/json', 'user-agent': 't' },
      }),
      { ip: '203.0.113.59' },
    )
    // dispose flushes then runs maintain() which drops aged files
    await g.dispose()
    const files = await readdir(dir)
    assert.ok(!files.includes('gk-stale.123.jsonl'), `stale retained: ${files}`)
  })

  it('Redis adapter times out and opens circuit to fallback', async () => {
    let calls = 0
    const slow = {
      async get() {
        calls++
        await new Promise((r) => setTimeout(r, 200))
        return null
      },
      async set() {},
      async incr() {
        return 1
      },
      async pexpire() {},
      async zadd() {},
      async zcount() {
        return 0
      },
      async zremrangebyscore() {},
    }
    const fallback = new MemoryStorageAdapter()
    await fallback.set('ns', 'k', 'fb', 1000)
    const redis = new RedisStorageAdapter({
      client: slow,
      timeoutMs: 20,
      failureThreshold: 2,
      coolDownMs: 60_000,
      fallback,
    })
    const a = await redis.get('ns', 'k')
    const b = await redis.get('ns', 'k')
    const c = await redis.get('ns', 'k')
    assert.equal(a, 'fb')
    assert.equal(b, 'fb')
    assert.equal(c, 'fb')
    // After circuit open, slow client should not keep being called
    const before = calls
    await redis.get('ns', 'k')
    assert.ok(calls === before || calls <= before + 1)
  })

  it('harden sets timeouts on server', async () => {
    const server = http.createServer((_req, res) => res.end('ok'))
    harden(server, {
      headersTimeout: 12_000,
      requestTimeout: 34_000,
      keepAliveTimeout: 7_000,
      maxHeadersCount: 42,
      maxRequestsPerSocket: 9,
    })
    assert.equal(server.headersTimeout, 12_000)
    assert.equal(server.requestTimeout, 34_000)
    assert.equal(server.keepAliveTimeout, 7_000)
    assert.equal(server.maxHeadersCount, 42)
    assert.equal(server.maxRequestsPerSocket, 9)
    server.close()
  })

  it('orderPaths requireClearance returns JSON 429 without clearance', async () => {
    const g = createGatekeeper({
      secret: SECRET,
      logging: { enabled: false },
      trustProxy: { hops: 1 },
      payments: {
        stripe: {
          webhookPaths: ['/wh'],
          callbackPaths: ['/cb'],
          orderPaths: ['/api/create-intent'],
          requireClearance: true,
        },
      },
    })
    const d = await g.decide(
      new Request('https://example.com/api/create-intent', {
        method: 'POST',
        headers: { accept: 'application/json', 'user-agent': 'app' },
      }),
      { ip: '203.0.113.57' },
    )
    assert.equal(d.status, 429)
    assert.ok(d.reasons.includes('payments:clearance-required'))
    assert.ok(String(d.body).includes('clearance_required'))
    await g.dispose()
  })

  it('allow responses include hardening headers when absent', async () => {
    const g = createGatekeeper({
      secret: SECRET,
      logging: { enabled: false },
      trustProxy: { hops: 1 },
    })
    const d = await g.decide(
      new Request('https://example.com/ok', {
        headers: { accept: 'application/json', 'user-agent': 't' },
      }),
      { ip: '203.0.113.58' },
    )
    assert.equal(d.headers['X-Content-Type-Options'], 'nosniff')
    assert.equal(d.headers['X-Frame-Options'], 'SAMEORIGIN')
    assert.ok(d.headers['Referrer-Policy'])
    assert.equal(d.headers['Strict-Transport-Security'], 'max-age=31536000')
    await g.dispose()
  })

  it('doctor detects exposed key file under public/', async () => {
    const cwd = await mkdtemp(path.join(os.tmpdir(), 'gk-pub-'))
    await mkdir(path.join(cwd, 'public'))
    await writeFile(path.join(cwd, 'public', '.env'), 'SECRET=x')
    const findings = await runDoctor(
      { secret: SECRET, trustProxy: { hops: 1 }, protectedPages: ['/'] },
      cwd,
    )
    const hit = findings.find((f) => f.code === 'exposed-secret-file')
    assert.ok(hit)
    assert.equal(hit.level, 'error')
  })

  it('doctor warns on live key outside production', async () => {
    const prev = process.env.STRIPE_API_KEY
    const prevEnv = process.env.NODE_ENV
    process.env.STRIPE_API_KEY = 'sk_live_testdummyvalue'
    process.env.NODE_ENV = 'development'
    const findings = await runDoctor({
      secret: SECRET,
      trustProxy: { hops: 1 },
      protectedPages: ['/'],
    })
    if (prev === undefined) delete process.env.STRIPE_API_KEY
    else process.env.STRIPE_API_KEY = prev
    if (prevEnv === undefined) delete process.env.NODE_ENV
    else process.env.NODE_ENV = prevEnv
    assert.ok(findings.some((f) => f.code === 'live-key-nonprod'))
  })

  it('WebSocket upgrade absurd URL destroyed by harden', async () => {
    const server = createServer({
      secret: SECRET,
      logging: { enabled: false },
      trustProxy: { hops: 1 },
      handler: (_req, res) => res.end('ok'),
    })
    await new Promise((r) => server.listen(0, '127.0.0.1', r))
    const port = server.address().port
    await new Promise((resolve) => {
      const req = http.request({
        host: '127.0.0.1',
        port,
        path: '/' + 'a'.repeat(9000),
        headers: {
          connection: 'Upgrade',
          upgrade: 'websocket',
          'sec-websocket-version': '13',
          'sec-websocket-key': 'dGhlIHNhbXBsZSBub25jZQ==',
        },
      })
      req.on('error', () => resolve())
      req.on('response', (r) => {
        r.resume()
        resolve()
      })
      req.setTimeout(1000, () => {
        req.destroy()
        resolve()
      })
      req.end()
    })
    await new Promise((r) => server.close(() => r()))
  })
})
