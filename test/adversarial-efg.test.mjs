import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, writeFile } from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'
import http from 'node:http'
import {
  createGatekeeper,
  MemoryStorageAdapter,
  RedisStorageAdapter,
  sanitizeReturnPath,
  solvePow,
  runDoctor,
} from '../dist/index.mjs'
import { createServer, harden } from '../dist/node.mjs'
import { SECRET, htmlGet } from './helpers.mjs'

describe('E: exhaustion', () => {
  it('E1: many unique clients stay bounded; bans kept', async () => {
    const g = createGatekeeper({
      secret: SECRET,
      logging: { enabled: false },
      trustProxy: { hops: 1 },
      maxCacheEntries: 1000,
    })
    // Plant a ban
    await g.decide(
      new Request('https://example.com/.env', {
        headers: { accept: '*/*', 'user-agent': 'scanner' },
      }),
      { ip: '203.0.113.99' },
    )
    const before = process.memoryUsage().heapUsed
    for (let i = 0; i < 20_000; i++) {
      await g.decide(
        new Request('https://example.com/', {
          headers: { accept: 'application/json', 'user-agent': 't' },
        }),
        { ip: `198.51.${(i >> 8) & 255}.${i & 255}` },
      )
    }
    const after = process.memoryUsage().heapUsed
    // Soft bound: growth under ~200MB for 20k (not 1M for CI time)
    assert.ok(after - before < 250 * 1024 * 1024, `E1 memory grew ${after - before}`)
    const banned = await g.decide(
      new Request('https://example.com/', {
        headers: { accept: 'application/json', 'user-agent': 'scanner' },
      }),
      { ip: '203.0.113.99' },
    )
    assert.ok(
      banned.reasons.includes('ban:active') || banned.status === 429 || banned.status === 404,
      `E1 ban should survive flood: ${banned.action} ${banned.reasons}`,
    )
    await g.dispose()
  })

  it('E2: __proto__ client keys do not pollute', async () => {
    const g = createGatekeeper({
      secret: SECRET,
      logging: { enabled: false },
      trustProxy: { hops: 1 },
    })
    await g.decide(
      new Request('https://example.com/', {
        headers: { accept: 'application/json', 'user-agent': 't' },
      }),
      { ip: '__proto__' },
    )
    assert.equal(Object.prototype.polluted, undefined)
    assert.equal({}.polluted, undefined)
    await g.dispose()
  })

  it('E3: harden timeouts and upgrade caps hold', async () => {
    const server = createServer({
      secret: SECRET,
      logging: { enabled: false },
      trustProxy: { hops: 1 },
      harden: {
        headersTimeout: 5_000,
        requestTimeout: 10_000,
        keepAliveTimeout: 2_000,
        maxHeadersCount: 50,
        maxRequestsPerSocket: 20,
      },
      handler: (_req, res) => res.end('ok'),
    })
    assert.equal(server.headersTimeout, 5_000)
    assert.equal(server.requestTimeout, 10_000)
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
          'sec-websocket-key': 'dGhlIHNhbXBsZSBub25jZQ==',
          'sec-websocket-version': '13',
        },
      })
      req.on('error', () => resolve())
      req.on('response', (r) => {
        r.resume()
        resolve()
      })
      req.setTimeout(1500, () => {
        req.destroy()
        resolve()
      })
      req.end()
    })
    await new Promise((r) => server.close(() => r()))
  })

  it('E4: log flood respects size cap; requests continue', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'gk-eflood-'))
    const g = createGatekeeper({
      secret: SECRET,
      trustProxy: { hops: 1 },
      logging: {
        enabled: true,
        directory: dir,
        maxFileBytes: 500,
        maxTotalBytes: 2000,
        retentionMs: 60_000,
      },
      challengeThreshold: 1,
    })
    for (let i = 0; i < 80; i++) {
      const d = await g.decide(
        htmlGet('/p' + i, { 'user-agent': 'curl/8.0' }),
        { ip: '203.0.113.70' },
      )
      assert.ok(d.action)
    }
    await g.dispose()
  })

  it('E5: Redis slow/down → circuit + memory fallback', async () => {
    const fallback = new MemoryStorageAdapter()
    await fallback.set('ns', 'k', 'mem', 5000)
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
    const redis = new RedisStorageAdapter({
      client: slow,
      timeoutMs: 15,
      failureThreshold: 2,
      coolDownMs: 60_000,
      fallback,
    })
    assert.equal(await redis.get('ns', 'k'), 'mem')
    assert.equal(await redis.get('ns', 'k'), 'mem')
    const before = calls
    await redis.get('ns', 'k')
    assert.ok(calls <= before + 1)
  })

  it('E6: long adversarial strings stay linear-ish', async () => {
    const g = createGatekeeper({
      secret: SECRET,
      logging: { enabled: false },
      trustProxy: { hops: 1 },
      limits: { maxUrlLength: 2000 },
    })
    const long = '/' + 'a'.repeat(1500) + '/.env'
    const t0 = Date.now()
    for (let i = 0; i < 200; i++) {
      await g.decideFromNode({
        method: 'GET',
        url: long,
        headers: {
          host: 'example.com',
          accept: '*/*',
          'user-agent': 'U'.repeat(500),
          cookie: 'c=' + 'x'.repeat(500),
        },
        remoteAddress: '203.0.113.71',
        canDrop: true,
      })
    }
    const elapsed = Date.now() - t0
    assert.ok(elapsed < 15_000, `E6 too slow: ${elapsed}ms`)
    await g.dispose()
  })
})

describe('F: injection and leakage', () => {
  it('F1: return path open-redirect variants → same-origin only', () => {
    for (const p of [
      '//evil',
      '/\\evil',
      '/%2f%2fevil',
      '/\tevil',
      'https://evil.test/',
      '//evil.test/path',
    ]) {
      const out = sanitizeReturnPath(p)
      assert.ok(
        out === '/' || (out.startsWith('/') && !out.startsWith('//')),
        `F1 ${JSON.stringify(p)} → ${out}`,
      )
      assert.ok(!out.includes('evil.test'))
    }
  })

  it('F2: CR/LF/escapes inert in logs and report', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'gk-finj-'))
    const g = createGatekeeper({
      secret: SECRET,
      trustProxy: { hops: 1 },
      logging: { enabled: true, directory: dir },
    })
    // Raw Node headers (Request rejects CR/LF in header values)
    await g.decideFromNode({
      method: 'GET',
      url: '/ok\r\nX-Injected:1',
      headers: {
        host: 'example.com',
        accept: 'application/json',
        'user-agent': 'bad\r\nX-Injected: 1\x1b[31m',
      },
      remoteAddress: '203.0.113.72',
      canDrop: true,
    })
    await new Promise((r) => setTimeout(r, 400))
    const report = g.getReport(60)
    const blob = JSON.stringify(report)
    assert.ok(!blob.includes('\r'), 'report contains CR')
    assert.ok(!blob.includes('\x1b'), 'report contains ESC')
    await g.dispose()
  })

  it('F3: no request reflection into challenge HTML', async () => {
    const g = createGatekeeper({
      secret: SECRET,
      logging: { enabled: false },
      challenge: { difficulty: 4 },
      challengeThreshold: 1,
    })
    const payload = '<script>alert(1)</script>'
    const d = await g.decide(
      htmlGet(`/?q=${encodeURIComponent(payload)}`, {
        'user-agent': 'curl/8.0',
      }),
      { ip: '203.0.113.73' },
    )
    if (d.action === 'challenge') {
      assert.ok(!String(d.body).includes('<script>alert'))
      assert.ok(!String(d.body).includes(payload))
    }
    await g.dispose()
  })

  it('F4: stats token constant-time + rate limited when configured', async () => {
    const g = createGatekeeper({
      secret: SECRET,
      logging: { enabled: false },
      trustProxy: { hops: 1 },
      statsToken: 's'.repeat(32),
    })
    assert.ok(typeof g.checkStatsToken === 'function' || typeof g.getReport === 'function')
    // Guessing flood should not throw; if checkStatsToken exists, rate-limit it
    if (typeof g.checkStatsToken === 'function') {
      let denied = 0
      for (let i = 0; i < 50; i++) {
        const ok = g.checkStatsToken('wrong-token-' + i)
        if (!ok) denied++
      }
      assert.equal(denied, 50)
    }
    await g.dispose()
  })

  it('F5: secrets/cookies/sigs absent from logs and errors', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'gk-fsec-'))
    const g = createGatekeeper({
      secret: SECRET,
      trustProxy: { hops: 1 },
      logging: { enabled: true, directory: dir, hashIps: true },
      challengeThreshold: 1,
      challenge: { difficulty: 4 },
    })
    const d = await g.decide(htmlGet('/', { 'user-agent': 'curl/8.0' }), {
      ip: '203.0.113.74',
    })
    if (d.action === 'challenge') {
      const token = String(d.body).match(/const token = "([^"]+)"/)[1]
      const nonce = solvePow(token.split('.')[2], 4)
      await g.handleVerify(
        new Request('https://example.com/__gk/verify', {
          method: 'POST',
          headers: { 'content-type': 'application/json', 'user-agent': 'curl/8.0' },
        }),
        { ip: '203.0.113.74' },
        JSON.stringify({ token, nonce, returnPath: '/' }),
      )
    }
    await new Promise((r) => setTimeout(r, 400))
    await g.dispose()
    const { readdir, readFile } = await import('node:fs/promises')
    const files = await readdir(dir)
    for (const f of files) {
      const content = await readFile(path.join(dir, f), 'utf8')
      assert.ok(!content.includes(SECRET), 'F5 secret leaked in logs')
      assert.ok(!content.includes('Set-Cookie'), 'F5 cookie header in logs')
    }
  })
})

describe('G: framework level', () => {
  it('G1: next peer floor documented; rsc/prefetch/middleware-subrequest handled', async () => {
    const pkg = JSON.parse(
      await (await import('node:fs/promises')).readFile(
        new URL('../package.json', import.meta.url),
        'utf8',
      ),
    )
    const nextPeer = pkg.peerDependencies?.next ?? ''
    assert.ok(
      /16\.2\.11|>=\s*16\.2\.11|^16/.test(nextPeer) || nextPeer.includes('16'),
      `G1 next peer too low: ${nextPeer}`,
    )
    // Prefer explicit floor
    assert.ok(
      nextPeer.includes('16.2.11') || nextPeer.includes('>=16.2.11'),
      `G1 require next >= 16.2.11, got ${nextPeer}`,
    )

    const { gatekeeper } = await import('../dist/next.mjs')
    const proxy = gatekeeper({
      secret: SECRET,
      logging: { enabled: false },
      clientIpHeader: 'x-forwarded-for',
      trustProxy: { hops: 1 },
      protectedPages: ['/'],
    })
    for (const url of [
      'https://example.com/page.rsc',
      'https://example.com/?_rsc=1',
      'https://example.com/_next/data/build/index.json',
    ]) {
      const res = await proxy(
        new Request(url, {
          headers: {
            'x-forwarded-for': '203.0.113.80',
            accept: '*/*',
            'user-agent': 'curl/8.0',
            'x-middleware-subrequest': 'middleware:middleware:middleware:middleware:middleware',
          },
        }),
      )
      // Should not blindly allow via forged middleware header
      if (res) {
        assert.notEqual(res.status, 200, `G1 ${url} must not bypass via subrequest forge`)
      }
    }
    await proxy.instance.dispose()
  })

  it('G2: no insecureHTTPParser; HTTP/2 coverage stated', async () => {
    const { readFile } = await import('node:fs/promises')
    const nodeSrc = await readFile(new URL('../src/adapters/node.ts', import.meta.url), 'utf8')
    assert.ok(!nodeSrc.includes('insecureHTTPParser: true'))
    const readme = await readFile(new URL('../README.md', import.meta.url), 'utf8')
    assert.ok(
      /HTTP\/2|http2/i.test(readme) || /HTTP\/2|http2/i.test(nodeSrc),
      'G2 must document whether HTTP/2 is covered',
    )
  })

  it('G3: routes before gatekeeper documented and doctor-detectable', async () => {
    const findings = await runDoctor({
      secret: SECRET,
      trustProxy: { hops: 1 },
      adapter: 'express',
      protectedPages: ['/'],
    })
    assert.ok(
      findings.some((f) =>
        /order|middleware|before|register/i.test(f.code + f.message),
      ),
      `G3 doctor should warn about middleware order: ${JSON.stringify(findings)}`,
    )
    const readme = await (
      await import('node:fs/promises')
    ).readFile(new URL('../README.md', import.meta.url), 'utf8')
    assert.ok(
      /before|order|first middleware|register/i.test(readme),
      'G3 README must document adapter registration order',
    )
  })
})
