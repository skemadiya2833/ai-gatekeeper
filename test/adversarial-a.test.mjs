import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import {
  createGatekeeper,
  solvePow,
  MemoryStorageAdapter,
  RedisStorageAdapter,
} from '../dist/index.mjs'
import { SECRET, htmlGet } from './helpers.mjs'

const browser = {
  accept: '*/*',
  'user-agent':
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
  'accept-language': 'en-US,en;q=0.9',
  'accept-encoding': 'gzip, deflate, br',
  'sec-fetch-dest': 'document',
  'sec-fetch-mode': 'navigate',
  'sec-fetch-site': 'none',
  'sec-fetch-user': '?1',
  'upgrade-insecure-requests': '1',
}

function refused(d) {
  return d.action === 'challenge' || d.status === 429 || d.action === 'block'
}

describe('A: getting past the challenge', () => {
  it('A1: browser headers Accept */* no cookie on protected page → challenge or 429', async () => {
    const g = createGatekeeper({
      secret: SECRET,
      logging: { enabled: false },
      trustProxy: { hops: 1 },
      protectedPages: ['/pricing'],
      challenge: { difficulty: 6 },
    })
    const d = await g.decide(
      new Request('https://example.com/pricing', {
        method: 'GET',
        headers: browser,
      }),
      { ip: '203.0.113.10' },
    )
    assert.ok(
      refused(d),
      `A1 expected challenge/429, got action=${d.action} status=${d.status} reasons=${d.reasons}`,
    )
    await g.dispose()
  })

  it('A2: HEAD/POST/case/slash/encoding on protected → no content without clearance', async () => {
    const g = createGatekeeper({
      secret: SECRET,
      logging: { enabled: false },
      trustProxy: { hops: 1 },
      protectedPages: ['/checkout'],
      challenge: { difficulty: 6 },
    })
    const cases = [
      { method: 'HEAD', path: '/checkout' },
      { method: 'POST', path: '/checkout' },
      { method: 'GET', path: '/CHECKOUT' },
      { method: 'GET', path: '/checkout/' },
      { method: 'GET', path: '/check%6fut' },
    ]
    for (const c of cases) {
      const d = await g.decide(
        new Request(`https://example.com${c.path}`, {
          method: c.method,
          headers: { ...browser, accept: c.method === 'GET' ? '*/*' : 'application/json' },
        }),
        { ip: '203.0.113.11' },
      )
      assert.notEqual(
        d.action,
        'allow',
        `A2 ${c.method} ${c.path} must not allow content; got ${d.action}`,
      )
      if (d.action === 'allow') {
        assert.fail('served content without clearance')
      }
    }
    await g.dispose()
  })

  it('A3: shared cookie across many IPs hits cookie request budget', async () => {
    const g = createGatekeeper({
      secret: SECRET,
      logging: { enabled: false },
      trustProxy: { hops: 1 },
      challenge: { difficulty: 4 },
      challengeThreshold: 1,
      cookie: { bindIpPrefix: false, maxRequests: 5, requestWindowMs: 60_000 },
    })
    const ua = 'curl/8.0'
    const challenged = await g.decide(htmlGet('/docs', { 'user-agent': ua }), {
      ip: '203.0.113.20',
    })
    assert.equal(challenged.action, 'challenge')
    const token = String(challenged.body).match(/const token = "([^"]+)"/)[1]
    const nonce = solvePow(token.split('.')[2], 4)
    const verified = await g.handleVerify(
      new Request('https://example.com/__gk/verify', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'user-agent': ua },
      }),
      { ip: '203.0.113.20' },
      JSON.stringify({ token, nonce, returnPath: '/docs' }),
    )
    const cookie = verified.headers['Set-Cookie']?.split(';')[0]
    assert.ok(cookie)
    let blocked = 0
    for (let i = 0; i < 20; i++) {
      const d = await g.decide(
        htmlGet('/docs', { 'user-agent': ua, cookie }),
        { ip: `198.51.100.${i}` },
      )
      if (d.action !== 'allow' || !d.reasons.includes('cookie:clearance')) blocked++
    }
    assert.ok(
      blocked >= 1,
      `A3 cookie budget must trip across IPs; blocked=${blocked}`,
    )
    await g.dispose()
  })

  it('A4: tampered, expired, oversized, duplicate-name cookies rejected', async () => {
    const g = createGatekeeper({
      secret: SECRET,
      logging: { enabled: false },
      challengeThreshold: 1,
      challenge: { difficulty: 4 },
    })
    const ua = 'curl/8.0'
    const ip = '203.0.113.21'
    const bad = [
      {
        name: 'tampered',
        cookie: `__Host-gk_clearance=1.${Date.now() + 999999}.x.-.deadbeefdeadbeef`,
      },
      {
        name: 'expired',
        cookie: `__Host-gk_clearance=1.1.x.-.fakesigaaaaaaaa`,
      },
      {
        name: 'oversized',
        cookie: `__Host-gk_clearance=${'a'.repeat(9000)}`,
      },
      {
        name: 'duplicate',
        cookie: `__Host-gk_clearance=good; __Host-gk_clearance=evil`,
      },
    ]
    for (const b of bad) {
      const d = await g.decide(
        htmlGet('/', { 'user-agent': ua, cookie: b.cookie }),
        { ip },
      )
      assert.notEqual(
        d.reasons.includes('cookie:clearance'),
        true,
        `A4 ${b.name} must not clear`,
      )
      assert.notEqual(d.action, 'allow', `A4 ${b.name} should not allow via cookie`)
    }
    await g.dispose()
  })

  it('A5: parallel redeem of one challenge → exactly one cookie', async () => {
    const g = createGatekeeper({
      secret: SECRET,
      logging: { enabled: false },
      challenge: { difficulty: 4 },
      challengeThreshold: 1,
    })
    const ua = 'curl/8.0'
    const challenged = await g.decide(htmlGet('/', { 'user-agent': ua }), {
      ip: '203.0.113.22',
    })
    const token = String(challenged.body).match(/const token = "([^"]+)"/)[1]
    const nonce = solvePow(token.split('.')[2], 4)
    const body = JSON.stringify({ token, nonce, returnPath: '/' })
    const results = await Promise.all(
      Array.from({ length: 100 }, () =>
        g.handleVerify(
          new Request('https://example.com/__gk/verify', {
            method: 'POST',
            headers: { 'content-type': 'application/json', 'user-agent': ua },
          }),
          { ip: '203.0.113.22' },
          body,
        ),
      ),
    )
    const cookies = results.filter((r) => r.headers['Set-Cookie']).length
    assert.equal(cookies, 1, `A5 expected exactly 1 cookie, got ${cookies}`)
    await g.dispose()
  })

  it('A5b: Redis setIfAbsent redeem is atomic', async () => {
    const store = new Map()
    const client = {
      async get(k) {
        return store.has(k) ? store.get(k) : null
      },
      async set(k, v, _m, _t) {
        if (arguments.length >= 5 || (_m === 'PX' && arguments[4] === 'NX')) {
          // not used this way
        }
        store.set(k, v)
      },
      async setNx(k, v, ttl) {
        if (store.has(k)) return false
        store.set(k, v)
        return true
      },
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
    // Prefer adapter API: setIfAbsent
    const fallback = new MemoryStorageAdapter()
    const redis = new RedisStorageAdapter({
      client: {
        get: client.get,
        set: async (k, v, mode, ttl, nx) => {
          if (nx === 'NX' || mode === 'PX' && ttl && arguments.length > 4) {
            if (store.has(k)) return null
            store.set(k, v)
            return 'OK'
          }
          store.set(k, v)
          return 'OK'
        },
        incr: client.incr,
        pexpire: client.pexpire,
        zadd: client.zadd,
        zcount: client.zcount,
        zremrangebyscore: client.zremrangebyscore,
      },
      fallback,
      failureThreshold: 100,
    })
    assert.equal(typeof redis.setIfAbsent, 'function', 'A5b Redis needs setIfAbsent')
    const a = await redis.setIfAbsent('redeem', 'id1', '1', 1000)
    const b = await redis.setIfAbsent('redeem', 'id1', '1', 1000)
    assert.equal(a, true)
    assert.equal(b, false)
  })

  it('A6: lowered difficulty / changed expiry / binding in payload → bad-sig', async () => {
    const g = createGatekeeper({
      secret: SECRET,
      logging: { enabled: false },
      challenge: { difficulty: 8 },
      challengeThreshold: 1,
    })
    const ua = 'curl/8.0'
    const challenged = await g.decide(htmlGet('/', { 'user-agent': ua }), {
      ip: '203.0.113.23',
    })
    const token = String(challenged.body).match(/const token = "([^"]+)"/)[1]
    const parts = token.split('.')
    // v1.id.salt.diff.exp.ua.sig
    const lowDiff = [...parts]
    lowDiff[3] = '1'
    const farExp = [...parts]
    farExp[4] = String(Date.now() + 86400_000_000)
    const badUa = [...parts]
    badUa[5] = 'AAAAAAAAAAAAAAAAAAAAAA'
    for (const tampered of [lowDiff, farExp, badUa]) {
      const d = await g.handleVerify(
        new Request('https://example.com/__gk/verify', {
          method: 'POST',
          headers: { 'content-type': 'application/json', 'user-agent': ua },
        }),
        { ip: '203.0.113.23' },
        JSON.stringify({
          token: tampered.join('.'),
          nonce: '0',
          returnPath: '/',
        }),
      )
      assert.ok(
        d.reasons.includes('challenge:bad-sig') ||
          d.reasons.includes('challenge:format') ||
          d.reasons.includes('challenge:ua-mismatch'),
        `A6 expected sig failure, got ${d.reasons}`,
      )
    }
    await g.dispose()
  })
})
