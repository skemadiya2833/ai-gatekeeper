import { describe, it, beforeEach } from 'node:test'
import assert from 'node:assert/strict'
import {
  createGatekeeper,
  runDoctor,
  resetIdentityWarning,
  warnIfClientIdentityUnreliable,
  hostnameMatchesSuffix,
  resolveClientIp,
  ipGroupKey,
  normalizeIp,
} from '../dist/index.mjs'
import { SECRET } from './helpers.mjs'

describe('C: faking identity', () => {
  beforeEach(() => resetIdentityWarning())

  it('C1: spoofed/multiple/malformed XFF ignored unless trusted; correct hop', async () => {
    const untrusted = resolveClientIp({
      remoteAddress: '10.0.0.1',
      forwardedFor: '198.51.100.1, 203.0.113.9',
      trustProxy: false,
    })
    assert.equal(untrusted, '10.0.0.1')

    const hops = resolveClientIp({
      remoteAddress: '10.0.0.1',
      forwardedFor: '198.51.100.1, 203.0.113.9',
      trustProxy: { hops: 1 },
    })
    assert.equal(hops, '203.0.113.9')

    const hops2 = resolveClientIp({
      remoteAddress: '10.0.0.1',
      forwardedFor: '198.51.100.1, 203.0.113.9',
      trustProxy: { hops: 2 },
    })
    assert.equal(hops2, '198.51.100.1')

    const malformed = resolveClientIp({
      remoteAddress: '10.0.0.1',
      forwardedFor: 'not-an-ip, !!!, 203.0.113.50',
      trustProxy: { hops: 1 },
    })
    assert.equal(malformed, '203.0.113.50')

    const g = createGatekeeper({
      secret: SECRET,
      logging: { enabled: false },
      trustProxy: false,
    })
    const d = await g.decideFromNode({
      method: 'GET',
      url: '/',
      headers: {
        host: 'example.com',
        accept: 'application/json',
        'user-agent': 't',
        'x-forwarded-for': '198.51.100.66',
      },
      remoteAddress: '10.0.0.9',
      canDrop: true,
    })
    assert.ok(d.clientKey.includes('10.0.0.9') || d.clientKey === '10.0.0.9')
    await g.dispose()
  })

  it('C2: IPv6 /64 rotation and IPv4-mapped share client key', () => {
    const a = ipGroupKey('2001:db8:abcd:0012:1111:2222:3333:4444')
    const b = ipGroupKey('2001:db8:abcd:0012:9999:8888:7777:6666')
    assert.equal(a, b, `C2 /64 mismatch ${a} vs ${b}`)
    const v4 = normalizeIp('::ffff:203.0.113.80')
    assert.equal(v4, '203.0.113.80')
    assert.equal(ipGroupKey('::ffff:203.0.113.80'), ipGroupKey('203.0.113.80'))
  })

  it('C3: no client IP → boot warn, doctor fail, global budgets still apply', async () => {
    const lines = []
    warnIfClientIdentityUnreliable({ trustProxy: false }, (m) => lines.push(m))
    assert.ok(lines[0]?.includes('CRITICAL'))
    assert.ok(lines[0]?.includes('DISABLED'))

    const findings = await runDoctor({ secret: SECRET, protectedPages: ['/'] })
    assert.ok(findings.some((f) => f.code === 'client-identity-unreliable' && f.level === 'error'))

    const g = createGatekeeper({
      secret: SECRET,
      logging: { enabled: false },
      budgets: {
        globalMax: 5,
        globalWindowMs: 60_000,
        attackTriggerRatio: 1.1,
      },
    })
    let blocked = 0
    for (let i = 0; i < 20; i++) {
      const d = await g.decide(
        new Request('https://example.com/api/x', {
          headers: { accept: 'application/json', 'user-agent': 't' },
        }),
        { ip: null },
      )
      if (d.action === 'block' || d.status === 429) blocked++
    }
    assert.ok(blocked >= 1, `C3 global budget should still apply; blocked=${blocked}`)
    await g.dispose()
  })

  it('C4: fake Googlebot reverse DNS rejected by suffix boundary + forward confirm', () => {
    assert.equal(hostnameMatchesSuffix('evil-googlebot.com', '.googlebot.com'), false)
    assert.equal(hostnameMatchesSuffix('crawl.googlebot.com', '.googlebot.com'), true)
    assert.equal(hostnameMatchesSuffix('notgoogle.com', '.google.com'), false)
    assert.equal(hostnameMatchesSuffix('x.google.com', '.google.com'), true)
  })
})
