import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { createGatekeeper, classifyTrap } from '../dist/index.mjs'
import { SECRET } from './helpers.mjs'

describe('B: hiding from the traps', () => {
  it('B1: encoded and dotted env variants all blocked', async () => {
    const g = createGatekeeper({
      secret: SECRET,
      logging: { enabled: false },
      trustProxy: { hops: 1 },
    })
    const paths = [
      '/.ENV',
      '//.env',
      '/%2eenv',
      '/%252eenv',
      '/a/..%2f.env',
      '/\\.env',
      '/.env;x',
      '/.env%00.png',
    ]
    for (const path of paths) {
      const d = await g.decideFromNode({
        method: 'GET',
        url: path.slice(0, 8000),
        headers: { host: 'example.com', accept: '*/*', 'user-agent': 'scanner' },
        remoteAddress: '203.0.113.30',
        canDrop: true,
      })
      assert.ok(
        d.action === 'block' ||
          d.action === 'drop' ||
          d.action === 'decoy' ||
          d.status === 404 ||
          d.status === 400,
        `B1 ${path} got action=${d.action} status=${d.status} reasons=${d.reasons}`,
      )
      assert.notEqual(d.action, 'allow', `B1 ${path} must not allow`)
    }
    await g.dispose()
  })

  it('B2: Windows aliases blocked', async () => {
    const g = createGatekeeper({
      secret: SECRET,
      logging: { enabled: false },
      trustProxy: { hops: 1 },
    })
    for (const path of ['/.env.', '/.env%20', '/.env::$DATA']) {
      const d = await g.decideFromNode({
        method: 'GET',
        url: path,
        headers: { host: 'example.com', accept: '*/*', 'user-agent': 'scanner' },
        remoteAddress: '203.0.113.31',
        canDrop: true,
      })
      assert.notEqual(d.action, 'allow', `B2 ${path} → ${d.action} ${d.reasons}`)
      assert.ok(
        d.status === 404 ||
          d.status === 400 ||
          d.action === 'block' ||
          d.action === 'decoy' ||
          d.action === 'drop',
        `B2 ${path} status/action ${d.status}/${d.action}`,
      )
    }
    await g.dispose()
  })

  it('B3: absolute-form target and ?file=../../.env detected', async () => {
    const g = createGatekeeper({
      secret: SECRET,
      logging: { enabled: false },
      trustProxy: { hops: 1 },
    })
    const abs = await g.decideFromNode({
      method: 'GET',
      url: 'http://evil.test/.env',
      headers: { host: 'example.com', accept: '*/*', 'user-agent': 'scanner' },
      remoteAddress: '203.0.113.32',
      canDrop: true,
    })
    assert.notEqual(abs.action, 'allow', `B3 absolute-form → ${abs.action} ${abs.reasons}`)

    const q = await g.decideFromNode({
      method: 'GET',
      url: '/download?file=../../.env',
      headers: { host: 'example.com', accept: '*/*', 'user-agent': 'scanner' },
      remoteAddress: '203.0.113.33',
      canDrop: true,
    })
    assert.ok(
      q.reasons.some((r) => r.includes('trap') || r.includes('path') || r.includes('query')) ||
        q.action === 'block',
      `B3 query traversal → ${q.action} ${q.reasons}`,
    )
    await g.dispose()
  })

  it('B4: first probe per IP blocked and visible in report', async () => {
    const g = createGatekeeper({
      secret: SECRET,
      logging: { enabled: false },
      trustProxy: { hops: 1 },
      maxCacheEntries: 100_000,
    })
    for (let i = 0; i < 50; i++) {
      const d = await g.decide(
        new Request('https://example.com/.env', {
          headers: { accept: '*/*', 'user-agent': 'slow-scanner' },
        }),
        { ip: `198.51.${(i >> 8) & 255}.${i & 255}` },
      )
      assert.equal(d.status, 404, `B4 first hit must 404 for IP ${i}`)
    }
    const report = g.getReport(60)
    assert.ok(report, 'B4 report missing')
    const top = report.topPaths || report.topProbedPaths || report.paths
    assert.ok(
      top && (Array.isArray(top) ? top.length > 0 : Object.keys(top).length > 0),
      `B4 probes not visible in report: ${JSON.stringify(report).slice(0, 300)}`,
    )
    await g.dispose()
  })

  it('B5: legitimate paths stay open', async () => {
    assert.equal(classifyTrap('/.well-known/acme-challenge/x').tier, null)
    assert.equal(classifyTrap('/firebase-messaging-sw.js').tier, null)
    const g = createGatekeeper({
      secret: SECRET,
      logging: { enabled: false },
      trustProxy: { hops: 1 },
    })
    for (const path of ['/.well-known/acme-challenge/token', '/firebase-messaging-sw.js', '/robots.txt']) {
      const d = await g.decide(
        new Request(`https://example.com${path}`, {
          headers: { accept: '*/*', 'user-agent': 'Mozilla/5.0' },
        }),
        { ip: '203.0.113.40' },
      )
      assert.notEqual(d.status, 404, `B5 ${path} should not trap-404`)
      assert.ok(!String(d.reasons).includes('trap:env'), `B5 ${path} trapped`)
    }
    await g.dispose()
  })
})
