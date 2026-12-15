import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { createGatekeeper } from '../dist/index.mjs'
import { SECRET } from './helpers.mjs'

describe('Accept-header bypass closed', () => {
  it('returns 429 for cookieless automation GET on protectedPages', async () => {
    const g = createGatekeeper({
      secret: SECRET,
      logging: { enabled: false },
      apiPaths: ['/api'],
      protectedPages: ['/pricing'],
    })
    const d = await g.decide(
      new Request('https://example.com/pricing', {
        method: 'GET',
        headers: {
          accept: 'application/json',
          'user-agent': 'curl/8.5.0',
        },
      }),
      { ip: '203.0.113.91' },
    )
    assert.equal(d.action, 'block')
    assert.equal(d.status, 429)
    assert.ok(d.reasons.includes('protect:automation-no-cookie'))
    await g.dispose()
  })

  it('apiPaths are never challenged', async () => {
    const g = createGatekeeper({
      secret: SECRET,
      logging: { enabled: false },
      apiPaths: ['/api'],
      challengeThreshold: 1,
    })
    const d = await g.decide(
      new Request('https://example.com/api/items', {
        method: 'GET',
        headers: {
          accept: 'text/html',
          'user-agent': 'curl/8.5.0',
          'sec-fetch-dest': 'document',
          'sec-fetch-mode': 'navigate',
          'sec-fetch-site': 'none',
        },
      }),
      { ip: '203.0.113.92' },
    )
    assert.equal(d.action, 'allow')
    assert.ok(d.reasons.includes('api:no-challenge'))
    await g.dispose()
  })

  it('Web Request drop falls back to block', async () => {
    const g = createGatekeeper({
      secret: SECRET,
      logging: { enabled: false },
      repeatAttackerStrategy: 'drop',
      ban: { decoyHits: 1, initialMs: 1000 },
    })
    const d2 = await g.decide(
      new Request('https://example.com/.env', {
        headers: { accept: '*/*', 'user-agent': 'x' },
      }),
      { ip: '203.0.113.93' },
    )
    // First hit with decoyHits:1 triggers drop→block on Web Request path
    assert.ok(['block', 'decoy'].includes(d2.action))
    assert.ok(!d2.destroySocket)
    assert.notEqual(d2.action, 'drop')
    await g.dispose()
  })
})
