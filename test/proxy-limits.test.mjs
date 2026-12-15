import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { createGatekeeper } from '../dist/index.mjs'
import { SECRET } from './helpers.mjs'

describe('trustProxy and limits', () => {
  it('ignores spoofed X-Forwarded-For by default', async () => {
    const g = createGatekeeper({ secret: SECRET, logging: { enabled: false } })
    const d = await g.decideFromNode({
      method: 'GET',
      url: '/.env',
      headers: {
        host: 'example.com',
        'x-forwarded-for': '198.51.100.99',
        accept: 'application/json',
      },
      remoteAddress: '203.0.113.8',
    })
    // Ban key should be based on remote 203.0.113.8, not spoofed
    assert.ok(d.clientKey.includes('203.0.113.8') || d.clientKey.startsWith('203.'))
    await g.dispose()
  })

  it('peels hops when trustProxy.hops is set', async () => {
    const g = createGatekeeper({
      secret: SECRET,
      logging: { enabled: false },
      trustProxy: { hops: 1 },
    })
    const d = await g.decideFromNode({
      method: 'GET',
      url: '/',
      headers: {
        host: 'example.com',
        // Single proxy appends the original client as the only XFF value.
        'x-forwarded-for': '198.51.100.50',
        accept: 'text/html',
        'user-agent': 'Mozilla/5.0',
        'accept-language': 'en',
        'accept-encoding': 'gzip',
        'sec-fetch-dest': 'document',
        'sec-fetch-mode': 'navigate',
        'sec-fetch-site': 'none',
      },
      remoteAddress: '10.0.0.1',
    })
    assert.ok(d.clientKey.includes('198.51.100.50'))
    await g.dispose()
  })

  it('rejects oversized URLs', async () => {
    const g = createGatekeeper({
      secret: SECRET,
      logging: { enabled: false },
      limits: { maxUrlLength: 100 },
    })
    const long = '/x' + 'a'.repeat(200)
    const d = await g.decide(
      new Request(`https://example.com${long}`, {
        headers: { accept: 'application/json' },
      }),
      { ip: '203.0.113.9' },
    )
    assert.equal(d.action, 'block')
    assert.ok(d.reasons.includes('limit:url-length'))
    await g.dispose()
  })
})
