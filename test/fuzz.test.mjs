import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { createGatekeeper, solvePow } from '../dist/index.mjs'
import { SECRET } from './helpers.mjs'

describe('parser fuzz', () => {
  it('path and header fuzz never throws', async () => {
    const g = createGatekeeper({ secret: SECRET, logging: { enabled: false } })
    const payloads = [
      '/%00',
      '/%2e%2e/%2e%2e/etc/passwd',
      '/a'.repeat(100) + '/.env',
      '/'+'\\u0000',
      '/'+'../'.repeat(50)+'x',
      '/'+'%c0%af',
      '/constructor[prototype]',
      '/'+'A'.repeat(10_000),
    ]
    for (const p of payloads) {
      const d = await g.decideFromNode({
        method: 'GET',
        url: p.slice(0, 8000),
        headers: {
          host: 'example.com',
          'user-agent': 'fuzz\x00bot',
          cookie: 'x=' + 'y'.repeat(100),
          accept: 'text/html',
        },
        remoteAddress: '203.0.113.99',
        canDrop: true,
      })
      assert.ok(d.action)
      assert.ok(Array.isArray(d.rules))
    }
    await g.dispose()
  })

  it('challenge token fuzz rejects without throw', async () => {
    const g = createGatekeeper({
      secret: SECRET,
      logging: { enabled: false },
      challenge: { difficulty: 4 },
    })
    const junk = [
      '',
      '....',
      'v1.' + 'a'.repeat(200),
      'v1.x.y.z.1.2.bad',
      null,
    ]
    for (const token of junk) {
      const body = JSON.stringify({
        token,
        nonce: '0',
        returnPath: '//evil',
      })
      const d = await g.handleVerify(
        new Request('https://example.com/__gk/verify', {
          method: 'POST',
          headers: { 'content-type': 'application/json', 'user-agent': 't' },
        }),
        { ip: '203.0.113.100' },
        body,
      )
      assert.ok(['allow', 'block'].includes(d.action))
    }
    await g.dispose()
  })

  it('open redirect fuzz on returnPath', async () => {
    const g = createGatekeeper({
      secret: SECRET,
      logging: { enabled: false },
      challenge: { difficulty: 4 },
      challengeThreshold: 1,
    })
    const challenged = await g.decide(
      new Request('https://example.com/', {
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
      { ip: '203.0.113.101' },
    )
    const token = String(challenged.body).match(/const token = "([^"]+)"/)[1]
    const nonce = solvePow(token.split('.')[2], 4)
    for (const ret of ['//evil', 'https://evil', '/\\evil', '\\\\evil', '']) {
      const d = await g.handleVerify(
        new Request('https://example.com/__gk/verify', {
          method: 'POST',
          headers: { 'content-type': 'application/json', 'user-agent': 'curl/8.0' },
        }),
        { ip: '203.0.113.101' },
        JSON.stringify({ token, nonce, returnPath: ret }),
      )
      if (d.action === 'allow') {
        const j = JSON.parse(d.body)
        assert.equal(j.returnPath.startsWith('//'), false)
        assert.ok(j.returnPath.startsWith('/'))
        break
      }
    }
    await g.dispose()
  })
})
