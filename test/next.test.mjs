import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { gatekeeper } from '../dist/next.mjs'
import { SECRET } from './helpers.mjs'

describe('next adapter', () => {
  it('requires clientIpHeader', () => {
    assert.throws(() => gatekeeper({ secret: SECRET }), /clientIpHeader/)
  })

  it('returns Response for honeypot', async () => {
    const proxy = gatekeeper({
      secret: SECRET,
      logging: { enabled: false },
      clientIpHeader: 'x-forwarded-for',
    })
    const res = await proxy(
      new Request('https://example.com/.env', {
        headers: {
          'x-forwarded-for': '203.0.113.70',
          accept: 'application/json',
        },
      }),
    )
    assert.ok(res instanceof Response)
    assert.equal(res.status, 404)
  })

  it('returns undefined to continue on allow', async () => {
    const proxy = gatekeeper({
      secret: SECRET,
      logging: { enabled: false },
      clientIpHeader: 'x-real-ip',
    })
    const res = await proxy(
      new Request('https://example.com/api', {
        headers: {
          'x-real-ip': '203.0.113.71',
          accept: 'application/json',
          'user-agent': 'Mozilla/5.0',
        },
      }),
    )
    assert.equal(res, undefined)
  })
})
