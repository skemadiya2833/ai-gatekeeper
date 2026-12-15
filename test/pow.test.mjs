import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { createGatekeeper, solvePow } from '../dist/index.mjs'
import { gk, htmlGet, SECRET } from './helpers.mjs'

describe('proof-of-work', () => {
  it('solves challenge and sets clearance; rejects replay', async () => {
    const g = gk({
      challenge: { difficulty: 8 },
      challengeThreshold: 1,
    })
    const ua = 'curl/8.0.0'
    const ip = '203.0.113.50'
    const challenged = await g.decide(htmlGet('/docs', { 'user-agent': ua }), {
      ip,
    })
    assert.equal(challenged.action, 'challenge')
    assert.ok(typeof challenged.body === 'string')
    const html = challenged.body
    const tokenMatch = html.match(/const token = "([^"]+)"/)
    assert.ok(tokenMatch, 'challenge token embedded')
    const token = tokenMatch[1]
    const salt = token.split('.')[2]
    const nonce = solvePow(salt, 8)

    const verifyReq = new Request('https://example.com/__gk/verify', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'user-agent': ua,
        host: 'example.com',
      },
    })
    const body = JSON.stringify({
      token,
      nonce,
      returnPath: '/docs',
    })
    const verified = await g.handleVerify(verifyReq, { ip }, body)
    assert.equal(verified.action, 'allow')
    assert.equal(verified.status, 200)
    assert.ok(verified.headers['Set-Cookie'])

    const replay = await g.handleVerify(verifyReq, { ip }, body)
    assert.equal(replay.action, 'block')
    assert.ok(replay.reasons.includes('challenge:replay'))
    await g.dispose()
  })

  it('rejects open redirect return paths', async () => {
    const g = gk({ challenge: { difficulty: 4 }, challengeThreshold: 1 })
    const ua = 'curl/8.0.0'
    const ip = '203.0.113.51'
    const challenged = await g.decide(htmlGet('/', { 'user-agent': ua }), { ip })
    const token = challenged.body.match(/const token = "([^"]+)"/)[1]
    const salt = token.split('.')[2]
    const nonce = solvePow(salt, 4)
    const verifyReq = new Request('https://example.com/__gk/verify', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'user-agent': ua },
    })
    const verified = await g.handleVerify(
      verifyReq,
      { ip },
      JSON.stringify({
        token,
        nonce,
        returnPath: '//evil.example/phish',
      }),
    )
    assert.equal(verified.action, 'allow')
    const json = JSON.parse(verified.body)
    assert.equal(json.returnPath, '/')
    await g.dispose()
  })
})
