import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { createGatekeeper, solvePow } from '../dist/index.mjs'
import { gk, htmlGet, SECRET } from './helpers.mjs'

describe('clearance cookie', () => {
  it('valid clearance skips challenge but not honeypot bans', async () => {
    const g = gk({
      challenge: { difficulty: 6 },
      challengeThreshold: 1,
    })
    const ua = 'curl/8.4.0'
    const ip = '203.0.113.60'
    const challenged = await g.decide(htmlGet('/app', { 'user-agent': ua }), {
      ip,
    })
    assert.equal(challenged.action, 'challenge')
    const token = challenged.body.match(/const token = "([^"]+)"/)[1]
    const nonce = solvePow(token.split('.')[2], 6)
    const verified = await g.handleVerify(
      new Request('https://example.com/__gk/verify', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'user-agent': ua },
      }),
      { ip },
      JSON.stringify({ token, nonce, returnPath: '/app' }),
    )
    const setCookie = verified.headers['Set-Cookie']
    assert.ok(setCookie)

    const cookiePair = setCookie.split(';')[0]
    const cleared = await g.decide(
      htmlGet('/app', { 'user-agent': ua, cookie: cookiePair }),
      { ip },
    )
    assert.equal(cleared.action, 'allow')
    assert.ok(cleared.reasons.includes('cookie:clearance'))

    // Clearance must not skip honeypot
    const honey = await g.decide(
      new Request('https://example.com/.env', {
        headers: {
          accept: 'application/json',
          'user-agent': ua,
          cookie: cookiePair,
        },
      }),
      { ip },
    )
    assert.ok(['block', 'decoy', 'drop'].includes(honey.action))
    await g.dispose()
  })

  it('rejects tampered cookie signature', async () => {
    const g = gk({ challengeThreshold: 1 })
    const d = await g.decide(
      htmlGet('/', {
        'user-agent': 'curl/8.0.0',
        cookie: `__Host-gk_clearance=1.${Date.now() + 999999}.x.-.deadbeef`,
      }),
      { ip: '203.0.113.61' },
    )
    assert.equal(d.action, 'challenge')
    assert.ok(d.reasons.some((r) => r.startsWith('cookie:')))
    await g.dispose()
  })

  it('rejects clearance cookie from a different User-Agent', async () => {
    const g = gk({
      challenge: { difficulty: 6 },
      challengeThreshold: 1,
    })
    const ua = 'curl/8.4.0'
    const ip = '203.0.113.63'
    const challenged = await g.decide(htmlGet('/app', { 'user-agent': ua }), {
      ip,
    })
    const token = challenged.body.match(/const token = "([^"]+)"/)[1]
    const nonce = solvePow(token.split('.')[2], 6)
    const verified = await g.handleVerify(
      new Request('https://example.com/__gk/verify', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'user-agent': ua },
      }),
      { ip },
      JSON.stringify({ token, nonce, returnPath: '/app' }),
    )
    const cookiePair = verified.headers['Set-Cookie'].split(';')[0]
    const reused = await g.decide(
      htmlGet('/app', {
        'user-agent': 'curl/8.9.0-other',
        cookie: cookiePair,
      }),
      { ip },
    )
    assert.equal(reused.action, 'challenge')
    assert.ok(
      !reused.reasons.includes('cookie:clearance'),
      `UA mismatch must not clear; got ${reused.reasons}`,
    )
    await g.dispose()
  })

  it('rejects expired cookie', async () => {
    const g = createGatekeeper({
      secret: SECRET,
      logging: { enabled: false },
      challengeThreshold: 1,
    })
    const d = await g.decide(
      htmlGet('/', {
        'user-agent': 'curl/8.0.0',
        cookie: `__Host-gk_clearance=1.1.x.-.fakesig`,
      }),
      { ip: '203.0.113.62' },
    )
    assert.equal(d.action, 'challenge')
    await g.dispose()
  })
})
