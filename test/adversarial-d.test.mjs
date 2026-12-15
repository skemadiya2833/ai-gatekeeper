import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { createGatekeeper, solvePow } from '../dist/index.mjs'
import { SECRET, htmlGet } from './helpers.mjs'
import { createHmac } from 'node:crypto'

describe('D: turning defense against the site', () => {
  it('D1: malformed input → 400; fail-open only for internal faults', async () => {
    const g = createGatekeeper({
      secret: SECRET,
      logging: { enabled: false },
      trustProxy: { hops: 1 },
      failMode: 'open',
    })
    const d = await g.decideFromNode({
      method: 'GET',
      url: '/%E0%A4%A',
      headers: { host: 'example.com', accept: '*/*', 'user-agent': 'x' },
      remoteAddress: '203.0.113.50',
      canDrop: true,
    })
    assert.equal(d.status, 400, `D1 parse error should 400, got ${d.status} ${d.action} ${d.reasons}`)
    assert.notEqual(d.action, 'allow')
    await g.dispose()
  })

  it('D2: third-party embeds /.env — visitor not banned', async () => {
    const g = createGatekeeper({
      secret: SECRET,
      logging: { enabled: false },
      trustProxy: { hops: 1 },
    })
    const ip = '203.0.113.51'
    await g.decide(
      new Request('https://example.com/.env', {
        headers: {
          accept: 'image/*',
          'user-agent': 'Mozilla/5.0',
          'sec-fetch-site': 'cross-site',
          'sec-fetch-dest': 'image',
          'sec-fetch-mode': 'no-cors',
        },
      }),
      { ip },
    )
    const later = await g.decide(
      htmlGet('/ok', {
        'user-agent':
          'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
      }),
      { ip },
    )
    assert.notEqual(later.status, 429, `D2 visitor banned: ${later.action} ${later.reasons}`)
    assert.ok(!later.reasons.includes('ban:active'))
    await g.dispose()
  })

  it('D3: faked Sec-Fetch-Site cross-site with automation does not exempt; multi-trap bans', async () => {
    const g = createGatekeeper({
      secret: SECRET,
      logging: { enabled: false },
      trustProxy: { hops: 1 },
      ban: { decoyHits: 3, initialMs: 60_000 },
    })
    const ip = '203.0.113.52'
    const traps = ['/.env', '/.git/config', '/.aws/credentials']
    let banned = false
    for (const path of traps) {
      const d = await g.decide(
        new Request(`https://example.com${path}`, {
          headers: {
            accept: '*/*',
            'user-agent': 'python-requests/2.31.0',
            'sec-fetch-site': 'cross-site',
            'sec-fetch-dest': 'image',
            'sec-fetch-mode': 'no-cors',
          },
        }),
        { ip },
      )
      assert.ok(
        d.status === 404 || d.action === 'decoy' || d.action === 'drop' || d.action === 'block',
        `D3 trap ${path} → ${d.action} ${d.status}`,
      )
      assert.notEqual(d.action, 'allow')
      if (d.reasons.includes('ban:active') || d.action === 'decoy' || d.action === 'drop') {
        banned = true
      }
    }
    // After several distinct automation traps, ban should stick
    const after = await g.decide(
      new Request('https://example.com/', {
        headers: { accept: 'application/json', 'user-agent': 'python-requests/2.31.0' },
      }),
      { ip },
    )
    assert.ok(
      banned ||
        after.reasons.includes('ban:active') ||
        after.status === 429 ||
        after.action === 'decoy' ||
        after.action === 'drop' ||
        after.action === 'block',
      `D3 expected ban after multi-trap automation; after=${after.action} ${after.reasons}`,
    )
    await g.dispose()
  })

  it('D4: forged webhooks rate-limited; valid signatures still ok; never banned', async () => {
    const secret = 'whsec_test_adversarial_secret_xx'
    const g = createGatekeeper({
      secret: SECRET,
      logging: { enabled: false },
      trustProxy: { hops: 1 },
      payments: {
        stripe: {
          webhookPaths: ['/webhooks/stripe'],
          callbackPaths: ['/cb'],
          orderPaths: ['/order'],
        },
      },
      rateLimit: { maxRequests: 5, windowMs: 60_000 },
    })
    let limited = 0
    for (let i = 0; i < 30; i++) {
      const d = await g.decide(
        new Request('https://example.com/webhooks/stripe', {
          method: 'POST',
          headers: {
            accept: 'application/json',
            'user-agent': 'Stripe/1.0',
            'content-type': 'application/json',
          },
        }),
        { ip: '203.0.113.53' },
      )
      assert.ok(d.action !== 'decoy' && d.action !== 'drop', 'D4 gateway must never decoy/drop')
      assert.ok(!d.reasons.some((r) => r.startsWith('ban:')), 'D4 gateway must never ban')
      if (d.status === 429 || d.reasons.includes('rate:exceeded') || d.reasons.includes('budget:')) {
        limited++
      }
    }
    assert.ok(limited >= 1, `D4 forged flood should rate-limit; limited=${limited}`)

    // Valid signature path still processes (helper independent of ban)
    const body = '{"id":"evt_1"}'
    const t = Math.floor(Date.now() / 1000)
    const v1 = createHmac('sha256', secret).update(`${t}.${body}`).digest('hex')
    const { verifyStripeWebhook } = await import('../dist/payments.mjs')
    assert.equal(
      verifyStripeWebhook({
        rawBody: body,
        signatureHeader: `t=${t},v1=${v1}`,
        secret,
      }).ok,
      true,
    )
    await g.dispose()
  })

  it('D5: under-attack expires; cookie holders not locked out', async () => {
    const g = createGatekeeper({
      secret: SECRET,
      logging: { enabled: false },
      trustProxy: { hops: 1 },
      challenge: { difficulty: 4 },
      challengeThreshold: 1,
      budgets: {
        globalMax: 20,
        globalWindowMs: 60_000,
        attackTriggerRatio: 0.5,
        attackTtlMs: 200,
        attackDifficultyBonus: 2,
      },
    })
    const ua = 'curl/8.0'
    const challenged = await g.decide(htmlGet('/x', { 'user-agent': ua }), {
      ip: '203.0.113.54',
    })
    const token = String(challenged.body).match(/const token = "([^"]+)"/)[1]
    const nonce = solvePow(token.split('.')[2], 4)
    const verified = await g.handleVerify(
      new Request('https://example.com/__gk/verify', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'user-agent': ua },
      }),
      { ip: '203.0.113.54' },
      JSON.stringify({ token, nonce, returnPath: '/x' }),
    )
    const cookie = verified.headers['Set-Cookie']?.split(';')[0]

    for (let i = 0; i < 40; i++) {
      await g.decide(
        new Request('https://example.com/flood', {
          headers: { accept: '*/*', 'user-agent': 'flood' },
        }),
        { ip: `198.51.100.${i % 50}` },
      )
    }
    await new Promise((r) => setTimeout(r, 350))
    const cleared = await g.decide(
      htmlGet('/x', { 'user-agent': ua, cookie }),
      { ip: '203.0.113.54' },
    )
    assert.ok(
      cleared.action === 'allow' || cleared.reasons.includes('cookie:clearance'),
      `D5 cookie holder locked out: ${cleared.action} ${cleared.reasons}`,
    )
    await g.dispose()
  })
})
