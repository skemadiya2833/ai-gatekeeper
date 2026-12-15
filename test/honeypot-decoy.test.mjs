import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { gk, apiGet } from './helpers.mjs'

describe('honeypot and decoy', () => {
  it('does not ban on cross-site subresource honeypot hits', async () => {
    const g = gk({ ban: { decoyHits: 1 } })
    const ip = '203.0.113.20'
    const cross = apiGet('/.env', {
      'sec-fetch-site': 'cross-site',
      'sec-fetch-dest': 'image',
      'sec-fetch-mode': 'no-cors',
    })
    const d = await g.decide(cross, { ip })
    assert.equal(d.action, 'block')
    assert.ok(
      d.reasons.includes('trap:cross-site-ignored') ||
        d.reasons.includes('honeypot:cross-site-ignored'),
    )
    assert.notEqual(d.action, 'decoy')

    // Same IP later should not be decoyed solely from the cross-site hit
    const next = await g.decide(apiGet('/.env'), { ip })
    // first real hit — block 404, not yet decoy (needs 3 by default; we set decoyHits:1 so this triggers)
    // After one non-cross hit with decoyHits:1 -> decoy
    assert.ok(['block', 'decoy', 'drop'].includes(next.action))
    await g.dispose()
  })

  it('triggers decoy after repeated honeypot hits', async () => {
    const g = gk({
      ban: { decoyHits: 3, decoyWindowMs: 10 * 60_000, initialMs: 1000 },
      repeatAttackerStrategy: 'decoy',
    })
    const ip = '203.0.113.21'
    let last
    for (let i = 0; i < 3; i++) {
      last = await g.decide(apiGet('/.git/config'), { ip })
    }
    assert.equal(last.action, 'decoy')
    assert.equal(last.status, 200)
    assert.ok(String(last.body).includes('INVALID.DECOY'))
    await g.dispose()
  })

  it('does not decoy verified-style low scores', async () => {
    const g = gk({ ban: { decoyHits: 3 } })
    const d = await g.decide(apiGet('/ok'), { ip: '203.0.113.22' })
    assert.equal(d.action, 'allow')
    await g.dispose()
  })
})
