import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { gk, apiGet, htmlGet } from './helpers.mjs'

describe('path safety and bypass', () => {
  it('blocks traversal and encoded separators', async () => {
    const g = gk()
    const d1 = await g.decide(apiGet('/api/../.env'), { ip: '203.0.113.1' })
    // honeypot after normalize may become /.env or traversal flagged
    assert.ok(
      d1.action === 'block' || d1.action === 'decoy' || d1.action === 'drop',
    )

    const d2 = await g.decide(apiGet('/foo%2fbar'), { ip: '203.0.113.2' })
    assert.equal(d2.action, 'block')
    assert.ok(d2.reasons.some((r) => r.includes('encoded-separator') || r.includes('path:')))
    await g.dispose()
  })

  it('does not treat /healthz-evil as /healthz bypass', async () => {
    const g = gk({ challengeThreshold: 1 })
    const d = await g.decide(
      htmlGet('/healthz-evil', { 'user-agent': 'curl/8.0' }),
      { ip: '203.0.113.3' },
    )
    assert.notEqual(
      d.reasons.includes('bypass:path') && d.action === 'allow' && d.score === 0,
      true,
    )
    // Should be challenged (curl + html get) not silently bypassed
    assert.equal(d.action, 'challenge')
    await g.dispose()
  })

  it('flags prototype pollution probes', async () => {
    const g = gk()
    const d = await g.decide(apiGet('/x?__proto__=x'), { ip: '203.0.113.4' })
    assert.ok(d.reasons.includes('path:prototype-pollution-probe'))
    assert.ok(d.score >= 50)
    await g.dispose()
  })
})
