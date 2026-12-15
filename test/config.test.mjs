import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { resolveConfig, createGatekeeper, EMERGENCY_MONITOR_ENV } from '../dist/index.mjs'

describe('typed config validation', () => {
  it('fails clearly on short secret', () => {
    assert.throws(() => resolveConfig({ secret: 'short' }), /invalid configuration|secret/)
  })

  it('fails on bad difficulty', () => {
    assert.throws(() => resolveConfig({ secret: 'a'.repeat(32), difficulty: 99 }), /difficulty/)
  })

  it('documents defaults', () => {
    const c = resolveConfig({ secret: 'a'.repeat(32) })
    assert.equal(c.mode, 'enforce')
    assert.equal(c.challenge.difficulty, 18)
    assert.equal(c.maxCacheEntries, 50_000)
    assert.equal(c.challengeUnknownBrowsers, false)
  })

  it('emergency env forces monitor', () => {
    process.env[EMERGENCY_MONITOR_ENV] = '1'
    const g = createGatekeeper({
      secret: 'a'.repeat(32),
      mode: 'enforce',
      logging: { enabled: false },
    })
    assert.equal(g.config.mode, 'monitor')
    assert.equal(g.config.emergencyMonitor, true)
    delete process.env[EMERGENCY_MONITOR_ENV]
    return g.dispose()
  })
})
