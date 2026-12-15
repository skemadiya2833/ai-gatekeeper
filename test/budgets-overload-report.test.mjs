import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { createGatekeeper } from '../dist/index.mjs'
import { SECRET, htmlGet } from './helpers.mjs'

describe('budgets', () => {
  it('global budget overage returns 429 without clearance', async () => {
    const g = createGatekeeper({
      secret: SECRET,
      logging: { enabled: false },
      trustProxy: { hops: 1 },
      budgets: {
        globalMax: 8,
        globalWindowMs: 60_000,
        perRouteMax: 10_000,
        attackTriggerRatio: 1.5,
      },
    })
    let hit = 0
    for (let i = 0; i < 25; i++) {
      const d = await g.decide(
        new Request('https://example.com/page', {
          headers: { accept: 'application/json', 'user-agent': 't' },
        }),
        { ip: `203.0.113.${i % 40}` },
      )
      if (d.status === 429 && d.reasons.includes('budget:global')) hit++
    }
    assert.ok(hit >= 1, `expected budget:global 429, hit=${hit}`)
    await g.dispose()
  })

  it('under-attack flag appears then expires', async () => {
    const g = createGatekeeper({
      secret: SECRET,
      logging: { enabled: false },
      trustProxy: { hops: 1 },
      budgets: {
        globalMax: 20,
        globalWindowMs: 200,
        perRouteMax: 10_000,
        attackTriggerRatio: 0.4,
        attackTtlMs: 100,
        attackDifficultyBonus: 2,
      },
    })
    let saw = false
    for (let i = 0; i < 30; i++) {
      const d = await g.decide(
        new Request('https://example.com/p' + i, {
          headers: { accept: '*/*', 'user-agent': 'flood' },
        }),
        { ip: `198.51.100.${i % 20}` },
      )
      if (d.reasons.includes('budget:under-attack')) saw = true
    }
    assert.ok(saw, 'expected under-attack while flooding')
    // Wait for both the request window and attack TTL to clear
    await new Promise((r) => setTimeout(r, 450))
    const after = await g.decide(
      new Request('https://example.com/calm', {
        headers: { accept: 'application/json', 'user-agent': 'calm' },
      }),
      { ip: '203.0.113.200' },
    )
    assert.ok(
      !after.reasons.includes('budget:under-attack'),
      `under-attack should expire: ${after.reasons}`,
    )
    await g.dispose()
  })
})

describe('overload shedding', () => {
  it('sheds suspicious traffic when overload threshold is 0 (always overloaded)', async () => {
    const g = createGatekeeper({
      secret: SECRET,
      logging: { enabled: false },
      trustProxy: { hops: 1 },
      overload: {
        enabled: true,
        meanDelayMs: 0,
        resolutionMs: 10,
      },
      challengeThreshold: 100,
      blockThreshold: 100,
    })
    await new Promise((r) => setTimeout(r, 40))
    let shed = 0
    for (let i = 0; i < 20; i++) {
      const d = await g.decide(
        new Request('https://example.com/spin', {
          headers: { accept: '*/*', 'user-agent': 'python-requests/2.31.0' },
        }),
        { ip: `203.0.114.${i % 20}` },
      )
      if (d.reasons.includes('overload:shed') || d.status === 503) shed++
    }
    assert.ok(
      shed >= 1,
      `expected overload:shed when meanDelayMs=0; shed=${shed}`,
    )
    await g.dispose()
  })
})

describe('getReport', () => {
  it('aggregates probed paths and actions', async () => {
    const g = createGatekeeper({
      secret: SECRET,
      logging: { enabled: false },
      trustProxy: { hops: 1 },
    })
    for (let i = 0; i < 5; i++) {
      await g.decide(
        new Request('https://example.com/.env', {
          headers: { accept: '*/*', 'user-agent': 'scanner' },
        }),
        { ip: `198.51.100.${i}` },
      )
    }
    await g.decide(htmlGet('/ok'), { ip: '203.0.113.9' })
    const report = g.getReport(60)
    assert.ok(Array.isArray(report.topProbedPaths))
    assert.ok(report.topProbedPaths.length >= 1)
    assert.ok(
      report.topProbedPaths.some((p) => p.path === '/.env' && p.requests >= 5),
      JSON.stringify(report.topProbedPaths),
    )
    assert.ok(report.generatedAt)
    assert.ok(Array.isArray(report.busiestHoursUtc))
    await g.dispose()
  })
})
