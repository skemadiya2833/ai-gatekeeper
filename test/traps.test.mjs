import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { createGatekeeper, classifyTrap, isLegitimatePublicPath } from '../dist/index.mjs'
import { SECRET } from './helpers.mjs'

describe('traps', () => {
  it('classifies tier A env and vcs variants', () => {
    assert.equal(classifyTrap('/.env').tier, 'A')
    assert.equal(classifyTrap('/app/_.env.prod').tier, 'A')
    assert.equal(classifyTrap('/_darcs/prefs/binaries').tier, 'A')
    assert.equal(classifyTrap('/.git/config').tier, 'A')
    assert.equal(classifyTrap('/keys/id_rsa').tier, 'A')
    assert.equal(classifyTrap('/foo/serviceAccountKey.json').tier, 'A')
  })

  it('allows legitimate public paths', () => {
    assert.equal(isLegitimatePublicPath('/.well-known/acme-challenge/x'), true)
    assert.equal(classifyTrap('/.well-known/acme-challenge/x').tier, null)
    assert.equal(classifyTrap('/robots.txt').tier, null)
    assert.equal(classifyTrap('/firebase-messaging-sw.js').tier, null)
  })

  it('blocks first trap hit with 404 (slow scanner)', async () => {
    const g = createGatekeeper({ secret: SECRET, logging: { enabled: false } })
    const d = await g.decide(
      new Request('https://example.com/.env.dev', {
        headers: { accept: 'application/json', 'user-agent': 'scanner' },
      }),
      { ip: '203.0.113.80' },
    )
    assert.equal(d.action, 'block')
    assert.equal(d.status, 404)
    assert.ok(d.reasons.some((r) => r.startsWith('trap:')))
    assert.ok(d.rules.length > 0)
    await g.dispose()
  })

  it('does not ban cross-site subresource trap', async () => {
    const g = createGatekeeper({
      secret: SECRET,
      logging: { enabled: false },
      ban: { decoyHits: 1 },
    })
    const d = await g.decide(
      new Request('https://example.com/.env', {
        headers: {
          accept: '*/*',
          'sec-fetch-site': 'cross-site',
          'sec-fetch-dest': 'image',
        },
      }),
      { ip: '203.0.113.81' },
    )
    assert.ok(d.reasons.includes('trap:cross-site-ignored'))
    await g.dispose()
  })
})
