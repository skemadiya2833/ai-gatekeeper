import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { createGatekeeper } from '../dist/index.mjs'
import { SECRET } from './helpers.mjs'

/**
 * DEFAULT config: protectedPages is empty → Accept-bypass 429 rule does NOT apply.
 * A script with convincing browser headers and Accept star-slash-star is allowed
 * through the Accept-bypass gate (may still be scored/challenged on other signals).
 */
describe('Accept-bypass default behavior', () => {
  it('DEFAULT config: browser-like headers + Accept */* + no cookie is NOT auto-429', async () => {
    const g = createGatekeeper({
      secret: SECRET,
      logging: { enabled: false },
      // defaults: protectedPages=[], trustProxy=false
    })
    const d = await g.decide(
      new Request('https://example.com/', {
        method: 'GET',
        headers: {
          accept: '*/*',
          'user-agent':
            'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
          'accept-language': 'en-US,en;q=0.9',
          'accept-encoding': 'gzip, deflate, br',
          'sec-fetch-dest': 'document',
          'sec-fetch-mode': 'navigate',
          'sec-fetch-site': 'none',
          'sec-fetch-user': '?1',
          'upgrade-insecure-requests': '1',
        },
      }),
      { ip: '203.0.113.200' },
    )
    assert.notEqual(
      d.reasons.includes('protect:automation-no-cookie'),
      true,
      'default config must not fire protect:automation-no-cookie',
    )
    assert.notEqual(d.status, 429)
    // Likely allow (low score browser UA)
    assert.equal(d.action, 'allow')
    await g.dispose()
  })

  it('with protectedPages set: cookieless browser and curl are both refused', async () => {
    const g = createGatekeeper({
      secret: SECRET,
      logging: { enabled: false },
      protectedPages: ['/'],
      challenge: { difficulty: 6 },
    })
    // A1: convincing browser on protected page without cookie → challenge or 429
    const browser = await g.decide(
      new Request('https://example.com/', {
        method: 'GET',
        headers: {
          accept: '*/*',
          'user-agent':
            'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
          'accept-language': 'en-US,en;q=0.9',
          'accept-encoding': 'gzip, deflate, br',
          'sec-fetch-dest': 'document',
          'sec-fetch-mode': 'navigate',
          'sec-fetch-site': 'none',
        },
      }),
      { ip: '203.0.113.201' },
    )
    assert.ok(
      browser.action === 'challenge' || browser.status === 429,
      `browser must be refused; got ${browser.action} ${browser.status}`,
    )

    // curl Accept */* on protected page → 429 (not top-level html navigate with */* alone may still 429)
    const curl = await g.decide(
      new Request('https://example.com/', {
        method: 'GET',
        headers: {
          accept: '*/*',
          'user-agent': 'curl/8.5.0',
        },
      }),
      { ip: '203.0.113.202' },
    )
    assert.ok(
      curl.status === 429 || curl.action === 'challenge',
      `curl must be refused; got ${curl.action} ${curl.status}`,
    )
    await g.dispose()
  })
})
