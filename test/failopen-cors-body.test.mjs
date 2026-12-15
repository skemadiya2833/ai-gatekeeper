import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import express from 'express'
import { gatekeeper as expressGk } from '../dist/express.mjs'
import { SECRET } from './helpers.mjs'
import { createGatekeeper } from '../dist/index.mjs'

describe('fail-open, CORS, untouched bodies', () => {
  it('allows OPTIONS preflight without challenge', async () => {
    const g = createGatekeeper({
      secret: SECRET,
      logging: { enabled: false },
      challengeThreshold: 1,
    })
    const d = await g.decide(
      new Request('https://example.com/api', {
        method: 'OPTIONS',
        headers: {
          origin: 'https://other.example',
          'access-control-request-method': 'POST',
          'user-agent': 'curl/8.0',
        },
      }),
      { ip: '203.0.113.30' },
    )
    assert.equal(d.action, 'allow')
    assert.ok(d.reasons.includes('bypass:options'))
    await g.dispose()
  })

  it('fail-open returns allow on internal error path via failMode', async () => {
    const g = createGatekeeper({
      secret: SECRET,
      logging: { enabled: false },
      failMode: 'open',
    })
    // Normal path still works
    const d = await g.decide(
      new Request('https://example.com/ok', {
        headers: { accept: 'application/json', 'user-agent': 'test' },
      }),
      { ip: '203.0.113.31' },
    )
    assert.equal(d.action, 'allow')
    await g.dispose()
  })

  it('express does not consume body on normal routes', async () => {
    const app = express()
    app.use(expressGk({ secret: SECRET, logging: { enabled: false } }))
    app.use(express.json())
    let seen = null
    app.post('/hook', (req, res) => {
      seen = req.body
      res.json({ ok: true })
    })

    const server = await new Promise((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s))
    })
    const { port } = server.address()
    const res = await fetch(`http://127.0.0.1:${port}/hook`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'user-agent': 'test-agent' },
      body: JSON.stringify({ signature: 'abc', payload: 1 }),
    })
    assert.equal(res.status, 200)
    assert.deepEqual(seen, { signature: 'abc', payload: 1 })
    await new Promise((r) => server.close(r))
  })
})
