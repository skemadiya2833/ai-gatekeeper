import { describe, it, beforeEach } from 'node:test'
import assert from 'node:assert/strict'
import {
  createGatekeeper,
  runDoctor,
  resetIdentityWarning,
  warnIfClientIdentityUnreliable,
} from '../dist/index.mjs'
import { gatekeeper as nextGk } from '../dist/next.mjs'
import { gatekeeper as expressGk } from '../dist/express.mjs'
import { gatekeeper as koaGk } from '../dist/koa.mjs'
import { gatekeeper as fastifyGk } from '../dist/fastify.mjs'
import { gatekeeper as nodeGk } from '../dist/node.mjs'
import { SECRET } from './helpers.mjs'

describe('unknown client IP', () => {
  beforeEach(() => {
    resetIdentityWarning()
  })

  it('boot warns loudly when trustProxy and clientIpHeader missing', () => {
    const lines = []
    warnIfClientIdentityUnreliable(
      { trustProxy: false },
      (m) => lines.push(m),
    )
    assert.ok(lines[0]?.includes('CRITICAL'))
    assert.ok(lines[0]?.includes('DISABLED'))
  })

  it('doctor fails (error) when identity unreliable', async () => {
    const findings = await runDoctor({
      secret: SECRET,
      protectedPages: ['/'],
    })
    const hit = findings.find((f) => f.code === 'client-identity-unreliable')
    assert.ok(hit)
    assert.equal(hit.level, 'error')
  })

  it('doctor errors when protectedPages is empty', async () => {
    const findings = await runDoctor({
      secret: SECRET,
      trustProxy: { hops: 1 },
    })
    const hit = findings.find((f) => f.code === 'protected-pages-empty')
    assert.ok(hit)
    assert.equal(hit.level, 'error')
  })

  it('doctor errors for next without clientIpHeader', async () => {
    const findings = await runDoctor({
      secret: SECRET,
      trustProxy: { hops: 1 },
      adapter: 'next',
      protectedPages: ['/'],
    })
    const hit = findings.find((f) => f.code === 'next-missing-client-ip-header')
    assert.ok(hit)
    assert.equal(hit.level, 'error')
  })

  it('unknown IP: rate limit does not accumulate across requests', async () => {
    const g = createGatekeeper({
      secret: SECRET,
      logging: { enabled: false },
      trustProxy: false,
      rateLimit: { maxRequests: 3, windowMs: 60_000 },
    })
    let last
    for (let i = 0; i < 10; i++) {
      last = await g.decide(
        new Request('https://example.com/api/x', {
          headers: { accept: 'application/json', 'user-agent': 'test' },
        }),
        { ip: null },
      )
    }
    // Each unk: key is unique → never trip rate:exceeded
    assert.notEqual(last.action, 'block')
    assert.ok(!last.reasons.includes('rate:exceeded'))
    await g.dispose()
  })

  it('Next adapter requires clientIpHeader', () => {
    assert.throws(() => nextGk({ secret: SECRET }), /clientIpHeader/)
  })

  it('Express with trustProxy peels client IP for bans', async () => {
    const mw = expressGk({
      secret: SECRET,
      logging: { enabled: false },
      trustProxy: { hops: 1 },
    })
    assert.ok(mw.instance)
    const d = await mw.instance.decideFromNode({
      method: 'GET',
      url: '/.env',
      headers: {
        host: 'example.com',
        'x-forwarded-for': '198.51.100.77',
        accept: '*/*',
      },
      remoteAddress: '10.0.0.1',
      canDrop: true,
    })
    assert.ok(d.clientKey.includes('198.51.100.77'))
    await mw.instance.dispose()
  })

  it('Next with header uses forwarded IP', async () => {
    const proxy = nextGk({
      secret: SECRET,
      logging: { enabled: false },
      clientIpHeader: 'x-forwarded-for',
      trustProxy: { hops: 1 },
    })
    const res = await proxy(
      new Request('https://example.com/.env', {
        headers: {
          'x-forwarded-for': '198.51.100.88',
          accept: '*/*',
        },
      }),
    )
    assert.equal(res.status, 404)
    const d = await proxy.instance.decide(
      new Request('https://example.com/', {
        headers: {
          'x-forwarded-for': '198.51.100.88',
          accept: 'application/json',
          'user-agent': 'x',
        },
      }),
      { ip: null },
    )
    assert.ok(d.clientKey.includes('198.51.100.88'))
    await proxy.instance.dispose()
  })

  it('Koa adapter peels trusted XFF', async () => {
    const mw = koaGk({
      secret: SECRET,
      logging: { enabled: false },
      trustProxy: { hops: 1 },
    })
    const d = await mw.instance.decideFromNode({
      method: 'GET',
      url: '/.env',
      headers: {
        host: 'example.com',
        'x-forwarded-for': '198.51.100.91',
        accept: '*/*',
      },
      remoteAddress: '10.0.0.1',
      canDrop: true,
    })
    assert.ok(d.clientKey.includes('198.51.100.91'))
    await mw.instance.dispose()
  })

  it('Fastify adapter peels trusted XFF', async () => {
    const plugin = fastifyGk({
      secret: SECRET,
      logging: { enabled: false },
      trustProxy: { hops: 1 },
    })
    const d = await plugin.instance.decideFromNode({
      method: 'GET',
      url: '/.env',
      headers: {
        host: 'example.com',
        'x-forwarded-for': '198.51.100.92',
        accept: '*/*',
      },
      remoteAddress: '10.0.0.1',
      canDrop: true,
    })
    assert.ok(d.clientKey.includes('198.51.100.92'))
    await plugin.instance.dispose()
  })

  it('Node adapter peels trusted XFF', async () => {
    const mw = nodeGk({
      secret: SECRET,
      logging: { enabled: false },
      trustProxy: { hops: 1 },
    })
    const d = await mw.instance.decideFromNode({
      method: 'GET',
      url: '/.env',
      headers: {
        host: 'example.com',
        'x-forwarded-for': '198.51.100.93',
        accept: '*/*',
      },
      remoteAddress: '10.0.0.1',
      canDrop: true,
    })
    assert.ok(d.clientKey.includes('198.51.100.93'))
    await mw.instance.dispose()
  })
})
