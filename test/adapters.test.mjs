import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import express from 'express'
import Fastify from 'fastify'
import Koa from 'koa'
import { gatekeeper as expressGk } from '../dist/express.mjs'
import { gatekeeper as koaGk } from '../dist/koa.mjs'
import { gatekeeper as fastifyGk } from '../dist/fastify.mjs'
import { createServer, harden } from '../dist/node.mjs'
import { SECRET } from './helpers.mjs'

describe('adapters', () => {
  it('express integration allows health and blocks honeypot', async () => {
    const app = express()
    app.use(
      expressGk({
        secret: SECRET,
        logging: { enabled: false },
        bypassPaths: ['/health'],
      }),
    )
    app.get('/health', (_req, res) => res.send('ok'))
    const server = await listen(app)
    const port = server.address().port
    const health = await fetch(`http://127.0.0.1:${port}/health`)
    assert.equal(health.status, 200)
    const env = await fetch(`http://127.0.0.1:${port}/.env`)
    assert.equal(env.status, 404)
    await close(server)
  })

  it('koa integration', async () => {
    const app = new Koa()
    app.use(
      koaGk({
        secret: SECRET,
        logging: { enabled: false },
      }),
    )
    app.use(async (ctx) => {
      ctx.body = 'hi'
    })
    const server = await listen(app.callback())
    const port = server.address().port
    const res = await fetch(`http://127.0.0.1:${port}/`, {
      headers: {
        accept: 'text/html',
        'user-agent': 'Mozilla/5.0',
        'accept-language': 'en',
        'accept-encoding': 'gzip',
        'sec-fetch-dest': 'document',
        'sec-fetch-mode': 'navigate',
        'sec-fetch-site': 'none',
      },
    })
    assert.equal(res.status, 200)
    await close(server)
  })

  it('fastify sets skip-override and protects', async () => {
    const plugin = fastifyGk({
      secret: SECRET,
      logging: { enabled: false },
    })
    assert.equal(plugin[Symbol.for('skip-override')], true)
    const app = Fastify()
    await app.register(plugin)
    app.get('/', async () => ({ ok: true }))
    const addr = await app.listen({ port: 0, host: '127.0.0.1' })
    const res = await fetch(`${addr}/.aws/credentials`)
    assert.equal(res.status, 404)
    await app.close()
  })

  it('node createServer + harden handles requests and long upgrade URLs', async () => {
    const server = createServer({
      secret: SECRET,
      logging: { enabled: false },
      maxHeaderSize: 8192,
      harden: { headersTimeout: 10_000 },
      handler: (req, res) => {
        res.end('ok')
      },
    })
    await new Promise((r) => server.listen(0, '127.0.0.1', r))
    const port = server.address().port
    const res = await fetch(`http://127.0.0.1:${port}/`, {
      headers: {
        accept: 'application/json',
        'user-agent': 'adapter-test',
      },
    })
    assert.equal(res.status, 200)
    assert.equal(await res.text(), 'ok')

    // Absurd upgrade URL should be destroyed by harden() without crashing.
    await new Promise((resolve) => {
      const req = http.request({
        host: '127.0.0.1',
        port,
        path: '/' + 'a'.repeat(9000),
        headers: {
          connection: 'Upgrade',
          upgrade: 'websocket',
          'sec-websocket-version': '13',
          'sec-websocket-key': 'dGhlIHNhbXBsZSBub25jZQ==',
        },
      })
      req.on('error', () => resolve())
      req.on('response', (r) => {
        r.resume()
        resolve()
      })
      req.setTimeout(1000, () => {
        req.destroy()
        resolve()
      })
      req.end()
    })
    await close(server)
  })
})

function listen(handler) {
  return new Promise((resolve) => {
    const s = http.createServer(handler)
    s.listen(0, '127.0.0.1', () => resolve(s))
  })
}

function close(server) {
  return new Promise((resolve) => server.close(() => resolve()))
}
