import type { IncomingMessage } from 'node:http'
import {
  createGatekeeper,
  type GatekeeperInstance,
} from '../core/engine.js'
import type { GatekeeperOptions } from '../types.js'
import { applyDecisionHeaders, decisionIsTerminal } from './common.js'

export interface FastifyLikeInstance {
  addHook(
    name: 'onRequest',
    handler: (
      request: FastifyLikeRequest,
      reply: FastifyLikeReply,
    ) => void | Promise<void>,
  ): unknown
  decorateRequest?(name: string, value: unknown): unknown
}

export interface FastifyLikeRequest {
  method: string
  url: string
  headers: Record<string, string | string[] | undefined>
  raw: IncomingMessage
  protocol?: string
  id?: string
}

export interface FastifyLikeReply {
  header(name: string, value: string): unknown
  hasHeader?(name: string): boolean
  getHeader?(name: string): unknown
  removeHeader?(name: string): unknown
  code(status: number): FastifyLikeReply
  send(payload?: unknown): unknown
  hijack?(): unknown
  raw: { destroyed?: boolean }
}

/**
 * Fastify 5 plugin. Sets Symbol.for('skip-override') so encapsulation is skipped
 * without depending on fastify-plugin.
 *
 * Limitation: Fastify may parse bodies for application routes after onRequest;
 * this adapter still does not touch non-verify bodies.
 */
function gatekeeperPlugin(
  fastify: FastifyLikeInstance,
  options: GatekeeperOptions,
  done?: (err?: Error) => void,
): void | Promise<void> {
  const gk = createGatekeeper(options)
  registerFastify(fastify, gk)
  if (done) done()
}

gatekeeperPlugin[Symbol.for('skip-override')] = true

export function gatekeeper(options: GatekeeperOptions = {}) {
  const gk = createGatekeeper(options)
  function plugin(
    fastify: FastifyLikeInstance,
    _opts: unknown,
    done?: (err?: Error) => void,
  ): void {
    registerFastify(fastify, gk)
    if (done) done()
  }
  plugin[Symbol.for('skip-override')] = true
  return Object.assign(plugin, { instance: gk })
}

export function createFastifyPlugin(gk: GatekeeperInstance) {
  function plugin(
    fastify: FastifyLikeInstance,
    _opts: unknown,
    done?: (err?: Error) => void,
  ): void {
    registerFastify(fastify, gk)
    if (done) done()
  }
  plugin[Symbol.for('skip-override')] = true
  return plugin
}

function registerFastify(
  fastify: FastifyLikeInstance,
  gk: GatekeeperInstance,
): void {
  fastify.addHook('onRequest', async (request, reply) => {
    try {
      const pathname = request.url.split('?')[0] ?? '/'

      if (pathname === gk.config.challenge.verifyPath) {
        const bodyText = await readIncomingBody(
          request.raw,
          gk.config.challenge.maxBodyBytes,
        )
        const host = String(request.headers.host ?? 'localhost')
        const proto = request.protocol === 'https' ? 'https' : 'http'
        const reqObj = new Request(`${proto}://${host}${request.url}`, {
          method: request.method,
          headers: flatHeaders(request.headers),
        })
        const decision = await gk.handleVerify(
          reqObj,
          { ip: null },
          bodyText,
        )
        writeFastify(reply, decision, request)
        return
      }

      const decision = await gk.decideFromNode({
        method: request.method,
        url: request.url,
        headers: request.headers,
        rawHeaders: request.raw.rawHeaders,
        remoteAddress: request.raw.socket?.remoteAddress ?? null,
        encrypted: request.protocol === 'https',
        canDrop: true,
      })

      if (!decisionIsTerminal(decision) || gk.config.mode === 'monitor') {
        applyDecisionHeaders(
          (n, v) => {
            reply.header(n, v)
          },
          (n) =>
            Boolean(
              reply.hasHeader?.(n) ??
                reply.getHeader?.(n) !== undefined,
            ),
          decision,
          () => reply.removeHeader?.('X-Powered-By'),
        )
        return
      }

      writeFastify(reply, decision, request)
    } catch (err) {
      console.error('[ai-gatekeeper] fastify adapter error:', err)
    }
  })
}

function writeFastify(
  reply: FastifyLikeReply,
  decision: Awaited<ReturnType<GatekeeperInstance['decide']>>,
  request: FastifyLikeRequest,
): void {
  if (decision.destroySocket) {
    try {
      request.raw.socket.destroy()
    } catch {
      // ignore
    }
    return
  }
  applyDecisionHeaders(
    (n, v) => {
      reply.header(n, v)
    },
    (n) =>
      Boolean(reply.hasHeader?.(n) ?? reply.getHeader?.(n) !== undefined),
    decision,
  )
  reply.code(decision.status ?? 403)
  reply.send(decision.body ?? '')
}

async function readIncomingBody(
  req: IncomingMessage,
  max: number,
): Promise<string> {
  const chunks: Buffer[] = []
  let size = 0
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)
    size += buf.length
    if (size > max) throw new Error('body-too-large')
    chunks.push(buf)
  }
  return Buffer.concat(chunks).toString('utf8')
}

function flatHeaders(
  headers: Record<string, string | string[] | undefined>,
): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(headers)) {
    if (v === undefined) continue
    out[k] = Array.isArray(v) ? v.join(', ') : v
  }
  return out
}
