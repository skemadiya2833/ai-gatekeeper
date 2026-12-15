import type { IncomingMessage } from 'node:http'
import {
  createGatekeeper,
  type GatekeeperInstance,
} from '../core/engine.js'
import type { GatekeeperOptions } from '../types.js'
import { applyDecisionHeaders, decisionIsTerminal } from './common.js'

export interface KoaLikeContext {
  method: string
  url: string
  path: string
  headers: Record<string, string | string[] | undefined>
  req: IncomingMessage
  request: {
    secure?: boolean
    protocol?: string
    body?: unknown
  }
  response: {
    status: number
    body: unknown
    set(field: string, val: string): void
    get(field: string): string
    remove(field: string): void
  }
  status: number
  body: unknown
  set(field: string, val: string): void
  throw?(status: number, message?: string): never
}

/**
 * Koa middleware adapter (separate from Express).
 * Does not consume the request body except on the gatekeeper verify route.
 */
export function gatekeeper(options?: GatekeeperOptions) {
  const gk = createGatekeeper(options)
  const mw = createKoaMiddleware(gk)
  return Object.assign(mw, { instance: gk })
}

export function createKoaMiddleware(gk: GatekeeperInstance) {
  return async function aiGatekeeper(
    ctx: KoaLikeContext,
    next: () => Promise<void>,
  ): Promise<void> {
    try {
      const pathname = ctx.path || ctx.url.split('?')[0] || '/'

      if (pathname === gk.config.challenge.verifyPath) {
        const bodyText = await readIncomingBody(
          ctx.req,
          gk.config.challenge.maxBodyBytes,
        )
        const host = String(ctx.headers.host ?? 'localhost')
        const proto =
          ctx.request.secure || ctx.request.protocol === 'https'
            ? 'https'
            : 'http'
        const request = new Request(`${proto}://${host}${ctx.url}`, {
          method: ctx.method,
          headers: flatHeaders(ctx.headers),
        })
        const decision = await gk.handleVerify(
          request,
          { ip: null },
          bodyText,
        )
        applyKoaDecision(ctx, decision)
        return
      }

      const decision = await gk.decideFromNode({
        method: ctx.method,
        url: ctx.url,
        headers: ctx.headers,
        rawHeaders: ctx.req.rawHeaders,
        remoteAddress: ctx.req.socket?.remoteAddress ?? null,
        encrypted:
          Boolean(ctx.request.secure) || ctx.request.protocol === 'https',
        canDrop: true,
      })

      if (!decisionIsTerminal(decision) || gk.config.mode === 'monitor') {
        applyDecisionHeaders(
          (n, v) => ctx.set(n, v),
          (n) => Boolean(ctx.response.get(n)),
          decision,
          () => {
            try {
              ctx.response.remove('X-Powered-By')
            } catch {
              // ignore
            }
          },
        )
        await next()
        return
      }

      applyKoaDecision(ctx, decision)
    } catch (err) {
      console.error('[ai-gatekeeper] koa adapter error:', err)
      await next()
    }
  }
}

function applyKoaDecision(
  ctx: KoaLikeContext,
  decision: Awaited<ReturnType<GatekeeperInstance['decide']>>,
): void {
  if (decision.destroySocket) {
    try {
      ctx.req.socket.destroy()
    } catch {
      // ignore
    }
    return
  }
  applyDecisionHeaders(
    (n, v) => ctx.set(n, v),
    (n) => Boolean(ctx.response.get(n)),
    decision,
  )
  ctx.status = decision.status ?? 403
  ctx.body = decision.body ?? ''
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
