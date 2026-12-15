import type { IncomingMessage, ServerResponse } from 'node:http'
import {
  createGatekeeper,
  type GatekeeperInstance,
} from '../core/engine.js'
import type { GatekeeperOptions } from '../types.js'
import { applyDecisionHeaders, decisionIsTerminal } from './common.js'

type NextFn = (err?: unknown) => void

export interface ExpressLikeReq {
  method: string
  url: string
  originalUrl?: string
  headers: IncomingMessage['headers']
  rawHeaders?: string[]
  socket: IncomingMessage['socket']
  secure?: boolean
  protocol?: string
  body?: unknown
}

export interface ExpressLikeRes {
  statusCode: number
  setHeader(name: string, value: string | number | readonly string[]): this
  getHeader(name: string): string | number | string[] | undefined
  removeHeader(name: string): void
  end(chunk?: unknown): this
  writableEnded?: boolean
}

/**
 * Express 4/5 middleware.
 * Does not read or modify the request body (except the gatekeeper verify route).
 */
export function gatekeeper(options?: GatekeeperOptions) {
  const gk = createGatekeeper(options)
  const mw = createExpressMiddleware(gk)
  return Object.assign(mw, { instance: gk })
}

export function createExpressMiddleware(gk: GatekeeperInstance) {
  return async function aiGatekeeper(
    req: ExpressLikeReq,
    res: ExpressLikeRes,
    next: NextFn,
  ): Promise<void> {
    try {
      const url = req.originalUrl ?? req.url
      const pathname = url.split('?')[0] ?? '/'

      if (pathname === gk.config.challenge.verifyPath) {
        const chunks: Buffer[] = []
        let size = 0
        const max = gk.config.challenge.maxBodyBytes
        await new Promise<void>((resolve, reject) => {
          const incoming = req as unknown as IncomingMessage
          incoming.on('data', (c: Buffer) => {
            size += c.length
            if (size > max) {
              incoming.destroy()
              reject(new Error('body-too-large'))
              return
            }
            chunks.push(c)
          })
          incoming.on('end', () => resolve())
          incoming.on('error', reject)
        })
        const bodyText = Buffer.concat(chunks).toString('utf8')
        const host = String(req.headers.host ?? 'localhost')
        const proto =
          req.secure || req.protocol === 'https' ? 'https' : 'http'
        const request = new Request(`${proto}://${host}${url}`, {
          method: req.method,
          headers: flatHeaders(req.headers),
        })
        const decision = await gk.handleVerify(
          request,
          { ip: null },
          bodyText,
        )
        writeDecision(res, decision, req)
        return
      }

      const decision = await gk.decideFromNode({
        method: req.method,
        url,
        headers: req.headers as Record<string, string | string[] | undefined>,
        rawHeaders: req.rawHeaders,
        remoteAddress: req.socket?.remoteAddress ?? null,
        encrypted: Boolean(req.secure) || req.protocol === 'https',
        canDrop: true,
      })

      if (!decisionIsTerminal(decision) || gk.config.mode === 'monitor') {
        applyDecisionHeaders(
          (n, v) => {
            res.setHeader(n, v)
          },
          (n) => res.getHeader(n) !== undefined,
          decision,
          () => {
            try {
              res.removeHeader('X-Powered-By')
            } catch {
              // ignore
            }
          },
        )
        next()
        return
      }

      writeDecision(res, decision, req)
    } catch (err) {
      console.error('[ai-gatekeeper] express adapter error:', err)
      next()
    }
  }
}

function writeDecision(
  res: ExpressLikeRes,
  decision: Awaited<ReturnType<GatekeeperInstance['decide']>>,
  req: ExpressLikeReq,
): void {
  if (decision.destroySocket) {
    try {
      req.socket.destroy()
    } catch {
      // ignore
    }
    return
  }
  applyDecisionHeaders(
    (n, v) => {
      res.setHeader(n, v)
    },
    (n) => res.getHeader(n) !== undefined,
    decision,
    () => {
      try {
        res.removeHeader('X-Powered-By')
      } catch {
        // ignore
      }
    },
  )
  res.statusCode = decision.status ?? 403
  res.end(decision.body ?? '')
}

function flatHeaders(
  headers: IncomingMessage['headers'],
): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(headers)) {
    if (v === undefined) continue
    out[k] = Array.isArray(v) ? v.join(', ') : v
  }
  return out
}
