import {
  createServer as httpCreateServer,
  type IncomingMessage,
  type Server,
  type ServerResponse,
  type RequestListener,
} from 'node:http'
import type { Server as HttpsServer } from 'node:https'
import {
  createGatekeeper,
  type GatekeeperInstance,
} from '../core/engine.js'
import type { GatekeeperOptions } from '../types.js'
import { applyDecisionHeaders, decisionIsTerminal } from './common.js'

export interface HardenOptions {
  headersTimeout?: number
  requestTimeout?: number
  keepAliveTimeout?: number
  maxHeadersCount?: number
  maxRequestsPerSocket?: number
  /**
   * Cap concurrent sockets per remote IP. Wrong behind a reverse proxy that
   * multiplexes many clients through one address — leave unset in that case.
   */
  maxConnectionsPerIp?: number
  maxConnections?: number
}

export interface CreateServerOptions extends GatekeeperOptions {
  /** Only settable at server creation. Default 16384. */
  maxHeaderSize?: number
  harden?: HardenOptions | false
  handler?: RequestListener
}

/**
 * Raw Node request wrapper + createServer helper + harden(server).
 *
 * maxHeaderSize can only be set at createServer time.
 * harden covers upgrade (WebSocket) with basic connection limits awareness.
 */
export function gatekeeper(options?: GatekeeperOptions) {
  const gk = createGatekeeper(options)
  return Object.assign(createNodeMiddleware(gk), { instance: gk })
}

export function createNodeMiddleware(gk: GatekeeperInstance) {
  return async function aiGatekeeper(
    req: IncomingMessage,
    res: ServerResponse,
    next?: (err?: unknown) => void,
  ): Promise<void> {
    try {
      const url = req.url ?? '/'
      const pathname = url.split('?')[0] ?? '/'

      if (pathname === gk.config.challenge.verifyPath) {
        const bodyText = await readIncomingBody(
          req,
          gk.config.challenge.maxBodyBytes,
        )
        const host = String(req.headers.host ?? 'localhost')
        const encrypted = Boolean((req.socket as { encrypted?: boolean }).encrypted)
        const proto = encrypted ? 'https' : 'http'
        const request = new Request(`${proto}://${host}${url}`, {
          method: req.method ?? 'GET',
          headers: flatHeaders(req.headers as Record<string, string | string[] | undefined>),
        })
        const decision = await gk.handleVerify(
          request,
          { ip: null },
          bodyText,
        )
        writeNode(req, res, decision)
        return
      }

      const encrypted = Boolean((req.socket as { encrypted?: boolean }).encrypted)
      const decision = await gk.decideFromNode({
        method: req.method ?? 'GET',
        url,
        headers: req.headers as Record<string, string | string[] | undefined>,
        rawHeaders: req.rawHeaders,
        remoteAddress: req.socket?.remoteAddress ?? null,
        encrypted,
        canDrop: true,
      })

      if (!decisionIsTerminal(decision) || gk.config.mode === 'monitor') {
        applyDecisionHeaders(
          (n, v) => {
            if (!res.headersSent) res.setHeader(n, v)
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
        if (next) next()
        return
      }

      writeNode(req, res, decision)
    } catch (err) {
      console.error('[ai-gatekeeper] node adapter error:', err)
      if (next) next()
      else if (!res.headersSent) {
        res.statusCode = 500
        res.end()
      }
    }
  }
}

export function createServer(options: CreateServerOptions = {}): Server {
  const { maxHeaderSize = 16_384, harden: hardenOpts, handler, ...gkOpts } =
    options
  const gk = createGatekeeper(gkOpts)
  const mw = createNodeMiddleware(gk)

  const server = httpCreateServer(
    { maxHeaderSize },
    (req, res) => {
      void mw(req, res, (err) => {
        if (err) {
          console.error(err)
          if (!res.headersSent) {
            res.statusCode = 500
            res.end()
          }
          return
        }
        if (handler) handler(req, res)
        else if (!res.writableEnded) {
          res.statusCode = 404
          res.end('Not Found')
        }
      })
    },
  )

  if (hardenOpts !== false) {
    harden(server, hardenOpts ?? {})
  }

  ;(server as Server & { gatekeeper: GatekeeperInstance }).gatekeeper = gk
  return server
}

/**
 * Apply server-level timeouts and header limits.
 * Does not set maxHeaderSize (constructor-only) — use createServer().
 */
export function harden(
  server: Server | HttpsServer,
  options: HardenOptions = {},
): void {
  server.headersTimeout = options.headersTimeout ?? 60_000
  server.requestTimeout = options.requestTimeout ?? 300_000
  server.keepAliveTimeout = options.keepAliveTimeout ?? 5_000
  server.maxHeadersCount = options.maxHeadersCount ?? 100
  if ('maxRequestsPerSocket' in server) {
    ;(server as Server).maxRequestsPerSocket =
      options.maxRequestsPerSocket ?? 100
  }
  if (options.maxConnections !== undefined) {
    server.maxConnections = options.maxConnections
  }

  const perIp = options.maxConnectionsPerIp
  const counts = new Map<string, number>()
  if (perIp !== undefined) {
    console.warn(
      '[ai-gatekeeper] maxConnectionsPerIp is set. Do not use this behind a reverse proxy that shares one client IP across many users.',
    )
    server.on('connection', (socket) => {
      const ip = socket.remoteAddress ?? 'unknown'
      const n = (counts.get(ip) ?? 0) + 1
      if (n > perIp) {
        socket.destroy()
        return
      }
      counts.set(ip, n)
      socket.on('close', () => {
        const cur = (counts.get(ip) ?? 1) - 1
        if (cur <= 0) counts.delete(ip)
        else counts.set(ip, cur)
      })
    })
  }

  server.on('upgrade', (req, socket) => {
    try {
      const url = req.url ?? '/'
      if (url.length > 8192) {
        socket.destroy()
      }
    } catch {
      try {
        socket.destroy()
      } catch {
        // ignore
      }
    }
  })
}

function writeNode(
  req: IncomingMessage,
  res: ServerResponse,
  decision: Awaited<ReturnType<GatekeeperInstance['decide']>>,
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
    (n, v) => res.setHeader(n, v),
    (n) => res.getHeader(n) !== undefined,
    decision,
  )
  res.statusCode = decision.status ?? 403
  res.end(decision.body ?? '')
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
