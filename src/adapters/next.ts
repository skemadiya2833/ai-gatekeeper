import {
  createGatekeeper,
  type GatekeeperInstance,
} from '../core/engine.js'
import type { GatekeeperOptions, Decision } from '../types.js'
import { decisionIsTerminal } from './common.js'

/**
 * Next.js 16 proxy.ts helper (Node runtime; do not set a `runtime` option).
 *
 * Next has no built-in client IP in proxy — `clientIpHeader` is required.
 * Memory is not shared between serverless instances; use a StorageAdapter
 * (e.g. Redis) for multi-instance deployments.
 *
 * Matcher: do NOT exclude paths containing dots, or secret-file probes
 * (e.g. /.env, /.git/config) will skip the proxy entirely.
 *
 * Limitations vs Node/Express:
 * - drop falls back to block (no socket control)
 * - No rawHeaders order audit
 * - No shared in-memory bans across instances without external storage
 * - Cannot call harden() on the underlying server
 */
export function gatekeeper(options: GatekeeperOptions = {}) {
  if (!options.clientIpHeader) {
    throw new Error(
      '[ai-gatekeeper] Next.js adapter requires options.clientIpHeader (e.g. "x-forwarded-for" or "x-real-ip") because Next proxy does not expose a trusted socket IP. Configure your platform\'s trusted header.',
    )
  }
  const gk = createGatekeeper({
    ...options,
    // In serverless, ephemeral secret per instance is especially harmful
    trustProxy: options.trustProxy ?? { hops: 1 },
  })
  return createNextProxy(gk)
}

export function createNextProxy(gk: GatekeeperInstance) {
  async function proxy(request: Request): Promise<Response | undefined> {
    try {
      const url = new URL(request.url)
      if (url.pathname === gk.config.challenge.verifyPath) {
        const bodyText = await request.clone().text()
        if (bodyText.length > gk.config.challenge.maxBodyBytes) {
          return new Response('Payload Too Large', { status: 413 })
        }
        const decision = await gk.handleVerify(
          request,
          { ip: null },
          bodyText,
        )
        return decisionToResponse(decision)
      }

      const decision = await gk.decide(request, { ip: null })
      if (!decisionIsTerminal(decision) || gk.config.mode === 'monitor') {
        // Pass-through: return undefined so Next continues.
        // Headers cannot be attached without wrapping; return a NextResponse.next()
        // style Response when possible — consumers should wrap.
        return undefined
      }
      return decisionToResponse(decision)
    } catch (err) {
      console.error('[ai-gatekeeper] next adapter error:', err)
      return undefined
    }
  }

  return Object.assign(proxy, { instance: gk })
}

/**
 * Helper that returns headers to merge into NextResponse.next() on allow.
 */
export async function nextDecide(
  gk: GatekeeperInstance,
  request: Request,
): Promise<{ decision: Decision; response?: Response }> {
  const url = new URL(request.url)
  if (url.pathname === gk.config.challenge.verifyPath) {
    const bodyText = await request.clone().text()
    const decision = await gk.handleVerify(request, { ip: null }, bodyText)
    return { decision, response: decisionToResponse(decision) }
  }
  const decision = await gk.decide(request, { ip: null })
  if (decisionIsTerminal(decision) && gk.config.mode === 'enforce') {
    return { decision, response: decisionToResponse(decision) }
  }
  return { decision }
}

function decisionToResponse(decision: Decision): Response {
  if (decision.destroySocket) {
    // Cannot destroy socket in Next proxy — fall back to 403 empty.
    return new Response(null, { status: 403, headers: { 'Cache-Control': 'no-store' } })
  }
  const headers = new Headers()
  for (const [k, v] of Object.entries(decision.headers)) {
    headers.set(k, v)
  }
  return new Response(decision.body ?? null, {
    status: decision.status ?? 403,
    headers,
  })
}
