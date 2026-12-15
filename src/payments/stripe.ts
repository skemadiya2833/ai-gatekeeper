import { createHmac, timingSafeEqual } from 'node:crypto'

/**
 * Stripe webhook signature verification.
 * Source: https://docs.stripe.com/webhooks (verified 2026-12-15)
 * Header: Stripe-Signature with t=<unix>, v1=<hex HMAC-SHA256>
 * Signed payload: `${t}.${rawBody}` with endpoint secret (whsec_...).
 * Default tolerance: 300 seconds. Multiple v1 values allowed.
 * Official SDKs remain the recommended alternative.
 */
export interface StripeVerifyOptions {
  rawBody: string | Buffer
  signatureHeader: string | null | undefined
  secret: string | string[]
  /** Seconds; default 300. Do not use 0 (disables recency). */
  toleranceSec?: number
  nowSec?: number
}

export type StripeVerifyResult =
  | { ok: true; timestamp: number }
  | { ok: false; reason: string }

export function verifyStripeWebhook(
  options: StripeVerifyOptions,
): StripeVerifyResult {
  const header = options.signatureHeader
  if (!header) return { ok: false, reason: 'stripe:missing-signature' }

  const parts = header.split(',').map((p) => p.trim())
  let timestamp: number | null = null
  const v1: string[] = []
  for (const part of parts) {
    const eq = part.indexOf('=')
    if (eq === -1) continue
    const k = part.slice(0, eq)
    const v = part.slice(eq + 1)
    if (k === 't') timestamp = Number(v)
    else if (k === 'v1') v1.push(v)
    // ignore v0 and unsigned debug fields (secret, destination, payload)
  }
  if (timestamp === null || !Number.isFinite(timestamp)) {
    return { ok: false, reason: 'stripe:bad-timestamp' }
  }
  if (v1.length === 0) return { ok: false, reason: 'stripe:no-v1' }

  const tolerance = options.toleranceSec ?? 300
  const now = options.nowSec ?? Math.floor(Date.now() / 1000)
  if (tolerance > 0 && Math.abs(now - timestamp) > tolerance) {
    return { ok: false, reason: 'stripe:timestamp-tolerance' }
  }

  const raw =
    typeof options.rawBody === 'string'
      ? options.rawBody
      : options.rawBody.toString('utf8')
  const signed = `${timestamp}.${raw}`
  const secrets = Array.isArray(options.secret) ? options.secret : [options.secret]

  for (const secret of secrets) {
    const expected = createHmac('sha256', secret).update(signed, 'utf8').digest('hex')
    for (const sig of v1) {
      if (safeHexEqual(expected, sig)) {
        return { ok: true, timestamp }
      }
    }
  }
  return { ok: false, reason: 'stripe:bad-signature' }
}

function safeHexEqual(a: string, b: string): boolean {
  try {
    const ba = Buffer.from(a, 'utf8')
    const bb = Buffer.from(b, 'utf8')
    if (ba.length !== bb.length) return false
    return timingSafeEqual(ba, bb)
  } catch {
    return false
  }
}
