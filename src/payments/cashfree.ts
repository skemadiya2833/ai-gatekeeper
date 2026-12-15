import { createHmac, timingSafeEqual } from 'node:crypto'

/**
 * Cashfree Payment Gateway webhook signature verification.
 * Source: https://www.cashfree.com/docs/api-reference/webhooks/payloads-and-signatures
 * (verified 2026-12-15)
 * signedPayload = x-webhook-timestamp + rawBody
 * expectedSignature = Base64(HMAC-SHA256(signedPayload, clientSecret))
 * Deduplicate with x-idempotency-key on PG webhook version 2025-01-01
 * (https://www.cashfree.com/docs/api-reference/webhooks/reliability-and-operations).
 * Optional: reject timestamps older than 5 minutes (Cashfree recommendation).
 * Official SDKs remain the recommended alternative.
 */
export interface CashfreeVerifyOptions {
  rawBody: string | Buffer
  signatureHeader: string | null | undefined
  timestampHeader: string | null | undefined
  secret: string | string[]
  idempotencyKey?: string | null
  /** Default 300 seconds; set null to skip age check. */
  maxAgeSec?: number | null
  nowMs?: number
}

export type CashfreeVerifyResult =
  | { ok: true; idempotencyKey: string | null }
  | { ok: false; reason: string }

export function verifyCashfreeWebhook(
  options: CashfreeVerifyOptions,
): CashfreeVerifyResult {
  const sig = options.signatureHeader
  const ts = options.timestampHeader
  if (!sig) return { ok: false, reason: 'cashfree:missing-signature' }
  if (!ts) return { ok: false, reason: 'cashfree:missing-timestamp' }

  const maxAge = options.maxAgeSec === undefined ? 300 : options.maxAgeSec
  if (maxAge !== null) {
    const tsNum = Number(ts)
    if (!Number.isFinite(tsNum)) {
      return { ok: false, reason: 'cashfree:bad-timestamp' }
    }
    // Cashfree timestamps are commonly epoch milliseconds
    const tsMs = tsNum < 1e12 ? tsNum * 1000 : tsNum
    const now = options.nowMs ?? Date.now()
    if (Math.abs(now - tsMs) > maxAge * 1000) {
      return { ok: false, reason: 'cashfree:timestamp-tolerance' }
    }
  }

  const raw =
    typeof options.rawBody === 'string'
      ? options.rawBody
      : options.rawBody.toString('utf8')
  const signed = `${ts}${raw}`
  const secrets = Array.isArray(options.secret) ? options.secret : [options.secret]

  for (const secret of secrets) {
    const expected = createHmac('sha256', secret)
      .update(signed, 'utf8')
      .digest('base64')
    if (safeEqual(expected, sig)) {
      return { ok: true, idempotencyKey: options.idempotencyKey ?? null }
    }
  }
  return { ok: false, reason: 'cashfree:bad-signature' }
}

function safeEqual(a: string, b: string): boolean {
  try {
    const ba = Buffer.from(a, 'utf8')
    const bb = Buffer.from(b, 'utf8')
    if (ba.length !== bb.length) return false
    return timingSafeEqual(ba, bb)
  } catch {
    return false
  }
}
