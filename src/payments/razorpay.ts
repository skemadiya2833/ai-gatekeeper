import { createHmac, timingSafeEqual } from 'node:crypto'

/**
 * Razorpay webhook signature verification.
 * Source: https://razorpay.com/docs/webhooks/validate-test (verified 2026-12-15)
 * Header: X-Razorpay-Signature = HMAC-SHA256 hex of rawBody with webhook secret.
 * Deduplicate with x-razorpay-event-id. No age limit on retries.
 * Official SDKs remain the recommended alternative.
 */
export interface RazorpayVerifyOptions {
  rawBody: string | Buffer
  signatureHeader: string | null | undefined
  secret: string | string[]
  eventId?: string | null
}

export type RazorpayVerifyResult =
  | { ok: true; eventId: string | null }
  | { ok: false; reason: string }

export function verifyRazorpayWebhook(
  options: RazorpayVerifyOptions,
): RazorpayVerifyResult {
  const sig = options.signatureHeader
  if (!sig) return { ok: false, reason: 'razorpay:missing-signature' }

  const raw =
    typeof options.rawBody === 'string'
      ? options.rawBody
      : options.rawBody.toString('utf8')
  const secrets = Array.isArray(options.secret) ? options.secret : [options.secret]

  for (const secret of secrets) {
    const expected = createHmac('sha256', secret).update(raw, 'utf8').digest('hex')
    if (safeHexEqual(expected, sig)) {
      return { ok: true, eventId: options.eventId ?? null }
    }
  }
  return { ok: false, reason: 'razorpay:bad-signature' }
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
