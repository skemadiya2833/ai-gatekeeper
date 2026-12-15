import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import {
  verifyStripeWebhook,
  verifyRazorpayWebhook,
  verifyCashfreeWebhook,
  PaymentEventStore,
} from '../dist/payments.mjs'
import { createGatekeeper } from '../dist/index.mjs'
import { SECRET } from './helpers.mjs'

describe('payment signatures', () => {
  it('verifies Stripe t.v1 and rejects tampered/expired', () => {
    const secret = 'whsec_test_secret_value_1234567890'
    const body = '{"id":"evt_1"}'
    const t = Math.floor(Date.now() / 1000)
    const v1 = createHmac('sha256', secret).update(`${t}.${body}`).digest('hex')
    const ok = verifyStripeWebhook({
      rawBody: body,
      signatureHeader: `t=${t},v1=${v1}`,
      secret,
    })
    assert.equal(ok.ok, true)

    const bad = verifyStripeWebhook({
      rawBody: body,
      signatureHeader: `t=${t},v1=${'00'.repeat(32)}`,
      secret,
    })
    assert.equal(bad.ok, false)

    const old = verifyStripeWebhook({
      rawBody: body,
      signatureHeader: `t=${t - 1000},v1=${createHmac('sha256', secret).update(`${t - 1000}.${body}`).digest('hex')}`,
      secret,
      toleranceSec: 300,
    })
    assert.equal(old.ok, false)
    assert.equal(old.reason, 'stripe:timestamp-tolerance')

    const rotated = verifyStripeWebhook({
      rawBody: body,
      signatureHeader: `t=${t},v1=${v1}`,
      secret: ['whsec_new_secret_xxxxxxxxxxxx', secret],
    })
    assert.equal(rotated.ok, true)
  })

  it('verifies Razorpay and dedups event id', () => {
    const secret = 'rzp_webhook_secret_123456789012'
    const body = '{"event":"payment.captured"}'
    const sig = createHmac('sha256', secret).update(body).digest('hex')
    const ok = verifyRazorpayWebhook({
      rawBody: body,
      signatureHeader: sig,
      secret,
      eventId: 'evt_abc',
    })
    assert.equal(ok.ok, true)
    const store = new PaymentEventStore()
    assert.equal(store.isDuplicate('evt_abc'), false)
    store.markProcessed('evt_abc')
    assert.equal(store.isDuplicate('evt_abc'), true)
    store.dispose()
  })

  it('verifies Cashfree base64 HMAC of timestamp+body', () => {
    const secret = 'cf_client_secret_12345678901234'
    const body = '{"type":"PAYMENT_SUCCESS"}'
    const ts = String(Date.now())
    const sig = createHmac('sha256', secret).update(ts + body).digest('base64')
    const ok = verifyCashfreeWebhook({
      rawBody: body,
      signatureHeader: sig,
      timestampHeader: ts,
      secret,
      idempotencyKey: 'idem-1',
    })
    assert.equal(ok.ok, true)
  })

  it('never challenges or bans gateway webhook paths', async () => {
    const g = createGatekeeper({
      secret: SECRET,
      logging: { enabled: false },
      payments: {
        stripe: {
          webhookPaths: ['/webhooks/stripe'],
          callbackPaths: ['/payments/stripe/return'],
          orderPaths: ['/api/create-intent'],
        },
      },
      ban: { decoyHits: 1 },
    })
    // Even with automation UA, webhook is allowed
    const d = await g.decide(
      new Request('https://example.com/webhooks/stripe', {
        method: 'POST',
        headers: { 'user-agent': 'Stripe/1.0', accept: '*/*' },
      }),
      { ip: '203.0.113.90' },
    )
    assert.equal(d.action, 'allow')
    assert.ok(d.reasons.includes('payments:gateway-path'))
    await g.dispose()
  })
})
