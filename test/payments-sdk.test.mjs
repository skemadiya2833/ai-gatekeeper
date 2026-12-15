import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import {
  verifyStripeWebhook,
  verifyRazorpayWebhook,
  verifyCashfreeWebhook,
} from '../dist/payments.mjs'

/**
 * Cross-check helpers against the same algorithms the official SDKs document.
 * Stripe: signed payload = `${t}.${rawBody}` HMAC-SHA256 hex (docs.stripe.com/webhooks).
 * We also compare to stripe package generateTestHeaderString when available.
 * No sandbox keys were provided — live webhook replay is SKIPPED.
 */
describe('payments vs official SDK algorithms', () => {
  it('matches Stripe SDK test header when stripe package is installed', async () => {
    let Stripe
    try {
      Stripe = (await import('stripe')).default
    } catch {
      console.log('SKIP: stripe package not installed — algorithm self-check only')
      const secret = 'whsec_test_secret_abcdefghijklmnop'
      const body = '{"id":"evt_test"}'
      const t = Math.floor(Date.now() / 1000)
      const v1 = createHmac('sha256', secret).update(`${t}.${body}`).digest('hex')
      const r = verifyStripeWebhook({
        rawBody: body,
        signatureHeader: `t=${t},v1=${v1}`,
        secret,
      })
      assert.equal(r.ok, true)
      return
    }
    const secret = 'whsec_test_secret_abcdefghijklmnop'
    const body = JSON.stringify({ id: 'evt_test', object: 'event' })
    const header = Stripe.webhooks.generateTestHeaderString({
      payload: body,
      secret,
    })
    const r = verifyStripeWebhook({
      rawBody: body,
      signatureHeader: header,
      secret,
    })
    assert.equal(r.ok, true, `Stripe SDK header failed: ${r.ok === false ? r.reason : ''}`)

    // Tampered body must fail both
    const bad = verifyStripeWebhook({
      rawBody: body + ' ',
      signatureHeader: header,
      secret,
    })
    assert.equal(bad.ok, false)
  })

  it('Razorpay algorithm matches documented HMAC hex of raw body', () => {
    const secret = 'rzp_test_webhook_secret_value_xx'
    const body = '{"entity":"event","event":"payment.captured"}'
    const sig = createHmac('sha256', secret).update(body).digest('hex')
    assert.equal(
      verifyRazorpayWebhook({
        rawBody: body,
        signatureHeader: sig,
        secret,
      }).ok,
      true,
    )
  })

  it('Cashfree algorithm matches documented Base64(HMAC(timestamp+rawBody))', () => {
    const secret = 'cf_test_client_secret_value_xxx'
    const body = '{"data":{}}'
    const ts = String(Date.now())
    const sig = createHmac('sha256', secret).update(ts + body).digest('base64')
    assert.equal(
      verifyCashfreeWebhook({
        rawBody: body,
        signatureHeader: sig,
        timestampHeader: ts,
        secret,
      }).ok,
      true,
    )
  })

  it('real sandbox webhooks when STRIPE_WEBHOOK_SECRET + STRIPE_TEST_PAYLOAD set', async () => {
    const secret = process.env.STRIPE_WEBHOOK_SECRET
    const payload = process.env.STRIPE_TEST_PAYLOAD
    const header = process.env.STRIPE_TEST_SIGNATURE
    if (!secret || !payload) {
      console.log(
        'SKIP: set STRIPE_WEBHOOK_SECRET and STRIPE_TEST_PAYLOAD (optional STRIPE_TEST_SIGNATURE) for live sandbox verify',
      )
      return
    }
    const { verifyStripeWebhook } = await import('../dist/payments.mjs')
    if (header) {
      const r = verifyStripeWebhook({
        rawBody: payload,
        signatureHeader: header,
        secret,
      })
      assert.equal(r.ok, true, r.ok === false ? r.reason : '')
    } else {
      // Generate with official SDK then verify
      const Stripe = (await import('stripe')).default
      const sig = Stripe.webhooks.generateTestHeaderString({
        payload,
        secret,
      })
      assert.equal(
        verifyStripeWebhook({
          rawBody: payload,
          signatureHeader: sig,
          secret,
        }).ok,
        true,
      )
    }
  })
})
