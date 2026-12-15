/**
 * Payment gateway signature helpers and event deduplication.
 * Call these inside your webhook route with the EXACT raw body bytes,
 * before JSON parsing. Official gateway SDKs remain the recommended alternative.
 */
export {
  verifyStripeWebhook,
  verifyRazorpayWebhook,
  verifyCashfreeWebhook,
  PaymentEventStore,
  type StripeVerifyOptions,
  type StripeVerifyResult,
  type RazorpayVerifyOptions,
  type RazorpayVerifyResult,
  type CashfreeVerifyOptions,
  type CashfreeVerifyResult,
} from './payments/index.js'
