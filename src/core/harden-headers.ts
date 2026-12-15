/** Low-risk hardening headers. Never overwrite headers the app already set. */
export function hardeningHeaders(isHttps: boolean): Record<string, string> {
  const h: Record<string, string> = {
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'SAMEORIGIN',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
  }
  // HSTS over HTTPS only; no includeSubDomains by default.
  if (isHttps) {
    h['Strict-Transport-Security'] = 'max-age=31536000'
  }
  return h
}
