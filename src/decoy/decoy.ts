/**
 * Decoy response for repeat high-confidence attackers.
 *
 * Intentionally invalid bcrypt-like string that authenticates nowhere.
 * Never derived from real data, secrets, or real account hash formats in use.
 */
export const DECOY_JSON =
  '{"user":"a_b","password":"$2b$10$INVALID.DECOY.NOT.A.REAL.HASH"}'

export const DECOY_HEADERS: Record<string, string> = {
  'Content-Type': 'application/json; charset=utf-8',
  'Cache-Control': 'no-store',
  'X-Content-Type-Options': 'nosniff',
}

export function decoyResponse(): {
  status: number
  body: string
  headers: Record<string, string>
} {
  return {
    status: 200,
    body: DECOY_JSON,
    headers: { ...DECOY_HEADERS },
  }
}
