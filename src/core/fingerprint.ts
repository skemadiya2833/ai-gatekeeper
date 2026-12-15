import type { FingerprintCategories } from '../types.js'
import { matchUserAgent } from '../bots/ua-catalog.js'
import { headerValue } from '../utils/headers.js'

export interface FingerprintResult {
  score: number
  reasons: string[]
}

/**
 * Header audit. Missing Accept-Language / Accept-Encoding / Sec-Fetch-* add a
 * small score only. Header order checks require Node rawHeaders.
 */
export function auditFingerprint(options: {
  headers: Record<string, string | string[] | undefined>
  rawHeaders?: string[]
  categories: FingerprintCategories
  missingHeaderScore: number
}): FingerprintResult {
  const reasons: string[] = []
  let score = 0

  const ua = headerValue(options.headers, 'user-agent')
  const uaHit = matchUserAgent(ua, options.categories)
  score += uaHit.score
  reasons.push(...uaHit.reasons)

  const miss = options.missingHeaderScore
  if (!headerValue(options.headers, 'accept-language')) {
    score += miss
    reasons.push('hdr:missing-accept-language')
  }
  if (!headerValue(options.headers, 'accept-encoding')) {
    score += miss
    reasons.push('hdr:missing-accept-encoding')
  }

  const hasSecFetch =
    headerValue(options.headers, 'sec-fetch-site') !== null ||
    headerValue(options.headers, 'sec-fetch-mode') !== null ||
    headerValue(options.headers, 'sec-fetch-dest') !== null
  if (!hasSecFetch) {
    score += miss
    reasons.push('hdr:missing-sec-fetch')
  }

  if (options.rawHeaders && options.rawHeaders.length > 0) {
    const orderScore = auditHeaderOrder(options.rawHeaders)
    score += orderScore.score
    reasons.push(...orderScore.reasons)
  }

  return { score, reasons }
}

/**
 * Very weak supporting signal: unusual leading header names.
 * Only used when rawHeaders exists. Never enough alone to block.
 */
function auditHeaderOrder(rawHeaders: string[]): FingerprintResult {
  const names: string[] = []
  for (let i = 0; i < rawHeaders.length; i += 2) {
    const n = rawHeaders[i]
    if (n) names.push(n.toLowerCase())
  }
  if (names.length === 0) return { score: 0, reasons: [] }

  // Common browser-ish: host near front. Pure libraries often send user-agent first.
  const hostIdx = names.indexOf('host')
  const uaIdx = names.indexOf('user-agent')
  if (uaIdx === 0 && hostIdx > 2) {
    return { score: 4, reasons: ['hdr:order-ua-before-host'] }
  }
  return { score: 0, reasons: [] }
}
