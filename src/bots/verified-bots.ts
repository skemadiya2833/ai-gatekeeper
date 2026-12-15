import { promises as dns } from 'node:dns'
import { isIP } from 'node:net'
import type { MemoryState } from '../stores/memory.js'
import { normalizeIp } from '../utils/ip.js'

/**
 * Verified search bots: reverse DNS + forward confirmation.
 * UA alone proves nothing. Failed verification => treat as ordinary client.
 * DNS timeout must never ban.
 */

export interface VerifiedBotRule {
  /** UA token that triggers verification attempt. */
  uaToken: string
  /** Allowed reverse-DNS suffix labels (matched on label boundary). */
  dnsSuffixes: string[]
}

export const DEFAULT_VERIFIED_BOTS: readonly VerifiedBotRule[] = [
  {
    uaToken: 'Googlebot',
    dnsSuffixes: ['.googlebot.com', '.google.com'],
  },
  {
    uaToken: 'bingbot',
    dnsSuffixes: ['.search.msn.com'],
  },
  {
    uaToken: 'Applebot',
    dnsSuffixes: ['.applebot.apple.com'],
  },
  {
    uaToken: 'DuckDuckBot',
    dnsSuffixes: ['.duckduckgo.com'],
  },
]

const MAX_CONCURRENT = 4
let inFlight = 0
const queue: Array<() => void> = []

async function withConcurrency<T>(fn: () => Promise<T>): Promise<T> {
  if (inFlight >= MAX_CONCURRENT) {
    await new Promise<void>((resolve) => queue.push(resolve))
  }
  inFlight++
  try {
    return await fn()
  } finally {
    inFlight--
    const next = queue.shift()
    if (next) next()
  }
}

function withTimeout<T>(p: Promise<T>, ms: number): Promise<T> {
  return new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error('dns-timeout')), ms)
    t.unref()
    p.then(
      (v) => {
        clearTimeout(t)
        resolve(v)
      },
      (e) => {
        clearTimeout(t)
        reject(e)
      },
    )
  })
}

/** Suffix match on DNS label boundary. */
export function hostnameMatchesSuffix(hostname: string, suffix: string): boolean {
  const h = hostname.toLowerCase().replace(/\.$/, '')
  const s = suffix.toLowerCase()
  if (h === s.replace(/^\./, '')) return true
  if (s.startsWith('.')) return h.endsWith(s)
  return h === s || h.endsWith(`.${s}`)
}

export async function verifySearchBot(options: {
  ip: string | null
  userAgent: string | null
  state: MemoryState
  rules?: readonly VerifiedBotRule[]
  timeoutMs?: number
}): Promise<'verified' | 'ordinary' | 'skipped'> {
  const ip = normalizeIp(options.ip)
  const ua = options.userAgent
  if (!ip || !ua || isIP(ip) === 0) return 'skipped'

  const rules = options.rules ?? DEFAULT_VERIFIED_BOTS
  const rule = rules.find((r) => ua.includes(r.uaToken))
  if (!rule) return 'skipped'

  const cacheKey = `${ip}|${rule.uaToken}`
  if (options.state.dnsPositive.has(cacheKey)) return 'verified'
  if (options.state.dnsNegative.has(cacheKey)) return 'ordinary'

  const timeoutMs = options.timeoutMs ?? 500

  try {
    const ok = await withConcurrency(async () => {
      const hostnames = await withTimeout(dns.reverse(ip), timeoutMs)
      let matchedHost: string | null = null
      for (const host of hostnames) {
        for (const suf of rule.dnsSuffixes) {
          if (hostnameMatchesSuffix(host, suf)) {
            matchedHost = host
            break
          }
        }
        if (matchedHost) break
      }
      if (!matchedHost) return false

      const forwards = await withTimeout(dns.lookup(matchedHost, { all: true }), timeoutMs)
      return forwards.some((f) => normalizeIp(f.address) === ip)
    })

    if (ok) {
      options.state.dnsPositive.set(cacheKey, true)
      return 'verified'
    }
    options.state.dnsNegative.set(cacheKey, true)
    return 'ordinary'
  } catch {
    // Timeout or DNS error: treat as ordinary, never ban.
    return 'ordinary'
  }
}
