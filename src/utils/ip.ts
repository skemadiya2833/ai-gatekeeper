import { isIP } from 'node:net'

/** Normalize IPv4-mapped IPv6 (::ffff:a.b.c.d) to IPv4. */
export function normalizeIp(ip: string | null | undefined): string | null {
  if (!ip) return null
  let s = ip.trim().toLowerCase()
  if (s.startsWith('[') && s.endsWith(']')) {
    s = s.slice(1, -1)
  }
  const zone = s.indexOf('%')
  if (zone !== -1) s = s.slice(0, zone)
  if (s.startsWith('::ffff:')) {
    const v4 = s.slice(7)
    if (isIP(v4) === 4) return v4
  }
  const ver = isIP(s)
  if (ver === 0) return null
  return s
}

/** Ban / rate-limit key: IPv4 as-is, IPv6 truncated to /64. */
export function ipGroupKey(ip: string | null): string | null {
  const n = normalizeIp(ip)
  if (!n) return null
  if (isIP(n) === 4) return n
  // IPv6 /64: first 4 hextets
  const expanded = expandIpv6(n)
  if (!expanded) return n
  const parts = expanded.split(':')
  return `${parts.slice(0, 4).join(':')}::/64`
}

/** Prefix used for optional cookie IP binding: IPv4 /24, IPv6 /64. */
export function ipBindPrefix(ip: string | null): string {
  const n = normalizeIp(ip)
  if (!n) return 'unknown'
  if (isIP(n) === 4) {
    const parts = n.split('.')
    return `${parts[0]}.${parts[1]}.${parts[2]}.0/24`
  }
  const expanded = expandIpv6(n)
  if (!expanded) return 'unknown'
  const parts = expanded.split(':')
  return `${parts.slice(0, 4).join(':')}::/64`
}

export function expandIpv6(ip: string): string | null {
  if (isIP(ip) !== 6) return null
  const halves = ip.split('::')
  let head = halves[0] ? halves[0].split(':') : []
  let tail = halves.length > 1 && halves[1] ? halves[1].split(':') : []
  if (halves.length > 2) return null
  const missing = 8 - (head.length + tail.length)
  if (missing < 0) return null
  const mid = Array.from({ length: missing }, () => '0')
  const full = [...head, ...mid, ...tail].map((h) => h.padStart(4, '0'))
  if (full.length !== 8) return null
  return full.join(':')
}

export function parseCidr(cidr: string): { version: 4 | 6; network: bigint; bits: number } | null {
  const [addrPart, bitsPart] = cidr.split('/')
  if (!addrPart || bitsPart === undefined) return null
  const bits = Number(bitsPart)
  if (!Number.isInteger(bits) || bits < 0) return null
  const ver = isIP(addrPart) as 0 | 4 | 6
  if (ver === 0) return null
  if (ver === 4) {
    if (bits > 32) return null
    return { version: 4, network: ipv4ToBigInt(addrPart), bits }
  }
  if (bits > 128) return null
  const exp = expandIpv6(addrPart)
  if (!exp) return null
  return { version: 6, network: ipv6ToBigInt(exp), bits }
}

export function ipInCidr(ip: string, cidr: string): boolean {
  const n = normalizeIp(ip)
  if (!n) return false
  const parsed = parseCidr(cidr)
  if (!parsed) return false
  const ver = isIP(n)
  if (ver !== parsed.version) return false
  if (ver === 4) {
    const mask = parsed.bits === 0 ? 0n : (~0n << BigInt(32 - parsed.bits)) & 0xffffffffn
    return (ipv4ToBigInt(n) & mask) === (parsed.network & mask)
  }
  const exp = expandIpv6(n)
  if (!exp) return false
  const mask =
    parsed.bits === 0
      ? 0n
      : (((1n << BigInt(parsed.bits)) - 1n) << BigInt(128 - parsed.bits)) &
        ((1n << 128n) - 1n)
  return (ipv6ToBigInt(exp) & mask) === (parsed.network & mask)
}

function ipv4ToBigInt(ip: string): bigint {
  const p = ip.split('.').map(Number)
  return (
    (BigInt(p[0]!) << 24n) |
    (BigInt(p[1]!) << 16n) |
    (BigInt(p[2]!) << 8n) |
    BigInt(p[3]!)
  )
}

function ipv6ToBigInt(expanded: string): bigint {
  let v = 0n
  for (const h of expanded.split(':')) {
    v = (v << 16n) | BigInt(parseInt(h, 16))
  }
  return v
}

/**
 * Resolve client IP from the forwarding chain.
 * Never trust X-Forwarded-For by default. When hops/proxies are configured,
 * peel from the right.
 */
export function resolveClientIp(options: {
  remoteAddress: string | null
  forwardedFor: string | null
  trustProxy: false | { hops?: number; proxies?: string[] }
  clientIpHeaderValue?: string | null
}): string | null {
  if (options.clientIpHeaderValue) {
    const first = options.clientIpHeaderValue.split(',')[0]?.trim() ?? null
    return normalizeIp(first)
  }
  const remote = normalizeIp(options.remoteAddress)
  if (!options.trustProxy) return remote

  const chain = parseForwardedChain(options.forwardedFor)
  if (chain.length === 0) return remote

  if (options.trustProxy.proxies && options.trustProxy.proxies.length > 0) {
    // Walk from the right: remote must be trusted; peel trusted hops.
    let peer = remote
    const remaining = [...chain]
    while (peer && options.trustProxy.proxies.some((c) => ipInCidr(peer!, c))) {
      const next = remaining.pop()
      if (!next) break
      peer = normalizeIp(next)
    }
    return peer
  }

  const hops = options.trustProxy.hops ?? 0
  if (hops <= 0) return remote
  // Rightmost hop is closest to us when proxies append.
  const idx = chain.length - hops
  if (idx < 0) return normalizeIp(chain[0]!)
  return normalizeIp(chain[idx]!)
}

function parseForwardedChain(header: string | null): string[] {
  if (!header) return []
  return header
    .split(',')
    .map((p) => p.trim())
    .filter(Boolean)
}
