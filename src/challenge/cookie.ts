import {
  hmacSha256Base64Url,
  randomId,
  safeEqualStr,
  sha256Base64Url,
} from '../utils/crypto.js'
import { ipBindPrefix } from '../utils/ip.js'
import { headerValue } from '../utils/headers.js'

const VERSION = '1'

export interface ClearancePayload {
  exp: number
  uaHash: string
  ipPrefix: string
  id: string
}

export function hashUserAgent(ua: string | null): string {
  return sha256Base64Url(ua ?? '')
}

export function createClearanceCookie(options: {
  secrets: Buffer[]
  name: string
  ttlMs: number
  userAgent: string | null
  ip: string | null
  bindIpPrefix: boolean
  /** When true (http://localhost), omit Secure and __Host- constraints. */
  insecureLocal?: boolean
}): { headerValue: string; token: string; id: string } {
  const exp = Date.now() + options.ttlMs
  const uaHash = hashUserAgent(options.userAgent)
  const ipPrefix = options.bindIpPrefix ? ipBindPrefix(options.ip) : '-'
  const id = randomId(12)
  const body = `${VERSION}.${exp}.${uaHash}.${ipPrefix}.${id}`
  const sig = hmacSha256Base64Url(options.secrets[0]!, body)
  const token = `${body}.${sig}`

  const name = options.insecureLocal
    ? options.name.replace(/^__Host-/, 'gk_')
    : options.name

  const parts = [
    `${name}=${token}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    `Max-Age=${Math.floor(options.ttlMs / 1000)}`,
  ]
  if (!options.insecureLocal) {
    parts.push('Secure')
  }

  return { headerValue: parts.join('; '), token, id }
}

/**
 * Read a cookie. Duplicate names → reject. Oversized → reject.
 */
export function readClearanceCookie(
  headers: Record<string, string | string[] | undefined>,
  name: string,
  insecureLocal: boolean,
  maxTokenBytes = 512,
): { ok: true; token: string } | { ok: false; reason: string } {
  const raw = headerValue(headers, 'cookie')
  if (!raw) return { ok: false, reason: 'cookie:missing' }

  const names = insecureLocal
    ? [name, name.replace(/^__Host-/, 'gk_')]
    : [name]

  const values: string[] = []
  for (const part of raw.split(';')) {
    const idx = part.indexOf('=')
    if (idx === -1) continue
    const k = part.slice(0, idx).trim()
    if (!names.includes(k)) continue
    values.push(part.slice(idx + 1).trim())
  }
  if (values.length === 0) return { ok: false, reason: 'cookie:missing' }
  if (values.length > 1) return { ok: false, reason: 'cookie:duplicate' }
  const token = values[0]!
  if (token.length > maxTokenBytes) {
    return { ok: false, reason: 'cookie:oversized' }
  }
  return { ok: true, token }
}

/**
 * Validate clearance. A valid cookie ONLY skips the challenge —
 * never rate limits, honeypots, or bans.
 */
export function validateClearance(options: {
  token: string | null
  secrets: Buffer[]
  userAgent: string | null
  ip: string | null
  bindIpPrefix: boolean
}): { valid: boolean; reason?: string; id?: string } {
  if (!options.token) return { valid: false, reason: 'cookie:missing' }
  const parts = options.token.split('.')
  // v1: 5 parts (legacy without id) or 6 parts (with id)
  if (parts.length !== 5 && parts.length !== 6) {
    return { valid: false, reason: 'cookie:format' }
  }
  const ver = parts[0]!
  const expStr = parts[1]!
  const uaHash = parts[2]!
  const ipPrefix = parts[3]!
  const id = parts.length === 6 ? parts[4]! : ''
  const sig = parts.length === 6 ? parts[5]! : parts[4]!
  if (ver !== VERSION) return { valid: false, reason: 'cookie:version' }
  const exp = Number(expStr)
  if (!Number.isFinite(exp) || Date.now() > exp) {
    return { valid: false, reason: 'cookie:expired' }
  }

  const body =
    parts.length === 6
      ? `${ver}.${expStr}.${uaHash}.${ipPrefix}.${id}`
      : `${ver}.${expStr}.${uaHash}.${ipPrefix}`
  let sigOk = false
  for (const secret of options.secrets) {
    const expected = hmacSha256Base64Url(secret, body)
    if (safeEqualStr(expected, sig)) {
      sigOk = true
      break
    }
  }
  if (!sigOk) return { valid: false, reason: 'cookie:bad-sig' }

  if (!safeEqualStr(uaHash, hashUserAgent(options.userAgent))) {
    return { valid: false, reason: 'cookie:ua-mismatch' }
  }

  if (options.bindIpPrefix) {
    const expectedPrefix = ipBindPrefix(options.ip)
    if (ipPrefix !== expectedPrefix) {
      return { valid: false, reason: 'cookie:ip-mismatch' }
    }
  }

  return { valid: true, id: id || undefined }
}

export function isInsecureLocalhost(host: string | null, protocolHint?: string | null): boolean {
  if (!host) return false
  const h = host.toLowerCase().split(':')[0]
  if (h !== 'localhost' && h !== '127.0.0.1' && h !== '::1') return false
  if (protocolHint && protocolHint === 'https:') return false
  return true
}
