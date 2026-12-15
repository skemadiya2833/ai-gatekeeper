import {
  hmacSha256Base64Url,
  leadingZeroBitsHex,
  randomId,
  safeEqualStr,
  sha256Hex,
} from '../utils/crypto.js'
import { hashUserAgent } from './cookie.js'

export interface ChallengeToken {
  id: string
  salt: string
  difficulty: number
  exp: number
  uaHash: string
  sig: string
}

export function issueChallenge(options: {
  secrets: Buffer[]
  difficulty: number
  ttlMs: number
  userAgent: string | null
}): { token: string; challenge: ChallengeToken } {
  const id = randomId(16)
  const salt = randomId(16)
  const exp = Date.now() + options.ttlMs
  const uaHash = hashUserAgent(options.userAgent)
  const body = `v1.${id}.${salt}.${options.difficulty}.${exp}.${uaHash}`
  const sig = hmacSha256Base64Url(options.secrets[0]!, body)
  const token = `${body}.${sig}`
  return {
    token,
    challenge: {
      id,
      salt,
      difficulty: options.difficulty,
      exp,
      uaHash,
      sig,
    },
  }
}

export function parseChallengeToken(
  token: string,
  secrets: Buffer[],
): { ok: true; challenge: ChallengeToken } | { ok: false; reason: string } {
  const parts = token.split('.')
  if (parts.length !== 7) return { ok: false, reason: 'challenge:format' }
  const [ver, id, salt, diffStr, expStr, uaHash, sig] = parts
  if (ver !== 'v1') return { ok: false, reason: 'challenge:version' }
  const difficulty = Number(diffStr)
  const exp = Number(expStr)
  if (!Number.isInteger(difficulty) || difficulty < 1 || difficulty > 28) {
    return { ok: false, reason: 'challenge:difficulty' }
  }
  if (!Number.isFinite(exp) || Date.now() > exp) {
    return { ok: false, reason: 'challenge:expired' }
  }
  const body = `${ver}.${id}.${salt}.${diffStr}.${expStr}.${uaHash}`
  let sigOk = false
  for (const secret of secrets) {
    const expected = hmacSha256Base64Url(secret, body)
    if (safeEqualStr(expected, sig!)) {
      sigOk = true
      break
    }
  }
  if (!sigOk) return { ok: false, reason: 'challenge:bad-sig' }
  return {
    ok: true,
    challenge: {
      id: id!,
      salt: salt!,
      difficulty,
      exp,
      uaHash: uaHash!,
      sig: sig!,
    },
  }
}

export function verifySolution(options: {
  challenge: ChallengeToken
  nonce: string
  userAgent: string | null
}): { ok: true } | { ok: false; reason: string } {
  if (!safeEqualStr(options.challenge.uaHash, hashUserAgent(options.userAgent))) {
    return { ok: false, reason: 'challenge:ua-mismatch' }
  }
  if (!/^[a-zA-Z0-9_-]{1,64}$/.test(options.nonce)) {
    return { ok: false, reason: 'challenge:nonce-format' }
  }
  const digest = sha256Hex(`${options.challenge.salt}:${options.nonce}`)
  const zeros = leadingZeroBitsHex(digest)
  if (zeros < options.challenge.difficulty) {
    return { ok: false, reason: 'challenge:insufficient-work' }
  }
  return { ok: true }
}

/** Same-origin relative return path only. */
export function sanitizeReturnPath(raw: unknown): string {
  if (typeof raw !== 'string' || raw.length === 0 || raw.length > 2048) return '/'
  if (!raw.startsWith('/')) return '/'
  if (raw.startsWith('//')) return '/'
  if (raw.includes('\\')) return '/'
  if (raw.includes('://')) return '/'
  if (raw.includes('\0') || /[\r\n\x1b]/.test(raw)) return '/'
  let decoded = raw
  try {
    decoded = decodeURIComponent(raw)
  } catch {
    return '/'
  }
  if (decoded.startsWith('//') || decoded.includes('\\') || decoded.includes('://')) {
    return '/'
  }
  try {
    const u = new URL(decoded, 'http://gatekeeper.local')
    if (u.origin !== 'http://gatekeeper.local') return '/'
    if (u.pathname.startsWith('//')) return '/'
    return `${u.pathname}${u.search}`
  } catch {
    return '/'
  }
}

/** Server-side solver for tests/benchmarks. */
export function solvePow(salt: string, difficulty: number): string {
  let nonce = 0
  for (;;) {
    const n = nonce.toString(36)
    const digest = sha256Hex(`${salt}:${n}`)
    if (leadingZeroBitsHex(digest) >= difficulty) return n
    nonce++
  }
}
