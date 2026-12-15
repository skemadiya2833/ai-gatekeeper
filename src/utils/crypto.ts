import {
  createHmac,
  createHash,
  randomBytes,
  timingSafeEqual,
  webcrypto,
} from 'node:crypto'

const subtle = webcrypto.subtle

export function randomId(bytes = 16): string {
  return randomBytes(bytes).toString('base64url')
}

export function sha256Hex(data: string | Buffer): string {
  return createHash('sha256').update(data).digest('hex')
}

export function sha256Base64Url(data: string | Buffer): string {
  return createHash('sha256').update(data).digest('base64url')
}

export function hmacSha256(
  secret: Buffer,
  message: string,
): Buffer {
  return createHmac('sha256', secret).update(message).digest()
}

export function hmacSha256Base64Url(secret: Buffer, message: string): string {
  return createHmac('sha256', secret).update(message).digest('base64url')
}

export function safeEqualStr(a: string, b: string): boolean {
  const ba = Buffer.from(a)
  const bb = Buffer.from(b)
  if (ba.length !== bb.length) {
    // Constant-ish compare against self to avoid early return timing oracle on length alone
    timingSafeEqual(ba, ba)
    return false
  }
  return timingSafeEqual(ba, bb)
}

export function ensureSecretBuffers(secret: string | string[]): Buffer[] {
  const list = Array.isArray(secret) ? secret : [secret]
  const out: Buffer[] = []
  for (const s of list) {
    const buf = Buffer.from(s, 'utf8')
    if (buf.length < 32) {
      throw new Error(
        '[ai-gatekeeper] secret must be at least 32 bytes (UTF-8 length).',
      )
    }
    out.push(buf)
  }
  if (out.length === 0) {
    throw new Error('[ai-gatekeeper] at least one secret is required.')
  }
  return out
}

export function generateEphemeralSecret(): string {
  return randomBytes(32).toString('base64url')
}

/** Count leading zero bits of a hex digest (SHA-256 hex = 256 bits). */
export function leadingZeroBitsHex(hex: string): number {
  let bits = 0
  for (const ch of hex) {
    const n = parseInt(ch, 16)
    if (Number.isNaN(n)) return bits
    if (n === 0) {
      bits += 4
      continue
    }
    if (n < 2) bits += 3
    else if (n < 4) bits += 2
    else if (n < 8) bits += 1
    return bits
  }
  return bits
}

export async function sha256HexSubtle(data: string): Promise<string> {
  const enc = new TextEncoder().encode(data)
  const dig = await subtle.digest('SHA-256', enc)
  return Buffer.from(dig).toString('hex')
}

export { subtle }
