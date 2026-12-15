import type { StorageAdapter } from '../types.js'

export interface RedisLikeClient {
  get(key: string): Promise<string | null>
  set(
    key: string,
    value: string,
    mode: 'PX',
    ttl: number,
    nx?: 'NX',
  ): Promise<unknown>
  incr(key: string): Promise<number>
  pexpire(key: string, ttl: number): Promise<unknown>
  zadd(key: string, score: number, member: string): Promise<unknown>
  zcount(key: string, min: number | string, max: number | string): Promise<number>
  zremrangebyscore(key: string, min: number | string, max: number | string): Promise<unknown>
}

export interface RedisStorageOptions {
  client: RedisLikeClient
  keyPrefix?: string
  /** Per-operation timeout in ms. */
  timeoutMs?: number
  /** Failures before opening the circuit. */
  failureThreshold?: number
  /** How long the circuit stays open. */
  coolDownMs?: number
  /** Fallback adapter when Redis is unavailable. */
  fallback: StorageAdapter
}

/**
 * Optional Redis-backed storage with timeout and circuit breaker.
 * Falls back to the provided in-memory adapter when Redis fails.
 * The caller supplies a Redis-compatible client; this package has zero runtime deps.
 */
export class RedisStorageAdapter implements StorageAdapter {
  private readonly client: RedisLikeClient
  private readonly prefix: string
  private readonly timeoutMs: number
  private readonly failureThreshold: number
  private readonly coolDownMs: number
  private readonly fallback: StorageAdapter
  private failures = 0
  private openUntil = 0

  constructor(options: RedisStorageOptions) {
    this.client = options.client
    this.prefix = options.keyPrefix ?? 'gk:'
    this.timeoutMs = options.timeoutMs ?? 50
    this.failureThreshold = options.failureThreshold ?? 5
    this.coolDownMs = options.coolDownMs ?? 10_000
    this.fallback = options.fallback
  }

  async get(namespace: string, key: string): Promise<string | null> {
    return this.withFallback(
      () => this.client.get(this.k(namespace, key)),
      () => this.fallback.get(namespace, key),
    )
  }

  async set(
    namespace: string,
    key: string,
    value: string,
    ttlMs: number,
  ): Promise<void> {
    await this.withFallback(
      async () => {
        await this.client.set(this.k(namespace, key), value, 'PX', ttlMs)
      },
      () => this.fallback.set(namespace, key, value, ttlMs),
    )
  }

  async setIfAbsent(
    namespace: string,
    key: string,
    value: string,
    ttlMs: number,
  ): Promise<boolean> {
    return this.withFallback(
      async () => {
        const r = await this.client.set(
          this.k(namespace, key),
          value,
          'PX',
          ttlMs,
          'NX',
        )
        return r === 'OK' || r === true || r === 1
      },
      async () => {
        if (this.fallback.setIfAbsent) {
          return this.fallback.setIfAbsent(namespace, key, value, ttlMs)
        }
        const existing = await this.fallback.get(namespace, key)
        if (existing !== null) return false
        await this.fallback.set(namespace, key, value, ttlMs)
        return true
      },
    )
  }

  async incr(namespace: string, key: string, ttlMs: number): Promise<number> {
    return this.withFallback(
      async () => {
        const full = this.k(namespace, key)
        const n = await this.client.incr(full)
        await this.client.pexpire(full, ttlMs)
        return n
      },
      () => this.fallback.incr(namespace, key, ttlMs),
    )
  }

  async zadd(
    namespace: string,
    key: string,
    score: number,
    member: string,
    ttlMs: number,
  ): Promise<void> {
    await this.withFallback(
      async () => {
        const full = this.k(namespace, key)
        await this.client.zadd(full, score, member)
        await this.client.pexpire(full, ttlMs)
      },
      () => this.fallback.zadd(namespace, key, score, member, ttlMs),
    )
  }

  async zcount(
    namespace: string,
    key: string,
    min: number,
    max: number,
  ): Promise<number> {
    return this.withFallback(
      () => this.client.zcount(this.k(namespace, key), min, max),
      () => this.fallback.zcount(namespace, key, min, max),
    )
  }

  async zremrangebyscore(
    namespace: string,
    key: string,
    min: number,
    max: number,
  ): Promise<void> {
    await this.withFallback(
      async () => {
        await this.client.zremrangebyscore(this.k(namespace, key), min, max)
      },
      () => this.fallback.zremrangebyscore(namespace, key, min, max),
    )
  }

  private k(namespace: string, key: string): string {
    return `${this.prefix}${namespace}:${key}`
  }

  private circuitOpen(): boolean {
    return Date.now() < this.openUntil
  }

  private recordFailure(): void {
    this.failures++
    if (this.failures >= this.failureThreshold) {
      this.openUntil = Date.now() + this.coolDownMs
      this.failures = 0
    }
  }

  private recordSuccess(): void {
    this.failures = 0
  }

  private async withFallback<T>(
    primary: () => Promise<T>,
    fallback: () => Promise<T>,
  ): Promise<T> {
    if (this.circuitOpen()) return fallback()
    try {
      const result = await Promise.race([
        primary(),
        new Promise<never>((_, reject) => {
          const t = setTimeout(
            () => reject(new Error('redis-timeout')),
            this.timeoutMs,
          )
          t.unref()
        }),
      ])
      this.recordSuccess()
      return result
    } catch {
      this.recordFailure()
      return fallback()
    }
  }
}

/** Simple in-memory StorageAdapter used as Redis fallback / tests. */
export class MemoryStorageAdapter implements StorageAdapter {
  private readonly data = new Map<string, { value: string; exp: number }>()
  private readonly counters = new Map<string, { n: number; exp: number }>()
  private readonly zsets = new Map<string, { members: Map<string, number>; exp: number }>()

  async get(namespace: string, key: string): Promise<string | null> {
    const e = this.data.get(`${namespace}:${key}`)
    if (!e || Date.now() > e.exp) return null
    return e.value
  }

  async set(
    namespace: string,
    key: string,
    value: string,
    ttlMs: number,
  ): Promise<void> {
    this.data.set(`${namespace}:${key}`, { value, exp: Date.now() + ttlMs })
  }

  async setIfAbsent(
    namespace: string,
    key: string,
    value: string,
    ttlMs: number,
  ): Promise<boolean> {
    const k = `${namespace}:${key}`
    const e = this.data.get(k)
    if (e && Date.now() <= e.exp) return false
    this.data.set(k, { value, exp: Date.now() + ttlMs })
    return true
  }

  async incr(namespace: string, key: string, ttlMs: number): Promise<number> {
    const k = `${namespace}:${key}`
    const cur = this.counters.get(k)
    const now = Date.now()
    if (!cur || now > cur.exp) {
      this.counters.set(k, { n: 1, exp: now + ttlMs })
      return 1
    }
    cur.n++
    cur.exp = now + ttlMs
    return cur.n
  }

  async zadd(
    namespace: string,
    key: string,
    score: number,
    member: string,
    ttlMs: number,
  ): Promise<void> {
    const k = `${namespace}:${key}`
    let z = this.zsets.get(k)
    if (!z || Date.now() > z.exp) {
      z = { members: new Map(), exp: Date.now() + ttlMs }
      this.zsets.set(k, z)
    }
    z.members.set(member, score)
    z.exp = Date.now() + ttlMs
  }

  async zcount(
    namespace: string,
    key: string,
    min: number,
    max: number,
  ): Promise<number> {
    const z = this.zsets.get(`${namespace}:${key}`)
    if (!z || Date.now() > z.exp) return 0
    let n = 0
    for (const score of z.members.values()) {
      if (score >= min && score <= max) n++
    }
    return n
  }

  async zremrangebyscore(
    namespace: string,
    key: string,
    min: number,
    max: number,
  ): Promise<void> {
    const z = this.zsets.get(`${namespace}:${key}`)
    if (!z) return
    for (const [m, score] of z.members) {
      if (score >= min && score <= max) z.members.delete(m)
    }
  }
}
