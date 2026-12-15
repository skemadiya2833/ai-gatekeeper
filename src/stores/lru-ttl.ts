import { unrefTimer } from '../utils/safe.js'

interface Entry<V> {
  value: V
  expiresAt: number
}

/**
 * Fixed-capacity LRU with per-entry TTL.
 * Evicts least-recently-used when at capacity; expired entries are dropped on access.
 */
export class LruTtlStore<V> {
  private readonly map = new Map<string, Entry<V>>()
  private readonly capacity: number
  private readonly defaultTtlMs: number
  private readonly maxKeyLen: number
  private cleaner: NodeJS.Timeout | null = null

  constructor(options: {
    capacity: number
    defaultTtlMs: number
    maxKeyLen?: number
    sweepIntervalMs?: number
  }) {
    this.capacity = Math.max(1, options.capacity)
    this.defaultTtlMs = Math.max(1, options.defaultTtlMs)
    this.maxKeyLen = options.maxKeyLen ?? 256
    const sweep = options.sweepIntervalMs ?? 60_000
    this.cleaner = unrefTimer(
      setInterval(() => this.sweep(), sweep),
    )
  }

  get size(): number {
    return this.map.size
  }

  get(key: string): V | undefined {
    const k = this.capKey(key)
    const e = this.map.get(k)
    if (!e) return undefined
    if (Date.now() > e.expiresAt) {
      this.map.delete(k)
      return undefined
    }
    // refresh LRU order
    this.map.delete(k)
    this.map.set(k, e)
    return e.value
  }

  set(key: string, value: V, ttlMs?: number): void {
    const k = this.capKey(key)
    const expiresAt = Date.now() + (ttlMs ?? this.defaultTtlMs)
    if (this.map.has(k)) this.map.delete(k)
    this.map.set(k, { value, expiresAt })
    this.evict()
  }

  has(key: string): boolean {
    return this.get(key) !== undefined
  }

  /**
   * Atomic check-and-set for single-threaded redeem races across concurrent
   * async handlers that await before redeeming.
   */
  setIfAbsent(key: string, value: V, ttlMs?: number): boolean {
    const k = this.capKey(key)
    const e = this.map.get(k)
    if (e && Date.now() <= e.expiresAt) return false
    const expiresAt = Date.now() + (ttlMs ?? this.defaultTtlMs)
    if (this.map.has(k)) this.map.delete(k)
    this.map.set(k, { value, expiresAt })
    this.evict()
    return true
  }

  delete(key: string): void {
    this.map.delete(this.capKey(key))
  }

  clear(): void {
    this.map.clear()
  }

  dispose(): void {
    if (this.cleaner) {
      clearInterval(this.cleaner)
      this.cleaner = null
    }
    this.map.clear()
  }

  private capKey(key: string): string {
    return key.length > this.maxKeyLen ? key.slice(0, this.maxKeyLen) : key
  }

  private evict(): void {
    while (this.map.size > this.capacity) {
      const oldest = this.map.keys().next().value
      if (oldest === undefined) break
      this.map.delete(oldest)
    }
  }

  private sweep(): void {
    const now = Date.now()
    for (const [k, e] of this.map) {
      if (now > e.expiresAt) this.map.delete(k)
    }
  }
}

/** Fixed-size circular timestamp buffer for sliding-window rate limits. */
export class TimestampBuffer {
  private readonly buf: number[]
  private readonly capacity: number
  private head = 0
  private len = 0

  constructor(capacity: number) {
    this.capacity = Math.max(1, capacity)
    this.buf = new Array(this.capacity).fill(0)
  }

  push(ts: number): void {
    this.buf[this.head] = ts
    this.head = (this.head + 1) % this.capacity
    if (this.len < this.capacity) this.len++
  }

  countSince(since: number): number {
    let n = 0
    for (let i = 0; i < this.len; i++) {
      const idx = (this.head - 1 - i + this.capacity * 2) % this.capacity
      const t = this.buf[idx]!
      if (t >= since) n++
      else break
    }
    return n
  }

  /** Coefficient of variation of inter-arrival times in the window (supporting signal). */
  timingCv(since: number): number | null {
    const times: number[] = []
    for (let i = 0; i < this.len; i++) {
      const idx = (this.head - 1 - i + this.capacity * 2) % this.capacity
      const t = this.buf[idx]!
      if (t >= since) times.push(t)
      else break
    }
    times.reverse()
    if (times.length < 5) return null
    const gaps: number[] = []
    for (let i = 1; i < times.length; i++) {
      gaps.push(times[i]! - times[i - 1]!)
    }
    const mean = gaps.reduce((a, b) => a + b, 0) / gaps.length
    if (mean <= 0) return null
    const variance =
      gaps.reduce((a, b) => a + (b - mean) ** 2, 0) / gaps.length
    return Math.sqrt(variance) / mean
  }
}
