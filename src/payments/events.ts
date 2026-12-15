import { LruTtlStore } from '../stores/lru-ttl.js'

/**
 * In-memory payment event deduplication.
 * Lost on restart — production should also use a database unique constraint.
 */
export class PaymentEventStore {
  private readonly seen: LruTtlStore<true>

  constructor(capacity = 20_000) {
    this.seen = new LruTtlStore({ capacity, defaultTtlMs: 7 * 24 * 60 * 60_000 })
  }

  /** Returns true if this id was already marked processed. */
  isDuplicate(id: string): boolean {
    return this.seen.has(id)
  }

  /** Mark processed only after successful handling. */
  markProcessed(id: string, ttlMs = 7 * 24 * 60 * 60_000): void {
    this.seen.set(id, true, ttlMs)
  }

  dispose(): void {
    this.seen.dispose()
  }
}
