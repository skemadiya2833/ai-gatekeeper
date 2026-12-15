import { LruTtlStore, TimestampBuffer } from './lru-ttl.js'
import { capString } from '../utils/safe.js'

export interface BanRecord {
  until: number
  level: number
  hits: number
}

export interface HoneypotRecord {
  timestamps: number[]
}

export interface TrackingRecord {
  buffer: TimestampBuffer
  scoreBoost: number
}

/**
 * Separate fixed-capacity stores so a flood of new IPs cannot evict active bans
 * or redeemed challenge ids.
 */
export class MemoryState {
  readonly tracking: LruTtlStore<TrackingRecord>
  readonly bans: LruTtlStore<BanRecord>
  readonly redeemed: LruTtlStore<true>
  readonly honeypots: LruTtlStore<HoneypotRecord>
  readonly dnsPositive: LruTtlStore<true>
  readonly dnsNegative: LruTtlStore<true>
  readonly rateVerify: LruTtlStore<TimestampBuffer>

  constructor(options?: {
    trackingCapacity?: number
    banCapacity?: number
    redeemedCapacity?: number
    honeypotCapacity?: number
    dnsCapacity?: number
  }) {
    const trackingCapacity = options?.trackingCapacity ?? 50_000
    const banCapacity = options?.banCapacity ?? 20_000
    const redeemedCapacity = options?.redeemedCapacity ?? 20_000
    const honeypotCapacity = options?.honeypotCapacity ?? 10_000
    const dnsCapacity = options?.dnsCapacity ?? 5_000

    this.tracking = new LruTtlStore({ capacity: trackingCapacity, defaultTtlMs: 15 * 60_000 })
    this.bans = new LruTtlStore({ capacity: banCapacity, defaultTtlMs: 24 * 60 * 60_000 })
    this.redeemed = new LruTtlStore({ capacity: redeemedCapacity, defaultTtlMs: 10 * 60_000 })
    this.honeypots = new LruTtlStore({ capacity: honeypotCapacity, defaultTtlMs: 30 * 60_000 })
    this.dnsPositive = new LruTtlStore({ capacity: dnsCapacity, defaultTtlMs: 12 * 60 * 60_000 })
    this.dnsNegative = new LruTtlStore({ capacity: dnsCapacity, defaultTtlMs: 30 * 60_000 })
    this.rateVerify = new LruTtlStore({ capacity: 10_000, defaultTtlMs: 5 * 60_000 })
  }

  getOrCreateTracking(key: string, bufferSize: number): TrackingRecord {
    const k = capString(key, 256)
    let rec = this.tracking.get(k)
    if (!rec) {
      rec = { buffer: new TimestampBuffer(bufferSize), scoreBoost: 0 }
      this.tracking.set(k, rec)
    }
    return rec
  }

  dispose(): void {
    this.tracking.dispose()
    this.bans.dispose()
    this.redeemed.dispose()
    this.honeypots.dispose()
    this.dnsPositive.dispose()
    this.dnsNegative.dispose()
    this.rateVerify.dispose()
  }
}
