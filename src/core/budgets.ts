import { LruTtlStore, TimestampBuffer } from '../stores/lru-ttl.js'
import type { BudgetConfig } from '../types.js'
import { unrefTimer } from '../utils/safe.js'

/**
 * Per-route and global request budgets + self-expiring under-attack mode.
 */
export class BudgetTracker {
  private readonly global = new TimestampBuffer(4096)
  private readonly routes: LruTtlStore<TimestampBuffer>
  private underAttackUntil = 0
  private readonly config: BudgetConfig
  private cleaner: NodeJS.Timeout

  constructor(config: BudgetConfig, maxCacheEntries: number) {
    this.config = config
    this.routes = new LruTtlStore({
      capacity: Math.min(maxCacheEntries, 20_000),
      defaultTtlMs: config.perRouteWindowMs * 2,
    })
    this.cleaner = unrefTimer(
      setInterval(() => {
        if (Date.now() > this.underAttackUntil) {
          this.underAttackUntil = 0
        }
      }, 5_000),
    )
  }

  record(routeKey: string): {
    globalCount: number
    routeCount: number
    underAttack: boolean
    overGlobal: boolean
    overRoute: boolean
  } {
    const now = Date.now()
    this.global.push(now)
    let buf = this.routes.get(routeKey)
    if (!buf) {
      buf = new TimestampBuffer(512)
      this.routes.set(routeKey, buf)
    }
    buf.push(now)

    const globalCount = this.global.countSince(now - this.config.globalWindowMs)
    const routeCount = buf.countSince(now - this.config.perRouteWindowMs)
    const overGlobal = globalCount > this.config.globalMax
    const overRoute = routeCount > this.config.perRouteMax

    if (globalCount >= this.config.globalMax * this.config.attackTriggerRatio) {
      this.underAttackUntil = now + this.config.attackTtlMs
    }

    const underAttack = now < this.underAttackUntil
    return { globalCount, routeCount, underAttack, overGlobal, overRoute }
  }

  isUnderAttack(): boolean {
    return Date.now() < this.underAttackUntil
  }

  dispose(): void {
    clearInterval(this.cleaner)
    this.routes.dispose()
  }
}

/** Weak signal: IPv4 /24 grouping key. */
export function ipv4Slash24(ip: string | null): string | null {
  if (!ip) return null
  const m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(ip)
  if (!m) return null
  return `${m[1]}.${m[2]}.${m[3]}.0/24`
}
