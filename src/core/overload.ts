import { monitorEventLoopDelay } from 'node:perf_hooks'
import { unrefTimer } from '../utils/safe.js'

/**
 * Shed suspicious traffic first when the event loop is delayed.
 * Uses monitorEventLoopDelay from node:perf_hooks (official Node API).
 */
export class OverloadMonitor {
  private readonly histogram: ReturnType<typeof monitorEventLoopDelay>
  private readonly meanDelayMs: number
  private enabled: boolean

  constructor(options: { enabled: boolean; meanDelayMs: number; resolutionMs: number }) {
    this.enabled = options.enabled
    this.meanDelayMs = options.meanDelayMs
    this.histogram = monitorEventLoopDelay({ resolution: options.resolutionMs })
    if (this.enabled) {
      this.histogram.enable()
      // Ensure timer does not keep process alive
      const t = setInterval(() => {
        // touch read so histogram stays active; no-op
        void this.histogram.mean
      }, 30_000)
      unrefTimer(t)
    }
  }

  /** True when mean delay exceeds threshold (nanoseconds → ms). */
  isOverloaded(): boolean {
    if (!this.enabled) return false
    const meanMs = Number(this.histogram.mean) / 1e6
    return meanMs >= this.meanDelayMs
  }

  meanMs(): number {
    return Number(this.histogram.mean) / 1e6
  }

  dispose(): void {
    try {
      this.histogram.disable()
    } catch {
      // ignore
    }
  }
}
