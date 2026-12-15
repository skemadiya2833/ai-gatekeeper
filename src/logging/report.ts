import type { DecisionAction } from '../types.js'

interface PathAgg {
  path: string
  requests: number
  clients: Set<string>
  actions: Record<string, number>
  hours: number[]
}

/**
 * Bounded in-memory aggregates for `gatekeeper report` (24h window).
 */
export class ReportAggregator {
  private readonly paths = new Map<string, PathAgg>()
  private readonly maxPaths: number
  private readonly windowMs: number

  constructor(options?: { maxPaths?: number; windowMs?: number }) {
    this.maxPaths = options?.maxPaths ?? 500
    this.windowMs = options?.windowMs ?? 24 * 60 * 60_000
  }

  record(input: {
    path: string
    clientKey: string
    action: DecisionAction
    timeMs?: number
  }): void {
    const path = input.path.slice(0, 256)
    let agg = this.paths.get(path)
    if (!agg) {
      if (this.paths.size >= this.maxPaths) {
        // evict arbitrary oldest-ish entry
        const first = this.paths.keys().next().value
        if (first) this.paths.delete(first)
      }
      agg = {
        path,
        requests: 0,
        clients: new Set(),
        actions: {},
        hours: new Array(24).fill(0),
      }
      this.paths.set(path, agg)
    }
    agg.requests++
    if (agg.clients.size < 10_000) agg.clients.add(input.clientKey.slice(0, 128))
    agg.actions[input.action] = (agg.actions[input.action] ?? 0) + 1
    const hour = new Date(input.timeMs ?? Date.now()).getUTCHours()
    agg.hours[hour] = (agg.hours[hour] ?? 0) + 1
  }

  snapshot(windowMinutes = 60): {
    topProbedPaths: {
      path: string
      requests: number
      perMinute: number
      uniqueClients: number
      actions: Record<string, number>
    }[]
    busiestHoursUtc: { hour: number; requests: number }[]
    generatedAt: string
  } {
    const rows = [...this.paths.values()]
      .sort((a, b) => b.requests - a.requests)
      .slice(0, 25)
      .map((a) => ({
        path: a.path,
        requests: a.requests,
        perMinute: Number((a.requests / Math.max(1, windowMinutes)).toFixed(2)),
        uniqueClients: a.clients.size,
        actions: { ...a.actions },
      }))

    const hourTotals = new Array(24).fill(0) as number[]
    for (const a of this.paths.values()) {
      for (let h = 0; h < 24; h++) hourTotals[h]! += a.hours[h] ?? 0
    }
    const busiestHoursUtc = hourTotals
      .map((requests, hour) => ({ hour, requests }))
      .sort((a, b) => b.requests - a.requests)
      .slice(0, 8)

    return {
      topProbedPaths: rows,
      busiestHoursUtc,
      generatedAt: new Date().toISOString(),
    }
  }
}
