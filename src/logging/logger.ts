import { createWriteStream, type WriteStream } from 'node:fs'
import { mkdir, readdir, rename, rm, stat } from 'node:fs/promises'
import path from 'node:path'
import { sha256Hex } from '../utils/crypto.js'
import { stripControlChars } from '../utils/headers.js'
import { unrefTimer } from '../utils/safe.js'
import type { GatekeeperEvent, LoggingConfig } from '../types.js'

interface AggregateBucket {
  count: number
  sample: GatekeeperEvent
}

/**
 * Asynchronous, buffered, bounded JSONL logger.
 * Never blocks request handling. Under flood, aggregates repeats and counts drops.
 */
export class SuspiciousActivityLogger {
  private readonly config: LoggingConfig
  private buffer: string[] = []
  private dropped = 0
  private aggregates = new Map<string, AggregateBucket>()
  private stream: WriteStream | null = null
  private currentFile: string | null = null
  private fileBytes = 0
  private fileOpenedAt = 0
  private flushTimer: NodeJS.Timeout | null = null
  private rotateTimer: NodeJS.Timeout | null = null
  private readonly maxBuffer = 500
  private consoleMode = false
  private readonly pid = process.pid

  constructor(config: LoggingConfig) {
    this.config = config
    if (!config.enabled) return
    this.flushTimer = unrefTimer(setInterval(() => void this.flush(), 250))
    this.rotateTimer = unrefTimer(
      setInterval(() => void this.maintain(), 60_000),
    )
    void this.ensureStream()
  }

  log(event: GatekeeperEvent, ipForHash?: string | null): void {
    if (!this.config.enabled) return
    try {
      const safe: GatekeeperEvent = {
        time: event.time,
        requestId: stripControlChars(event.requestId),
        clientKey: this.config.hashIps
          ? `h:${sha256Hex(ipForHash ?? event.clientKey).slice(0, 16)}`
          : stripControlChars(event.clientKey),
        method: stripControlChars(event.method),
        path: stripControlChars(event.path),
        reasons: event.reasons.map(stripControlChars),
        score: event.score,
        action: event.action,
        mode: event.mode,
      }

      if (this.buffer.length >= this.maxBuffer) {
        const key = `${safe.action}|${safe.path}|${safe.reasons.join(',')}`
        const agg = this.aggregates.get(key)
        if (agg) {
          agg.count++
        } else if (this.aggregates.size < 200) {
          this.aggregates.set(key, { count: 1, sample: safe })
        } else {
          this.dropped++
        }
        return
      }
      this.buffer.push(JSON.stringify(safe))
    } catch {
      this.dropped++
    }
  }

  async flush(): Promise<void> {
    if (!this.config.enabled) return
    const lines = this.buffer
    this.buffer = []
    for (const [key, agg] of this.aggregates) {
      lines.push(
        JSON.stringify({
          ...agg.sample,
          reasons: [...agg.sample.reasons, `aggregated:${agg.count}`],
        }),
      )
      this.aggregates.delete(key)
    }
    if (this.dropped > 0) {
      lines.push(
        JSON.stringify({
          time: new Date().toISOString(),
          requestId: 'logger',
          clientKey: '-',
          method: '-',
          path: '-',
          reasons: [`dropped:${this.dropped}`],
          score: 0,
          action: 'allow',
          mode: 'monitor',
        }),
      )
      this.dropped = 0
    }
    if (lines.length === 0) return

    const payload = `${lines.join('\n')}\n`
    if (this.consoleMode || !this.stream) {
      if (this.config.consoleFallback) {
        process.stderr.write(payload)
      }
      return
    }
    try {
      if (!this.stream.write(payload)) {
        // Backpressure: drop rather than block.
        this.dropped += lines.length
      } else {
        this.fileBytes += Buffer.byteLength(payload)
      }
      await this.maybeRotate()
    } catch {
      this.consoleMode = true
      if (this.config.consoleFallback) process.stderr.write(payload)
    }
  }

  async dispose(): Promise<void> {
    if (this.flushTimer) clearInterval(this.flushTimer)
    if (this.rotateTimer) clearInterval(this.rotateTimer)
    await this.flush()
    await this.maintain()
    await this.closeStream()
  }

  private async ensureStream(): Promise<void> {
    if (!this.config.directory) {
      this.consoleMode = true
      return
    }
    try {
      await mkdir(this.config.directory, { recursive: true })
      const file = path.join(
        this.config.directory,
        `gk-${this.pid}-${Date.now()}.jsonl`,
      )
      this.stream = createWriteStream(file, { flags: 'a' })
      this.currentFile = file
      this.fileBytes = 0
      this.fileOpenedAt = Date.now()
      this.stream.on('error', () => {
        this.consoleMode = true
      })
    } catch {
      this.consoleMode = true
    }
  }

  private async closeStream(): Promise<void> {
    const s = this.stream
    this.stream = null
    if (!s) return
    await new Promise<void>((resolve) => s.end(() => resolve()))
  }

  private async maybeRotate(): Promise<void> {
    if (!this.currentFile || !this.stream) return
    const age = Date.now() - this.fileOpenedAt
    if (
      this.fileBytes < this.config.maxFileBytes &&
      age < this.config.maxFileAgeMs
    ) {
      return
    }
    const old = this.currentFile
    await this.closeStream()
    // Windows: close before rename
    try {
      const rotated = old.replace(/\.jsonl$/, `.${Date.now()}.jsonl`)
      await rename(old, rotated)
    } catch {
      // ignore
    }
    await this.ensureStream()
  }

  private async maintain(): Promise<void> {
    if (!this.config.directory) return
    try {
      const dir = this.config.directory
      const entries = await readdir(dir)
      const files: { f: string; mtime: number; size: number }[] = []
      let total = 0
      const now = Date.now()
      for (const name of entries) {
        if (!name.startsWith('gk-') || !name.includes('.jsonl')) continue
        const f = path.join(dir, name)
        try {
          const st = await stat(f)
          if (now - st.mtimeMs > this.config.retentionMs) {
            await this.safeUnlink(f)
            continue
          }
          files.push({ f, mtime: st.mtimeMs, size: st.size })
          total += st.size
        } catch {
          // ignore
        }
      }
      files.sort((a, b) => a.mtime - b.mtime)
      while (total > this.config.maxTotalBytes && files.length > 0) {
        const oldest = files.shift()!
        await this.safeUnlink(oldest.f)
        total -= oldest.size
      }
    } catch {
      // ignore
    }
  }

  private async safeUnlink(f: string): Promise<void> {
    if (this.currentFile === f) {
      await this.closeStream()
    }
    try {
      await rm(f, { force: true })
    } catch {
      // ignore
    }
  }
}
