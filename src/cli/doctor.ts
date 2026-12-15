import { access, constants, mkdir, writeFile, rm } from 'node:fs/promises'
import path from 'node:path'
import { KNOWN_SECURE_NODE_PATCHES } from '../versions.js'
import type { GatekeeperOptions } from '../types.js'
import { EMERGENCY_MONITOR_ENV } from '../types.js'

export interface DoctorFinding {
  level: 'ok' | 'warn' | 'error'
  code: string
  message: string
}

/**
 * Operational checks: secret, trustProxy, Node patch, log dir, exposed secrets.
 * Never prints key values.
 */
export type DoctorOptions = GatekeeperOptions & {
  /** Which adapter the app uses — Next requires clientIpHeader. */
  adapter?: 'next' | 'express' | 'koa' | 'fastify' | 'node'
}

export async function runDoctor(
  options: DoctorOptions = {},
  cwd = process.cwd(),
): Promise<DoctorFinding[]> {
  const findings: DoctorFinding[] = []

  if (!options.secret && !process.env.GK_SECRET) {
    findings.push({
      level: 'error',
      code: 'missing-secret',
      message:
        'No secret configured. Set options.secret or GK_SECRET (min 32 bytes).',
    })
  } else {
    findings.push({
      level: 'ok',
      code: 'secret',
      message: 'Secret appears configured (value not shown).',
    })
  }

  const hasTrust =
    options.trustProxy !== undefined && options.trustProxy !== false
  const hasClientIpHeader =
    typeof options.clientIpHeader === 'string' &&
    options.clientIpHeader.length > 0

  if (!hasTrust && !hasClientIpHeader) {
    findings.push({
      level: 'error',
      code: 'client-identity-unreliable',
      message:
        'FAIL: trustProxy unset/false and clientIpHeader unset. Unknown/missing client IPs get unique keys — per-IP rate limits, bans, /24 grouping, IP-bound cookies, and per-IP decoy escalation do not stick. Path traps, global budgets, fingerprinting, and challenges still run. Set trustProxy and/or clientIpHeader (required for Next.js).',
    })
  } else if (!hasTrust) {
    findings.push({
      level: 'warn',
      code: 'trust-proxy-unset',
      message:
        'trustProxy is false/unset. Relying on clientIpHeader alone; ensure the header is set only by a trusted proxy.',
    })
  } else {
    findings.push({
      level: 'ok',
      code: 'client-identity',
      message: 'trustProxy and/or clientIpHeader configured for client identity.',
    })
  }

  if (options.adapter === 'next' && !hasClientIpHeader) {
    findings.push({
      level: 'error',
      code: 'next-missing-client-ip-header',
      message:
        'Next.js adapter has no socket IP. clientIpHeader is required or rate limits/bans will not stick.',
    })
  }

  if (
    options.adapter === 'express' ||
    options.adapter === 'koa' ||
    options.adapter === 'fastify' ||
    options.adapter === 'node'
  ) {
    findings.push({
      level: 'warn',
      code: 'middleware-order',
      message:
        'Register ai-gatekeeper before application routes. Routes registered before the gatekeeper are unprotected. doctor cannot see your app wiring — verify middleware/plugin order manually.',
    })
  }

  const protectedPages = options.protectedPages ?? []
  if (!Array.isArray(protectedPages) || protectedPages.length === 0) {
    findings.push({
      level: 'error',
      code: 'protected-pages-empty',
      message:
        'FAIL: protectedPages is empty (the default). Cookieless browser-like clients are not refused on HTML pages. Set protectedPages to the routes that must require clearance (e.g. ["/", "/pricing", "/checkout"]), or document an intentional empty list only after risk review.',
    })
  } else {
    findings.push({
      level: 'ok',
      code: 'protected-pages',
      message: `protectedPages configured (${protectedPages.length} path(s)).`,
    })
  }

  const ver = process.version
  const m = /^v?(\d+)\.(\d+)\.(\d+)/.exec(ver)
  if (m) {
    const major = Number(m[1])
    const known = KNOWN_SECURE_NODE_PATCHES[major]
    if (known) {
      const [a, b, c] = known.split('.').map(Number)
      const cur: [number, number, number] = [Number(m[1]), Number(m[2]), Number(m[3])]
      const min: [number, number, number] = [a!, b!, c!]
      const behind =
        cur[0] < min[0] ||
        (cur[0] === min[0] && cur[1] < min[1]) ||
        (cur[0] === min[0] && cur[1] === min[1] && cur[2] < min[2])
      if (behind) {
        findings.push({
          level: 'warn',
          code: 'node-patch',
          message: `Node ${ver} is below known secure patch ${known} for this major.`,
        })
      } else {
        findings.push({
          level: 'ok',
          code: 'node-patch',
          message: `Node ${ver} meets known secure patch ${known}.`,
        })
      }
    }
  }

  const logDir = options.logging?.directory
  if (logDir) {
    try {
      await mkdir(logDir, { recursive: true })
      const probe = path.join(logDir, `.gk-doctor-${process.pid}`)
      await writeFile(probe, 'ok')
      await rm(probe)
      findings.push({
        level: 'ok',
        code: 'log-dir',
        message: `Log directory writable: ${logDir}`,
      })
    } catch {
      findings.push({
        level: 'error',
        code: 'log-dir-unwritable',
        message: `Log directory not writable: ${logDir}`,
      })
    }
  } else {
    findings.push({
      level: 'warn',
      code: 'log-dir-unset',
      message: 'logging.directory unset — using console fallback if enabled.',
    })
  }

  if (process.env[EMERGENCY_MONITOR_ENV]) {
    findings.push({
      level: 'warn',
      code: 'emergency-monitor',
      message: `${EMERGENCY_MONITOR_ENV} is set — enforce mode is overridden.`,
    })
  }

  // Live key heuristics (never print values)
  for (const [name, val] of Object.entries(process.env)) {
    if (!val) continue
    const upper = name.toUpperCase()
    if (
      (upper.includes('STRIPE') ||
        upper.includes('RAZORPAY') ||
        upper.includes('CASHFREE')) &&
      (val.startsWith('sk_live') ||
        val.startsWith('rzp_live') ||
        /^[a-f0-9]{32,}$/i.test(val))
    ) {
      const nodeEnv = process.env.NODE_ENV ?? 'development'
      if (nodeEnv !== 'production') {
        findings.push({
          level: 'warn',
          code: 'live-key-nonprod',
          message: `Environment ${name} looks like a live gateway credential outside NODE_ENV=production.`,
        })
      }
    }
  }

  // Secret files inside common public dirs
  const publicDirs = ['public', 'static', 'www', 'dist', 'build']
  for (const dir of publicDirs) {
    for (const file of ['.env', '.env.local', 'credentials.json', 'id_rsa']) {
      const full = path.join(cwd, dir, file)
      try {
        await access(full, constants.R_OK)
        findings.push({
          level: 'error',
          code: 'exposed-secret-file',
          message: `Readable secret-like file under public directory: ${path.join(dir, file)}`,
        })
      } catch {
        // absent — ok
      }
    }
  }

  return findings
}

export function formatDoctorReport(findings: DoctorFinding[]): string {
  const lines = ['ai-gatekeeper doctor', '']
  for (const f of findings) {
    lines.push(`[${f.level.toUpperCase()}] ${f.code}: ${f.message}`)
  }
  const errors = findings.filter((f) => f.level === 'error').length
  lines.push('')
  lines.push(errors ? `Failed with ${errors} error(s).` : 'No errors.')
  return lines.join('\n')
}
