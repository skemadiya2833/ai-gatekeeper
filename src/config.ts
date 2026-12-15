import type {
  GatekeeperOptions,
  ResolvedConfig,
  LimitsConfig,
  RateLimitConfig,
  BanConfig,
  ChallengeConfig,
  CookieConfig,
  LoggingConfig,
  FingerprintCategories,
  BudgetConfig,
  OverloadConfig,
  WriteOriginConfig,
  ConnectionCapConfig,
} from './types.js'
import { EMERGENCY_MONITOR_ENV } from './types.js'
import {
  ensureSecretBuffers,
  generateEphemeralSecret,
} from './utils/crypto.js'

export const DEFAULT_HONEYPOTS = [
  '/.env',
  '/.git/config',
  '/.aws/credentials',
  '/wp-login.php',
  '/wp-admin',
  '/phpinfo.php',
  '/actuator/env',
] as const

export const DEFAULT_BYPASS = [
  '/health',
  '/healthz',
  '/ready',
  '/readyz',
  '/livez',
  '/__gk/verify',
] as const

const DEFAULT_LIMITS: LimitsConfig = {
  maxUrlLength: 8192,
  maxQueryParams: 100,
  maxHeaderCount: 100,
  maxContentLength: 10 * 1024 * 1024,
}

const DEFAULT_RATE: RateLimitConfig = {
  windowMs: 60_000,
  maxRequests: 120,
  bufferSize: 256,
}

const DEFAULT_BAN: BanConfig = {
  initialMs: 60_000,
  multiplier: 4,
  maxMs: 60 * 60_000,
  decoyHits: 3,
  decoyWindowMs: 10 * 60_000,
}

const DEFAULT_CHALLENGE: ChallengeConfig = {
  difficulty: 18,
  ttlMs: 5 * 60_000,
  path: '/__gk/challenge',
  verifyPath: '/__gk/verify',
  maxBodyBytes: 4096,
}

const DEFAULT_COOKIE: CookieConfig = {
  name: '__Host-gk_clearance',
  ttlMs: 24 * 60 * 60_000,
  bindIpPrefix: false,
  maxRequests: 2_000,
  requestWindowMs: 60 * 60_000,
  maxTokenBytes: 512,
}

const DEFAULT_LOGGING: LoggingConfig = {
  enabled: true,
  directory: null,
  maxFileBytes: 5 * 1024 * 1024,
  maxFileAgeMs: 24 * 60 * 60_000,
  maxTotalBytes: 50 * 1024 * 1024,
  retentionMs: 7 * 24 * 60 * 60_000,
  hashIps: false,
  consoleFallback: true,
}

const DEFAULT_FP: FingerprintCategories = {
  aiTrainingCrawlers: true,
  aiSearchCrawlers: true,
  userTriggeredAiFetchers: true,
  httpLibraries: true,
  headlessTools: true,
}

const DEFAULT_BUDGETS: BudgetConfig = {
  globalMax: 10_000,
  globalWindowMs: 60_000,
  perRouteMax: 2_000,
  perRouteWindowMs: 60_000,
  attackTriggerRatio: 0.85,
  attackDifficultyBonus: 4,
  attackTtlMs: 5 * 60_000,
}

const DEFAULT_OVERLOAD: OverloadConfig = {
  enabled: true,
  meanDelayMs: 50,
  resolutionMs: 20,
}

const DEFAULT_WRITE_ORIGIN: WriteOriginConfig = {
  enabled: false,
}

function fail(msg: string): never {
  throw new Error(`[ai-gatekeeper] invalid configuration: ${msg}`)
}

function assertPathList(name: string, list: string[] | undefined): string[] {
  if (list === undefined) return []
  if (!Array.isArray(list)) fail(`${name} must be an array of strings`)
  for (const p of list) {
    if (typeof p !== 'string' || !p.startsWith('/')) {
      fail(`${name} entries must be strings starting with /`)
    }
  }
  return [...list]
}

function isEmergencyMonitor(): boolean {
  const v = process.env[EMERGENCY_MONITOR_ENV]
  if (!v) return false
  return v === '1' || v.toLowerCase() === 'true' || v.toLowerCase() === 'yes'
}

export function resolveConfig(options: GatekeeperOptions = {}): ResolvedConfig {
  if (options.mode !== undefined && options.mode !== 'monitor' && options.mode !== 'enforce') {
    fail('mode must be "monitor" or "enforce"')
  }
  if (options.failMode !== undefined && options.failMode !== 'open' && options.failMode !== 'closed') {
    fail('failMode must be "open" or "closed"')
  }

  const difficulty =
    options.difficulty ?? options.challenge?.difficulty ?? DEFAULT_CHALLENGE.difficulty
  if (!Number.isInteger(difficulty) || difficulty < 1 || difficulty > 28) {
    fail('difficulty must be an integer from 1 to 28 (leading zero bits)')
  }

  const maxCacheEntries = options.maxCacheEntries ?? 50_000
  if (!Number.isInteger(maxCacheEntries) || maxCacheEntries < 100) {
    fail('maxCacheEntries must be an integer >= 100 (default 50000)')
  }

  const banDurationMs = options.banDurationMs ?? options.ban?.initialMs ?? DEFAULT_BAN.initialMs
  if (!Number.isFinite(banDurationMs) || banDurationMs < 1000) {
    fail('banDurationMs must be >= 1000')
  }

  const cookieTtlMs = options.cookieTtlMs ?? options.cookie?.ttlMs ?? DEFAULT_COOKIE.ttlMs
  if (!Number.isFinite(cookieTtlMs) || cookieTtlMs < 60_000) {
    fail('cookieTtlMs must be >= 60000')
  }

  let secrets: Buffer[]
  let generatedSecret = false
  if (options.secret) {
    try {
      secrets = ensureSecretBuffers(options.secret)
    } catch (e) {
      fail(e instanceof Error ? e.message : 'invalid secret')
    }
  } else {
    generatedSecret = true
    secrets = ensureSecretBuffers(generateEphemeralSecret())
    console.warn(
      '[ai-gatekeeper] No secret configured. Generated an ephemeral secret for this process. Restarts and multiple instances will invalidate clearance cookies. Set options.secret (min 32 bytes) in production.',
    )
  }

  let fingerprint: FingerprintCategories = { ...DEFAULT_FP, ...options.fingerprint }
  if (options.aiCrawlers === false) {
    fingerprint = {
      ...fingerprint,
      aiTrainingCrawlers: false,
      aiSearchCrawlers: false,
      userTriggeredAiFetchers: false,
    }
  } else if (options.aiCrawlers && typeof options.aiCrawlers === 'object') {
    fingerprint = { ...fingerprint, ...options.aiCrawlers }
  }

  const emergencyMonitor = isEmergencyMonitor()
  const mode = emergencyMonitor ? 'monitor' : (options.mode ?? 'enforce')
  if (emergencyMonitor && options.mode === 'enforce') {
    console.warn(
      `[ai-gatekeeper] ${EMERGENCY_MONITOR_ENV} is set — forcing monitor mode.`,
    )
  }

  const honeypotPaths = options.honeypotPaths
    ? assertPathList('honeypotPaths', options.honeypotPaths)
    : [...DEFAULT_HONEYPOTS]

  return {
    mode,
    failMode: options.failMode ?? 'open',
    secrets,
    trustProxy: options.trustProxy === undefined ? false : options.trustProxy,
    allowedHosts: options.allowedHosts ?? null,
    bypassPaths: options.bypassPaths
      ? assertPathList('bypassPaths', options.bypassPaths)
      : [...DEFAULT_BYPASS],
    apiPaths: assertPathList('apiPaths', options.apiPaths),
    protectedPages: assertPathList('protectedPages', options.protectedPages),
    sensitiveRoutes: assertPathList('sensitiveRoutes', options.sensitiveRoutes),
    honeypotPaths,
    trapExceptions: assertPathList('trapExceptions', options.trapExceptions),
    limits: { ...DEFAULT_LIMITS, ...options.limits },
    rateLimit: { ...DEFAULT_RATE, ...options.rateLimit },
    ban: {
      ...DEFAULT_BAN,
      ...options.ban,
      initialMs: banDurationMs,
    },
    challenge: {
      ...DEFAULT_CHALLENGE,
      ...options.challenge,
      difficulty,
    },
    cookie: {
      ...DEFAULT_COOKIE,
      ...options.cookie,
      ttlMs: cookieTtlMs,
    },
    logging: { ...DEFAULT_LOGGING, ...options.logging },
    fingerprint,
    challengeThreshold: options.challengeThreshold ?? 40,
    blockThreshold: options.blockThreshold ?? 70,
    challengeUnknownBrowsers: options.challengeUnknownBrowsers ?? false,
    repeatAttackerStrategy: options.repeatAttackerStrategy ?? 'decoy',
    storage: options.storage ?? null,
    onEvent: options.onEvent ?? null,
    onSpike: options.onSpike ?? null,
    clientIpHeader: options.clientIpHeader ?? null,
    missingHeaderScore: options.missingHeaderScore ?? 3,
    generatedSecret,
    maxCacheEntries,
    budgets: { ...DEFAULT_BUDGETS, ...options.budgets },
    overload: { ...DEFAULT_OVERLOAD, ...options.overload },
    writeOriginCheck: { ...DEFAULT_WRITE_ORIGIN, ...options.writeOriginCheck },
    payments: options.payments ?? {},
    robotsTrapPath: options.robotsTrapPath ?? null,
    connectionCap:
      options.connectionCap === false
        ? false
        : {
            maxPerIp: options.connectionCap?.maxPerIp ?? 50,
            maxConnections: options.connectionCap?.maxConnections,
          },
    emergencyMonitor,
  }
}
