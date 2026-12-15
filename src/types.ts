export type DecisionAction = 'allow' | 'challenge' | 'block' | 'decoy' | 'drop'

export type GatekeeperMode = 'monitor' | 'enforce'

export type FailMode = 'open' | 'closed'

export type RepeatAttackerStrategy = 'decoy' | 'block' | 'drop'

export interface ClientInfo {
  ip: string | null
}

export interface DecisionRule {
  rule: string
  weight: number
  detail?: string
}

export interface Decision {
  action: DecisionAction
  score: number
  reasons: string[]
  /** Explain-why: rules and weights that produced the decision. */
  rules: DecisionRule[]
  headers: Record<string, string>
  body?: string | Uint8Array
  status?: number
  destroySocket?: boolean
  requestId: string
  clientKey: string
}

export interface GatekeeperEvent {
  time: string
  requestId: string
  clientKey: string
  method: string
  path: string
  reasons: string[]
  score: number
  action: DecisionAction
  mode: GatekeeperMode
  rules?: DecisionRule[]
}

export interface StorageAdapter {
  get(namespace: string, key: string): Promise<string | null>
  set(
    namespace: string,
    key: string,
    value: string,
    ttlMs: number,
  ): Promise<void>
  /**
   * Atomic check-and-set. Returns true if the key was absent and is now set.
   * Used for challenge redeem single-flight.
   */
  setIfAbsent?(
    namespace: string,
    key: string,
    value: string,
    ttlMs: number,
  ): Promise<boolean>
  incr(namespace: string, key: string, ttlMs: number): Promise<number>
  zadd(
    namespace: string,
    key: string,
    score: number,
    member: string,
    ttlMs: number,
  ): Promise<void>
  zcount(
    namespace: string,
    key: string,
    min: number,
    max: number,
  ): Promise<number>
  zremrangebyscore(
    namespace: string,
    key: string,
    min: number,
    max: number,
  ): Promise<void>
}

export interface TrustProxyConfig {
  hops?: number
  proxies?: string[]
}

export interface LimitsConfig {
  maxUrlLength: number
  maxQueryParams: number
  maxHeaderCount: number
  maxContentLength: number
}

export interface RateLimitConfig {
  windowMs: number
  maxRequests: number
  bufferSize: number
}

export interface BanConfig {
  /** Alias-friendly initial ban duration (also exposed as banDurationMs). */
  initialMs: number
  multiplier: number
  maxMs: number
  decoyHits: number
  decoyWindowMs: number
}

export interface ChallengeConfig {
  difficulty: number
  ttlMs: number
  path: string
  verifyPath: string
  maxBodyBytes: number
}

export interface CookieConfig {
  name: string
  ttlMs: number
  bindIpPrefix: boolean
  /** Max requests per clearance cookie id across all IPs (0 = unlimited). */
  maxRequests: number
  requestWindowMs: number
  /** Reject cookie tokens longer than this. */
  maxTokenBytes: number
}

export interface LoggingConfig {
  enabled: boolean
  directory: string | null
  maxFileBytes: number
  maxFileAgeMs: number
  maxTotalBytes: number
  retentionMs: number
  hashIps: boolean
  consoleFallback: boolean
}

export interface FingerprintCategories {
  aiTrainingCrawlers: boolean
  aiSearchCrawlers: boolean
  userTriggeredAiFetchers: boolean
  httpLibraries: boolean
  headlessTools: boolean
}

export interface BudgetConfig {
  /** Global requests per window across all clients. */
  globalMax: number
  globalWindowMs: number
  /** Per normalized route path. */
  perRouteMax: number
  perRouteWindowMs: number
  /** Enter under-attack when global budget hits this fraction (0–1). */
  attackTriggerRatio: number
  /** Extra PoW bits while under attack. */
  attackDifficultyBonus: number
  /** How long under-attack lasts without further pressure. */
  attackTtlMs: number
}

export interface OverloadConfig {
  enabled: boolean
  /** Shed when mean event-loop delay exceeds this (ms). */
  meanDelayMs: number
  resolutionMs: number
}

export interface WriteOriginConfig {
  /** Optional Origin / Sec-Fetch-Site check on mutating methods. Off by default. */
  enabled: boolean
  allowedOrigins?: string[]
}

export interface PaymentGatewayPaths {
  webhookPaths: string[]
  callbackPaths: string[]
  orderPaths: string[]
  /** Optional developer-supplied source IP allowlist (never hardcoded). */
  sourceIpAllowlist?: string[]
  requireClearance?: boolean
}

export interface PaymentsConfig {
  stripe?: PaymentGatewayPaths
  razorpay?: PaymentGatewayPaths
  cashfree?: PaymentGatewayPaths
}

export interface ConnectionCapConfig {
  /** Raw Node only. Wrong behind a reverse proxy that multiplexes. */
  maxPerIp: number
  maxConnections?: number
}

export interface GatekeeperOptions {
  mode?: GatekeeperMode
  failMode?: FailMode
  secret?: string | string[]
  /** Leading-zero PoW bits (alias for challenge.difficulty). */
  difficulty?: number
  challengeUnknownBrowsers?: boolean
  banDurationMs?: number
  cookieTtlMs?: number
  bypassPaths?: string[]
  apiPaths?: string[]
  protectedPages?: string[]
  sensitiveRoutes?: string[]
  /** Alias for fingerprint AI categories enablement. */
  aiCrawlers?: boolean | Partial<FingerprintCategories>
  honeypotPaths?: string[]
  maxCacheEntries?: number
  trustProxy?: TrustProxyConfig | false
  allowedHosts?: string[] | null
  /** Optional token for constant-time stats/report access checks. */
  statsToken?: string
  limits?: Partial<LimitsConfig>
  rateLimit?: Partial<RateLimitConfig>
  ban?: Partial<BanConfig>
  challenge?: Partial<ChallengeConfig>
  cookie?: Partial<CookieConfig>
  logging?: Partial<LoggingConfig>
  fingerprint?: Partial<FingerprintCategories>
  challengeThreshold?: number
  blockThreshold?: number
  repeatAttackerStrategy?: RepeatAttackerStrategy
  storage?: StorageAdapter | null
  onEvent?: (event: GatekeeperEvent) => void | Promise<void>
  onSpike?: (info: { path: string; count: number; windowMs: number }) => void
  clientIpHeader?: string | null
  missingHeaderScore?: number
  budgets?: Partial<BudgetConfig>
  overload?: Partial<OverloadConfig>
  writeOriginCheck?: Partial<WriteOriginConfig>
  payments?: PaymentsConfig
  /** Robots.txt decoy path; requesting it raises score. */
  robotsTrapPath?: string | null
  /** Custom trap exceptions (never trap these). */
  trapExceptions?: string[]
  connectionCap?: Partial<ConnectionCapConfig> | false
}

export interface ResolvedConfig {
  mode: GatekeeperMode
  failMode: FailMode
  secrets: Buffer[]
  trustProxy: TrustProxyConfig | false
  allowedHosts: string[] | null
  bypassPaths: string[]
  apiPaths: string[]
  protectedPages: string[]
  sensitiveRoutes: string[]
  honeypotPaths: string[]
  trapExceptions: string[]
  limits: LimitsConfig
  rateLimit: RateLimitConfig
  ban: BanConfig
  challenge: ChallengeConfig
  cookie: CookieConfig
  logging: LoggingConfig
  fingerprint: FingerprintCategories
  challengeThreshold: number
  blockThreshold: number
  challengeUnknownBrowsers: boolean
  repeatAttackerStrategy: RepeatAttackerStrategy
  storage: StorageAdapter | null
  onEvent: ((event: GatekeeperEvent) => void | Promise<void>) | null
  onSpike: ((info: { path: string; count: number; windowMs: number }) => void) | null
  clientIpHeader: string | null
  missingHeaderScore: number
  generatedSecret: boolean
  maxCacheEntries: number
  budgets: BudgetConfig
  overload: OverloadConfig
  writeOriginCheck: WriteOriginConfig
  payments: PaymentsConfig
  robotsTrapPath: string | null
  connectionCap: ConnectionCapConfig | false
  emergencyMonitor: boolean
}

export interface RawRequestLike {
  method?: string
  url?: string
  headers: Record<string, string | string[] | undefined>
  rawHeaders?: string[]
  socket?: { remoteAddress?: string | null; destroy?: () => void }
}

/** Env var that forces monitor mode (emergency switch). */
export const EMERGENCY_MONITOR_ENV = 'GATEKEEPER_FORCE_MONITOR'
