import { resolveConfig } from '../config.js'
import type {
  ClientInfo,
  Decision,
  DecisionAction,
  DecisionRule,
  GatekeeperEvent,
  GatekeeperOptions,
  PaymentGatewayPaths,
  ResolvedConfig,
} from '../types.js'
import { MemoryState } from '../stores/memory.js'
import { SuspiciousActivityLogger } from '../logging/logger.js'
import { ReportAggregator } from '../logging/report.js'
import { warnIfNodeBelowKnownSecurePatch } from '../versions.js'
import { analyzePath, matchesBypass, matchesExactPath } from './path.js'
import { classifyTrap } from './traps.js'
import { auditFingerprint } from './fingerprint.js'
import { hardeningHeaders } from './harden-headers.js'
import { BudgetTracker, ipv4Slash24 } from './budgets.js'
import { OverloadMonitor } from './overload.js'
import { resolveClientIp, ipGroupKey, normalizeIp, ipInCidr } from '../utils/ip.js'
import {
  headerValue,
  isCrossSiteSubresource,
  isPreflight,
  isTopLevelHtmlGet,
  looksLikeStaticAsset,
  stripControlChars,
} from '../utils/headers.js'
import { newRequestId, tryCatchAsync } from '../utils/safe.js'
import { randomId, safeEqualStr } from '../utils/crypto.js'
import {
  createClearanceCookie,
  isInsecureLocalhost,
  readClearanceCookie,
  validateClearance,
} from '../challenge/cookie.js'
import {
  issueChallenge,
  parseChallengeToken,
  sanitizeReturnPath,
  verifySolution,
} from '../challenge/pow.js'
import { renderChallengePage } from '../challenge/page.js'
import { decoyResponse } from '../decoy/decoy.js'
import { verifySearchBot } from '../bots/verified-bots.js'
import { LruTtlStore, TimestampBuffer } from '../stores/lru-ttl.js'
import { PaymentEventStore } from '../payments/events.js'

export interface GatekeeperInstance {
  readonly config: ResolvedConfig
  decide(request: Request, client: ClientInfo): Promise<Decision>
  decideFromNode(input: {
    method: string
    url: string
    headers: Record<string, string | string[] | undefined>
    rawHeaders?: string[]
    remoteAddress?: string | null
    encrypted?: boolean
    /** When false, drop becomes block (Web Request / Next). */
    canDrop?: boolean
  }): Promise<Decision>
  handleVerify(
    request: Request,
    client: ClientInfo,
    bodyText: string,
  ): Promise<Decision>
  getReport(windowMinutes?: number): ReturnType<ReportAggregator['snapshot']>
  /** Constant-time stats token check with soft rate limit. */
  checkStatsToken(token: string): boolean
  paymentEvents: PaymentEventStore
  dispose(): Promise<void>
}

function rule(rule: string, weight: number, detail?: string): DecisionRule {
  return detail ? { rule, weight, detail } : { rule, weight }
}

/** Loud once: missing client identity disables sticky per-IP controls. */
let identityWarned = false

export function warnIfClientIdentityUnreliable(
  options: Pick<GatekeeperOptions, 'trustProxy' | 'clientIpHeader'>,
  log: (msg: string) => void = console.error,
): void {
  if (identityWarned) return
  const hasTrust =
    options.trustProxy !== undefined && options.trustProxy !== false
  const hasHeader =
    typeof options.clientIpHeader === 'string' &&
    options.clientIpHeader.length > 0
  if (hasTrust || hasHeader) return
  identityWarned = true
  log(
    '[ai-gatekeeper] CRITICAL: Client IP identity is unreliable. trustProxy is unset/false and clientIpHeader is not set. When the socket IP is missing (common behind proxies and in Next.js), each request gets a unique unknown key. DISABLED or ineffective: per-IP rate limits, per-IP bans, IPv4 /24 grouping, IP-bound clearance cookies, per-IP decoy escalation. STILL active: path traps, URL/header limits, global/per-route budgets, fingerprint scoring, HTML challenges, apiPaths rules. Configure trustProxy (hops/CIDRs) and/or clientIpHeader. Run `gatekeeper doctor`.',
  )
}

/** Test helper. */
export function resetIdentityWarning(): void {
  identityWarned = false
}

export function createGatekeeper(options: GatekeeperOptions = {}): GatekeeperInstance {
  warnIfNodeBelowKnownSecurePatch()
  warnIfClientIdentityUnreliable(options)
  const config = resolveConfig(options)
  const state = new MemoryState({
    trackingCapacity: config.maxCacheEntries,
    banCapacity: Math.min(20_000, config.maxCacheEntries),
    redeemedCapacity: Math.min(20_000, config.maxCacheEntries),
  })
  const logger = new SuspiciousActivityLogger(config.logging)
  const report = new ReportAggregator()
  const budgets = new BudgetTracker(config.budgets, config.maxCacheEntries)
  const overload = new OverloadMonitor(config.overload)
  const paymentEvents = new PaymentEventStore(
    Math.min(20_000, config.maxCacheEntries),
  )
  const cookieBudgets = new LruTtlStore<TimestampBuffer>({
    capacity: Math.min(20_000, config.maxCacheEntries),
    defaultTtlMs: config.cookie.requestWindowMs * 2,
  })
  const statsAttempts = new TimestampBuffer(64)
  const statsToken =
    typeof options.statsToken === 'string' ? options.statsToken : null
  async function emit(
    event: GatekeeperEvent,
    ip: string | null,
  ): Promise<void> {
    logger.log(event, ip)
    report.record({
      path: event.path,
      clientKey: event.clientKey,
      action: event.action,
    })
    if (config.onEvent) {
      try {
        await config.onEvent(event)
      } catch {
        // contained
      }
    }
  }

  function clientKeyFor(ip: string | null): string {
    const group = ipGroupKey(ip)
    if (group) return group
    return `unk:${randomId(8)}`
  }

  function applyMode(action: DecisionAction): DecisionAction {
    if (config.mode === 'monitor' && action !== 'allow') return 'allow'
    return action
  }

  function mapDrop(
    action: DecisionAction,
    canDrop: boolean,
  ): DecisionAction {
    if (action === 'drop' && !canDrop) return 'block'
    return action
  }

  function collectPaymentPaths(): {
    webhooks: string[]
    callbacks: string[]
    orders: string[]
  } {
    const webhooks: string[] = []
    const callbacks: string[] = []
    const orders: string[] = []
    const add = (g?: PaymentGatewayPaths) => {
      if (!g) return
      webhooks.push(...g.webhookPaths)
      callbacks.push(...g.callbackPaths)
      orders.push(...g.orderPaths)
    }
    add(config.payments.stripe)
    add(config.payments.razorpay)
    add(config.payments.cashfree)
    return { webhooks, callbacks, orders }
  }

  async function decide(
    request: Request,
    client: ClientInfo,
  ): Promise<Decision> {
    return tryCatchAsync(
      () => decideInner(request, client, { canDrop: false }),
      async (err) => {
        console.error('[ai-gatekeeper] internal error (fail mode):', err)
        const requestId = newRequestId()
        if (config.failMode === 'closed') {
          return {
            action: applyMode('block'),
            score: 100,
            reasons: ['internal-error'],
            rules: [rule('internal-error', 100)],
            headers: { 'Cache-Control': 'no-store' },
            status: 503,
            body: 'Service Unavailable',
            requestId,
            clientKey: clientKeyFor(client.ip),
          }
        }
        return {
          action: 'allow',
          score: 0,
          reasons: ['internal-error-fail-open'],
          rules: [rule('fail-open', 0)],
          headers: {},
          requestId,
          clientKey: clientKeyFor(client.ip),
        }
      },
    )
  }

  async function decideInner(
    request: Request,
    client: ClientInfo,
    opts: { canDrop: boolean; rawHeaders?: string[] },
  ): Promise<Decision> {
    const requestId = newRequestId()
    const method = request.method.toUpperCase()
    const url = new URL(request.url)
    const headers: Record<string, string | string[] | undefined> = {}
    request.headers.forEach((v, k) => {
      headers[k] = v
    })

    const host = headerValue(headers, 'host') ?? url.host
    const isHttps = url.protocol === 'https:'
    const insecureLocal = isInsecureLocalhost(host, url.protocol)
    const reasons: string[] = []
    const rules: DecisionRule[] = []
    let score = 0
    let highConfidence = false

    const ip =
      normalizeIp(client.ip) ??
      resolveClientIp({
        remoteAddress: null,
        forwardedFor: headerValue(headers, 'x-forwarded-for'),
        trustProxy: config.trustProxy,
        clientIpHeaderValue: config.clientIpHeader
          ? headerValue(headers, config.clientIpHeader)
          : null,
      })
    const clientKey = clientKeyFor(ip)
    const baseHeaders = hardeningHeaders(isHttps)
    const pathInfo = analyzePath(`${url.pathname}${url.search}`)
    reasons.push(...pathInfo.reasons)
    for (const r of pathInfo.reasons) {
      rules.push(rule(r, pathInfo.highConfidence ? 50 : 10))
    }
    if (pathInfo.highConfidence) {
      highConfidence = true
      score += 50
    }

    const payments = collectPaymentPaths()
    const isPaymentWebhook = matchesBypass(pathInfo.pathname, payments.webhooks)
    const isPaymentCallback = matchesBypass(pathInfo.pathname, payments.callbacks)
    const isPaymentOrder = matchesBypass(pathInfo.pathname, payments.orders)
    const isGatewayPath = isPaymentWebhook || isPaymentCallback

    // Host allowlist
    if (config.allowedHosts && config.allowedHosts.length > 0) {
      const hostname = host.split(':')[0]!.toLowerCase()
      const ok = config.allowedHosts.some((h) => h.toLowerCase() === hostname)
      if (!ok) {
        return finish({
          action: 'block',
          score: 100,
          reasons: [...reasons, 'host:rejected'],
          rules: [...rules, rule('host:rejected', 100)],
          headers: { ...baseHeaders, 'Cache-Control': 'no-store' },
          status: 400,
          body: 'Bad Request',
          requestId,
          clientKey,
          method,
          path: pathInfo.pathname,
          ip,
          canDrop: opts.canDrop,
        })
      }
    }

    // Limits always
    const urlLen = request.url.length
    if (urlLen > config.limits.maxUrlLength) {
      highConfidence = true
      score += 40
      reasons.push('limit:url-length')
      rules.push(rule('limit:url-length', 40))
    }
    if (pathInfo.queryCount > config.limits.maxQueryParams) {
      score += 20
      reasons.push('limit:query-count')
      rules.push(rule('limit:query-count', 20))
    }
    let headerCount = 0
    request.headers.forEach(() => {
      headerCount++
    })
    if (headerCount > config.limits.maxHeaderCount) {
      score += 20
      reasons.push('limit:header-count')
      rules.push(rule('limit:header-count', 20))
    }
    const cl = headerValue(headers, 'content-length')
    if (cl !== null) {
      const n = Number(cl)
      if (Number.isFinite(n) && n > config.limits.maxContentLength) {
        highConfidence = true
        score += 40
        reasons.push('limit:content-length')
        rules.push(rule('limit:content-length', 40))
      }
    }

    if (pathInfo.invalid || urlLen > config.limits.maxUrlLength) {
      return finish({
        action: 'block',
        score: Math.max(score, 80),
        reasons,
        rules,
        headers: { ...baseHeaders, 'Cache-Control': 'no-store' },
        status: 400,
        body: 'Bad Request',
        requestId,
        clientKey,
        method,
        path: pathInfo.pathname,
        ip,
        canDrop: opts.canDrop,
      })
    }

    // Query secret probes (do not change app-visible path)
    if (pathInfo.reasons.includes('query:secret-probe')) {
      reasons.push('trap:query-secret')
      rules.push(rule('trap:query-secret', 80, 'tier-A'))
      return finish({
        action: 'block',
        score: 100,
        reasons,
        rules,
        headers: { ...baseHeaders, 'Cache-Control': 'no-store' },
        status: 404,
        body: 'Not Found',
        requestId,
        clientKey,
        method,
        path: pathInfo.pathname,
        ip,
        canDrop: opts.canDrop,
      })
    }

    // Traps BEFORE bypass (first request counts).
    // Match on detectionPathname (may use second decode) — app still sees pathname.
    const trap =
      classifyTrap(pathInfo.detectionPathname, config.trapExceptions).tier
        ? classifyTrap(pathInfo.detectionPathname, config.trapExceptions)
        : classifyTrap(pathInfo.pathname, config.trapExceptions)
    if (trap.tier) {
      const cross = isCrossSiteSubresource(headers)
      const ua = headerValue(headers, 'user-agent') ?? ''
      const automationHint =
        /(?:curl\/|wget\/|python-requests|scrapy|Go-http-client|libwww-perl|HttpClient|axios\/|node-fetch|undici)/i.test(
          ua,
        )
      // D3: no cross-site exemption when automation signals are present
      if (cross && !automationHint) {
        reasons.push('trap:cross-site-ignored')
        rules.push(rule('trap:cross-site-ignored', 0))
        return finish({
          action: 'block',
          score: 30,
          reasons,
          rules,
          headers: { ...baseHeaders, 'Cache-Control': 'no-store' },
          status: 404,
          body: 'Not Found',
          requestId,
          clientKey,
          method,
          path: pathInfo.pathname,
          ip,
          canDrop: opts.canDrop,
        })
      }

      if (trap.tier === 'A') {
        highConfidence = true
        score += 80
        reasons.push(trap.reason!)
        rules.push(rule(trap.reason!, 80, 'tier-A'))
        recordHoneypot(clientKey)
        escalateBan(clientKey)
        const hits = countHoneypotHits(clientKey)
        if (hits >= config.ban.decoyHits && !isGatewayPath) {
          return repeatAttackerResponse({
            reasons,
            rules,
            requestId,
            clientKey,
            method,
            path: pathInfo.pathname,
            ip,
            baseHeaders,
            canDrop: opts.canDrop,
          })
        }
        return finish({
          action: 'block',
          score: 100,
          reasons,
          rules,
          headers: { ...baseHeaders, 'Cache-Control': 'no-store' },
          status: 404,
          body: 'Not Found',
          requestId,
          clientKey,
          method,
          path: pathInfo.pathname,
          ip,
          canDrop: opts.canDrop,
        })
      }

      // Tier B
      score += 35
      reasons.push(trap.reason!)
      rules.push(rule(trap.reason!, 35, 'tier-B'))
      return finish({
        action: 'block',
        score,
        reasons,
        rules,
        headers: { ...baseHeaders, 'Cache-Control': 'no-store' },
        status: 404,
        body: 'Not Found',
        requestId,
        clientKey,
        method,
        path: pathInfo.pathname,
        ip,
        canDrop: opts.canDrop,
      })
    }

    // Custom honeypotPaths (additional)
    if (matchesExactPath(pathInfo.pathname, config.honeypotPaths)) {
      // already covered by classifyTrap for defaults; still handle extras
      if (!isCrossSiteSubresource(headers)) {
        highConfidence = true
        score += 80
        reasons.push('honeypot:hit')
        rules.push(rule('honeypot:hit', 80))
        recordHoneypot(clientKey)
        escalateBan(clientKey)
        if (countHoneypotHits(clientKey) >= config.ban.decoyHits && !isGatewayPath) {
          return repeatAttackerResponse({
            reasons,
            rules,
            requestId,
            clientKey,
            method,
            path: pathInfo.pathname,
            ip,
            baseHeaders,
            canDrop: opts.canDrop,
          })
        }
      }
      return finish({
        action: 'block',
        score: Math.max(score, 80),
        reasons,
        rules,
        headers: { ...baseHeaders, 'Cache-Control': 'no-store' },
        status: 404,
        body: 'Not Found',
        requestId,
        clientKey,
        method,
        path: pathInfo.pathname,
        ip,
        canDrop: opts.canDrop,
      })
    }

    // Robots trap path
    if (
      config.robotsTrapPath &&
      matchesExactPath(pathInfo.pathname, [config.robotsTrapPath])
    ) {
      score += 40
      reasons.push('robots:trap-hit')
      rules.push(rule('robots:trap-hit', 40))
    }

    if (isPreflight(method)) {
      return finish({
        action: 'allow',
        score: 0,
        reasons: ['bypass:options'],
        rules: [rule('bypass:options', 0)],
        headers: baseHeaders,
        requestId,
        clientKey,
        method,
        path: pathInfo.pathname,
        ip,
        canDrop: opts.canDrop,
      })
    }

    // Payment gateway paths: never challenge/decoy/ban; rate-limit forged floods
    if (isGatewayPath) {
      // Optional IP allowlist
      const gw = findGatewayAllowlist(pathInfo.pathname)
      if (gw?.sourceIpAllowlist && gw.sourceIpAllowlist.length > 0 && ip) {
        const ok = gw.sourceIpAllowlist.some(
          (c) => c === ip || ipInCidr(ip, c),
        )
        if (!ok) {
          return finish({
            action: 'block',
            score: 50,
            reasons: [...reasons, 'payments:ip-not-allowlisted'],
            rules: [...rules, rule('payments:ip-not-allowlisted', 50)],
            headers: { ...baseHeaders, 'Cache-Control': 'no-store' },
            status: 403,
            body: 'Forbidden',
            requestId,
            clientKey,
            method,
            path: pathInfo.pathname,
            ip,
            canDrop: opts.canDrop,
          })
        }
      }
      const gwMax = Math.max(10, config.rateLimit.maxRequests)
      const tracking = state.getOrCreateTracking(
        `gw:${clientKey}`,
        config.rateLimit.bufferSize,
      )
      const now = Date.now()
      tracking.buffer.push(now)
      if (tracking.buffer.countSince(now - config.rateLimit.windowMs) > gwMax) {
        return finish({
          action: 'block',
          score: 40,
          reasons: [...reasons, 'rate:exceeded', 'payments:gateway-path'],
          rules: [
            ...rules,
            rule('rate:exceeded', 40),
            rule('payments:gateway-path', 0),
          ],
          headers: {
            ...baseHeaders,
            'Cache-Control': 'no-store',
            'Retry-After': '60',
          },
          status: 429,
          body: 'Too Many Requests',
          requestId,
          clientKey,
          method,
          path: pathInfo.pathname,
          ip,
          canDrop: opts.canDrop,
        })
      }
      return finish({
        action: 'allow',
        score: 0,
        reasons: [...reasons, 'payments:gateway-path'],
        rules: [...rules, rule('payments:gateway-path', 0)],
        headers: baseHeaders,
        requestId,
        clientKey,
        method,
        path: pathInfo.pathname,
        ip,
        canDrop: opts.canDrop,
      })
    }

    const bypass = matchesBypass(pathInfo.pathname, config.bypassPaths)
    const isApi = matchesBypass(pathInfo.pathname, config.apiPaths)
    const isAsset = looksLikeStaticAsset(pathInfo.pathname)
    const isSensitive = matchesBypass(pathInfo.pathname, config.sensitiveRoutes)
    // Accept-bypass 429 only on developer-declared protectedPages.
    const isProtectedPage =
      config.protectedPages.length > 0 &&
      matchesBypass(pathInfo.pathname, config.protectedPages)

    // Active ban (never on gateway; clearance never skips)
    const ban = state.bans.get(clientKey)
    if (ban && ban.until > Date.now() && !bypass) {
      return finish({
        action: 'block',
        score: 100,
        reasons: [...reasons, 'ban:active'],
        rules: [...rules, rule('ban:active', 100)],
        headers: {
          ...baseHeaders,
          'Cache-Control': 'no-store',
          'Retry-After': String(Math.ceil((ban.until - Date.now()) / 1000)),
        },
        status: 429,
        body: 'Too Many Requests',
        requestId,
        clientKey,
        method,
        path: pathInfo.pathname,
        ip,
        canDrop: opts.canDrop,
      })
    }

    // Budgets + under-attack
    const budget = budgets.record(pathInfo.pathname)
    if (budget.underAttack) {
      reasons.push('budget:under-attack')
      rules.push(rule('budget:under-attack', 5))
    }
    if (budget.overGlobal || budget.overRoute) {
      score += 30
      reasons.push(budget.overGlobal ? 'budget:global' : 'budget:route')
      rules.push(rule(budget.overGlobal ? 'budget:global' : 'budget:route', 30))
      if (config.onSpike) {
        try {
          config.onSpike({
            path: pathInfo.pathname,
            count: budget.overGlobal ? budget.globalCount : budget.routeCount,
            windowMs: budget.overGlobal
              ? config.budgets.globalWindowMs
              : config.budgets.perRouteWindowMs,
          })
        } catch {
          // contained
        }
      }
      // Hard shed deferred until after clearance check (D5: cookie holders pass).
    }

    // Weak /24 signal
    const s24 = ipv4Slash24(ip)
    if (s24) {
      const key = `s24:${s24}`
      const tracking = state.getOrCreateTracking(key, 256)
      tracking.buffer.push(Date.now())
      const c = tracking.buffer.countSince(Date.now() - 60_000)
      if (c > 400) {
        score += 8
        reasons.push('net:/24-burst')
        rules.push(rule('net:/24-burst', 8, 'weak'))
      }
    }

    // Write origin check (off by default); webhooks/callbacks exempt
    if (
      config.writeOriginCheck.enabled &&
      ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method) &&
      !bypass &&
      !isGatewayPath
    ) {
      const origin = headerValue(headers, 'origin')
      const site = headerValue(headers, 'sec-fetch-site')
      const allowed = config.writeOriginCheck.allowedOrigins ?? []
      if (site === 'cross-site') {
        score += 25
        reasons.push('write:cross-site')
        rules.push(rule('write:cross-site', 25))
        return finish({
          action: 'block',
          score,
          reasons,
          rules,
          headers: { ...baseHeaders, 'Cache-Control': 'no-store' },
          status: 403,
          body: 'Forbidden',
          requestId,
          clientKey,
          method,
          path: pathInfo.pathname,
          ip,
          canDrop: opts.canDrop,
        })
      }
      if (allowed.length > 0 && origin && !allowed.includes(origin)) {
        return finish({
          action: 'block',
          score: 40,
          reasons: [...reasons, 'write:origin-mismatch'],
          rules: [...rules, rule('write:origin-mismatch', 40)],
          headers: { ...baseHeaders, 'Cache-Control': 'no-store' },
          status: 403,
          body: 'Forbidden',
          requestId,
          clientKey,
          method,
          path: pathInfo.pathname,
          ip,
          canDrop: opts.canDrop,
        })
      }
    }

    // Rate limits (sensitive stricter)
    if (!bypass || isSensitive || isPaymentOrder) {
      const maxReq = isSensitive || isPaymentOrder
        ? Math.min(20, config.rateLimit.maxRequests)
        : config.rateLimit.maxRequests
      const tracking = state.getOrCreateTracking(
        clientKey,
        config.rateLimit.bufferSize,
      )
      const now = Date.now()
      tracking.buffer.push(now)
      const count = tracking.buffer.countSince(now - config.rateLimit.windowMs)
      if (count > maxReq) {
        score += 35
        reasons.push(isSensitive ? 'rate:sensitive' : 'rate:exceeded')
        rules.push(rule(isSensitive ? 'rate:sensitive' : 'rate:exceeded', 35))
        escalateBan(clientKey)
        return finish({
          action: 'block',
          score: Math.max(score, config.blockThreshold),
          reasons,
          rules,
          headers: {
            ...baseHeaders,
            'Cache-Control': 'no-store',
            'Retry-After': '60',
          },
          status: 429,
          body: 'Too Many Requests',
          requestId,
          clientKey,
          method,
          path: pathInfo.pathname,
          ip,
          canDrop: opts.canDrop,
        })
      }
      if (!isAsset && !bypass && !isApi) {
        const cv = tracking.buffer.timingCv(now - config.rateLimit.windowMs)
        if (cv !== null && cv < 0.05 && count > 30) {
          score += 8
          reasons.push('behavior:low-timing-variance')
          rules.push(rule('behavior:low-timing-variance', 8, 'weak'))
        }
      }
    }

    // Verified bots
    const bot = await verifySearchBot({
      ip,
      userAgent: headerValue(headers, 'user-agent'),
      state,
    })
    if (bot === 'verified') {
      return finish({
        action: 'allow',
        score: 0,
        reasons: [...reasons, 'bot:verified'],
        rules: [...rules, rule('bot:verified', 0)],
        headers: baseHeaders,
        requestId,
        clientKey,
        method,
        path: pathInfo.pathname,
        ip,
        canDrop: opts.canDrop,
      })
    }

    // Fingerprint
    if (!bypass) {
      const fp = auditFingerprint({
        headers,
        rawHeaders: opts.rawHeaders,
        categories: config.fingerprint,
        missingHeaderScore: config.missingHeaderScore,
      })
      score += fp.score
      reasons.push(...fp.reasons)
      for (const r of fp.reasons) {
        rules.push(rule(r, 10, 'fingerprint'))
      }
    }

    // Overload: shed suspicious traffic after fingerprint so UA score is known
    const overloaded = overload.isOverloaded()
    if (overloaded && (score >= 20 || highConfidence) && !bypass) {
      return finish({
        action: 'block',
        score: Math.max(score, 60),
        reasons: [...reasons, 'overload:shed'],
        rules: [...rules, rule('overload:shed', 40)],
        headers: {
          ...baseHeaders,
          'Cache-Control': 'no-store',
          'Retry-After': '5',
        },
        status: 503,
        body: 'Service Unavailable',
        requestId,
        clientKey,
        method,
        path: pathInfo.pathname,
        ip,
        canDrop: opts.canDrop,
      })
    }

    const cookieRead = readClearanceCookie(
      headers,
      config.cookie.name,
      insecureLocal,
      config.cookie.maxTokenBytes,
    )
    let hasClearance = false
    if (!cookieRead.ok) {
      if (cookieRead.reason !== 'cookie:missing') {
        reasons.push(cookieRead.reason)
        rules.push(rule(cookieRead.reason, 5))
      }
    } else {
      const clearance = validateClearance({
        token: cookieRead.token,
        secrets: config.secrets,
        userAgent: headerValue(headers, 'user-agent'),
        ip,
        bindIpPrefix: config.cookie.bindIpPrefix,
      })
      if (clearance.valid) {
        const cid = clearance.id
        if (cid && config.cookie.maxRequests > 0) {
          let buf = cookieBudgets.get(cid)
          if (!buf) {
            buf = new TimestampBuffer(256)
            cookieBudgets.set(cid, buf, config.cookie.requestWindowMs * 2)
          }
          const now = Date.now()
          buf.push(now)
          if (
            buf.countSince(now - config.cookie.requestWindowMs) >
            config.cookie.maxRequests
          ) {
            reasons.push('cookie:budget')
            rules.push(rule('cookie:budget', 40))
            hasClearance = false
          } else {
            hasClearance = true
          }
        } else {
          hasClearance = true
        }
      } else {
        reasons.push(clearance.reason ?? 'cookie:invalid')
        rules.push(rule(clearance.reason ?? 'cookie:invalid', 5))
      }
    }

    // Global budget shed (identity-independent). Clearance holders are not locked out (D5).
    if (
      budget.overGlobal &&
      !hasClearance &&
      !bypass &&
      !isGatewayPath
    ) {
      return finish({
        action: 'block',
        score: Math.max(score, 60),
        reasons,
        rules,
        headers: {
          ...baseHeaders,
          'Cache-Control': 'no-store',
          'Retry-After': '5',
        },
        status: 429,
        body: 'Too Many Requests',
        requestId,
        clientKey,
        method,
        path: pathInfo.pathname,
        ip,
        canDrop: opts.canDrop,
      })
    }

    if (pathInfo.pathname === config.challenge.path && method === 'GET') {
      return challengeDecision({
        requestId,
        clientKey,
        method,
        path: pathInfo.pathname,
        ip,
        headers,
        isHttps,
        insecureLocal,
        returnPath: sanitizeReturnPath(url.searchParams.get('return') ?? '/'),
        baseHeaders,
        reasons,
        rules,
        score,
        underAttack: budget.underAttack,
        canDrop: opts.canDrop,
      })
    }

    if (pathInfo.pathname === config.challenge.verifyPath) {
      return finish({
        action: 'block',
        score: 20,
        reasons: [...reasons, 'verify:method'],
        rules: [...rules, rule('verify:method', 20)],
        headers: { ...baseHeaders, 'Cache-Control': 'no-store' },
        status: 405,
        body: 'Method Not Allowed',
        requestId,
        clientKey,
        method,
        path: pathInfo.pathname,
        ip,
        canDrop: opts.canDrop,
      })
    }

    // Order paths optional requireClearance
    if (isPaymentOrder) {
      const reqClearance =
        config.payments.stripe?.requireClearance ||
        config.payments.razorpay?.requireClearance ||
        config.payments.cashfree?.requireClearance
      if (reqClearance && !hasClearance) {
        return finish({
          action: 'block',
          score: 40,
          reasons: [...reasons, 'payments:clearance-required'],
          rules: [...rules, rule('payments:clearance-required', 40)],
          headers: {
            ...baseHeaders,
            'Content-Type': 'application/json; charset=utf-8',
            'Cache-Control': 'no-store',
          },
          status: 429,
          body: JSON.stringify({
            error: 'clearance_required',
            message:
              'Solve the checkout challenge first. Native mobile apps cannot complete this flow.',
          }),
          requestId,
          clientKey,
          method,
          path: pathInfo.pathname,
          ip,
          canDrop: opts.canDrop,
        })
      }
    }

    if (bypass || isAsset) {
      return finish({
        action: 'allow',
        score,
        reasons: [...reasons, bypass ? 'bypass:path' : 'bypass:asset'],
        rules: [...rules, rule(bypass ? 'bypass:path' : 'bypass:asset', 0)],
        headers: baseHeaders,
        requestId,
        clientKey,
        method,
        path: pathInfo.pathname,
        ip,
        canDrop: opts.canDrop,
      })
    }

    // API paths: never challenge
    if (isApi) {
      if (highConfidence || score >= config.blockThreshold) {
        return finish({
          action: 'block',
          score,
          reasons,
          rules,
          headers: { ...baseHeaders, 'Cache-Control': 'no-store' },
          status: 403,
          body: 'Forbidden',
          requestId,
          clientKey,
          method,
          path: pathInfo.pathname,
          ip,
          canDrop: opts.canDrop,
        })
      }
      return finish({
        action: 'allow',
        score,
        reasons: [...reasons, 'api:no-challenge'],
        rules: [...rules, rule('api:no-challenge', 0)],
        headers: baseHeaders,
        requestId,
        clientKey,
        method,
        path: pathInfo.pathname,
        ip,
        canDrop: opts.canDrop,
      })
    }

    const automation = hasAutomationSignals(headers, score, reasons)
    const canChallenge = isTopLevelHtmlGet(method, headers)

    /*
     * A1/A2: protectedPages — every cookieless GET/HEAD/POST is refused
     * (challenge when suitable, else 429). Verified bots already returned;
     * bypass paths excepted. Link-preview bots that are not DNS-verified
     * are also refused here — document that they need allowlisting or
     * verified-bot DNS, or must be removed from protectedPages.
     */
    if (
      isProtectedPage &&
      !hasClearance &&
      !isApi &&
      !bypass &&
      (method === 'GET' || method === 'HEAD' || method === 'POST')
    ) {
      if (method === 'GET' && canChallenge) {
        reasons.push('protect:no-cookie')
        rules.push(rule('protect:no-cookie', 50))
        return challengeDecision({
          requestId,
          clientKey,
          method,
          path: pathInfo.pathname,
          ip,
          headers,
          isHttps,
          insecureLocal,
          returnPath: sanitizeReturnPath(
            `${pathInfo.pathname}${pathInfo.search ? `?${pathInfo.search}` : ''}`,
          ),
          baseHeaders,
          reasons,
          rules,
          score: Math.max(score, 50),
          underAttack: budget.underAttack,
          canDrop: opts.canDrop,
        })
      }
      return finish({
        action: 'block',
        score: Math.max(score, 50),
        reasons: [
          ...reasons,
          automation ? 'protect:automation-no-cookie' : 'protect:no-cookie',
        ],
        rules: [
          ...rules,
          rule(
            automation ? 'protect:automation-no-cookie' : 'protect:no-cookie',
            50,
          ),
        ],
        headers: {
          ...baseHeaders,
          'Cache-Control': 'no-store',
          'Retry-After': '60',
        },
        status: 429,
        body: 'Too Many Requests',
        requestId,
        clientKey,
        method,
        path: pathInfo.pathname,
        ip,
        canDrop: opts.canDrop,
      })
    }

    if (!canChallenge) {
      if (highConfidence || score >= config.blockThreshold) {
        return finish({
          action: 'block',
          score,
          reasons,
          rules,
          headers: { ...baseHeaders, 'Cache-Control': 'no-store' },
          status: 403,
          body: 'Forbidden',
          requestId,
          clientKey,
          method,
          path: pathInfo.pathname,
          ip,
          canDrop: opts.canDrop,
        })
      }
      return finish({
        action: 'allow',
        score,
        reasons,
        rules,
        headers: baseHeaders,
        requestId,
        clientKey,
        method,
        path: pathInfo.pathname,
        ip,
        canDrop: opts.canDrop,
      })
    }

    if (hasClearance) {
      return finish({
        action: 'allow',
        score,
        reasons: [...reasons, 'cookie:clearance'],
        rules: [...rules, rule('cookie:clearance', 0)],
        headers: baseHeaders,
        requestId,
        clientKey,
        method,
        path: pathInfo.pathname,
        ip,
        canDrop: opts.canDrop,
      })
    }

    if (highConfidence && score >= 80) {
      return finish({
        action: 'block',
        score,
        reasons,
        rules,
        headers: { ...baseHeaders, 'Cache-Control': 'no-store' },
        status: 403,
        body: 'Forbidden',
        requestId,
        clientKey,
        method,
        path: pathInfo.pathname,
        ip,
        canDrop: opts.canDrop,
      })
    }

    const unknownBrowser =
      config.challengeUnknownBrowsers &&
      !headerValue(headers, 'sec-fetch-mode') &&
      !headerValue(headers, 'accept-language')

    if (
      score >= config.challengeThreshold ||
      score >= config.blockThreshold ||
      unknownBrowser ||
      budget.underAttack
    ) {
      if (unknownBrowser) {
        reasons.push('challenge:unknown-browser')
        rules.push(rule('challenge:unknown-browser', 15))
      }
      return challengeDecision({
        requestId,
        clientKey,
        method,
        path: pathInfo.pathname,
        ip,
        headers,
        isHttps,
        insecureLocal,
        returnPath: sanitizeReturnPath(
          `${pathInfo.pathname}${pathInfo.search ? `?${pathInfo.search}` : ''}`,
        ),
        baseHeaders,
        reasons,
        rules,
        score,
        underAttack: budget.underAttack,
        canDrop: opts.canDrop,
      })
    }

    return finish({
      action: 'allow',
      score,
      reasons,
      rules,
      headers: baseHeaders,
      requestId,
      clientKey,
      method,
      path: pathInfo.pathname,
      ip,
      canDrop: opts.canDrop,
    })
  }

  function hasAutomationSignals(
    headers: Record<string, string | string[] | undefined>,
    score: number,
    reasons: string[],
  ): boolean {
    if (score >= 25) return true
    return reasons.some(
      (r) =>
        r.startsWith('ua:httpLibraries') ||
        r.startsWith('ua:headlessTools') ||
        r.startsWith('ua:aiTraining') ||
        r === 'ua:missing',
    ) || Boolean(headerValue(headers, 'user-agent')?.includes('curl/'))
  }

  function findGatewayAllowlist(
    pathname: string,
  ): PaymentGatewayPaths | undefined {
    for (const g of [
      config.payments.stripe,
      config.payments.razorpay,
      config.payments.cashfree,
    ]) {
      if (!g) continue
      if (
        matchesBypass(pathname, g.webhookPaths) ||
        matchesBypass(pathname, g.callbackPaths)
      ) {
        return g
      }
    }
    return undefined
  }

  function challengeDecision(opts: {
    requestId: string
    clientKey: string
    method: string
    path: string
    ip: string | null
    headers: Record<string, string | string[] | undefined>
    isHttps: boolean
    insecureLocal: boolean
    returnPath: string
    baseHeaders: Record<string, string>
    reasons: string[]
    rules: DecisionRule[]
    score: number
    underAttack: boolean
    canDrop: boolean
  }): Promise<Decision> {
    let difficulty = config.challenge.difficulty
    if (opts.underAttack) {
      difficulty = Math.min(
        28,
        difficulty + config.budgets.attackDifficultyBonus,
      )
    }
    const { token } = issueChallenge({
      secrets: config.secrets,
      difficulty,
      ttlMs: config.challenge.ttlMs,
      userAgent: headerValue(opts.headers, 'user-agent'),
    })
    const page = renderChallengePage({
      challengeToken: token,
      difficulty,
      verifyPath: config.challenge.verifyPath,
      returnPath: opts.returnPath,
      insecureHttp: !opts.isHttps && !opts.insecureLocal,
    })
    return finish({
      action: 'challenge',
      score: opts.score,
      reasons: [...opts.reasons, 'challenge:issued'],
      rules: [...opts.rules, rule('challenge:issued', 0, `bits=${difficulty}`)],
      headers: { ...opts.baseHeaders, ...page.headers },
      status: 403,
      body: page.html,
      requestId: opts.requestId,
      clientKey: opts.clientKey,
      method: opts.method,
      path: opts.path,
      ip: opts.ip,
      canDrop: opts.canDrop,
    })
  }

  function repeatAttackerResponse(opts: {
    reasons: string[]
    rules: DecisionRule[]
    requestId: string
    clientKey: string
    method: string
    path: string
    ip: string | null
    baseHeaders: Record<string, string>
    canDrop: boolean
  }): Promise<Decision> {
    const strategy = config.repeatAttackerStrategy
    if (strategy === 'drop') {
      return finish({
        action: 'drop',
        score: 100,
        reasons: [...opts.reasons, 'repeat:drop'],
        rules: [...opts.rules, rule('repeat:drop', 100)],
        headers: {},
        destroySocket: true,
        requestId: opts.requestId,
        clientKey: opts.clientKey,
        method: opts.method,
        path: opts.path,
        ip: opts.ip,
        canDrop: opts.canDrop,
      })
    }
    if (strategy === 'block') {
      return finish({
        action: 'block',
        score: 100,
        reasons: [...opts.reasons, 'repeat:block'],
        rules: [...opts.rules, rule('repeat:block', 100)],
        headers: { ...opts.baseHeaders, 'Cache-Control': 'no-store' },
        status: 403,
        body: 'Forbidden',
        requestId: opts.requestId,
        clientKey: opts.clientKey,
        method: opts.method,
        path: opts.path,
        ip: opts.ip,
        canDrop: opts.canDrop,
      })
    }
    const d = decoyResponse()
    return finish({
      action: 'decoy',
      score: 100,
      reasons: [...opts.reasons, 'repeat:decoy'],
      rules: [...opts.rules, rule('repeat:decoy', 100)],
      headers: { ...opts.baseHeaders, ...d.headers },
      status: d.status,
      body: d.body,
      requestId: opts.requestId,
      clientKey: opts.clientKey,
      method: opts.method,
      path: opts.path,
      ip: opts.ip,
      canDrop: opts.canDrop,
    })
  }

  async function finish(input: {
    action: DecisionAction
    score: number
    reasons: string[]
    rules: DecisionRule[]
    headers: Record<string, string>
    status?: number
    body?: string | Uint8Array
    destroySocket?: boolean
    requestId: string
    clientKey: string
    method: string
    path: string
    ip: string | null
    canDrop: boolean
  }): Promise<Decision> {
    let action = mapDrop(input.action, input.canDrop)
    if (action !== input.action && input.action === 'drop') {
      input.reasons = [...input.reasons, 'drop:fallback-block']
      input.rules = [...input.rules, rule('drop:fallback-block', 0)]
      input.destroySocket = false
      input.status = input.status ?? 403
      input.body = input.body ?? 'Forbidden'
      input.headers = {
        ...input.headers,
        'Cache-Control': 'no-store',
      }
    }
    action = applyMode(action)
    const decision: Decision = {
      action,
      score: input.score,
      reasons: input.reasons,
      rules: input.rules,
      headers: input.headers,
      status: input.status,
      body: input.body,
      destroySocket: input.destroySocket && input.canDrop,
      requestId: input.requestId,
      clientKey: input.clientKey,
    }
    await emit(
      {
        time: new Date().toISOString(),
        requestId: input.requestId,
        clientKey: input.clientKey,
        method: input.method,
        path: input.path,
        reasons: input.reasons,
        score: input.score,
        action: input.action,
        mode: config.mode,
        rules: input.rules,
      },
      input.ip,
    )
    return decision
  }

  function recordHoneypot(clientKey: string): void {
    const now = Date.now()
    let rec = state.honeypots.get(clientKey)
    if (!rec) rec = { timestamps: [] }
    rec.timestamps.push(now)
    const windowStart = now - config.ban.decoyWindowMs
    rec.timestamps = rec.timestamps.filter((t) => t >= windowStart).slice(-20)
    state.honeypots.set(clientKey, rec, config.ban.decoyWindowMs)
  }

  function countHoneypotHits(clientKey: string): number {
    const rec = state.honeypots.get(clientKey)
    if (!rec) return 0
    const windowStart = Date.now() - config.ban.decoyWindowMs
    return rec.timestamps.filter((t) => t >= windowStart).length
  }

  function escalateBan(clientKey: string): void {
    const now = Date.now()
    const prev = state.bans.get(clientKey)
    const level = prev && prev.until > now ? prev.level + 1 : 1
    const duration = Math.min(
      config.ban.maxMs,
      config.ban.initialMs * config.ban.multiplier ** (level - 1),
    )
    state.bans.set(
      clientKey,
      { until: now + duration, level, hits: (prev?.hits ?? 0) + 1 },
      duration,
    )
  }

  async function handleVerify(
    request: Request,
    client: ClientInfo,
    bodyText: string,
  ): Promise<Decision> {
    return tryCatchAsync(
      async () => {
        const requestId = newRequestId()
        const headers: Record<string, string | string[] | undefined> = {}
        request.headers.forEach((v, k) => {
          headers[k] = v
        })
        const url = new URL(request.url)
        const host = headerValue(headers, 'host') ?? url.host
        const isHttps = url.protocol === 'https:'
        const insecureLocal = isInsecureLocalhost(host, url.protocol)
        const ip =
          normalizeIp(client.ip) ??
          resolveClientIp({
            remoteAddress: null,
            forwardedFor: headerValue(headers, 'x-forwarded-for'),
            trustProxy: config.trustProxy,
            clientIpHeaderValue: config.clientIpHeader
              ? headerValue(headers, config.clientIpHeader)
              : null,
          })
        const clientKey = clientKeyFor(ip)
        const baseHeaders = hardeningHeaders(isHttps)

        if (request.method.toUpperCase() !== 'POST') {
          return {
            action: applyMode('block'),
            score: 20,
            reasons: ['verify:method'],
            rules: [rule('verify:method', 20)],
            headers: { ...baseHeaders, 'Cache-Control': 'no-store' },
            status: 405,
            body: 'Method Not Allowed',
            requestId,
            clientKey,
          }
        }
        if (bodyText.length > config.challenge.maxBodyBytes) {
          return {
            action: applyMode('block'),
            score: 40,
            reasons: ['verify:body-too-large'],
            rules: [rule('verify:body-too-large', 40)],
            headers: { ...baseHeaders, 'Cache-Control': 'no-store' },
            status: 413,
            body: 'Payload Too Large',
            requestId,
            clientKey,
          }
        }

        let buf = state.rateVerify.get(clientKey)
        if (!buf) {
          buf = new TimestampBuffer(64)
          state.rateVerify.set(clientKey, buf)
        }
        const now = Date.now()
        buf.push(now)
        if (buf.countSince(now - 60_000) > 30) {
          return {
            action: applyMode('block'),
            score: 50,
            reasons: ['verify:rate'],
            rules: [rule('verify:rate', 50)],
            headers: { ...baseHeaders, 'Cache-Control': 'no-store' },
            status: 429,
            body: 'Too Many Requests',
            requestId,
            clientKey,
          }
        }

        let parsed: unknown
        try {
          parsed = JSON.parse(bodyText)
        } catch {
          return {
            action: applyMode('block'),
            score: 30,
            reasons: ['verify:json'],
            rules: [rule('verify:json', 30)],
            headers: { ...baseHeaders, 'Cache-Control': 'no-store' },
            status: 400,
            body: 'Bad Request',
            requestId,
            clientKey,
          }
        }
        if (!parsed || typeof parsed !== 'object') {
          return {
            action: applyMode('block'),
            score: 30,
            reasons: ['verify:shape'],
            rules: [rule('verify:shape', 30)],
            headers: { ...baseHeaders, 'Cache-Control': 'no-store' },
            status: 400,
            body: 'Bad Request',
            requestId,
            clientKey,
          }
        }
        const obj = parsed as Record<string, unknown>
        const token = typeof obj.token === 'string' ? obj.token : ''
        const nonce = typeof obj.nonce === 'string' ? obj.nonce : ''
        const returnPath = sanitizeReturnPath(obj.returnPath)
        void obj.signals

        const ch = parseChallengeToken(token, config.secrets)
        if (!ch.ok) {
          return {
            action: applyMode('block'),
            score: 40,
            reasons: [ch.reason],
            rules: [rule(ch.reason, 40)],
            headers: { ...baseHeaders, 'Cache-Control': 'no-store' },
            status: 400,
            body: 'Bad Request',
            requestId,
            clientKey,
          }
        }
        const solved = verifySolution({
          challenge: ch.challenge,
          nonce,
          userAgent: headerValue(headers, 'user-agent'),
        })
        if (!solved.ok) {
          return {
            action: applyMode('block'),
            score: 40,
            reasons: [solved.reason],
            rules: [rule(solved.reason, 40)],
            headers: { ...baseHeaders, 'Cache-Control': 'no-store' },
            status: 400,
            body: 'Bad Request',
            requestId,
            clientKey,
          }
        }

        // A5: atomic check-and-set (memory + optional Redis storage)
        let claimed = state.redeemed.setIfAbsent(
          ch.challenge.id,
          true,
          config.challenge.ttlMs,
        )
        if (claimed && config.storage?.setIfAbsent) {
          const remote = await config.storage.setIfAbsent(
            'redeem',
            ch.challenge.id,
            '1',
            config.challenge.ttlMs,
          )
          if (!remote) {
            state.redeemed.delete(ch.challenge.id)
            claimed = false
          }
        } else if (claimed && config.storage && !config.storage.setIfAbsent) {
          const existing = await config.storage.get('redeem', ch.challenge.id)
          if (existing !== null) {
            state.redeemed.delete(ch.challenge.id)
            claimed = false
          } else {
            await config.storage.set(
              'redeem',
              ch.challenge.id,
              '1',
              config.challenge.ttlMs,
            )
          }
        }
        if (!claimed) {
          return {
            action: applyMode('block'),
            score: 50,
            reasons: ['challenge:replay'],
            rules: [rule('challenge:replay', 50)],
            headers: { ...baseHeaders, 'Cache-Control': 'no-store' },
            status: 400,
            body: 'Bad Request',
            requestId,
            clientKey,
          }
        }
        const cookie = createClearanceCookie({
          secrets: config.secrets,
          name: config.cookie.name,
          ttlMs: config.cookie.ttlMs,
          userAgent: headerValue(headers, 'user-agent'),
          ip,
          bindIpPrefix: config.cookie.bindIpPrefix,
          insecureLocal,
        })
        return {
          action: 'allow',
          score: 0,
          reasons: ['challenge:solved'],
          rules: [rule('challenge:solved', 0)],
          headers: {
            ...baseHeaders,
            'Content-Type': 'application/json; charset=utf-8',
            'Cache-Control': 'no-store',
            'Set-Cookie': cookie.headerValue,
          },
          status: 200,
          body: JSON.stringify({ ok: true, returnPath }),
          requestId,
          clientKey,
        }
      },
      async (err) => {
        console.error('[ai-gatekeeper] verify error:', err)
        return {
          action: config.failMode === 'closed' ? applyMode('block') : 'allow',
          score: 0,
          reasons: ['internal-error'],
          rules: [rule('internal-error', 0)],
          headers: { 'Cache-Control': 'no-store' },
          status: config.failMode === 'closed' ? 503 : 200,
          body:
            config.failMode === 'closed'
              ? 'Service Unavailable'
              : '{"ok":false}',
          requestId: newRequestId(),
          clientKey: clientKeyFor(client.ip),
        }
      },
    )
  }

  async function decideFromNode(input: {
    method: string
    url: string
    headers: Record<string, string | string[] | undefined>
    rawHeaders?: string[]
    remoteAddress?: string | null
    encrypted?: boolean
    canDrop?: boolean
  }): Promise<Decision> {
    const host = headerValue(input.headers, 'host') ?? 'localhost'
    const proto = input.encrypted ? 'https' : 'http'
    const path = input.url.startsWith('http')
      ? input.url
      : `${proto}://${host}${input.url.startsWith('/') ? '' : '/'}${input.url}`

    const ip = resolveClientIp({
      remoteAddress: input.remoteAddress ?? null,
      forwardedFor: headerValue(input.headers, 'x-forwarded-for'),
      trustProxy: config.trustProxy,
      clientIpHeaderValue: config.clientIpHeader
        ? headerValue(input.headers, config.clientIpHeader)
        : null,
    })

    const headersInit: Record<string, string> = {}
    for (const [k, v] of Object.entries(input.headers)) {
      if (v === undefined) continue
      const raw = Array.isArray(v) ? v.join(', ') : v
      headersInit[k] = stripControlChars(raw)
    }

    const request = new Request(path, {
      method: input.method,
      headers: headersInit,
    })

    return decideInner(request, { ip }, {
      canDrop: input.canDrop ?? true,
      rawHeaders: input.rawHeaders,
    })
  }

  function checkStatsToken(token: string): boolean {
    const now = Date.now()
    statsAttempts.push(now)
    if (statsAttempts.countSince(now - 60_000) > 30) return false
    if (!statsToken) return false
    if (token.length !== statsToken.length) {
      // still compare to keep timing flatter
      safeEqualStr(token, statsToken)
      return false
    }
    return safeEqualStr(token, statsToken)
  }

  return {
    config,
    decide,
    decideFromNode,
    handleVerify,
    getReport: (windowMinutes) => report.snapshot(windowMinutes),
    checkStatsToken,
    paymentEvents,
    async dispose() {
      state.dispose()
      cookieBudgets.dispose()
      budgets.dispose()
      overload.dispose()
      paymentEvents.dispose()
      await logger.dispose()
    },
  }
}
