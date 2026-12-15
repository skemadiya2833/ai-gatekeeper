# ai-gatekeeper

Protect Node.js web applications against automated bots, AI scrapers, headless browsers, secret-file hunters, exploit scanners, and payment-endpoint abuse — enabled from **one place** at application initialization.

This package reduces automated abuse. It is **not** unbreakable, does **not** remove application vulnerabilities, and will not stop a determined attacker driving a real browser.

## Threat model

**In scope:** scraping, AI crawlers, scripted/headless clients, secret and exploit path scanning (fast or slow), bursts, slow/oversized requests, card-testing and webhook abuse, attacks on the gatekeeper itself.

**Out of scope:** application logic flaws, injection in app queries, authn/authz, vulnerable dependencies, already-leaked secrets, TLS setup, volumetric DDoS, real-browser attackers, traffic that never reaches Node (CDN/static at the edge).

## Install

```bash
npm install ai-gatekeeper
```

**Zero runtime dependencies.** Framework adapters (`express` / `koa` / `fastify` / `next`) are optional and provided by your app — they are not declared as package peers so this package stays a clean zero-deps install for supply-chain scanners.

Runtime: Node.js `^22.24.0 || ^24.24.0 || >=26.15.0` (December 2026 security floors). Build with `tsdown` on Node `^22.18 || ^24.11 || >=26`. Use `.nvmrc` (`24.24.0`). Recommended adapter floors: Express `>=4 <6`, Koa `^2 || ^3`, Fastify `^5`, Next.js `>=16.2.11`.

## Quick start — run `monitor` first

```js
import { gatekeeper } from 'ai-gatekeeper/express'

app.use(
  gatekeeper({
    mode: 'monitor', // switch to 'enforce' after reviewing events
    secret: process.env.GK_SECRET, // min 32 bytes
    trustProxy: { hops: 1 },
    apiPaths: ['/api'],
    protectedPages: ['/', '/pricing', '/checkout'],
    payments: {
      stripe: {
        webhookPaths: ['/webhooks/stripe'],
        callbackPaths: ['/payments/stripe/return'],
        orderPaths: ['/api/create-payment-intent'],
      },
    },
  }),
)
```

**Emergency switch:** set `GATEKEEPER_FORCE_MONITOR=1` to force monitor mode regardless of config.

## Adapters

| Import | Notes |
| --- | --- |
| `ai-gatekeeper` | Core `decide(Request, { ip })` — `drop` falls back to `block` |
| `ai-gatekeeper/express` | Express 4/5 — register **before** routes |
| `ai-gatekeeper/koa` | Koa — register **before** routes |
| `ai-gatekeeper/fastify` | Fastify 5 + `skip-override` — register **before** routes |
| `ai-gatekeeper/next` | Next.js **≥ 16.2.11** (recommend latest); `proxy.ts`; **require** `clientIpHeader`; matcher must **not** exclude dotted paths |
| `ai-gatekeeper/node` | `createServer`, `harden` (timeouts, optional per-IP connection cap). Does **not** enable `insecureHTTPParser`. **HTTP/2 is not covered** by the Node adapter — terminate HTTP/2 at a reverse proxy or use a separate h2 stack with its own limits. |
| `ai-gatekeeper/payments` | Stripe / Razorpay / Cashfree raw-body signature helpers |

**Middleware order:** routes registered before the gatekeeper are unprotected. `gatekeeper doctor` warns about this for Express/Koa/Fastify/Node; it cannot inspect your app tree.

## Important behaviours

- **Traps before bypass:** Tier A (`.env*`, VCS, keys, wp/php probes) and Tier B (ambiguous configs/backups). First hit → opaque 404. Legitimate: `/.well-known/*`, `robots.txt`, Firebase messaging SW, etc.
- **`apiPaths`:** rate limited, never challenged.
- **`protectedPages`, no cookie:** every cookieless GET/HEAD/POST is refused (HTML GET → challenge when possible, otherwise **429**), including scripts that send full browser headers and `Accept: */*`. Verified search bots (DNS forward-confirmed) and `bypassPaths` are excepted. **Link-preview bots** (Slack/iMessage/etc.) that are not DNS-verified will also be refused on protected pages — allowlist them via `bypassPaths`, keep previews off protected URLs, or rely on verified-bot DNS where applicable. Default `protectedPages` is empty.
- **Client IP:** without `trustProxy` and/or `clientIpHeader`, unknown IPs get unique keys — per-IP rate limits, bans, `/24` grouping, and IP-bound cookies do not stick. See [SECURITY.md](./SECURITY.md). Next.js **requires** `clientIpHeader`.
- **Clearance cookie:** skips challenge only — never limits, traps, or bans.
- **Payments:** never challenge/decoy/ban gateway webhooks/callbacks; generous limits. Signature helpers verify exact raw bytes; official SDKs remain recommended.
- **Explain-why:** every `Decision` includes `rules: { rule, weight, detail? }[]`.
- **`drop`:** only where the adapter owns the socket; Web Request / Next → `block`.

## Typed config (validated at boot)

Documented defaults include: `mode` (`enforce`), `difficulty` (18 bits), `challengeUnknownBrowsers` (`false`), `banDurationMs` (60000), `cookieTtlMs` (1 day), `bypassPaths`, `apiPaths`, `protectedPages`, `sensitiveRoutes`, `payments`, `aiCrawlers`, `honeypotPaths`, `maxCacheEntries` (**50000**), `onEvent`. Invalid values throw a clear `[ai-gatekeeper] invalid configuration: …` error.

## CLI

```bash
npx gatekeeper doctor
```

Checks missing secret, empty `protectedPages`, unset trustProxy, Node security patch, unwritable log directory, live keys outside production, secret-like files under public dirs, middleware order. Never prints key values. Empty `protectedPages` is an **error** — a fresh install otherwise protects no HTML pages from cookieless clients.

In-process report: `gk.getReport(60)` (top probed paths, rates, actions, busiest UTC hours).

## robots.txt helper

```js
import { buildRobotsTxt } from 'ai-gatekeeper'
buildRobotsTxt({
  disallowGoogleExtended: true,
  disallowApplebotExtended: true,
  decoyPath: '/gk-robots-trap',
})
```

## Performance

Target: **&lt; 1 ms** p99 on the in-memory path (excluding DNS / Redis).

Measured on Windows (Node 24.13): p99 ≈ **0.05 ms** (see `npm run bench`). Linux numbers: run CI / `npm run bench` on Ubuntu (not measured in the author Windows session for this revision).

## Security

See [SECURITY.md](./SECURITY.md) for private vulnerability reporting.

## Attacker residuals

| Issue | Notes |
| --- | --- |
| API clients on `apiPaths` | By design — never challenged |
| Solved PoW at botnet scale | Raises cost only |
| Stealth real browsers | Out of scope |
| Serverless memory split | Use Redis `StorageAdapter` |
| CDN-served secrets | Never reach Node — out of scope |
| Missing `allowedHosts` | Enable in production |
| Payment helpers vs official SDKs | Prefer SDKs; helpers are zero-dep alternatives |

## License

MIT
