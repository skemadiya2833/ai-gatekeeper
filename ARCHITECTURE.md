# Architecture

## Verified versions (build time)

| Component | Version / fact | Source |
| --- | --- | --- |
| Runtime | Node `>=22` | package engines |
| Known secure patches | 22.24.0, 24.24.0, 26.15.0 | Node.js security releases 2026-12-09 |
| Bundler | tsdown `0.23.10` (needs Node `^22.18 \|\| ^24.11 \|\| >=26` to build) | https://tsdown.dev/guide/getting-started |
| TypeScript | `7.0.2` (declaration emit succeeded; no fallback to 6.x required) | npm + local build |
| Next.js adapter target | 16 `proxy.ts`, Node runtime, no `runtime` option | https://nextjs.org/docs/app/api-reference/file-conventions/proxy |
| Fastify skip-override | `plugin[Symbol.for('skip-override')] = true` | https://fastify.dev/docs/v5.12.x/Reference/Plugins/ |
| OpenAI UA tokens | GPTBot, OAI-SearchBot, ChatGPT-User, OAI-AdsBot | https://developers.openai.com/api/docs/bots |
| Anthropic tokens | ClaudeBot, Claude-User, Claude-SearchBot | Anthropic Help Center (names; full UA strings not officially published) |
| Google-Extended / Applebot-Extended | robots.txt control tokens only | Google / Apple docs |

## File tree

```
src/
  index.ts, express|koa|fastify|next|node|payments|cli.ts
  types.ts, config.ts (boot validation), versions.ts
  core/
    engine.ts, path.ts, traps.ts, fingerprint.ts
    budgets.ts, overload.ts, harden-headers.ts
  payments/   stripe, razorpay, cashfree, events
  challenge/, decoy/, logging/ (+ report.ts)
  bots/, adapters/, cli/doctor.ts, utils/
SECURITY.md
```

## Pipeline (cheapest first)

1. Identity / host allowlist / limits
2. Path normalize (decode, lowercase, collapse, resolve dots)
3. **Traps** (Tier A/B) before bypass
4. Robots decoy path score
5. Payment gateway paths (never challenge/ban)
6. Ban / budgets / /24 weak signal / overload shed
7. Optional write Origin check
8. Rate limits (stricter on sensitive + order paths)
9. Verified bots → fingerprint → clearance
10. `apiPaths` never challenged; `protectedPages` + automation → 429
11. Challenge / block thresholds; under-attack raises difficulty

## Decision actions

`allow | challenge | block | decoy | drop` (+ `rules[]` explain-why).
`drop` → `block` when the adapter cannot control the socket.
