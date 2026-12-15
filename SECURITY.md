# Security Policy

## Supported versions

Security fixes are applied to the latest published `1.x` release line of `ai-gatekeeper`.

## Reporting a vulnerability

Please report vulnerabilities **privately**. Do not open a public GitHub issue for security bugs.

1. Email **security@example.com** with a description, impact assessment, and reproduction steps.
2. Include package version, Node.js version, and OS.
3. Allow up to **7 business days** for an initial response.
4. Do not include live payment secrets, customer PII, or full production logs.

We will coordinate a fix and disclosure timeline. Public credit is optional and given only with your consent.

## Scope notes

This package reduces automated abuse. It does not guarantee protection against:

- Application logic flaws or injection bugs
- Stolen or leaked credentials
- Volumetric DDoS (use a CDN / network layer)
- Determined attackers driving real browsers
- Assets never reaching Node (CDN / reverse-proxy static files)

Payment signature helpers follow current gateway documentation; official SDKs remain the recommended alternative for production verification.

## Client IP identity (required for rate limits and bans)

When `trustProxy` is unset/`false` **and** `clientIpHeader` is unset, boot logs a
**CRITICAL** warning and `gatekeeper doctor` fails with
`client-identity-unreliable`.

If the socket IP is also missing (common behind reverse proxies and in Next.js
without a trusted header), each request gets a unique `unk:…` client key.

**Disabled / ineffective with unknown IP keys:**

- Per-IP rate limits
- Per-IP bans
- IPv4 `/24` grouping
- IP-bound clearance cookies
- Per-IP decoy escalation

**Still active:** path traps, URL/header size limits, global and per-route
budgets, fingerprint scoring, HTML challenges, `apiPaths` rules, Tier A/B traps.

**Fix:** set `trustProxy: { hops: N }` and/or `clientIpHeader` (Next.js adapter
**requires** `clientIpHeader`). Run `npx gatekeeper doctor` after deploy.
