# Changelog

All notable changes to this project are documented in this file.

## [1.0.1] — 2026-12-15

### Changed
- Removed optional framework `peerDependencies` so the published package is a true zero-dependency install (Socket no longer attributes Express/Koa/Fastify/Next supply-chain alerts to this package)
- Documented recommended adapter version floors in README and `package.json` `gatekeeperAdapters`
- Build: DTS via classic `tsc` (TypeScript 5.9); CLI bin points at `dist/cli.cjs`; local publish does not require npm provenance

## [1.0.0] — 2026-12-15

### Added
- Zero-dependency dual ESM/CJS TypeScript package `ai-gatekeeper`
- Adapters: Express, Koa, Fastify 5, Next.js ≥16.2.11, raw Node `createServer` + `harden`
- Pipeline: path traps before bypass, fingerprinting, PoW challenges, clearance cookies with per-cookie budgets
- `protectedPages` cookieless refusal (challenge or 429); `gatekeeper doctor` errors if empty
- Client-IP identity warnings and doctor failures when `trustProxy` / `clientIpHeader` missing
- Global budgets, under-attack mode, overload shedding (after fingerprint)
- Payments raw-body verifiers for Stripe, Razorpay, Cashfree
- CLI `gatekeeper doctor` and in-process `getReport()`
- CI matrix: Ubuntu + Windows × Node 22.24.0 / 24.24.0 / 26.15.0
- Adversarial regression suite and curl spot-check script

### Security
- Requires Node security floors: 22.24.0, 24.24.0, or 26.15.0+
- Atomic challenge redeem (`setIfAbsent`) including Redis NX
- Detection-only second path decode for traps; app still sees original path
