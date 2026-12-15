/**
 * Minimum Node.js patch versions known at package build time.
 * Source: Node.js security releases dated 2026-12-09
 * https://nodejs.org/en/blog/vulnerability/december-2026-security-releases
 * Patched lines: 22.24.0, 24.24.0, 26.15.0
 */
export const KNOWN_SECURE_NODE_PATCHES: Readonly<Record<number, string>> = {
  22: '22.24.0',
  24: '24.24.0',
  26: '26.15.0',
}

let warned = false

function parseVersion(v: string): [number, number, number] | null {
  const m = /^v?(\d+)\.(\d+)\.(\d+)/.exec(v)
  if (!m) return null
  return [Number(m[1]), Number(m[2]), Number(m[3])]
}

function cmp(
  a: [number, number, number],
  b: [number, number, number],
): number {
  if (a[0] !== b[0]) return a[0] - b[0]
  if (a[1] !== b[1]) return a[1] - b[1]
  return a[2] - b[2]
}

/** Warn once at boot if the running Node major is below the known secure patch. */
export function warnIfNodeBelowKnownSecurePatch(
  version: string = process.version,
  log: (msg: string) => void = console.warn,
): void {
  if (warned) return
  const current = parseVersion(version)
  if (!current) return
  const known = KNOWN_SECURE_NODE_PATCHES[current[0]]
  if (!known) return
  const min = parseVersion(known)
  if (!min) return
  if (cmp(current, min) < 0) {
    warned = true
    log(
      `[ai-gatekeeper] Node.js ${version} is below the known secure patch ${known} for this major (as of package build). Upgrade when possible.`,
    )
  }
}

/** Reset warning latch (tests only). */
export function resetNodeVersionWarning(): void {
  warned = false
}
