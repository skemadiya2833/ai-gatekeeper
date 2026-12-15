/**
 * Secret/scanner traps — matched on the FIRST request (before bypass).
 * Segment and filename rules, not only a fixed path list.
 */

export type TrapTier = 'A' | 'B' | null

const LEGITIMATE_PREFIXES = [
  '/.well-known/',
  '/__/firebase/',
] as const

const LEGITIMATE_FILES = new Set([
  '/robots.txt',
  '/sitemap.xml',
  '/firebase-messaging-sw.js',
  '/firebase.json', // ambiguous; Tier B handles generic config — except messaging SW
])

/** Exact / prefix exceptions that must never trap. */
export function isLegitimatePublicPath(pathname: string): boolean {
  const p = pathname.toLowerCase()
  if (LEGITIMATE_FILES.has(p)) return true
  for (const pref of LEGITIMATE_PREFIXES) {
    if (p === pref.slice(0, -1) || p.startsWith(pref)) return true
  }
  return false
}

/** Strip Windows ADS / trailing dots-spaces / path params for trap matching only. */
export function canonicalizeTrapSegment(seg: string): string {
  let s = seg.toLowerCase()
  const ads = s.indexOf('::')
  if (ads !== -1) s = s.slice(0, ads)
  const semi = s.indexOf(';')
  if (semi !== -1) s = s.slice(0, semi)
  // Windows trailing dots/spaces
  s = s.replace(/[.\s]+$/g, '')
  return s
}

function basename(pathname: string): string {
  const parts = pathname.split('/').filter(Boolean)
  return canonicalizeTrapSegment(parts[parts.length - 1] ?? '')
}

function segments(pathname: string): string[] {
  return pathname
    .split('/')
    .filter(Boolean)
    .map((s) => canonicalizeTrapSegment(s))
}

/** True if a segment looks like an env/secret filename after canonicalization. */
function isEnvSegment(s: string): boolean {
  if (s === '.env' || s.startsWith('.env.') || s.endsWith('.env')) return true
  if (/^_?\.?env(\.|$)/.test(s) || /^_\.env\./.test(s)) return true
  return false
}

function endsWithExt(name: string, exts: string[]): boolean {
  return exts.some((e) => name.endsWith(e))
}

/**
 * Tier A: high confidence — block and count toward ban.
 * Tier B: ambiguous — block or score, no instant ban.
 */
export function classifyTrap(
  pathname: string,
  exceptions: string[] = [],
): { tier: TrapTier; reason: string | null } {
  const norm = pathname.endsWith('/') && pathname.length > 1
    ? pathname.slice(0, -1)
    : pathname

  for (const ex of exceptions) {
    const e = ex.endsWith('/') && ex.length > 1 ? ex.slice(0, -1) : ex
    if (norm === e || norm.startsWith(`${e}/`)) {
      return { tier: null, reason: null }
    }
  }

  if (isLegitimatePublicPath(norm)) {
    return { tier: null, reason: null }
  }

  const segs = segments(norm)
  const base = basename(norm)

  // --- Tier A ---
  // Env files: .env, .env.*, *.env, prefixed _.env.dev, Windows aliases
  for (const s of segs) {
    if (isEnvSegment(s)) return { tier: 'A', reason: 'trap:env-file' }
  }
  if (isEnvSegment(base)) return { tier: 'A', reason: 'trap:env-file' }

  // VCS
  const vcs = new Set(['.git', '.svn', '.hg', '_darcs'])
  for (const s of segs) {
    if (vcs.has(s)) return { tier: 'A', reason: 'trap:vcs' }
  }

  // Cloud / keys directories and filenames
  const keyDirs = new Set(['.aws', '.ssh', '.kube', '.docker'])
  for (const s of segs) {
    if (keyDirs.has(s)) return { tier: 'A', reason: 'trap:cloud-keys' }
  }

  const keyNames = new Set([
    'id_rsa',
    'id_ed25519',
    'credentials.json',
    'service_account.json',
    'serviceaccountkey.json',
    '.npmrc',
    '.htpasswd',
    '.firebaserc',
  ])
  if (keyNames.has(base)) return { tier: 'A', reason: 'trap:cloud-keys' }
  if (endsWithExt(base, ['.pem', '.key', '.p12'])) {
    return { tier: 'A', reason: 'trap:cloud-keys' }
  }
  if (base.includes('firebase-adminsdk') && base.endsWith('.json')) {
    return { tier: 'A', reason: 'trap:cloud-keys' }
  }
  if (base === 'firebase.json' && !norm.includes('messaging')) {
    // firebase.json at root can be intentional — Tier B
  }

  // Classic probes
  const probes = new Set([
    '/wp-login.php',
    '/wp-admin',
    '/phpinfo.php',
    '/actuator/env',
  ])
  if (probes.has(norm) || segs.includes('wp-admin') || base === 'wp-login.php' || base === 'phpinfo.php') {
    return { tier: 'A', reason: 'trap:probe' }
  }
  if (segs.includes('actuator') && (base === 'env' || segs.includes('env'))) {
    return { tier: 'A', reason: 'trap:probe' }
  }

  // --- Tier B ---
  const ambiguousNames = new Set([
    'config.json',
    'secrets.yml',
    'secrets.yaml',
    'docker-compose.yml',
    'docker-compose.yaml',
    'package.json',
    'firebase.json',
  ])
  if (ambiguousNames.has(base)) return { tier: 'B', reason: 'trap:ambiguous-config' }
  if (endsWithExt(base, ['.bak', '.old', '.sql', '.swp'])) {
    return { tier: 'B', reason: 'trap:backup' }
  }
  if (base.endsWith('~')) return { tier: 'B', reason: 'trap:backup' }
  if (base.includes('dump') && endsWithExt(base, ['.sql', '.gz', '.zip', '.tar'])) {
    return { tier: 'B', reason: 'trap:backup' }
  }

  return { tier: null, reason: null }
}
