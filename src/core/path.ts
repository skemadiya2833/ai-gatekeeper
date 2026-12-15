export interface PathAnalysis {
  pathname: string
  rawPathname: string
  search: string
  queryCount: number
  reasons: string[]
  highConfidence: boolean
  invalid: boolean
  /**
   * Extra path used ONLY for trap detection (may apply a second decode).
   * Never substitute this for what the application receives.
   */
  detectionPathname: string
}

/**
 * Normalize a COPY of the path: single decode, lowercase, collapse slashes,
 * resolve dot segments. Reject NUL, controls, malformed encoding, traversal
 * attempts via encoded separators.
 *
 * A second decode is applied only to `detectionPathname` for trap matching.
 */
export function analyzePath(urlPath: string): PathAnalysis {
  const reasons: string[] = []
  let highConfidence = false
  let invalid = false

  let rawPathname = urlPath
  let search = ''
  const q = urlPath.indexOf('?')
  if (q !== -1) {
    rawPathname = urlPath.slice(0, q)
    search = urlPath.slice(q + 1)
  }
  const hash = rawPathname.indexOf('#')
  if (hash !== -1) rawPathname = rawPathname.slice(0, hash)

  // Absolute-form request target (HTTP/1.1 proxy style)
  if (/^https?:\/\//i.test(rawPathname)) {
    reasons.push('path:absolute-form')
    highConfidence = true
    try {
      const u = new URL(rawPathname)
      rawPathname = u.pathname || '/'
      if (u.search) search = (search ? search + '&' : '') + u.search.slice(1)
    } catch {
      invalid = true
      reasons.push('path:absolute-form-invalid')
    }
  }

  if (rawPathname.includes('\0') || search.includes('\0')) {
    reasons.push('path:nul')
    highConfidence = true
    invalid = true
  }

  const lowerRaw = rawPathname.toLowerCase()
  if (
    lowerRaw.includes('%2f') ||
    lowerRaw.includes('%5c') ||
    lowerRaw.includes('%00') ||
    rawPathname.includes('\\')
  ) {
    reasons.push('path:encoded-separator')
    highConfidence = true
    invalid = true
  }

  let decoded = rawPathname
  try {
    decoded = decodeURIComponent(rawPathname)
  } catch {
    reasons.push('path:malformed-encoding')
    highConfidence = true
    invalid = true
  }

  // Second decode for detection only (never replaces pathname served to app)
  let detectionDecoded = decoded
  if (/%[0-9a-f]{2}/i.test(decoded)) {
    reasons.push('path:double-encoding')
    highConfidence = true
    try {
      detectionDecoded = decodeURIComponent(decoded)
    } catch {
      // keep first decode for detection
    }
  }

  for (const ch of decoded) {
    const c = ch.codePointAt(0) ?? 0
    if (c < 0x20 || c === 0x7f) {
      reasons.push('path:control-char')
      highConfidence = true
      invalid = true
      break
    }
  }

  // Collapse slashes, lowercase, resolve . and ..
  let pathname = normalizePathname(decoded)
  let detectionPathname = normalizePathname(detectionDecoded)
  if (pathname.includes('\0') || detectionPathname.includes('\0')) {
    reasons.push('path:nul-decoded')
    highConfidence = true
    invalid = true
  }

  // If normalization escaped root via excess ..
  if (pathname.startsWith('/../') || pathname === '/..') {
    reasons.push('path:traversal')
    highConfidence = true
    invalid = true
    pathname = '/'
  }
  if (detectionPathname.startsWith('/../') || detectionPathname === '/..') {
    detectionPathname = '/'
    highConfidence = true
    if (!reasons.includes('path:traversal')) reasons.push('path:traversal')
  }

  const evalTarget = `${pathname}?${search}`.toLowerCase()
  if (
    evalTarget.includes('__proto__') ||
    evalTarget.includes('constructor[prototype]') ||
    evalTarget.includes('constructor.prototype')
  ) {
    reasons.push('path:prototype-pollution-probe')
    highConfidence = true
  }

  // Query param secret probes (detection only — app still sees original query)
  const searchLower = search.toLowerCase()
  if (
    /(?:^|&)[^=]*=(?:\.\.\/|\.\.\\|%2e%2e)+.*(?:\.env|id_rsa|\.git)/i.test(
      searchLower,
    ) ||
    /(?:^|&)file=(?:.*%2e|.*\.)+env/i.test(searchLower) ||
    /(?:^|&)file=.*\.env/i.test(searchLower)
  ) {
    reasons.push('query:secret-probe')
    highConfidence = true
  }

  return {
    pathname,
    rawPathname,
    search,
    queryCount: countQueryParams(search),
    reasons,
    highConfidence,
    invalid,
    detectionPathname,
  }
}

export function normalizePathname(input: string): string {
  let s = input.replace(/\\/g, '/')
  if (!s.startsWith('/')) s = `/${s}`
  s = s.toLowerCase()
  // collapse multiple slashes
  s = s.replace(/\/{2,}/g, '/')
  const parts = s.split('/')
  const out: string[] = []
  for (const part of parts) {
    if (part === '' || part === '.') continue
    if (part === '..') {
      if (out.length > 0) out.pop()
      else {
        // mark by leaving a sentinel — caller treats /../ as traversal
        return '/..'
      }
      continue
    }
    out.push(part)
  }
  return `/${out.join('/')}`
}

function countQueryParams(search: string): number {
  if (!search) return 0
  let n = 0
  for (const part of search.split('&')) {
    if (part.length > 0) n++
  }
  return n
}

export function matchesBypass(pathname: string, bypassPaths: string[]): boolean {
  const norm =
    pathname.endsWith('/') && pathname.length > 1
      ? pathname.slice(0, -1)
      : pathname
  for (const raw of bypassPaths) {
    let bp = raw.startsWith('/') ? raw : `/${raw}`
    bp = bp.toLowerCase()
    if (bp.endsWith('/') && bp.length > 1) bp = bp.slice(0, -1)
    if (norm === bp) return true
    if (norm.startsWith(`${bp}/`)) return true
  }
  return false
}

export function matchesExactPath(pathname: string, paths: string[]): boolean {
  const norm =
    pathname.endsWith('/') && pathname.length > 1
      ? pathname.slice(0, -1)
      : pathname
  for (const raw of paths) {
    let p = raw.startsWith('/') ? raw : `/${raw}`
    p = p.toLowerCase()
    if (p.endsWith('/') && p.length > 1) p = p.slice(0, -1)
    if (norm === p) return true
  }
  return false
}
