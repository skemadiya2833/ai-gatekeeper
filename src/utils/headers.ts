export function headerValue(
  headers: Record<string, string | string[] | undefined>,
  name: string,
): string | null {
  const key = Object.keys(headers).find((k) => k.toLowerCase() === name.toLowerCase())
  if (!key) return null
  const v = headers[key]
  if (v === undefined) return null
  if (Array.isArray(v)) return v[0] ?? null
  return v
}

export function getCookie(
  headers: Record<string, string | string[] | undefined>,
  name: string,
): string | null {
  const raw = headerValue(headers, 'cookie')
  if (!raw) return null
  const parts = raw.split(';')
  for (const part of parts) {
    const idx = part.indexOf('=')
    if (idx === -1) continue
    const k = part.slice(0, idx).trim()
    if (k === name) return part.slice(idx + 1).trim()
  }
  return null
}

export function acceptsHtml(
  headers: Record<string, string | string[] | undefined>,
): boolean {
  const accept = headerValue(headers, 'accept')
  if (!accept) return false
  return accept.includes('text/html') || accept.includes('*/*')
}

/**
 * Top-level document navigation suitable for challenge pages.
 * Never challenge OPTIONS, XHR/fetch, webhooks-style non-navigations.
 */
export function isTopLevelHtmlGet(
  method: string,
  headers: Record<string, string | string[] | undefined>,
): boolean {
  if (method.toUpperCase() !== 'GET') return false
  if (!acceptsHtml(headers)) return false

  const dest = headerValue(headers, 'sec-fetch-dest')
  const mode = headerValue(headers, 'sec-fetch-mode')
  const site = headerValue(headers, 'sec-fetch-site')

  // If Sec-Fetch-* present, require document navigation.
  if (dest !== null || mode !== null) {
    if (dest && dest !== 'document') return false
    if (mode && mode !== 'navigate') return false
  }

  // Cross-site subresources must never be challenged/banned as navigations.
  if (site === 'cross-site' && dest && dest !== 'document') return false

  const xhr = headerValue(headers, 'x-requested-with')
  if (xhr && xhr.toLowerCase() === 'xmlhttprequest') return false

  return true
}

/** Cross-site subresource request (forced-ban / tracking pixel protection). */
export function isCrossSiteSubresource(
  headers: Record<string, string | string[] | undefined>,
): boolean {
  const site = headerValue(headers, 'sec-fetch-site')
  const dest = headerValue(headers, 'sec-fetch-dest')
  if (site !== 'cross-site') return false
  if (!dest) return false
  return dest !== 'document' && dest !== 'empty'
}

export function isPreflight(method: string): boolean {
  return method.toUpperCase() === 'OPTIONS'
}

export function looksLikeStaticAsset(pathname: string): boolean {
  const lower = pathname.toLowerCase()
  const dot = lower.lastIndexOf('.')
  if (dot === -1) return false
  const ext = lower.slice(dot)
  const ASSETS = new Set([
    '.css',
    '.js',
    '.mjs',
    '.map',
    '.png',
    '.jpg',
    '.jpeg',
    '.gif',
    '.webp',
    '.svg',
    '.ico',
    '.woff',
    '.woff2',
    '.ttf',
    '.otf',
    '.mp4',
    '.webm',
    '.mp3',
    '.pdf',
    '.txt',
    '.xml',
    '.json',
  ])
  return ASSETS.has(ext)
}

/** Set header only if not already present (case-insensitive). */
export function setHeaderIfAbsent(
  existing: Record<string, string | string[] | number | undefined> | Headers,
  name: string,
  value: string,
): void {
  if (typeof (existing as Headers).get === 'function') {
    const h = existing as Headers
    if (!h.has(name)) h.set(name, value)
    return
  }
  const rec = existing as Record<string, string | string[] | number | undefined>
  const found = Object.keys(rec).find((k) => k.toLowerCase() === name.toLowerCase())
  if (found === undefined) {
    rec[name] = value
  }
}

export function stripControlChars(input: string): string {
  let out = ''
  for (const ch of input) {
    const c = ch.codePointAt(0) ?? 0
    if (c === 0x09 || c === 0x20 || (c >= 0x21 && c <= 0x7e) || c >= 0xa0) {
      out += ch
    } else if (c === 0x0a || c === 0x0d) {
      out += ' '
    }
  }
  return out
}
