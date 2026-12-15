import { createGatekeeper } from '../dist/index.mjs'

export const SECRET = 'a'.repeat(32)

export function gk(opts = {}) {
  return createGatekeeper({
    secret: SECRET,
    logging: { enabled: false },
    ...opts,
  })
}

export function htmlGet(path = '/', headers = {}) {
  return new Request(`https://example.com${path}`, {
    method: 'GET',
    headers: {
      accept: 'text/html',
      'user-agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
      'accept-language': 'en-US',
      'accept-encoding': 'gzip',
      'sec-fetch-dest': 'document',
      'sec-fetch-mode': 'navigate',
      'sec-fetch-site': 'none',
      ...headers,
    },
  })
}

export function apiGet(path = '/api/data', headers = {}) {
  return new Request(`https://example.com${path}`, {
    method: 'GET',
    headers: {
      accept: 'application/json',
      'user-agent': 'Mozilla/5.0',
      ...headers,
    },
  })
}
