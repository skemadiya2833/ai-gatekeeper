/**
 * User-Agent token catalog.
 * Tokens verified against vendor documentation where available.
 * Record date: 2026-12-15.
 *
 * OpenAI (https://developers.openai.com/api/docs/bots):
 *   GPTBot, OAI-SearchBot, ChatGPT-User, OAI-AdsBot
 * Anthropic (https://support.claude.com/en/articles/8896518):
 *   ClaudeBot, Claude-User, Claude-SearchBot
 *   (full UA strings are not officially published; match on documented tokens)
 * Google-Extended / Applebot-Extended are robots.txt control tokens, NOT UAs.
 *   See robots.ts helper. Do not list them here as crawlers.
 */

export type UaCategory =
  | 'aiTrainingCrawlers'
  | 'aiSearchCrawlers'
  | 'userTriggeredAiFetchers'
  | 'httpLibraries'
  | 'headlessTools'

export interface UaToken {
  /** Case-sensitive substring token matched with label-boundary awareness where noted. */
  token: string
  category: UaCategory
  /** Score contribution when category enabled. Weak alone; never enough to block. */
  score: number
  /** Documentation URL or note. */
  verified: string
  verifiedDate: string
}

export const UA_TOKENS: readonly UaToken[] = [
  // AI training crawlers
  {
    token: 'GPTBot',
    category: 'aiTrainingCrawlers',
    score: 25,
    verified: 'https://developers.openai.com/api/docs/bots',
    verifiedDate: '2026-12-15',
  },
  {
    token: 'ClaudeBot',
    category: 'aiTrainingCrawlers',
    score: 25,
    verified: 'https://support.claude.com/en/articles/8896518',
    verifiedDate: '2026-12-15',
  },
  {
    token: 'Google-CloudVertexBot',
    category: 'aiTrainingCrawlers',
    score: 20,
    verified: 'https://developers.google.com/static/search/docs/crawling-indexing/overview-google-crawlers',
    verifiedDate: '2026-12-15',
  },
  {
    token: 'Bytespider',
    category: 'aiTrainingCrawlers',
    score: 25,
    verified: 'ByteDance crawler (commonly observed; vendor page varies)',
    verifiedDate: '2026-12-15',
  },
  {
    token: 'CCBot',
    category: 'aiTrainingCrawlers',
    score: 25,
    verified: 'https://commoncrawl.org/faq',
    verifiedDate: '2026-12-15',
  },
  {
    token: 'anthropic-ai',
    category: 'aiTrainingCrawlers',
    score: 20,
    verified: 'Legacy Anthropic token (historical)',
    verifiedDate: '2026-12-15',
  },

  // AI search crawlers
  {
    token: 'OAI-SearchBot',
    category: 'aiSearchCrawlers',
    score: 15,
    verified: 'https://developers.openai.com/api/docs/bots',
    verifiedDate: '2026-12-15',
  },
  {
    token: 'Claude-SearchBot',
    category: 'aiSearchCrawlers',
    score: 15,
    verified: 'https://support.claude.com/en/articles/8896518',
    verifiedDate: '2026-12-15',
  },
  {
    token: 'PerplexityBot',
    category: 'aiSearchCrawlers',
    score: 15,
    verified: 'https://docs.perplexity.ai/guides/bots',
    verifiedDate: '2026-12-15',
  },

  // User-triggered AI fetchers
  {
    token: 'ChatGPT-User',
    category: 'userTriggeredAiFetchers',
    score: 12,
    verified: 'https://developers.openai.com/api/docs/bots',
    verifiedDate: '2026-12-15',
  },
  {
    token: 'Claude-User',
    category: 'userTriggeredAiFetchers',
    score: 12,
    verified: 'https://support.claude.com/en/articles/8896518',
    verifiedDate: '2026-12-15',
  },
  {
    token: 'Perplexity-User',
    category: 'userTriggeredAiFetchers',
    score: 12,
    verified: 'https://docs.perplexity.ai/guides/bots',
    verifiedDate: '2026-12-15',
  },

  // HTTP libraries
  {
    token: 'python-requests',
    category: 'httpLibraries',
    score: 20,
    verified: 'https://requests.readthedocs.io/',
    verifiedDate: '2026-12-15',
  },
  {
    token: 'python-urllib',
    category: 'httpLibraries',
    score: 20,
    verified: 'Python urllib',
    verifiedDate: '2026-12-15',
  },
  {
    token: 'aiohttp',
    category: 'httpLibraries',
    score: 18,
    verified: 'https://docs.aiohttp.org/',
    verifiedDate: '2026-12-15',
  },
  {
    token: 'curl/',
    category: 'httpLibraries',
    score: 18,
    verified: 'https://curl.se/',
    verifiedDate: '2026-12-15',
  },
  {
    token: 'wget/',
    category: 'httpLibraries',
    score: 18,
    verified: 'GNU Wget',
    verifiedDate: '2026-12-15',
  },
  {
    token: 'Go-http-client',
    category: 'httpLibraries',
    score: 18,
    verified: 'Go net/http',
    verifiedDate: '2026-12-15',
  },
  {
    token: 'Java/',
    category: 'httpLibraries',
    score: 15,
    verified: 'Java HttpURLConnection default',
    verifiedDate: '2026-12-15',
  },
  {
    token: 'libwww-perl',
    category: 'httpLibraries',
    score: 18,
    verified: 'LWP',
    verifiedDate: '2026-12-15',
  },
  {
    token: 'HttpClient',
    category: 'httpLibraries',
    score: 15,
    verified: 'Apache / .NET HttpClient (token match)',
    verifiedDate: '2026-12-15',
  },
  {
    token: 'node-fetch',
    category: 'httpLibraries',
    score: 15,
    verified: 'node-fetch',
    verifiedDate: '2026-12-15',
  },
  {
    token: 'undici',
    category: 'httpLibraries',
    score: 12,
    verified: 'https://undici.nodejs.org/',
    verifiedDate: '2026-12-15',
  },
  {
    token: 'axios/',
    category: 'httpLibraries',
    score: 15,
    verified: 'axios',
    verifiedDate: '2026-12-15',
  },
  {
    token: 'PostmanRuntime',
    category: 'httpLibraries',
    score: 10,
    verified: 'Postman',
    verifiedDate: '2026-12-15',
  },

  // Headless tools
  {
    token: 'HeadlessChrome',
    category: 'headlessTools',
    score: 22,
    verified: 'Chromium headless UA token',
    verifiedDate: '2026-12-15',
  },
  {
    token: 'Puppeteer',
    category: 'headlessTools',
    score: 22,
    verified: 'Puppeteer',
    verifiedDate: '2026-12-15',
  },
  {
    token: 'Playwright',
    category: 'headlessTools',
    score: 22,
    verified: 'Playwright',
    verifiedDate: '2026-12-15',
  },
  {
    token: 'PhantomJS',
    category: 'headlessTools',
    score: 25,
    verified: 'PhantomJS',
    verifiedDate: '2026-12-15',
  },
  {
    token: 'Selenium',
    category: 'headlessTools',
    score: 20,
    verified: 'Selenium',
    verifiedDate: '2026-12-15',
  },
]

/** Linear token scan — no backtracking regex on attacker input. */
export function matchUserAgent(
  ua: string | null,
  enabled: Record<UaCategory, boolean>,
): { score: number; reasons: string[] } {
  if (!ua) {
    return { score: 8, reasons: ['ua:missing'] }
  }
  const reasons: string[] = []
  let score = 0
  for (const entry of UA_TOKENS) {
    if (!enabled[entry.category]) continue
    if (ua.includes(entry.token)) {
      score += entry.score
      reasons.push(`ua:${entry.category}:${entry.token}`)
    }
  }
  return { score, reasons }
}
