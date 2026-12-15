import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, readFile, readdir } from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'
import { LruTtlStore, createGatekeeper } from '../dist/index.mjs'
import { SECRET } from './helpers.mjs'

describe('LRU and logging', () => {
  it('respects fixed capacity', () => {
    const store = new LruTtlStore({ capacity: 3, defaultTtlMs: 60_000 })
    store.set('a', 1)
    store.set('b', 2)
    store.set('c', 3)
    store.set('d', 4)
    assert.equal(store.size, 3)
    assert.equal(store.get('a'), undefined)
    assert.equal(store.get('d'), 4)
    store.dispose()
  })

  it('strips newlines from logged fields and writes jsonl', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'gk-log-'))
    const g = createGatekeeper({
      secret: SECRET,
      logging: {
        enabled: true,
        directory: dir,
        maxFileBytes: 1_000_000,
        retentionMs: 7 * 86400_000,
      },
      challengeThreshold: 1,
    })
    // Encoded newline in path becomes a control char after decode; logger must not emit raw breaks.
    await g.decideFromNode({
      method: 'GET',
      url: '/x%0Ainjected',
      headers: {
        host: 'example.com',
        accept: 'text/html',
        'user-agent': 'curl/8.0',
        'sec-fetch-dest': 'document',
        'sec-fetch-mode': 'navigate',
        'sec-fetch-site': 'none',
        'accept-language': 'en',
        'accept-encoding': 'gzip',
      },
      remoteAddress: '203.0.113.40',
      encrypted: true,
    })
    await new Promise((r) => setTimeout(r, 400))
    await g.dispose()
    const files = await readdir(dir)
    assert.ok(files.length >= 1)
    const content = await readFile(path.join(dir, files[0]), 'utf8')
    for (const line of content.trim().split('\n')) {
      if (!line) continue
      const row = JSON.parse(line)
      assert.ok(row.time)
      assert.ok(Array.isArray(row.reasons))
      assert.equal(String(row.path).includes('\n'), false)
    }
  })
})
