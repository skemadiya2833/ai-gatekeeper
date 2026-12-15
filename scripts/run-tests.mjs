import { readdir } from 'node:fs/promises'
import { spawnSync } from 'node:child_process'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const testDir = path.join(root, 'test')
const files = (await readdir(testDir))
  .filter((f) => f.endsWith('.test.mjs'))
  .map((f) => path.join(testDir, f))
  .sort()

const node = process.env.GK_NODE || process.execPath
const r = spawnSync(
  node,
  ['--test', '--test-concurrency=1', ...files],
  { cwd: root, stdio: 'inherit' },
)
process.exit(r.status ?? 1)
