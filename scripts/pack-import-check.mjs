import { mkdtemp, rm, writeFile, mkdir } from 'node:fs/promises'
import { execFileSync } from 'node:child_process'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')

function runNpm(args, opts = {}) {
  if (process.platform === 'win32') {
    return execFileSync('cmd.exe', ['/d', '/s', '/c', 'npm', ...args], {
      ...opts,
      encoding: opts.encoding ?? 'utf8',
    })
  }
  return execFileSync('npm', args, {
    ...opts,
    encoding: opts.encoding ?? 'utf8',
  })
}

const tgz = runNpm(['pack', '--json'], { cwd: root })
const name = JSON.parse(tgz)[0].filename
const tarball = path.join(root, name)

const dir = await mkdtemp(path.join(os.tmpdir(), 'gk-pack-'))
try {
  const esmDir = path.join(dir, 'esm')
  await mkdir(esmDir)
  await writeFile(
    path.join(esmDir, 'package.json'),
    JSON.stringify({ type: 'module', private: true }),
  )
  runNpm(['install', tarball], { cwd: esmDir, stdio: 'inherit' })
  await writeFile(
    path.join(esmDir, 'index.mjs'),
    `import { createGatekeeper } from 'ai-gatekeeper';
     const g = createGatekeeper({ secret: 'c'.repeat(32), logging: { enabled: false } });
     const d = await g.decide(new Request('https://x.test/'), { ip: '1.2.3.4' });
     if (d.action !== 'allow' && d.action !== 'challenge') throw new Error('unexpected ' + d.action);
     console.log('esm-ok', d.action);
     await g.dispose();
    `,
  )
  execFileSync(process.execPath, ['index.mjs'], { cwd: esmDir, stdio: 'inherit' })

  const cjsDir = path.join(dir, 'cjs')
  await mkdir(cjsDir)
  await writeFile(
    path.join(cjsDir, 'package.json'),
    JSON.stringify({ type: 'commonjs', private: true }),
  )
  runNpm(['install', tarball], { cwd: cjsDir, stdio: 'inherit' })
  await writeFile(
    path.join(cjsDir, 'index.cjs'),
    `const { createGatekeeper } = require('ai-gatekeeper');
     (async () => {
       const g = createGatekeeper({ secret: 'c'.repeat(32), logging: { enabled: false } });
       const d = await g.decide(new Request('https://x.test/'), { ip: '1.2.3.4' });
       if (d.action !== 'allow' && d.action !== 'challenge') throw new Error('unexpected ' + d.action);
       console.log('cjs-ok', d.action);
       await g.dispose();
     })();
    `,
  )
  execFileSync(process.execPath, ['index.cjs'], { cwd: cjsDir, stdio: 'inherit' })
  console.log('pack-import-check passed')
} finally {
  await rm(dir, { recursive: true, force: true })
  await rm(tarball, { force: true })
}
