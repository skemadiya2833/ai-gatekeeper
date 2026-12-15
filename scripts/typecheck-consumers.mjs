import { mkdtemp, rm, writeFile, mkdir } from 'node:fs/promises'
import { execFileSync } from 'node:child_process'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const node = process.env.GK_NODE || process.execPath

function runNpm(args, opts = {}) {
  if (process.platform === 'win32') {
    return execFileSync('cmd.exe', ['/d', '/s', '/c', 'npm', ...args], {
      ...opts,
      encoding: 'utf8',
    })
  }
  return execFileSync('npm', args, { ...opts, encoding: 'utf8' })
}

const tgzJson = runNpm(['pack', '--json'], { cwd: root })
const tarball = path.join(root, JSON.parse(tgzJson)[0].filename)
const dir = await mkdtemp(path.join(os.tmpdir(), 'gk-tsc-'))

try {
  // ESM + types
  const esm = path.join(dir, 'esm')
  await mkdir(esm)
  await writeFile(
    path.join(esm, 'package.json'),
    JSON.stringify({
      type: 'module',
      private: true,
      dependencies: { 'ai-gatekeeper': tarball },
      devDependencies: { typescript: '^5.9.0', '@types/node': '^24.0.0' },
    }),
  )
  await writeFile(
    path.join(esm, 'tsconfig.json'),
    JSON.stringify({
      compilerOptions: {
        module: 'NodeNext',
        moduleResolution: 'NodeNext',
        strict: true,
        noEmit: true,
        types: ['node'],
      },
      include: ['index.ts'],
    }),
  )
  await writeFile(
    path.join(esm, 'index.ts'),
    `import { createGatekeeper, type Decision } from 'ai-gatekeeper';
import { verifyStripeWebhook } from 'ai-gatekeeper/payments';
const g = createGatekeeper({ secret: 'a'.repeat(32), trustProxy: { hops: 1 }, logging: { enabled: false } });
const d: Decision = await g.decide(new Request('https://x.test/'), { ip: '1.2.3.4' });
void d.rules;
void verifyStripeWebhook;
await g.dispose();
`,
  )
  runNpm(['install'], { cwd: esm, stdio: 'inherit' })
  execFileSync(node, [path.join(esm, 'node_modules', 'typescript', 'lib', 'tsc.js'), '-p', 'tsconfig.json'], {
    cwd: esm,
    stdio: 'inherit',
  })
  console.log('esm-typecheck-ok')

  // CJS + types
  const cjs = path.join(dir, 'cjs')
  await mkdir(cjs)
  await writeFile(
    path.join(cjs, 'package.json'),
    JSON.stringify({
      type: 'commonjs',
      private: true,
      dependencies: { 'ai-gatekeeper': tarball },
      devDependencies: { typescript: '^5.9.0', '@types/node': '^24.0.0' },
    }),
  )
  await writeFile(
    path.join(cjs, 'tsconfig.json'),
    JSON.stringify({
      compilerOptions: {
        module: 'NodeNext',
        moduleResolution: 'NodeNext',
        strict: true,
        noEmit: true,
        esModuleInterop: true,
        types: ['node'],
      },
      include: ['index.ts'],
    }),
  )
  await writeFile(
    path.join(cjs, 'index.ts'),
    `import { createGatekeeper } from 'ai-gatekeeper';
import { verifyRazorpayWebhook } from 'ai-gatekeeper/payments';
async function main() {
  const g = createGatekeeper({ secret: 'a'.repeat(32), trustProxy: { hops: 1 }, logging: { enabled: false } });
  const d = await g.decide(new Request('https://x.test/'), { ip: '1.2.3.4' });
  void d.action;
  void verifyRazorpayWebhook;
  await g.dispose();
}
void main();
`,
  )
  runNpm(['install'], { cwd: cjs, stdio: 'inherit' })
  execFileSync(node, [path.join(cjs, 'node_modules', 'typescript', 'lib', 'tsc.js'), '-p', 'tsconfig.json'], {
    cwd: cjs,
    stdio: 'inherit',
  })
  console.log('cjs-typecheck-ok')
  console.log('typecheck-consumers passed')
} finally {
  await rm(dir, { recursive: true, force: true })
  await rm(tarball, { force: true })
}
