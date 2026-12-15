import { defineConfig } from 'tsdown'

export default defineConfig({
  entry: {
    index: 'src/index.ts',
    express: 'src/express.ts',
    koa: 'src/koa.ts',
    fastify: 'src/fastify.ts',
    next: 'src/next.ts',
    node: 'src/node.ts',
    payments: 'src/payments.ts',
    cli: 'src/cli.ts',
  },
  format: ['esm', 'cjs'],
  platform: 'node',
  target: 'node22',
  dts: { generator: 'tsc' },
  sourcemap: true,
  clean: true,
  fixedExtension: true,
  deps: {
    neverBundle: ['express', 'koa', 'fastify', 'next'],
  },
})
