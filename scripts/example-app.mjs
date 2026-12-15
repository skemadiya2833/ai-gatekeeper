/**
 * Local example app for manual curl spot-checks.
 * Usage: node scripts/example-app.mjs
 * Listens on 127.0.0.1:8787
 */
import { createServer } from '../dist/node.mjs'

const SECRET = process.env.GK_SECRET || 'example-app-secret-32bytes-min!!'

const server = createServer({
  secret: SECRET,
  logging: { enabled: false },
  trustProxy: { hops: 1 },
  protectedPages: ['/', '/pricing', '/checkout'],
  challenge: { difficulty: 8 },
  challengeThreshold: 1,
  blockThreshold: 90,
  handler: (_req, res) => {
    res.setHeader('content-type', 'text/plain')
    res.end('app-ok')
  },
})

const port = Number(process.env.PORT || 8787)
await new Promise((r) => server.listen(port, '127.0.0.1', r))
console.log(`example-app listening on http://127.0.0.1:${port}`)
console.log('secret length', SECRET.length)
