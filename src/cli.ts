#!/usr/bin/env node
import { runDoctor, formatDoctorReport } from './cli/doctor.js'
import { EMERGENCY_MONITOR_ENV } from './types.js'

async function main(): Promise<void> {
  const args = process.argv.slice(2)
  const cmd = args[0]

  if (cmd === 'doctor') {
    const findings = await runDoctor({
      secret: process.env.GK_SECRET,
      trustProxy:
        process.env.GK_TRUST_PROXY_HOPS
          ? { hops: Number(process.env.GK_TRUST_PROXY_HOPS) }
          : false,
      logging: {
        directory: process.env.GK_LOG_DIR ?? null,
      },
    })
    console.log(formatDoctorReport(findings))
    const errors = findings.some((f) => f.level === 'error')
    process.exitCode = errors ? 1 : 0
    return
  }

  if (cmd === 'report') {
    console.log(
      JSON.stringify(
        {
          error:
            'gatekeeper report reads live process aggregates. Import createGatekeeper() in-process and call instance.getReport(), or expose a token-protected admin route. Offline log analysis is not bundled in this CLI build.',
          hint: 'const r = gk.getReport(60)',
        },
        null,
        2,
      ),
    )
    return
  }

  console.log(`ai-gatekeeper CLI

Usage:
  gatekeeper doctor   Check secret, trustProxy, Node patch, log dir, exposed files
  gatekeeper report   Explain how to obtain in-process 24h aggregates

Emergency switch: set ${EMERGENCY_MONITOR_ENV}=1 to force monitor mode.
`)
}

main().catch((err) => {
  console.error(err)
  process.exitCode = 1
})
