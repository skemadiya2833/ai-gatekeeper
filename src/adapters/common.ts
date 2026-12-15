import type { Decision } from '../types.js'
import type { GatekeeperInstance } from '../core/engine.js'

export function applyDecisionHeaders(
  setHeader: (name: string, value: string) => void,
  hasHeader: (name: string) => boolean,
  decision: Decision,
  removePoweredBy?: () => void,
): void {
  removePoweredBy?.()
  for (const [name, value] of Object.entries(decision.headers)) {
    if (!hasHeader(name)) setHeader(name, value)
  }
}

export async function readVerifyBody(
  gk: GatekeeperInstance,
  pathname: string,
  getBody: () => Promise<string>,
): Promise<string | null> {
  if (pathname !== gk.config.challenge.verifyPath) return null
  return getBody()
}

export function decisionIsTerminal(decision: Decision): boolean {
  return (
    decision.action === 'block' ||
    decision.action === 'challenge' ||
    decision.action === 'decoy' ||
    decision.action === 'drop'
  )
}
