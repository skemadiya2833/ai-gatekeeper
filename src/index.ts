export { createGatekeeper, type GatekeeperInstance } from './core/engine.js'
export { resolveConfig, DEFAULT_HONEYPOTS, DEFAULT_BYPASS } from './config.js'
export { buildRobotsTxt, type RobotsHelperOptions } from './bots/robots.js'
export { UA_TOKENS, type UaToken, type UaCategory } from './bots/ua-catalog.js'
export { classifyTrap, isLegitimatePublicPath } from './core/traps.js'
export { analyzePath } from './core/path.js'
export {
  resolveClientIp,
  ipGroupKey,
  normalizeIp,
  ipBindPrefix,
} from './utils/ip.js'
export { hostnameMatchesSuffix } from './bots/verified-bots.js'
export { sanitizeReturnPath } from './challenge/pow.js'
export {
  MemoryStorageAdapter,
  RedisStorageAdapter,
  type RedisLikeClient,
  type RedisStorageOptions,
} from './stores/redis-adapter.js'
export { LruTtlStore, TimestampBuffer } from './stores/lru-ttl.js'
export {
  KNOWN_SECURE_NODE_PATCHES,
  warnIfNodeBelowKnownSecurePatch,
} from './versions.js'
export { solvePow, leadingZeroBitsFromHex } from './exports-pow.js'
export {
  runDoctor,
  formatDoctorReport,
  type DoctorFinding,
  type DoctorOptions,
} from './cli/doctor.js'
export {
  warnIfClientIdentityUnreliable,
  resetIdentityWarning,
} from './core/engine.js'
export {
  EMERGENCY_MONITOR_ENV,
  type Decision,
  type DecisionAction,
  type DecisionRule,
  type ClientInfo,
  type GatekeeperOptions,
  type GatekeeperEvent,
  type GatekeeperMode,
  type FailMode,
  type StorageAdapter,
  type ResolvedConfig,
  type TrustProxyConfig,
  type RepeatAttackerStrategy,
  type PaymentsConfig,
} from './types.js'

import { createGatekeeper } from './core/engine.js'
import type { GatekeeperOptions } from './types.js'

export function gatekeeper(options?: GatekeeperOptions) {
  return createGatekeeper(options)
}
