import { randomId } from './crypto.js'

export function tryCatch<T>(
  fn: () => T,
  onError: (err: unknown) => T,
): T {
  try {
    return fn()
  } catch (err) {
    return onError(err)
  }
}

export async function tryCatchAsync<T>(
  fn: () => Promise<T>,
  onError: (err: unknown) => T | Promise<T>,
): Promise<T> {
  try {
    return await fn()
  } catch (err) {
    return await onError(err)
  }
}

export function newRequestId(): string {
  return randomId(12)
}

/** Cap stored string length to bound memory. */
export function capString(s: string, max: number): string {
  if (s.length <= max) return s
  return s.slice(0, max)
}

export function unrefTimer(timer: NodeJS.Timeout): NodeJS.Timeout {
  timer.unref()
  return timer
}
