import { leadingZeroBitsHex } from './utils/crypto.js'
import { solvePow as solve } from './challenge/pow.js'

export function solvePow(salt: string, difficulty: number): string {
  return solve(salt, difficulty)
}

export function leadingZeroBitsFromHex(hex: string): number {
  return leadingZeroBitsHex(hex)
}
