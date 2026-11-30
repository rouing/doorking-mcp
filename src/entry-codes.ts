/**
 * @module entry-codes
 *
 * Conflict-free, non-weak 4-digit DoorKing keypad entry code generation.
 */
import crypto from 'node:crypto';

const WEAK_CODES = new Set(['0001', '1000', '2000', '2580', '0852', '1999', '1230', '4321', '1357', '2468']);

export function isWeakEntryCode(code: string): boolean {
  if (!/^\d{4}$/.test(code)) return true;
  if (WEAK_CODES.has(code)) return true;
  const c0 = code.charCodeAt(0);
  const c1 = code.charCodeAt(1);
  const c2 = code.charCodeAt(2);
  const c3 = code.charCodeAt(3);
  if (c0 === c1 && c1 === c2 && c2 === c3) return true;
  if (c0 === c2 && c1 === c3) return true;
  if (c0 === c1 && c2 === c3) return true;
  if (c0 === c3 && c1 === c2) return true;
  const asc = c1 === c0 + 1 && c2 === c1 + 1 && c3 === c2 + 1;
  const desc = c1 === c0 - 1 && c2 === c1 - 1 && c3 === c2 - 1;
  if (asc || desc) return true;
  const n = Number(code);
  return n >= 2000 && n <= 2035;
}

export function generateSafeEntryCode(usedCodes: Iterable<string>): string {
  const taken = new Set<string>();
  for (const raw of usedCodes) {
    const digits = String(raw || '').replace(/\D/g, '');
    if (digits) taken.add(digits.padStart(4, '0'));
  }
  for (let i = 0; i < 500; i++) {
    const candidate = String(crypto.randomInt(0, 10000)).padStart(4, '0');
    if (!taken.has(candidate) && !isWeakEntryCode(candidate)) return candidate;
  }
  for (let n = 0; n < 10000; n++) {
    const candidate = String(n).padStart(4, '0');
    if (!taken.has(candidate) && !isWeakEntryCode(candidate)) return candidate;
  }
  throw new Error('No unused 4-digit entry codes remain.');
}
