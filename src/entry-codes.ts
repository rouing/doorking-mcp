/**
 * @module entry-codes
 *
 * Conflict-free, non-weak DoorKing keypad entry code generation (4 digits on Series-30, 5 digits on 1812).
 */
import crypto from 'node:crypto';

const WEAK_CODES_4 = new Set(['0001', '1000', '2000', '2580', '0852', '1999', '1230', '4321', '1357', '2468']);
const WEAK_CODES_5 = new Set(['00001', '10000', '20000', '12345', '54321', '13579', '24680', '25800', '02580']);

function isSequentialRun(code: string): boolean {
  let asc = true;
  let desc = true;
  for (let i = 1; i < code.length; i++) {
    const diff = code.charCodeAt(i) - code.charCodeAt(i - 1);
    if (diff !== 1) asc = false;
    if (diff !== -1) desc = false;
  }
  return asc || desc;
}

export function isWeakEntryCode(code: string, digits = 4): boolean {
  if (code.length !== digits || !/^\d+$/.test(code)) return true;
  if (digits === 4 && WEAK_CODES_4.has(code)) return true;
  if (digits === 5 && WEAK_CODES_5.has(code)) return true;
  if (new Set(code).size === 1) return true;
  if (isSequentialRun(code)) return true;
  if (digits === 4) {
    const c0 = code.charCodeAt(0);
    const c1 = code.charCodeAt(1);
    const c2 = code.charCodeAt(2);
    const c3 = code.charCodeAt(3);
    if (c0 === c2 && c1 === c3) return true;
    if (c0 === c1 && c2 === c3) return true;
    if (c0 === c3 && c1 === c2) return true;
    const n = Number(code);
    return n >= 2000 && n <= 2035;
  }
  // Reject 2-digit alternating patterns such as 12121.
  const isAlternatingPair = [...code].every((ch, i) => ch === code[i % 2]);
  return isAlternatingPair;
}

export function generateSafeEntryCode(usedCodes: Iterable<string>, digits = 4): string {
  const len = Number.isInteger(digits) && digits >= 4 && digits <= 8 ? digits : 4;
  const max = 10 ** len;
  const taken = new Set<string>();
  for (const raw of usedCodes) {
    const clean = String(raw || '').replace(/\D/g, '');
    if (clean) taken.add(clean.padStart(len, '0'));
  }
  for (let i = 0; i < 500; i++) {
    const candidate = String(crypto.randomInt(0, max)).padStart(len, '0');
    if (!taken.has(candidate) && !isWeakEntryCode(candidate, len)) return candidate;
  }
  for (let n = 0; n < max; n++) {
    const candidate = String(n).padStart(len, '0');
    if (!taken.has(candidate) && !isWeakEntryCode(candidate, len)) return candidate;
  }
  throw new Error(`No unused ${len}-digit entry codes remain.`);
}
