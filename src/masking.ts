/**
 * @module masking
 *
 * PII masking and sensitive resident formatting for LLM tool responses.
 */
import type { ResidentRow } from './client.ts';

export function maskEntryCode(code: string | undefined | null): string {
  const clean = String(code ?? '').trim();
  return clean ? '••••' : '';
}

export function maskPhone(areaCode: string | undefined | null, phone: string | undefined | null): string {
  const digits = `${areaCode || ''}${phone || ''}`.replace(/\D/g, '');
  if (!digits) return '';
  if (digits.length <= 4) return '••••';
  return `•••-•••-${digits.slice(-4)}`;
}

function baseResidentFields(row: ResidentRow): Record<string, unknown> {
  return {
    directoryCode: row.directoryCode,
    name: row.name,
    type: row.type,
    hidden: row.hidden,
    securityLevel: row.securityLevel,
    elevatorRef: row.elevatorRef,
    floor: row.floor,
    cards: row.cards,
    note: row.note || '',
    portalEnabled: Boolean(row.portalEnabled),
  };
}

/** Returns a directory entry with phone number and keypad entry code masked and email omitted. */
export function maskResident(row: ResidentRow): Record<string, unknown> {
  return {
    ...baseResidentFields(row),
    phoneMasked: maskPhone(row.areaCode, row.phone),
    hasEntryCode: Boolean(row.entryCode),
    entryCodeMasked: maskEntryCode(row.entryCode),
  };
}

/** Returns a directory entry including unmasked phone number, keypad entry code, and email. */
export function formatSensitiveResident(row: ResidentRow): Record<string, unknown> {
  const out: Record<string, unknown> = {
    ...baseResidentFields(row),
    areaCode: row.areaCode,
    phone: row.phone,
    entryCode: row.entryCode,
  };
  if (row.email) out.email = row.email;
  return out;
}
