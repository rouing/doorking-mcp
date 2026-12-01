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

export interface HistoryFieldDiff {
  field?: string;
  from?: string;
  to?: string;
}

/** Masks sensitive `Entry code` and `Phone` values inside history field diffs. */
export function maskHistoryFields<T extends HistoryFieldDiff>(fields: T[] | undefined): T[] | undefined {
  if (!fields) return fields;
  return fields.map((f) => {
    if (f.field === 'Entry code') {
      return {
        ...f,
        ...(f.from !== undefined ? { from: maskEntryCode(f.from) } : {}),
        ...(f.to !== undefined ? { to: maskEntryCode(f.to) } : {}),
      };
    }
    if (f.field === 'Phone') {
      return {
        ...f,
        ...(f.from !== undefined ? { from: maskPhone('', f.from) } : {}),
        ...(f.to !== undefined ? { to: maskPhone('', f.to) } : {}),
      };
    }
    return f;
  });
}

/** Masks sensitive field diffs in both gate history events (`details[].fields[]`) and resident history items (`fields[]`). */
export function maskHistoryEvent<
  T extends {
    fields?: HistoryFieldDiff[];
    details?: Array<{ fields?: HistoryFieldDiff[] }>;
  },
>(event: T): T {
  const out: T = { ...event };
  if (Array.isArray(out.fields)) {
    out.fields = maskHistoryFields(out.fields);
  }
  if (Array.isArray(out.details)) {
    out.details = out.details.map((d) => (Array.isArray(d.fields) ? { ...d, fields: maskHistoryFields(d.fields) } : d));
  }
  return out;
}
