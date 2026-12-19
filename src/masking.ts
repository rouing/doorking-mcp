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
  const out: Record<string, unknown> = {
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
  if (row.slotIndex !== undefined) out.slotIndex = row.slotIndex;
  if (row.dirCodeByte !== undefined) out.dirCodeByte = row.dirCodeByte;
  if (row.deviceOnly !== undefined) out.deviceOnly = row.deviceOnly;
  if (row.devType !== undefined) out.devType = row.devType;
  if (row.timeZones !== undefined) out.timeZones = row.timeZones;
  if (row.relayMode !== undefined) out.relayMode = row.relayMode;
  return out;
}

/** Returns a directory entry with phone number, keypad entry code, and 1812 access_code deviceNumber masked and email omitted. */
export function maskResident(row: ResidentRow): Record<string, unknown> {
  const isAccessCode = row.devType === 'access_code';
  const effectiveCode = row.entryCode || (isAccessCode ? row.deviceNumber : '');
  const out: Record<string, unknown> = {
    ...baseResidentFields(row),
    phoneMasked: maskPhone(row.areaCode, row.phone),
    hasEntryCode: Boolean(effectiveCode),
    entryCodeMasked: maskEntryCode(effectiveCode),
  };
  if (row.deviceNumber !== undefined) {
    if (isAccessCode) {
      out.deviceNumberMasked = maskEntryCode(row.deviceNumber);
    } else {
      out.deviceNumber = row.deviceNumber;
    }
  }
  return out;
}

/** Returns a directory entry including unmasked phone number, keypad entry code, deviceNumber, and email. */
export function formatSensitiveResident(row: ResidentRow): Record<string, unknown> {
  const out: Record<string, unknown> = {
    ...baseResidentFields(row),
    areaCode: row.areaCode,
    phone: row.phone,
    entryCode: row.entryCode,
  };
  if (row.deviceNumber !== undefined) out.deviceNumber = row.deviceNumber;
  if (row.email) out.email = row.email;
  return out;
}

export interface HistoryFieldDiff {
  field?: string;
  from?: string;
  to?: string;
}

export interface MaskHistoryOptions {
  devType?: string;
}

function maskDeviceString(val: string | undefined): string | undefined {
  if (val === undefined) return undefined;
  return val.startsWith('access_code:') ? `access_code:${maskEntryCode(val.slice('access_code:'.length))}` : val;
}

/** Masks sensitive `Entry code`, `Access code`, `access_code` `Device number`, and `Phone` values inside history field diffs. */
export function maskHistoryFields<T extends HistoryFieldDiff>(
  fields: T[] | undefined,
  opts?: MaskHistoryOptions,
): T[] | undefined {
  if (!fields) return fields;
  const isAccessCodeDiff = opts?.devType === 'access_code'
    || fields.some((f) => f.field === 'Device type' && (f.from === 'access_code' || f.to === 'access_code'))
    || fields.some((f) => (f.field === 'Entry code' || f.field === 'Access code') && (Boolean(f.from) || Boolean(f.to)));
  return fields.map((f) => {
    if (f.field === 'Entry code' || f.field === 'Access code' || (f.field === 'Device number' && isAccessCodeDiff)) {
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
    const from = maskDeviceString(f.from);
    const to = maskDeviceString(f.to);
    if (from !== f.from || to !== f.to) {
      return {
        ...f,
        ...(from !== undefined ? { from } : {}),
        ...(to !== undefined ? { to } : {}),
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
>(event: T, opts?: MaskHistoryOptions): T {
  const out: T = { ...event };
  if (Array.isArray(out.fields)) {
    out.fields = maskHistoryFields(out.fields, opts);
  }
  if (Array.isArray(out.details)) {
    out.details = out.details.map((d) => (Array.isArray(d.fields) ? { ...d, fields: maskHistoryFields(d.fields, opts) } : d));
  }
  return out;
}
