/**
 * @module tools/common
 *
 * Shared MCP policy types, validation fields, response formatters, and pending-diff helpers.
 */
import * as z from 'zod';
import {
  DoorkingApiClient,
  DoorkingApiError,
  LIVE_RELAYS_UNSUPPORTED,
  LOCAL_SERIAL_1812_LIVE_RELAYS_UNSUPPORTED,
  LOCAL_SERIAL_LIVE_RELAYS_UNSUPPORTED,
  LOCAL_SERIAL_SYNC_UNSUPPORTED,
  RS232_1812_LIVE_RELAYS_UNSUPPORTED,
  SERIES4E_LIVE_RELAYS_UNSUPPORTED,
  hashSendPreview,
  liveRelaysUnsupportedMessage,
  type BoardInfo,
  type GateInfo,
  type SendChange,
  type SendPreview,
} from '../client.ts';
import { maskHistoryEvent } from '../masking.ts';

export interface McpPolicy {
  /** Allow Tier 1 reversible working-copy edits, pulls, and portal request reviews (never touches physical board). */
  allowWorkingCopyWrites: boolean;
  /** Allow Tier 2 physical actions (`send_to_gate` with diffHash + momentary `pulse_gate_relay`). Default: false. */
  allowPhysical: boolean;
  /** True when the authenticated user is resident-only (hides all staff tools; exposes only granted resident tools). */
  residentOnly?: boolean;
  /** Per-gate relay allowlist explicitly granted during OAuth consent (`phone -> relay[]`). */
  grantedRelays?: Record<string, number[]>;
  /** True when the user opted in to exposing their own recent gate activity to this AI client. */
  allowResidentActivity?: boolean;
}

export const DEFAULT_LIMIT = 25;
export const MAX_LIMIT = 100;

export const phoneField = z
  .string()
  .optional()
  .describe('Gate phone number (digits). Optional if DOORKING_DEFAULT_GATE is set or only one gate is accessible.');

export const directoryCodeField = z
  .string()
  .trim()
  .regex(/^(?:\d{1,6}|dev-(?:5[1-9]|[6-9]\d|100))$/, 'Directory code must be digits or dev-51..dev-100');

export function jsonResult(data: unknown) {
  return {
    content: [{ type: 'text' as const, text: JSON.stringify(data, null, 2) }],
  };
}

export function formatErrorMessage(err: unknown): string {
  if (err instanceof DoorkingApiError) {
    return `DoorKing API error (${err.status}): ${err.message}`;
  }
  return err instanceof Error ? err.message : String(err);
}

export function errorResult(err: unknown) {
  return {
    isError: true as const,
    content: [{ type: 'text' as const, text: formatErrorMessage(err) }],
  };
}

export async function runTool<T>(fn: () => Promise<T>) {
  try {
    return jsonResult(await fn());
  } catch (err) {
    return errorResult(err);
  }
}

/**
 * Refuses server-initiated sync (`start_gate_pull`, `send_to_gate`) for client-bridged gates (`local_serial`).
 * Missing `serverInitiated` is treated as `true` for backward compatibility with older servers.
 */
export function assertServerInitiated(gate: GateInfo | null | undefined): void {
  if (!gate) return;
  const serverInitiated = gate.capabilities?.serverInitiated ?? (gate.connType !== 'local_serial');
  if (!serverInitiated) {
    throw new Error(LOCAL_SERIAL_SYNC_UNSUPPORTED);
  }
}

/** Refuses live relay operations when `capabilities.liveRelays` is false, including boardRevision guidance for staff. */
export function assertLiveRelays(gate: GateInfo | null | undefined): void {
  if (gate?.capabilities?.liveRelays === false) {
    throw new Error(liveRelaysUnsupportedMessage(
      gate.connType,
      gate.systemFamily,
      gate.capabilities.liveRelaysReason,
      gate.boardRevision,
    ));
  }
}

/** Maps the API's 409 "no live relays" refusal to the plain tool error message; rethrows anything else. */
const LIVE_RELAY_REFUSAL_MESSAGES: Record<string, true> = {
  [LIVE_RELAYS_UNSUPPORTED]: true,
  [LOCAL_SERIAL_LIVE_RELAYS_UNSUPPORTED]: true,
  [SERIES4E_LIVE_RELAYS_UNSUPPORTED]: true,
  [RS232_1812_LIVE_RELAYS_UNSUPPORTED]: true,
  [LOCAL_SERIAL_1812_LIVE_RELAYS_UNSUPPORTED]: true,
};

const LIVE_RELAY_REFUSAL_PATTERN = /live relay|board revision \S+ or later/i;

export function rethrowLiveRelayError(err: unknown): never {
  if (
    err instanceof DoorkingApiError
    && err.status === 409
    && (
      err.code === 'LIVE_RELAYS_UNAVAILABLE'
      || Object.hasOwn(LIVE_RELAY_REFUSAL_MESSAGES, err.message)
      || LIVE_RELAY_REFUSAL_PATTERN.test(err.message)
    )
  ) {
    throw new Error(err.message);
  }
  throw err;
}

/** Returns plain-English firmware compatibility notices for DoorKing 1812 board info. */
export function boardFirmwareHints(boardInfo?: BoardInfo | null): string[] {
  if (!boardInfo) return [];
  const hints: string[] = [];
  if (boardInfo.fwRev <= 5) {
    hints.push(`Firmware rev ${boardInfo.fwRev} (<= 5): SMTP port is limited to 25.`);
  }
  if (boardInfo.fwRev < 12) {
    hints.push(`Firmware rev ${boardInfo.fwRev} (< 12): Speaker / AllowTT cannot be disabled.`);
  }
  if (boardInfo.fwRev > 20) {
    hints.push(`Firmware rev ${boardInfo.fwRev} (> 20): Newer firmware than the verified range (<= 20); double-check board settings.`);
  }
  return hints;
}

export interface PendingDiffResult {
  hasPendingChanges: boolean;
  blocked?: boolean;
  blockCode?: string;
  diffHash: string | null;
  changeCount: number;
  changes: NonNullable<SendPreview['changes']>;
  profileBlockers: SendChange[];
  changedBlocks: Record<string, number[]>;
  residentCounts?: number[];
  message?: string;
}

/** Shared helper for `preview_pending_changes` tool and `gate-pending-diff` resource. */
export async function fetchPendingDiff(
  client: DoorkingApiClient,
  phone: string,
  opts?: { includeSensitive?: boolean },
): Promise<PendingDiffResult> {
  try {
    const preview = await client.request<SendPreview>('GET', client.gatePath(phone, '/send'));
    const rawChanges = preview.changes || [];
    const changes = opts?.includeSensitive ? rawChanges : rawChanges.map((c) => maskHistoryEvent(c));
    const rawBlockers = preview.profileBlockers ?? [];
    const profileBlockers = opts?.includeSensitive ? rawBlockers : rawBlockers.map((c) => maskHistoryEvent(c));
    const changedBlocks = preview.changedBlocks || {};
    const changeCount = rawChanges.length || Object.values(changedBlocks).reduce((n, b) => n + b.length, 0);
    return {
      hasPendingChanges: true,
      diffHash: hashSendPreview(preview),
      changeCount,
      changes,
      profileBlockers,
      changedBlocks,
      residentCounts: preview.residentCounts,
    };
  } catch (err) {
    if (err instanceof DoorkingApiError && err.status === 409) {
      if (err.code === 'NO_PENDING_CHANGES' || (!err.code && err.message === 'The working copy has no changes to send.')) {
        return {
          hasPendingChanges: false,
          diffHash: null,
          changeCount: 0,
          changes: [],
          profileBlockers: [],
          changedBlocks: {},
          message: err.message,
        };
      }
      return {
        hasPendingChanges: err.code !== 'SEND_BLOCKED_MISSING_FILES',
        blocked: true,
        ...(err.code ? { blockCode: err.code } : {}),
        diffHash: null,
        changeCount: 0,
        changes: [],
        profileBlockers: [],
        changedBlocks: {},
        message: err.message,
      };
    }
    throw err;
  }
}
