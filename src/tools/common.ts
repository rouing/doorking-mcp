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
  LOCAL_SERIAL_LIVE_RELAYS_UNSUPPORTED,
  LOCAL_SERIAL_SYNC_UNSUPPORTED,
  hashSendPreview,
  liveRelaysUnsupportedMessage,
  type GateInfo,
  type SendPreview,
} from '../client.ts';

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
  .regex(/^\d{1,6}$/, 'Directory code must be digits');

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

/** Fails fast when the gate's connection type has no server-side live relays. Unknown gate info does not block. */
export async function assertLiveRelays(client: DoorkingApiClient, phone: string): Promise<void> {
  const gate = await client.getGate(phone).catch(() => null);
  if (gate?.capabilities.liveRelays === false) throw new Error(liveRelaysUnsupportedMessage(gate.connType));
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

/** Maps the API's 409 "no live relays" refusal to the plain tool error message; rethrows anything else. */
export function rethrowLiveRelayError(err: unknown): never {
  if (
    err instanceof DoorkingApiError
    && err.status === 409
    && (err.message === LIVE_RELAYS_UNSUPPORTED || err.message === LOCAL_SERIAL_LIVE_RELAYS_UNSUPPORTED)
  ) {
    throw new Error(err.message);
  }
  throw err;
}

export interface PendingDiffResult {
  hasPendingChanges: boolean;
  diffHash: string | null;
  changeCount: number;
  changes: NonNullable<SendPreview['changes']>;
  changedBlocks: Record<string, number[]>;
  residentCounts?: number[];
  message?: string;
}

/** Shared helper for `preview_pending_changes` tool and `gate-pending-diff` resource. */
export async function fetchPendingDiff(client: DoorkingApiClient, phone: string): Promise<PendingDiffResult> {
  try {
    const preview = await client.request<SendPreview>('GET', client.gatePath(phone, '/send'));
    const changes = preview.changes || [];
    const changedBlocks = preview.changedBlocks || {};
    const changeCount = changes.length || Object.values(changedBlocks).reduce((n, b) => n + b.length, 0);
    return {
      hasPendingChanges: true,
      diffHash: hashSendPreview(preview),
      changeCount,
      changes,
      changedBlocks,
      residentCounts: preview.residentCounts,
    };
  } catch (err) {
    if (err instanceof DoorkingApiError && err.status === 409) {
      return {
        hasPendingChanges: false,
        diffHash: null,
        changeCount: 0,
        changes: [],
        changedBlocks: {},
        message: err.message,
      };
    }
    throw err;
  }
}
