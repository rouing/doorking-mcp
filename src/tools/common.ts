/**
 * @module tools/common
 *
 * Shared MCP policy types, validation fields, response formatters, and pending-diff helpers.
 */
import * as z from 'zod';
import {
  DoorkingApiClient,
  DoorkingApiError,
  LOCAL_SERIAL_SYNC_UNSUPPORTED,
  liveRelaysUnsupportedMessage,
  type BoardInfo,
  type DormantNote,
  type GateInfo,
  type GatePrefsResponse,
  type GateSettingRow,
  type SendBlocker,
  type SendPreview,
} from '../client.ts';
import { maskEntryCode, maskHistoryEvent } from '../masking.ts';

export interface McpPolicy {
  /** Allow Tier 0 staff read-only tools, resources, and prompts. */
  allowRead: boolean;
  /** Allow Tier 1 reversible working-copy edits, immediate server-side gate preference saves, pulls, and portal request reviews (never writes to the physical board). */
  allowWorkingCopyWrites: boolean;
  /** Allow Tier 2 physical actions (`send_to_gate` with diffHash + momentary `pulse_gate_relay`). Default: false. */
  allowPhysical: boolean;
  /** Per-gate relay allowlist explicitly granted during OAuth consent (`phone -> relay[]`). */
  grantedRelays?: Record<string, number[]>;
  /** True when the user opted in to exposing their own recent gate activity to this AI client. */
  allowResidentActivity?: boolean;
}

export type HttpOperatorPolicy = Pick<McpPolicy, 'allowWorkingCopyWrites' | 'allowPhysical'>;

export interface McpSessionPolicyInput {
  readonly isResidentOnly: boolean;
  readonly authClass: 'full' | 'social_resident';
  readonly scopes: readonly string[];
  readonly relays?: Record<string, number[]>;
  readonly allowActivity?: boolean;
}

/**
 * Computes the effective MCP tool/resource policy by intersecting a live session's
 * `mcpGrant` scopes and account class with the local operator's capability ceilings.
 * Shared by both Streamable HTTP `/mcp` and `stdio` OAuth startup.
 */
export function deriveMcpPolicy(
  session: McpSessionPolicyInput,
  operatorPolicy: HttpOperatorPolicy,
): McpPolicy {
  const isResidentOnly = session.isResidentOnly === true || session.authClass === 'social_resident';
  const hasPortalScope = session.scopes.includes('doorking:portal');
  return {
    allowRead: !isResidentOnly && session.scopes.includes('doorking:read'),
    allowWorkingCopyWrites:
      !isResidentOnly &&
      operatorPolicy.allowWorkingCopyWrites &&
      session.scopes.includes('doorking:stage'),
    allowPhysical:
      !isResidentOnly &&
      operatorPolicy.allowPhysical &&
      session.scopes.includes('doorking:physical'),
    grantedRelays: hasPortalScope ? session.relays : undefined,
    allowResidentActivity: hasPortalScope && session.allowActivity === true,
  };
}

export const DEFAULT_LIMIT = 25;
export const MAX_LIMIT = 100;

export const phoneField = z
  .string()
  .trim()
  .regex(/^\d*$/, 'Gate phone number must contain digits only.')
  .optional()
  .describe(
    'Gate phone number (digits). Optional if DOORKING_DEFAULT_GATE is set or only one gate is accessible.',
  );

const ISO_DATETIME_SCHEMA = z.iso.datetime({ offset: true });

/** Trims and validates an ISO-8601 datetime with explicit timezone offset; returns `undefined` if invalid. */
export function parseIsoDatetime(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined;
  const trimmed = value.trim();
  return ISO_DATETIME_SCHEMA.safeParse(trimmed).success ? trimmed : undefined;
}

export const directoryCodeField = z
  .string()
  .trim()
  .regex(
    /^(?:\d{1,6}|dev-(?:5[1-9]|[6-9]\d|100))$/,
    'Directory code must be digits or dev-51..dev-100',
  );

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

/** Refuses server-initiated sync (`start_gate_pull`, `send_to_gate`) when `capabilities.serverInitiated` is false. */
export function assertServerInitiated(gate: GateInfo): void {
  if (!gate.capabilities.serverInitiated) {
    throw new Error(LOCAL_SERIAL_SYNC_UNSUPPORTED);
  }
}

/** Refuses live relay operations when `capabilities.liveRelays` is false, including boardRevision guidance for staff. */
export function assertLiveRelays(gate: GateInfo): void {
  if (!gate.capabilities.liveRelays) {
    throw new Error(
      liveRelaysUnsupportedMessage(
        gate.connType,
        gate.systemFamily,
        gate.capabilities.liveRelaysReason,
        gate.boardRevision,
        gate.capabilities.liveRelaysMessage,
      ),
    );
  }
}

/** Maps the API's 409 `LIVE_RELAYS_UNAVAILABLE` refusal to a plain tool error message; rethrows anything else. */
export function rethrowLiveRelayError(err: unknown): never {
  if (
    err instanceof DoorkingApiError &&
    err.status === 409 &&
    err.code === 'LIVE_RELAYS_UNAVAILABLE'
  ) {
    throw new Error(err.message);
  }
  throw err;
}

/** Returns server-provided firmware compatibility notices from `boardInfo.notices`. */
export function boardFirmwareHints(boardInfo?: BoardInfo | null): string[] {
  if (!boardInfo?.notices?.length) return [];
  return boardInfo.notices.map((notice) => notice.message);
}

/** Formats a board setting row for MCP tool and resource responses with secrets masked. */
export function formatSettingRow(f: GateSettingRow): Record<string, unknown> {
  return {
    key: f.key,
    group: f.group,
    name: f.name,
    value: f.secret ? maskEntryCode(f.value) : f.value,
    gate: f.secret ? maskEntryCode(f.gate) : f.gate,
    modified: f.value !== f.gate,
    editable: f.editable,
    kind: f.kind,
    ...(f.requires !== undefined ? { requires: f.requires } : {}),
    ...(f.note !== undefined && f.note !== null ? { note: f.note } : {}),
    ...(f.min !== undefined ? { min: f.min } : {}),
    ...(f.max !== undefined ? { max: f.max } : {}),
    ...(f.options !== undefined ? { options: f.options } : {}),
    ...(f.minFwRev !== undefined ? { minFwRev: f.minFwRev } : {}),
    ...(f.maxFwRev !== undefined ? { maxFwRev: f.maxFwRev } : {}),
    ...(f.help !== undefined ? { help: f.help } : {}),
    ...(f.dormant !== undefined ? { dormant: f.dormant } : {}),
  };
}

/**
 * Projects gate preferences onto an explicit redacted field list shared by
 * `get_gate_preferences`, `update_gate_preferences`, and `doorking://gates/{phone}/prefs`.
 * Always omits `adminPhone` and `alerts.extraRecipients` email addresses (reporting `extraRecipientCount` instead).
 */
export function formatGatePrefs(phone: string, prefs: GatePrefsResponse): Record<string, unknown> {
  const revision = prefs.revision?.trim() || null;
  const tracker = prefs.tracker
    ? {
        enabled: prefs.tracker.enabled,
        tracker1: prefs.tracker.tracker1,
        tracker2: prefs.tracker.tracker2,
      }
    : undefined;
  const alerts = prefs.alerts
    ? {
        repeatedDenied: prefs.alerts.repeatedDenied,
        extraRecipientCount: prefs.alerts.extraRecipients?.length ?? 0,
      }
    : undefined;

  return {
    phone,
    revision,
    ...(!revision && {
      revisionNote:
        'Server did not return a preferences revision. Update the DoorKing API server before updating gate preferences.',
    }),
    tracker,
    features: prefs.features,
    gateConfig: prefs.gateConfig,
    relayLabels: prefs.relayLabels,
    deviceAssociation: prefs.deviceAssociation,
    residentPortal: prefs.residentPortal,
    alerts,
    notes: prefs.notes ?? [],
  };
}

export interface PendingDiffResult {
  hasPendingChanges: boolean;
  blocked?: boolean;
  blockCode?: string;
  diffHash: string | null;
  changeCount: number;
  changes: NonNullable<SendPreview['changes']>;
  sendBlockers: SendBlocker[];
  portalReconcilePending?: boolean;
  nonBinaryPending?: boolean;
  clockWarning?: true;
  checkGateFirst?: boolean;
  accountFenceUntil?: string;
  changedBlocks: Record<string, number[]>;
  residentCounts?: number[];
  notes?: DormantNote[];
  message?: string;
}

/** Shared predicate: true when a send preview has edits/changed blocks, DK Cloud pending flags, or read-first check. */
export function hasPendingPreview(preview: SendPreview): boolean {
  const changeCount =
    (preview.changes?.length ?? 0) ||
    Object.values(preview.changedBlocks || {}).reduce((n, b) => n + b.length, 0);
  return (
    changeCount > 0 ||
    preview.portalReconcilePending === true ||
    preview.nonBinaryPending === true ||
    preview.checkGateFirst === true
  );
}

/** Shared helper for `preview_pending_changes` tool and `gate-pending-diff` resource. */
export async function fetchPendingDiff(
  client: DoorkingApiClient,
  phone: string,
  opts?: {
    includeSensitive?: boolean;
    workingCopy?: Record<string, unknown> | null | Promise<Record<string, unknown> | null>;
  },
): Promise<PendingDiffResult> {
  try {
    const preview = await client.request<SendPreview>('GET', client.gatePath(phone, '/send'));
    const rawChanges = preview.changes || [];
    const changes = opts?.includeSensitive
      ? rawChanges
      : rawChanges.map((c) => maskHistoryEvent(c));
    const rawBlockers = Array.isArray(preview.sendBlockers) ? preview.sendBlockers : [];
    const sendBlockers = opts?.includeSensitive
      ? rawBlockers
      : rawBlockers.map((b) => (b.change ? { ...b, change: maskHistoryEvent(b.change) } : b));
    const changedBlocks = preview.changedBlocks || {};
    const changeCount =
      rawChanges.length || Object.values(changedBlocks).reduce((n, b) => n + b.length, 0);
    const portalReconcilePending = preview.portalReconcilePending === true;
    const nonBinaryPending = preview.nonBinaryPending === true;
    const clockWarning = preview.clockWarning === true;
    const checkGateFirst = preview.checkGateFirst === true;
    const accountFenceUntil = parseIsoDatetime(preview.accountFenceUntil);
    return {
      hasPendingChanges: hasPendingPreview(preview),
      diffHash: typeof preview.diffHash === 'string' && preview.diffHash ? preview.diffHash : null,
      changeCount,
      changes,
      sendBlockers,
      portalReconcilePending,
      nonBinaryPending,
      ...(clockWarning ? { clockWarning: true as const } : {}),
      ...(checkGateFirst ? { checkGateFirst: true } : {}),
      ...(accountFenceUntil ? { accountFenceUntil } : {}),
      changedBlocks,
      ...(preview.residentCounts !== undefined ? { residentCounts: preview.residentCounts } : {}),
      ...(Array.isArray(preview.notes) ? { notes: preview.notes } : {}),
    };
  } catch (err) {
    if (err instanceof DoorkingApiError && err.status === 409) {
      if (err.code === 'NO_PENDING_CHANGES') {
        return {
          hasPendingChanges: false,
          diffHash: null,
          changeCount: 0,
          changes: [],
          sendBlockers: [],
          portalReconcilePending: false,
          nonBinaryPending: false,
          changedBlocks: {},
          message: err.message,
        };
      }
      const status =
        opts?.workingCopy !== undefined
          ? await opts.workingCopy
          : await client
              .request<Record<string, unknown>>('GET', client.gatePath(phone, '/working-copy'))
              .catch(() => null);
      const pendingFlags: Pick<PendingDiffResult, 'portalReconcilePending' | 'nonBinaryPending'> =
        {};
      if (status && typeof status === 'object') {
        if (typeof status.portalReconcilePending === 'boolean') {
          pendingFlags.portalReconcilePending = status.portalReconcilePending;
        }
        if (typeof status.nonBinaryPending === 'boolean') {
          pendingFlags.nonBinaryPending = status.nonBinaryPending;
        }
      }
      return {
        hasPendingChanges: err.code !== 'SEND_BLOCKED_MISSING_FILES',
        blocked: true,
        ...(err.code ? { blockCode: err.code } : {}),
        diffHash: null,
        changeCount: 0,
        changes: [],
        sendBlockers: [],
        ...pendingFlags,
        changedBlocks: {},
        message: err.message,
      };
    }
    throw err;
  }
}
