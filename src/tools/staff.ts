/**
 * @module tools/staff
 *
 * Staff MCP tools: Tier 0 (read-only), Tier 1 (working-copy staging, immediate preference saves, and pulls), and Tier 2 (guarded physical actions).
 */
import type { McpServer } from '@modelcontextprotocol/server';
import * as z from 'zod';
import {
  DoorkingApiClient,
  DoorkingApiError,
  WRITES_1812_DISABLED,
  type CloudConflictItem,
  type CloudRecoveryAction,
  type GatePrefsPatch,
  type HistoryEvent,
  type Job,
  type JobErrorCode,
  type JobSendResult,
  type Relay,
  type ResidentRow,
  type ResidentsReply,
  type Schedule,
  type SendPreview,
  type SettingsReply,
} from '../client.ts';
import { redactTokens } from '../logger.ts';
import {
  formatSensitiveResident,
  isPrivateSetting,
  maskEntryCode,
  maskHistoryEvent,
  maskPhone,
  maskPortalRequestPayload,
  maskResident,
  type HistoryFieldDiff,
} from '../masking.ts';
import {
  DEFAULT_LIMIT,
  MAX_LIMIT,
  assertLiveRelays,
  assertServerInitiated,
  boardFirmwareHints,
  directoryCodeField,
  fetchPendingDiff,
  formatGatePrefs,
  formatSettingRow,
  hasPendingPreview,
  parseIsoDatetime,
  phoneField,
  rethrowLiveRelayError,
  runTool,
  type McpPolicy,
} from './common.ts';

function maskDuplicate(d: Record<string, unknown>): Record<string, unknown> {
  const isSecret = d.kind === 'entryCode' || (d.kind === 'device' && d.devType === 'access_code');
  if (!isSecret) return d;
  const masked = maskEntryCode(typeof d.value === 'string' ? d.value : undefined);
  const out: Record<string, unknown> = { ...d, value: masked };
  if (typeof d.text === 'string' && typeof d.value === 'string' && d.value.trim()) {
    out.text = d.text.replace(d.value, masked);
  }
  return out;
}

function redactConflictsArray(raw: unknown): unknown {
  if (!Array.isArray(raw)) return raw;
  return raw.map((c: unknown) => {
    if (!c || typeof c !== 'object' || Array.isArray(c)) return c;
    const obj = c as Record<string, unknown>;
    if (obj.kind === 'setting' && !isPrivateSetting(obj.key, obj.gate, obj.mine)) return obj;
    const { gate: _gate, mine: _mine, ...rest } = obj;
    return { ...rest, gate: '[redacted]', mine: '[redacted]' };
  });
}

function redactWorkingCopy(status: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = { ...status };
  if (Array.isArray(out.conflicts)) {
    out.conflicts = redactConflictsArray(out.conflicts);
  }
  if (out.cache && typeof out.cache === 'object' && !Array.isArray(out.cache)) {
    const cache = out.cache as Record<string, unknown>;
    if (Array.isArray(cache.conflicts)) {
      out.cache = { ...cache, conflicts: redactConflictsArray(cache.conflicts) };
    }
  }
  return out;
}

const CLOUD_ERROR_CODES: Partial<Record<JobErrorCode, true>> = {
  CLOUD_STATE_CONFLICT: true,
  CLOUD_PARTIAL_APPLY: true,
  CLOUD_TRANSMIT_UNKNOWN: true,
};

const JOB_SEND_RESULTS: Record<JobSendResult, true> = {
  sent: true,
  earlierSendArrived: true,
  earlierSendArrivedChangesLeft: true,
  stoppedBeforeSend: true,
};

function isJobSendResult(value: unknown): value is JobSendResult {
  return typeof value === 'string' && Object.hasOwn(JOB_SEND_RESULTS, value);
}

const CLOUD_RECOVERY_GUIDANCE: Record<CloudRecoveryAction, string> = {
  overwrite:
    'A gate admin must overwrite in the web app because MCP cannot overwrite (this is a full transfer that also sets the board clock).',
  retry: 'Send again the normal way by previewing pending changes and calling send_to_gate.',
  repair_in_portal:
    "Fix the problem described in this job's error or conflicts, then send again. There is no overwrite option.",
  check_pull:
    'Pull residents to check what the gate holds because it is not known whether the change arrived.',
};

function isCloudRecoveryAction(value: unknown): value is CloudRecoveryAction {
  return typeof value === 'string' && Object.hasOwn(CLOUD_RECOVERY_GUIDANCE, value);
}

function sanitizeCloudConflicts(raw: unknown): CloudConflictItem[] {
  if (!Array.isArray(raw)) return [];
  const out: CloudConflictItem[] = [];
  for (const item of raw) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
    const rec = item as Record<string, unknown>;
    const kind = rec.kind;
    if (
      kind !== 'resident' &&
      kind !== 'vendor' &&
      kind !== 'card' &&
      kind !== 'setting' &&
      kind !== 'schedule'
    ) {
      continue;
    }
    const fields = Array.isArray(rec.fields)
      ? rec.fields.filter((f): f is string => typeof f === 'string')
      : [];
    const entry: CloudConflictItem = { kind, fields };
    if (typeof rec.directoryCode === 'string') entry.directoryCode = rec.directoryCode;
    out.push(entry);
  }
  return out;
}

function registerReadOnlyStaffTools(
  server: McpServer,
  client: DoorkingApiClient,
  policy: McpPolicy,
): void {
  server.registerTool(
    'list_gates',
    {
      title: 'List accessible gates',
      description:
        'Lists DoorKing gates accessible with the configured credential, including systemFamily (series30, series4e, or series1812), systemFamilyLabel, boardModel, boardRevision, memPlus, boardInfo (1812 boardId/fwRev/compatSuffix when known), role, site name, connection type (connType / connTypeLabel), dkCloudEnabled, openableRelays, and full capabilities (liveRelays, liveRelaysReason, fullImageSync, incrementalTransactions, serverInitiated, maxRelays, maxDirectorySlots, writesEnabled, entryCodeDigits, supportsDkCloud, supportsLocalSerialSend, feature flags, allowedConnTypes).',
      annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
    },
    () =>
      runTool(async () => ({
        gates: await client.listGates(),
        policy: {
          workingCopyWritesEnabled: policy.allowWorkingCopyWrites,
          physicalActionsEnabled: policy.allowPhysical,
        },
      })),
  );

  server.registerTool(
    'get_job_status',
    {
      title: 'Get gate connection job status',
      description:
        "Returns the current or latest gate connection job (pull or send over DKS Cloud, DK Cloud Web, a direct Network (TCP) / RS-232 link, or a Serial Bridge), state, timestamps, sendResult ('sent', 'earlierSendArrived', 'earlierSendArrivedChangesLeft', 'stoppedBeforeSend'), accountFenceUntil (ISO-8601 expiry while an earlier send may still be running), errorCode (e.g. 'BOARD_CHANGED_OUT_OF_BAND', 'CLOUD_STATE_CONFLICT', 'CLOUD_PARTIAL_APPLY', 'CLOUD_TRANSMIT_UNKNOWN'), optional recovery and recoveryGuidance/conflicts for cloud errors, and log tail.",
      inputSchema: z.object({ phone: phoneField }),
      annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
    },
    ({ phone }) =>
      runTool(async () => {
        const p = await client.resolveGate(phone);
        const job = await client.request<Job>('GET', client.gatePath(p, '/job'));
        const {
          error: rawError,
          log: rawLog,
          recovery: rawRecovery,
          conflicts: rawConflicts,
          sendResult: rawSendResult,
          accountFenceUntil: rawAccountFenceUntil,
          ...rest
        } = job;
        const error = typeof rawError === 'string' ? redactTokens(rawError) : rawError;
        const log = (rawLog || []).slice(-40).map((line) => redactTokens(String(line)));
        const recovery = isCloudRecoveryAction(rawRecovery) ? rawRecovery : undefined;
        const sendResult = isJobSendResult(rawSendResult) ? rawSendResult : undefined;
        const accountFenceUntil = parseIsoDatetime(rawAccountFenceUntil);
        const isCloudError =
          typeof job.errorCode === 'string' && Object.hasOwn(CLOUD_ERROR_CODES, job.errorCode);
        const hasSanitizedConflicts = isCloudError || rawConflicts !== undefined;
        let recoveryGuidance: string | undefined;
        if (sendResult === 'earlierSendArrivedChangesLeft') {
          recoveryGuidance = policy.allowPhysical
            ? 'The earlier send arrived and newer changes remain waiting. Review preview_pending_changes and, after human confirmation, call send_to_gate.'
            : 'The earlier send arrived and newer changes remain waiting. Review preview_pending_changes and ask a gate admin to send again.';
        } else {
          if (recovery === 'check_pull') {
            if (job.errorCode === 'CLOUD_PARTIAL_APPLY') {
              recoveryGuidance = 'Pull residents to check what the gate holds before sending.';
            } else if (accountFenceUntil) {
              if (Date.parse(accountFenceUntil) > Date.now()) {
                recoveryGuidance = `The last send may still be running. Wait until ${accountFenceUntil} before pulling residents or sending again.`;
              } else {
                const sendAction = policy.allowPhysical
                  ? 'Review preview_pending_changes and call send_to_gate (reads the gate first) after human confirmation'
                  : 'Ask a gate admin to send again (reads the gate first)';
                const pullAction = policy.allowWorkingCopyWrites
                  ? 'call start_gate_pull (what: "residents") to check what the gate holds'
                  : policy.allowPhysical
                    ? 'ask a gate admin to pull residents to check what the gate holds'
                    : 'pull residents to check what the gate holds';
                recoveryGuidance = `It is not known whether the gate received the change. ${sendAction}, or ${pullAction}.`;
              }
            } else {
              recoveryGuidance = CLOUD_RECOVERY_GUIDANCE.check_pull;
            }
          } else if (recovery) {
            recoveryGuidance = CLOUD_RECOVERY_GUIDANCE[recovery];
          }
          if (sendResult === 'stoppedBeforeSend' && recovery !== 'check_pull') {
            recoveryGuidance = recoveryGuidance
              ? `Nothing was sent to the gate. ${recoveryGuidance}`
              : 'Nothing was sent to the gate. Check error for details before trying again.';
          }
        }
        return {
          phone: p,
          ...rest,
          ...(error !== undefined ? { error } : {}),
          log,
          ...(sendResult ? { sendResult } : {}),
          ...(accountFenceUntil ? { accountFenceUntil } : {}),
          ...(recovery ? { recovery } : {}),
          ...(recoveryGuidance ? { recoveryGuidance } : {}),
          ...(hasSanitizedConflicts ? { conflicts: sanitizeCloudConflicts(rawConflicts) } : {}),
        };
      }),
  );

  server.registerTool(
    'search_directory',
    {
      title: 'Search residents & vendors directory',
      description:
        'Searches the gate working copy by name, directory code, card number, device number (non-access_code), phone, or type. Entry codes and phone numbers are masked by default.',
      inputSchema: z.object({
        phone: phoneField,
        query: z
          .string()
          .optional()
          .describe(
            'Case-insensitive substring matched against name, directory code, card numbers, device number (non-access_code), phone, or note.',
          ),
        kind: z
          .enum(['all', 'resident', 'vendor', 'device'])
          .optional()
          .describe('Filter by entry type (default: all).'),
        securityLevel: z
          .number()
          .int()
          .min(0)
          .max(30)
          .optional()
          .describe('Filter by DoorKing security level.'),
        limit: z
          .number()
          .int()
          .min(1)
          .max(MAX_LIMIT)
          .optional()
          .describe(`Max results to return (default ${DEFAULT_LIMIT}, max ${MAX_LIMIT}).`),
        offset: z.number().int().min(0).optional().describe('Pagination offset (default 0).'),
      }),
      annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
    },
    ({ phone, query, kind, securityLevel, limit, offset }) =>
      runTool(async () => {
        const p = await client.resolveGate(phone);
        const data = await client.request<ResidentsReply>('GET', client.gatePath(p, '/residents'));
        const q = (query || '').trim().toLowerCase();
        const filtered = (data.rows || []).filter((r) => {
          if (kind === 'resident' && r.type !== 'Resident') return false;
          if (kind === 'vendor' && r.type !== 'Vendor') return false;
          if (kind === 'device' && r.type !== 'Device') return false;
          if (securityLevel !== undefined && Number(r.securityLevel) !== securityLevel)
            return false;
          if (!q) return true;
          const visiblePhone = maskPhone(r.areaCode, r.phone).toLowerCase();
          return (
            (r.name || '').toLowerCase().includes(q) ||
            (r.directoryCode || '').toLowerCase().includes(q) ||
            (r.note || '').toLowerCase().includes(q) ||
            visiblePhone.includes(q) ||
            (r.cards || []).some((c) => c.includes(q)) ||
            (r.devType !== 'access_code' && (r.deviceNumber || '').toLowerCase().includes(q))
          );
        });
        const start = offset ?? 0;
        const pageSize = Math.min(limit ?? DEFAULT_LIMIT, MAX_LIMIT);
        return {
          phone: p,
          totalMatches: filtered.length,
          offset: start,
          limit: pageSize,
          hasMore: start + pageSize < filtered.length,
          edited: Boolean(data.cache?.edited),
          portalReconcilePending: Boolean(data.cache?.portalReconcilePending),
          nonBinaryPending: Boolean(data.cache?.nonBinaryPending),
          conflictCount: data.cache?.conflicts?.length || 0,
          ...(data.areaCodes !== undefined ? { areaCodes: data.areaCodes } : {}),
          ...(data.unassignedCards !== undefined ? { unassignedCards: data.unassignedCards } : {}),
          ...(data.dirDigits !== undefined ? { dirDigits: data.dirDigits } : {}),
          duplicateCount: data.duplicates?.length || 0,
          duplicates: (data.duplicates || []).map(maskDuplicate),
          entries: filtered.slice(start, start + pageSize).map((r) => maskResident(r)),
        };
      }),
  );

  server.registerTool(
    'get_resident_details',
    {
      title: 'Get resident or vendor details',
      description:
        'Fetches a single directory entry and its recent change history. Set includeSensitive=true only when full phone/entryCode is required.',
      inputSchema: z.object({
        phone: phoneField,
        directoryCode: directoryCodeField.describe('Directory code (e.g. "101" or "0101").'),
        includeSensitive: z
          .boolean()
          .optional()
          .describe(
            'When true, returns unmasked phone number, entry code, and email. Default: false.',
          ),
      }),
      annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
    },
    ({ phone, directoryCode, includeSensitive }) =>
      runTool(async () => {
        const p = await client.resolveGate(phone);
        const code = encodeURIComponent(directoryCode);
        const [entry, hist] = await Promise.all([
          client.request<{ row?: ResidentRow } & ResidentRow>(
            'GET',
            client.gatePath(p, `/residents/${code}`),
          ),
          client
            .request<{
              changes?: Array<Record<string, unknown> & { fields?: HistoryFieldDiff[] }>;
            }>('GET', client.gatePath(p, `/residents/${code}/history`))
            .catch(() => ({ changes: [] })),
        ]);
        const row = entry.row || entry;
        const recentChanges = (hist.changes || []).slice(0, 10);
        return {
          phone: p,
          entry: includeSensitive ? formatSensitiveResident(row) : maskResident(row),
          recentChanges: includeSensitive
            ? recentChanges
            : recentChanges.map((c) => maskHistoryEvent(c, { devType: row.devType })),
        };
      }),
  );

  server.registerTool(
    'generate_safe_entry_code',
    {
      title: 'Generate safe entry code',
      description:
        'Calls the server to suggest a non-colliding, non-weak keypad entry code (4 digits on Series-30/Series-4E, 5 digits on DoorKing 1812).',
      inputSchema: z.object({ phone: phoneField }),
      annotations: { readOnlyHint: true, openWorldHint: false },
    },
    ({ phone }) =>
      runTool(async () => {
        const p = await client.resolveGate(phone);
        const reply = await client.request<{ code: string; codes: string[]; digits: number }>(
          'GET',
          client.gatePath(p, '/residents/suggest-code'),
        );
        return { phone: p, digits: reply.digits, suggestedEntryCode: reply.code };
      }),
  );

  server.registerTool(
    'query_transactions',
    {
      title: 'Query gate transactions',
      description:
        'Queries gate access transactions using server-side filters (eventType, cardNumber, directoryCode, from, to, query) and cursor pagination.',
      inputSchema: z.object({
        phone: phoneField,
        eventType: z
          .string()
          .optional()
          .describe('Exact eventType filter (e.g. "Cards", "Entry Code", "Directory").'),
        cardNumber: z
          .string()
          .optional()
          .describe('Filter transactions for a specific card number.'),
        directoryCode: z
          .string()
          .optional()
          .describe('Filter transactions for a specific directory code.'),
        from: z
          .string()
          .optional()
          .describe('Inclusive start ISO timestamp or epoch milliseconds.'),
        to: z.string().optional().describe('Inclusive end ISO timestamp or epoch milliseconds.'),
        query: z
          .string()
          .optional()
          .describe(
            'Substring match against visible event fields (name, directory code, event type, or non-secret number).',
          ),
        before: z
          .number()
          .int()
          .positive()
          .optional()
          .describe('Cursor (`nextCursor` from previous response) for older server pages.'),
        limit: z
          .number()
          .int()
          .min(1)
          .max(MAX_LIMIT)
          .optional()
          .describe(`Max rows returned (default ${DEFAULT_LIMIT}, max ${MAX_LIMIT}).`),
      }),
      annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
    },
    ({ phone, eventType, cardNumber, directoryCode, from, to, query, before, limit }) =>
      runTool(async () => {
        const p = await client.resolveGate(phone);
        const cap = Math.min(limit ?? DEFAULT_LIMIT, MAX_LIMIT);
        const trimmedQuery = query?.trim();
        const data = await client.getData(p, {
          limit: cap,
          before,
          eventType: eventType?.trim(),
          cardNumber: cardNumber?.trim(),
          directoryCode: directoryCode?.trim(),
          from: from?.trim(),
          to: to?.trim(),
          query: trimmedQuery,
        });
        const tx = data.transactions;
        if (!tx) {
          return {
            phone: p,
            updated: null,
            limit: cap,
            hasMore: false,
            nextCursor: null,
            rows: [],
          };
        }
        const rows = (tx.rows || []).map((r) => ({
          ts: r.ts,
          date: r.date,
          time: r.time,
          minute: r.minute,
          eventType: r.eventType,
          access: r.access,
          name: r.name,
          directoryCode: r.directoryCode,
          relay: r.relay,
          number: r.lookup === 'entryCode' ? maskEntryCode(String(r.number ?? '')) : r.number,
          hasCameraEligibility: r.camera,
          ...(r.emailSent !== undefined ? { emailSent: r.emailSent } : {}),
        }));
        const nextCursor = tx.next ?? null;
        return {
          phone: p,
          updated: tx.updated,
          limit: cap,
          hasMore: nextCursor !== null,
          nextCursor,
          rows,
        };
      }),
  );

  server.registerTool(
    'get_access_insights',
    {
      title: 'Get access insights & audit summary',
      description:
        'Returns gate traffic stats, dormant credentials, unknown cards, and high-frequency/off-hours entry code usage.',
      inputSchema: z.object({
        phone: phoneField,
        days: z
          .number()
          .int()
          .min(1)
          .max(730)
          .optional()
          .describe('Lookback window in days (1-730, default 30).'),
        limitPerSection: z
          .number()
          .int()
          .min(1)
          .max(50)
          .optional()
          .describe('Max dormant/unknown/code items per section (default 20).'),
      }),
      annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
    },
    ({ phone, days, limitPerSection }) =>
      runTool(async () => {
        const p = await client.resolveGate(phone);
        const qs = days ? `?days=${days}` : '';
        const audit = await client.request<{
          days: number;
          dormant: Array<Record<string, unknown>>;
          unknownCards: Array<Record<string, unknown>>;
          entryCodes: Array<Record<string, unknown>>;
          traffic: Record<string, unknown>;
        }>('GET', client.gatePath(p, `/audit${qs}`));
        const cap = limitPerSection ?? 20;
        return {
          phone: p,
          days: audit.days,
          traffic: audit.traffic,
          dormantCount: audit.dormant.length,
          dormant: audit.dormant
            .slice(0, cap)
            .map((d) => ({ ...d, entryCode: maskEntryCode(d.entryCode as string | undefined) })),
          unknownCardsCount: audit.unknownCards.length,
          unknownCards: audit.unknownCards.slice(0, cap),
          entryCodesCount: audit.entryCodes.length,
          entryCodes: audit.entryCodes
            .slice(0, cap)
            .map((c) => ({ ...c, entryCode: maskEntryCode(c.entryCode as string | undefined) })),
        };
      }),
  );

  server.registerTool(
    'get_transaction_media_info',
    {
      title: 'Check snapshot/video media for a minute',
      description:
        'Checks whether saved camera snapshots or clips exist for a transaction minute (YYYYMMDD-HHMM). Returns metadata and API paths only.',
      inputSchema: z.object({
        phone: phoneField,
        minute: z
          .string()
          .regex(/^\d{8}-\d{4}$/, 'Must be YYYYMMDD-HHMM')
          .describe('Transaction minute key (YYYYMMDD-HHMM).'),
      }),
      annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
    },
    ({ phone, minute }) =>
      runTool(async () => {
        const p = await client.resolveGate(phone);
        const data = await client.request<{
          snapshots: Record<
            string,
            { status: string; files: string[]; error: string | null; at: string }
          >;
        }>('GET', client.gatePath(p, '/snapshots'));
        const entry = data.snapshots?.[minute];
        if (!entry) return { phone: p, minute, available: false, files: [] };
        return {
          phone: p,
          minute,
          available: (entry.files || []).length > 0,
          status: entry.status,
          at: entry.at,
          error: entry.error,
          files: (entry.files || []).map((file) => ({
            file,
            apiPath: client.gatePath(
              p,
              `/snapshots/${encodeURIComponent(minute)}/${encodeURIComponent(file)}`,
            ),
          })),
        };
      }),
  );

  server.registerTool(
    'preview_pending_changes',
    {
      title: 'Preview unsent working-copy changes',
      description:
        'Returns the exact human-readable diff between the local working copy and the last gate pull, any `sendBlockers` preventing send (including `CLOUD_OPERATION_FENCED`), `portalReconcilePending`, `nonBinaryPending`, `clockWarning` (when the next cloud send sets the board clock), `checkGateFirst` (when an unfinished DK Cloud send means the gate is read fresh first), `accountFenceUntil` (ISO-8601 expiry while an earlier send may still be running), optional dormancy `notes`, plus a `diffHash` required by `send_to_gate`. Entry codes, phones, and access_code device numbers are masked unless includeSensitive=true. Returns `hasPendingChanges: false` when clean.',
      inputSchema: z.object({
        phone: phoneField,
        includeSensitive: z
          .boolean()
          .optional()
          .describe(
            'When true, returns unmasked phone numbers and entry codes in change diffs. Default: false.',
          ),
      }),
      annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
    },
    ({ phone, includeSensitive }) =>
      runTool(async () => {
        const p = await client.resolveGate(phone);
        const statusPromise = client.request<Record<string, unknown>>(
          'GET',
          client.gatePath(p, '/working-copy'),
        );
        const [status, diff] = await Promise.all([
          statusPromise,
          fetchPendingDiff(client, p, {
            includeSensitive,
            workingCopy: statusPromise.catch(() => null),
          }),
        ]);
        return {
          phone: p,
          ...diff,
          workingCopy: includeSensitive ? status : redactWorkingCopy(status),
        };
      }),
  );

  server.registerTool(
    'get_board_settings',
    {
      title: 'Get board settings',
      description:
        'Reads DoorKing board settings (working copy vs last pulled gate value), optionally filtered by group. Includes per-field `dormant` annotations and top-level dormancy `notes` when inactive stored values exist.',
      inputSchema: z.object({
        phone: phoneField,
        group: z
          .string()
          .optional()
          .describe(
            'Optional group filter (e.g. "Facility", "Holidays", "Security", "Hold Open", "Display", "APB", "System").',
          ),
        onlyModified: z
          .boolean()
          .optional()
          .describe(
            'If true, return only settings whose working-copy value differs from the last gate pull.',
          ),
      }),
      annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
    },
    ({ phone, group, onlyModified }) =>
      runTool(async () => {
        const p = await client.resolveGate(phone);
        const data = await client.request<SettingsReply>('GET', client.gatePath(p, '/settings'));
        const g = (group || '').trim().toLowerCase();
        const fields = (data.fields || []).filter((f) => {
          if (g && !(f.group || '').toLowerCase().includes(g)) return false;
          if (onlyModified && f.value === f.gate) return false;
          return true;
        });
        const boardInfo = data.boardInfo ?? null;
        const firmwareHints = boardFirmwareHints(boardInfo);
        const revision =
          typeof data.revision === 'string' && data.revision.trim() ? data.revision : null;
        return {
          phone: p,
          pulled: data.pulled,
          saved: data.saved,
          ...(revision
            ? { revision }
            : {
                revisionNote:
                  'Server did not return a settings revision. Update the DoorKing API server before staging board setting changes.',
              }),
          boardInfo,
          ...(firmwareHints.length ? { firmwareHints } : {}),
          ...(Array.isArray(data.notes) ? { notes: data.notes } : {}),
          count: fields.length,
          fields: fields.map(formatSettingRow),
        };
      }),
  );

  server.registerTool(
    'get_gate_preferences',
    {
      title: 'Get gate preferences',
      description:
        'Reads gate-scoped preferences (`tracker`, `features`, `gateConfig`, `relayLabels`, `deviceAssociation`, `residentPortal`, redacted `alerts` with `extraRecipientCount`, `revision`, and dormancy `notes`). Omits `adminPhone` and `alerts.extraRecipients` email addresses.',
      inputSchema: z.object({ phone: phoneField }),
      annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
    },
    ({ phone }) =>
      runTool(async () => {
        const p = await client.resolveGate(phone);
        return formatGatePrefs(p, await client.getPrefs(p));
      }),
  );

  server.registerTool(
    'list_schedules',
    {
      title: 'List scheduled transfers',
      description: 'Lists recurring automatic pull/send/snapshot transfer schedules for the gate.',
      inputSchema: z.object({ phone: phoneField }),
      annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
    },
    ({ phone }) =>
      runTool(async () => {
        const p = await client.resolveGate(phone);
        const data = await client.request<{ schedules: Schedule[] }>(
          'GET',
          client.gatePath(p, '/schedules'),
        );
        return { phone: p, schedules: data.schedules || [] };
      }),
  );

  server.registerTool(
    'get_change_history',
    {
      title: 'Get gate change history',
      description:
        'Returns the newest change/audit events for the gate (who changed what and when).',
      inputSchema: z.object({
        phone: phoneField,
        limit: z
          .number()
          .int()
          .min(1)
          .max(MAX_LIMIT)
          .optional()
          .describe(`Max events to return (default ${DEFAULT_LIMIT}).`),
      }),
      annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
    },
    ({ phone, limit }) =>
      runTool(async () => {
        const p = await client.resolveGate(phone);
        const data = await client.request<{ events: HistoryEvent[] }>(
          'GET',
          client.gatePath(p, '/history'),
        );
        const cap = Math.min(limit ?? DEFAULT_LIMIT, MAX_LIMIT);
        return {
          phone: p,
          total: (data.events || []).length,
          events: (data.events || []).slice(0, cap).map((e) => maskHistoryEvent(e)),
        };
      }),
  );

  server.registerTool(
    'list_past_pulls',
    {
      title: 'List archived past gate pulls',
      description:
        'Lists archived snapshots of previous gate pulls available for comparison or restore.',
      inputSchema: z.object({ phone: phoneField }),
      annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
    },
    ({ phone }) =>
      runTool(async () => {
        const p = await client.resolveGate(phone);
        const data = await client.request<{ pulls: unknown[] }>(
          'GET',
          client.gatePath(p, '/pull-archive'),
        );
        return { phone: p, pulls: data.pulls || [] };
      }),
  );

  server.registerTool(
    'get_relay_status',
    {
      title: 'Get live relay states',
      description:
        'Reads live DoorKing relay states (with configured relay labels; preserves "Unknown" comm-error state with code "2" on 1812 expansion relays) and any active auto-release timers. Not available when `capabilities.liveRelays` is false.',
      inputSchema: z.object({ phone: phoneField }),
      annotations: { readOnlyHint: true, openWorldHint: true },
    },
    ({ phone }) =>
      runTool(async () => {
        const p = await client.resolveGate(phone);
        const gate = await client.getGate(p);
        assertLiveRelays(gate);
        const [data, prefs] = await Promise.all([
          client
            .request<{ checkedAt?: string; relays: Relay[]; timers?: unknown[] }>(
              'GET',
              client.gatePath(p, '/relays'),
            )
            .catch(rethrowLiveRelayError),
          client.getPrefs(p).catch(() => ({ relayLabels: {} })),
        ]);
        const labels: Record<string, string> = prefs.relayLabels || {};
        return {
          phone: p,
          checkedAt: data.checkedAt,
          relays: (data.relays || []).map((r) => ({
            ...r,
            name: r.name || labels[String(r.relay)] || '',
          })),
          timers: data.timers || [],
        };
      }),
  );

  server.registerTool(
    'get_bridge_status',
    {
      title: 'Get gate bridge device status',
      description:
        "Reads the gate's bridge device status (Serial Bridge gates only). Radio settings, network settings, restart, local provisioning and firmware updates are done in the web or native apps.",
      inputSchema: z.object({ phone: phoneField }),
      annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
    },
    ({ phone }) =>
      runTool(async () => {
        const p = await client.resolveGate(phone);
        const data = await client.getBridgeStatus(p).catch((err: unknown) => {
          if (err instanceof DoorkingApiError && err.status === 403) {
            throw new Error('Not available to this AI client');
          }
          throw err;
        });
        const b = data.bridges.find((bridge) => bridge.active) ?? null;
        if (!b) {
          return {
            phone: p,
            bridge: null,
            ...(data.serialBaudWarning ? { serialBaudWarning: data.serialBaudWarning } : {}),
          };
        }
        const features = Array.isArray(b.features) ? b.features : [];
        const hasWifi = features.includes('wifi');
        return {
          phone: p,
          deviceId: b.id,
          name: b.name,
          online: b.online,
          serialReady: b.serialReady,
          boardVariant: b.boardVariant,
          chipRev: b.chipRev,
          keySource: b.keySource,
          radio: b.radio,
          firmware: b.firmware,
          serialBaud: b.serialBaud,
          serialBaudWarning: data.serialBaudWarning ?? null,
          features,
          ...(hasWifi ? { wifiRssi: b.wifiRssi ?? null } : {}),
        };
      }),
  );

  if (!client.isGateApiKey) {
    server.registerTool(
      'list_portal_requests',
      {
        title: 'List resident portal change requests',
        description:
          'Lists resident self-service change requests (available on user OAuth/bearer tokens).',
        inputSchema: z.object({
          phone: phoneField,
          status: z
            .enum(['all', 'pending', 'approved', 'rejected'])
            .optional()
            .describe('Filter by request status (default: pending).'),
          includeSensitive: z
            .boolean()
            .optional()
            .describe(
              'When true, returns unmasked phone numbers and entry codes in request payloads. Default: false.',
            ),
        }),
        annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
      },
      ({ phone, status, includeSensitive }) =>
        runTool(async () => {
          const p = await client.resolveGate(phone);
          const data = await client.request<{
            requests: Array<{ status: string; payload?: Record<string, unknown> }>;
          }>('GET', client.gatePath(p, '/resident-requests'));
          const want = status || 'pending';
          const rows =
            want === 'all'
              ? data.requests || []
              : (data.requests || []).filter((r) => r.status === want);
          const sliced = rows.slice(0, MAX_LIMIT);
          const requests = includeSensitive
            ? sliced
            : sliced.map((r) => {
                if (!r.payload || typeof r.payload !== 'object' || Array.isArray(r.payload))
                  return r;
                return { ...r, payload: maskPortalRequestPayload(r.payload) };
              });
          return { phone: p, status: want, count: rows.length, requests };
        }),
    );
  }
}

function registerStagingTools(server: McpServer, client: DoorkingApiClient): void {
  server.registerTool(
    'upsert_directory_entry',
    {
      title: 'Stage resident or vendor in working copy',
      description:
        'Creates or updates a resident/vendor in the LOCAL WORKING COPY only (including optional local note). Does NOT send to the physical gate. Returns 409 when editing cards, security level, floor, or elevator reference on a board whose profile removes them (clearing is allowed). Card "0000" / "00000" is accepted (server validates range 00000-65405).',
      inputSchema: z.object({
        phone: phoneField,
        mode: z
          .enum(['create', 'update'])
          .describe('"create" adds a new directory code; "update" modifies an existing code.'),
        directoryCode: directoryCodeField.describe(
          'Directory code (e.g. "101", or "dev-51".."dev-100" for 1812 device-only slots).',
        ),
        name: z
          .string()
          .max(15)
          .optional()
          .describe('Display name (max 15 printable ASCII chars).'),
        type: z
          .enum(['Resident', 'Vendor', 'Device'])
          .optional()
          .describe('Entry kind (used when creating a new entry).'),
        hidden: z.boolean().optional().describe('Hide from entry-panel directory.'),
        areaCode: z.string().max(4).optional().describe('3- or 4-digit area code.'),
        phoneNumber: z
          .string()
          .max(20)
          .optional()
          .describe(
            'Phone number (7 local digits on Series-30; up to 20 chars on 1812 DirCode 24..50).',
          ),
        entryCode: z
          .string()
          .max(8)
          .optional()
          .describe(
            'Keypad entry code (4 digits on Series-30; 5-8 digits on 1812, or empty string to clear).',
          ),
        securityLevel: z
          .number()
          .int()
          .min(0)
          .max(30)
          .optional()
          .describe('Security level (0-30).'),
        elevatorRef: z
          .number()
          .int()
          .min(1)
          .max(8)
          .optional()
          .describe(
            'Elevator reference (1-8). 1 is the default; use it to clear. Omit to leave unchanged.',
          ),
        floor: z
          .union([z.number().int().min(1).max(64), z.literal('')])
          .optional()
          .describe('Floor number (1-64, or empty string to clear).'),
        cards: z
          .array(z.string())
          .max(25)
          .optional()
          .describe('Assigned card/remote numbers (up to 25).'),
        devType: z
          .enum(['card', 'transmitter', 'access_code', 'other', ''])
          .optional()
          .describe('1812 device type.'),
        deviceNumber: z
          .string()
          .max(8)
          .optional()
          .describe(
            '1812 device number (0-65535 for card/transmitter; 0-16777214 for access_code/other).',
          ),
        timeZones: z
          .array(z.number().int().min(0).max(6))
          .max(7)
          .optional()
          .describe('1812 active time zone indices (T0..T6).'),
        relayMode: z.enum(['momentary', 'hold']).optional().describe('1812 relay activation mode.'),
        note: z
          .string()
          .max(500)
          .optional()
          .describe('Local management note (saved separately via /note; never sent to gate).'),
      }),
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: false,
      },
    },
    ({ phone, mode, directoryCode, phoneNumber, type, note, ...fields }) =>
      runTool(async () => {
        const p = await client.resolveGate(phone);
        const gate = await client.getGate(p);
        const code = directoryCode;
        const payload: Record<string, unknown> = { ...fields };
        if (phoneNumber !== undefined) payload.phone = phoneNumber;
        let res: Record<string, unknown>;
        if (mode === 'create') {
          payload.directoryCode = code;
          if (type === 'Vendor') payload.vendor = true;
          if (type === 'Device') payload.deviceOnly = true;
          res = await client.request<Record<string, unknown>>(
            'POST',
            client.gatePath(p, '/residents'),
            payload,
          );
        } else {
          res = await client.request<Record<string, unknown>>(
            'PUT',
            client.gatePath(p, `/residents/${encodeURIComponent(code)}`),
            payload,
          );
        }
        if (note !== undefined) {
          await client.request<Record<string, unknown>>(
            'PUT',
            client.gatePath(p, `/residents/${encodeURIComponent(code)}/note`),
            { note },
          );
        }
        const updated = await client
          .request<{ row?: ResidentRow } & ResidentRow>(
            'GET',
            client.gatePath(p, `/residents/${encodeURIComponent(code)}`),
          )
          .catch(() => null);
        const writesEnabled = gate.capabilities.writesEnabled;
        return {
          phone: p,
          staged: true,
          action: mode === 'create' ? 'created' : 'updated',
          directoryCode: code,
          writesEnabled,
          ...(!writesEnabled ? { writesDisabledNote: WRITES_1812_DISABLED } : {}),
          ...(updated ? { entry: maskResident(updated.row || updated) } : {}),
          changed: res.changed ?? null,
        };
      }),
  );

  server.registerTool(
    'delete_directory_entry',
    {
      title: 'Delete directory entry from working copy',
      description:
        'Clears a resident/vendor from the LOCAL WORKING COPY only (reversible until Send).',
      inputSchema: z.object({
        phone: phoneField,
        directoryCode: directoryCodeField.describe('Directory code to clear in the working copy.'),
      }),
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    ({ phone, directoryCode }) =>
      runTool(async () => {
        const p = await client.resolveGate(phone);
        const res = await client.request<Record<string, unknown>>(
          'DELETE',
          client.gatePath(p, `/residents/${encodeURIComponent(directoryCode)}`),
        );
        return { phone: p, staged: true, action: 'deleted', directoryCode, response: res };
      }),
  );

  server.registerTool(
    'update_board_setting_draft',
    {
      title: 'Stage board setting changes in working copy',
      description:
        'Stages one or more DoorKing board setting key/value pairs in the LOCAL WORKING COPY only. Does NOT send to the gate. Supports relay0EntryCodeRangeFrom/To, relay1EntryCodeRangeFrom/To, and relay2EntryCodeRangeFrom/To (cross-field validation requires both From and To or neither, From <= To, and no inclusive overlap across relays, ignoring untouched invalid peers). Requires `expectedRevision` from `get_board_settings` or the `gate-settings` resource to avoid overwriting another admin’s newer changes. If the server did not return a revision, update the DoorKing API server first. Returns 409 on board-profile refusals (clearing is allowed) or stale revisions. Enforces a strict 27-char cap on systemMessage.',
      inputSchema: z.object({
        phone: phoneField,
        changes: z
          .record(z.string(), z.string())
          .describe('Map of setting keys to new string values (e.g. { "talkTime": "1:30" }).'),
        expectedRevision: z
          .string()
          .trim()
          .min(
            1,
            'expectedRevision is required. Read get_board_settings or gate-settings first; if no revision is returned, update the DoorKing API server.',
          )
          .describe(
            'Required opaque revision returned by get_board_settings or the gate-settings resource; pass the one you read so stale saves are refused.',
          ),
      }),
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    ({ phone, changes, expectedRevision }) =>
      runTool(async () => {
        const p = await client.resolveGate(phone);
        const gate = await client.getGate(p);
        const payload = { ...changes, expectedRevision };
        const res = await client
          .request<Record<string, unknown>>('PUT', client.gatePath(p, '/settings'), payload)
          .catch((err: unknown) => {
            if (
              err instanceof DoorkingApiError &&
              err.status === 409 &&
              err.code === 'SETTINGS_CHANGED'
            ) {
              throw new Error(
                'Board settings changed since you read them. Read the settings again with get_board_settings, then repeat your change.',
              );
            }
            throw err;
          });
        const writesEnabled = gate.capabilities.writesEnabled;
        return {
          phone: p,
          staged: true,
          updatedKeys: Object.keys(changes),
          writesEnabled,
          ...(typeof res.revision === 'string' ? { revision: res.revision } : {}),
          ...(!writesEnabled ? { writesDisabledNote: WRITES_1812_DISABLED } : {}),
          response: res,
        };
      }),
  );

  const nonEmptyGroup = (obj: Record<string, unknown>): boolean => Object.keys(obj).length > 0;
  const nonEmptyGroupMsg = 'Provide at least one field inside this preference group.';

  server.registerTool(
    'update_gate_preferences',
    {
      title: 'Update gate preferences',
      description:
        'Saves gate-scoped preferences immediately on the server via PUT /api/gates/{phone}/prefs using the delegated 4-field allowlist (`tracker`, `features`, `gateConfig`, `relayLabels`). Never contacts physical gate hardware, and saved preferences are NOT undone by `discard_working_copy_changes`. Non-delegated fields (`adminPhone`, `alerts`, `residentPortal`, `requireStrongAdmin`, `deviceAssociation`) are rejected. Requires `expectedRevision` from `get_gate_preferences` or the `gate-prefs` resource (stale saves fail with 409 SETTINGS_CHANGED). Changing `tracker` immediately changes which relays can be opened and sends the active command relay (relay 1 or 2) with strike time `0` on the next send. Changing `gateConfig.areaCodes` ("10 Area Codes" <-> "255 Area Codes") saves the preference and converts the local working copy. On Series 1812 gates, `relayLabels` lives on the board image and sending `relayLabels` returns 409 Conflict (update `relay0Name`–`relay7Name` via `get_board_settings` and `update_board_setting_draft` instead).',
      inputSchema: z.strictObject({
        phone: phoneField,
        expectedRevision: z
          .string()
          .trim()
          .regex(
            /^[0-9a-f]{64}$/,
            'expectedRevision must be the 64-character hex revision from get_gate_preferences or the gate-prefs resource.',
          )
          .describe(
            'Required 64-character hex revision returned by get_gate_preferences or the gate-prefs resource; pass the one you read so stale saves are refused with 409 SETTINGS_CHANGED.',
          ),
        tracker: z
          .strictObject({
            enabled: z.boolean().optional(),
            tracker1: z.boolean().optional(),
            tracker2: z.boolean().optional(),
          })
          .refine(nonEmptyGroup, nonEmptyGroupMsg)
          .optional()
          .describe(
            'Tracker expansion switches (`enabled`, `tracker1` for relays 11–18, `tracker2` for relays 3–10). Partial updates merge onto saved switches, immediately change which relays can be opened, and send the active command relay (1 or 2) with strike time `0` on the next send.',
          ),
        features: z
          .strictObject({
            floors: z.boolean().optional(),
            elevators: z.boolean().optional(),
          })
          .refine(nonEmptyGroup, nonEmptyGroupMsg)
          .optional()
          .describe('Gate UI feature flags (`floors`, `elevators`).'),
        gateConfig: z
          .strictObject({
            siteName: z.string().trim().max(40).optional(),
            memorySize: z.enum(['1000', '2000', '3000']).optional(),
            areaCodes: z.enum(['10 Area Codes', '255 Area Codes']).optional(),
            antiPassBack: z.enum(['Y', 'N']).optional(),
            interface1816: z.enum(['Y', 'N']).optional(),
          })
          .refine(nonEmptyGroup, nonEmptyGroupMsg)
          .optional()
          .describe(
            'Gate configuration (`siteName` max 40 chars, `memorySize`, `areaCodes`, `antiPassBack`, `interface1816`). Changing `areaCodes` saves the preference and converts the local working copy.',
          ),
        relayLabels: z
          .record(
            z.string().regex(/^(?:[0-9]|1[0-8])$/, 'Relay number must be an integer 0–18.'),
            z.string().max(24),
          )
          .refine(nonEmptyGroup, nonEmptyGroupMsg)
          .optional()
          .describe(
            'Relay number ("0"–"18") to label (max 24 chars, "" clears). Rejected with 409 Conflict on Series 1812 gates (use `get_board_settings` / `update_board_setting_draft` for 1812 relay names).',
          ),
      }),
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    ({ phone, expectedRevision, tracker, features, gateConfig, relayLabels }) =>
      runTool(async () => {
        const patch: GatePrefsPatch = {
          expectedRevision,
          ...(tracker !== undefined ? { tracker } : {}),
          ...(features !== undefined ? { features } : {}),
          ...(gateConfig !== undefined ? { gateConfig } : {}),
          ...(relayLabels !== undefined ? { relayLabels } : {}),
        };
        const updatedFields = (
          ['tracker', 'features', 'gateConfig', 'relayLabels'] as const
        ).filter((key) => patch[key] !== undefined);
        if (updatedFields.length === 0) {
          throw new Error(
            'Provide at least one preference field to update (tracker, features, gateConfig, or relayLabels).',
          );
        }
        const p = await client.resolveGate(phone);
        const res = await client.updatePrefs(p, patch).catch((err: unknown) => {
          if (
            err instanceof DoorkingApiError &&
            err.status === 409 &&
            err.code === 'SETTINGS_CHANGED'
          ) {
            throw new Error(
              'Gate preferences changed since you read them. Read the preferences again with get_gate_preferences, then repeat your change.',
            );
          }
          throw err;
        });
        return {
          updatedFields,
          ...formatGatePrefs(p, res),
        };
      }),
  );

  server.registerTool(
    'discard_working_copy_changes',
    {
      title: 'Discard all unsent working-copy changes',
      description:
        'Resets the local working copy back to the last pulled gate state, discarding all unsent edits.',
      inputSchema: z.object({ phone: phoneField }),
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    ({ phone }) =>
      runTool(async () => {
        const p = await client.resolveGate(phone);
        const res = await client.request<Record<string, unknown>>(
          'DELETE',
          client.gatePath(p, '/working-copy'),
        );
        return { phone: p, discarded: true, response: res };
      }),
  );

  server.registerTool(
    'start_gate_pull',
    {
      title: 'Start async pull from the gate',
      description:
        'Starts a read-only pull of residents or transactions from the physical gate via its configured server connection (DKS Cloud, IM Server Modem, or a direct Network (TCP) / RS-232 link); edits may still send through DK Cloud Web when enabled. Not available for Local RS-232 (Web Serial) gates (capabilities.serverInitiated=false). Returns immediately; poll `get_job_status` for completion.',
      inputSchema: z.object({
        phone: phoneField,
        what: z
          .enum(['residents', 'transactions'])
          .describe('What to pull from the gate: "residents" or "transactions".'),
      }),
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    ({ phone, what }) =>
      runTool(async () => {
        const p = await client.resolveGate(phone);
        assertServerInitiated(await client.getGate(p));
        const res = await client.request<Record<string, unknown>>(
          'POST',
          client.gatePath(p, '/pull'),
          { what },
        );
        return { phone: p, started: true, what, response: res };
      }),
  );

  if (!client.isGateApiKey) {
    server.registerTool(
      'review_portal_request',
      {
        title: 'Approve or reject a resident portal request',
        description:
          'Approves (into working copy) or rejects a resident self-service request (available on user OAuth/bearer tokens).',
        inputSchema: z.object({
          phone: phoneField,
          requestId: z.number().int().positive().describe('Resident request ID.'),
          decision: z
            .enum(['approve', 'reject'])
            .describe('Whether to approve into the working copy or reject.'),
          note: z
            .string()
            .max(300)
            .optional()
            .describe('Optional reviewer note sent to the resident.'),
          apply: z
            .boolean()
            .optional()
            .describe(
              'When approving a structured phone request, apply directly to working copy (default: true).',
            ),
        }),
        annotations: {
          readOnlyHint: false,
          destructiveHint: false,
          idempotentHint: false,
          openWorldHint: false,
        },
      },
      ({ phone, requestId, decision, note, apply }) =>
        runTool(async () => {
          const p = await client.resolveGate(phone);
          const res = await client.request<Record<string, unknown>>(
            'POST',
            client.gatePath(p, `/resident-requests/${requestId}/review`),
            {
              decision: decision === 'approve' ? 'approved' : 'rejected',
              reviewNote: note || '',
              apply: apply !== false,
            },
          );
          return { phone: p, requestId, decision, response: res };
        }),
    );
  }
}

function registerPhysicalTools(server: McpServer, client: DoorkingApiClient): void {
  server.registerTool(
    'send_to_gate',
    {
      title: 'Send working copy to physical gate',
      description:
        "PHYSICAL ACTION: Writes staged working-copy changes to the live DoorKing gate over its configured server connection (DKS Cloud, DK Cloud Web when enabled, or a direct Network (TCP) / RS-232 link). Not available for Local RS-232 (Web Serial) gates (capabilities.serverInitiated=false). Requires `expectedDiffHash` from `preview_pending_changes` to prevent stale pushes. Returns 409 while `sendBlockers` is non-empty (including `CLOUD_OPERATION_FENCED` until `accountFenceUntil`). When `checkGateFirst` is true, the gate is read fresh first and changes are sent only if still missing. Poll `get_job_status` for `sendResult`, `accountFenceUntil`, and `recoveryGuidance`. If the job fails with `errorCode: 'BOARD_CHANGED_OUT_OF_BAND'` (the gate was programmed from another PC since the last pull), recover over MCP by calling `start_gate_pull` with `what: 'residents'` (overwrite is not exposed over MCP and must be done in the app).",
      inputSchema: z.object({
        phone: phoneField,
        expectedDiffHash: z
          .string()
          .min(8)
          .describe('Exact `diffHash` returned by `preview_pending_changes`.'),
      }),
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    ({ phone, expectedDiffHash }) =>
      runTool(async () => {
        const p = await client.resolveGate(phone);
        const gate = await client.getGate(p);
        assertServerInitiated(gate);
        if (!gate.capabilities.writesEnabled) {
          throw new Error(WRITES_1812_DISABLED);
        }
        const preview = await client.request<SendPreview>('GET', client.gatePath(p, '/send'));
        if (!hasPendingPreview(preview)) {
          throw new Error('No pending changes to send.');
        }
        const actualHash =
          typeof preview.diffHash === 'string' && preview.diffHash ? preview.diffHash : null;
        if (!actualHash) {
          throw new Error('Server did not return a diffHash for pending changes.');
        }
        if (actualHash !== expectedDiffHash.trim()) {
          throw new Error(
            `Pending diff changed (expected ${expectedDiffHash}, actual ${actualHash}). Re-run preview_pending_changes and confirm before sending.`,
          );
        }
        const res = await client.request<Record<string, unknown>>(
          'POST',
          client.gatePath(p, '/send'),
          { confirm: true, expectedDiffHash: actualHash },
        );
        return { phone: p, sent: true, diffHash: actualHash, response: res };
      }),
  );

  server.registerTool(
    'pulse_gate_relay',
    {
      title: 'Timed open or release of a gate relay',
      description:
        'PHYSICAL ACTION: Opens a gate relay with a mandatory short auto-release timer (1-15 min; indefinite hold is disallowed over MCP) or releases it immediately. Requires an audit reason. Not available when `capabilities.liveRelays` is false (except `state="release"` when `liveRelaysReason` is `"boardRevision"`, which is forwarded to the server). Relay index is bounded by the gate capabilities.maxRelays (0-18 on Series-30, 0-7 on DoorKing 1812).',
      inputSchema: z.object({
        phone: phoneField,
        relay: z
          .number()
          .int()
          .min(0)
          .describe(
            'Relay index (0 = main entry gate; bounded by gate capabilities.maxRelays - 1).',
          ),
        state: z
          .enum(['open', 'release'])
          .optional()
          .describe(
            '"open" holds open with auto-release timer; "release" closes immediately (default: "open").',
          ),
        holdMinutes: z
          .number()
          .int()
          .min(1)
          .max(15)
          .optional()
          .describe('Auto-release timer in minutes when state="open" (1-15, default 1).'),
        reason: z.string().min(3).max(200).describe('Human-readable reason for the relay action.'),
      }),
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    ({ phone, relay, state, holdMinutes, reason }) =>
      runTool(async () => {
        const p = await client.resolveGate(phone);
        const gate = await client.getGate(p);
        const isRelease = state === 'release';
        if (!(isRelease && gate.capabilities.liveRelaysReason === 'boardRevision')) {
          assertLiveRelays(gate);
        }
        if (relay >= gate.capabilities.maxRelays) {
          throw new Error(
            `Relay index ${relay} is out of range for this gate (allowed: 0-${gate.capabilities.maxRelays - 1}).`,
          );
        }
        if (!isRelease && !gate.openableRelays.includes(relay)) {
          const allowed = gate.openableRelays.length ? gate.openableRelays.join(', ') : 'none';
          throw new Error(
            `Relay index ${relay} is not openable for this gate (allowed: ${allowed}).`,
          );
        }
        const trimmedReason = reason.trim();
        const payload: Record<string, unknown> = {
          [String(relay)]: !isRelease,
          reason: trimmedReason,
        };
        if (!isRelease) payload.holdMinutes = holdMinutes ?? 1;
        const res = await client
          .request<Record<string, unknown>>('PUT', client.gatePath(p, '/relays'), payload)
          .catch(rethrowLiveRelayError);
        return {
          phone: p,
          relay,
          state: isRelease ? 'release' : 'open',
          ...(isRelease ? {} : { holdMinutes: holdMinutes ?? 1 }),
          reason: trimmedReason,
          response: res,
        };
      }),
  );
}

export function registerStaffTools(
  server: McpServer,
  client: DoorkingApiClient,
  policy: McpPolicy,
): void {
  if (policy.allowRead) registerReadOnlyStaffTools(server, client, policy);
  if (policy.allowWorkingCopyWrites) registerStagingTools(server, client);
  if (policy.allowPhysical) registerPhysicalTools(server, client);
}
