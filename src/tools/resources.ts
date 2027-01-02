/**
 * @module tools/resources
 *
 * Read-only MCP resources and guided prompts for DoorKing staff workflows.
 */
import { ResourceTemplate, type McpServer } from '@modelcontextprotocol/server';
import * as z from 'zod';
import type {
  DataReply,
  DoorkingApiClient,
  Job,
  ResidentsReply,
  SettingsReply,
} from '../client.ts';
import { maskEntryCode } from '../masking.ts';
import {
  fetchPendingDiff,
  formatErrorMessage,
  formatGatePrefs,
  formatSettingRow,
} from './common.ts';

async function runResource<T>(uri: URL, fn: () => Promise<T>) {
  try {
    const data = await fn();
    return {
      contents: [
        { uri: uri.href, mimeType: 'application/json', text: JSON.stringify(data, null, 2) },
      ],
    };
  } catch (err) {
    throw new Error(formatErrorMessage(err), { cause: err });
  }
}

export function registerResourcesAndPrompts(server: McpServer, client: DoorkingApiClient): void {
  server.registerResource(
    'gates-list',
    'doorking://gates',
    {
      title: 'DoorKing Gates',
      description: 'Accessible DoorKing gates and roles.',
      mimeType: 'application/json',
    },
    (uri) => runResource(uri, () => client.listGates()),
  );

  server.registerResource(
    'gate-summary',
    new ResourceTemplate('doorking://gates/{phone}/summary', { list: undefined }),
    {
      title: 'Gate Summary',
      description:
        'High-level status: resident/vendor counts, unsent edits, conflicts, and job state.',
      mimeType: 'application/json',
    },
    (uri, vars) =>
      runResource(uri, async () => {
        const p = await client.resolveGate(String(vars.phone || ''));
        const [gate, residents, job] = await Promise.all([
          client.getGate(p),
          client.request<ResidentsReply>('GET', client.gatePath(p, '/residents')),
          client.request<Job>('GET', client.gatePath(p, '/job')),
        ]);
        const rows = residents.rows || [];
        return {
          gate,
          residentsCount: rows.filter((r) => r.type === 'Resident').length,
          vendorsCount: rows.filter((r) => r.type === 'Vendor').length,
          edited: Boolean(residents.cache?.edited),
          portalReconcilePending: Boolean(residents.cache?.portalReconcilePending),
          nonBinaryPending: Boolean(residents.cache?.nonBinaryPending),
          conflictCount: residents.cache?.conflicts?.length || 0,
          duplicateCount: residents.duplicates?.length || 0,
          pulledAt: residents.pulled,
          jobState: job.state,
        };
      }),
  );

  server.registerResource(
    'gate-pending-diff',
    new ResourceTemplate('doorking://gates/{phone}/pending-diff', { list: undefined }),
    {
      title: 'Pending Gate Diff',
      description: 'Unsent working-copy changes and diffHash for the gate.',
      mimeType: 'application/json',
    },
    (uri, vars) =>
      runResource(uri, async () => {
        const p = await client.resolveGate(String(vars.phone || ''));
        return fetchPendingDiff(client, p);
      }),
  );

  server.registerResource(
    'gate-recent-transactions',
    new ResourceTemplate('doorking://gates/{phone}/transactions/recent', { list: undefined }),
    {
      title: 'Recent Gate Transactions',
      description: 'Latest 50 gate access transactions (entry codes masked).',
      mimeType: 'application/json',
    },
    (uri, vars) =>
      runResource(uri, async () => {
        const p = await client.resolveGate(String(vars.phone || ''));
        const data = await client.request<DataReply>('GET', client.gatePath(p, '/data?limit=50'));
        const rows = (data.transactions?.rows || []).slice(0, 50).map((r) => {
          const { raw: _raw, ...safeRow } = r;
          return {
            ...safeRow,
            number:
              safeRow.lookup === 'entryCode'
                ? maskEntryCode(String(safeRow.number ?? ''))
                : safeRow.number,
          };
        });
        return { updated: data.transactions?.updated || null, rows };
      }),
  );

  server.registerResource(
    'gate-settings',
    new ResourceTemplate('doorking://gates/{phone}/settings', { list: undefined }),
    {
      title: 'Gate Board Settings',
      description: 'DoorKing board settings (secret values masked).',
      mimeType: 'application/json',
    },
    (uri, vars) =>
      runResource(uri, async () => {
        const p = await client.resolveGate(String(vars.phone || ''));
        const data = await client.request<SettingsReply>('GET', client.gatePath(p, '/settings'));
        const fields = (data.fields || []).map(formatSettingRow);
        const revision =
          typeof data.revision === 'string' && data.revision.trim() ? data.revision : null;
        return {
          pulled: data.pulled,
          ...(revision
            ? { revision }
            : {
                revisionNote:
                  'Server did not return a settings revision. Update the DoorKing API server before staging board setting changes.',
              }),
          ...(Array.isArray(data.notes) ? { notes: data.notes } : {}),
          fields,
        };
      }),
  );

  server.registerResource(
    'gate-prefs',
    new ResourceTemplate('doorking://gates/{phone}/prefs', { list: undefined }),
    {
      title: 'Gate Preferences',
      description:
        'Gate-scoped preferences (Tracker, features, gateConfig, relayLabels, deviceAssociation, residentPortal, redacted alerts, and dormancy notes). Omits adminPhone and extra alert email addresses.',
      mimeType: 'application/json',
    },
    (uri, vars) =>
      runResource(uri, async () => {
        const p = await client.resolveGate(String(vars.phone || ''));
        return formatGatePrefs(p, await client.getPrefs(p));
      }),
  );

  server.registerPrompt(
    'onboard-resident',
    {
      title: 'Onboard a new resident',
      description:
        'Guides collecting resident info, generating a safe entry code, staging in the working copy, and preparing a diff for human Send.',
      argsSchema: z.object({
        phone: z.string().optional().describe('Gate phone number.'),
        residentName: z.string().describe('Resident display name (max 15 ASCII chars).'),
        unitOrCode: z.string().describe('Target directory code / unit number.'),
      }),
    },
    ({ phone, residentName, unitOrCode }) => ({
      messages: [
        {
          role: 'user' as const,
          content: {
            type: 'text' as const,
            text: [
              `Onboard resident "${residentName}" into directory code "${unitOrCode}"${phone ? ` on gate ${phone}` : ''}.`,
              '1. Call search_directory to confirm the directory code is free and check existing residents.',
              '2. Call generate_safe_entry_code to obtain a conflict-free keypad entry code (4 digits on Series-30, 5 digits on DoorKing 1812).',
              '3. If working-copy writes are enabled, stage the entry via upsert_directory_entry (NEVER call send_to_gate without explicit human confirmation).',
              '4. Call preview_pending_changes and present the exact diff checklist to the operator.',
            ].join('\n'),
          },
        },
      ],
    }),
  );

  server.registerPrompt(
    'audit-dormant-access',
    {
      title: 'Audit dormant credentials & unknown cards',
      description:
        'Reviews dormant residents/vendors, unknown cards, and flagged entry codes without making destructive changes.',
      argsSchema: z.object({
        phone: z.string().optional().describe('Gate phone number.'),
        days: z.string().optional().describe('Lookback window in days (default 60).'),
      }),
    },
    ({ phone, days }) => ({
      messages: [
        {
          role: 'user' as const,
          content: {
            type: 'text' as const,
            text: [
              `Run a read-only access audit${phone ? ` for gate ${phone}` : ''} over the last ${days || '60'} days.`,
              '1. Call get_access_insights with the requested day window.',
              '2. Summarize traffic volume, dormant credentials, unknown card numbers, and flagged/off-hours entry codes.',
              '3. Propose a prioritized cleanup checklist for management review — do NOT delete any entries automatically.',
            ].join('\n'),
          },
        },
      ],
    }),
  );

  server.registerPrompt(
    'investigate-event',
    {
      title: 'Investigate a gate access event',
      description:
        'Correlates transactions around a date/person/unit with directory details and camera snapshot availability.',
      argsSchema: z.object({
        phone: z.string().optional().describe('Gate phone number.'),
        clue: z
          .string()
          .describe('Name, directory code, card number, or date/time clue to investigate.'),
      }),
    },
    ({ phone, clue }) => ({
      messages: [
        {
          role: 'user' as const,
          content: {
            type: 'text' as const,
            text: [
              `Investigate gate activity matching "${clue}"${phone ? ` on gate ${phone}` : ''}.`,
              '1. Call query_transactions with the clue and search_directory to match the resident/vendor.',
              '2. For relevant transaction minutes where hasCameraEligibility is true, call get_transaction_media_info to check if snapshots/clips exist.',
              '3. Produce a concise timeline of events and any anomalies.',
            ].join('\n'),
          },
        },
      ],
    }),
  );

  server.registerPrompt(
    'review-before-send',
    {
      title: 'Review pending changes before Send',
      description:
        'Inspects unsent working-copy changes, flags high-impact edits, and builds a pre-send safety checklist.',
      argsSchema: z.object({
        phone: z.string().optional().describe('Gate phone number.'),
      }),
    },
    ({ phone }) => ({
      messages: [
        {
          role: 'user' as const,
          content: {
            type: 'text' as const,
            text: [
              `Review all pending working-copy changes${phone ? ` for gate ${phone}` : ''} before sending to hardware.`,
              '1. Call preview_pending_changes and get_job_status.',
              '2. Highlight any deletions, security-level changes, hold-open changes, conflicts, or duplicate codes/cards.',
              '3. Output the diffHash and a clear Go/No-Go checklist for human confirmation.',
            ].join('\n'),
          },
        },
      ],
    }),
  );
}
