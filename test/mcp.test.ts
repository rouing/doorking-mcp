import test from 'node:test';
import assert from 'node:assert';
import fs from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import path from 'node:path';
import ts from 'typescript';
import { normalizeGateCapabilities as protocolNormalizeGateCapabilities } from '@rouing/doorking-protocol';
import {
  BOARD_REVISION_LIVE_RELAYS_UNAVAILABLE_RESIDENT,
  DoorkingApiClient,
  DoorkingApiError,
  LIVE_RELAYS_UNSUPPORTED,
  LOCAL_SERIAL_1812_LIVE_RELAYS_UNSUPPORTED,
  LOCAL_SERIAL_LIVE_RELAYS_UNSUPPORTED,
  LOCAL_SERIAL_SYNC_UNSUPPORTED,
  RS232_1812_LIVE_RELAYS_UNSUPPORTED,
  WRITES_1812_DISABLED,
  cleanPhone,
  liveRelaysUnavailableLabel,
  liveRelaysUnsupportedMessage,
  normalizeGateCapabilities,
  normalizeGateInfo,
  systemFamilyLabel,
  type ConnType,
  type GateCapabilities,
  type GateInfo,
  type ResidentRow,
  type SendPreview,
  type SystemFamily,
} from '../src/client.ts';
import { createMcpTestClient, type McpTestClient } from './helpers/harness.ts';

function syntheticCapabilities(
  connType: ConnType = 'dks_cellular',
  systemFamily: SystemFamily = 'series30',
  overrides: Partial<GateCapabilities> = {},
): GateCapabilities {
  const is1812 = systemFamily === 'series1812';
  const is4e = systemFamily === 'series4e';
  return {
    systemFamily,
    liveRelays:
      !is4e &&
      connType !== 'im_server_modem' &&
      connType !== 'local_serial' &&
      !(is1812 && connType === 'rs232'),
    fullImageSync: connType !== 'dks_cellular' && connType !== 'im_server_modem',
    incrementalTransactions: connType === 'im_server_modem',
    serverInitiated: connType !== 'local_serial',
    maxRelays: is1812 ? 8 : 19,
    builtInRelays: is1812 ? 2 : 3,
    maxDirectorySlots: is1812 ? 100 : 3000,
    imageSizeBytes: is1812 ? 6144 : 131072,
    writesEnabled: !is1812,
    supportsTracker: !is1812,
    supportsElevators: !is1812,
    supportsApb: systemFamily === 'series30',
    supportsAreaCodes: !is1812,
    supportsDirDigits: !is1812,
    supportsHiddenDirectory: !is1812,
    supportsFlashCodes: is1812,
    supportsCallForward: is1812,
    supportsDnd: is1812,
    supportsBoardEmail: is1812,
    supportsDeviceTypes: is1812,
    supportsResidentTimeZones: is1812,
    entryCodeDigits: is1812 ? 5 : 4,
    allowedConnTypes: [connType],
    areaCodeModes: is1812 ? [] : is4e ? [10] : [10, 255],
    supportsOutsideLineDigit: systemFamily === 'series30',
    supportsDownloadStamps: !is1812,
    supportsMemPlus: is4e,
    supportsRelay0: true,
    supportsCards: !is1812,
    supportsSecurityLevels: !is1812,
    serialBauds: [9600, 19200],
    localRelays: systemFamily === 'series30',
    manualRelayRefreshOnly: false,
    liveRelaysMessage: null,
    supportsDkCloud: false,
    supportsLocalSerialSend: true,
    ...overrides,
  };
}

function syntheticGate(
  overrides: Omit<Partial<GateInfo>, 'capabilities'> & {
    capabilities?: Partial<GateCapabilities>;
  } = {},
): GateInfo {
  const connType = overrides.connType ?? 'dks_cellular';
  const systemFamily = overrides.systemFamily ?? overrides.capabilities?.systemFamily ?? 'series30';
  const capabilities = syntheticCapabilities(connType, systemFamily, overrides.capabilities);
  return {
    phoneNumber: '5550100',
    siteName: 'Main Gate',
    addedAt: '2026-11-01T00:00:00Z',
    role: 'admin',
    logoUrl: null,
    logoDarkUrl: null,
    bannerUrl: null,
    bannerDarkUrl: null,
    logoMode: 'with_name',
    logoSlug: null,
    customDomain: null,
    systemFamily,
    connType,
    openableRelays: Array.from({ length: capabilities.maxRelays }, (_, i) => i),
    boardModel: null,
    boardRevision: null,
    memPlus: null,
    ...overrides,
    capabilities,
  };
}
import { PACKAGE_VERSION, loadStdioConfig, parsePort } from '../src/config.ts';
import {
  formatSensitiveResident,
  maskEntryCode,
  maskHistoryEvent,
  maskPhone,
  maskResident,
} from '../src/masking.ts';
import { createDoorkingMcpServer, type McpPolicy } from '../src/server.ts';
import {
  assertServerInitiated,
  boardFirmwareHints,
  directoryCodeField,
  fetchPendingDiff,
  rethrowLiveRelayError,
} from '../src/tools/common.ts';

interface MockApiState {
  lastAuth: string;
  calls: Array<{ method: string; url: string; body: unknown; contentType?: string }>;
  preview: SendPreview;
  portalBuzzEnabled: boolean;
  txRows: Array<Record<string, unknown>>;
  txNext: number | null;
}

function getToolText(res: unknown): string {
  const first = (res as { content?: Array<{ text?: string }> }).content?.[0];
  assert.ok(first && typeof first.text === 'string', 'expected text content block');
  return first.text;
}

async function withMockApi(
  policy: Omit<McpPolicy, 'allowRead'> & { allowRead?: boolean },
  fn: (ctx: { mcp: McpTestClient; state: MockApiState }) => Promise<void>,
  opts: {
    token?: string;
    portalBuzzEnabled?: boolean;
    modemGate?: boolean;
    localSerialGate?: boolean;
    directGate?: 'network_tcp' | 'rs232' | 'serial_bridge';
    portalStatus?: {
      available: boolean;
      busyReason?: string;
      percent?: number | null;
      cooldownSeconds: number;
    };
    portalStatusReply?: { status: number; body: unknown };
    portalStatusHang?: boolean;
    portalStatusBodyHang?: boolean;
    timeoutMs?: number;
    bridgeReply?: { status: number; body: unknown };
    jobReply?: Record<string, unknown>;
  } = {},
) {
  const modemGate = opts.modemGate ?? false;
  const localSerialGate = opts.localSerialGate ?? false;
  const noLiveRelays = modemGate || localSerialGate;
  const directLinkTarget =
    opts.directGate === 'network_tcp'
      ? { netHost: '10.0.0.9', netPort: 1040, dksPhone: '5559999' }
      : opts.directGate === 'serial_bridge'
        ? { bridgeDevice: '0123456789abcdef', dksPhone: '5559999' }
        : { serialDevice: '/dev/ttyUSB0', serialBaud: 19200, dksPhone: '5559999' };
  const connType: ConnType = localSerialGate
    ? 'local_serial'
    : modemGate
      ? 'im_server_modem'
      : (opts.directGate ?? 'dks_cellular');
  const gateConn = {
    ...syntheticGate({
      connType,
      capabilities: syntheticCapabilities(connType, 'series30'),
    }),
    ...(localSerialGate ? { serialBaud: 19200 } : {}),
    ...(opts.directGate ? directLinkTarget : {}),
  };
  const state: MockApiState = {
    lastAuth: '',
    calls: [],
    preview: {
      changedBlocks: { 'names.bin': [1] },
      residentCounts: [1, 0],
      diffHash: 'a'.repeat(64),
      sendBlockers: [],
      changes: [
        {
          key: '101',
          label: '101 Smith, J',
          change: 'changed',
          fields: [{ field: 'Name', from: 'Smith, J', to: 'Smith, Jane' }],
        },
      ],
    },
    portalBuzzEnabled: opts.portalBuzzEnabled ?? true,
    txRows: Array.from({ length: 60 }, (_, i) => ({
      ts: 1700000000 - i * 60,
      date: '2026-11-22',
      time: `10:${String(i % 60).padStart(2, '0')}:00`,
      minute: `20261122-10${String(i % 60).padStart(2, '0')}`,
      eventType: 'Entry Code',
      access: 'Admit',
      name: `Resident ${i}`,
      directoryCode: '101',
      relay: '0',
      number: '4829',
      lookup: 'entryCode',
      camera: false,
    })),
    txNext: null,
  };

  const server = http.createServer((req, res) => {
    state.lastAuth = String(req.headers.authorization || '');
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      const body = raw ? (JSON.parse(raw) as Record<string, unknown>) : undefined;
      state.calls.push({
        method: req.method || 'GET',
        url: req.url || '/',
        body,
        contentType: req.headers['content-type'],
      });

      const send = (status: number, payload: unknown) => {
        res.writeHead(status, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(payload));
      };

      if (req.method === 'GET' && req.url === '/api/gates') {
        return send(200, {
          gates: [{ ...gateConn, role: 'resident' }],
        });
      }
      if (req.method === 'GET' && req.url === '/api/gates/5550100') {
        return send(200, { ...gateConn, role: 'admin' });
      }
      if (req.method === 'GET' && req.url === '/api/portal/gates/5550100/me') {
        return send(200, {
          gate: { ...gateConn },
          unit: { directoryCode: '101', name: 'Smith, J' },
          portal: {
            buzzEnabled: state.portalBuzzEnabled && !noLiveRelays,
            requirePasskeyForBuzz: false,
            buzzRelayLabels: [{ relay: 0, name: 'Main Entry' }],
            allBuzzRelayLabels: [
              { relay: 0, name: 'Main Entry' },
              { relay: 2, name: 'Service Gate' },
            ],
          },
        });
      }
      if (req.method === 'GET' && req.url === '/api/portal/gates/5550100/status') {
        if (opts.portalStatusHang) {
          return;
        }
        if (opts.portalStatusBodyHang) {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.flushHeaders();
          return;
        }
        if (opts.portalStatusReply) {
          return send(opts.portalStatusReply.status, opts.portalStatusReply.body);
        }
        const st = opts.portalStatus ?? { available: true, percent: null, cooldownSeconds: 0 };
        return send(200, { ...st, liveRelaysSupported: !noLiveRelays });
      }
      if (req.method === 'POST' && req.url === '/api/portal/gates/5550100/buzz') {
        if (localSerialGate) return send(409, { error: LOCAL_SERIAL_LIVE_RELAYS_UNSUPPORTED });
        if (modemGate)
          return send(409, {
            error: 'Live relay control is not supported for IM Server Modem connections.',
          });
        return send(200, { ok: true, alreadyOpen: false });
      }
      if (req.method === 'GET' && req.url?.startsWith('/api/portal/gates/5550100/activity')) {
        return send(200, {
          rows: [
            {
              date: '2026-11-22',
              time: '09:15:00',
              source: 'portal',
              eventType: 'Alexa Open',
              access: 'Admit',
              relay: '0',
            },
            {
              date: '2026-11-22',
              time: '09:16:00',
              source: 'portal',
              eventType: 'Portal Open',
              access: 'Admit',
              relay: '0',
            },
            {
              date: '2026-11-22',
              time: '09:17:00',
              source: 'portal',
              eventType: '',
              access: 'Admit',
              relay: '0',
            },
          ],
        });
      }
      if (req.method === 'GET' && req.url === '/api/gates/5550100/residents') {
        return send(200, {
          rows: [
            {
              directoryCode: '101',
              name: 'Smith, J',
              type: 'Resident',
              hidden: false,
              areaCode: '214',
              areaCodeIndex: 0,
              phone: '5550142',
              entryCode: '4829',
              securityLevel: 1,
              elevatorRef: '',
              floor: '',
              cards: ['10234'],
              entryOffset: 0,
              recordOffset: 0,
              note: 'Front',
              email: 'smith@example.com',
            },
          ],
          unassignedCards: [],
          areaCodes: [],
          emptyCodes: ['102'],
          dirDigits: 3,
          cache: { exists: true, edited: true, conflicts: [] },
          pulled: '2026-11-22T00:00:00Z',
          saved: '2026-11-22T00:01:00Z',
          duplicates: [],
        });
      }
      if (req.method === 'GET' && req.url === '/api/gates/5550100/residents/101') {
        return send(200, {
          row: {
            directoryCode: '101',
            name: 'Smith, J',
            type: 'Resident',
            hidden: false,
            areaCode: '214',
            areaCodeIndex: 0,
            phone: '5550142',
            entryCode: '4829',
            securityLevel: 1,
            elevatorRef: '',
            floor: '',
            cards: ['10234'],
            entryOffset: 0,
            recordOffset: 0,
            note: 'Front',
            email: 'smith@example.com',
          },
        });
      }
      if (req.method === 'DELETE' && req.url === '/api/gates/5550100/residents/101') {
        return send(200, { ok: true });
      }
      if (req.method === 'GET' && req.url === '/api/gates/5550100/residents/101/history') {
        return send(200, {
          changes: [
            {
              id: 'ev1',
              summary: 'Edited 101',
              fields: [
                { fieldKey: 'name', field: 'Name', from: 'Smith, J', to: 'Smith, Jane' },
                { fieldKey: 'entryCode', field: 'Entry code', from: '1234', to: '4829' },
                { fieldKey: 'phone', field: 'Phone', from: '214-555-0100', to: '214-555-0142' },
              ],
            },
          ],
        });
      }
      if (req.method === 'GET' && req.url === '/api/gates/5550100/history') {
        return send(200, {
          events: [
            {
              id: 'h1',
              time: '2026-11-22T11:00:00Z',
              user: 'alice',
              action: 'resident-edit',
              summary: 'Updated 101',
              details: [
                {
                  key: '101',
                  label: '101 Smith, J',
                  change: 'changed',
                  fields: [
                    { fieldKey: 'name', field: 'Name', from: 'Smith, J', to: 'Smith, Jane' },
                    { fieldKey: 'entryCode', field: 'Entry code', from: '1234', to: '4829' },
                    { fieldKey: 'phone', field: 'Phone', from: '214-555-0100', to: '214-555-0142' },
                  ],
                },
              ],
            },
          ],
        });
      }
      if (req.method === 'POST' && req.url === '/api/gates/5550100/residents') {
        return send(201, { changed: { 'names.bin': [1] } });
      }
      if (req.method === 'PUT' && req.url === '/api/gates/5550100/residents/999/note') {
        return send(200, { note: body?.note });
      }
      if (req.method === 'GET' && req.url === '/api/gates/5550100/residents/999') {
        return send(200, {
          directoryCode: '999',
          name: 'Test Vendor',
          type: 'Vendor',
          hidden: true,
          areaCode: '',
          areaCodeIndex: null,
          phone: '',
          entryCode: '',
          securityLevel: 1,
          elevatorRef: '',
          floor: '',
          cards: [],
          entryOffset: 0,
          recordOffset: 0,
          note: 'vendor note',
        });
      }
      if (req.method === 'GET' && req.url?.startsWith('/api/gates/5550100/data')) {
        return send(200, {
          transactions: {
            updated: '2026-11-22T12:00:00Z',
            rows: state.txRows,
            next: state.txNext,
          },
        });
      }
      if (req.method === 'GET' && req.url === '/api/gates/5550100/prefs') {
        return send(200, { relayLabels: { '0': 'Main Entry' } });
      }
      if (req.url === '/api/gates/5550100/relays' && localSerialGate) {
        return send(409, { error: LOCAL_SERIAL_LIVE_RELAYS_UNSUPPORTED });
      }
      if (req.url === '/api/gates/5550100/relays' && modemGate) {
        return send(409, {
          error: 'Live relay control is not supported for IM Server Modem connections.',
        });
      }
      if (req.method === 'GET' && req.url === '/api/gates/5550100/relays') {
        return send(200, {
          checkedAt: '2026-11-23T00:00:00Z',
          relays: [{ relay: 0, code: '0', state: 'Off', name: '' }],
          timers: [],
        });
      }
      if (req.method === 'POST' && req.url === '/api/gates/5550100/pull') {
        return send(202, { ok: true, state: 'running' });
      }
      if (req.method === 'GET' && req.url === '/api/gates/5550100/job') {
        return send(200, opts.jobReply ?? { state: 'idle', log: [] });
      }
      if (req.method === 'GET' && req.url === '/api/gates/5550100/bridges') {
        if (opts.bridgeReply) return send(opts.bridgeReply.status, opts.bridgeReply.body);
        return send(200, { bridges: [] });
      }
      if (req.method === 'GET' && req.url === '/api/gates/5550100/send') {
        if (!state.preview.changes?.length)
          return send(409, {
            error: 'The working copy has no changes to send.',
            code: 'NO_PENDING_CHANGES',
          });
        return send(200, state.preview);
      }
      if (req.method === 'GET' && req.url === '/api/gates/5550100/working-copy') {
        return send(200, {
          exists: true,
          edited: Boolean(state.preview.changes?.length),
          conflicts: [],
        });
      }
      if (req.method === 'POST' && req.url === '/api/gates/5550100/send') {
        if (body?.confirm !== true) return send(400, { error: 'Send must be confirmed' });
        return send(202, { ok: true, state: 'running' });
      }
      if (req.method === 'PUT' && req.url === '/api/gates/5550100/relays') {
        if (typeof body?.['0'] !== 'boolean') return send(400, { error: 'No relay states given' });
        return send(200, {
          ok: true,
          relays: [{ relay: 0, code: '0', state: '0', name: 'Entry' }],
        });
      }
      return send(404, { error: 'Not found' });
    });
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;

  const client = new DoorkingApiClient({
    baseUrl: `http://127.0.0.1:${port}`,
    token: opts.token ?? 'dkg_test_token',
    defaultGate: '5550100',
    ...(opts.timeoutMs !== undefined ? { timeoutMs: opts.timeoutMs } : {}),
  });
  const mcpClient = createMcpTestClient(() =>
    createDoorkingMcpServer(client, { allowRead: true, ...policy }),
  );

  try {
    await fn({ mcp: mcpClient, state });
  } finally {
    await mcpClient.close();
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

test('default read-only MCP hides write/physical tools, masks PII in search, and serves resources + prompts', async () => {
  await withMockApi(
    { allowWorkingCopyWrites: false, allowPhysical: false },
    async ({ mcp, state }) => {
      const tools = (await mcp.listTools()).tools.map((t) => t.name);
      assert.ok(tools.includes('search_directory'));
      assert.ok(tools.includes('preview_pending_changes'));
      assert.ok(
        !tools.includes('list_portal_requests'),
        'webOnly portal tool hidden for dkg_ API keys',
      );
      assert.ok(
        !tools.includes('upsert_directory_entry'),
        'Tier 1 write tool hidden in read-only mode',
      );
      assert.ok(!tools.includes('send_to_gate'), 'Tier 2 physical tool hidden in read-only mode');
      assert.ok(!tools.includes('pulse_gate_relay'), 'Tier 2 relay tool hidden in read-only mode');

      // Clean working copy (409 from GET /send) returns hasPendingChanges: false without isError
      state.preview = { changedBlocks: {}, residentCounts: [1, 0], sendBlockers: [], changes: [] };
      const cleanPrev = await mcp.callTool({ name: 'preview_pending_changes', arguments: {} });
      assert.ok(!cleanPrev.isError);
      const cleanJson = JSON.parse(getToolText(cleanPrev)) as {
        hasPendingChanges: boolean;
        diffHash: string | null;
      };
      assert.strictEqual(cleanJson.hasPendingChanges, false);
      assert.strictEqual(cleanJson.diffHash, null);

      // Relay status joins human labels from /prefs
      const relayRes = await mcp.callTool({ name: 'get_relay_status', arguments: {} });
      const relayJson = JSON.parse(getToolText(relayRes)) as { relays: Array<{ name: string }> };
      assert.strictEqual(relayJson.relays[0]?.name, 'Main Entry');

      const searchRes = await mcp.callTool({
        name: 'search_directory',
        arguments: { query: 'smith' },
      });
      const searchJson = JSON.parse(getToolText(searchRes)) as {
        entries: Array<{
          entryCodeMasked?: string;
          entryCode?: string;
          phoneMasked?: string;
          email?: string;
        }>;
      };
      assert.strictEqual(searchJson.entries[0]?.entryCodeMasked, '••••');
      assert.strictEqual(searchJson.entries[0]?.entryCode, undefined);
      assert.strictEqual(searchJson.entries[0]?.email, undefined);
      assert.strictEqual(searchJson.entries[0]?.phoneMasked, '•••-•••-0142');
      assert.strictEqual(state.lastAuth, 'Bearer dkg_test_token');

      // Default get_resident_details masks entry code & phone in both entry and recentChanges
      const maskedDetailRes = await mcp.callTool({
        name: 'get_resident_details',
        arguments: { directoryCode: '101' },
      });
      const maskedDetailJson = JSON.parse(getToolText(maskedDetailRes)) as {
        entry: { entryCodeMasked?: string; entryCode?: string };
        recentChanges: Array<{ fields: Array<{ field: string; from: string; to: string }> }>;
      };
      assert.strictEqual(maskedDetailJson.entry.entryCodeMasked, '••••');
      assert.strictEqual(maskedDetailJson.entry.entryCode, undefined);
      assert.deepStrictEqual(maskedDetailJson.recentChanges[0]?.fields, [
        { fieldKey: 'name', field: 'Name', from: 'Smith, J', to: 'Smith, Jane' },
        { fieldKey: 'entryCode', field: 'Entry code', from: '••••', to: '••••' },
        { fieldKey: 'phone', field: 'Phone', from: '•••-•••-0100', to: '•••-•••-0142' },
      ]);

      const detailRes = await mcp.callTool({
        name: 'get_resident_details',
        arguments: { directoryCode: '101', includeSensitive: true },
      });
      const detailJson = JSON.parse(getToolText(detailRes)) as {
        entry: { entryCode: string; phone: string; email: string };
        recentChanges: Array<{ fields: Array<{ field: string; from: string; to: string }> }>;
      };
      assert.strictEqual(detailJson.entry.entryCode, '4829');
      assert.strictEqual(detailJson.entry.phone, '5550142');
      assert.strictEqual(detailJson.entry.email, 'smith@example.com');
      assert.strictEqual(detailJson.recentChanges.length, 1);
      assert.deepStrictEqual(detailJson.recentChanges[0]?.fields, [
        { fieldKey: 'name', field: 'Name', from: 'Smith, J', to: 'Smith, Jane' },
        { fieldKey: 'entryCode', field: 'Entry code', from: '1234', to: '4829' },
        { fieldKey: 'phone', field: 'Phone', from: '214-555-0100', to: '214-555-0142' },
      ]);

      // get_change_history always masks Entry code and Phone diffs
      const histRes = await mcp.callTool({ name: 'get_change_history', arguments: {} });
      const histJson = JSON.parse(getToolText(histRes)) as {
        events: Array<{
          details: Array<{ fields: Array<{ field: string; from: string; to: string }> }>;
        }>;
      };
      assert.deepStrictEqual(histJson.events[0]?.details[0]?.fields, [
        { fieldKey: 'name', field: 'Name', from: 'Smith, J', to: 'Smith, Jane' },
        { fieldKey: 'entryCode', field: 'Entry code', from: '••••', to: '••••' },
        { fieldKey: 'phone', field: 'Phone', from: '•••-•••-0100', to: '•••-•••-0142' },
      ]);

      // gate-recent-transactions resource passes ?limit=50 to /data
      const recentTx = await mcp.readResource({
        uri: 'doorking://gates/5550100/transactions/recent',
      });
      assert.ok((recentTx.contents[0] as { text?: string })?.text);
      assert.ok(
        state.calls.some((c) => c.method === 'GET' && c.url === '/api/gates/5550100/data?limit=50'),
      );

      const summaryResource = await mcp.readResource({ uri: 'doorking://gates/5550100/summary' });
      const firstContent = summaryResource.contents[0] as { text?: string } | undefined;
      assert.ok(firstContent?.text);
      const summaryJson = JSON.parse(firstContent.text) as { residentsCount: number };
      assert.strictEqual(summaryJson.residentsCount, 1);

      const prompt = await mcp.getPrompt({
        name: 'review-before-send',
        arguments: { phone: '5550100' },
      });
      const firstMsg = prompt.messages[0];
      assert.ok(firstMsg && firstMsg.content.type === 'text');
      assert.match(firstMsg.content.text, /diffHash/);
    },
  );
});

test('physical mode enforces exact diffHash on send_to_gate, omits body on DELETE, and pulses relay safely', async () => {
  await withMockApi(
    { allowWorkingCopyWrites: true, allowPhysical: true },
    async ({ mcp, state }) => {
      const previewRes = await mcp.callTool({ name: 'preview_pending_changes', arguments: {} });
      const previewJson = JSON.parse(getToolText(previewRes)) as { diffHash: string };
      assert.strictEqual(previewJson.diffHash, state.preview.diffHash);

      // Stale/wrong diffHash must be refused without calling POST /send.
      const badSend = await mcp.callTool({
        name: 'send_to_gate',
        arguments: { expectedDiffHash: 'deadbeef00000000' },
      });
      assert.strictEqual(badSend.isError, true);
      assert.ok(!state.calls.some((c) => c.method === 'POST' && c.url.endsWith('/send')));

      // Upserting a Vendor with a note sends vendor: true + PUT /note and returns the updated entry
      const upsertRes = await mcp.callTool({
        name: 'upsert_directory_entry',
        arguments: {
          mode: 'create',
          directoryCode: '999',
          name: 'Test Vendor',
          type: 'Vendor',
          note: 'vendor note',
        },
      });
      assert.ok(!upsertRes.isError);
      const postRes = state.calls.find((c) => c.method === 'POST' && c.url.endsWith('/residents'));
      assert.strictEqual((postRes?.body as Record<string, unknown>)?.vendor, true);
      const notePut = state.calls.find(
        (c) => c.method === 'PUT' && c.url.endsWith('/residents/999/note'),
      );
      assert.deepStrictEqual(notePut?.body, { note: 'vendor note' });

      // DELETE omits Content-Type and body when no body is sent
      const delRes = await mcp.callTool({
        name: 'delete_directory_entry',
        arguments: { directoryCode: '101' },
      });
      assert.ok(!delRes.isError);
      const delCall = state.calls.find(
        (c) => c.method === 'DELETE' && c.url.endsWith('/residents/101'),
      );
      assert.ok(delCall);
      assert.strictEqual(delCall.body, undefined);
      assert.strictEqual(delCall.contentType, undefined);

      // Exact diffHash succeeds and forwards { confirm: true, expectedDiffHash }.
      const goodSend = await mcp.callTool({
        name: 'send_to_gate',
        arguments: { expectedDiffHash: previewJson.diffHash },
      });
      assert.ok(!goodSend.isError);
      const sendCall = state.calls.find((c) => c.method === 'POST' && c.url.endsWith('/send'));
      assert.deepStrictEqual(sendCall?.body, {
        confirm: true,
        expectedDiffHash: previewJson.diffHash,
      });

      // Relay pulse sends { "0": true, holdMinutes: 1, reason } matching PUT /relays contract.
      const pulse = await mcp.callTool({
        name: 'pulse_gate_relay',
        arguments: { relay: 0, reason: 'Delivery driver at main gate' },
      });
      assert.ok(!pulse.isError);
      const relayCall = state.calls.find((c) => c.method === 'PUT' && c.url.endsWith('/relays'));
      assert.deepStrictEqual(relayCall?.body, {
        '0': true,
        holdMinutes: 1,
        reason: 'Delivery driver at main gate',
      });
    },
  );
});

test('resident-only mode hides staff tools and exposes explicitly granted hidden relays via allBuzzRelayLabels', async () => {
  await withMockApi(
    {
      allowRead: false,
      allowWorkingCopyWrites: false,
      allowPhysical: false,
      grantedRelays: { '5550100': [2] },
      allowResidentActivity: false,
    },
    async ({ mcp, state }) => {
      const tools = (await mcp.listTools()).tools.map((t) => t.name);
      assert.deepStrictEqual(tools.sort(), ['list_my_gate_entrances', 'open_my_gate']);
      assert.ok(!tools.includes('list_gates'));
      assert.ok(!tools.includes('search_directory'));
      assert.ok(!tools.includes('get_my_recent_activity'));

      const entRes = await mcp.callTool({ name: 'list_my_gate_entrances', arguments: {} });
      assert.ok(!entRes.isError);
      const entJson = JSON.parse(getToolText(entRes)) as {
        entrances: Array<{ relays: Array<{ relay: number; name: string }> }>;
      };
      assert.deepStrictEqual(entJson.entrances[0]?.relays, [{ relay: 2, name: 'Service Gate' }]);
      const statusCallsAfterList = state.calls.filter(
        (c) => c.url === '/api/portal/gates/5550100/status',
      ).length;
      assert.strictEqual(statusCallsAfterList, 1, 'list_my_gate_entrances fetches /status');

      const openRes = await mcp.callTool({
        name: 'open_my_gate',
        arguments: { relayName: 'Service Gate' },
      });
      assert.ok(!openRes.isError);
      const buzzCall = state.calls.find(
        (c) => c.method === 'POST' && c.url === '/api/portal/gates/5550100/buzz',
      );
      assert.deepStrictEqual(buzzCall?.body, { relay: 2, code: '101' });
      const statusCallsAfterOpen = state.calls.filter(
        (c) => c.url === '/api/portal/gates/5550100/status',
      ).length;
      assert.strictEqual(
        statusCallsAfterOpen,
        statusCallsAfterList,
        'open_my_gate skips unused /status fetch',
      );
    },
    { token: 'dks_resident_token' },
  );
});

test('list_my_gate_entrances reports Unknown and available=false when /status returns HTTP 500 or times out', async () => {
  for (const [label, statusOpts] of [
    ['HTTP 500', { portalStatusReply: { status: 500, body: { error: 'boom' } } }],
    ['network timeout', { portalStatusHang: true, timeoutMs: 50 }],
    ['stalled body timeout', { portalStatusBodyHang: true, timeoutMs: 50 }],
    ['HTTP 200 JSON null', { portalStatusReply: { status: 200, body: null } }],
    ['HTTP 200 missing fields', { portalStatusReply: { status: 200, body: { percent: 50 } } }],
  ] as const) {
    await withMockApi(
      {
        allowRead: false,
        allowWorkingCopyWrites: false,
        allowPhysical: false,
        grantedRelays: { '5550100': [0] },
        allowResidentActivity: false,
      },
      async ({ mcp, state }) => {
        const entRes = await mcp.callTool({ name: 'list_my_gate_entrances', arguments: {} });
        assert.ok(!entRes.isError, `${label}: tool should still succeed with Unknown status`);
        const entJson = JSON.parse(getToolText(entRes)) as {
          entrances: Array<{ available: boolean; status: string; cooldownSeconds: number }>;
        };
        assert.strictEqual(entJson.entrances[0]?.status, 'Unknown', label);
        assert.strictEqual(entJson.entrances[0]?.available, false, label);
        assert.strictEqual(entJson.entrances[0]?.cooldownSeconds, 0, label);
        assert.strictEqual(
          state.calls.filter((c) => c.url === '/api/portal/gates/5550100/status').length,
          1,
          label,
        );
      },
      { token: 'dks_resident_token', ...statusOpts },
    );
  }
});

test('list_my_gate_entrances omits busy percent when percent is missing', async () => {
  await withMockApi(
    {
      allowRead: false,
      allowWorkingCopyWrites: false,
      allowPhysical: false,
      grantedRelays: { '5550100': [0] },
      allowResidentActivity: false,
    },
    async ({ mcp }) => {
      const entRes = await mcp.callTool({ name: 'list_my_gate_entrances', arguments: {} });
      assert.ok(!entRes.isError);
      const entJson = JSON.parse(getToolText(entRes)) as {
        entrances: Array<{ available: boolean; status: string; cooldownSeconds: number }>;
      };
      assert.strictEqual(entJson.entrances[0]?.status, 'Busy');
      assert.strictEqual(entJson.entrances[0]?.available, false);
      assert.strictEqual(entJson.entrances[0]?.cooldownSeconds, 0);
    },
    {
      token: 'dks_resident_token',
      portalStatus: { available: false, cooldownSeconds: 0 },
    },
  );
});

test('list_gates passes server connType/capabilities through with display labels', async () => {
  await withMockApi({ allowWorkingCopyWrites: false, allowPhysical: false }, async ({ mcp }) => {
    const res = await mcp.callTool({ name: 'list_gates', arguments: {} });
    assert.ok(!res.isError);
    const json = JSON.parse(getToolText(res)) as {
      gates: Array<{ connType: string; capabilities: GateCapabilities }>;
    };
    assert.strictEqual(json.gates[0]?.connType, 'dks_cellular');
    assert.strictEqual(
      (json.gates[0] as { connTypeLabel?: string } | undefined)?.connTypeLabel,
      'DKS Cellular',
    );
    assert.deepStrictEqual(
      json.gates[0]?.capabilities,
      syntheticCapabilities('dks_cellular', 'series30'),
    );
  });
});

test('IM Server Modem gate: list_gates surfaces connType/capabilities and relay tools refuse without calling /relays', async () => {
  const unsupported = 'Live relay control is not supported for IM Server Modem connections.';
  await withMockApi(
    { allowWorkingCopyWrites: false, allowPhysical: true },
    async ({ mcp, state }) => {
      const listRes = await mcp.callTool({ name: 'list_gates', arguments: {} });
      const listJson = JSON.parse(getToolText(listRes)) as {
        gates: Array<{ connType: string; capabilities: GateCapabilities }>;
      };
      assert.strictEqual(listJson.gates[0]?.connType, 'im_server_modem');
      assert.deepStrictEqual(
        listJson.gates[0]?.capabilities,
        syntheticCapabilities('im_server_modem', 'series30'),
      );

      const statusRes = await mcp.callTool({ name: 'get_relay_status', arguments: {} });
      assert.strictEqual(statusRes.isError, true);
      assert.strictEqual(getToolText(statusRes), unsupported);

      const pulseRes = await mcp.callTool({
        name: 'pulse_gate_relay',
        arguments: { relay: 0, reason: 'Delivery driver at main gate' },
      });
      assert.strictEqual(pulseRes.isError, true);
      assert.strictEqual(getToolText(pulseRes), unsupported);

      assert.ok(!state.calls.some((c) => c.url.endsWith('/relays')), 'no futile /relays call');
    },
    { modemGate: true },
  );
});

for (const [connType, label] of [
  ['network_tcp', 'Network (TCP)'],
  ['rs232', 'RS-232 Direct'],
  ['serial_bridge', 'Serial Bridge'],
] as const) {
  test(`${label} gate: list_gates labels the direct link, live relays and pulls work, and no link target is exposed`, async () => {
    await withMockApi(
      { allowWorkingCopyWrites: true, allowPhysical: true },
      async ({ mcp, state }) => {
        const listRes = await mcp.callTool({ name: 'list_gates', arguments: {} });
        assert.ok(!listRes.isError);
        const listText = getToolText(listRes);
        const listJson = JSON.parse(listText) as {
          gates: Array<{
            connType: string;
            connTypeLabel: string;
            capabilities: Record<string, boolean>;
          }>;
        };
        assert.strictEqual(listJson.gates[0]?.connType, connType);
        assert.strictEqual(listJson.gates[0]?.connTypeLabel, label);
        assert.deepStrictEqual(
          listJson.gates[0]?.capabilities,
          syntheticCapabilities(connType, 'series30'),
        );

        const statusRes = await mcp.callTool({ name: 'get_relay_status', arguments: {} });
        assert.ok(!statusRes.isError, getToolText(statusRes));

        const pullRes = await mcp.callTool({
          name: 'start_gate_pull',
          arguments: { what: 'residents' },
        });
        assert.ok(!pullRes.isError);
        assert.deepStrictEqual(
          state.calls.find((c) => c.method === 'POST' && c.url === '/api/gates/5550100/pull')?.body,
          { what: 'residents' },
        );

        const jobRes = await mcp.callTool({ name: 'get_job_status', arguments: {} });
        assert.ok(!jobRes.isError);

        const preview = await mcp.callTool({ name: 'preview_pending_changes', arguments: {} });
        const { diffHash } = JSON.parse(getToolText(preview)) as { diffHash: string };
        const sendRes = await mcp.callTool({
          name: 'send_to_gate',
          arguments: { expectedDiffHash: diffHash },
        });
        assert.ok(!sendRes.isError);

        const pulseRes = await mcp.callTool({
          name: 'pulse_gate_relay',
          arguments: { relay: 0, reason: 'Delivery driver at main gate' },
        });
        assert.ok(!pulseRes.isError);
        assert.deepStrictEqual(
          state.calls.find((c) => c.method === 'PUT' && c.url.endsWith('/relays'))?.body,
          { '0': true, holdMinutes: 1, reason: 'Delivery driver at main gate' },
        );

        const outputs = [
          listText,
          getToolText(statusRes),
          getToolText(pullRes),
          getToolText(jobRes),
          getToolText(sendRes),
          getToolText(pulseRes),
        ];
        for (const text of outputs) {
          for (const leaked of [
            '"netHost":',
            '"netPort":',
            '"serialDevice":',
            '"serialBaud":',
            '"dksPhone":',
            '"bridgeDevice":',
            '10.0.0.9',
            '/dev/ttyUSB0',
            '5559999',
            '0123456789abcdef',
          ]) {
            assert.ok(!text.includes(leaked), `tool output must not expose ${leaked}`);
          }
        }
        assert.ok(
          !state.calls.some((c) => c.url.includes('/login')),
          'MCP never fetches gate login details',
        );
      },
      { directGate: connType },
    );
  });

  test(`${label} gate: resident entrances report live relays supported and open_my_gate buzzes`, async () => {
    await withMockApi(
      {
        allowRead: false,
        allowWorkingCopyWrites: false,
        allowPhysical: false,
        grantedRelays: { '5550100': [0] },
      },
      async ({ mcp, state }) => {
        const entRes = await mcp.callTool({ name: 'list_my_gate_entrances', arguments: {} });
        assert.ok(!entRes.isError);
        const entText = getToolText(entRes);
        const entJson = JSON.parse(entText) as {
          entrances: Array<{
            connType: string;
            connTypeLabel: string;
            liveRelaysSupported: boolean;
            available: boolean;
          }>;
        };
        assert.strictEqual(entJson.entrances[0]?.connType, connType);
        assert.strictEqual(entJson.entrances[0]?.connTypeLabel, label);
        assert.strictEqual(entJson.entrances[0]?.liveRelaysSupported, true);
        assert.strictEqual(entJson.entrances[0]?.available, true);
        for (const leaked of [
          'netHost',
          'serialDevice',
          'dksPhone',
          'bridgeDevice',
          '10.0.0.9',
          '/dev/ttyUSB0',
          '0123456789abcdef',
        ]) {
          assert.ok(!entText.includes(leaked), `entrances must not expose ${leaked}`);
        }

        const openRes = await mcp.callTool({
          name: 'open_my_gate',
          arguments: { relayName: 'Main Entry' },
        });
        assert.ok(!openRes.isError);
        assert.ok(
          state.calls.some(
            (c) => c.method === 'POST' && c.url === '/api/portal/gates/5550100/buzz',
          ),
        );
      },
      { token: 'dks_resident_test', directGate: connType },
    );
  });
}

test('IM Server Modem gate: list_my_gate_entrances marks entrances unsupported and open_my_gate refuses without buzzing', async () => {
  await withMockApi(
    {
      allowRead: false,
      allowWorkingCopyWrites: false,
      allowPhysical: false,
      grantedRelays: { '5550100': [0] },
    },
    async ({ mcp, state }) => {
      const entRes = await mcp.callTool({ name: 'list_my_gate_entrances', arguments: {} });
      assert.ok(!entRes.isError);
      const entJson = JSON.parse(getToolText(entRes)) as {
        entrances: Array<{
          connType: string;
          liveRelaysSupported: boolean;
          available: boolean;
          status: string;
        }>;
      };
      assert.strictEqual(entJson.entrances[0]?.connType, 'im_server_modem');
      assert.strictEqual(entJson.entrances[0]?.liveRelaysSupported, false);
      assert.strictEqual(entJson.entrances[0]?.available, false);
      assert.strictEqual(entJson.entrances[0]?.status, 'Not supported on IM Server Modem');

      const openRes = await mcp.callTool({
        name: 'open_my_gate',
        arguments: { relayName: 'Main Entry' },
      });
      assert.strictEqual(openRes.isError, true);
      assert.strictEqual(
        getToolText(openRes),
        'Live relay control is not supported for IM Server Modem connections.',
      );
      assert.ok(!state.calls.some((c) => c.url.endsWith('/buzz')), 'no futile /buzz call');
    },
    { token: 'dks_resident_token', modemGate: true },
  );
});

test('activity-only grant registers get_my_recent_activity and resolves gate independently of grantedRelays', async () => {
  await withMockApi(
    {
      allowRead: false,
      allowWorkingCopyWrites: false,
      allowPhysical: false,
      grantedRelays: {},
      allowResidentActivity: true,
    },
    async ({ mcp }) => {
      const tools = (await mcp.listTools()).tools.map((t) => t.name);
      assert.ok(tools.includes('get_my_recent_activity'));
      assert.ok(!tools.includes('list_gates'));

      const actRes = await mcp.callTool({ name: 'get_my_recent_activity', arguments: {} });
      assert.ok(!actRes.isError);
      const actJson = JSON.parse(getToolText(actRes)) as {
        gateName: string;
        unitCode: string;
        rows: Array<{ eventType: string }>;
      };
      assert.strictEqual(actJson.gateName, 'Main Gate');
      assert.strictEqual(actJson.unitCode, '101');
      assert.strictEqual(actJson.rows[0]?.eventType, 'Alexa Open');
      assert.strictEqual(actJson.rows[1]?.eventType, 'Portal Open');
      assert.strictEqual(actJson.rows[2]?.eventType, 'Portal Open');
    },
    { token: 'dks_resident_activity_only', portalBuzzEnabled: false },
  );
});

test('directoryCode rejects path traversal and non-digit inputs before hitting the API', async () => {
  await withMockApi(
    { allowWorkingCopyWrites: true, allowPhysical: false },
    async ({ mcp, state }) => {
      for (const badCode of ['../settings', '101/../../relays', 'abc', '']) {
        const r1 = await mcp.callTool({
          name: 'get_resident_details',
          arguments: { directoryCode: badCode },
        });
        assert.strictEqual(r1.isError, true, `get_resident_details should reject "${badCode}"`);
        const r2 = await mcp.callTool({
          name: 'upsert_directory_entry',
          arguments: { mode: 'update', directoryCode: badCode, name: 'Test' },
        });
        assert.strictEqual(r2.isError, true, `upsert_directory_entry should reject "${badCode}"`);
        const r3 = await mcp.callTool({
          name: 'delete_directory_entry',
          arguments: { directoryCode: badCode },
        });
        assert.strictEqual(r3.isError, true, `delete_directory_entry should reject "${badCode}"`);
      }
      assert.strictEqual(
        state.calls.length,
        0,
        'invalid directoryCode must never issue HTTP requests',
      );
    },
  );
});

test('query_transactions forwards server filter params and cursor pagination to GET /data', async () => {
  await withMockApi(
    { allowWorkingCopyWrites: false, allowPhysical: false },
    async ({ mcp, state }) => {
      state.txNext = 1234;
      const p1 = await mcp.callTool({
        name: 'query_transactions',
        arguments: {
          eventType: 'Cards',
          cardNumber: '12345',
          directoryCode: '101',
          from: '2026-11-01T00:00:00Z',
          to: '2026-11-30T23:59:59Z',
          query: 'Resident',
          limit: 25,
        },
      });
      const j1 = JSON.parse(getToolText(p1)) as {
        limit: number;
        hasMore: boolean;
        nextCursor: number | null;
        rows: Array<{ name: string; number: string }>;
      };
      assert.strictEqual(j1.limit, 25);
      assert.strictEqual(j1.hasMore, true);
      assert.strictEqual(j1.nextCursor, 1234);
      assert.strictEqual(j1.rows[0]?.name, 'Resident 0');
      assert.strictEqual(j1.rows[0]?.number, '••••');
      const firstCall = state.calls.find(
        (c) => c.method === 'GET' && c.url.startsWith('/api/gates/5550100/data?'),
      );
      assert.ok(firstCall, 'expected GET /data request');
      const parsedUrl = new URL(firstCall.url, 'http://127.0.0.1');
      assert.strictEqual(
        parsedUrl.searchParams.get('limit'),
        '25',
        'must not over-fetch limit=2000',
      );
      assert.strictEqual(parsedUrl.searchParams.get('eventType'), 'Cards');
      assert.strictEqual(parsedUrl.searchParams.get('cardNumber'), '12345');
      assert.strictEqual(parsedUrl.searchParams.get('directoryCode'), '101');
      assert.strictEqual(parsedUrl.searchParams.get('from'), '2026-11-01T00:00:00Z');
      assert.strictEqual(parsedUrl.searchParams.get('to'), '2026-11-30T23:59:59Z');
      assert.strictEqual(parsedUrl.searchParams.get('query'), 'Resident');

      state.txNext = null;
      const p2 = await mcp.callTool({
        name: 'query_transactions',
        arguments: { before: 1234, limit: 25 },
      });
      const j2 = JSON.parse(getToolText(p2)) as { hasMore: boolean; nextCursor: number | null };
      assert.strictEqual(j2.hasMore, false);
      assert.strictEqual(j2.nextCursor, null);
      assert.ok(state.calls.some((c) => c.url === '/api/gates/5550100/data?limit=25&before=1234'));
    },
  );
});

test('masking, entry-codes, and config port validation unit tests', () => {
  assert.strictEqual(maskEntryCode('4829'), '••••');
  assert.strictEqual(maskEntryCode(''), '');
  assert.strictEqual(maskEntryCode(null), '');
  assert.strictEqual(maskPhone('214', '5550142'), '•••-•••-0142');
  assert.strictEqual(maskPhone('', '1234'), '••••');
  assert.strictEqual(maskPhone('', ''), '');

  const row: ResidentRow = {
    directoryCode: '101',
    name: 'Smith, J',
    type: 'Resident',
    hidden: false,
    areaCode: '214',
    areaCodeIndex: 0,
    phone: '5550142',
    entryCode: '4829',
    securityLevel: 1,
    elevatorRef: '',
    floor: '',
    cards: ['10234'],
    entryOffset: 0,
    recordOffset: 0,
    note: 'VIP',
    email: 'smith@example.com',
    portalEnabled: true,
  };
  const masked = maskResident(row);
  assert.strictEqual(masked.phoneMasked, '•••-•••-0142');
  assert.strictEqual(masked.entryCodeMasked, '••••');
  assert.strictEqual(masked.hasEntryCode, true);
  assert.strictEqual(masked.entryCode, undefined);
  assert.strictEqual(masked.phone, undefined);
  assert.strictEqual(masked.email, undefined);

  const sensitive = formatSensitiveResident(row);
  assert.strictEqual(sensitive.phone, '5550142');
  assert.strictEqual(sensitive.entryCode, '4829');
  assert.strictEqual(sensitive.email, 'smith@example.com');

  assert.strictEqual(parsePort(undefined, 8081), 8081);
  assert.strictEqual(parsePort('9000'), 9000);
  assert.throws(() => parsePort('0'), /Invalid MCP_PORT/);
  assert.throws(() => parsePort('70000'), /Invalid MCP_PORT/);
  assert.throws(() => parsePort('abc'), /Invalid MCP_PORT/);

  const pkg = JSON.parse(
    fs.readFileSync(path.resolve(import.meta.dirname, '../package.json'), 'utf8'),
  ) as { version: string };
  assert.strictEqual(PACKAGE_VERSION, pkg.version);

  const prevKey = process.env.DOORKING_API_KEY;
  const prevAlias = process.env.DOORKING_BEARER_TOKEN;
  try {
    delete process.env.DOORKING_API_KEY;
    process.env.DOORKING_BEARER_TOKEN = 'dks_legacy_ignored';
    assert.strictEqual(loadStdioConfig().token, '');
  } finally {
    if (prevKey === undefined) delete process.env.DOORKING_API_KEY;
    else process.env.DOORKING_API_KEY = prevKey;
    if (prevAlias === undefined) delete process.env.DOORKING_BEARER_TOKEN;
    else process.env.DOORKING_BEARER_TOKEN = prevAlias;
  }
});

test('normalizeGateInfo and assertServerInitiated honor server capabilities directly', () => {
  const local = normalizeGateInfo({
    ...syntheticGate({ phoneNumber: '9000001', connType: 'local_serial' }),
    serialBaud: 19200,
  } as GateInfo);
  assert.strictEqual(local.connType, 'local_serial');
  assert.strictEqual(local.connTypeLabel, 'Local RS-232 (Web Serial)');
  assert.deepStrictEqual(local.capabilities, syntheticCapabilities('local_serial', 'series30'));
  assert.strictEqual('serialBaud' in local, false);

  const serverGate = normalizeGateInfo(
    syntheticGate({
      phoneNumber: '5550100',
      connType: 'dks_data_ip',
    }),
  );
  assert.strictEqual(serverGate.capabilities.serverInitiated, true);
  assert.doesNotThrow(() => assertServerInitiated(serverGate));

  assert.throws(
    () => assertServerInitiated(local),
    (err: unknown) => err instanceof Error && err.message === LOCAL_SERIAL_SYNC_UNSUPPORTED,
  );
  assert.throws(
    () =>
      assertServerInitiated(
        syntheticGate({ connType: 'dks_cellular', capabilities: { serverInitiated: false } }),
      ),
    (err: unknown) => err instanceof Error && err.message === LOCAL_SERIAL_SYNC_UNSUPPORTED,
  );
});

test('normalizeGateCapabilities matches @rouing/doorking-protocol and normalizeGateInfo fails closed', () => {
  const cases: Array<{
    name: string;
    raw: Partial<GateCapabilities> | null | undefined;
    fallback?: SystemFamily;
  }> = [
    { name: 'undefined', raw: undefined },
    { name: 'null with fallback', raw: null, fallback: 'series1812' },
    { name: 'empty object', raw: {}, fallback: 'series4e' },
    {
      name: 'partial',
      raw: { liveRelays: true, maxRelays: 2, allowedConnTypes: ['dks_cellular'] },
      fallback: 'series30',
    },
    {
      name: 'malformed',
      raw: {
        systemFamily: 'bogus',
        liveRelays: 'yes',
        maxRelays: -1,
        builtInRelays: 1.5,
        entryCodeDigits: 6,
        allowedConnTypes: ['bogus', 'dks_cellular'],
        areaCodeModes: [99, 10],
        serialBauds: [-9600, 1.5, 0, 19200],
        liveRelaysReason: 'bogus',
        liveRelaysMessage: 123,
        supportsDkCloud: 'yes',
        supportsLocalSerialSend: 1,
      } as unknown as Partial<GateCapabilities>,
      fallback: 'series1812',
    },
    {
      name: 'valid full',
      raw: syntheticCapabilities('dks_cellular', 'series30', {
        liveRelays: false,
        liveRelaysReason: 'boardRevision',
        liveRelaysMessage: 'Rev A board',
        supportsDkCloud: true,
        supportsLocalSerialSend: false,
      }),
    },
  ];
  for (const c of cases) {
    const local = normalizeGateCapabilities(c.raw, c.fallback);
    const proto = protocolNormalizeGateCapabilities(c.raw, c.fallback);
    assert.deepStrictEqual(local, proto, `parity mismatch for ${c.name}`);
  }

  // Fresh array copies (mutating normalized output must not affect input)
  const inputCaps = syntheticCapabilities('network_tcp', 'series30', {
    allowedConnTypes: ['network_tcp'],
    areaCodeModes: [10],
    serialBauds: [19200],
  });
  const normalized = normalizeGateCapabilities(inputCaps);
  normalized.allowedConnTypes.push('dks_cellular');
  assert.deepStrictEqual(inputCaps.allowedConnTypes, ['network_tcp']);

  // normalizeGateInfo handles missing, partial, and malformed capabilities
  const missing = normalizeGateInfo({
    ...syntheticGate({ systemFamily: 'series4e' }),
    capabilities: undefined as unknown as GateCapabilities,
  });
  assert.strictEqual(missing.capabilities.systemFamily, 'series4e');
  assert.strictEqual(missing.capabilities.liveRelays, false);
  assert.strictEqual(missing.capabilities.serverInitiated, false);
  assert.strictEqual(missing.capabilities.maxRelays, 0);
  assert.deepStrictEqual(missing.capabilities.serialBauds, []);

  const partial = normalizeGateInfo({
    ...syntheticGate({ systemFamily: 'series30' }),
    capabilities: { liveRelays: true, maxRelays: 2 } as unknown as GateCapabilities,
  });
  assert.strictEqual(partial.capabilities.liveRelays, true);
  assert.strictEqual(partial.capabilities.maxRelays, 2);
  assert.strictEqual(partial.capabilities.writesEnabled, false);
  assert.strictEqual(partial.capabilities.fullImageSync, false);

  const malformed = normalizeGateInfo({
    ...syntheticGate({ systemFamily: 'series1812' }),
    capabilities: {
      liveRelays: 'true',
      maxRelays: -5,
      entryCodeDigits: 99,
      serialBauds: ['9600', -1, 19200],
    } as unknown as GateCapabilities,
  });
  assert.strictEqual(malformed.capabilities.systemFamily, 'series1812');
  assert.strictEqual(malformed.capabilities.liveRelays, false);
  assert.strictEqual(malformed.capabilities.maxRelays, 0);
  assert.strictEqual(malformed.capabilities.entryCodeDigits, 0);
  assert.deepStrictEqual(malformed.capabilities.serialBauds, [19200]);
});

test('Local RS-232 (Web Serial) gate: list_gates preserves local_serial and start_gate_pull / send_to_gate / relays refuse', async () => {
  await withMockApi(
    { allowWorkingCopyWrites: true, allowPhysical: true },
    async ({ mcp, state }) => {
      const listRes = await mcp.callTool({ name: 'list_gates', arguments: {} });
      assert.ok(!listRes.isError);
      const listText = getToolText(listRes);
      const listJson = JSON.parse(listText) as {
        gates: Array<{
          connType: string;
          connTypeLabel: string;
          capabilities: Record<string, boolean>;
        }>;
      };
      assert.strictEqual(listJson.gates[0]?.connType, 'local_serial');
      assert.strictEqual(listJson.gates[0]?.connTypeLabel, 'Local RS-232 (Web Serial)');
      assert.deepStrictEqual(
        listJson.gates[0]?.capabilities,
        syntheticCapabilities('local_serial', 'series30'),
      );
      assert.ok(!listText.includes('"serialBaud":'), 'list_gates must not leak serialBaud');

      const pullRes = await mcp.callTool({
        name: 'start_gate_pull',
        arguments: { what: 'residents' },
      });
      assert.strictEqual(pullRes.isError, true);
      assert.strictEqual(getToolText(pullRes), LOCAL_SERIAL_SYNC_UNSUPPORTED);

      const preview = await mcp.callTool({ name: 'preview_pending_changes', arguments: {} });
      assert.ok(!preview.isError);
      const { diffHash } = JSON.parse(getToolText(preview)) as { diffHash: string };
      const sendRes = await mcp.callTool({
        name: 'send_to_gate',
        arguments: { expectedDiffHash: diffHash },
      });
      assert.strictEqual(sendRes.isError, true);
      assert.strictEqual(getToolText(sendRes), LOCAL_SERIAL_SYNC_UNSUPPORTED);

      const relayStatusRes = await mcp.callTool({ name: 'get_relay_status', arguments: {} });
      assert.strictEqual(relayStatusRes.isError, true);
      assert.strictEqual(getToolText(relayStatusRes), LOCAL_SERIAL_LIVE_RELAYS_UNSUPPORTED);

      const pulseRes = await mcp.callTool({
        name: 'pulse_gate_relay',
        arguments: { relay: 0, reason: 'Delivery driver at main gate' },
      });
      assert.strictEqual(pulseRes.isError, true);
      assert.strictEqual(getToolText(pulseRes), LOCAL_SERIAL_LIVE_RELAYS_UNSUPPORTED);

      assert.ok(
        !state.calls.some((c) => c.method === 'POST' && c.url.endsWith('/pull')),
        'no futile POST /pull call',
      );
      assert.ok(
        !state.calls.some((c) => c.method === 'POST' && c.url.endsWith('/send')),
        'no futile POST /send call',
      );
      assert.ok(!state.calls.some((c) => c.url.endsWith('/relays')), 'no futile /relays call');
    },
    { localSerialGate: true },
  );
});

test('Local RS-232 (Web Serial) gate: resident entrances report unsupported and open_my_gate refuses without buzzing', async () => {
  await withMockApi(
    {
      allowRead: false,
      allowWorkingCopyWrites: false,
      allowPhysical: false,
      grantedRelays: { '5550100': [0] },
    },
    async ({ mcp, state }) => {
      const entRes = await mcp.callTool({ name: 'list_my_gate_entrances', arguments: {} });
      assert.ok(!entRes.isError);
      const entJson = JSON.parse(getToolText(entRes)) as {
        entrances: Array<{
          connType: string;
          connTypeLabel: string;
          liveRelaysSupported: boolean;
          available: boolean;
          status: string;
        }>;
      };
      assert.strictEqual(entJson.entrances[0]?.connType, 'local_serial');
      assert.strictEqual(entJson.entrances[0]?.connTypeLabel, 'Local RS-232 (Web Serial)');
      assert.strictEqual(entJson.entrances[0]?.liveRelaysSupported, false);
      assert.strictEqual(entJson.entrances[0]?.available, false);
      assert.strictEqual(
        entJson.entrances[0]?.status,
        'Not supported on Local RS-232 (Web Serial)',
      );

      const openRes = await mcp.callTool({
        name: 'open_my_gate',
        arguments: { relayName: 'Main Entry' },
      });
      assert.strictEqual(openRes.isError, true);
      assert.strictEqual(getToolText(openRes), LOCAL_SERIAL_LIVE_RELAYS_UNSUPPORTED);
      assert.ok(!state.calls.some((c) => c.url.endsWith('/buzz')), 'no futile /buzz call');
    },
    { localSerialGate: true },
  );
});

test('normalizeGateInfo keeps unknown connType label as sent and strips bridgeDevice', () => {
  const base = syntheticGate({ phoneNumber: '5550100', connType: 'dks_cellular' });
  const unknown = normalizeGateInfo({
    ...base,
    connType: 'future_bus' as ConnType,
    bridgeDevice: '0123456789abcdef',
  } as GateInfo);
  assert.strictEqual(unknown.connType, 'future_bus');
  assert.strictEqual(unknown.connTypeLabel, 'future_bus');
  assert.strictEqual('bridgeDevice' in unknown, false);
  assert.deepStrictEqual(unknown.capabilities, base.capabilities);
});

test('resident list_my_gate_entrances reports Offline when busyReason === offline', async () => {
  await withMockApi(
    {
      allowRead: false,
      allowWorkingCopyWrites: false,
      allowPhysical: false,
      grantedRelays: { '5550100': [0] },
    },
    async ({ mcp }) => {
      const entRes = await mcp.callTool({ name: 'list_my_gate_entrances', arguments: {} });
      assert.ok(!entRes.isError);
      const entJson = JSON.parse(getToolText(entRes)) as {
        entrances: Array<{ available: boolean; status: string }>;
      };
      assert.strictEqual(entJson.entrances[0]?.available, false);
      assert.strictEqual(entJson.entrances[0]?.status, 'Offline');
    },
    {
      directGate: 'serial_bridge',
      portalStatus: { available: false, busyReason: 'offline', percent: null, cooldownSeconds: 0 },
    },
  );
});

test('get_job_status passes linkOffline through', async () => {
  await withMockApi(
    { allowWorkingCopyWrites: false, allowPhysical: false },
    async ({ mcp }) => {
      const jobRes = await mcp.callTool({ name: 'get_job_status', arguments: {} });
      assert.ok(!jobRes.isError);
      const jobJson = JSON.parse(getToolText(jobRes)) as { state: string; linkOffline?: boolean };
      assert.strictEqual(jobJson.state, 'error');
      assert.strictEqual(jobJson.linkOffline, true);
    },
    {
      directGate: 'serial_bridge',
      jobReply: { state: 'error', linkOffline: true, log: ['Bridge offline'] },
    },
  );
});

test('get_bridge_status returns p4-eth without wifiRssi, p4-wifi6 with wifiRssi, and maps 403', async () => {
  await withMockApi(
    { allowWorkingCopyWrites: false, allowPhysical: false },
    async ({ mcp }) => {
      const res = await mcp.callTool({ name: 'get_bridge_status', arguments: {} });
      assert.ok(!res.isError, getToolText(res));
      const json = JSON.parse(getToolText(res)) as Record<string, unknown>;
      assert.strictEqual(json.online, true);
      assert.strictEqual(json.serialReady, true);
      assert.strictEqual(json.boardVariant, 'p4-eth');
      assert.strictEqual(json.chipRev, '3.1');
      assert.strictEqual(json.keySource, 'ecdsa_efuse');
      assert.strictEqual(json.firmware, '1.7.0');
      assert.strictEqual(json.serialBaud, 19200);
      assert.strictEqual(json.serialBaudWarning, null);
      assert.deepStrictEqual(json.radio, { state: 'ok' });
      assert.deepStrictEqual(json.features, ['hw_ecdsa', 'admin', 'ota']);
      assert.strictEqual('wifiRssi' in json, false);
    },
    {
      directGate: 'serial_bridge',
      bridgeReply: {
        status: 200,
        body: {
          bridges: [
            {
              id: 'aaaa000000000000',
              name: 'Inactive Bridge',
              active: false,
              online: false,
              serialReady: false,
              boardVariant: 'p4-eth',
              chipRev: '3.1',
              keySource: 'ecdsa_efuse',
              firmware: '1.6.0',
              serialBaud: 9600,
              radio: null,
              features: [],
            },
            {
              id: '0123456789abcdef',
              name: 'Main Bridge',
              active: true,
              online: true,
              serialReady: true,
              boardVariant: 'p4-eth',
              chipRev: '3.1',
              keySource: 'ecdsa_efuse',
              firmware: '1.7.0',
              link: 'ethernet',
              wifiRssi: null,
              serialBaud: 19200,
              radio: { state: 'ok' },
              features: ['hw_ecdsa', 'admin', 'ota'],
            },
          ],
        },
      },
    },
  );

  await withMockApi(
    { allowWorkingCopyWrites: false, allowPhysical: false },
    async ({ mcp }) => {
      const res = await mcp.callTool({ name: 'get_bridge_status', arguments: {} });
      assert.ok(!res.isError, getToolText(res));
      const json = JSON.parse(getToolText(res)) as Record<string, unknown>;
      assert.strictEqual(json.boardVariant, 'p4-wifi6');
      assert.strictEqual(json.keySource, 'nvs_sw');
      assert.strictEqual(json.wifiRssi, -58);
      assert.strictEqual(json.serialBaudWarning, 'Check baud');
      assert.deepStrictEqual(json.features, ['wifi', 'ble', 'admin']);
    },
    {
      directGate: 'serial_bridge',
      bridgeReply: {
        status: 200,
        body: {
          bridges: [
            {
              id: 'fedcba9876543210',
              name: 'North Bridge',
              active: true,
              online: true,
              serialReady: true,
              boardVariant: 'p4-wifi6',
              chipRev: '3.0',
              keySource: 'nvs_sw',
              firmware: '1.7.0',
              link: 'wifi',
              wifiRssi: -58,
              serialBaud: 19200,
              radio: { state: 'ok' },
              features: ['wifi', 'ble', 'admin'],
            },
          ],
          serialBaudWarning: 'Check baud',
        },
      },
    },
  );

  await withMockApi(
    { allowWorkingCopyWrites: false, allowPhysical: false },
    async ({ mcp }) => {
      const res = await mcp.callTool({ name: 'get_bridge_status', arguments: {} });
      assert.strictEqual(res.isError, true);
      assert.strictEqual(getToolText(res), 'Not available to this AI client');
    },
    {
      directGate: 'serial_bridge',
      bridgeReply: { status: 403, body: { error: 'Forbidden' } },
    },
  );
});

async function withMock1812Api(
  policy: Omit<McpPolicy, 'allowRead'> & { allowRead?: boolean },
  fn: (ctx: {
    mcp: McpTestClient;
    calls: Array<{ method: string; url: string; body: unknown }>;
  }) => Promise<void>,
  opts: {
    connType?: 'dks_cellular' | 'network_tcp' | 'rs232' | 'local_serial' | 'im_server_modem';
    writesEnabled?: boolean;
    fwRev?: number;
    boardId?: number;
  } = {},
) {
  const connType = opts.connType ?? 'network_tcp';
  const writesEnabled = opts.writesEnabled ?? false;
  const fwRev = opts.fwRev ?? 5;
  const notices = [
    ...(fwRev <= 5
      ? [
          {
            severity: 'warning' as const,
            code: 'fw_smtp_port_25_only',
            message: `Firmware revision ${fwRev} requires SMTP port 25.`,
          },
        ]
      : []),
    ...(fwRev < 12
      ? [
          {
            severity: 'warning' as const,
            code: 'fw_speaker_always_on',
            message: `Firmware revision ${fwRev} cannot turn off speaker during dialing (requires revision 12 or newer).`,
          },
        ]
      : []),
  ];
  const boardInfo = { boardId: opts.boardId ?? 1971, fwRev, compatSuffix: 'A', notices };
  const liveRelays = connType === 'dks_cellular' || connType === 'network_tcp';
  const gatePayload = syntheticGate({
    phoneNumber: '5550181',
    siteName: 'North 1812 Gate',
    addedAt: '2026-12-01T00:00:00Z',
    role: 'admin',
    systemFamily: 'series1812',
    boardInfo,
    connType,
    capabilities: {
      liveRelays,
      writesEnabled,
    },
  });
  const residentAccessCode: ResidentRow = {
    directoryCode: '25',
    name: 'Ada Test',
    type: 'Resident',
    hidden: false,
    areaCode: '',
    areaCodeIndex: null,
    phone: '1 (555) 010-2030',
    entryCode: '54321',
    securityLevel: '',
    elevatorRef: '',
    floor: '',
    cards: [],
    slotIndex: 24,
    dirCodeByte: 25,
    deviceOnly: false,
    devType: 'access_code',
    deviceNumber: '54321',
    timeZones: [0],
    relayMode: 'momentary',
  };
  const calls: Array<{ method: string; url: string; body: unknown }> = [];
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      const body = raw ? (JSON.parse(raw) as Record<string, unknown>) : undefined;
      calls.push({ method: req.method || 'GET', url: req.url || '/', body });
      const send = (status: number, payload: unknown) => {
        res.writeHead(status, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(payload));
      };
      if (req.method === 'GET' && req.url === '/api/gates')
        return send(200, { gates: [gatePayload] });
      if (req.method === 'GET' && req.url === '/api/gates/5550181') return send(200, gatePayload);
      if (req.method === 'GET' && req.url === '/api/gates/5550181/residents') {
        return send(200, {
          rows: [residentAccessCode],
          emptyCodes: ['01', 'dev-51'],
          dirDigits: 2,
        });
      }
      if (req.method === 'GET' && req.url === '/api/gates/5550181/residents/suggest-code') {
        return send(200, { code: '58392', codes: ['58392'], digits: 5 });
      }
      if (req.method === 'GET' && req.url === '/api/gates/5550181/residents/25') {
        return send(200, { row: residentAccessCode });
      }
      if (req.method === 'GET' && req.url === '/api/gates/5550181/residents/25/history') {
        return send(200, {
          changes: [
            {
              id: 'h1',
              fields: [
                { fieldKey: 'deviceNumber', field: 'Device number', from: '11111', to: '54321' },
                { fieldKey: 'name', field: 'Name', from: 'Ada Old', to: 'Ada Test' },
              ],
            },
          ],
        });
      }
      if (req.method === 'POST' && req.url === '/api/gates/5550181/residents') {
        return send(201, { changed: { 'data1812.bin': [10] } });
      }
      if (req.method === 'GET' && req.url === '/api/gates/5550181/residents/dev-51') {
        return send(200, {
          row: {
            directoryCode: 'dev-51',
            name: 'Service Card',
            type: 'Device',
            slotIndex: 50,
            deviceOnly: true,
            devType: 'card',
            deviceNumber: '12345',
            timeZones: [1],
            relayMode: 'hold',
          },
        });
      }
      if (req.method === 'GET' && req.url === '/api/gates/5550181/relays') {
        return send(200, {
          checkedAt: '2026-12-19T00:00:00Z',
          relays: [
            { relay: 0, code: '0', state: 'Off', name: 'Main Gate' },
            { relay: 2, code: '2', state: 'Unknown', name: 'Aux Gate' },
          ],
          timers: [],
        });
      }
      if (req.method === 'GET' && req.url === '/api/gates/5550181/prefs') {
        return send(200, { relayLabels: { '0': 'Main Gate', '2': 'Aux Gate' } });
      }
      if (req.method === 'GET' && req.url === '/api/gates/5550181/settings') {
        return send(200, {
          boardInfo,
          pulled: '2026-12-19T00:00:00Z',
          saved: '2026-12-19T00:01:00Z',
          fields: [
            {
              key: 'relay0Name',
              group: 'Relays',
              name: 'Relay 0 Name',
              value: 'Main Gate',
              gate: 'Main Gate',
              editable: true,
              secret: false,
              kind: 'text',
              maxLength: 15,
            },
          ],
        });
      }
      if (req.method === 'PUT' && req.url === '/api/gates/5550181/settings') {
        return send(200, { ok: true });
      }
      if (req.method === 'GET' && req.url?.startsWith('/api/gates/5550181/data')) {
        return send(200, {
          transactions: {
            updated: '2026-12-19T00:00:00Z',
            rows: [
              {
                ts: 1700000100,
                date: '2026-12-19',
                time: '08:00:00',
                minute: '20261219-0800',
                eventType: 'Access Code',
                access: 'Admit',
                name: 'Ada Test',
                directoryCode: '25',
                relay: '0',
                number: '54321',
                lookup: 'entryCode',
                camera: false,
                emailSent: true,
              },
            ],
            next: null,
          },
        });
      }
      if (req.method === 'GET' && req.url === '/api/portal/gates/5550181/me') {
        return send(200, {
          gate: {
            phoneNumber: '5550181',
            siteName: 'North 1812 Gate',
            systemFamily: 'series1812',
            connType,
            capabilities: gatePayload.capabilities,
          },
          unit: { directoryCode: '25', name: 'Ada Test' },
          portal: {
            buzzEnabled: liveRelays,
            requirePasskeyForBuzz: false,
            buzzRelayLabels: [{ relay: 0, name: 'Main Gate' }],
            allBuzzRelayLabels: [
              { relay: 0, name: 'Main Gate' },
              { relay: 7, name: 'East Gate' },
              { relay: 8, name: 'Invalid Relay' },
            ],
          },
        });
      }
      if (req.method === 'GET' && req.url === '/api/portal/gates/5550181/status') {
        return send(200, {
          available: true,
          percent: null,
          cooldownSeconds: 0,
          liveRelaysSupported: liveRelays,
        });
      }
      return send(404, { error: 'Not found' });
    });
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  const client = new DoorkingApiClient({
    baseUrl: `http://127.0.0.1:${port}`,
    token: 'dkg_test_1812',
    defaultGate: '5550181',
  });
  const mcp = createMcpTestClient(() =>
    createDoorkingMcpServer(client, { allowRead: true, ...policy }),
  );
  try {
    await fn({ mcp, calls });
  } finally {
    await mcp.close();
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

test('1812 list_gates, Unknown relay, transactions emailSent, and server boardInfo.notices firmware hints', async () => {
  assert.strictEqual(
    liveRelaysUnsupportedMessage('rs232', 'series1812'),
    RS232_1812_LIVE_RELAYS_UNSUPPORTED,
  );
  assert.deepStrictEqual(boardFirmwareHints({ boardId: 1971, fwRev: 5, compatSuffix: 'A' }), []);
  assert.deepStrictEqual(
    boardFirmwareHints({
      boardId: 1971,
      fwRev: 5,
      compatSuffix: 'A',
      notices: [
        { severity: 'warning', code: 'fw_smtp_port_25_only', message: 'SMTP port 25 only.' },
        { severity: 'warning', code: 'fw_speaker_always_on', message: 'Speaker stays on.' },
      ],
    }),
    ['SMTP port 25 only.', 'Speaker stays on.'],
  );

  await withMock1812Api(
    { allowWorkingCopyWrites: true, allowPhysical: true },
    async ({ mcp }) => {
      const gatesRes = await mcp.callTool({ name: 'list_gates', arguments: {} });
      assert.ok(!gatesRes.isError, getToolText(gatesRes));
      const gatesJson = JSON.parse(getToolText(gatesRes)) as {
        gates: Array<{
          systemFamily: string;
          boardInfo: { boardId: number; fwRev: number };
          capabilities: { maxRelays: number; entryCodeDigits: number; writesEnabled: boolean };
        }>;
      };
      assert.strictEqual(gatesJson.gates[0]?.systemFamily, 'series1812');
      assert.strictEqual(gatesJson.gates[0]?.boardInfo.boardId, 1971);
      assert.strictEqual(gatesJson.gates[0]?.capabilities.maxRelays, 8);
      assert.strictEqual(gatesJson.gates[0]?.capabilities.entryCodeDigits, 5);
      assert.strictEqual(gatesJson.gates[0]?.capabilities.writesEnabled, false);

      const relayRes = await mcp.callTool({ name: 'get_relay_status', arguments: {} });
      assert.ok(!relayRes.isError, getToolText(relayRes));
      const relayJson = JSON.parse(getToolText(relayRes)) as {
        relays: Array<{ relay: number; code: string; state: string }>;
      };
      const aux = relayJson.relays.find((r) => r.relay === 2);
      assert.strictEqual(aux?.code, '2');
      assert.strictEqual(aux?.state, 'Unknown');

      const txRes = await mcp.callTool({ name: 'query_transactions', arguments: {} });
      assert.ok(!txRes.isError, getToolText(txRes));
      const txJson = JSON.parse(getToolText(txRes)) as { rows: Array<{ emailSent?: boolean }> };
      assert.strictEqual(txJson.rows[0]?.emailSent, true);

      const settingsRes = await mcp.callTool({ name: 'get_board_settings', arguments: {} });
      assert.ok(!settingsRes.isError, getToolText(settingsRes));
      const settingsJson = JSON.parse(getToolText(settingsRes)) as {
        boardInfo: { fwRev: number };
        firmwareHints: string[];
        fields: Array<{ kind?: string; maxLength?: number }>;
      };
      assert.strictEqual(settingsJson.boardInfo.fwRev, 5);
      assert.ok(settingsJson.firmwareHints.some((h) => /SMTP port/i.test(h)));
      assert.ok(settingsJson.firmwareHints.some((h) => /speaker/i.test(h)));
      assert.strictEqual(settingsJson.fields[0]?.kind, 'text');
    },
    { fwRev: 5, writesEnabled: false },
  );
});

test('1812 pulse_gate_relay rejects relay 8 and send_to_gate surfaces writesEnabled refusal', async () => {
  await withMock1812Api(
    { allowWorkingCopyWrites: true, allowPhysical: true },
    async ({ mcp }) => {
      const pulseRes = await mcp.callTool({
        name: 'pulse_gate_relay',
        arguments: { relay: 8, reason: 'Testing upper bound' },
      });
      assert.strictEqual(pulseRes.isError, true);
      assert.match(getToolText(pulseRes), /0-7/);

      const sendRes = await mcp.callTool({
        name: 'send_to_gate',
        arguments: { expectedDiffHash: '12345678' },
      });
      assert.strictEqual(sendRes.isError, true);
      assert.strictEqual(getToolText(sendRes), WRITES_1812_DISABLED);
    },
    { writesEnabled: false },
  );
});

test('1812 upsert_directory_entry supports dev-51..dev-100, 20-char phone, 5-8 digit code, and 1812 fields', async () => {
  assert.strictEqual(directoryCodeField.safeParse('dev-51').success, true);
  assert.strictEqual(directoryCodeField.safeParse('dev-100').success, true);
  assert.strictEqual(directoryCodeField.safeParse('dev-50').success, false);
  assert.strictEqual(directoryCodeField.safeParse('dev-101').success, false);

  await withMock1812Api(
    { allowWorkingCopyWrites: true, allowPhysical: false },
    async ({ mcp, calls }) => {
      const res = await mcp.callTool({
        name: 'upsert_directory_entry',
        arguments: {
          mode: 'create',
          directoryCode: 'dev-51',
          name: 'Service Card',
          type: 'Device',
          phoneNumber: '1 (555) 010-2030 ext',
          entryCode: '12345678',
          devType: 'card',
          deviceNumber: '12345',
          timeZones: [1, 2],
          relayMode: 'hold',
        },
      });
      assert.ok(!res.isError, getToolText(res));
      const json = JSON.parse(getToolText(res)) as {
        staged: boolean;
        writesEnabled: boolean;
        writesDisabledNote?: string;
      };
      assert.strictEqual(json.staged, true);
      assert.strictEqual(json.writesEnabled, false);
      assert.strictEqual(json.writesDisabledNote, WRITES_1812_DISABLED);

      const post = calls.find(
        (c) => c.method === 'POST' && c.url === '/api/gates/5550181/residents',
      );
      assert.ok(post);
      const body = post.body as Record<string, unknown>;
      assert.strictEqual(body.directoryCode, 'dev-51');
      assert.strictEqual(body.deviceOnly, true);
      assert.strictEqual(body.phone, '1 (555) 010-2030 ext');
      assert.strictEqual(body.entryCode, '12345678');
      assert.strictEqual(body.devType, 'card');
      assert.strictEqual(body.deviceNumber, '12345');
      assert.deepStrictEqual(body.timeZones, [1, 2]);
      assert.strictEqual(body.relayMode, 'hold');

      const settingRes = await mcp.callTool({
        name: 'update_board_setting_draft',
        arguments: { changes: { relay0Name: 'Main Gate' }, expectedRevision: 'rev-1' },
      });
      assert.ok(!settingRes.isError, getToolText(settingRes));
      const settingJson = JSON.parse(getToolText(settingRes)) as {
        writesEnabled: boolean;
        writesDisabledNote?: string;
      };
      assert.strictEqual(settingJson.writesEnabled, false);
      assert.strictEqual(settingJson.writesDisabledNote, WRITES_1812_DISABLED);
    },
    { writesEnabled: false },
  );
});

test('masking hides 1812 access_code deviceNumber and history diffs unless includeSensitive is true', async () => {
  const row: ResidentRow = {
    directoryCode: '25',
    name: 'Ada Test',
    type: 'Resident',
    devType: 'access_code',
    deviceNumber: '54321',
    entryCode: '54321',
    timeZones: [0],
    relayMode: 'momentary',
  };
  const masked = maskResident(row);
  assert.strictEqual(masked.deviceNumber, undefined);
  assert.strictEqual(masked.deviceNumberMasked, '••••');
  assert.strictEqual(masked.devType, 'access_code');
  assert.deepStrictEqual(masked.timeZones, [0]);
  assert.strictEqual(masked.relayMode, 'momentary');

  const unmasked = formatSensitiveResident(row);
  assert.strictEqual(unmasked.deviceNumber, '54321');

  const maskedHist = maskHistoryEvent(
    {
      fields: [
        { fieldKey: 'deviceNumber', field: 'Device number', from: '11111', to: '54321' },
        { fieldKey: 'name', field: 'Name', from: 'A', to: 'B' },
        {
          fieldKey: 'customSecret',
          field: 'Arbitrary label',
          secret: true,
          from: 'abc',
          to: 'xyz',
        },
      ],
    },
    { devType: 'access_code' },
  );
  assert.strictEqual(maskedHist.fields?.[0]?.from, '••••');
  assert.strictEqual(maskedHist.fields?.[0]?.to, '••••');
  assert.strictEqual(maskedHist.fields?.[1]?.to, 'B');
  assert.strictEqual(maskedHist.fields?.[2]?.from, '••••');
  assert.strictEqual(maskedHist.fields?.[2]?.to, '••••');

  await withMock1812Api(
    { allowWorkingCopyWrites: false, allowPhysical: false },
    async ({ mcp }) => {
      const defRes = await mcp.callTool({
        name: 'get_resident_details',
        arguments: { directoryCode: '25' },
      });
      assert.ok(!defRes.isError, getToolText(defRes));
      const defJson = JSON.parse(getToolText(defRes)) as {
        entry: Record<string, unknown>;
        recentChanges: Array<{ fields?: Array<{ field: string; from?: string; to?: string }> }>;
      };
      assert.strictEqual(defJson.entry.deviceNumber, undefined);
      assert.strictEqual(defJson.entry.deviceNumberMasked, '••••');
      assert.strictEqual(defJson.recentChanges[0]?.fields?.[0]?.to, '••••');

      const sensRes = await mcp.callTool({
        name: 'get_resident_details',
        arguments: { directoryCode: '25', includeSensitive: true },
      });
      assert.ok(!sensRes.isError, getToolText(sensRes));
      const sensJson = JSON.parse(getToolText(sensRes)) as {
        entry: Record<string, unknown>;
        recentChanges: Array<{ fields?: Array<{ field: string; from?: string; to?: string }> }>;
      };
      assert.strictEqual(sensJson.entry.deviceNumber, '54321');
      assert.strictEqual(sensJson.recentChanges[0]?.fields?.[0]?.to, '54321');
    },
  );
});

test('5-digit generate_safe_entry_code delegates to server /residents/suggest-code', async () => {
  await withMock1812Api(
    { allowWorkingCopyWrites: false, allowPhysical: false },
    async ({ mcp, calls }) => {
      const res = await mcp.callTool({ name: 'generate_safe_entry_code', arguments: {} });
      assert.ok(!res.isError, getToolText(res));
      const json = JSON.parse(getToolText(res)) as {
        phone: string;
        digits: number;
        suggestedEntryCode: string;
      };
      assert.strictEqual(json.phone, '5550181');
      assert.strictEqual(json.digits, 5);
      assert.strictEqual(json.suggestedEntryCode, '58392');
      assert.ok(
        calls.some(
          (c) => c.method === 'GET' && c.url === '/api/gates/5550181/residents/suggest-code',
        ),
      );
    },
  );
});

test('series4e preservation, capability pass-through, liveRelaysUnavailableLabel, rethrowLiveRelayError, and openableRelays', async () => {
  const s4e = normalizeGateInfo(
    syntheticGate({
      phoneNumber: '5550400',
      systemFamily: 'series4e',
      connType: 'im_server_modem',
      openableRelays: [0, 2],
      capabilities: {
        systemFamily: 'series4e',
        liveRelays: false,
        liveRelaysReason: 'family',
        supportsCards: true,
        supportsSecurityLevels: true,
        supportsRelay0: true,
        areaCodeModes: [10, 255],
        supportsOutsideLineDigit: true,
        supportsDownloadStamps: true,
        supportsMemPlus: true,
        serialBauds: [9600],
        localRelays: false,
      },
    }),
  );
  assert.strictEqual(s4e.systemFamily, 'series4e');
  assert.deepStrictEqual(s4e.openableRelays, [0, 2]);
  assert.strictEqual(s4e.capabilities.liveRelaysReason, 'family');
  assert.strictEqual(s4e.capabilities.supportsCards, true);
  assert.strictEqual(s4e.capabilities.supportsSecurityLevels, true);
  assert.strictEqual(s4e.capabilities.supportsMemPlus, true);
  assert.strictEqual(s4e.capabilities.supportsRelay0, true);
  assert.deepStrictEqual(s4e.capabilities.areaCodeModes, [10, 255]);
  assert.strictEqual(s4e.capabilities.supportsOutsideLineDigit, true);
  assert.strictEqual(s4e.capabilities.supportsDownloadStamps, true);
  assert.deepStrictEqual(s4e.capabilities.serialBauds, [9600]);
  assert.strictEqual(s4e.capabilities.localRelays, false);

  const s4eDefault = normalizeGateInfo(
    syntheticGate({
      phoneNumber: '5550401',
      systemFamily: 'series4e',
      connType: 'im_server_modem',
    }),
  );
  assert.strictEqual(s4eDefault.capabilities.supportsApb, false);
  assert.deepStrictEqual(s4eDefault.capabilities.areaCodeModes, [10]);
  assert.strictEqual(s4eDefault.capabilities.supportsOutsideLineDigit, false);
  assert.strictEqual(s4eDefault.capabilities.supportsMemPlus, true);
  assert.strictEqual(s4eDefault.capabilities.localRelays, false);
  assert.deepStrictEqual(s4eDefault.capabilities.serialBauds, [9600, 19200]);

  const s1812 = normalizeGateInfo(
    syntheticGate({ phoneNumber: '5550181', systemFamily: 'series1812' }),
  );
  assert.strictEqual(s1812.capabilities.supportsCards, false);
  assert.strictEqual(s1812.capabilities.supportsSecurityLevels, false);
  assert.strictEqual(s1812.capabilities.supportsRelay0, true);
  assert.deepStrictEqual(s1812.capabilities.serialBauds, [9600, 19200]);

  const s30Default = normalizeGateInfo(
    syntheticGate({ phoneNumber: '5550100', systemFamily: 'series30', connType: 'dks_cellular' }),
  );
  assert.deepStrictEqual(s30Default.capabilities.serialBauds, [9600, 19200]);

  assert.strictEqual(
    liveRelaysUnsupportedMessage('im_server_modem', 'series4e'),
    'Live relay control is not supported on Series 4E gates.',
  );
  assert.strictEqual(
    liveRelaysUnsupportedMessage('im_server_modem', 'series4e', 'connection'),
    'Live relay control is not supported for IM Server Modem connections.',
  );
  assert.strictEqual(
    liveRelaysUnavailableLabel('im_server_modem', 'series4e', 'family'),
    'Not supported on Series 4E',
  );
  assert.strictEqual(
    liveRelaysUnavailableLabel('im_server_modem', 'series4e', 'connection'),
    'Not supported on IM Server Modem',
  );
  assert.strictEqual(
    liveRelaysUnavailableLabel('dks_cellular', 'series30', 'boardRevision'),
    'Not supported on this board revision',
  );
  assert.strictEqual(
    liveRelaysUnavailableLabel('im_server_modem', 'series30', 'connection'),
    'Not supported on IM Server Modem',
  );

  const uncoded409 = new DoorkingApiError(
    'Live relay control is not supported on Series 4E gates.',
    409,
    {},
  );
  assert.throws(
    () => rethrowLiveRelayError(uncoded409),
    (err: unknown) => err === uncoded409,
  );
  const coded409 = new DoorkingApiError('No live relays', 409, { code: 'LIVE_RELAYS_UNAVAILABLE' });
  assert.throws(
    () => rethrowLiveRelayError(coded409),
    (err: unknown) =>
      err instanceof Error &&
      !(err instanceof DoorkingApiError) &&
      err.message === 'No live relays',
  );

  // fetchPendingDiff masks sensitive fields by default while keeping diffHash deterministic.
  const srv = http.createServer((req, res) => {
    res.setHeader('Content-Type', 'application/json');
    if (req.method === 'GET' && req.url === '/api/gates/5550900') {
      res.end(
        JSON.stringify(
          syntheticGate({
            phoneNumber: '5550900',
            systemFamily: 'series30',
            connType: 'network_tcp',
            openableRelays: [0, 2],
          }),
        ),
      );
      return;
    }
    if (req.method === 'GET' && req.url === '/api/gates/5550900/send') {
      const preview: SendPreview = {
        changedBlocks: { 'names.bin': [1] },
        residentCounts: [10],
        diffHash: 'b'.repeat(64),
        sendBlockers: [],
        changes: [
          {
            key: '101',
            label: '101 Ada',
            change: 'changed',
            fields: [
              { fieldKey: 'entryCode', field: 'Entry code', from: '1234', to: '5678' },
              { fieldKey: 'phone', field: 'Phone', from: '5551234', to: '5559876' },
              { fieldKey: 'name', field: 'Name', from: 'Ada', to: 'Ada L' },
            ],
          },
        ],
      };
      res.end(JSON.stringify(preview));
      return;
    }
    res.statusCode = 404;
    res.end(JSON.stringify({ error: 'Not found' }));
  });
  await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', () => resolve()));
  const { port } = srv.address() as AddressInfo;
  const api = new DoorkingApiClient({
    baseUrl: `http://127.0.0.1:${port}`,
    token: 'test',
    defaultGate: '5550900',
  });
  const mcp = createMcpTestClient(() =>
    createDoorkingMcpServer(api, {
      allowRead: true,
      allowWorkingCopyWrites: true,
      allowPhysical: true,
    }),
  );
  try {
    const masked = await fetchPendingDiff(api, '5550900');
    assert.strictEqual(masked.changes[0]?.fields.find((f) => f.field === 'Entry code')?.to, '••••');
    assert.strictEqual(
      masked.changes[0]?.fields.find((f) => f.field === 'Phone')?.to,
      '•••-•••-9876',
    );
    assert.strictEqual(masked.changes[0]?.fields.find((f) => f.field === 'Name')?.to, 'Ada L');

    const unmasked = await fetchPendingDiff(api, '5550900', { includeSensitive: true });
    assert.strictEqual(
      unmasked.changes[0]?.fields.find((f) => f.field === 'Entry code')?.to,
      '5678',
    );
    assert.strictEqual(unmasked.diffHash, masked.diffHash);

    // pulse_gate_relay enforces gate.openableRelays ([0, 2]).
    const blocked = await mcp.callTool({
      name: 'pulse_gate_relay',
      arguments: { relay: 1, reason: 'Not openable test' },
    });
    assert.strictEqual(blocked.isError, true);
    assert.match(getToolText(blocked), /not openable/i);
  } finally {
    await mcp.close();
    srv.closeAllConnections();
    await new Promise<void>((resolve) => srv.close(() => resolve()));
  }
});

test('resident tools enforce 1812 maxRelays bounds and rs232 unavailable copy', async () => {
  await withMock1812Api(
    {
      allowRead: false,
      allowWorkingCopyWrites: false,
      allowPhysical: false,
      grantedRelays: { '5550181': [0, 7, 8] },
    },
    async ({ mcp }) => {
      const listRes = await mcp.callTool({ name: 'list_my_gate_entrances', arguments: {} });
      assert.ok(!listRes.isError, getToolText(listRes));
      const listJson = JSON.parse(getToolText(listRes)) as {
        entrances: Array<{ maxRelays: number; relays: Array<{ relay: number }> }>;
      };
      assert.strictEqual(listJson.entrances[0]?.maxRelays, 8);
      assert.deepStrictEqual(
        listJson.entrances[0]?.relays.map((r) => r.relay),
        [0, 7],
      );

      const openRes = await mcp.callTool({ name: 'open_my_gate', arguments: { relay: 8 } });
      assert.strictEqual(openRes.isError, true);
      assert.match(getToolText(openRes), /0-7/);
    },
    { connType: 'network_tcp' },
  );

  await withMock1812Api(
    {
      allowRead: false,
      allowWorkingCopyWrites: false,
      allowPhysical: false,
      grantedRelays: { '5550181': [0] },
    },
    async ({ mcp }) => {
      const listRes = await mcp.callTool({ name: 'list_my_gate_entrances', arguments: {} });
      assert.ok(!listRes.isError, getToolText(listRes));
      const listJson = JSON.parse(getToolText(listRes)) as {
        entrances: Array<{ status: string; liveRelaysSupported: boolean }>;
      };
      assert.strictEqual(listJson.entrances[0]?.liveRelaysSupported, false);
      assert.strictEqual(listJson.entrances[0]?.status, 'Not supported on RS-232 Direct (1812)');
    },
    { connType: 'rs232' },
  );
});

test('list_my_gate_entrances excludes gates whose granted relays are all outside openableRelays', async () => {
  let statusCalls = 0;
  const srv = http.createServer((req, res) => {
    res.setHeader('Content-Type', 'application/json');
    if (req.method === 'GET' && req.url === '/api/gates') {
      res.end(
        JSON.stringify({
          gates: [
            syntheticGate({
              phoneNumber: '5550901',
              siteName: 'Closed Gate',
              systemFamily: 'series30',
              connType: 'network_tcp',
              openableRelays: [],
            }),
            syntheticGate({
              phoneNumber: '5550902',
              siteName: 'Partial Gate',
              systemFamily: 'series30',
              connType: 'network_tcp',
              openableRelays: [1],
            }),
          ],
        }),
      );
      return;
    }
    if (
      req.method === 'GET' &&
      (req.url === '/api/gates/5550901' || req.url === '/api/gates/5550902')
    ) {
      const phone = req.url.includes('5550901') ? '5550901' : '5550902';
      res.end(
        JSON.stringify(
          syntheticGate({
            phoneNumber: phone,
            siteName: phone,
            systemFamily: 'series30',
            connType: 'network_tcp',
            openableRelays: phone === '5550901' ? [] : [1],
          }),
        ),
      );
      return;
    }
    if (
      req.method === 'GET' &&
      (req.url === '/api/portal/gates/5550901/me' || req.url === '/api/portal/gates/5550902/me')
    ) {
      const phone = req.url.includes('5550901') ? '5550901' : '5550902';
      res.end(
        JSON.stringify({
          gate: syntheticGate({
            phoneNumber: phone,
            siteName: phone,
            systemFamily: 'series30',
            connType: 'network_tcp',
            openableRelays: phone === '5550901' ? [] : [1],
          }),
          unit: { directoryCode: '101', name: 'Ada' },
          portal: {
            buzzEnabled: true,
            requirePasskeyForBuzz: false,
            buzzRelayLabels: [
              { relay: 0, name: 'Main' },
              { relay: 1, name: 'Ped' },
            ],
            allBuzzRelayLabels: [
              { relay: 0, name: 'Main' },
              { relay: 1, name: 'Ped' },
            ],
          },
        }),
      );
      return;
    }
    if (req.method === 'GET' && req.url?.endsWith('/status')) {
      statusCalls += 1;
      res.end(
        JSON.stringify({
          available: true,
          percent: null,
          cooldownSeconds: 0,
          liveRelaysSupported: true,
        }),
      );
      return;
    }
    res.statusCode = 404;
    res.end(JSON.stringify({ error: 'Not found' }));
  });
  const listening = Promise.withResolvers<void>();
  srv.listen(0, '127.0.0.1', () => listening.resolve());
  await listening.promise;
  const { port } = srv.address() as AddressInfo;
  const api = new DoorkingApiClient({ baseUrl: `http://127.0.0.1:${port}`, token: 'test' });
  const mcp = createMcpTestClient(() =>
    createDoorkingMcpServer(api, {
      allowRead: false,
      allowWorkingCopyWrites: false,
      allowPhysical: false,
      grantedRelays: { '5550901': [0], '5550902': [0, 1] },
    }),
  );
  try {
    const listRes = await mcp.callTool({ name: 'list_my_gate_entrances', arguments: {} });
    assert.ok(!listRes.isError, getToolText(listRes));
    const json = JSON.parse(getToolText(listRes)) as {
      entrances: Array<{ phone: string; relays: Array<{ relay: number }> }>;
    };
    assert.deepStrictEqual(
      json.entrances.map((e) => e.phone),
      ['5550902'],
    );
    assert.deepStrictEqual(
      json.entrances[0]?.relays.map((r) => r.relay),
      [1],
    );
    assert.strictEqual(statusCalls, 1, 'must not fetch /status for excluded gate');
  } finally {
    await mcp.close();
    srv.closeAllConnections();
    const closed = Promise.withResolvers<void>();
    srv.close(() => closed.resolve());
    await closed.promise;
  }
});

test('maskHistoryEvent and get_change_history mask deviceNumber strictly via fieldKey / devType', async () => {
  const withoutDevType = maskHistoryEvent({
    fields: [
      { fieldKey: 'deviceNumber', field: 'Device number', from: '12345', to: '67890' },
      { fieldKey: 'entryCode', field: 'Entry code', from: '12345', to: '67890' },
    ],
  });
  assert.deepStrictEqual(withoutDevType.fields, [
    { fieldKey: 'deviceNumber', field: 'Device number', from: '••••', to: '••••' },
    { fieldKey: 'entryCode', field: 'Entry code', from: '••••', to: '••••' },
  ]);

  const transmitterDiff = maskHistoryEvent({
    fields: [
      { fieldKey: 'deviceNumber', field: 'Device number', from: '10001', to: '10002' },
      { fieldKey: 'entryCode', field: 'Entry code', from: '', to: '' },
    ],
  });
  assert.strictEqual(transmitterDiff.fields?.[0]?.from, '10001');
  assert.strictEqual(transmitterDiff.fields?.[0]?.to, '10002');

  // Display label alone without fieldKey or secret does NOT trigger masking.
  const labelOnly = maskHistoryEvent({
    fields: [{ field: 'Entry code', from: '12345', to: '67890' }],
  });
  assert.strictEqual(labelOnly.fields?.[0]?.to, '67890');

  const api = http.createServer((req, res) => {
    const send = (status: number, payload: unknown) => {
      res.writeHead(status, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(payload));
    };
    if (req.method === 'GET' && req.url === '/api/gates') {
      return send(200, {
        gates: [
          syntheticGate({
            phoneNumber: '5550181',
            siteName: '1812 Gate',
            systemFamily: 'series1812',
          }),
        ],
      });
    }
    if (req.method === 'GET' && req.url === '/api/gates/5550181/history') {
      return send(200, {
        events: [
          {
            id: 'h-1812-code',
            time: '2026-12-19T00:00:00Z',
            user: 'admin',
            action: 'resident-edit',
            summary: 'Changed access code',
            details: [
              {
                key: '25',
                label: '25 Ada Test',
                change: 'changed',
                fields: [
                  { fieldKey: 'deviceNumber', field: 'Device number', from: '12345', to: '67890' },
                  { fieldKey: 'entryCode', field: 'Entry code', from: '12345', to: '67890' },
                ],
              },
              {
                key: '26',
                label: '26 Bob Tx',
                change: 'changed',
                fields: [
                  { fieldKey: 'deviceNumber', field: 'Device number', from: '77001', to: '77002' },
                  { fieldKey: 'name', field: 'Name', from: 'Bob Old', to: 'Bob Tx' },
                ],
              },
            ],
          },
        ],
      });
    }
    return send(404, { error: `Unhandled ${req.method} ${req.url}` });
  });
  await new Promise<void>((resolve) => api.listen(0, '127.0.0.1', resolve));
  const port = (api.address() as AddressInfo).port;
  const client = new DoorkingApiClient({ baseUrl: `http://127.0.0.1:${port}`, token: 'test-key' });
  const mcp = createMcpTestClient(() =>
    createDoorkingMcpServer(client, {
      allowRead: true,
      allowWorkingCopyWrites: false,
      allowPhysical: false,
    }),
  );
  try {
    const histRes = await mcp.callTool({ name: 'get_change_history', arguments: {} });
    assert.ok(!histRes.isError, getToolText(histRes));
    const histJson = JSON.parse(getToolText(histRes)) as {
      events: Array<{
        details: Array<{
          fields: Array<{ fieldKey?: string; field: string; from?: string; to?: string }>;
        }>;
      }>;
    };
    assert.deepStrictEqual(histJson.events[0]?.details[0]?.fields, [
      { fieldKey: 'deviceNumber', field: 'Device number', from: '••••', to: '••••' },
      { fieldKey: 'entryCode', field: 'Entry code', from: '••••', to: '••••' },
    ]);
    assert.deepStrictEqual(histJson.events[0]?.details[1]?.fields, [
      { fieldKey: 'deviceNumber', field: 'Device number', from: '77001', to: '77002' },
      { fieldKey: 'name', field: 'Name', from: 'Bob Old', to: 'Bob Tx' },
    ]);
  } finally {
    await mcp.close();
    api.closeAllConnections();
    await new Promise<void>((resolve) => api.close(() => resolve()));
  }
});

test('search_directory matches deviceNumber only for non-access_code rows', async () => {
  const rows: ResidentRow[] = [
    {
      directoryCode: '25',
      name: 'Ada Code',
      type: 'Resident',
      hidden: false,
      areaCode: '',
      areaCodeIndex: null,
      phone: '',
      entryCode: '54321',
      securityLevel: '',
      elevatorRef: '',
      floor: '',
      cards: [],
      devType: 'access_code',
      deviceNumber: '54321',
    },
    {
      directoryCode: '26',
      name: 'Bob Tx',
      type: 'Resident',
      hidden: false,
      areaCode: '',
      areaCodeIndex: null,
      phone: '',
      entryCode: '',
      securityLevel: '',
      elevatorRef: '',
      floor: '',
      cards: [],
      devType: 'transmitter',
      deviceNumber: '77889',
    },
  ];
  const api = http.createServer((req, res) => {
    const send = (status: number, payload: unknown) => {
      res.writeHead(status, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(payload));
    };
    if (req.method === 'GET' && req.url === '/api/gates') {
      return send(200, {
        gates: [
          syntheticGate({
            phoneNumber: '5550181',
            siteName: '1812 Gate',
            systemFamily: 'series1812',
          }),
        ],
      });
    }
    if (req.method === 'GET' && req.url === '/api/gates/5550181/residents') {
      return send(200, { rows, emptyCodes: [], dirDigits: 2 });
    }
    return send(404, { error: `Unhandled ${req.method} ${req.url}` });
  });
  await new Promise<void>((resolve) => api.listen(0, '127.0.0.1', resolve));
  const port = (api.address() as AddressInfo).port;
  const client = new DoorkingApiClient({ baseUrl: `http://127.0.0.1:${port}`, token: 'test-key' });
  const mcp = createMcpTestClient(() =>
    createDoorkingMcpServer(client, {
      allowRead: true,
      allowWorkingCopyWrites: false,
      allowPhysical: false,
    }),
  );
  try {
    const txRes = await mcp.callTool({ name: 'search_directory', arguments: { query: '77889' } });
    assert.ok(!txRes.isError, getToolText(txRes));
    const txJson = JSON.parse(getToolText(txRes)) as {
      totalMatches: number;
      entries: Array<{ directoryCode: string }>;
    };
    assert.strictEqual(txJson.totalMatches, 1);
    assert.strictEqual(txJson.entries[0]?.directoryCode, '26');

    const codeRes = await mcp.callTool({ name: 'search_directory', arguments: { query: '54321' } });
    assert.ok(!codeRes.isError, getToolText(codeRes));
    const codeJson = JSON.parse(getToolText(codeRes)) as { totalMatches: number };
    assert.strictEqual(codeJson.totalMatches, 0);
  } finally {
    await mcp.close();
    api.closeAllConnections();
    await new Promise<void>((resolve) => api.close(() => resolve()));
  }
});

test('maskHistoryEvent masks access_code:* on Flash code and Device filter diffs', () => {
  const masked = maskHistoryEvent({
    details: [
      {
        fields: [
          { field: 'Flash code 1 device', from: 'access_code:12345', to: 'access_code:67890' },
          { field: 'Device filter 1', from: 'access_code:11111', to: 'access_code:22222' },
          { field: 'Flash code 2 device', from: 'card:12345', to: 'card:67890' },
          { field: 'Device filter 2', from: 'transmitter:11111', to: 'transmitter:22222' },
        ],
      },
    ],
  });
  assert.deepStrictEqual(masked.details?.[0]?.fields, [
    { field: 'Flash code 1 device', from: 'access_code:••••', to: 'access_code:••••' },
    { field: 'Device filter 1', from: 'access_code:••••', to: 'access_code:••••' },
    { field: 'Flash code 2 device', from: 'card:12345', to: 'card:67890' },
    { field: 'Device filter 2', from: 'transmitter:11111', to: 'transmitter:22222' },
  ]);
});

test('list_portal_requests masks payload phone and entryCode unless includeSensitive is true', async () => {
  const api = http.createServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    if (req.url === '/api/gates') {
      res.end(
        JSON.stringify({
          gates: [syntheticGate({ phoneNumber: '5550100', siteName: 'Main', role: 'admin' })],
        }),
      );
      return;
    }
    if (req.url === '/api/gates/5550100/resident-requests') {
      res.end(
        JSON.stringify({
          requests: [
            {
              id: 1,
              status: 'pending',
              kind: 'phone',
              payload: { phone: '5551234567', entryCode: '9876', note: 'new cell' },
            },
            {
              id: 2,
              status: 'pending',
              kind: 'phone',
              payload: { areaCode: '214', phone: '5550199', note: 'split phone' },
            },
          ],
        }),
      );
      return;
    }
    res.end('{}');
  });
  await new Promise<void>((resolve) => api.listen(0, '127.0.0.1', resolve));
  const port = (api.address() as AddressInfo).port;
  const client = new DoorkingApiClient({ baseUrl: `http://127.0.0.1:${port}`, token: 'dks_test' });
  const mcp = createMcpTestClient(() =>
    createDoorkingMcpServer(client, {
      allowRead: true,
      allowWorkingCopyWrites: false,
      allowPhysical: false,
    }),
  );
  try {
    const maskedRes = await mcp.callTool({
      name: 'list_portal_requests',
      arguments: { phone: '5550100' },
    });
    assert.ok(!maskedRes.isError, getToolText(maskedRes));
    const masked = JSON.parse(getToolText(maskedRes)) as {
      requests: Array<{ payload: Record<string, unknown> }>;
    };
    assert.strictEqual(masked.requests[0]?.payload.phone, '•••-•••-4567');
    assert.strictEqual(masked.requests[0]?.payload.entryCode, '••••');
    assert.strictEqual(masked.requests[0]?.payload.note, 'new cell');
    assert.strictEqual(masked.requests[1]?.payload.phone, '•••-•••-0199');
    assert.strictEqual('areaCode' in (masked.requests[1]?.payload ?? {}), false);
    assert.strictEqual(masked.requests[1]?.payload.note, 'split phone');

    const rawRes = await mcp.callTool({
      name: 'list_portal_requests',
      arguments: { phone: '5550100', includeSensitive: true },
    });
    assert.ok(!rawRes.isError, getToolText(rawRes));
    const raw = JSON.parse(getToolText(rawRes)) as {
      requests: Array<{ payload: Record<string, unknown> }>;
    };
    assert.strictEqual(raw.requests[0]?.payload.phone, '5551234567');
    assert.strictEqual(raw.requests[0]?.payload.entryCode, '9876');
    assert.strictEqual(raw.requests[1]?.payload.areaCode, '214');
    assert.strictEqual(raw.requests[1]?.payload.phone, '5550199');
  } finally {
    await mcp.close();
    api.closeAllConnections();
    await new Promise<void>((resolve) => api.close(() => resolve()));
  }
});

test('search_directory matches only masked phone/entryCode values; query_transactions forwards query, masks entryCode, and preserves nextCursor', async () => {
  const seenDataUrls: string[] = [];
  const api = http.createServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    if (req.url === '/api/gates') {
      res.end(
        JSON.stringify({
          gates: [syntheticGate({ phoneNumber: '5550100', siteName: 'Main', role: 'admin' })],
        }),
      );
      return;
    }
    if (req.url === '/api/gates/5550100/residents') {
      res.end(
        JSON.stringify({
          rows: [
            {
              directoryCode: '101',
              name: 'Alice',
              type: 'Resident',
              areaCode: '555',
              phone: '8675309',
              entryCode: '4321',
            },
          ],
        }),
      );
      return;
    }
    if (req.url?.startsWith('/api/gates/5550100/data')) {
      seenDataUrls.push(req.url);
      res.end(
        JSON.stringify({
          transactions: {
            updated: '2026-12-19T00:00:00Z',
            rows: [
              {
                ts: 1,
                date: '2026-12-19',
                time: '12:00:00',
                minute: '20261219-1200',
                eventType: 'Entry Code',
                access: 'Admit',
                name: 'Alice',
                directoryCode: '101',
                lookup: 'entryCode',
                number: '4321',
              },
            ],
            next: 99,
          },
        }),
      );
      return;
    }
    res.end('{}');
  });
  await new Promise<void>((resolve) => api.listen(0, '127.0.0.1', resolve));
  const port = (api.address() as AddressInfo).port;
  const client = new DoorkingApiClient({ baseUrl: `http://127.0.0.1:${port}`, token: 'dks_test' });
  const mcp = createMcpTestClient(() =>
    createDoorkingMcpServer(client, {
      allowRead: true,
      allowWorkingCopyWrites: false,
      allowPhysical: false,
    }),
  );
  try {
    // Raw hidden phone prefix digits must NOT match.
    const prefixRes = await mcp.callTool({
      name: 'search_directory',
      arguments: { phone: '5550100', query: '867' },
    });
    assert.ok(!prefixRes.isError, getToolText(prefixRes));
    assert.strictEqual(
      (JSON.parse(getToolText(prefixRes)) as { totalMatches: number }).totalMatches,
      0,
    );

    // Visible masked last 4 digits DO match.
    const last4Res = await mcp.callTool({
      name: 'search_directory',
      arguments: { phone: '5550100', query: '5309' },
    });
    assert.ok(!last4Res.isError, getToolText(last4Res));
    assert.strictEqual(
      (JSON.parse(getToolText(last4Res)) as { totalMatches: number }).totalMatches,
      1,
    );

    // query is forwarded to GET G/data; server rows are returned without client-side dropping, with entryCode masked and nextCursor intact.
    const txRes = await mcp.callTool({
      name: 'query_transactions',
      arguments: { phone: '5550100', query: '4321' },
    });
    assert.ok(!txRes.isError, getToolText(txRes));
    const txJson = JSON.parse(getToolText(txRes)) as {
      hasMore: boolean;
      nextCursor: number | null;
      rows: Array<{ number: string }>;
    };
    const firstDataUrl = seenDataUrls[0];
    assert.ok(firstDataUrl);
    assert.strictEqual(new URL(firstDataUrl, 'http://127.0.0.1').searchParams.get('query'), '4321');
    assert.strictEqual(txJson.rows.length, 1);
    assert.strictEqual(txJson.rows[0]?.number, '••••');
    assert.strictEqual(txJson.hasMore, true);
    assert.strictEqual(txJson.nextCursor, 99);
  } finally {
    await mcp.close();
    api.closeAllConnections();
    await new Promise<void>((resolve) => api.close(() => resolve()));
  }
});

test('pulse_gate_relay forwards trimmed reason in PUT /relays body', async () => {
  await withMockApi(
    { allowWorkingCopyWrites: false, allowPhysical: true },
    async ({ mcp, state }) => {
      const res = await mcp.callTool({
        name: 'pulse_gate_relay',
        arguments: {
          phone: '5550100',
          relay: 0,
          state: 'open',
          holdMinutes: 2,
          reason: '  Delivery truck arrival  ',
        },
      });
      assert.ok(!res.isError, getToolText(res));
      const putCall = state.calls.find((c) => c.method === 'PUT' && c.url.endsWith('/relays'));
      assert.ok(putCall, 'expected PUT /relays call');
      assert.deepStrictEqual(putCall.body, {
        '0': true,
        holdMinutes: 2,
        reason: 'Delivery truck arrival',
      });
    },
  );
});

test('fetchPendingDiff distinguishes NO_PENDING_CHANGES from send-blocker 409s', async () => {
  const cases: Array<{
    status: number;
    body: Record<string, unknown>;
    expectedHasPending: boolean;
    expectedBlocked?: boolean;
    expectedBlockCode?: string;
  }> = [
    {
      status: 409,
      body: { error: 'The working copy has no changes to send.', code: 'NO_PENDING_CHANGES' },
      expectedHasPending: false,
    },
    {
      status: 409,
      body: { error: 'The working copy has no changes to send.' },
      expectedHasPending: true,
      expectedBlocked: true,
    },
    {
      status: 409,
      body: { error: 'Fix duplicate entry codes before sending.', code: 'SEND_BLOCKED_DUPLICATES' },
      expectedHasPending: true,
      expectedBlocked: true,
      expectedBlockCode: 'SEND_BLOCKED_DUPLICATES',
    },
    {
      status: 409,
      body: { error: 'Resolve conflicts first.', code: 'SEND_BLOCKED_CONFLICTS' },
      expectedHasPending: true,
      expectedBlocked: true,
      expectedBlockCode: 'SEND_BLOCKED_CONFLICTS',
    },
    {
      status: 409,
      body: { error: 'Missing cached files.', code: 'SEND_BLOCKED_MISSING_FILES' },
      expectedHasPending: false,
      expectedBlocked: true,
      expectedBlockCode: 'SEND_BLOCKED_MISSING_FILES',
    },
    {
      status: 409,
      body: { error: 'Profile mismatch.', code: 'SEND_BLOCKED_PROFILE' },
      expectedHasPending: true,
      expectedBlocked: true,
      expectedBlockCode: 'SEND_BLOCKED_PROFILE',
    },
  ];
  for (const tc of cases) {
    const api = http.createServer((_req, res) => {
      res.writeHead(tc.status, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(tc.body));
    });
    await new Promise<void>((resolve) => api.listen(0, '127.0.0.1', resolve));
    const port = (api.address() as AddressInfo).port;
    const client = new DoorkingApiClient({
      baseUrl: `http://127.0.0.1:${port}`,
      token: 'dks_test',
    });
    try {
      const diff = await fetchPendingDiff(client, '5550100');
      assert.strictEqual(diff.hasPendingChanges, tc.expectedHasPending, JSON.stringify(tc.body));
      assert.strictEqual(diff.blocked, tc.expectedBlocked, JSON.stringify(tc.body));
      assert.strictEqual(diff.blockCode, tc.expectedBlockCode, JSON.stringify(tc.body));
      assert.strictEqual(diff.diffHash, null);
      assert.strictEqual(diff.message, tc.body.error);
    } finally {
      await new Promise<void>((resolve) => api.close(() => resolve()));
    }
  }
});

test('rethrowLiveRelayError matches LIVE_RELAYS_UNAVAILABLE code first', () => {
  const errWithCode = new DoorkingApiError('Board unavailable right now.', 409, {
    error: 'Board unavailable right now.',
    code: 'LIVE_RELAYS_UNAVAILABLE',
    reason: 'connection',
  });
  assert.strictEqual(errWithCode.code, 'LIVE_RELAYS_UNAVAILABLE');
  assert.throws(
    () => rethrowLiveRelayError(errWithCode),
    (thrown: unknown) =>
      thrown instanceof Error &&
      !(thrown instanceof DoorkingApiError) &&
      thrown.message === 'Board unavailable right now.',
  );

  const unrelated409 = new DoorkingApiError('Fix duplicate entry codes before sending.', 409, {
    error: 'Fix duplicate entry codes before sending.',
    code: 'SEND_BLOCKED_DUPLICATES',
  });
  assert.throws(
    () => rethrowLiveRelayError(unrelated409),
    (thrown: unknown) => thrown === unrelated409,
  );
});

test('gate-summary resource normalizes gate metadata and strips link targets', async () => {
  await withMockApi(
    { allowWorkingCopyWrites: false, allowPhysical: false },
    async ({ mcp }) => {
      const res = await mcp.readResource({ uri: 'doorking://gates/5550100/summary' });
      const text = (res.contents[0] as { text: string }).text;
      const summary = JSON.parse(text) as { gate: Record<string, unknown> };
      assert.strictEqual(summary.gate.connType, 'network_tcp');
      assert.strictEqual(summary.gate.connTypeLabel, 'Network (TCP)');
      assert.strictEqual(summary.gate.systemFamily, 'series30');
      assert.strictEqual('netHost' in summary.gate, false);
      assert.strictEqual('netPort' in summary.gate, false);
      assert.strictEqual('dksPhone' in summary.gate, false);
    },
    { directGate: 'network_tcp' },
  );
});

test('MCP tool HTTP routes match API MCP_SCOPE_ROUTES contract', (t) => {
  const requestsPath = path.resolve(import.meta.dirname, '../../api/web/requests.ts');
  if (!fs.existsSync(requestsPath)) {
    if (process.env.CI) {
      assert.fail(`expected sibling API route contract file at ${requestsPath} in CI`);
    }
    t.skip('api/web/requests.ts not present in standalone checkout');
    return;
  }
  const src = fs.readFileSync(requestsPath, 'utf8');
  const alwaysAllowed = new Set<string>();
  const alwaysMatch = /const\s+MCP_ALWAYS_ALLOWED\s*=\s*new\s+Set\(\[([\s\S]*?)\]\)/.exec(src);
  if (alwaysMatch?.[1]) {
    for (const m of alwaysMatch[1].matchAll(/['"`]([^'"`]+)['"`]/g)) {
      if (m[1]) alwaysAllowed.add(m[1]);
    }
  }
  const scopeBlock = /const\s+MCP_SCOPE_ROUTES[^=]*=\s*\{([\s\S]*?)\n\};/.exec(src);
  assert.ok(scopeBlock?.[1], 'expected MCP_SCOPE_ROUTES in api/web/requests.ts');
  const scopeRoutes = new Map<string, Set<string>>();
  for (const sm of scopeBlock[1].matchAll(
    /['"](doorking:[^'"]+)['"]\s*:\s*new\s+Set\(\[([\s\S]*?)\]\)/g,
  )) {
    const scope = sm[1];
    const body = sm[2];
    if (!scope || !body) continue;
    const routes = new Set<string>();
    for (const m of body.matchAll(/[`'"](GET|POST|PUT|PATCH|DELETE)\s+([^`'"]+)[`'"]/g)) {
      const method = m[1];
      const pattern = (m[2] ?? '')
        .replace(/\$\{G\}/g, '/api/gates/:phone')
        .replace(/\$\{P\}/g, '/api/portal/gates/:phone');
      routes.add(`${method} ${pattern}`);
    }
    scopeRoutes.set(scope, routes);
  }

  const readRoutes = scopeRoutes.get('doorking:read') ?? new Set<string>();
  const routesByCapability: Array<{
    capability: 'read' | 'stage' | 'physical' | 'portal';
    scope: string;
    allowReadFallback: boolean;
    routes: string[];
  }> = [
    {
      capability: 'read',
      scope: 'doorking:read',
      allowReadFallback: false,
      routes: [
        'GET /api/gates',
        'GET /api/gates/:phone',
        'GET /api/gates/:phone/residents',
        'GET /api/gates/:phone/residents/suggest-code',
        'GET /api/gates/:phone/residents/:code',
        'GET /api/gates/:phone/residents/:code/history',
        'GET /api/gates/:phone/data',
        'GET /api/gates/:phone/job',
        'GET /api/gates/:phone/settings',
        'GET /api/gates/:phone/prefs',
        'GET /api/gates/:phone/audit',
        'GET /api/gates/:phone/history',
        'GET /api/gates/:phone/pull-archive',
        'GET /api/gates/:phone/schedules',
        'GET /api/gates/:phone/relays',
        'GET /api/gates/:phone/send',
        'GET /api/gates/:phone/working-copy',
        'GET /api/gates/:phone/snapshots',
        'GET /api/gates/:phone/resident-requests',
        'GET /api/gates/:phone/bridges',
      ],
    },
    {
      capability: 'stage',
      scope: 'doorking:stage',
      allowReadFallback: true,
      routes: [
        'POST /api/gates/:phone/pull',
        'POST /api/gates/:phone/residents',
        'PUT /api/gates/:phone/residents/:code',
        'DELETE /api/gates/:phone/residents/:code',
        'PUT /api/gates/:phone/residents/:code/note',
        'PUT /api/gates/:phone/settings',
        'PUT /api/gates/:phone/prefs',
        'DELETE /api/gates/:phone/working-copy',
        'POST /api/gates/:phone/resident-requests/:id/review',
      ],
    },
    {
      capability: 'physical',
      scope: 'doorking:physical',
      allowReadFallback: true,
      routes: ['POST /api/gates/:phone/send', 'PUT /api/gates/:phone/relays'],
    },
    {
      capability: 'portal',
      scope: 'doorking:portal',
      allowReadFallback: false,
      routes: [
        'GET /api/portal/gates/:phone/me',
        'GET /api/portal/gates/:phone/status',
        'GET /api/portal/gates/:phone/activity',
        'POST /api/portal/gates/:phone/buzz',
      ],
    },
  ];
  for (const { capability, scope, allowReadFallback, routes } of routesByCapability) {
    const allowed = scopeRoutes.get(scope);
    assert.ok(allowed, `expected scope ${scope} in API MCP_SCOPE_ROUTES`);
    for (const route of routes) {
      const ok: boolean =
        allowed.has(route) ||
        alwaysAllowed.has(route) ||
        (allowReadFallback && readRoutes.has(route));
      assert.ok(
        ok,
        `Capability "${capability}" route not allowed under "${scope}"${allowReadFallback ? ' / doorking:read' : ''} / MCP_ALWAYS_ALLOWED: ${route}`,
      );
    }
  }
});

test('normalizeGateInfo sets systemFamilyLabel and preserves explicit false flags and missing supportsMemPlus', async () => {
  assert.strictEqual(systemFamilyLabel('series30'), 'Series 30');
  assert.strictEqual(systemFamilyLabel('series4e'), 'Series 4E (1803PC/1815/1817/1818)');
  assert.strictEqual(systemFamilyLabel('series1812'), 'Series 1812');

  const s30 = normalizeGateInfo(
    syntheticGate({
      phoneNumber: '5550101',
      systemFamily: 'series30',
      connType: 'network_tcp',
      boardModel: '1835',
      boardRevision: 'B',
      memPlus: 'N',
      capabilities: {
        liveRelays: false,
        liveRelaysReason: 'boardRevision',
        supportsCards: false,
        supportsSecurityLevels: false,
        supportsRelay0: false,
        supportsOutsideLineDigit: false,
        supportsDownloadStamps: false,
        localRelays: false,
        writesEnabled: false,
      },
    }),
  );
  assert.strictEqual(s30.systemFamilyLabel, 'Series 30');
  assert.strictEqual(s30.boardModel, '1835');
  assert.strictEqual(s30.boardRevision, 'B');
  assert.strictEqual(s30.memPlus, 'N');
  assert.strictEqual(s30.capabilities.liveRelays, false);
  assert.strictEqual(s30.capabilities.liveRelaysReason, 'boardRevision');
  assert.strictEqual(s30.capabilities.supportsCards, false);
  assert.strictEqual(s30.capabilities.supportsSecurityLevels, false);
  assert.strictEqual(s30.capabilities.supportsRelay0, false);
  assert.strictEqual(s30.capabilities.supportsOutsideLineDigit, false);
  assert.strictEqual(s30.capabilities.supportsDownloadStamps, false);
  assert.strictEqual(s30.capabilities.supportsMemPlus, false);
  assert.strictEqual(s30.capabilities.localRelays, false);
  assert.strictEqual(s30.capabilities.writesEnabled, false);

  const s4eMissingMemPlus = normalizeGateInfo(
    syntheticGate({
      phoneNumber: '5550402',
      systemFamily: 'series4e',
      connType: 'im_server_modem',
      capabilities: { liveRelays: false, liveRelaysReason: 'family', supportsMemPlus: false },
    }),
  );
  assert.strictEqual(s4eMissingMemPlus.systemFamilyLabel, 'Series 4E (1803PC/1815/1817/1818)');
  assert.strictEqual(s4eMissingMemPlus.capabilities.supportsMemPlus, false);

  const s1812 = normalizeGateInfo(
    syntheticGate({ phoneNumber: '5551812', systemFamily: 'series1812' }),
  );
  assert.strictEqual(s1812.systemFamilyLabel, 'Series 1812');
  assert.strictEqual(s1812.capabilities.supportsMemPlus, false);

  // Verify list_gates returns systemFamilyLabel and profile fields over MCP.
  const srv = http.createServer((req, res) => {
    res.setHeader('Content-Type', 'application/json');
    if (req.method === 'GET' && req.url === '/api/gates') {
      res.end(
        JSON.stringify({
          gates: [
            syntheticGate({
              phoneNumber: '5550101',
              siteName: 'S30',
              systemFamily: 'series30',
              boardModel: '1835',
              boardRevision: 'B',
              memPlus: 'Y',
              capabilities: { liveRelays: false, liveRelaysReason: 'boardRevision' },
            }),
            syntheticGate({
              phoneNumber: '5550402',
              siteName: 'S4E',
              systemFamily: 'series4e',
              connType: 'im_server_modem',
              boardModel: '1815',
              capabilities: { liveRelays: false, liveRelaysReason: 'family' },
            }),
            syntheticGate({
              phoneNumber: '5551812',
              siteName: 'S1812',
              systemFamily: 'series1812',
              connType: 'dks_cellular',
              capabilities: { liveRelays: true },
            }),
          ],
        }),
      );
      return;
    }
    res.statusCode = 404;
    res.end(JSON.stringify({ error: 'Not found' }));
  });
  const listenDone = Promise.withResolvers<void>();
  srv.listen(0, '127.0.0.1', () => listenDone.resolve());
  await listenDone.promise;
  const addr = srv.address();
  assert.ok(addr && typeof addr === 'object');
  const api = new DoorkingApiClient({
    baseUrl: `http://127.0.0.1:${addr.port}`,
    token: 'dks_test',
  });
  const mcp = createMcpTestClient(() =>
    createDoorkingMcpServer(api, {
      allowRead: true,
      allowWorkingCopyWrites: false,
      allowPhysical: false,
    }),
  );
  try {
    const res = await mcp.callTool({ name: 'list_gates', arguments: {} });
    assert.ok(!res.isError, getToolText(res));
    const data = JSON.parse(getToolText(res)) as { gates: Array<Record<string, unknown>> };
    assert.strictEqual(data.gates[0]?.systemFamilyLabel, 'Series 30');
    assert.strictEqual(data.gates[0]?.boardModel, '1835');
    assert.strictEqual(data.gates[0]?.boardRevision, 'B');
    assert.strictEqual(data.gates[0]?.memPlus, 'Y');
    assert.strictEqual(data.gates[1]?.systemFamilyLabel, 'Series 4E (1803PC/1815/1817/1818)');
    assert.strictEqual(data.gates[2]?.systemFamilyLabel, 'Series 1812');
  } finally {
    await mcp.close();
    srv.closeAllConnections();
    const closeDone = Promise.withResolvers<void>();
    srv.close(() => closeDone.resolve());
    await closeDone.promise;
  }
});

test('liveRelaysUnsupportedMessage covers boardRevision (staff vs resident), family, and connection', () => {
  const staffRev = liveRelaysUnsupportedMessage('network_tcp', 'series30', 'boardRevision', 'B');
  assert.match(staffRev, /board revision B/i);
  assert.match(staffRev, /Gate connection in System Settings/i);

  const residentRev = liveRelaysUnsupportedMessage('network_tcp', 'series30', 'boardRevision');
  assert.strictEqual(residentRev, BOARD_REVISION_LIVE_RELAYS_UNAVAILABLE_RESIDENT);
  assert.doesNotMatch(residentRev, /revision [A-Z]/i);
  assert.doesNotMatch(residentRev, /System Settings/i);

  const residentRevNull = liveRelaysUnsupportedMessage(
    'network_tcp',
    'series30',
    'boardRevision',
    null,
  );
  assert.strictEqual(residentRevNull, BOARD_REVISION_LIVE_RELAYS_UNAVAILABLE_RESIDENT);

  assert.strictEqual(
    liveRelaysUnsupportedMessage('im_server_modem', 'series4e', 'family'),
    'Live relay control is not supported on Series 4E gates.',
  );
  assert.strictEqual(
    liveRelaysUnsupportedMessage('dks_cellular', 'series30', 'family'),
    'Live relay control is not supported on Series 30 gates.',
  );
  assert.strictEqual(
    liveRelaysUnsupportedMessage('im_server_modem', 'series30', 'connection'),
    LIVE_RELAYS_UNSUPPORTED,
  );
  assert.strictEqual(
    liveRelaysUnsupportedMessage('local_serial', 'series30', 'connection'),
    LOCAL_SERIAL_LIVE_RELAYS_UNSUPPORTED,
  );
  assert.strictEqual(
    liveRelaysUnsupportedMessage('rs232', 'series1812', 'connection'),
    RS232_1812_LIVE_RELAYS_UNSUPPORTED,
  );
  assert.strictEqual(
    liveRelaysUnsupportedMessage('local_serial', 'series1812', 'connection'),
    LOCAL_SERIAL_1812_LIVE_RELAYS_UNSUPPORTED,
  );
});

test('pulse_gate_relay allows release on boardRevision while blocking open and resident never leaks revision', async () => {
  const calls: Array<{ method: string; url: string; body: unknown }> = [];
  const srv = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer) => chunks.push(chunk));
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      const body = raw ? (JSON.parse(raw) as unknown) : undefined;
      calls.push({ method: req.method || '', url: req.url || '', body });
      res.setHeader('Content-Type', 'application/json');
      if (req.method === 'GET' && req.url === '/api/gates') {
        res.end(
          JSON.stringify({
            gates: [
              syntheticGate({
                phoneNumber: '5550105',
                siteName: 'Rev B Gate',
                systemFamily: 'series30',
                connType: 'network_tcp',
                boardModel: '1835',
                boardRevision: 'B',
                capabilities: {
                  liveRelays: false,
                  liveRelaysReason: 'boardRevision',
                  maxRelays: 19,
                },
              }),
            ],
          }),
        );
        return;
      }
      if (req.method === 'GET' && req.url === '/api/gates/5550105') {
        res.end(
          JSON.stringify(
            syntheticGate({
              phoneNumber: '5550105',
              siteName: 'Rev B Gate',
              systemFamily: 'series30',
              connType: 'network_tcp',
              boardModel: '1835',
              boardRevision: 'B',
              capabilities: { liveRelays: false, liveRelaysReason: 'boardRevision', maxRelays: 19 },
            }),
          ),
        );
        return;
      }
      if (req.method === 'PUT' && req.url === '/api/gates/5550105/relays') {
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      if (req.method === 'GET' && req.url === '/api/portal/gates/5550105/me') {
        res.end(
          JSON.stringify({
            gate: {
              phoneNumber: '5550105',
              siteName: 'Rev B Gate',
              systemFamily: 'series30',
              connType: 'network_tcp',
              boardRevision: 'B',
              capabilities: { liveRelays: false, liveRelaysReason: 'boardRevision', maxRelays: 19 },
            },
            unit: { directoryCode: '101', name: 'Ada' },
            portal: {
              buzzEnabled: true,
              requirePasskeyForBuzz: false,
              buzzRelayLabels: [{ relay: 0, name: 'Entry' }],
            },
          }),
        );
        return;
      }
      res.statusCode = 404;
      res.end(JSON.stringify({ error: 'Not found' }));
    });
  });
  const listenDone = Promise.withResolvers<void>();
  srv.listen(0, '127.0.0.1', () => listenDone.resolve());
  await listenDone.promise;
  const addr = srv.address();
  assert.ok(addr && typeof addr === 'object');
  const api = new DoorkingApiClient({
    baseUrl: `http://127.0.0.1:${addr.port}`,
    token: 'dks_test',
    defaultGate: '5550105',
  });

  const staffMcp = createMcpTestClient(() =>
    createDoorkingMcpServer(api, {
      allowRead: true,
      allowWorkingCopyWrites: false,
      allowPhysical: true,
    }),
  );
  const resMcp = createMcpTestClient(() =>
    createDoorkingMcpServer(api, {
      allowRead: false,
      allowWorkingCopyWrites: false,
      allowPhysical: false,
      grantedRelays: { '5550105': [0] },
    }),
  );

  try {
    const openRes = await staffMcp.callTool({
      name: 'pulse_gate_relay',
      arguments: { phone: '5550105', relay: 0, state: 'open', holdMinutes: 1, reason: 'Try open' },
    });
    assert.strictEqual(openRes.isError, true);
    assert.match(getToolText(openRes), /board revision B/i);
    assert.match(getToolText(openRes), /System Settings/i);
    assert.strictEqual(
      calls.some((c) => c.method === 'PUT' && c.url.endsWith('/relays')),
      false,
    );

    const statusRes = await staffMcp.callTool({
      name: 'get_relay_status',
      arguments: { phone: '5550105' },
    });
    assert.strictEqual(statusRes.isError, true);
    assert.match(getToolText(statusRes), /board revision B/i);

    const releaseRes = await staffMcp.callTool({
      name: 'pulse_gate_relay',
      arguments: { phone: '5550105', relay: 0, state: 'release', reason: 'Emergency close' },
    });
    assert.ok(!releaseRes.isError, getToolText(releaseRes));
    const putCall = calls.find((c) => c.method === 'PUT' && c.url.endsWith('/relays'));
    assert.ok(putCall, 'expected release to reach server PUT /relays');
    assert.deepStrictEqual(putCall.body, { '0': false, reason: 'Emergency close' });

    const residentOpen = await resMcp.callTool({ name: 'open_my_gate', arguments: { relay: 0 } });
    assert.strictEqual(residentOpen.isError, true);
    const residentText = getToolText(residentOpen);
    assert.strictEqual(residentText, BOARD_REVISION_LIVE_RELAYS_UNAVAILABLE_RESIDENT);
    assert.doesNotMatch(residentText, /revision B/i);
    assert.doesNotMatch(residentText, /System Settings/i);
  } finally {
    await Promise.all([staffMcp.close(), resMcp.close()]);
    srv.closeAllConnections();
    const closeDone = Promise.withResolvers<void>();
    srv.close(() => closeDone.resolve());
    await closeDone.promise;
  }
});

test('get_job_status returns errorCode, send_to_gate has no forceOverwrite, preview_pending_changes returns sendBlockers, and draft/upsert pass through', async () => {
  const calls: Array<{ method: string; url: string; body: unknown }> = [];
  const preview: SendPreview = {
    changedBlocks: { 'names.bin': [0] },
    residentCounts: [1],
    diffHash: 'c'.repeat(64),
    changes: [
      {
        key: '101',
        label: '101 Ada',
        change: 'changed',
        fields: [{ field: 'Name', from: 'Ada', to: 'Ada B' }],
      },
    ],
    sendBlockers: [
      {
        source: 'dk_cloud',
        code: 'CLOUD_ENTRY_CODE_UNSUPPORTED',
        change: {
          key: '101',
          label: '101 Ada',
          change: 'changed',
          fields: [{ fieldKey: 'entryCode', field: 'Entry code', from: '1234', to: '5678' }],
        },
        message: 'Entry code cannot be changed through DK Cloud.',
      },
    ],
  };
  const srv = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer) => chunks.push(chunk));
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      const body = raw ? (JSON.parse(raw) as unknown) : undefined;
      calls.push({ method: req.method || '', url: req.url || '', body });
      res.setHeader('Content-Type', 'application/json');
      if (req.method === 'GET' && req.url === '/api/gates/5550100') {
        res.end(
          JSON.stringify(
            syntheticGate({
              phoneNumber: '5550100',
              systemFamily: 'series30',
              connType: 'network_tcp',
              capabilities: { liveRelays: true, writesEnabled: true },
            }),
          ),
        );
        return;
      }
      if (req.method === 'GET' && req.url === '/api/gates/5550100/job') {
        res.end(
          JSON.stringify({
            state: 'failed',
            what: 'send',
            error: 'This system was programmed from another PC since the last pull.',
            errorCode: 'BOARD_CHANGED_OUT_OF_BAND',
            log: ['Stamp mismatch'],
          }),
        );
        return;
      }
      if (req.method === 'GET' && req.url === '/api/gates/5550100/working-copy') {
        res.end(JSON.stringify({ edited: true }));
        return;
      }
      if (req.method === 'GET' && req.url === '/api/gates/5550100/send') {
        res.end(JSON.stringify(preview));
        return;
      }
      if (req.method === 'POST' && req.url === '/api/gates/5550100/send') {
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      if (req.method === 'PUT' && req.url === '/api/gates/5550100/settings') {
        res.statusCode = 400;
        res.end(JSON.stringify({ error: 'Relay 0 and Relay 1 entry code ranges overlap.' }));
        return;
      }
      if (req.method === 'POST' && req.url === '/api/gates/5550100/residents') {
        res.end(JSON.stringify({ changed: true }));
        return;
      }
      if (req.method === 'GET' && req.url === '/api/gates/5550100/residents/102') {
        res.end(
          JSON.stringify({
            row: { directoryCode: '102', name: 'Zero Card', type: 'Resident', cards: ['0000'] },
          }),
        );
        return;
      }
      res.statusCode = 404;
      res.end(JSON.stringify({ error: 'Not found' }));
    });
  });
  const listenDone = Promise.withResolvers<void>();
  srv.listen(0, '127.0.0.1', () => listenDone.resolve());
  await listenDone.promise;
  const addr = srv.address();
  assert.ok(addr && typeof addr === 'object');
  const api = new DoorkingApiClient({
    baseUrl: `http://127.0.0.1:${addr.port}`,
    token: 'dks_test',
    defaultGate: '5550100',
  });
  const mcp = createMcpTestClient(() =>
    createDoorkingMcpServer(api, {
      allowRead: true,
      allowWorkingCopyWrites: true,
      allowPhysical: true,
    }),
  );

  try {
    const listed = await mcp.listTools();
    const sendTool = listed.tools.find((t) => t.name === 'send_to_gate');
    assert.ok(sendTool, 'expected send_to_gate tool');
    const schema = sendTool.inputSchema;
    const props =
      schema &&
      typeof schema === 'object' &&
      'properties' in schema &&
      schema.properties &&
      typeof schema.properties === 'object'
        ? schema.properties
        : {};
    assert.strictEqual(
      'forceOverwrite' in props,
      false,
      'send_to_gate must not expose forceOverwrite',
    );

    const jobRes = await mcp.callTool({ name: 'get_job_status', arguments: { phone: '5550100' } });
    assert.ok(!jobRes.isError, getToolText(jobRes));
    const job = JSON.parse(getToolText(jobRes)) as { errorCode?: string };
    assert.strictEqual(job.errorCode, 'BOARD_CHANGED_OUT_OF_BAND');

    const diffMaskedRes = await mcp.callTool({
      name: 'preview_pending_changes',
      arguments: { phone: '5550100' },
    });
    assert.ok(!diffMaskedRes.isError, getToolText(diffMaskedRes));
    const diffMasked = JSON.parse(getToolText(diffMaskedRes)) as {
      diffHash: string;
      sendBlockers: Array<{ change?: { fields: Array<{ to: string }> } }>;
    };
    assert.strictEqual(diffMasked.sendBlockers.length, 1);
    assert.strictEqual(diffMasked.sendBlockers[0]?.change?.fields[0]?.to, '••••');

    const diffRawRes = await mcp.callTool({
      name: 'preview_pending_changes',
      arguments: { phone: '5550100', includeSensitive: true },
    });
    const diffRaw = JSON.parse(getToolText(diffRawRes)) as {
      sendBlockers: Array<{ change?: { fields: Array<{ to: string }> } }>;
    };
    assert.strictEqual(diffRaw.sendBlockers[0]?.change?.fields[0]?.to, '5678');

    const sendRes = await mcp.callTool({
      name: 'send_to_gate',
      arguments: { phone: '5550100', expectedDiffHash: diffMasked.diffHash },
    });
    assert.ok(!sendRes.isError, getToolText(sendRes));
    const sendCall = calls.find((c) => c.method === 'POST' && c.url.endsWith('/send'));
    assert.deepStrictEqual(sendCall?.body, {
      confirm: true,
      expectedDiffHash: diffMasked.diffHash,
    });

    const settingRes = await mcp.callTool({
      name: 'update_board_setting_draft',
      arguments: {
        phone: '5550100',
        expectedRevision: 'rev-1',
        changes: {
          relay0EntryCodeRangeFrom: '1000',
          relay0EntryCodeRangeTo: '2000',
          relay1EntryCodeRangeFrom: '2000',
          relay1EntryCodeRangeTo: '3000',
        },
      },
    });
    assert.strictEqual(settingRes.isError, true);
    assert.match(getToolText(settingRes), /Relay 0 and Relay 1 entry code ranges overlap/);

    const upsertRes = await mcp.callTool({
      name: 'upsert_directory_entry',
      arguments: {
        phone: '5550100',
        mode: 'create',
        directoryCode: '102',
        name: 'Zero Card',
        cards: ['0000'],
      },
    });
    assert.ok(!upsertRes.isError, getToolText(upsertRes));
    const postRes = calls.find((c) => c.method === 'POST' && c.url.endsWith('/residents'));
    assert.ok(
      postRes && postRes.body && typeof postRes.body === 'object' && 'cards' in postRes.body,
    );
    assert.deepStrictEqual(postRes.body.cards, ['0000']);
  } finally {
    await mcp.close();
    srv.closeAllConnections();
    const closeDone = Promise.withResolvers<void>();
    srv.close(() => closeDone.resolve());
    await closeDone.promise;
  }
});

test('pulse_gate_relay allows release when relay is outside openableRelays while still rejecting open', async () => {
  const relayCalls: Array<{ method: string; url: string; body: unknown }> = [];
  const srv = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      res.setHeader('Content-Type', 'application/json');
      const bodyText = Buffer.concat(chunks).toString('utf8');
      if (req.method === 'GET' && req.url === '/api/gates/5551834') {
        res.end(
          JSON.stringify(
            syntheticGate({
              phoneNumber: '5551834',
              systemFamily: 'series30',
              boardModel: '1834',
              boardRevision: 'B',
              connType: 'network_tcp',
              openableRelays: [1, 2],
              capabilities: { systemFamily: 'series30', liveRelays: true, maxRelays: 3 },
            }),
          ),
        );
        return;
      }
      if (req.method === 'PUT' && req.url === '/api/gates/5551834/relays') {
        const body = bodyText ? (JSON.parse(bodyText) as unknown) : null;
        relayCalls.push({ method: req.method, url: req.url, body });
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      res.statusCode = 404;
      res.end(JSON.stringify({ error: `Unhandled ${req.method} ${req.url}` }));
    });
  });
  const listenDone = Promise.withResolvers<void>();
  srv.listen(0, '127.0.0.1', () => listenDone.resolve());
  await listenDone.promise;
  const addr = srv.address();
  assert.ok(addr && typeof addr === 'object');
  const api = new DoorkingApiClient({
    baseUrl: `http://127.0.0.1:${addr.port}`,
    token: 'test',
    defaultGate: '5551834',
  });
  const mcp = createMcpTestClient(() =>
    createDoorkingMcpServer(api, {
      allowRead: true,
      allowWorkingCopyWrites: false,
      allowPhysical: true,
    }),
  );
  try {
    const blockedOpen = await mcp.callTool({
      name: 'pulse_gate_relay',
      arguments: {
        phone: '5551834',
        relay: 0,
        state: 'open',
        reason: 'Attempt open on restricted relay',
      },
    });
    assert.strictEqual(blockedOpen.isError, true);
    assert.match(getToolText(blockedOpen), /not openable/i);
    assert.strictEqual(relayCalls.length, 0);

    const releaseRes = await mcp.callTool({
      name: 'pulse_gate_relay',
      arguments: {
        phone: '5551834',
        relay: 0,
        state: 'release',
        reason: 'Emergency release of relay 0',
      },
    });
    assert.ok(!releaseRes.isError, getToolText(releaseRes));
    const parsed = JSON.parse(getToolText(releaseRes)) as { relay: number; state: string };
    assert.strictEqual(parsed.relay, 0);
    assert.strictEqual(parsed.state, 'release');
    assert.strictEqual(relayCalls.length, 1);
    assert.deepStrictEqual(relayCalls[0]?.body, {
      '0': false,
      reason: 'Emergency release of relay 0',
    });
  } finally {
    await mcp.close();
    srv.closeAllConnections();
    const closeDone = Promise.withResolvers<void>();
    srv.close(() => closeDone.resolve());
    await closeDone.promise;
  }
});

test('list_my_gate_entrances omits boardRevision letter and System Settings guidance for residents', async () => {
  const srv = http.createServer((req, res) => {
    res.setHeader('Content-Type', 'application/json');
    if (req.method === 'GET' && req.url === '/api/gates') {
      res.end(
        JSON.stringify({
          gates: [
            syntheticGate({
              phoneNumber: '5550917',
              siteName: 'North Gate',
              systemFamily: 'series30',
              boardModel: '1834',
              boardRevision: 'B',
              connType: 'network_tcp',
              capabilities: {
                systemFamily: 'series30',
                liveRelays: false,
                liveRelaysReason: 'boardRevision',
                liveRelaysMessage: 'Board revision B requires Gate login or Web Serial.',
                maxRelays: 3,
              },
            }),
          ],
        }),
      );
      return;
    }
    if (req.method === 'GET' && req.url === '/api/portal/gates/5550917/me') {
      res.end(
        JSON.stringify({
          gate: {
            phoneNumber: '5550917',
            siteName: 'North Gate',
            systemFamily: 'series30',
            boardModel: '1834',
            boardRevision: 'B',
            connType: 'network_tcp',
            capabilities: {
              systemFamily: 'series30',
              liveRelays: false,
              liveRelaysReason: 'boardRevision',
              liveRelaysMessage: 'Board revision B requires Gate login or Web Serial.',
              maxRelays: 3,
            },
          },
          unit: { directoryCode: '101', name: 'Ada' },
          portal: {
            buzzEnabled: false,
            requirePasskeyForBuzz: false,
            buzzRelayLabels: [{ relay: 0, name: 'Main' }],
          },
        }),
      );
      return;
    }
    res.statusCode = 404;
    res.end(JSON.stringify({ error: `Unhandled ${req.method} ${req.url}` }));
  });
  const listenDone = Promise.withResolvers<void>();
  srv.listen(0, '127.0.0.1', () => listenDone.resolve());
  await listenDone.promise;
  const addr = srv.address();
  assert.ok(addr && typeof addr === 'object');
  const api = new DoorkingApiClient({ baseUrl: `http://127.0.0.1:${addr.port}`, token: 'test' });
  const mcp = createMcpTestClient(() =>
    createDoorkingMcpServer(api, {
      allowRead: false,
      allowWorkingCopyWrites: false,
      allowPhysical: false,
      grantedRelays: { '5550917': [0] },
    }),
  );
  try {
    const listRes = await mcp.callTool({ name: 'list_my_gate_entrances', arguments: {} });
    assert.ok(!listRes.isError, getToolText(listRes));
    const listText = getToolText(listRes);
    assert.doesNotMatch(listText, /\bB\b/);
    assert.doesNotMatch(listText, /System Settings/i);
    assert.doesNotMatch(listText, /liveRelaysMessage/i);
    assert.doesNotMatch(listText, /Gate login/i);
    assert.doesNotMatch(listText, /Web Serial/i);
    const listJson = JSON.parse(listText) as {
      entrances: Array<{
        liveRelaysSupported: boolean;
        liveRelaysReason?: string;
        liveRelaysMessage?: string;
        status: string;
      }>;
    };
    assert.strictEqual(listJson.entrances[0]?.liveRelaysSupported, false);
    assert.strictEqual(listJson.entrances[0]?.liveRelaysReason, 'boardRevision');
    assert.strictEqual(listJson.entrances[0]?.liveRelaysMessage, undefined);
    assert.strictEqual(listJson.entrances[0]?.status, 'Not supported on this board revision');

    const openRes = await mcp.callTool({ name: 'open_my_gate', arguments: { relay: 0 } });
    assert.strictEqual(openRes.isError, true);
    const openText = getToolText(openRes);
    assert.doesNotMatch(openText, /\bB\b/);
    assert.doesNotMatch(openText, /System Settings/i);
    assert.doesNotMatch(openText, /Gate login/i);
    assert.doesNotMatch(openText, /Web Serial/i);
  } finally {
    await mcp.close();
    srv.closeAllConnections();
    const closeDone = Promise.withResolvers<void>();
    srv.close(() => closeDone.resolve());
    await closeDone.promise;
  }
});

test('preview_pending_changes redacts raw workingCopy conflicts unless includeSensitive is true', async () => {
  const srv = http.createServer((req, res) => {
    res.setHeader('Content-Type', 'application/json');
    if (req.method === 'GET' && req.url === '/api/gates/5550100/working-copy') {
      res.end(
        JSON.stringify({
          exists: true,
          edited: true,
          conflicts: [{ kind: 'field', key: '101', label: 'Entry', gate: '1234', mine: '5678' }],
          cache: {
            conflicts: [
              { kind: 'field', key: '102', label: 'Phone', gate: '5551111', mine: '5552222' },
            ],
          },
        }),
      );
      return;
    }
    if (req.method === 'GET' && req.url === '/api/gates/5550100/send') {
      res.end(
        JSON.stringify({
          changedBlocks: { 'names.bin': [1] },
          residentCounts: [1],
          diffHash: 'd'.repeat(64),
          changes: [],
        }),
      );
      return;
    }
    res.statusCode = 404;
    res.end(JSON.stringify({ error: 'Not found' }));
  });
  const listening = Promise.withResolvers<void>();
  srv.listen(0, '127.0.0.1', () => listening.resolve());
  await listening.promise;
  const addr = srv.address() as AddressInfo;
  const api = new DoorkingApiClient({
    baseUrl: `http://127.0.0.1:${addr.port}`,
    token: 'dkm_test',
    defaultGate: '5550100',
  });
  const mcp = createMcpTestClient(() =>
    createDoorkingMcpServer(api, {
      allowRead: true,
      allowWorkingCopyWrites: false,
      allowPhysical: false,
    }),
  );
  try {
    const maskedRes = await mcp.callTool({ name: 'preview_pending_changes', arguments: {} });
    const maskedText = getToolText(maskedRes);
    assert.ok(!maskedText.includes('1234'));
    assert.ok(!maskedText.includes('5678'));
    assert.ok(!maskedText.includes('5551111'));
    assert.ok(!maskedText.includes('5552222'));
    assert.match(maskedText, /\[redacted\]/);

    const rawRes = await mcp.callTool({
      name: 'preview_pending_changes',
      arguments: { includeSensitive: true },
    });
    const rawText = getToolText(rawRes);
    assert.ok(rawText.includes('1234'));
    assert.ok(rawText.includes('5678'));
  } finally {
    await mcp.close();
    srv.closeAllConnections();
    const closed = Promise.withResolvers<void>();
    srv.close(() => closed.resolve());
    await closed.promise;
  }
});

test('gate-recent-transactions resource strips raw payload field', async () => {
  const srv = http.createServer((req, res) => {
    res.setHeader('Content-Type', 'application/json');
    if (req.method === 'GET' && req.url?.startsWith('/api/gates/5550100/data')) {
      res.end(
        JSON.stringify({
          transactions: {
            updated: '2026-12-01T00:00:00Z',
            rows: [
              {
                ts: 1700000000,
                date: '2026-12-01',
                time: '12:00:00',
                eventType: 'Entry Code',
                lookup: 'entryCode',
                number: '4829',
                raw: 'RAW-SENSITIVE-RECORD-4829',
              },
            ],
          },
        }),
      );
      return;
    }
    res.statusCode = 404;
    res.end(JSON.stringify({ error: 'Not found' }));
  });
  const listening = Promise.withResolvers<void>();
  srv.listen(0, '127.0.0.1', () => listening.resolve());
  await listening.promise;
  const addr = srv.address() as AddressInfo;
  const api = new DoorkingApiClient({
    baseUrl: `http://127.0.0.1:${addr.port}`,
    token: 'dkm_test',
    defaultGate: '5550100',
  });
  const mcp = createMcpTestClient(() =>
    createDoorkingMcpServer(api, {
      allowRead: true,
      allowWorkingCopyWrites: false,
      allowPhysical: false,
    }),
  );
  try {
    const res = await mcp.readResource({ uri: 'doorking://gates/5550100/transactions/recent' });
    const text = res.contents[0]?.text ?? '';
    assert.ok(!text.includes('RAW-SENSITIVE-RECORD'));
    assert.ok(!text.includes('"raw"'));
    assert.ok(text.includes('••••'));
  } finally {
    await mcp.close();
    srv.closeAllConnections();
    const closed = Promise.withResolvers<void>();
    srv.close(() => closed.resolve());
    await closed.promise;
  }
});

test('non-digit phone strings are rejected explicitly instead of falling back to defaultGate', async () => {
  assert.throws(() => cleanPhone('abc'), /Invalid gate phone/);
  assert.throws(() => cleanPhone('555-0100'), /Invalid gate phone/);
  assert.strictEqual(cleanPhone(''), '');
  assert.strictEqual(cleanPhone('5550100'), '5550100');

  const api = new DoorkingApiClient({
    baseUrl: 'http://127.0.0.1:1',
    token: 'dkm_test',
    defaultGate: '5550100',
  });
  await assert.rejects(() => api.resolveGate('not-a-phone'), /Invalid gate phone/);
  await assert.rejects(() => api.resolveGate('555abc'), /Invalid gate phone/);
  assert.strictEqual(await api.resolveGate(undefined), '5550100');
});

test('send_to_gate fails closed when server omits diffHash', async () => {
  const calls: string[] = [];
  const srv = http.createServer((req, res) => {
    calls.push(`${req.method} ${req.url}`);
    res.setHeader('Content-Type', 'application/json');
    if (req.method === 'GET' && req.url === '/api/gates/5550100') {
      res.end(JSON.stringify(syntheticGate()));
      return;
    }
    if (req.method === 'GET' && req.url === '/api/gates/5550100/send') {
      res.end(JSON.stringify({ changedBlocks: { 'names.bin': [1] }, residentCounts: [1] }));
      return;
    }
    res.statusCode = 404;
    res.end(JSON.stringify({ error: 'Not found' }));
  });
  const listening = Promise.withResolvers<void>();
  srv.listen(0, '127.0.0.1', () => listening.resolve());
  await listening.promise;
  const addr = srv.address() as AddressInfo;
  const api = new DoorkingApiClient({
    baseUrl: `http://127.0.0.1:${addr.port}`,
    token: 'dkm_test',
    defaultGate: '5550100',
  });
  const mcp = createMcpTestClient(() =>
    createDoorkingMcpServer(api, {
      allowRead: true,
      allowWorkingCopyWrites: true,
      allowPhysical: true,
    }),
  );
  try {
    const res = await mcp.callTool({
      name: 'send_to_gate',
      arguments: { phone: '5550100', expectedDiffHash: 'a'.repeat(64) },
    });
    assert.strictEqual(res.isError, true);
    assert.match(getToolText(res), /did not return a diffHash/i);
    assert.ok(!calls.some((c) => c.startsWith('POST ')));
  } finally {
    await mcp.close();
    srv.closeAllConnections();
    const closed = Promise.withResolvers<void>();
    srv.close(() => closed.resolve());
    await closed.promise;
  }
});

test('DK Cloud: strips dkCloudEntrySystemId, exposes dkCloudEnabled & pending flags, relays diffHash without changes, and returns recovery guidance', async () => {
  const hashReconcile = 'd'.repeat(64);
  const hashNonBinary = 'e'.repeat(64);
  let activePreview: Record<string, unknown> = {
    changedBlocks: {},
    residentCounts: [1],
    changes: [],
    sendBlockers: [],
    diffHash: hashReconcile,
    portalReconcilePending: true,
    nonBinaryPending: false,
    clockWarning: true,
  };
  let sendStatus = 200;
  let sendErrorBody: Record<string, unknown> = {};
  let workingCopyStatus = 200;
  let workingCopyBody: Record<string, unknown> = {
    edited: false,
    dkCloudEntrySystemId: 'wc-secret-entry',
    nestedObj: { dkCloudEntrySystemId: 'wc-nested-obj-secret' },
    nestedArr: [{ dkCloudEntrySystemId: 'wc-nested-arr-secret', label: 'kept' }],
  };
  let activeJob: Record<string, unknown> = {
    state: 'failed',
    what: 'send',
    error: 'Conflict with token dks_supersecret123',
    errorCode: 'CLOUD_STATE_CONFLICT',
    recovery: 'overwrite',
    conflicts: [
      {
        kind: 'resident',
        directoryCode: '101',
        fields: ['name', 'phone'],
        value: 'should-be-stripped',
        portalId: 'pid-999',
      },
      { kind: 'bogus', fields: ['x'] },
    ],
    log: ['Portal mismatch dkg_anothersecret456'],
  };
  const sendBodies: unknown[] = [];

  const srv = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer) => chunks.push(chunk));
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      const body = raw ? (JSON.parse(raw) as unknown) : undefined;
      res.setHeader('Content-Type', 'application/json');
      if (req.method === 'GET' && req.url === '/api/gates') {
        res.end(
          JSON.stringify({
            gates: [
              {
                ...syntheticGate({
                  phoneNumber: '5550100',
                  systemFamily: 'series30',
                  connType: 'dks_cellular',
                  capabilities: { supportsDkCloud: true, supportsLocalSerialSend: false },
                }),
                dkCloudEnabled: true,
                dkCloudEntrySystemId: 'top-secret-entry',
                meta: {
                  dkCloudEntrySystemId: 'gate-nested-obj-secret',
                  items: [{ dkCloudEntrySystemId: 'gate-nested-arr-secret' }],
                },
              },
              {
                ...syntheticGate({
                  phoneNumber: '5550101',
                  systemFamily: 'series30',
                  connType: 'dks_cellular',
                }),
                dkCloudEnabled: 'yes',
              },
            ],
          }),
        );
        return;
      }
      if (req.method === 'GET' && req.url === '/api/gates/5550100') {
        res.end(
          JSON.stringify({
            ...syntheticGate({
              phoneNumber: '5550100',
              systemFamily: 'series30',
              connType: 'dks_cellular',
              capabilities: { supportsDkCloud: true, supportsLocalSerialSend: false },
            }),
            dkCloudEnabled: true,
            dkCloudEntrySystemId: 'top-secret-entry',
          }),
        );
        return;
      }
      if (req.method === 'GET' && req.url === '/api/gates/5550100/residents') {
        res.end(
          JSON.stringify({
            rows: [],
            cache: {
              exists: true,
              edited: false,
              portalReconcilePending: true,
              nonBinaryPending: true,
            },
          }),
        );
        return;
      }
      if (req.method === 'GET' && req.url === '/api/gates/5550100/working-copy') {
        res.statusCode = workingCopyStatus;
        res.end(JSON.stringify(workingCopyBody));
        return;
      }
      if (req.method === 'GET' && req.url === '/api/gates/5550100/send') {
        res.statusCode = sendStatus;
        res.end(JSON.stringify(sendStatus === 200 ? activePreview : sendErrorBody));
        return;
      }
      if (req.method === 'POST' && req.url === '/api/gates/5550100/send') {
        sendBodies.push(body);
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      if (req.method === 'GET' && req.url === '/api/gates/5550100/job') {
        res.end(JSON.stringify(activeJob));
        return;
      }
      res.statusCode = 404;
      res.end(JSON.stringify({ error: 'Not found' }));
    });
  });
  const listenDone = Promise.withResolvers<void>();
  srv.listen(0, '127.0.0.1', () => listenDone.resolve());
  await listenDone.promise;
  const addr = srv.address();
  assert.ok(addr && typeof addr === 'object');
  const api = new DoorkingApiClient({
    baseUrl: `http://127.0.0.1:${addr.port}`,
    token: 'dks_test',
    defaultGate: '5550100',
  });
  const mcp = createMcpTestClient(() =>
    createDoorkingMcpServer(api, {
      allowRead: true,
      allowWorkingCopyWrites: true,
      allowPhysical: true,
    }),
  );

  try {
    const gatesText = getToolText(await mcp.callTool({ name: 'list_gates', arguments: {} }));
    assert.ok(!gatesText.includes('dkCloudEntrySystemId'));
    assert.ok(!gatesText.includes('top-secret-entry'));
    assert.ok(!gatesText.includes('gate-nested-obj-secret'));
    assert.ok(!gatesText.includes('gate-nested-arr-secret'));
    const gatesData = JSON.parse(gatesText) as {
      gates: Array<{ dkCloudEnabled: boolean; capabilities: GateCapabilities }>;
    };
    assert.strictEqual(gatesData.gates[0]?.dkCloudEnabled, true);
    assert.strictEqual(gatesData.gates[0]?.capabilities.supportsDkCloud, true);
    assert.strictEqual(gatesData.gates[0]?.capabilities.supportsLocalSerialSend, false);
    assert.strictEqual(gatesData.gates[1]?.dkCloudEnabled, false);

    const dirRes = await mcp.callTool({
      name: 'search_directory',
      arguments: { phone: '5550100' },
    });
    const dir = JSON.parse(getToolText(dirRes)) as {
      edited: boolean;
      portalReconcilePending: boolean;
      nonBinaryPending: boolean;
    };
    assert.strictEqual(dir.edited, false);
    assert.strictEqual(dir.portalReconcilePending, true);
    assert.strictEqual(dir.nonBinaryPending, true);

    // Only portalReconcilePending set -> hasPendingChanges true, clockWarning true, send relays exact diffHash
    const prev1Text = getToolText(
      await mcp.callTool({ name: 'preview_pending_changes', arguments: { phone: '5550100' } }),
    );
    assert.ok(!prev1Text.includes('dkCloudEntrySystemId'));
    assert.ok(!prev1Text.includes('wc-secret-entry'));
    assert.ok(!prev1Text.includes('wc-nested-obj-secret'));
    assert.ok(!prev1Text.includes('wc-nested-arr-secret'));
    const prev1SensitiveText = getToolText(
      await mcp.callTool({
        name: 'preview_pending_changes',
        arguments: { phone: '5550100', includeSensitive: true },
      }),
    );
    assert.ok(!prev1SensitiveText.includes('dkCloudEntrySystemId'));
    assert.ok(!prev1SensitiveText.includes('wc-secret-entry'));
    assert.ok(!prev1SensitiveText.includes('wc-nested-obj-secret'));
    assert.ok(!prev1SensitiveText.includes('wc-nested-arr-secret'));
    assert.ok(prev1SensitiveText.includes('"label": "kept"'));
    const prev1 = JSON.parse(prev1Text) as {
      hasPendingChanges: boolean;
      portalReconcilePending: boolean;
      nonBinaryPending: boolean;
      clockWarning?: true;
      diffHash: string;
    };
    assert.strictEqual(prev1.hasPendingChanges, true);
    assert.strictEqual(prev1.portalReconcilePending, true);
    assert.strictEqual(prev1.nonBinaryPending, false);
    assert.strictEqual(prev1.clockWarning, true);
    assert.strictEqual(prev1.diffHash, hashReconcile);

    const send1 = await mcp.callTool({
      name: 'send_to_gate',
      arguments: { phone: '5550100', expectedDiffHash: hashReconcile },
    });
    assert.ok(!send1.isError, getToolText(send1));

    // Only nonBinaryPending set -> hasPendingChanges true, send relays exact diffHash
    activePreview = {
      changedBlocks: {},
      residentCounts: [1],
      changes: [],
      sendBlockers: [],
      diffHash: hashNonBinary,
      portalReconcilePending: false,
      nonBinaryPending: true,
    };
    const prev2 = JSON.parse(
      getToolText(
        await mcp.callTool({ name: 'preview_pending_changes', arguments: { phone: '5550100' } }),
      ),
    ) as {
      hasPendingChanges: boolean;
      portalReconcilePending: boolean;
      nonBinaryPending: boolean;
      clockWarning?: true;
    };
    assert.strictEqual(prev2.hasPendingChanges, true);
    assert.strictEqual(prev2.portalReconcilePending, false);
    assert.strictEqual(prev2.nonBinaryPending, true);
    assert.strictEqual(prev2.clockWarning, undefined);

    const send2 = await mcp.callTool({
      name: 'send_to_gate',
      arguments: { phone: '5550100', expectedDiffHash: hashNonBinary },
    });
    assert.ok(!send2.isError, getToolText(send2));
    assert.deepStrictEqual(sendBodies, [
      { confirm: true, expectedDiffHash: hashReconcile },
      { confirm: true, expectedDiffHash: hashNonBinary },
    ]);

    // Clean preview with diffHash must be rejected before POST /send
    const cleanHash = 'f'.repeat(64);
    activePreview = {
      changedBlocks: {},
      residentCounts: [1],
      changes: [],
      sendBlockers: [],
      diffHash: cleanHash,
      portalReconcilePending: false,
      nonBinaryPending: false,
    };
    const sendClean = await mcp.callTool({
      name: 'send_to_gate',
      arguments: { phone: '5550100', expectedDiffHash: cleanHash },
    });
    assert.strictEqual(sendClean.isError, true);
    assert.match(getToolText(sendClean), /No pending changes/i);
    assert.strictEqual(sendBodies.length, 2);

    // 409 conflict refusal preserves real pending flags from /working-copy in tool and resource
    sendStatus = 409;
    sendErrorBody = { code: 'CONFLICTS_UNRESOLVED', error: 'Resolve conflicts before sending.' };
    for (const flags of [
      { portalReconcilePending: true, nonBinaryPending: false },
      { portalReconcilePending: false, nonBinaryPending: true },
    ]) {
      workingCopyBody = { edited: false, ...flags };
      const blockedTool = JSON.parse(
        getToolText(
          await mcp.callTool({ name: 'preview_pending_changes', arguments: { phone: '5550100' } }),
        ),
      ) as {
        blocked: boolean;
        portalReconcilePending?: boolean;
        nonBinaryPending?: boolean;
      };
      assert.strictEqual(blockedTool.blocked, true);
      assert.strictEqual(blockedTool.portalReconcilePending, flags.portalReconcilePending);
      assert.strictEqual(blockedTool.nonBinaryPending, flags.nonBinaryPending);

      const blockedRes = await mcp.readResource({
        uri: 'doorking://gates/5550100/pending-diff',
      });
      const blockedResJson = JSON.parse(blockedRes.contents[0]?.text || '{}') as {
        blocked: boolean;
        portalReconcilePending?: boolean;
        nonBinaryPending?: boolean;
      };
      assert.strictEqual(blockedResJson.blocked, true);
      assert.strictEqual(blockedResJson.portalReconcilePending, flags.portalReconcilePending);
      assert.strictEqual(blockedResJson.nonBinaryPending, flags.nonBinaryPending);
    }

    // When /working-copy fails during a 409 refusal, flags are omitted instead of falsely false
    workingCopyStatus = 500;
    workingCopyBody = { error: 'cache read failed' };
    const unknownFlagsRes = await mcp.readResource({
      uri: 'doorking://gates/5550100/pending-diff',
    });
    const unknownFlagsJson = JSON.parse(unknownFlagsRes.contents[0]?.text || '{}') as Record<
      string,
      unknown
    >;
    assert.strictEqual(unknownFlagsJson.blocked, true);
    assert.strictEqual('portalReconcilePending' in unknownFlagsJson, false);
    assert.strictEqual('nonBinaryPending' in unknownFlagsJson, false);
    sendStatus = 200;
    workingCopyStatus = 200;

    // Cloud job errors & recovery guidance + conflict sanitization + token redaction
    const cases: Array<{ errorCode: string; recovery: string; match: RegExp }> = [
      { errorCode: 'CLOUD_STATE_CONFLICT', recovery: 'overwrite', match: /web app/i },
      { errorCode: 'CLOUD_PARTIAL_APPLY', recovery: 'retry', match: /send_to_gate/i },
      { errorCode: 'CLOUD_STATE_CONFLICT', recovery: 'repair_in_portal', match: /no overwrite/i },
      { errorCode: 'CLOUD_TRANSMIT_UNKNOWN', recovery: 'check_pull', match: /Pull residents/i },
    ];
    for (const c of cases) {
      activeJob = {
        ...activeJob,
        errorCode: c.errorCode,
        recovery: c.recovery,
      };
      const jobText = getToolText(
        await mcp.callTool({ name: 'get_job_status', arguments: { phone: '5550100' } }),
      );
      assert.ok(!jobText.includes('dks_supersecret123'));
      assert.ok(!jobText.includes('dkg_anothersecret456'));
      assert.ok(!jobText.includes('should-be-stripped'));
      assert.ok(!jobText.includes('pid-999'));
      const job = JSON.parse(jobText) as {
        errorCode: string;
        recovery: string;
        recoveryGuidance: string;
        conflicts: Array<Record<string, unknown>>;
      };
      assert.strictEqual(job.errorCode, c.errorCode);
      assert.strictEqual(job.recovery, c.recovery);
      assert.match(job.recoveryGuidance, c.match);
      assert.deepStrictEqual(job.conflicts, [
        { kind: 'resident', directoryCode: '101', fields: ['name', 'phone'] },
      ]);
    }

    // Unknown recovery and raw conflicts are stripped even for non-cloud error codes
    activeJob = {
      ...activeJob,
      errorCode: 'BOARD_CHANGED_OUT_OF_BAND',
      recovery: 'magic_unknown_recovery',
    };
    const nonCloudJobText = getToolText(
      await mcp.callTool({ name: 'get_job_status', arguments: { phone: '5550100' } }),
    );
    assert.ok(!nonCloudJobText.includes('magic_unknown_recovery'));
    assert.ok(!nonCloudJobText.includes('should-be-stripped'));
    const nonCloudJob = JSON.parse(nonCloudJobText) as Record<string, unknown>;
    assert.strictEqual('recovery' in nonCloudJob, false);
    assert.strictEqual('recoveryGuidance' in nonCloudJob, false);
    assert.deepStrictEqual(nonCloudJob.conflicts, [
      { kind: 'resident', directoryCode: '101', fields: ['name', 'phone'] },
    ]);

    const listed = await mcp.listTools();
    assert.match(
      listed.tools.find((t) => t.name === 'send_to_gate')?.description || '',
      /DK Cloud Web/i,
    );
    assert.match(
      listed.tools.find((t) => t.name === 'start_gate_pull')?.description || '',
      /DK Cloud Web/i,
    );
  } finally {
    await mcp.close();
    srv.closeAllConnections();
    const closed = Promise.withResolvers<void>();
    srv.close(() => closed.resolve());
    await closed.promise;
  }
});

test('get_board_settings and gate-settings expose revision; update_board_setting_draft requires expectedRevision and maps 409 SETTINGS_CHANGED', async () => {
  const putBodies: unknown[] = [];
  let settingsRevision: string | undefined = 'rev-1';
  let putStatus = 200;
  let putResponse: Record<string, unknown> = { ok: true, revision: 'rev-2' };

  const srv = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer) => chunks.push(chunk));
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      const body = raw ? (JSON.parse(raw) as unknown) : undefined;
      res.setHeader('Content-Type', 'application/json');
      if (req.method === 'GET' && req.url === '/api/gates/5550100') {
        res.end(
          JSON.stringify(
            syntheticGate({
              phoneNumber: '5550100',
              systemFamily: 'series30',
              connType: 'network_tcp',
              capabilities: { writesEnabled: true },
            }),
          ),
        );
        return;
      }
      if (req.method === 'GET' && req.url === '/api/gates/5550100/settings') {
        res.end(
          JSON.stringify({
            pulled: '2026-12-30T00:00:00Z',
            saved: '2026-12-30T00:01:00Z',
            ...(settingsRevision !== undefined ? { revision: settingsRevision } : {}),
            fields: [
              {
                key: 'talkTime',
                group: 'Timers',
                name: 'Talk time',
                value: '1:00',
                gate: '1:00',
                editable: true,
                kind: 'string',
              },
            ],
          }),
        );
        return;
      }
      if (req.method === 'PUT' && req.url === '/api/gates/5550100/settings') {
        putBodies.push(body);
        res.statusCode = putStatus;
        res.end(JSON.stringify(putResponse));
        return;
      }
      res.statusCode = 404;
      res.end(JSON.stringify({ error: 'Not found' }));
    });
  });
  const listenDone = Promise.withResolvers<void>();
  srv.listen(0, '127.0.0.1', () => listenDone.resolve());
  await listenDone.promise;
  const addr = srv.address();
  assert.ok(addr && typeof addr === 'object');
  const api = new DoorkingApiClient({
    baseUrl: `http://127.0.0.1:${addr.port}`,
    token: 'dks_test',
    defaultGate: '5550100',
  });
  const mcp = createMcpTestClient(() =>
    createDoorkingMcpServer(api, {
      allowRead: true,
      allowWorkingCopyWrites: true,
      allowPhysical: false,
    }),
  );

  try {
    const readTool = JSON.parse(
      getToolText(
        await mcp.callTool({ name: 'get_board_settings', arguments: { phone: '5550100' } }),
      ),
    ) as { revision?: string };
    assert.strictEqual(readTool.revision, 'rev-1');

    const readRes = await mcp.readResource({ uri: 'doorking://gates/5550100/settings' });
    const readResJson = JSON.parse(readRes.contents[0]?.text || '{}') as { revision?: string };
    assert.strictEqual(readResJson.revision, 'rev-1');

    // Passed on unchanged and returns new revision
    const withRev = JSON.parse(
      getToolText(
        await mcp.callTool({
          name: 'update_board_setting_draft',
          arguments: {
            phone: '5550100',
            changes: { talkTime: '1:30' },
            expectedRevision: 'rev-1',
          },
        }),
      ),
    ) as { revision?: string };
    assert.strictEqual(withRev.revision, 'rev-2');
    assert.deepStrictEqual(putBodies[0], { talkTime: '1:30', expectedRevision: 'rev-1' });

    // Missing or blank expectedRevision is refused without sending any PUT
    const missing = await mcp.callTool({
      name: 'update_board_setting_draft',
      arguments: {
        phone: '5550100',
        changes: { talkTime: '2:00' },
      },
    });
    assert.strictEqual(missing.isError, true);
    assert.match(getToolText(missing), /expectedRevision/i);
    assert.strictEqual(putBodies.length, 1);

    const blank = await mcp.callTool({
      name: 'update_board_setting_draft',
      arguments: {
        phone: '5550100',
        changes: { talkTime: '2:00' },
        expectedRevision: '   ',
      },
    });
    assert.strictEqual(blank.isError, true);
    assert.match(getToolText(blank), /update the DoorKing API server/i);
    assert.strictEqual(putBodies.length, 1);

    // Older server omitting revision surfaces revisionNote on read tool and resource
    settingsRevision = undefined;
    const oldTool = JSON.parse(
      getToolText(
        await mcp.callTool({ name: 'get_board_settings', arguments: { phone: '5550100' } }),
      ),
    ) as { revision?: string; revisionNote?: string };
    assert.strictEqual(oldTool.revision, undefined);
    assert.match(oldTool.revisionNote || '', /update the DoorKing API server/i);

    const oldRes = await mcp.readResource({ uri: 'doorking://gates/5550100/settings' });
    const oldResJson = JSON.parse(oldRes.contents[0]?.text || '{}') as {
      revision?: string;
      revisionNote?: string;
    };
    assert.strictEqual(oldResJson.revision, undefined);
    assert.match(oldResJson.revisionNote || '', /update the DoorKing API server/i);

    // 409 SETTINGS_CHANGED maps to clear error with no retry
    settingsRevision = 'rev-1';
    putStatus = 409;
    putResponse = { code: 'SETTINGS_CHANGED', error: 'Settings changed' };
    const stale = await mcp.callTool({
      name: 'update_board_setting_draft',
      arguments: {
        phone: '5550100',
        changes: { talkTime: '2:30' },
        expectedRevision: 'rev-1',
      },
    });
    assert.strictEqual(stale.isError, true);
    assert.match(getToolText(stale), /read.*settings again.*repeat/i);
    assert.strictEqual(putBodies.length, 2);
  } finally {
    await mcp.close();
    srv.closeAllConnections();
    const closed = Promise.withResolvers<void>();
    srv.close(() => closed.resolve());
    await closed.promise;
  }
});

test('Stage 1 fixes: formatSettingRow (H1), areaCodeIndex (M1), directory metadata & masked duplicates (M2), floor/elevatorRef (M3), preview blockCode/residentCounts (M4), securityLevel max 30 (L1), non-secret setting conflict unredacted (L2)', async () => {
  const putBodies: Array<Record<string, unknown>> = [];
  let sendStatus = 200;
  let sendBody: Record<string, unknown> = {
    changedBlocks: { 'names.bin': [1] },
    residentCounts: [12, 34],
    diffHash: 'e'.repeat(64),
    changes: [],
  };

  const srv = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer) => chunks.push(chunk));
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      const body = raw ? (JSON.parse(raw) as Record<string, unknown>) : undefined;
      res.setHeader('Content-Type', 'application/json');
      if (req.method === 'GET' && req.url === '/api/gates/5550100') {
        res.end(
          JSON.stringify(
            syntheticGate({
              phoneNumber: '5550100',
              systemFamily: 'series30',
              connType: 'network_tcp',
              capabilities: { writesEnabled: true },
            }),
          ),
        );
        return;
      }
      if (req.method === 'GET' && req.url === '/api/gates/5550100/settings') {
        res.end(
          JSON.stringify({
            pulled: '2026-12-30T00:00:00Z',
            saved: '2026-12-30T00:01:00Z',
            revision: 'rev-1',
            fields: [
              {
                key: 'apbEnabled',
                group: 'APB',
                name: 'Anti-passback',
                value: 'true',
                gate: 'false',
                editable: true,
                requires: 'supportsApb',
                note: 'Board supports APB',
                kind: 'bool',
              },
              {
                key: 'talkTime',
                group: 'Timers',
                name: 'Talk time',
                value: '1:00',
                gate: '1:00',
                editable: false,
                note: null,
                kind: 'text',
              },
            ],
          }),
        );
        return;
      }
      if (req.method === 'GET' && req.url === '/api/gates/5550100/residents') {
        res.end(
          JSON.stringify({
            dirDigits: 3,
            areaCodes: [{ index: 0, code: '555' }],
            unassignedCards: ['00123'],
            duplicates: [
              {
                kind: 'entryCode',
                value: '9876',
                holders: ['101 (Alice)', '102 (Bob)'],
                text: 'Entry code 9876 is shared by 101 (Alice) and 102 (Bob).',
              },
              {
                kind: 'device',
                devType: 'access_code',
                value: '123456',
                holders: ['dev-51', 'dev-52'],
                text: 'access code 123456 is assigned to dev-51 and dev-52.',
              },
              {
                kind: 'card',
                value: '00456',
                holders: ['101 (Alice)', '102 (Bob)'],
                text: 'Card 00456 is assigned to 101 (Alice) and 102 (Bob).',
              },
              {
                kind: 'entryCode',
                value: '1234',
                holders: ['1234 (Bob)', '1235 (Carol)'],
                text: 'Entry code 1234 is used by 1234 (Bob) and 1235 (Carol).',
              },
            ],
            rows: [
              {
                directoryCode: '101',
                name: 'Alice',
                type: 'Resident',
                areaCode: '555',
                areaCodeIndex: 0,
                phone: '0199',
                entryCode: '9876',
                securityLevel: 5,
                floor: 3,
                elevatorRef: 2,
                cards: ['00456'],
              },
            ],
          }),
        );
        return;
      }
      if (req.method === 'PUT' && req.url === '/api/gates/5550100/residents/101') {
        if (body) putBodies.push(body);
        res.end(JSON.stringify({ changed: true }));
        return;
      }
      if (req.method === 'GET' && req.url === '/api/gates/5550100/residents/101') {
        res.end(JSON.stringify({ row: { directoryCode: '101', name: 'Alice', areaCodeIndex: 0 } }));
        return;
      }
      if (req.method === 'GET' && req.url === '/api/gates/5550100/working-copy') {
        res.end(
          JSON.stringify({
            exists: true,
            edited: true,
            conflicts: [
              {
                kind: 'setting',
                key: 'talkTime',
                label: 'Talk time',
                gate: '"1:00"',
                mine: '"1:30"',
              },
              {
                kind: 'setting',
                key: 'flashCode1Device',
                label: 'Flash code 1 device',
                gate: '"access_code:12345"',
                mine: '"access_code:67890"',
              },
              {
                kind: 'setting',
                key: 'devNotify1',
                label: 'Device notify 1',
                gate: '"card:1001"',
                mine: '"access_code:54321"',
              },
              {
                kind: 'setting',
                key: 'callForwardNumber',
                label: 'Call forward number',
                gate: '"5551234"',
                mine: '"5555678"',
              },
              {
                kind: 'setting',
                key: 'emailAddress',
                label: 'Email address',
                gate: '"old@example.com"',
                mine: '"new@example.com"',
              },
              {
                kind: 'setting',
                key: 'systemPhoneNum',
                label: 'System phone number',
                gate: '"5550100"',
                mine: '"5550199"',
              },
              {
                kind: 'resident',
                key: '101',
                label: 'Directory code 101 (Alice)',
                gate: 'Entry "1234"',
                mine: 'Entry "5678"',
              },
            ],
          }),
        );
        return;
      }
      if (req.method === 'GET' && req.url === '/api/gates/5550100/send') {
        res.statusCode = sendStatus;
        res.end(JSON.stringify(sendBody));
        return;
      }
      res.statusCode = 404;
      res.end(JSON.stringify({ error: 'Not found' }));
    });
  });
  const listenDone = Promise.withResolvers<void>();
  srv.listen(0, '127.0.0.1', () => listenDone.resolve());
  await listenDone.promise;
  const addr = srv.address() as AddressInfo;
  const api = new DoorkingApiClient({
    baseUrl: `http://127.0.0.1:${addr.port}`,
    token: 'dkm_test',
    defaultGate: '5550100',
  });
  const mcp = createMcpTestClient(() =>
    createDoorkingMcpServer(api, {
      allowRead: true,
      allowWorkingCopyWrites: true,
      allowPhysical: false,
    }),
  );

  try {
    // H1: get_board_settings and gate-settings preserve requires, non-null note, and editable
    const settingsTool = JSON.parse(
      getToolText(await mcp.callTool({ name: 'get_board_settings', arguments: {} })),
    ) as { fields: Array<Record<string, unknown>> };
    const settingsRes = JSON.parse(
      (await mcp.readResource({ uri: 'doorking://gates/5550100/settings' })).contents[0]?.text ||
        '{}',
    ) as { fields: Array<Record<string, unknown>> };
    assert.deepStrictEqual(settingsRes.fields, settingsTool.fields);
    assert.strictEqual(settingsTool.fields[0]?.requires, 'supportsApb');
    assert.strictEqual(settingsTool.fields[0]?.note, 'Board supports APB');
    assert.strictEqual(settingsTool.fields[0]?.editable, true);
    assert.strictEqual(settingsTool.fields[1]?.editable, false);
    assert.strictEqual('note' in (settingsTool.fields[1] || {}), false);

    // M1 & M2: areaCodeIndex on entries; areaCodes, unassignedCards, dirDigits, masked duplicates
    const dir = JSON.parse(
      getToolText(await mcp.callTool({ name: 'search_directory', arguments: {} })),
    ) as {
      dirDigits?: number;
      areaCodes?: Array<{ index?: number; code?: string }>;
      unassignedCards?: string[];
      duplicateCount: number;
      duplicates: Array<{ value?: string; text?: string }>;
      entries: Array<Record<string, unknown>>;
    };
    assert.strictEqual('areaCodeIndex' in (dir.entries[0] || {}), false);
    const sensitiveResident = JSON.parse(
      getToolText(
        await mcp.callTool({
          name: 'get_resident_details',
          arguments: { directoryCode: '101', includeSensitive: true },
        }),
      ),
    ) as { entry: Record<string, unknown> };
    assert.strictEqual(sensitiveResident.entry.areaCodeIndex, 0);
    assert.strictEqual(dir.dirDigits, 3);
    assert.deepStrictEqual(dir.areaCodes, [{ index: 0, code: '555' }]);
    assert.deepStrictEqual(dir.unassignedCards, ['00123']);
    assert.strictEqual(dir.duplicateCount, 4);
    assert.strictEqual(dir.duplicates[0]?.value, '••••');
    assert.ok(!(dir.duplicates[0]?.text || '').includes('9876'));
    assert.strictEqual(dir.duplicates[1]?.value, '••••');
    assert.ok(!(dir.duplicates[1]?.text || '').includes('123456'));
    assert.strictEqual(dir.duplicates[2]?.value, '00456');
    assert.strictEqual(
      dir.duplicates[3]?.text,
      'Entry code •••• is used by 1234 (Bob) and 1235 (Carol).',
    );

    // M3: floor and elevatorRef forwarded (1 clears elevatorRef; 0 rejected)
    await mcp.callTool({
      name: 'upsert_directory_entry',
      arguments: { mode: 'update', directoryCode: '101', floor: 4, elevatorRef: 2 },
    });
    assert.strictEqual(putBodies[0]?.floor, 4);
    assert.strictEqual(putBodies[0]?.elevatorRef, 2);
    await mcp.callTool({
      name: 'upsert_directory_entry',
      arguments: { mode: 'update', directoryCode: '101', floor: '', elevatorRef: 1 },
    });
    assert.strictEqual(putBodies[1]?.floor, '');
    assert.strictEqual(putBodies[1]?.elevatorRef, 1);
    const badElevator = await mcp.callTool({
      name: 'upsert_directory_entry',
      arguments: { mode: 'update', directoryCode: '101', elevatorRef: 0 },
    });
    assert.strictEqual(badElevator.isError, true);

    // L1: securityLevel max is 30 (31 rejected)
    const badSearch = await mcp.callTool({
      name: 'search_directory',
      arguments: { securityLevel: 31 },
    });
    assert.strictEqual(badSearch.isError, true);
    const badUpsert = await mcp.callTool({
      name: 'upsert_directory_entry',
      arguments: { mode: 'update', directoryCode: '101', securityLevel: 31 },
    });
    assert.strictEqual(badUpsert.isError, true);

    // M4 partial & L2: residentCounts, blockCode, and selective conflict redaction
    const preview = JSON.parse(
      getToolText(await mcp.callTool({ name: 'preview_pending_changes', arguments: {} })),
    ) as {
      residentCounts?: number[];
      workingCopy: { conflicts: Array<Record<string, unknown>> };
    };
    assert.deepStrictEqual(preview.residentCounts, [12, 34]);
    assert.strictEqual(preview.workingCopy.conflicts[0]?.gate, '"1:00"');
    assert.strictEqual(preview.workingCopy.conflicts[0]?.mine, '"1:30"');
    for (let i = 1; i <= 6; i++) {
      assert.strictEqual(preview.workingCopy.conflicts[i]?.gate, '[redacted]');
      assert.strictEqual(preview.workingCopy.conflicts[i]?.mine, '[redacted]');
    }

    const rawPreview = JSON.parse(
      getToolText(
        await mcp.callTool({
          name: 'preview_pending_changes',
          arguments: { includeSensitive: true },
        }),
      ),
    ) as {
      workingCopy: { conflicts: Array<Record<string, unknown>> };
    };
    assert.strictEqual(rawPreview.workingCopy.conflicts[1]?.gate, '"access_code:12345"');
    assert.strictEqual(rawPreview.workingCopy.conflicts[2]?.mine, '"access_code:54321"');
    assert.strictEqual(rawPreview.workingCopy.conflicts[3]?.gate, '"5551234"');
    assert.strictEqual(rawPreview.workingCopy.conflicts[4]?.mine, '"new@example.com"');
    assert.strictEqual(rawPreview.workingCopy.conflicts[5]?.gate, '"5550100"');

    sendStatus = 409;
    sendBody = { code: 'SEND_BLOCKED_MISSING_FILES', error: 'Missing files' };
    const blockedPreview = JSON.parse(
      getToolText(await mcp.callTool({ name: 'preview_pending_changes', arguments: {} })),
    ) as { blocked?: boolean; blockCode?: string };
    assert.strictEqual(blockedPreview.blocked, true);
    assert.strictEqual(blockedPreview.blockCode, 'SEND_BLOCKED_MISSING_FILES');
  } finally {
    await mcp.close();
    srv.closeAllConnections();
    const closed = Promise.withResolvers<void>();
    srv.close(() => closed.resolve());
    await closed.promise;
  }
});

test('sendResult, checkGateFirst, accountFenceUntil, and CLOUD_OPERATION_FENCED are validated and forwarded', async () => {
  const futureFenceIso = new Date(Date.now() + 300_000).toISOString();
  const expiredFenceIso = new Date(Date.now() - 60_000).toISOString();
  const fencedBlocker = {
    code: 'CLOUD_OPERATION_FENCED',
    message: 'Last send may still be running.',
  };
  let activePreview: Record<string, unknown> = {
    changedBlocks: {},
    residentCounts: [1, 1],
    changes: [],
    sendBlockers: [fencedBlocker],
    diffHash: 'hash12345678',
    checkGateFirst: true,
    accountFenceUntil: futureFenceIso,
  };
  let activeJob: Record<string, unknown> = {
    state: 'done',
    what: 'send',
    log: ['done'],
    percent: 100,
    phase: null,
  };

  const srv = http.createServer((req, res) => {
    res.setHeader('Content-Type', 'application/json');
    if (req.method === 'GET' && req.url === '/api/gates/5550100/working-copy') {
      res.end(JSON.stringify({ exists: true, edited: true }));
      return;
    }
    if (req.method === 'GET' && req.url === '/api/gates/5550100/send') {
      res.end(JSON.stringify(activePreview));
      return;
    }
    if (req.method === 'GET' && req.url === '/api/gates/5550100/job') {
      res.end(JSON.stringify(activeJob));
      return;
    }
    res.statusCode = 404;
    res.end(JSON.stringify({ error: 'Not found' }));
  });
  const listenDone = Promise.withResolvers<void>();
  srv.listen(0, '127.0.0.1', () => listenDone.resolve());
  await listenDone.promise;
  const addr = srv.address();
  assert.ok(addr && typeof addr === 'object');
  const api = new DoorkingApiClient({
    baseUrl: `http://127.0.0.1:${addr.port}`,
    token: 'dks_test',
    defaultGate: '5550100',
  });
  const readOnlyMcp = createMcpTestClient(() =>
    createDoorkingMcpServer(api, {
      allowRead: true,
      allowWorkingCopyWrites: false,
      allowPhysical: false,
    }),
  );
  const physicalMcp = createMcpTestClient(() =>
    createDoorkingMcpServer(api, {
      allowRead: true,
      allowWorkingCopyWrites: true,
      allowPhysical: true,
    }),
  );

  try {
    // 1. preview_pending_changes & gate-pending-diff forward checkGateFirst, valid accountFenceUntil, and CLOUD_OPERATION_FENCED
    const previewJson = JSON.parse(
      getToolText(await readOnlyMcp.callTool({ name: 'preview_pending_changes', arguments: {} })),
    ) as Record<string, unknown>;
    assert.strictEqual(previewJson.hasPendingChanges, true);
    assert.strictEqual(previewJson.checkGateFirst, true);
    assert.strictEqual(previewJson.accountFenceUntil, futureFenceIso);
    assert.deepStrictEqual(previewJson.sendBlockers, [fencedBlocker]);

    const resDiff = await readOnlyMcp.readResource({
      uri: 'doorking://gates/5550100/pending-diff',
    });
    const resDiffJson = JSON.parse(resDiff.contents[0]?.text || '{}') as Record<string, unknown>;
    assert.strictEqual(resDiffJson.hasPendingChanges, true);
    assert.strictEqual(resDiffJson.checkGateFirst, true);
    assert.strictEqual(resDiffJson.accountFenceUntil, futureFenceIso);
    assert.deepStrictEqual(resDiffJson.sendBlockers, [fencedBlocker]);

    // Malformed, date-only, impossible-date, blank, and non-string preview accountFenceUntil are dropped fail-closed while keeping sendBlockers
    for (const badFence of [
      undefined,
      '   ',
      '  nonblank-fence  ',
      '2027-01-01',
      '2027-02-30T00:00:00Z',
      12345,
    ] as const) {
      activePreview = {
        changedBlocks: { residents: [1] },
        residentCounts: [1, 1],
        changes: [],
        sendBlockers: [fencedBlocker],
        diffHash: 'hash12345678',
        checkGateFirst: false,
        ...(badFence !== undefined ? { accountFenceUntil: badFence } : {}),
      };
      const omittedPreview = JSON.parse(
        getToolText(await readOnlyMcp.callTool({ name: 'preview_pending_changes', arguments: {} })),
      ) as Record<string, unknown>;
      assert.strictEqual('checkGateFirst' in omittedPreview, false);
      assert.strictEqual('accountFenceUntil' in omittedPreview, false);
      assert.deepStrictEqual(omittedPreview.sendBlockers, [fencedBlocker]);

      const omittedRes = await readOnlyMcp.readResource({
        uri: 'doorking://gates/5550100/pending-diff',
      });
      const omittedResJson = JSON.parse(omittedRes.contents[0]?.text || '{}') as Record<
        string,
        unknown
      >;
      assert.strictEqual('checkGateFirst' in omittedResJson, false);
      assert.strictEqual('accountFenceUntil' in omittedResJson, false);
      assert.deepStrictEqual(omittedResJson.sendBlockers, [fencedBlocker]);
    }

    // 2. All 4 valid sendResult values pass through; unknown sendResult and invalid accountFenceUntil are stripped
    for (const sendResult of [
      'sent',
      'earlierSendArrived',
      'earlierSendArrivedChangesLeft',
      'stoppedBeforeSend',
    ] as const) {
      activeJob = {
        state:
          sendResult === 'earlierSendArrivedChangesLeft' || sendResult === 'stoppedBeforeSend'
            ? 'failed'
            : 'done',
        what: 'send',
        sendResult,
        accountFenceUntil: sendResult === 'stoppedBeforeSend' ? futureFenceIso : 'invalid-iso',
        log: ['ok'],
        percent: 100,
        phase: null,
      };
      const readOnlyJob = JSON.parse(
        getToolText(await readOnlyMcp.callTool({ name: 'get_job_status', arguments: {} })),
      ) as {
        sendResult?: string;
        accountFenceUntil?: string;
        recoveryGuidance?: string;
      };
      assert.strictEqual(readOnlyJob.sendResult, sendResult);
      if (sendResult === 'stoppedBeforeSend') {
        assert.strictEqual(readOnlyJob.accountFenceUntil, futureFenceIso);
        assert.strictEqual(
          readOnlyJob.recoveryGuidance,
          'Nothing was sent to the gate. Check error for details before trying again.',
        );
      } else {
        assert.strictEqual('accountFenceUntil' in readOnlyJob, false);
      }
      if (sendResult === 'earlierSendArrivedChangesLeft') {
        assert.match(readOnlyJob.recoveryGuidance || '', /earlier send arrived/i);
        assert.match(readOnlyJob.recoveryGuidance || '', /preview_pending_changes/i);
        assert.match(readOnlyJob.recoveryGuidance || '', /ask a gate admin to send again/i);
        assert.doesNotMatch(readOnlyJob.recoveryGuidance || '', /send_to_gate/);

        const physicalJob = JSON.parse(
          getToolText(await physicalMcp.callTool({ name: 'get_job_status', arguments: {} })),
        ) as { recoveryGuidance?: string };
        assert.match(physicalJob.recoveryGuidance || '', /earlier send arrived/i);
        assert.match(physicalJob.recoveryGuidance || '', /preview_pending_changes/i);
        assert.match(physicalJob.recoveryGuidance || '', /after human confirmation/i);
        assert.match(physicalJob.recoveryGuidance || '', /send_to_gate/);
      }
    }

    for (const badJobFence of ['   ', '2027-01-01', '2027-02-30T00:00:00Z']) {
      activeJob = {
        state: 'failed',
        what: 'send',
        sendResult: 'mystery_result',
        accountFenceUntil: badJobFence,
        log: [],
        percent: null,
        phase: null,
      };
      const strippedJob = JSON.parse(
        getToolText(await readOnlyMcp.callTool({ name: 'get_job_status', arguments: {} })),
      ) as Record<string, unknown>;
      assert.strictEqual('sendResult' in strippedJob, false);
      assert.strictEqual('accountFenceUntil' in strippedJob, false);
      assert.strictEqual('recoveryGuidance' in strippedJob, false);
    }

    // 3. check_pull guidance: CLOUD_PARTIAL_APPLY vs active fence vs expired fence (allowPhysical true/false) vs unfenced
    activeJob = {
      state: 'failed',
      what: 'send',
      errorCode: 'CLOUD_PARTIAL_APPLY',
      recovery: 'check_pull',
      log: [],
      percent: null,
      phase: null,
    };
    const partialJob = JSON.parse(
      getToolText(await readOnlyMcp.callTool({ name: 'get_job_status', arguments: {} })),
    ) as Record<string, unknown>;
    assert.strictEqual(
      partialJob.recoveryGuidance,
      'Pull residents to check what the gate holds before sending.',
    );

    activeJob = {
      state: 'failed',
      what: 'send',
      errorCode: 'CLOUD_TRANSMIT_UNKNOWN',
      recovery: 'check_pull',
      accountFenceUntil: futureFenceIso,
      log: [],
      percent: null,
      phase: null,
    };
    const activeFencedJob = JSON.parse(
      getToolText(await readOnlyMcp.callTool({ name: 'get_job_status', arguments: {} })),
    ) as { accountFenceUntil?: string; recoveryGuidance?: string };
    assert.strictEqual(activeFencedJob.accountFenceUntil, futureFenceIso);
    assert.strictEqual(
      activeFencedJob.recoveryGuidance,
      `The last send may still be running. Wait until ${futureFenceIso} before pulling residents or sending again.`,
    );

    activeJob = {
      state: 'failed',
      what: 'send',
      errorCode: 'CLOUD_TRANSMIT_UNKNOWN',
      recovery: 'check_pull',
      accountFenceUntil: expiredFenceIso,
      log: [],
      percent: null,
      phase: null,
    };
    const expiredReadOnlyJob = JSON.parse(
      getToolText(await readOnlyMcp.callTool({ name: 'get_job_status', arguments: {} })),
    ) as { accountFenceUntil?: string; recoveryGuidance?: string };
    assert.strictEqual(expiredReadOnlyJob.accountFenceUntil, expiredFenceIso);
    assert.strictEqual(
      expiredReadOnlyJob.recoveryGuidance,
      'It is not known whether the gate received the change. Ask a gate admin to send again (reads the gate first), or pull residents to check what the gate holds.',
    );
    assert.doesNotMatch(expiredReadOnlyJob.recoveryGuidance || '', /send_to_gate/);

    const expiredPhysicalJob = JSON.parse(
      getToolText(await physicalMcp.callTool({ name: 'get_job_status', arguments: {} })),
    ) as { accountFenceUntil?: string; recoveryGuidance?: string };
    assert.strictEqual(expiredPhysicalJob.accountFenceUntil, expiredFenceIso);
    assert.strictEqual(
      expiredPhysicalJob.recoveryGuidance,
      'It is not known whether the gate received the change. Review preview_pending_changes and call send_to_gate (reads the gate first) after human confirmation, or call start_gate_pull (what: "residents") to check what the gate holds.',
    );

    // 4. stoppedBeforeSend prepends truthful stopped prefix on overwrite/repair_in_portal,
    //    and preserves check_pull guidance without contradicting an unknown prior send.
    for (const [recovery, expectedGuidance, fence] of [
      [
        'overwrite',
        'Nothing was sent to the gate. A gate admin must overwrite in the web app because MCP cannot overwrite (this is a full transfer that also sets the board clock).',
        undefined,
      ],
      [
        'repair_in_portal',
        "Nothing was sent to the gate. Fix the problem described in this job's error or conflicts, then send again. There is no overwrite option.",
        undefined,
      ],
      [
        'check_pull',
        'Pull residents to check what the gate holds because it is not known whether the change arrived.',
        undefined,
      ],
      [
        'check_pull',
        `The last send may still be running. Wait until ${futureFenceIso} before pulling residents or sending again.`,
        futureFenceIso,
      ],
      [
        'check_pull',
        'It is not known whether the gate received the change. Ask a gate admin to send again (reads the gate first), or pull residents to check what the gate holds.',
        expiredFenceIso,
      ],
    ] as const) {
      activeJob = {
        state: 'failed',
        what: 'send',
        sendResult: 'stoppedBeforeSend',
        errorCode: 'CLOUD_STATE_CONFLICT',
        recovery,
        ...(fence ? { accountFenceUntil: fence } : {}),
        log: [],
        percent: null,
        phase: null,
      };
      const combinedJob = JSON.parse(
        getToolText(await readOnlyMcp.callTool({ name: 'get_job_status', arguments: {} })),
      ) as { recoveryGuidance?: string };
      assert.strictEqual(combinedJob.recoveryGuidance, expectedGuidance);
    }

    // 4b. Expired-fence guidance respects allowPhysical and allowWorkingCopyWrites independently.
    const physicalOnlyMcp = createMcpTestClient(() =>
      createDoorkingMcpServer(api, {
        allowRead: true,
        allowWorkingCopyWrites: false,
        allowPhysical: true,
      }),
    );
    const stagingOnlyMcp = createMcpTestClient(() =>
      createDoorkingMcpServer(api, {
        allowRead: true,
        allowWorkingCopyWrites: true,
        allowPhysical: false,
      }),
    );
    try {
      activeJob = {
        state: 'failed',
        what: 'send',
        errorCode: 'CLOUD_TRANSMIT_UNKNOWN',
        recovery: 'check_pull',
        accountFenceUntil: expiredFenceIso,
        log: [],
        percent: null,
        phase: null,
      };
      const physicalOnlyRes = JSON.parse(
        getToolText(await physicalOnlyMcp.callTool({ name: 'get_job_status', arguments: {} })),
      ) as { recoveryGuidance?: string };
      assert.strictEqual(
        physicalOnlyRes.recoveryGuidance,
        'It is not known whether the gate received the change. Review preview_pending_changes and call send_to_gate (reads the gate first) after human confirmation, or ask a gate admin to pull residents to check what the gate holds.',
      );
      const stagingOnlyRes = JSON.parse(
        getToolText(await stagingOnlyMcp.callTool({ name: 'get_job_status', arguments: {} })),
      ) as { recoveryGuidance?: string };
      assert.strictEqual(
        stagingOnlyRes.recoveryGuidance,
        'It is not known whether the gate received the change. Ask a gate admin to send again (reads the gate first), or call start_gate_pull (what: "residents") to check what the gate holds.',
      );
    } finally {
      await physicalOnlyMcp.close();
      await stagingOnlyMcp.close();
    }

    // 5. Unknown / non-cloud errorCode on /job does not synthesize conflicts: []
    activeJob = {
      state: 'failed',
      what: 'send',
      errorCode: 'UNKNOWN_JOB_ERROR',
      recovery: 'check_pull',
      log: [],
      percent: null,
      phase: null,
    };
    const unknownErrJob = JSON.parse(
      getToolText(await readOnlyMcp.callTool({ name: 'get_job_status', arguments: {} })),
    ) as { errorCode?: string; conflicts?: unknown[]; recoveryGuidance?: string };
    assert.strictEqual(unknownErrJob.errorCode, 'UNKNOWN_JOB_ERROR');
    assert.strictEqual('conflicts' in unknownErrJob, false);
    assert.match(unknownErrJob.recoveryGuidance || '', /Pull residents/i);
  } finally {
    await readOnlyMcp.close();
    await physicalMcp.close();
    srv.closeAllConnections();
    const closed = Promise.withResolvers<void>();
    srv.close(() => closed.resolve());
    await closed.promise;
  }
});

test('Stage 3 M4: dormant setting annotations and notes[] pass through settings and send preview tools/resources', async () => {
  const settingsRevision = 'a'.repeat(64);
  const relay1Dormant = {
    code: 'TRACKER_LOCKED',
    extent: 'whole',
    controlledBy: 'tracker1',
    reason: 'Relay 1 strike time is held at 0 while Tracker 1 is on.',
    storedValue: '05',
  };
  const apbPartialDormant = {
    code: 'TRACKER_OFF',
    extent: 'partial',
    controlledBy: 'tracker1',
    reason: 'Selected expansion relay 11 is inactive while Tracker 1 is off.',
    dormantRelays: [11],
  };
  const settingsNotes = [
    {
      scope: 'setting',
      code: 'TRACKER_LOCKED',
      key: 'relay1Time',
      label: 'Relay 1 strike time',
      message: 'Stored strike time (5s) is inactive while Tracker 1 is on.',
    },
  ];
  const sendNotes = [
    {
      scope: 'setting',
      code: 'PARENT_DISABLED',
      key: 'facilityCodes',
      label: 'Facility Codes',
      message: 'Stored facility codes are inactive while Facility Codes is off.',
      keys: ['facilityCode1'],
    },
  ];

  const srv = http.createServer((req, res) => {
    res.setHeader('Content-Type', 'application/json');
    if (req.method === 'GET' && req.url === '/api/gates/5550100/settings') {
      res.end(
        JSON.stringify({
          pulled: '2027-01-01T12:00:00Z',
          saved: '2027-01-01T12:05:00Z',
          revision: settingsRevision,
          notes: settingsNotes,
          fields: [
            {
              key: 'relay1Time',
              group: 'Relays',
              name: 'Relay 1 strike time',
              value: '0',
              gate: '0',
              editable: false,
              kind: 'number',
              dormant: relay1Dormant,
            },
            {
              key: 'apbRelaysIn',
              group: 'APB',
              name: 'APB Relays In',
              value: '1,11',
              gate: '1,11',
              editable: true,
              kind: 'text',
              dormant: apbPartialDormant,
            },
            {
              key: 'masterCode',
              group: 'System',
              name: 'Master Code',
              value: '9999',
              gate: '9999',
              editable: true,
              secret: true,
              kind: 'text',
            },
          ],
        }),
      );
      return;
    }
    if (req.method === 'GET' && req.url === '/api/gates/5550100/working-copy') {
      res.end(JSON.stringify({ exists: true, edited: true }));
      return;
    }
    if (req.method === 'GET' && req.url === '/api/gates/5550100/send') {
      res.end(
        JSON.stringify({
          diffHash: 'b'.repeat(64),
          changedBlocks: { 'names.bin': [0] },
          residentCounts: [1],
          changes: [
            {
              key: 'setting:facilityCode1',
              label: 'Facility Code 1',
              change: 'changed',
              fields: [{ field: 'Value', from: '', to: '123' }],
            },
          ],
          sendBlockers: [],
          notes: sendNotes,
        }),
      );
      return;
    }
    res.statusCode = 404;
    res.end(JSON.stringify({ error: 'Not found' }));
  });
  const listenDone = Promise.withResolvers<void>();
  srv.listen(0, '127.0.0.1', () => listenDone.resolve());
  await listenDone.promise;
  const addr = srv.address();
  assert.ok(addr && typeof addr === 'object');
  const api = new DoorkingApiClient({
    baseUrl: `http://127.0.0.1:${addr.port}`,
    token: 'dkm_test',
    defaultGate: '5550100',
  });
  const mcp = createMcpTestClient(() =>
    createDoorkingMcpServer(api, {
      allowRead: true,
      allowWorkingCopyWrites: false,
      allowPhysical: false,
    }),
  );

  try {
    const settingsTool = JSON.parse(
      getToolText(await mcp.callTool({ name: 'get_board_settings', arguments: {} })),
    ) as {
      notes?: unknown;
      fields: Array<{ key: string; value?: string; dormant?: unknown }>;
    };
    assert.deepStrictEqual(settingsTool.notes, settingsNotes);
    assert.deepStrictEqual(
      settingsTool.fields.find((f) => f.key === 'relay1Time')?.dormant,
      relay1Dormant,
    );
    assert.deepStrictEqual(
      settingsTool.fields.find((f) => f.key === 'apbRelaysIn')?.dormant,
      apbPartialDormant,
    );
    assert.strictEqual(settingsTool.fields.find((f) => f.key === 'masterCode')?.value, '••••');

    const settingsRes = JSON.parse(
      (await mcp.readResource({ uri: 'doorking://gates/5550100/settings' })).contents[0]?.text ||
        '{}',
    ) as {
      notes?: unknown;
      fields: Array<{ key: string; value?: string; dormant?: unknown }>;
    };
    assert.deepStrictEqual(settingsRes.notes, settingsNotes);
    assert.deepStrictEqual(
      settingsRes.fields.find((f) => f.key === 'relay1Time')?.dormant,
      relay1Dormant,
    );
    assert.deepStrictEqual(
      settingsRes.fields.find((f) => f.key === 'apbRelaysIn')?.dormant,
      apbPartialDormant,
    );

    const previewTool = JSON.parse(
      getToolText(await mcp.callTool({ name: 'preview_pending_changes', arguments: {} })),
    ) as { notes?: unknown };
    assert.deepStrictEqual(previewTool.notes, sendNotes);

    const pendingRes = JSON.parse(
      (await mcp.readResource({ uri: 'doorking://gates/5550100/pending-diff' })).contents[0]
        ?.text || '{}',
    ) as { notes?: unknown };
    assert.deepStrictEqual(pendingRes.notes, sendNotes);
  } finally {
    await mcp.close();
    srv.closeAllConnections();
    const closed = Promise.withResolvers<void>();
    srv.close(() => closed.resolve());
    await closed.promise;
  }
});

test('Stage 3 H2: get_gate_preferences, update_gate_preferences, gate-prefs resource, redaction, allowlist, and tool/resource counts', async () => {
  const rev1 = '1'.repeat(64);
  const rev2 = '2'.repeat(64);
  const prefNotes = [
    {
      scope: 'tracker',
      code: 'PARENT_DISABLED',
      key: 'tracker',
      label: 'Tracker',
      message: 'Tracker 1 is stored but inactive while Tracker master switch is off.',
    },
  ];
  let currentRevision: string | undefined = rev1;
  let putStatus = 200;
  let putErrorBody: Record<string, unknown> | null = null;
  const receivedPuts: Array<Record<string, unknown>> = [];

  const buildRawPrefs = (overrides: Record<string, unknown> = {}): Record<string, unknown> => ({
    ...(currentRevision ? { revision: currentRevision } : {}),
    tracker: {
      enabled: false,
      tracker1: true,
      tracker2: false,
      prevTime1: '05',
      zeroSent1: 'base',
    },
    features: { floors: true, elevators: false },
    gateConfig: {
      siteName: 'Synthetic Gate',
      memorySize: '3000',
      areaCodes: '10 Area Codes',
      antiPassBack: 'Y',
      interface1816: 'N',
    },
    relayLabels: { '0': 'Main Entry', '1': 'Side Gate' },
    deviceAssociation: [{ name: 'North', from: '1000', to: '1999' }],
    residentPortal: { enabled: true, buzzEnabled: true, buzzRelays: [0] },
    alerts: {
      repeatedDenied: { enabled: true, threshold: 3, windowMinutes: 10 },
      extraRecipients: [
        { email: 'ops@example.com', label: 'Ops', categories: ['gateFailures'] },
        { email: 'board@example.com', categories: ['adminAudit'] },
      ],
    },
    adminPhone: '5550199999',
    requireStrongAdmin: true,
    notes: prefNotes,
    ...overrides,
  });

  const srv = http.createServer((req, res) => {
    res.setHeader('Content-Type', 'application/json');
    if (req.method === 'GET' && req.url === '/api/gates/5550100/prefs') {
      res.end(JSON.stringify(buildRawPrefs()));
      return;
    }
    if (req.method === 'PUT' && req.url === '/api/gates/5550100/prefs') {
      const chunks: Buffer[] = [];
      req.on('data', (chunk: Buffer) => chunks.push(chunk));
      req.on('end', () => {
        const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8')) as Record<
          string,
          unknown
        >;
        receivedPuts.push(parsed);
        if (putErrorBody) {
          res.statusCode = putStatus;
          res.end(JSON.stringify(putErrorBody));
          return;
        }
        currentRevision = rev2;
        res.end(
          JSON.stringify(
            buildRawPrefs({
              ...(parsed.tracker ? { tracker: parsed.tracker } : {}),
              ...(parsed.features ? { features: parsed.features } : {}),
              ...(parsed.gateConfig ? { gateConfig: parsed.gateConfig } : {}),
              ...(parsed.relayLabels ? { relayLabels: parsed.relayLabels } : {}),
            }),
          ),
        );
      });
      return;
    }
    res.statusCode = 404;
    res.end(JSON.stringify({ error: 'Not found' }));
  });
  const listenDone = Promise.withResolvers<void>();
  srv.listen(0, '127.0.0.1', () => listenDone.resolve());
  await listenDone.promise;
  const addr = srv.address();
  assert.ok(addr && typeof addr === 'object');

  const oauthApi = new DoorkingApiClient({
    baseUrl: `http://127.0.0.1:${addr.port}`,
    token: 'dkm_test',
    defaultGate: '5550100',
  });
  const dkgApi = new DoorkingApiClient({
    baseUrl: `http://127.0.0.1:${addr.port}`,
    token: 'dkg_test',
    defaultGate: '5550100',
  });

  const oauthReadOnly = createMcpTestClient(() =>
    createDoorkingMcpServer(oauthApi, {
      allowRead: true,
      allowWorkingCopyWrites: false,
      allowPhysical: false,
    }),
  );
  const oauthStaging = createMcpTestClient(() =>
    createDoorkingMcpServer(oauthApi, {
      allowRead: true,
      allowWorkingCopyWrites: true,
      allowPhysical: false,
    }),
  );
  const dkgReadOnly = createMcpTestClient(() =>
    createDoorkingMcpServer(dkgApi, {
      allowRead: true,
      allowWorkingCopyWrites: false,
      allowPhysical: false,
    }),
  );
  const dkgStaging = createMcpTestClient(() =>
    createDoorkingMcpServer(dkgApi, {
      allowRead: true,
      allowWorkingCopyWrites: true,
      allowPhysical: false,
    }),
  );

  try {
    // 1. Exact tool and resource counts: OAuth 17 read + 7 staging; dkg_ 16 read + 6 staging; 6 resources
    const oauthReadTools = (await oauthReadOnly.listTools()).tools.map((t) => t.name);
    const oauthStagingTools = (await oauthStaging.listTools()).tools.map((t) => t.name);
    const dkgReadTools = (await dkgReadOnly.listTools()).tools.map((t) => t.name);
    const dkgStagingTools = (await dkgStaging.listTools()).tools.map((t) => t.name);
    assert.strictEqual(oauthReadTools.length, 17);
    assert.strictEqual(oauthStagingTools.length - oauthReadTools.length, 7);
    assert.strictEqual(dkgReadTools.length, 16);
    assert.strictEqual(dkgStagingTools.length - dkgReadTools.length, 6);
    assert.ok(oauthReadTools.includes('get_gate_preferences'));
    assert.ok(!oauthReadTools.includes('update_gate_preferences'));
    assert.ok(oauthStagingTools.includes('update_gate_preferences'));
    assert.ok(dkgReadTools.includes('get_gate_preferences'));
    assert.ok(dkgStagingTools.includes('update_gate_preferences'));

    const staticResources = (await oauthReadOnly.listResources()).resources;
    const templateResources = (await oauthReadOnly.listResourceTemplates()).resourceTemplates;
    assert.strictEqual(staticResources.length, 1);
    assert.strictEqual(templateResources.length, 5);
    assert.ok(
      templateResources.some((r) => r.uriTemplate === 'doorking://gates/{phone}/prefs'),
      'expected doorking://gates/{phone}/prefs resource template',
    );

    // 2. get_gate_preferences & doorking://gates/{phone}/prefs redact adminPhone, alerts.extraRecipients, requireStrongAdmin, and server-only tracker keys
    const prefsToolText = getToolText(
      await oauthReadOnly.callTool({ name: 'get_gate_preferences', arguments: {} }),
    );
    const prefsResText =
      (await oauthReadOnly.readResource({ uri: 'doorking://gates/5550100/prefs' })).contents[0]
        ?.text || '{}';
    for (const rawText of [prefsToolText, prefsResText]) {
      assert.ok(!rawText.includes('5550199999'), 'adminPhone must never appear');
      assert.ok(!rawText.includes('ops@example.com'), 'extraRecipients emails must never appear');
      assert.ok(!rawText.includes('board@example.com'), 'extraRecipients emails must never appear');
      assert.ok(!rawText.includes('prevTime1'), 'server-only tracker keys must never appear');
      assert.ok(!rawText.includes('zeroSent1'), 'server-only tracker keys must never appear');
      const parsed = JSON.parse(rawText) as Record<string, unknown>;
      assert.strictEqual(parsed.phone, '5550100');
      assert.strictEqual(parsed.revision, rev1);
      assert.strictEqual('adminPhone' in parsed, false);
      assert.strictEqual('requireStrongAdmin' in parsed, false);
      assert.deepStrictEqual(parsed.tracker, { enabled: false, tracker1: true, tracker2: false });
      assert.deepStrictEqual(parsed.features, { floors: true, elevators: false });
      assert.deepStrictEqual(parsed.relayLabels, { '0': 'Main Entry', '1': 'Side Gate' });
      assert.deepStrictEqual(parsed.alerts, {
        repeatedDenied: { enabled: true, threshold: 3, windowMinutes: 10 },
        extraRecipientCount: 2,
      });
      assert.deepStrictEqual(parsed.notes, prefNotes);
    }

    // 2b. Missing revision surfaces revision: null + revisionNote
    currentRevision = undefined;
    const noRevJson = JSON.parse(
      getToolText(await oauthReadOnly.callTool({ name: 'get_gate_preferences', arguments: {} })),
    ) as { revision: unknown; revisionNote?: string };
    assert.strictEqual(noRevJson.revision, null);
    assert.match(noRevJson.revisionNote || '', /revision/i);
    currentRevision = rev1;

    // 3. update_gate_preferences rejects non-delegated fields (paired with a valid group so stripping cannot pass),
    // missing/bad expectedRevision, empty nested groups (alone or alongside a valid group), overlong siteName, and bad relayLabels BEFORE hitting API
    for (const badArgs of [
      { expectedRevision: rev1, features: { floors: true }, adminPhone: '5550100000' },
      { expectedRevision: rev1, features: { floors: true }, alerts: { extraRecipients: [] } },
      { expectedRevision: rev1, features: { floors: true }, residentPortal: { enabled: false } },
      { expectedRevision: rev1, features: { floors: true }, requireStrongAdmin: false },
      { expectedRevision: rev1, features: { floors: true }, deviceAssociation: [] },
      { expectedRevision: rev1, tracker: { enabled: true, prevTime1: '05' } },
      { features: { floors: true } },
      { expectedRevision: '', tracker: { enabled: true } },
      { expectedRevision: 'not-a-64-char-hex-revision', tracker: { enabled: true } },
      { expectedRevision: rev1, tracker: {} },
      { expectedRevision: rev1, features: {} },
      { expectedRevision: rev1, gateConfig: {} },
      { expectedRevision: rev1, relayLabels: {} },
      { expectedRevision: rev1, tracker: {}, features: { floors: true } },
      { expectedRevision: rev1, gateConfig: { siteName: 'A'.repeat(41) } },
      { expectedRevision: rev1, relayLabels: { '19': 'Out of range' } },
      { expectedRevision: rev1, relayLabels: { '0': 'X'.repeat(25) } },
    ]) {
      const rejected = await oauthStaging.callTool({
        name: 'update_gate_preferences',
        arguments: badArgs,
      });
      assert.strictEqual(
        rejected.isError,
        true,
        `expected rejection for ${JSON.stringify(badArgs)}`,
      );
    }
    const emptyPatch = await oauthStaging.callTool({
      name: 'update_gate_preferences',
      arguments: { expectedRevision: rev1 },
    });
    assert.strictEqual(emptyPatch.isError, true);
    assert.match(getToolText(emptyPatch), /at least one preference field/i);
    assert.strictEqual(receivedPuts.length, 0, 'invalid inputs must never call PUT /prefs');

    // 4. Valid 4-field allowlist update (including trimmed 40-char siteName, explicit false, and "" relay clear) succeeds and returns redacted preferences
    const okRes = await oauthStaging.callTool({
      name: 'update_gate_preferences',
      arguments: {
        expectedRevision: rev1,
        tracker: { enabled: true, tracker1: false },
        features: { floors: true, elevators: false },
        gateConfig: { siteName: `  ${'S'.repeat(40)}  `, areaCodes: '255 Area Codes' },
        relayLabels: { '0': 'North Gate', '1': '' },
      },
    });
    assert.notStrictEqual(okRes.isError, true);
    assert.strictEqual(receivedPuts.length, 1);
    assert.deepStrictEqual(receivedPuts[0], {
      expectedRevision: rev1,
      tracker: { enabled: true, tracker1: false },
      features: { floors: true, elevators: false },
      gateConfig: { siteName: 'S'.repeat(40), areaCodes: '255 Area Codes' },
      relayLabels: { '0': 'North Gate', '1': '' },
    });
    const okText = getToolText(okRes);
    assert.ok(!okText.includes('5550199999'), 'PUT response must omit adminPhone');
    assert.ok(!okText.includes('ops@example.com'), 'PUT response must omit alert recipient emails');
    const okJson = JSON.parse(okText) as {
      revision: string;
      updatedFields: string[];
      alerts: { extraRecipientCount: number };
    };
    assert.strictEqual(okJson.revision, rev2);
    assert.deepStrictEqual(okJson.updatedFields, [
      'tracker',
      'features',
      'gateConfig',
      'relayLabels',
    ]);
    assert.strictEqual(okJson.alerts.extraRecipientCount, 2);

    // 5. 409 SETTINGS_CHANGED maps to reload guidance
    putStatus = 409;
    putErrorBody = {
      error: 'These settings changed since you loaded them.',
      code: 'SETTINGS_CHANGED',
    };
    const staleRes = await oauthStaging.callTool({
      name: 'update_gate_preferences',
      arguments: { expectedRevision: rev1, features: { floors: false } },
    });
    assert.strictEqual(staleRes.isError, true);
    assert.match(getToolText(staleRes), /get_gate_preferences/);

    // 6. Series 1812 409 on relayLabels surfaces upstream conflict
    putStatus = 409;
    putErrorBody = {
      error:
        'Relay names for this gate are stored on the board. Update them via PUT /settings instead.',
    };
    const relayConflict = await oauthStaging.callTool({
      name: 'update_gate_preferences',
      arguments: { expectedRevision: rev2, relayLabels: { '0': 'Main' } },
    });
    assert.strictEqual(relayConflict.isError, true);
    assert.match(getToolText(relayConflict), /409.*stored on the board/i);
  } finally {
    await oauthReadOnly.close();
    await oauthStaging.close();
    await dkgReadOnly.close();
    await dkgStaging.close();
    srv.closeAllConnections();
    const closed = Promise.withResolvers<void>();
    srv.close(() => closed.resolve());
    await closed.promise;
  }
});

test('Stage 3 3D.4: mcp/src/ has zero runtime imports from @rouing/doorking-protocol (devDependency type-only invariant)', () => {
  const mcpRoot = path.resolve(import.meta.dirname, '..');
  const pkg = JSON.parse(fs.readFileSync(path.join(mcpRoot, 'package.json'), 'utf8')) as {
    dependencies?: Record<string, string>;
    devDependencies?: Record<string, string>;
  };
  assert.strictEqual(
    pkg.dependencies?.['@rouing/doorking-protocol'],
    undefined,
    '@rouing/doorking-protocol must not be in runtime dependencies',
  );
  assert.ok(
    typeof pkg.devDependencies?.['@rouing/doorking-protocol'] === 'string',
    '@rouing/doorking-protocol must remain a devDependency',
  );

  const srcDir = path.join(mcpRoot, 'src');
  const isProtocolSpecifier = (spec: string): boolean =>
    spec === '@rouing/doorking-protocol' || spec.startsWith('@rouing/doorking-protocol/');

  const tsFiles: string[] = [];
  const walk = (dir: string): void => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const fullPath = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(fullPath);
      } else if (entry.isFile() && entry.name.endsWith('.ts')) {
        tsFiles.push(fullPath);
      }
    }
  };
  walk(srcDir);
  assert.ok(tsFiles.length > 0, 'expected TypeScript source files under mcp/src/');

  const violations: string[] = [];
  for (const filePath of tsFiles) {
    const content = fs.readFileSync(filePath, 'utf8');
    const sourceFile = ts.createSourceFile(filePath, content, ts.ScriptTarget.Latest, true);
    const relPath = path.relative(mcpRoot, filePath);
    const visit = (node: ts.Node): void => {
      if (
        ts.isImportDeclaration(node) &&
        ts.isStringLiteral(node.moduleSpecifier) &&
        isProtocolSpecifier(node.moduleSpecifier.text) &&
        node.importClause?.isTypeOnly !== true
      ) {
        violations.push(`${relPath}: non-type-only import from ${node.moduleSpecifier.text}`);
      } else if (
        ts.isExportDeclaration(node) &&
        node.moduleSpecifier &&
        ts.isStringLiteral(node.moduleSpecifier) &&
        isProtocolSpecifier(node.moduleSpecifier.text) &&
        !node.isTypeOnly
      ) {
        violations.push(`${relPath}: non-type-only export from ${node.moduleSpecifier.text}`);
      } else if (
        ts.isImportEqualsDeclaration(node) &&
        ts.isExternalModuleReference(node.moduleReference) &&
        ts.isStringLiteral(node.moduleReference.expression) &&
        isProtocolSpecifier(node.moduleReference.expression.text)
      ) {
        violations.push(`${relPath}: import-equals from ${node.moduleReference.expression.text}`);
      } else if (ts.isCallExpression(node)) {
        const isDynamicImport = node.expression.kind === ts.SyntaxKind.ImportKeyword;
        const isRequire = ts.isIdentifier(node.expression) && node.expression.text === 'require';
        const firstArg = node.arguments[0];
        if (
          (isDynamicImport || isRequire) &&
          firstArg &&
          ts.isStringLiteralLike(firstArg) &&
          isProtocolSpecifier(firstArg.text)
        ) {
          violations.push(
            `${relPath}: runtime ${isRequire ? 'require' : 'import'}(${firstArg.text})`,
          );
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(sourceFile);
  }
  assert.deepStrictEqual(
    violations,
    [],
    `Found runtime imports from @rouing/doorking-protocol in mcp/src/: ${violations.join('; ')}`,
  );
});
