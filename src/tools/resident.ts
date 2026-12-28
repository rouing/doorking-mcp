/**
 * @module tools/resident
 *
 * Resident & self-service portal entrance tools (`list_my_gate_entrances`, `open_my_gate`, `get_my_recent_activity`).
 */
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import * as z from 'zod';
import {
  CONN_TYPE_LABELS,
  liveRelaysUnavailableLabel,
  liveRelaysUnsupportedMessage,
  normalizeGateCapabilities,
  type ConnType,
  type DoorkingApiClient,
  type GateCapabilities,
  type LiveRelaysReason,
  type SystemFamily,
} from '../client.ts';
import { rethrowLiveRelayError, runTool, type McpPolicy } from './common.ts';

interface PortalMeLite {
  gate: {
    phoneNumber: string;
    siteName: string;
    systemFamily?: SystemFamily;
    connType?: ConnType;
    capabilities: GateCapabilities;
  };
  unit: { directoryCode: string; name: string };
  portal: {
    buzzEnabled: boolean;
    requirePasskeyForBuzz: boolean;
    buzzRelayLabels: Array<{ relay: number; name: string }>;
    allBuzzRelayLabels?: Array<{ relay: number; name: string }>;
  };
}

interface PortalStatusLite {
  available: boolean;
  busyReason?: string;
  percent?: number | null;
  cooldownSeconds: number;
  liveRelaysSupported?: boolean;
}

type StatusFetch =
  { kind: 'skipped' } | { kind: 'ok'; status: PortalStatusLite } | { kind: 'error' };

interface GrantedEntrance {
  phone: string;
  gateName: string;
  unitCode: string;
  systemFamily: SystemFamily;
  maxRelays: number;
  available: boolean;
  status: string;
  cooldownSeconds: number;
  requirePasskey: boolean;
  connType: ConnType;
  connTypeLabel: string;
  liveRelaysSupported: boolean;
  liveRelaysReason?: LiveRelaysReason;
  relays: Array<{ relay: number; name: string }>;
}

interface ActivityGate {
  phone: string;
  gateName: string;
  unitCode: string;
}

export function normalizePortalMe(raw: PortalMeLite, fallbackFamily: SystemFamily): PortalMeLite {
  return {
    ...raw,
    gate: {
      ...raw.gate,
      capabilities: normalizeGateCapabilities(
        raw.gate?.capabilities,
        raw.gate?.systemFamily ?? fallbackFamily,
      ),
    },
  };
}

export function hasGrantedRelays(policy: McpPolicy): boolean {
  return Boolean(
    policy.grantedRelays && Object.values(policy.grantedRelays).some((list) => list.length > 0),
  );
}

export function registerResidentTools(
  server: McpServer,
  client: DoorkingApiClient,
  policy: McpPolicy,
): void {
  const canUseEntrances = Boolean(policy.residentOnly || hasGrantedRelays(policy));

  const loadGrantedEntrances = async (includeStatus = true): Promise<GrantedEntrance[]> => {
    const gates = await client.listGates();
    const results = await Promise.all(
      gates.map(async (g): Promise<GrantedEntrance | null> => {
        const phone = g.phoneNumber;
        if (!phone) return null;
        const granted = policy.grantedRelays?.[phone];
        if (policy.grantedRelays && (!granted || !granted.length)) return null;
        const rawMe = await client
          .request<PortalMeLite>('GET', `/api/portal/gates/${encodeURIComponent(phone)}/me`)
          .catch(() => null);
        if (!rawMe) return null;
        const me = normalizePortalMe(rawMe, g.systemFamily);
        const capable = g.capabilities.liveRelays;
        if (capable && !me.portal.buzzEnabled) return null;
        const connType = g.connType;
        const systemFamily = g.systemFamily;
        const maxRelays = g.capabilities.maxRelays;
        const openableRelays = g.openableRelays;
        const allRelays = me.portal.allBuzzRelayLabels ?? me.portal.buzzRelayLabels;
        const allowedRelays = (
          granted ? allRelays.filter((r) => granted.includes(r.relay)) : me.portal.buzzRelayLabels
        ).filter((r) => openableRelays.includes(r.relay));
        if (!allowedRelays.length) return null;
        const statusFetch: StatusFetch =
          includeStatus && capable
            ? await client
                .request<unknown>('GET', `/api/portal/gates/${encodeURIComponent(phone)}/status`)
                .then((s): StatusFetch => {
                  if (
                    typeof s === 'object' &&
                    s !== null &&
                    !Array.isArray(s) &&
                    typeof (s as Record<string, unknown>).available === 'boolean' &&
                    typeof (s as Record<string, unknown>).cooldownSeconds === 'number' &&
                    Number.isFinite((s as Record<string, unknown>).cooldownSeconds)
                  ) {
                    return { kind: 'ok', status: s as PortalStatusLite };
                  }
                  return { kind: 'error' };
                })
                .catch((): StatusFetch => ({ kind: 'error' }))
            : { kind: 'skipped' };
        const st = statusFetch.kind === 'ok' ? statusFetch.status : null;
        const liveRelaysSupported = capable && st?.liveRelaysSupported !== false;
        const liveRelaysReason = g.capabilities.liveRelaysReason;
        const status = !liveRelaysSupported
          ? liveRelaysUnavailableLabel(connType, systemFamily, liveRelaysReason)
          : statusFetch.kind === 'error'
            ? 'Unknown'
            : st && st.busyReason === 'offline'
              ? 'Offline'
              : st && !st.available
                ? `Busy${typeof st.percent === 'number' && Number.isFinite(st.percent) ? ` ${st.percent}%` : ''}`
                : st && st.cooldownSeconds > 0
                  ? `Wait ${st.cooldownSeconds}s`
                  : 'Ready';
        return {
          phone,
          gateName: me.gate.siteName || g.siteName || phone,
          unitCode: me.unit.directoryCode,
          systemFamily,
          maxRelays,
          available:
            liveRelaysSupported &&
            statusFetch.kind !== 'error' &&
            (st ? st.available && st.cooldownSeconds === 0 : true),
          status,
          cooldownSeconds: st?.cooldownSeconds ?? 0,
          requirePasskey: me.portal.requirePasskeyForBuzz,
          connType,
          connTypeLabel: (CONN_TYPE_LABELS as Record<string, string>)[connType] ?? connType,
          liveRelaysSupported,
          ...(liveRelaysReason ? { liveRelaysReason } : {}),
          relays: allowedRelays,
        };
      }),
    );
    return results.filter((entry): entry is GrantedEntrance => entry !== null);
  };

  const loadActivityGates = async (): Promise<ActivityGate[]> => {
    const gates = await client.listGates();
    const results = await Promise.all(
      gates.map(async (g): Promise<ActivityGate | null> => {
        const phone = g.phoneNumber;
        if (!phone) return null;
        const rawMe = await client
          .request<PortalMeLite>('GET', `/api/portal/gates/${encodeURIComponent(phone)}/me`)
          .catch(() => null);
        if (!rawMe || !rawMe.unit?.directoryCode) return null;
        const me = normalizePortalMe(rawMe, g.systemFamily);
        return {
          phone,
          gateName: me.gate.siteName || g.siteName || phone,
          unitCode: me.unit.directoryCode,
        };
      }),
    );
    return results.filter((entry): entry is ActivityGate => entry !== null);
  };

  if (canUseEntrances) {
    server.registerTool(
      'list_my_gate_entrances',
      {
        title: 'List authorized gate entrances',
        description:
          'Lists the gate entrances (relays) this AI client has been authorized to open, along with live availability, cooldown status, connection type, and whether live relays are supported (false when capabilities.liveRelays is false). Never returns keypad entry codes.',
        inputSchema: {},
        annotations: {
          readOnlyHint: true,
          destructiveHint: false,
          idempotentHint: true,
          openWorldHint: false,
        },
      },
      () => runTool(async () => ({ entrances: await loadGrantedEntrances(true) })),
    );

    server.registerTool(
      'open_my_gate',
      {
        title: 'Momentarily open an authorized gate entrance',
        description:
          'Momentarily pulses an authorized gate entrance relay (Buzz Me In) with fail-safe auto-release and 30-second cooldown. Specify relayName (e.g. "Entry") or relay index, plus optional gateName when multiple gates are linked.',
        inputSchema: {
          relayName: z.string().optional().describe('Entrance/relay name, e.g. "Entry" or "Exit".'),
          relay: z
            .number()
            .int()
            .min(0)
            .optional()
            .describe('Optional numeric relay index (bounded by gate capabilities.maxRelays - 1).'),
          gateName: z
            .string()
            .optional()
            .describe('Optional gate/site name or phone when you have access to multiple gates.'),
        },
        annotations: {
          readOnlyHint: false,
          destructiveHint: true,
          idempotentHint: false,
          openWorldHint: true,
        },
      },
      ({ relayName, relay, gateName }) =>
        runTool(async () => {
          const entrances = await loadGrantedEntrances(false);
          if (!entrances.length)
            throw new Error('No gate entrances are authorized for this AI client.');
          const wantedGate = (gateName || '').trim().toLowerCase();
          const gateMatches = wantedGate
            ? entrances.filter(
                (e) =>
                  e.gateName.toLowerCase().includes(wantedGate) ||
                  e.phone.includes(wantedGate.replace(/\D/g, '') || '__none__'),
              )
            : entrances;
          if (!gateMatches.length) {
            throw new Error(
              `No gate matched "${gateName}". Available: ${entrances.map((e) => e.gateName).join(', ')}`,
            );
          }
          if (relay !== undefined) {
            const outOfRange = gateMatches.every((g) => relay >= g.maxRelays);
            if (outOfRange) {
              const boundText = gateMatches
                .map((g) => `${g.gateName}: 0-${g.maxRelays - 1}`)
                .join(', ');
              throw new Error(`Relay index ${relay} is out of range (${boundText}).`);
            }
          }
          const candidates = gateMatches.flatMap((g) =>
            g.relays.map((r) => ({ gate: g, relay: r })),
          );
          const wantedRelay = (relayName || '').trim().toLowerCase();
          let matched = candidates;
          if (relay !== undefined) {
            matched = candidates.filter((c) => c.relay.relay === relay);
          } else if (wantedRelay) {
            const exact = candidates.filter((c) => c.relay.name.toLowerCase() === wantedRelay);
            matched = exact.length
              ? exact
              : candidates.filter(
                  (c) =>
                    c.relay.name.toLowerCase().includes(wantedRelay) ||
                    wantedRelay.includes(c.relay.name.toLowerCase()),
                );
          }
          const [target, ...others] = matched;
          if (!target) {
            throw new Error(
              `No authorized entrance matched. Available: ${candidates.map((c) => `${c.relay.name} (${c.gate.gateName})`).join(', ')}`,
            );
          }
          if (others.length) {
            throw new Error(
              `Multiple entrances match; please specify gateName and relayName. Matches: ${matched.map((c) => `${c.relay.name} at ${c.gate.gateName}`).join(', ')}`,
            );
          }
          if (!target.gate.liveRelaysSupported) {
            throw new Error(
              liveRelaysUnsupportedMessage(
                target.gate.connType,
                target.gate.systemFamily,
                target.gate.liveRelaysReason,
              ),
            );
          }
          const res = await client
            .request<{ ok: boolean; alreadyOpen?: boolean }>(
              'POST',
              `/api/portal/gates/${encodeURIComponent(target.gate.phone)}/buzz`,
              { relay: target.relay.relay, code: target.gate.unitCode },
            )
            .catch(rethrowLiveRelayError);
          return {
            ok: true,
            gateName: target.gate.gateName,
            relay: target.relay.relay,
            relayName: target.relay.name,
            alreadyOpen: Boolean(res.alreadyOpen),
            message: res.alreadyOpen
              ? `${target.relay.name} is already open.`
              : `${target.relay.name} opened.`,
          };
        }),
    );
  }

  if (policy.allowResidentActivity) {
    server.registerTool(
      'get_my_recent_activity',
      {
        title: 'Get my recent gate activity',
        description:
          'Lists recent gate activity strictly for your own linked unit (never exposes keypad entry codes or other residents).',
        inputSchema: {
          gateName: z
            .string()
            .optional()
            .describe('Optional gate/site name when multiple gates are linked.'),
          limit: z
            .number()
            .int()
            .min(1)
            .max(50)
            .optional()
            .describe('Max entries to return (default 15).'),
        },
        annotations: {
          readOnlyHint: true,
          destructiveHint: false,
          idempotentHint: true,
          openWorldHint: false,
        },
      },
      ({ gateName, limit = 15 }) =>
        runTool(async () => {
          const gates = await loadActivityGates();
          if (!gates.length) throw new Error('No accessible gates found.');
          const wantedGate = (gateName || '').trim().toLowerCase();
          const target = wantedGate
            ? gates.find(
                (g) =>
                  g.gateName.toLowerCase().includes(wantedGate) ||
                  g.phone.includes(wantedGate.replace(/\D/g, '') || '__none__'),
              )
            : gates[0];
          if (!target) throw new Error(`No gate matched "${gateName}".`);
          const act = await client.request<{ rows?: Array<Record<string, unknown>> }>(
            'GET',
            `/api/portal/gates/${encodeURIComponent(target.phone)}/activity?code=${encodeURIComponent(target.unitCode)}`,
          );
          const rows = (act.rows || []).slice(0, limit).map((r) => ({
            date: r.date,
            time: r.time,
            eventType: r.source === 'portal' ? r.eventType || 'Portal Open' : r.eventType,
            access: r.access,
            relay: r.relay,
          }));
          return { gateName: target.gateName, unitCode: target.unitCode, rows };
        }),
    );
  }
}
