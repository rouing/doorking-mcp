/**
 * @module client
 *
 * Thin REST API client for DoorKing Gate Manager (`api/`).
 * Never touches PostgreSQL, config files, DKS Cloud, or direct gate links — every operation is an authenticated HTTP call.
 */
import crypto from 'node:crypto';

export type HttpMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';

export type KnownConnType =
  | 'dks_cellular'
  | 'dks_data_ip'
  | 'dks_voip'
  | 'im_server_modem'
  | 'network_tcp'
  | 'rs232'
  | 'serial_bridge'
  | 'local_serial';

export type ConnType = KnownConnType | (string & {});

export type SystemFamily = 'series30' | 'series4e' | 'series1812';

export type LiveRelaysReason = 'connection' | 'family' | 'boardRevision';

export interface BoardInfo {
  boardId: number;
  fwRev: number;
  compatSuffix: string;
}

export type GateSettingKind =
  | 'text'
  | 'number'
  | 'bool'
  | 'enum'
  | 'timeRange'
  | 'dayMask'
  | 'relayMask'
  | 'date'
  | 'device';

export interface GateSettingOption {
  value: string;
  label: string;
}

export interface GateCapabilities {
  systemFamily: SystemFamily;
  liveRelays: boolean;
  fullImageSync: boolean;
  incrementalTransactions: boolean;
  serverInitiated: boolean;
  maxRelays: number;
  builtInRelays: number;
  maxDirectorySlots: number;
  imageSizeBytes: number;
  writesEnabled: boolean;
  supportsTracker: boolean;
  supportsElevators: boolean;
  supportsApb: boolean;
  supportsAreaCodes: boolean;
  supportsDirDigits: boolean;
  supportsHiddenDirectory: boolean;
  supportsFlashCodes: boolean;
  supportsCallForward: boolean;
  supportsDnd: boolean;
  supportsBoardEmail: boolean;
  supportsDeviceTypes: boolean;
  supportsResidentTimeZones: boolean;
  entryCodeDigits: number;
  allowedConnTypes: ConnType[];
  areaCodeModes?: Array<10 | 255>;
  supportsOutsideLineDigit?: boolean;
  supportsDownloadStamps?: boolean;
  supportsMemPlus?: boolean;
  supportsRelay0?: boolean;
  supportsCards?: boolean;
  supportsSecurityLevels?: boolean;
  serialBauds?: number[];
  localRelays?: boolean;
  liveRelaysReason?: LiveRelaysReason;
}

export const SERIES30_ALLOWED_CONN_TYPES: readonly ConnType[] = [
  'dks_cellular',
  'dks_data_ip',
  'dks_voip',
  'im_server_modem',
  'network_tcp',
  'rs232',
  'serial_bridge',
  'local_serial',
];

export const SERIES4E_ALLOWED_CONN_TYPES: readonly ConnType[] = [
  'im_server_modem',
  'rs232',
  'local_serial',
];

export const SERIES1812_ALLOWED_CONN_TYPES: readonly ConnType[] = [
  'dks_cellular',
  'im_server_modem',
  'network_tcp',
  'rs232',
  'local_serial',
];

function series30CapabilityDefaults(
  flags: Pick<GateCapabilities, 'liveRelays' | 'fullImageSync' | 'incrementalTransactions' | 'serverInitiated'>,
): GateCapabilities {
  return {
    systemFamily: 'series30',
    ...flags,
    maxRelays: 19,
    builtInRelays: 3,
    maxDirectorySlots: 3000,
    imageSizeBytes: 131072,
    writesEnabled: true,
    supportsTracker: true,
    supportsElevators: true,
    supportsApb: true,
    supportsAreaCodes: true,
    supportsDirDigits: true,
    supportsHiddenDirectory: true,
    supportsFlashCodes: false,
    supportsCallForward: false,
    supportsDnd: false,
    supportsBoardEmail: false,
    supportsDeviceTypes: false,
    supportsResidentTimeZones: false,
    entryCodeDigits: 4,
    allowedConnTypes: [...SERIES30_ALLOWED_CONN_TYPES],
    areaCodeModes: [10, 255],
    supportsOutsideLineDigit: true,
    supportsDownloadStamps: true,
    supportsMemPlus: false,
    supportsRelay0: true,
    supportsCards: true,
    supportsSecurityLevels: true,
    serialBauds: [9600, 19200],
    localRelays: true,
  };
}

function series4eCapabilityDefaults(connType: ConnType): GateCapabilities {
  return {
    systemFamily: 'series4e',
    liveRelays: false,
    liveRelaysReason: 'family',
    fullImageSync: connType !== 'im_server_modem',
    incrementalTransactions: connType === 'im_server_modem',
    serverInitiated: connType !== 'local_serial',
    maxRelays: 19,
    builtInRelays: 3,
    maxDirectorySlots: 3000,
    imageSizeBytes: 131072,
    writesEnabled: true,
    supportsTracker: true,
    supportsElevators: true,
    supportsApb: false,
    supportsAreaCodes: true,
    supportsDirDigits: true,
    supportsHiddenDirectory: true,
    supportsFlashCodes: false,
    supportsCallForward: false,
    supportsDnd: false,
    supportsBoardEmail: false,
    supportsDeviceTypes: false,
    supportsResidentTimeZones: false,
    entryCodeDigits: 4,
    allowedConnTypes: [...SERIES4E_ALLOWED_CONN_TYPES],
    areaCodeModes: [10],
    supportsOutsideLineDigit: false,
    supportsDownloadStamps: true,
    supportsMemPlus: true,
    supportsRelay0: true,
    supportsCards: true,
    supportsSecurityLevels: true,
    serialBauds: [9600, 19200],
    localRelays: false,
  };
}

function series1812CapabilityDefaults(connType: ConnType): GateCapabilities {
  return {
    systemFamily: 'series1812',
    liveRelays: connType === 'dks_cellular' || connType === 'network_tcp',
    fullImageSync: true,
    incrementalTransactions: false,
    serverInitiated: connType !== 'local_serial',
    maxRelays: 8,
    builtInRelays: 2,
    maxDirectorySlots: 100,
    imageSizeBytes: 6144,
    writesEnabled: false,
    supportsTracker: false,
    supportsElevators: false,
    supportsApb: false,
    supportsAreaCodes: false,
    supportsDirDigits: false,
    supportsHiddenDirectory: false,
    supportsFlashCodes: true,
    supportsCallForward: true,
    supportsDnd: true,
    supportsBoardEmail: true,
    supportsDeviceTypes: true,
    supportsResidentTimeZones: true,
    entryCodeDigits: 5,
    allowedConnTypes: [...SERIES1812_ALLOWED_CONN_TYPES],
    areaCodeModes: [],
    supportsOutsideLineDigit: false,
    supportsDownloadStamps: false,
    supportsMemPlus: false,
    supportsRelay0: true,
    supportsCards: false,
    supportsSecurityLevels: false,
    serialBauds: [9600, 19200],
    localRelays: false,
  };
}

/** Mirrors `api/src/gate-pull.ts` Series-30 connection metadata; used when an older API omits `capabilities`. */
export const CONN_TYPE_CAPABILITIES: Record<KnownConnType, GateCapabilities> = {
  dks_cellular: series30CapabilityDefaults({ liveRelays: true, fullImageSync: false, incrementalTransactions: false, serverInitiated: true }),
  dks_data_ip: series30CapabilityDefaults({ liveRelays: true, fullImageSync: true, incrementalTransactions: false, serverInitiated: true }),
  dks_voip: series30CapabilityDefaults({ liveRelays: true, fullImageSync: true, incrementalTransactions: false, serverInitiated: true }),
  im_server_modem: series30CapabilityDefaults({ liveRelays: false, fullImageSync: false, incrementalTransactions: true, serverInitiated: true }),
  network_tcp: series30CapabilityDefaults({ liveRelays: true, fullImageSync: true, incrementalTransactions: false, serverInitiated: true }),
  rs232: series30CapabilityDefaults({ liveRelays: true, fullImageSync: true, incrementalTransactions: false, serverInitiated: true }),
  serial_bridge: series30CapabilityDefaults({ liveRelays: true, fullImageSync: true, incrementalTransactions: false, serverInitiated: true }),
  local_serial: series30CapabilityDefaults({ liveRelays: false, fullImageSync: true, incrementalTransactions: false, serverInitiated: false }),
};

/** Display labels, mirroring `api/src/gate-pull.ts`. */
export const CONN_TYPE_LABELS: Record<KnownConnType, string> = {
  dks_cellular: 'DKS Cellular',
  dks_data_ip: 'DKS Data over IP',
  dks_voip: 'DKS VoIP Voice + Data',
  im_server_modem: 'IM Server Modem',
  network_tcp: 'Network (TCP)',
  rs232: 'RS-232 Direct',
  serial_bridge: 'Serial Bridge',
  local_serial: 'Local RS-232 (Web Serial)',
};

/** Admin-only link details that must never reach an MCP client, even if an API reply includes them. */
const LINK_TARGET_FIELDS = ['netHost', 'netPort', 'serialDevice', 'serialBaud', 'dksPhone', 'bridgeDevice'] as const;

export const LIVE_RELAYS_UNSUPPORTED = 'Live relay control is not supported for IM Server Modem connections.';

export const LOCAL_SERIAL_LIVE_RELAYS_UNSUPPORTED =
  'Server-side live relays are not available for Local RS-232 gates. Plug in via Web Serial from a desktop browser to test relays on-site.';

export const SERIES4E_LIVE_RELAYS_UNSUPPORTED =
  'Live relay control is not supported on Series 4E gates.';

export const RS232_1812_LIVE_RELAYS_UNSUPPORTED =
  'Live relay control is not supported over RS-232 Direct for DoorKing 1812 gates. Use DKS Cellular or Network (TCP) for live relays.';

export const LOCAL_SERIAL_1812_LIVE_RELAYS_UNSUPPORTED =
  'Live relay control is not supported over Local RS-232 (Web Serial) for DoorKing 1812 gates.';

export const LOCAL_SERIAL_SYNC_UNSUPPORTED =
  'This gate uses Local RS-232 (Web Serial) and cannot be synced from the server. Connect via Web Serial in a desktop Chromium browser (Chrome, Edge, or Opera) to pull or send changes.';

export const WRITES_1812_DISABLED =
  'DoorKing 1812 flash writes are currently disabled (server setting dks.enable1812Writes is off). Pulls and live relays still work, but sending changes is blocked.';

export function resolveSystemFamily(family?: unknown, capsFamily?: unknown): SystemFamily {
  if (family === 'series1812' || capsFamily === 'series1812') return 'series1812';
  if (family === 'series4e' || capsFamily === 'series4e') return 'series4e';
  return 'series30';
}

export function liveRelaysUnsupportedMessage(connType?: ConnType, systemFamily: SystemFamily = 'series30'): string {
  if (systemFamily === 'series4e') return SERIES4E_LIVE_RELAYS_UNSUPPORTED;
  if (systemFamily === 'series1812') {
    if (connType === 'local_serial') return LOCAL_SERIAL_1812_LIVE_RELAYS_UNSUPPORTED;
    if (connType === 'rs232') return RS232_1812_LIVE_RELAYS_UNSUPPORTED;
    return LIVE_RELAYS_UNSUPPORTED;
  }
  return connType === 'local_serial' ? LOCAL_SERIAL_LIVE_RELAYS_UNSUPPORTED : LIVE_RELAYS_UNSUPPORTED;
}

export function liveRelaysUnavailableLabel(
  connType?: ConnType,
  systemFamily: SystemFamily = 'series30',
  liveRelaysReason?: LiveRelaysReason,
): string {
  if (liveRelaysReason === 'family' || systemFamily === 'series4e') {
    return systemFamily === 'series4e' ? 'Not supported on Series 4E' : 'Not supported on this board family';
  }
  if (liveRelaysReason === 'boardRevision') {
    return 'Not supported on this board revision';
  }
  if (connType === 'local_serial') return 'Not supported on Local RS-232 (Web Serial)';
  if (systemFamily === 'series1812' && connType === 'rs232') return 'Not supported on RS-232 Direct (1812)';
  return 'Not supported on IM Server Modem';
}

export interface GateInfo {
  phoneNumber?: string;
  siteName?: string;
  addedAt?: string;
  role?: string;
  systemFamily?: SystemFamily;
  boardInfo?: BoardInfo | null;
  connType?: ConnType;
  capabilities?: Partial<GateCapabilities>;
  openableRelays?: number[];
}

export type NormalizedGateInfo = GateInfo & {
  systemFamily: SystemFamily;
  connType: ConnType;
  connTypeLabel: string;
  capabilities: GateCapabilities;
};

/** Computes default capabilities for a connection type and system family when an older API omits fields. */
export function defaultCapabilitiesFor(connType: ConnType, systemFamily: SystemFamily = 'series30'): GateCapabilities {
  if (systemFamily === 'series1812') return series1812CapabilityDefaults(connType);
  if (systemFamily === 'series4e') return series4eCapabilityDefaults(connType);
  const knownType = Object.hasOwn(CONN_TYPE_CAPABILITIES, connType) ? (connType as KnownConnType) : null;
  const base = knownType ? CONN_TYPE_CAPABILITIES[knownType] : CONN_TYPE_CAPABILITIES.dks_cellular;
  return { ...base, allowedConnTypes: [...base.allowedConnTypes] };
}

/** Fills `systemFamily`, `connType` (default `dks_cellular`), `connTypeLabel`, and `capabilities`, and drops direct-link target fields. */
export function normalizeGateInfo(gate: GateInfo): NormalizedGateInfo {
  const rawType = typeof gate.connType === 'string' && gate.connType.trim() ? gate.connType : 'dks_cellular';
  const knownType = Object.hasOwn(CONN_TYPE_CAPABILITIES, rawType) ? (rawType as KnownConnType) : null;
  const systemFamily = resolveSystemFamily(gate.systemFamily, gate.capabilities?.systemFamily);
  const safe: Record<string, unknown> = { ...gate };
  for (const field of LINK_TARGET_FIELDS) delete safe[field];
  const defaults = defaultCapabilitiesFor(rawType, systemFamily);
  const caps = gate.capabilities;
  return {
    ...(safe as GateInfo),
    ...(Array.isArray(gate.openableRelays) ? { openableRelays: [...gate.openableRelays] } : {}),
    systemFamily,
    connType: rawType,
    connTypeLabel: knownType ? CONN_TYPE_LABELS[knownType] : rawType,
    capabilities: caps
      ? {
        ...defaults,
        ...caps,
        systemFamily,
        allowedConnTypes: Array.isArray(caps.allowedConnTypes) ? [...caps.allowedConnTypes] : [...defaults.allowedConnTypes],
        areaCodeModes: Array.isArray(caps.areaCodeModes) ? [...caps.areaCodeModes] : [...(defaults.areaCodeModes ?? [])],
        serialBauds: Array.isArray(caps.serialBauds) ? [...caps.serialBauds] : [...(defaults.serialBauds ?? [])],
      }
      : defaults,
  };
}

export interface ResidentRow {
  directoryCode?: string;
  name?: string;
  type?: string;
  hidden?: boolean;
  areaCode?: string;
  areaCodeIndex?: number | null;
  phone?: string;
  entryCode?: string;
  securityLevel?: number | '';
  elevatorRef?: number | '';
  floor?: number | '';
  cards?: string[];
  entryOffset?: number | null;
  recordOffset?: number | null;
  slotIndex?: number;
  dirCodeByte?: number;
  deviceOnly?: boolean;
  devType?: 'card' | 'transmitter' | 'access_code' | 'other' | '';
  deviceNumber?: string;
  timeZones?: number[];
  relayMode?: 'momentary' | 'hold';
  note?: string;
  email?: string;
  portalEnabled?: boolean;
  portalInvited?: boolean;
}

export interface WorkingCopyCache {
  exists?: boolean;
  edited?: boolean;
  conflicts?: Array<{ kind: string; key: string; label: string; gate: string; mine: string }>;
}

export interface ResidentsReply {
  rows?: ResidentRow[];
  unassignedCards?: string[];
  areaCodes?: Array<{ index?: number; code?: string }>;
  emptyCodes?: string[];
  dirDigits?: number;
  cache?: WorkingCopyCache;
  pulled?: string;
  saved?: string;
  duplicates?: Array<Record<string, unknown>>;
}

export interface TransactionRow {
  ts?: number;
  minute?: string;
  date?: string;
  time?: string;
  eventType?: string;
  number?: string | null;
  lookup?: string | null;
  name?: string;
  access?: string;
  relay?: string;
  apb?: string;
  directoryCode?: string;
  camera?: boolean;
  raw?: string;
  emailSent?: boolean;
}

export interface DataReply {
  transactions: { updated: string; rows: TransactionRow[]; next?: number | null } | null;
  apbEnabled?: boolean;
}

export interface GateSettingRow {
  key?: string;
  group?: string;
  name?: string;
  offset?: number;
  size?: number;
  value?: string;
  gate?: string;
  editable?: boolean;
  secret?: boolean;
  note?: string | null;
  maxLength?: number | null;
  kind?: GateSettingKind;
  min?: number;
  max?: number;
  options?: GateSettingOption[];
  minFwRev?: number;
  maxFwRev?: number;
  help?: string;
}

export interface SettingsReply {
  fields?: GateSettingRow[];
  boardInfo?: BoardInfo | null;
  pulled?: string;
  saved?: string;
  cache?: { exists?: boolean; edited?: boolean };
}

export interface Job {
  state: string;
  what?: string;
  phoneNumber?: string;
  user?: string;
  startedAt?: string;
  finishedAt?: string;
  log: string[];
  error?: string;
  busyElsewhere?: boolean;
  linkOffline?: true;
}

export interface BridgeDeviceInfo {
  id: string;
  displayId?: string;
  name: string;
  state?: string;
  online: boolean;
  serialReady: boolean | null;
  boardVariant: 'p4-eth' | 'p4-wifi6' | (string & {}) | null;
  chipRev: string | null;
  keySource: 'ecdsa_efuse' | 'nvs_sw' | (string & {}) | null;
  connectedSince?: string | null;
  lastSeenAt?: string | null;
  firmware: string | null;
  link?: 'ethernet' | 'wifi' | (string & {}) | null;
  wifiRssi?: number | null;
  uptimeS?: number | null;
  serialBaud: number | null;
  counters?: { rxBytes: number; txBytes: number; dropped: number } | null;
  registeredBy?: string;
  registeredAt?: string;
  gatePhone?: string;
  active?: boolean;
  revokedAt?: string | null;
  radio: Record<string, unknown> | null;
  features: string[] | null;
  adminInFlight?: string | null;
  stickUpdate?: Record<string, unknown> | null;
}

export interface BridgeGateReply {
  bridge: BridgeDeviceInfo | null;
  serialBaudWarning?: string;
}

export interface Relay {
  relay?: number;
  code?: string;
  state?: string;
  name?: string;
}

export interface Schedule {
  id?: string;
  phoneNumber?: string;
  user?: string;
  enabled?: boolean;
  name?: string;
  actions?: string[];
  time?: string;
  days?: number[];
  createdAt?: string;
  nextRun?: string | null;
  lastRun?: string | null;
  lastResult?: string | null;
  lastError?: string | null;
  queued?: boolean;
}

export interface HistoryEvent {
  id?: string;
  time?: string;
  user?: string;
  action?: string;
  summary?: string;
  result?: string;
  error?: string;
  details?: Array<{
    key?: string;
    label?: string;
    change?: string;
    fields?: Array<{ field?: string; from?: string; to?: string }>;
  }>;
  revertible?: boolean;
  revertedBy?: Record<string, unknown> | null;
}

export interface SendPreview {
  changedBlocks: Record<string, number[]>;
  residentCounts: number[];
  changes?: Array<{
    key: string;
    label: string;
    change: 'added' | 'removed' | 'changed';
    fields: Array<{ field: string; from: string; to: string }>;
  }>;
}

export class DoorkingApiError extends Error {
  readonly status: number;
  readonly body: Record<string, unknown>;

  constructor(message: string, status: number, body: Record<string, unknown>) {
    super(message);
    this.name = 'DoorkingApiError';
    this.status = status;
    this.body = body;
  }
}

export interface DoorkingClientOptions {
  baseUrl: string;
  token: string;
  defaultGate?: string;
  timeoutMs?: number;
}

export function cleanPhone(phone: string): string {
  return String(phone || '').replace(/\D/g, '');
}

/** Deterministic hash of a SendPreview used to confirm the exact pending diff before `send_to_gate`. */
export function hashSendPreview(preview: SendPreview): string {
  const canonical = JSON.stringify({
    changedBlocks: preview.changedBlocks || {},
    changes: preview.changes || [],
  });
  return crypto.createHash('sha256').update(canonical).digest('hex').slice(0, 16);
}

export class DoorkingApiClient {
  readonly baseUrl: string;
  private readonly token: string;
  readonly defaultGate: string;
  readonly timeoutMs: number;

  constructor(opts: DoorkingClientOptions) {
    this.baseUrl = opts.baseUrl.replace(/\/+$/, '');
    this.token = opts.token.trim();
    this.defaultGate = cleanPhone(opts.defaultGate || '');
    this.timeoutMs = opts.timeoutMs ?? 20_000;
    if (!this.baseUrl) throw new Error('DOORKING_API_URL is required');
    if (!this.token) throw new Error('DOORKING_API_KEY or DOORKING_BEARER_TOKEN is required');
  }

  get isGateApiKey(): boolean {
    return this.token.startsWith('dkg_');
  }

  async request<T = Record<string, unknown>>(method: HttpMethod, urlPath: string, body?: unknown): Promise<T> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    timer.unref();
    try {
      const headers: Record<string, string> = {
        Authorization: `Bearer ${this.token}`,
        Accept: 'application/json',
      };
      const sendBody = method !== 'GET' && !(method === 'DELETE' && body === undefined);
      if (sendBody) headers['Content-Type'] = 'application/json';
      const res = await fetch(`${this.baseUrl}${urlPath}`, {
        method,
        headers,
        body: sendBody ? JSON.stringify(body ?? {}) : undefined,
        signal: controller.signal,
      });
      const data = await res.json().catch(() => ({})) as Record<string, unknown>;
      if (!res.ok) {
        const msg = typeof data.error === 'string' ? data.error : `HTTP ${res.status} on ${method} ${urlPath}`;
        throw new DoorkingApiError(msg, res.status, data);
      }
      return data as T;
    } finally {
      clearTimeout(timer);
    }
  }

  private resolvedKeyGate: string | null = null;

  private async resolveApiKeyGate(): Promise<string> {
    if (this.defaultGate) return this.defaultGate;
    if (this.resolvedKeyGate) return this.resolvedKeyGate;
    const info = await this.request<{ phone?: string }>('GET', '/api/key-info');
    if (info.phone) {
      this.resolvedKeyGate = cleanPhone(info.phone);
      return this.resolvedKeyGate;
    }
    throw new Error('Pass the "phone" parameter or set DOORKING_DEFAULT_GATE when using a per-gate API key.');
  }

  async resolveGate(phone?: string): Promise<string> {
    const explicit = cleanPhone(phone || '');
    if (explicit) return explicit;
    if (this.defaultGate) return this.defaultGate;
    if (!this.isGateApiKey) {
      const { gates } = await this.request<{ gates: GateInfo[] }>('GET', '/api/gates');
      const first = gates[0];
      if (gates.length === 1 && first) return cleanPhone(first.phoneNumber || '');
      if (gates.length > 1) {
        throw new Error(`Multiple gates available (${gates.map((g) => g.phoneNumber).join(', ')}); pass the "phone" parameter.`);
      }
      throw new Error('No gates are accessible for this account.');
    }
    return this.resolveApiKeyGate();
  }

  gatePath(phone: string, sub = ''): string {
    return `/api/gates/${encodeURIComponent(cleanPhone(phone))}${sub}`;
  }

  async listGates(): Promise<GateInfo[]> {
    if (this.isGateApiKey) {
      const phone = await this.resolveApiKeyGate();
      return [await this.getGate(phone)];
    }
    const reply = await this.request<{ gates: GateInfo[] }>('GET', '/api/gates');
    return (reply.gates || []).map(normalizeGateInfo);
  }

  async getGate(phone: string): Promise<NormalizedGateInfo> {
    return normalizeGateInfo(await this.request<GateInfo>('GET', this.gatePath(phone)));
  }
}
