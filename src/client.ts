/**
 * @module client
 *
 * Thin REST API client for DoorKing Gate Manager (`api/`).
 * Never touches PostgreSQL, config files, DKS Cloud, or direct gate links — every operation is an authenticated HTTP call.
 */
import { StaticTokenProvider, type TokenProvider } from './token-provider.ts';
import type {
  ApiKeyScope,
  BoardInfo,
  BoardRevision,
  CloudConflictItem,
  CloudRecoveryAction,
  ConnType,
  GateCapabilities,
  GateInfo,
  GateRole,
  GateSettingKind,
  GateSettingOption,
  Job,
  JobErrorCode,
  JobSendResult,
  LiveRelaysReason,
  SendBlocker,
  SendChange,
  SendDiffField,
  SystemFamily,
} from '@rouing/doorking-protocol';
import type { DormantNote, SettingDormancy } from '@rouing/doorking-protocol/contracts';

export type {
  BoardInfo,
  CloudConflictItem,
  CloudRecoveryAction,
  ConnType,
  DormantNote,
  GateCapabilities,
  GateInfo,
  Job,
  JobErrorCode,
  JobSendResult,
  LiveRelaysReason,
  SendBlocker,
  SendChange,
  SendDiffField,
  SystemFamily,
};

export type HttpMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';

export const CONN_TYPE_LABELS: Record<ConnType, string> = {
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
const LINK_TARGET_FIELDS = [
  'netHost',
  'netPort',
  'serialDevice',
  'serialBaud',
  'dksPhone',
  'bridgeDevice',
  'dkCloudEntrySystemId',
] as const;

export const LIVE_RELAYS_UNSUPPORTED =
  'Live relay control is not supported for IM Server Modem connections.';

export const LOCAL_SERIAL_LIVE_RELAYS_UNSUPPORTED =
  'Server-side live relays are not available for Local RS-232 gates. Plug in via Web Serial from a desktop browser to test relays on-site.';

export const BOARD_REVISION_LIVE_RELAYS_UNAVAILABLE_RESIDENT =
  'Live relay control is not available on this gate.';

export const SYSTEM_FAMILY_LABELS: Record<SystemFamily, string> = {
  series30: 'Series 30',
  series4e: 'Series 4E (1803PC/1815/1817/1818)',
  series1812: 'Series 1812',
};

const SYSTEM_FAMILY_BADGES: Record<SystemFamily, string> = {
  series30: 'Series 30',
  series4e: 'Series 4E',
  series1812: 'Series 1812',
};

export function systemFamilyLabel(systemFamily: SystemFamily): string {
  return SYSTEM_FAMILY_LABELS[systemFamily];
}

export const RS232_1812_LIVE_RELAYS_UNSUPPORTED =
  'Live relay control is not supported over RS-232 Direct for DoorKing 1812 gates. Use DKS Cellular or Network (TCP) for live relays.';

export const LOCAL_SERIAL_1812_LIVE_RELAYS_UNSUPPORTED =
  'Live relay control is not supported over Local RS-232 (Web Serial) for DoorKing 1812 gates.';

export const LOCAL_SERIAL_SYNC_UNSUPPORTED =
  'This gate uses Local RS-232 (Web Serial) and cannot be synced from the server. Connect via Web Serial in a desktop Chromium browser (Chrome, Edge, or Opera) to pull or send changes.';

export const WRITES_1812_DISABLED =
  'DoorKing 1812 flash writes are currently disabled (server setting dks.enable1812Writes is off). Pulls and live relays still work, but sending changes is blocked.';

export function liveRelaysUnsupportedMessage(
  connType: ConnType,
  systemFamily: SystemFamily,
  liveRelaysReason?: LiveRelaysReason,
  boardRevision?: BoardRevision | null,
  liveRelaysMessage?: string | null,
): string {
  if (liveRelaysReason === 'boardRevision') {
    if (boardRevision) {
      return (
        liveRelaysMessage ||
        `Live relay control is unavailable for board revision ${boardRevision}. Update the board revision under Gate connection in System Settings if the hardware was upgraded.`
      );
    }
    return BOARD_REVISION_LIVE_RELAYS_UNAVAILABLE_RESIDENT;
  }
  if (liveRelaysMessage) return liveRelaysMessage;
  if (liveRelaysReason === 'family' || (!liveRelaysReason && systemFamily === 'series4e')) {
    return `Live relay control is not supported on ${SYSTEM_FAMILY_BADGES[systemFamily]} gates.`;
  }
  if (systemFamily === 'series1812') {
    if (connType === 'local_serial') return LOCAL_SERIAL_1812_LIVE_RELAYS_UNSUPPORTED;
    if (connType === 'rs232') return RS232_1812_LIVE_RELAYS_UNSUPPORTED;
    return LIVE_RELAYS_UNSUPPORTED;
  }
  return connType === 'local_serial'
    ? LOCAL_SERIAL_LIVE_RELAYS_UNSUPPORTED
    : LIVE_RELAYS_UNSUPPORTED;
}

export function liveRelaysUnavailableLabel(
  connType: ConnType | undefined,
  systemFamily: SystemFamily,
  liveRelaysReason?: LiveRelaysReason,
): string {
  if (liveRelaysReason === 'boardRevision') {
    return 'Not supported on this board revision';
  }
  if (liveRelaysReason === 'family' || (!liveRelaysReason && systemFamily === 'series4e')) {
    return `Not supported on ${SYSTEM_FAMILY_BADGES[systemFamily]}`;
  }
  if (connType === 'local_serial') return 'Not supported on Local RS-232 (Web Serial)';
  if (systemFamily === 'series1812' && connType === 'rs232')
    return 'Not supported on RS-232 Direct (1812)';
  return 'Not supported on IM Server Modem';
}

export type NormalizedGateInfo = GateInfo & {
  systemFamilyLabel: string;
  connTypeLabel: string;
};

const isSystemFamily = (value: unknown): value is SystemFamily =>
  typeof value === 'string' && Object.hasOwn(SYSTEM_FAMILY_LABELS, value);
const isConnType = (value: unknown): value is ConnType =>
  typeof value === 'string' && Object.hasOwn(CONN_TYPE_LABELS, value);
const isAreaCodeMode = (value: unknown): value is 10 | 255 => value === 10 || value === 255;
const boolOrFalse = (value: unknown): boolean => value === true;
const countOrZero = (value: unknown): number =>
  typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? value : 0;

/**
 * Local fail-closed mirror of `@rouing/doorking-protocol`'s `normalizeGateCapabilities`
 * so `mcp/` keeps protocol as a type-only devDependency (secret-free `npm ci --omit=dev` Docker build).
 * Verified for exact parity in `test/mcp.test.ts`.
 */
export function normalizeGateCapabilities(
  raw?: Partial<GateCapabilities> | null,
  fallbackFamily?: SystemFamily,
): GateCapabilities {
  const input = raw && typeof raw === 'object' ? raw : ({} as Partial<GateCapabilities>);
  const systemFamily: SystemFamily = isSystemFamily(input.systemFamily)
    ? input.systemFamily
    : isSystemFamily(fallbackFamily)
      ? fallbackFamily
      : 'series30';
  const liveRelaysReason =
    input.liveRelaysReason === 'connection' ||
    input.liveRelaysReason === 'family' ||
    input.liveRelaysReason === 'boardRevision'
      ? input.liveRelaysReason
      : undefined;
  const out: GateCapabilities = {
    systemFamily,
    liveRelays: boolOrFalse(input.liveRelays),
    fullImageSync: boolOrFalse(input.fullImageSync),
    incrementalTransactions: boolOrFalse(input.incrementalTransactions),
    serverInitiated: boolOrFalse(input.serverInitiated),
    maxRelays: countOrZero(input.maxRelays),
    builtInRelays: countOrZero(input.builtInRelays),
    maxDirectorySlots: countOrZero(input.maxDirectorySlots),
    imageSizeBytes: countOrZero(input.imageSizeBytes),
    writesEnabled: boolOrFalse(input.writesEnabled),
    supportsTracker: boolOrFalse(input.supportsTracker),
    supportsElevators: boolOrFalse(input.supportsElevators),
    supportsApb: boolOrFalse(input.supportsApb),
    supportsAreaCodes: boolOrFalse(input.supportsAreaCodes),
    supportsDirDigits: boolOrFalse(input.supportsDirDigits),
    supportsHiddenDirectory: boolOrFalse(input.supportsHiddenDirectory),
    supportsFlashCodes: boolOrFalse(input.supportsFlashCodes),
    supportsCallForward: boolOrFalse(input.supportsCallForward),
    supportsDnd: boolOrFalse(input.supportsDnd),
    supportsBoardEmail: boolOrFalse(input.supportsBoardEmail),
    supportsDeviceTypes: boolOrFalse(input.supportsDeviceTypes),
    supportsResidentTimeZones: boolOrFalse(input.supportsResidentTimeZones),
    entryCodeDigits:
      input.entryCodeDigits === 4 || input.entryCodeDigits === 5 ? input.entryCodeDigits : 0,
    allowedConnTypes: Array.isArray(input.allowedConnTypes)
      ? input.allowedConnTypes.filter(isConnType)
      : [],
    areaCodeModes: Array.isArray(input.areaCodeModes)
      ? input.areaCodeModes.filter(isAreaCodeMode)
      : [],
    supportsOutsideLineDigit: boolOrFalse(input.supportsOutsideLineDigit),
    supportsDownloadStamps: boolOrFalse(input.supportsDownloadStamps),
    supportsMemPlus: boolOrFalse(input.supportsMemPlus),
    supportsRelay0: boolOrFalse(input.supportsRelay0),
    supportsCards: boolOrFalse(input.supportsCards),
    supportsSecurityLevels: boolOrFalse(input.supportsSecurityLevels),
    serialBauds: Array.isArray(input.serialBauds)
      ? input.serialBauds.filter(
          (value): value is number =>
            typeof value === 'number' && Number.isSafeInteger(value) && value > 0,
        )
      : [],
    localRelays: boolOrFalse(input.localRelays),
    manualRelayRefreshOnly: boolOrFalse(input.manualRelayRefreshOnly),
    liveRelaysMessage: typeof input.liveRelaysMessage === 'string' ? input.liveRelaysMessage : null,
    supportsDkCloud: boolOrFalse(input.supportsDkCloud),
    supportsLocalSerialSend: boolOrFalse(input.supportsLocalSerialSend),
  };
  if (liveRelaysReason !== undefined) out.liveRelaysReason = liveRelaysReason;
  return out;
}

/** Strips direct-link target fields, normalizes capabilities fail-closed, and attaches display labels. */
export function normalizeGateInfo(gate: GateInfo): NormalizedGateInfo {
  const safe: Record<string, unknown> = { ...gate };
  for (const field of LINK_TARGET_FIELDS) delete safe[field];
  const connTypeLabel = Object.hasOwn(CONN_TYPE_LABELS, gate.connType)
    ? CONN_TYPE_LABELS[gate.connType]
    : gate.connType;
  return {
    ...(safe as unknown as GateInfo),
    dkCloudEnabled: boolOrFalse(safe.dkCloudEnabled),
    capabilities: normalizeGateCapabilities(gate.capabilities, gate.systemFamily),
    openableRelays: [...gate.openableRelays],
    systemFamilyLabel: systemFamilyLabel(gate.systemFamily),
    connTypeLabel,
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
  portalReconcilePending?: boolean;
  nonBinaryPending?: boolean;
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

export interface DataQueryParams {
  limit?: number;
  before?: number;
  eventType?: string;
  cardNumber?: string;
  directoryCode?: string;
  from?: string;
  to?: string;
  query?: string;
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
  requires?: keyof GateCapabilities;
  note?: string | null;
  maxLength?: number | null;
  kind: GateSettingKind;
  min?: number;
  max?: number;
  options?: GateSettingOption[];
  minFwRev?: number;
  maxFwRev?: number;
  help?: string;
  dormant?: SettingDormancy;
}

export interface SettingsReply {
  fields?: GateSettingRow[];
  boardInfo?: BoardInfo | null;
  pulled?: string;
  saved?: string;
  revision?: string;
  cache?: { exists?: boolean; edited?: boolean };
  notes?: DormantNote[];
}

export interface GateConfigPrefs {
  siteName?: string;
  memorySize?: '1000' | '2000' | '3000';
  areaCodes?: '10 Area Codes' | '255 Area Codes';
  antiPassBack?: 'Y' | 'N';
  interface1816?: 'Y' | 'N';
}

export interface GateFeaturesPrefs {
  floors?: boolean;
  elevators?: boolean;
}

export interface GateTrackerPrefs {
  enabled?: boolean;
  tracker1?: boolean;
  tracker2?: boolean;
}

export interface GateDeviceAssociation {
  name?: string;
  from?: string;
  to?: string;
}

export interface GateResidentPortalPrefs {
  enabled?: boolean;
  buzzEnabled?: boolean;
  buzzRelays?: number[];
  pulseSeconds?: number;
  maxRerollsPerDay?: number;
  autoSendReroll?: boolean;
  autoSendVisibility?: boolean;
  showSnapshots?: boolean;
  allowRequests?: boolean;
  requirePasskeyForBuzz?: boolean;
  allowSocialLogin?: boolean;
}

export interface GateAlertSettingsPrefs {
  extraRecipients?: Array<{
    email?: string;
    label?: string;
    categories?: string[];
  }>;
  repeatedDenied?: {
    enabled?: boolean;
    threshold?: number;
    windowMinutes?: number;
  };
}

export interface GatePrefsResponse {
  revision?: string;
  tracker?: GateTrackerPrefs;
  features?: GateFeaturesPrefs;
  gateConfig?: GateConfigPrefs;
  relayLabels?: Record<string, string>;
  deviceAssociation?: GateDeviceAssociation[];
  residentPortal?: GateResidentPortalPrefs;
  alerts?: GateAlertSettingsPrefs;
  adminPhone?: string;
  requireStrongAdmin?: boolean;
  notes?: DormantNote[];
}

export interface GatePrefsPatch {
  expectedRevision: string;
  tracker?: GateTrackerPrefs;
  features?: GateFeaturesPrefs;
  gateConfig?: GateConfigPrefs;
  relayLabels?: Record<string, string>;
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

export interface BridgesGateReply {
  bridges: BridgeDeviceInfo[];
  serialBaudWarning?: string;
}

export interface SessionInfoReply {
  loggedIn?: boolean;
  user?: string;
  isResidentOnly?: boolean;
  authClass?: string;
  hasHiddenStaffGates?: boolean;
  expiresAt?: string | null;
  sso?: Array<{ id: string; name: string }>;
  social?: Array<{ id: string; kind: string; name: string; googleClientId?: string }>;
  branding?: { siteName?: string } | null;
  mcpGrant?: {
    clientName: string;
    scopes: string[];
    relays: Record<string, number[]>;
    allowActivity: boolean;
    origin?: string;
  } | null;
}

export interface KeyInfoReply {
  id?: string;
  name?: string;
  phone?: string;
  role?: GateRole;
  scopes?: ApiKeyScope[] | null;
  expiresAt?: string | null;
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
    fields?: SendDiffField[];
  }>;
  revertible?: boolean;
  revertedBy?: Record<string, unknown> | null;
  notes?: DormantNote[];
}

export interface SendPreview {
  changedBlocks: Record<string, number[]>;
  residentCounts: number[];
  changes?: SendChange[];
  sendBlockers: SendBlocker[];
  diffHash?: string | null;
  portalReconcilePending?: boolean;
  nonBinaryPending?: boolean;
  clockWarning?: true;
  checkGateFirst?: boolean;
  accountFenceUntil?: string;
  notes?: DormantNote[];
}

export class DoorkingApiError extends Error {
  readonly status: number;
  readonly body: Record<string, unknown>;
  readonly code?: string;

  constructor(message: string, status: number, body: Record<string, unknown>) {
    super(message);
    this.name = 'DoorkingApiError';
    this.status = status;
    this.body = body;
    this.code = typeof body.code === 'string' && body.code ? body.code : undefined;
  }
}

export interface DoorkingClientOptions {
  baseUrl: string;
  token: string | TokenProvider;
  defaultGate?: string;
  timeoutMs?: number;
  /** Verified public origin carried on internal-host requests for `dkm_` origin binding. */
  mcpOrigin?: string;
  /** Optional Fetch implementation override (primarily for tests). */
  fetchImpl?: typeof fetch;
}

/** Deletes `dkCloudEntrySystemId` recursively in place from freshly parsed JSON payloads. */
function stripDkCloudEntrySystemId(value: unknown): void {
  if (Array.isArray(value)) {
    for (const item of value) stripDkCloudEntrySystemId(item);
    return;
  }
  if (!value || typeof value !== 'object') return;
  const rec = value as Record<string, unknown>;
  delete rec.dkCloudEntrySystemId;
  for (const nested of Object.values(rec)) stripDkCloudEntrySystemId(nested);
}

/** Safely parses a Fetch JSON body as a plain object, returning `{}` for `null`, arrays, or invalid JSON. */
export async function parseJsonObject(res: Response): Promise<Record<string, unknown>> {
  const raw: unknown = await res.json().catch(() => null);
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return {};
  stripDkCloudEntrySystemId(raw);
  return raw as Record<string, unknown>;
}

export function cleanPhone(phone: string): string {
  const trimmed = String(phone || '').trim();
  if (!trimmed) return '';
  if (!/^\d+$/.test(trimmed)) {
    throw new Error(`Invalid gate phone "${trimmed}": must contain digits only.`);
  }
  return trimmed;
}

export class DoorkingApiClient {
  readonly baseUrl: string;
  private readonly tokenProvider: TokenProvider;
  readonly defaultGate: string;
  readonly timeoutMs: number;
  private readonly mcpOrigin: string;
  private readonly fetchFn: typeof fetch;

  constructor(opts: DoorkingClientOptions) {
    this.baseUrl = opts.baseUrl.replace(/\/+$/, '');
    this.defaultGate = cleanPhone(opts.defaultGate || '');
    this.timeoutMs = opts.timeoutMs ?? 20_000;
    this.fetchFn = opts.fetchImpl ?? globalThis.fetch;
    if (!this.baseUrl) throw new Error('DOORKING_API_URL is required');
    const explicitOrigin = typeof opts.mcpOrigin === 'string' ? opts.mcpOrigin.trim() : '';
    this.tokenProvider =
      typeof opts.token === 'string'
        ? new StaticTokenProvider(opts.token, explicitOrigin)
        : opts.token;
    this.mcpOrigin = explicitOrigin || this.tokenProvider.mcpOrigin;
  }

  get isGateApiKey(): boolean {
    return this.tokenProvider.isGateApiKey;
  }

  private async attemptRequest<T>(
    method: HttpMethod,
    urlPath: string,
    body: unknown,
    bearerToken: string,
  ): Promise<T> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    timer.unref();
    try {
      const headers: Record<string, string> = {
        Authorization: `Bearer ${bearerToken}`,
        Accept: 'application/json',
      };
      if (this.mcpOrigin) headers['X-Doorking-Mcp-Origin'] = this.mcpOrigin;
      const sendBody = method !== 'GET' && !(method === 'DELETE' && body === undefined);
      if (sendBody) headers['Content-Type'] = 'application/json';
      const res = await this.fetchFn(`${this.baseUrl}${urlPath}`, {
        method,
        headers,
        body: sendBody ? JSON.stringify(body ?? {}) : undefined,
        signal: controller.signal,
      });
      const data = await parseJsonObject(res);
      if (!res.ok) {
        const msg =
          typeof data.error === 'string'
            ? data.error
            : `HTTP ${res.status} on ${method} ${urlPath}`;
        throw new DoorkingApiError(msg, res.status, data);
      }
      return data as T;
    } finally {
      clearTimeout(timer);
    }
  }

  async request<T = Record<string, unknown>>(
    method: HttpMethod,
    urlPath: string,
    body?: unknown,
  ): Promise<T> {
    // Resolve token before starting the request timer so lock/refresh time does not eat the HTTP budget.
    const token = await this.tokenProvider.getToken();
    try {
      return await this.attemptRequest<T>(method, urlPath, body, token);
    } catch (err) {
      if (err instanceof DoorkingApiError && err.status === 401 && this.tokenProvider.canRefresh) {
        const refreshedToken = await this.tokenProvider.getToken({
          forceRefresh: true,
          failedToken: token,
        });
        return this.attemptRequest<T>(method, urlPath, body, refreshedToken);
      }
      throw err;
    }
  }

  private resolvedKeyGate: string | null = null;

  private async resolveApiKeyGate(): Promise<string> {
    if (this.defaultGate) return this.defaultGate;
    if (this.resolvedKeyGate) return this.resolvedKeyGate;
    const info = await this.request<KeyInfoReply>('GET', '/api/key-info');
    if (info.phone) {
      this.resolvedKeyGate = cleanPhone(info.phone);
      return this.resolvedKeyGate;
    }
    throw new Error(
      'Pass the "phone" parameter or set DOORKING_DEFAULT_GATE when using a per-gate API key.',
    );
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
        throw new Error(
          `Multiple gates available (${gates.map((g) => g.phoneNumber).join(', ')}); pass the "phone" parameter.`,
        );
      }
      throw new Error('No gates are accessible for this account.');
    }
    return this.resolveApiKeyGate();
  }

  gatePath(phone: string, sub = ''): string {
    return `/api/gates/${encodeURIComponent(cleanPhone(phone))}${sub}`;
  }

  async listGates(): Promise<NormalizedGateInfo[]> {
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

  getBridgeStatus(phone: string): Promise<BridgesGateReply> {
    return this.request<BridgesGateReply>('GET', this.gatePath(phone, '/bridges'));
  }

  getPrefs(phone: string): Promise<GatePrefsResponse> {
    return this.request<GatePrefsResponse>('GET', this.gatePath(phone, '/prefs'));
  }

  updatePrefs(phone: string, patch: GatePrefsPatch): Promise<GatePrefsResponse> {
    return this.request<GatePrefsResponse>('PUT', this.gatePath(phone, '/prefs'), patch);
  }

  getData(phone: string, params: DataQueryParams = {}): Promise<DataReply> {
    const qs = new URLSearchParams();
    for (const [key, value] of Object.entries(params)) {
      if (value === undefined || value === '') continue;
      qs.set(key, String(value));
    }
    const suffix = qs.size ? `/data?${qs.toString()}` : '/data';
    return this.request<DataReply>('GET', this.gatePath(phone, suffix));
  }
}
