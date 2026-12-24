/**
 * @module oauth
 *
 * OAuth 2.1 Authorization Server provider for remote Streamable HTTP MCP, implementing the official
 * `@modelcontextprotocol/sdk` `OAuthServerProvider` interface and delegating user authentication and session
 * issuance/revocation strictly to `api/` over REST.
 */
import { AsyncLocalStorage } from 'node:async_hooks';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { Request, Response } from 'express';
import type { OAuthRegisteredClientsStore } from '@modelcontextprotocol/sdk/server/auth/clients.js';
import type {
  AuthorizationParams,
  OAuthServerProvider,
} from '@modelcontextprotocol/sdk/server/auth/provider.js';
import {
  InvalidGrantError,
  InvalidTokenError,
  ServerError,
  UnsupportedGrantTypeError,
} from '@modelcontextprotocol/sdk/server/auth/errors.js';
import type { AuthInfo } from '@modelcontextprotocol/sdk/server/auth/types.js';
import type {
  OAuthClientInformationFull,
  OAuthTokenRevocationRequest,
  OAuthTokens,
} from '@modelcontextprotocol/sdk/shared/auth.js';
import type {
  GateInfo,
  KeyInfoReply,
  LiveRelaysReason,
  SessionInfoReply,
  SystemFamily,
} from './client.ts';
import {
  renderConsentErrorPage,
  renderConsentPage,
  type PortalGateRelays,
  type SocialProviderInfo,
} from './consent-html.ts';
import { logError } from './logger.ts';

interface PendingConsent {
  clientId: string;
  clientName: string;
  redirectUri: string;
  codeChallenge: string;
  state?: string;
  requestedScopes: string[];
  binding: string;
  origin: string;
  host: string;
  isGateDomain: boolean;
  expiresAt: number;
}

interface IssuedCode {
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  dksToken: string;
  user: string;
  scopes: string[];
  origin: string;
  host: string;
  expiresAt: number;
  tokenExpiresAt?: number;
}

export interface McpGrantData {
  clientName: string;
  scopes: string[];
  relays: Record<string, number[]>;
  allowActivity: boolean;
  origin?: string;
}

interface BrowserSessionInfo {
  loggedIn: boolean;
  user?: string;
  isResidentOnly: boolean;
  authClass: 'full' | 'social_resident';
  hasHiddenStaffGates: boolean;
  sso: Array<{ id: string; name: string }>;
  social: SocialProviderInfo[];
  portalRelays: PortalGateRelays[];
  eligibleResidentPhones?: string[];
  /** Gates whose connection type/family/board revision has no live relays; relay grants for them are dropped. */
  noLiveRelayPhones?: string[];
  openableRelaysByPhone?: Record<string, number[]>;
  siteName?: string;
  unreachable?: boolean;
}

const MAX_CLIENTS = 200;
const MAX_PENDING = 500;
const MAX_CODES = 500;
const CONSENT_TTL_MS = 10 * 60_000;

function parseExpiresAtSeconds(expiresAt: string | null | undefined): number | undefined {
  if (typeof expiresAt !== 'string' || !expiresAt) return undefined;
  const ms = Date.parse(expiresAt);
  if (!Number.isFinite(ms)) return undefined;
  return Math.floor(ms / 1000);
}
const CODE_TTL_MS = 5 * 60_000;
const FETCH_TIMEOUT_MS = 10_000;
const CONSENT_COOKIE_NAME = 'dk_mcp_consent';

// Omit `form-action`: Chrome enforces `form-action` on EVERY hop of a POST->302 redirect
// chain (e.g. /oauth/approve -> oauth-redirect.googleusercontent.com -> gemini.google.com),
// which silently blocks multi-hop OAuth callbacks. Form target is server-rendered ('/oauth/approve'),
// Origin + consent cookie are verified server-side, and redirect_uri is strictly validated.
const CONSENT_CSP = [
  "default-src 'none'",
  "style-src 'unsafe-inline'",
  "script-src 'unsafe-inline'",
  "connect-src 'self'",
  "frame-ancestors 'none'",
  "base-uri 'none'",
].join('; ');

function parseCookie(header: string | undefined, name: string): string | undefined {
  if (!header) return undefined;
  for (const part of header.split(';')) {
    const eq = part.indexOf('=');
    if (eq === -1) continue;
    const key = part.slice(0, eq).trim();
    if (key === name) return part.slice(eq + 1).trim();
  }
  return undefined;
}

function constantTimeEquals(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function applyConsentSecurityHeaders(res: Response): void {
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Content-Security-Policy', CONSENT_CSP);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Cache-Control', 'no-store');
}

function evictOldestIfFull<K, V>(map: Map<K, V>, max: number, onEvict?: (value: V) => void): void {
  while (map.size >= max) {
    const oldest = map.keys().next().value;
    if (oldest === undefined) break;
    const value = map.get(oldest);
    map.delete(oldest);
    if (value !== undefined && onEvict) onEvict(value);
  }
}

type PersistedClient = OAuthClientInformationFull & { authorized?: boolean };

export class InMemoryClientsStore implements OAuthRegisteredClientsStore {
  private readonly clients = new Map<string, OAuthClientInformationFull>();
  private readonly authorizedIds = new Set<string>();
  private readonly filePath?: string;
  private writeChain: Promise<void> = Promise.resolve();
  private writePending = false;
  private writeRunning = false;

  private loaded = false;

  constructor(filePath?: string) {
    this.filePath = filePath?.trim() || undefined;
  }

  start(): void {
    this.load();
  }

  load(): void {
    if (this.loaded) return;
    this.loaded = true;
    this.loadFromDisk();
  }

  private loadFromDisk(): void {
    if (!this.filePath) return;
    try {
      // eslint-disable-next-line security/detect-non-literal-fs-filename -- Operator-configured MCP_CLIENTS_FILE persistence path.
      if (!fs.existsSync(this.filePath)) return;
      // eslint-disable-next-line security/detect-non-literal-fs-filename -- Operator-configured MCP_CLIENTS_FILE persistence path.
      const raw = JSON.parse(fs.readFileSync(this.filePath, 'utf8')) as unknown;
      if (!Array.isArray(raw)) return;
      for (const item of raw) {
        if (
          item &&
          typeof item === 'object' &&
          typeof (item as { client_id?: unknown }).client_id === 'string'
        ) {
          const { authorized, ...client } = item as PersistedClient;
          this.clients.set(client.client_id, client);
          if (authorized === true) {
            this.authorizedIds.add(client.client_id);
          }
        }
      }
      this.evictIfFull(MAX_CLIENTS + 1);
    } catch (err) {
      logError('oauth', `Failed to load persisted OAuth clients from ${this.filePath}`, err);
    }
  }

  private evictIfFull(max: number): void {
    while (this.clients.size >= max) {
      let victim: string | undefined;
      for (const id of this.clients.keys()) {
        if (!this.authorizedIds.has(id)) {
          victim = id;
          break;
        }
      }
      if (victim === undefined) {
        victim = this.clients.keys().next().value;
      }
      if (victim === undefined) break;
      this.clients.delete(victim);
      this.authorizedIds.delete(victim);
    }
  }

  private saveToDisk(): void {
    if (!this.filePath) return;
    this.writePending = true;
    if (this.writeRunning) return;
    this.writeRunning = true;
    const filePath = this.filePath;
    this.writeChain = (async () => {
      try {
        while (this.writePending) {
          this.writePending = false;
          let tmp: string | undefined;
          try {
            const serialized = [...this.clients.values()].map((client) => ({
              ...client,
              authorized: this.authorizedIds.has(client.client_id),
            }));
            const payload = `${JSON.stringify(serialized, null, 2)}\n`;
            const dir = path.dirname(filePath);
            tmp = `${filePath}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`;
            // eslint-disable-next-line security/detect-non-literal-fs-filename -- Operator-configured MCP_CLIENTS_FILE directory.
            await fs.promises.mkdir(dir, { recursive: true, mode: 0o700 });
            // eslint-disable-next-line security/detect-non-literal-fs-filename -- Atomic temp file adjacent to MCP_CLIENTS_FILE.
            await fs.promises.writeFile(tmp, payload, { mode: 0o600 });
            // eslint-disable-next-line security/detect-non-literal-fs-filename -- Atomic rename into operator-configured MCP_CLIENTS_FILE.
            await fs.promises.rename(tmp, filePath);
          } catch (err) {
            if (tmp) {
              await fs.promises.rm(tmp, { force: true }).catch(() => {});
            }
            logError('oauth', `Failed to persist OAuth clients to ${filePath}`, err);
          }
        }
      } finally {
        this.writeRunning = false;
      }
    })();
  }

  flush(): Promise<void> {
    return this.writeChain;
  }

  getClient(clientId: string): OAuthClientInformationFull | undefined {
    this.load();
    const existing = this.clients.get(clientId);
    if (!existing) return undefined;
    // Promote hit to most-recently-used so evictIfFull performs LRU eviction within the same tier.
    this.clients.delete(clientId);
    this.clients.set(clientId, existing);
    return { ...existing };
  }

  markAuthorized(clientId: string): void {
    this.load();
    const existing = this.clients.get(clientId);
    if (!existing || this.authorizedIds.has(clientId)) return;
    this.authorizedIds.add(clientId);
    this.clients.delete(clientId);
    this.clients.set(clientId, existing);
    this.saveToDisk();
  }

  registerClient(
    client: Omit<OAuthClientInformationFull, 'client_id' | 'client_id_issued_at'>,
  ): OAuthClientInformationFull {
    this.load();
    this.evictIfFull(MAX_CLIENTS);
    const full: OAuthClientInformationFull = {
      ...client,
      client_id: `dkmcp_${crypto.randomBytes(12).toString('hex')}`,
      client_id_issued_at: Math.floor(Date.now() / 1000),
    };
    this.clients.set(full.client_id, full);
    this.saveToDisk();
    return { ...full };
  }
}

export interface DoorkingOAuthOptions {
  apiBaseUrl: string;
  issuerUrl: URL;
  allowWorkingCopyWrites: boolean;
  allowPhysical: boolean;
  clientsFile?: string;
}

export class DoorkingOAuthProvider implements OAuthServerProvider {
  readonly clientsStore: InMemoryClientsStore;
  private readonly apiBaseUrl: string;
  private readonly issuerUrl: URL;
  private readonly allowWorkingCopyWrites: boolean;
  private readonly allowPhysical: boolean;
  private readonly pending = new Map<string, PendingConsent>();
  private readonly codes = new Map<string, IssuedCode>();
  private readonly requestOriginContext = new AsyncLocalStorage<string>();
  private sweepTimer: ReturnType<typeof setInterval> | null = null;

  constructor(opts: DoorkingOAuthOptions) {
    this.clientsStore = new InMemoryClientsStore(opts.clientsFile);
    this.apiBaseUrl = opts.apiBaseUrl.replace(/\/+$/, '');
    this.issuerUrl = opts.issuerUrl;
    this.allowWorkingCopyWrites = opts.allowWorkingCopyWrites;
    this.allowPhysical = opts.allowPhysical;
  }

  start(): void {
    this.clientsStore.start();
    if (this.sweepTimer) return;
    this.sweepTimer = setInterval(() => this.sweep(), 60_000);
    this.sweepTimer.unref();
  }

  stop(): void {
    if (this.sweepTimer) {
      clearInterval(this.sweepTimer);
      this.sweepTimer = null;
    }
    this.pending.clear();
    this.codes.clear();
  }

  /** Runs a request handler inside the validated origin context (for RFC 9207 mix-up checks on `/token` and origin-bound bearer verification on `/mcp`). */
  runWithRequestOrigin<T>(origin: string, fn: () => T): T {
    return this.requestOriginContext.run(origin, fn);
  }

  private requestOriginOf(res: Response): string {
    return typeof res.locals.requestOrigin === 'string' && res.locals.requestOrigin
      ? res.locals.requestOrigin
      : this.issuerUrl.origin;
  }

  private requestHostOf(res: Response): string {
    return typeof res.locals.requestHost === 'string' && res.locals.requestHost
      ? res.locals.requestHost
      : this.issuerUrl.hostname;
  }

  private revokeDksTokenBestEffort(dksToken: string): void {
    if (!dksToken.startsWith('dks_')) return;
    void fetch(`${this.apiBaseUrl}/api/session`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${dksToken}` },
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
    }).catch((err) => {
      logError('oauth', 'Best-effort orphan session cleanup failed', err);
    });
  }

  private sweep(now = Date.now()): void {
    for (const [k, v] of this.pending) if (v.expiresAt <= now) this.pending.delete(k);
    for (const [k, v] of this.codes) {
      if (v.expiresAt <= now) {
        this.codes.delete(k);
        this.revokeDksTokenBestEffort(v.dksToken);
      }
    }
  }

  private consentCookieHeader(value: string, maxAgeSeconds: number, origin: string): string {
    const secure = origin.startsWith('https://') ? '; Secure' : '';
    // SameSite=Lax blocks cross-site POST CSRF (alongside Origin check) while allowing
    // top-level GET redirects back from Google/OIDC SSO to /oauth/consent/:id.
    return `${CONSENT_COOKIE_NAME}=${value}; HttpOnly; SameSite=Lax; Path=/oauth; Max-Age=${maxAgeSeconds}${secure}`;
  }

  private hasValidConsentBinding(req: Request, expectedBinding: string): boolean {
    const cookieVal = parseCookie(req.headers.cookie, CONSENT_COOKIE_NAME);
    if (!cookieVal) return false;
    return constantTimeEquals(cookieVal, expectedBinding);
  }

  authorize(
    client: OAuthClientInformationFull,
    params: AuthorizationParams,
    res: Response,
  ): Promise<void> {
    this.sweep();
    evictOldestIfFull(this.pending, MAX_PENDING);
    const consentId = crypto.randomBytes(16).toString('hex');
    const binding = crypto.randomBytes(24).toString('base64url');
    const requestedScopes = params.scopes?.length ? params.scopes : ['doorking:read'];
    const origin = this.requestOriginOf(res);
    const host = this.requestHostOf(res);
    const isGateDomain = res.locals.isGateDomain === true;
    this.pending.set(consentId, {
      clientId: client.client_id,
      clientName: client.client_name || client.client_id,
      redirectUri: params.redirectUri,
      codeChallenge: params.codeChallenge,
      state: params.state,
      requestedScopes,
      binding,
      origin,
      host,
      isGateDomain,
      expiresAt: Date.now() + CONSENT_TTL_MS,
    });
    applyConsentSecurityHeaders(res);
    res.setHeader(
      'Set-Cookie',
      this.consentCookieHeader(binding, Math.floor(CONSENT_TTL_MS / 1000), origin),
    );
    res.redirect(302, `/oauth/consent/${consentId}`);
    return Promise.resolve();
  }

  private async fetchBrowserSession(
    cookieHeader: string | undefined,
    gateDomainHost?: string,
  ): Promise<BrowserSessionInfo> {
    try {
      const headers = {
        Accept: 'application/json',
        ...(cookieHeader ? { Cookie: cookieHeader } : {}),
      };
      const sessionUrl = gateDomainHost
        ? `${this.apiBaseUrl}/api/session?domain=${encodeURIComponent(gateDomainHost)}`
        : `${this.apiBaseUrl}/api/session`;
      const res = await fetch(sessionUrl, {
        headers,
        signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
      });
      const data = (await res.json().catch(() => ({}))) as SessionInfoReply;
      const loggedIn = Boolean(res.ok && data.loggedIn && data.user);
      const authClass: 'full' | 'social_resident' =
        loggedIn && data.authClass === 'social_resident' ? 'social_resident' : 'full';
      const isSocialResident = authClass === 'social_resident';
      let portalRelays: PortalGateRelays[] = [];
      let eligibleResidentPhones: string[] | undefined;
      let noLiveRelayPhones: string[] = [];
      const openableRelaysByPhone: Record<string, number[]> = {};
      if (loggedIn) {
        const [meRes, gatesRes] = await Promise.all([
          fetch(`${this.apiBaseUrl}/api/me`, {
            headers,
            signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
          }).catch(() => null),
          fetch(`${this.apiBaseUrl}/api/gates`, {
            headers,
            signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
          }).catch(() => null),
        ]);
        const meData =
          meRes && meRes.ok
            ? ((await meRes.json().catch(() => ({}))) as { portalRelays?: PortalGateRelays[] })
            : {};
        if (Array.isArray(meData.portalRelays)) portalRelays = meData.portalRelays;
        const gatesData =
          gatesRes && gatesRes.ok
            ? ((await gatesRes.json().catch(() => ({}))) as { gates?: GateInfo[] })
            : null;
        const gateList = gatesData && Array.isArray(gatesData.gates) ? gatesData.gates : null;
        const familyByPhone: Record<string, SystemFamily> = {};
        const connTypeByPhone: Record<string, GateInfo['connType']> = {};
        const liveRelaysReasonByPhone: Record<string, LiveRelaysReason> = {};
        const liveRelaysMessageByPhone: Record<string, string> = {};
        const unsupported = new Set<string>();
        for (const g of gateList || []) {
          if (!g || typeof g.phoneNumber !== 'string') continue;
          const phoneKey = g.phoneNumber.replace(/\D/g, '');
          if (!phoneKey) continue;
          if (!g.capabilities.liveRelays) unsupported.add(phoneKey);
          if (g.capabilities.liveRelaysReason)
            liveRelaysReasonByPhone[phoneKey] = g.capabilities.liveRelaysReason;
          const msg =
            g.role !== 'resident' && typeof g.capabilities.liveRelaysMessage === 'string'
              ? g.capabilities.liveRelaysMessage.trim()
              : '';
          if (msg) liveRelaysMessageByPhone[phoneKey] = msg;
          familyByPhone[phoneKey] = g.systemFamily;
          connTypeByPhone[phoneKey] = g.connType;
          openableRelaysByPhone[phoneKey] = [...g.openableRelays];
        }
        noLiveRelayPhones = [...unsupported];
        portalRelays = portalRelays.map((g) => {
          const phoneKey = String(g.phone || '').replace(/\D/g, '');
          const family = familyByPhone[phoneKey] ?? g.systemFamily;
          const connType = connTypeByPhone[phoneKey] ?? g.connType;
          const liveRelaysReason = liveRelaysReasonByPhone[phoneKey] ?? g.liveRelaysReason;
          const liveRelaysMessage = liveRelaysMessageByPhone[phoneKey] ?? '';
          const openableRelays = openableRelaysByPhone[phoneKey] ?? g.openableRelays;
          const relays =
            Array.isArray(g.relays) && Array.isArray(openableRelays)
              ? g.relays.filter((r) => openableRelays.includes(r.relay))
              : [];
          return {
            ...g,
            relays,
            ...(family ? { systemFamily: family } : {}),
            ...(openableRelays ? { openableRelays } : {}),
            ...(connType ? { connType } : {}),
            ...(liveRelaysReason ? { liveRelaysReason } : {}),
            ...(liveRelaysMessage ? { liveRelaysMessage } : {}),
            ...(unsupported.has(phoneKey) ? { liveRelays: false } : {}),
          };
        });
        if (isSocialResident) {
          if (gateList) {
            const allowed = new Set(
              gateList
                .filter(
                  (g) =>
                    g &&
                    g.role === 'resident' &&
                    typeof g.phoneNumber === 'string' &&
                    g.phoneNumber.trim(),
                )
                .map((g) => g.phoneNumber.replace(/\D/g, '')),
            );
            eligibleResidentPhones = [...allowed];
            portalRelays = portalRelays.filter((g) =>
              allowed.has(String(g.phone || '').replace(/\D/g, '')),
            );
          } else {
            // Fail closed if eligible resident gates could not be verified.
            eligibleResidentPhones = [];
            portalRelays = [];
          }
        }
      }
      const social: SocialProviderInfo[] = Array.isArray(data.social)
        ? data.social.filter((p): p is SocialProviderInfo =>
            Boolean(
              p &&
              typeof p.id === 'string' &&
              p.id &&
              typeof p.name === 'string' &&
              p.name &&
              typeof p.kind === 'string' &&
              p.kind,
            ),
          )
        : [];
      const siteName =
        typeof data.branding?.siteName === 'string' && data.branding.siteName.trim()
          ? data.branding.siteName.trim()
          : undefined;
      return {
        loggedIn,
        user: data.user,
        isResidentOnly: Boolean(data.isResidentOnly) || isSocialResident,
        authClass,
        hasHiddenStaffGates: isSocialResident && Boolean(data.hasHiddenStaffGates),
        sso: Array.isArray(data.sso) ? data.sso : [],
        social,
        portalRelays,
        eligibleResidentPhones,
        noLiveRelayPhones,
        openableRelaysByPhone,
        siteName,
      };
    } catch {
      return {
        loggedIn: false,
        isResidentOnly: false,
        authClass: 'full',
        hasHiddenStaffGates: false,
        sso: [],
        social: [],
        portalRelays: [],
        unreachable: true,
      };
    }
  }

  /** Renders `GET /oauth/consent/:id`: Page 1 (Sign In) if logged out, or Page 2 (Permissions & Relays) if signed in. */
  async renderConsentRequest(req: Request, res: Response): Promise<void> {
    this.sweep();
    applyConsentSecurityHeaders(res);
    const consentId = String(req.params.id || '');
    const consent = this.pending.get(consentId);
    if (!consent) {
      res
        .status(400)
        .type('text/html; charset=utf-8')
        .send(
          renderConsentErrorPage(
            'Authorization session expired. Restart sign-in from your MCP client.',
          ),
        );
      return;
    }
    const reqOrigin = this.requestOriginOf(res);
    if (reqOrigin !== consent.origin) {
      res
        .status(403)
        .type('text/html; charset=utf-8')
        .send(renderConsentErrorPage('Invalid request origin.'));
      return;
    }
    if (!this.hasValidConsentBinding(req, consent.binding)) {
      res
        .status(403)
        .type('text/html; charset=utf-8')
        .send(
          renderConsentErrorPage(
            'Invalid or missing authorization session cookie. Restart sign-in from your MCP client.',
          ),
        );
      return;
    }
    const forceSwitch = req.query.switch === '1';
    const gateDomainHost = consent.isGateDomain ? consent.host : undefined;
    const session = await this.fetchBrowserSession(
      forceSwitch ? undefined : req.headers.cookie,
      gateDomainHost,
    );
    res.type('text/html; charset=utf-8').send(
      renderConsentPage({
        consentId,
        clientName: consent.clientName,
        redirectUri: consent.redirectUri,
        requestedScopes: consent.requestedScopes,
        allowWorkingCopyWrites: this.allowWorkingCopyWrites,
        allowPhysical: this.allowPhysical,
        signedInUser: session.loggedIn ? session.user : undefined,
        isResidentOnly: session.isResidentOnly,
        authClass: session.authClass,
        hasHiddenStaffGates: session.hasHiddenStaffGates,
        hasEligibleResidentGates:
          session.authClass === 'social_resident'
            ? (session.eligibleResidentPhones?.length ?? 0) > 0
            : true,
        portalRelays: session.portalRelays,
        ssoProviders: session.sso,
        socialProviders: session.social,
        siteName: session.siteName,
      }),
    );
  }

  private parseGrantedRelays(
    raw: unknown,
    openableRelaysByPhone?: Record<string, number[]>,
  ): Record<string, number[]> {
    const items = Array.isArray(raw) ? raw : raw ? [raw] : [];
    const out: Record<string, number[]> = {};
    for (const item of items) {
      const m = /^(\d+):(\d{1,2})$/.exec(String(item || '').trim());
      if (!m || !m[1] || !m[2]) continue;
      const phone = m[1];
      const relay = Number(m[2]);
      const openable = openableRelaysByPhone?.[phone];
      if (!Array.isArray(openable) || !openable.includes(relay)) continue;
      out[phone] = [...new Set([...(out[phone] || []), relay])].sort((a, b) => a - b);
    }
    return out;
  }

  /** Handles `POST /oauth/approve` from the consent form: requires Origin match, consent-binding cookie, and authenticated browser session (`use_session=1`). */
  async handleConsentSubmit(req: Request, res: Response): Promise<void> {
    this.sweep();
    applyConsentSecurityHeaders(res);

    const reqOrigin = this.requestOriginOf(res);
    if (req.headers.origin !== reqOrigin) {
      res
        .status(403)
        .type('text/html; charset=utf-8')
        .send(renderConsentErrorPage('Invalid request origin.'));
      return;
    }

    const body = (req.body || {}) as Record<string, string | string[] | undefined>;
    const consentId = String(body.consent_id || '');
    const consent = this.pending.get(consentId);
    if (!consent) {
      res
        .status(400)
        .type('text/html; charset=utf-8')
        .send(
          renderConsentErrorPage(
            'Authorization session expired. Restart sign-in from your MCP client.',
          ),
        );
      return;
    }
    if (reqOrigin !== consent.origin || req.headers.origin !== consent.origin) {
      res
        .status(403)
        .type('text/html; charset=utf-8')
        .send(renderConsentErrorPage('Invalid request origin.'));
      return;
    }
    if (!this.hasValidConsentBinding(req, consent.binding)) {
      res
        .status(403)
        .type('text/html; charset=utf-8')
        .send(
          renderConsentErrorPage(
            'Invalid or missing authorization session cookie. Restart sign-in from your MCP client.',
          ),
        );
      return;
    }

    if (body.decision === 'deny') {
      this.pending.delete(consentId);
      res.setHeader('Set-Cookie', this.consentCookieHeader('', 0, consent.origin));
      const url = new URL(consent.redirectUri);
      url.searchParams.set('error', 'access_denied');
      if (consent.state) url.searchParams.set('state', consent.state);
      res.redirect(302, url.toString());
      return;
    }

    const gateDomainHost = consent.isGateDomain ? consent.host : undefined;

    if (body.use_session !== '1') {
      const session = await this.fetchBrowserSession(undefined, gateDomainHost);
      res
        .status(400)
        .type('text/html; charset=utf-8')
        .send(
          renderConsentPage({
            consentId,
            clientName: consent.clientName,
            redirectUri: consent.redirectUri,
            requestedScopes: consent.requestedScopes,
            allowWorkingCopyWrites: this.allowWorkingCopyWrites,
            allowPhysical: this.allowPhysical,
            ssoProviders: session.sso,
            socialProviders: session.social,
            siteName: session.siteName,
            error: 'Sign in first before approving permissions.',
          }),
        );
      return;
    }

    const browserSession = await this.fetchBrowserSession(req.headers.cookie, gateDomainHost);
    if (browserSession.unreachable) {
      res
        .status(502)
        .type('text/html; charset=utf-8')
        .send(renderConsentErrorPage('Could not reach DoorKing API. Please try again.'));
      return;
    }
    if (!browserSession.loggedIn) {
      res
        .status(401)
        .type('text/html; charset=utf-8')
        .send(
          renderConsentPage({
            consentId,
            clientName: consent.clientName,
            redirectUri: consent.redirectUri,
            requestedScopes: consent.requestedScopes,
            allowWorkingCopyWrites: this.allowWorkingCopyWrites,
            allowPhysical: this.allowPhysical,
            ssoProviders: browserSession.sso,
            socialProviders: browserSession.social,
            siteName: browserSession.siteName,
            error: 'Your DoorKing session expired. Sign in below to continue.',
          }),
        );
      return;
    }

    const isSocialResident = browserSession.authClass === 'social_resident';
    const allowActivity = body.allow_activity === '1';
    const rawGrantedRelays = this.parseGrantedRelays(
      body.relay,
      browserSession.openableRelaysByPhone,
    );
    for (const phone of browserSession.noLiveRelayPhones ?? []) delete rawGrantedRelays[phone];
    let grantedRelays = rawGrantedRelays;
    let requestedScopes: string[];

    if (isSocialResident) {
      const eligiblePhones = new Set(browserSession.eligibleResidentPhones ?? []);
      if (eligiblePhones.size === 0) {
        res
          .status(403)
          .type('text/html; charset=utf-8')
          .send(
            renderConsentPage({
              consentId,
              clientName: consent.clientName,
              redirectUri: consent.redirectUri,
              requestedScopes: consent.requestedScopes,
              allowWorkingCopyWrites: this.allowWorkingCopyWrites,
              allowPhysical: this.allowPhysical,
              signedInUser: browserSession.user,
              isResidentOnly: true,
              authClass: 'social_resident',
              hasHiddenStaffGates: browserSession.hasHiddenStaffGates,
              hasEligibleResidentGates: false,
              portalRelays: [],
              ssoProviders: browserSession.sso,
              socialProviders: browserSession.social,
              siteName: browserSession.siteName,
              error:
                'No eligible Resident Portal gates are available for social sign-in. Switch account to sign in with password, passkey, or staff SSO.',
            }),
          );
        return;
      }
      grantedRelays = {};
      for (const [phone, relays] of Object.entries(rawGrantedRelays)) {
        if (eligiblePhones.has(phone)) grantedRelays[phone] = relays;
      }
      requestedScopes = ['doorking:portal'];
    } else {
      const grantStage =
        !browserSession.isResidentOnly && this.allowWorkingCopyWrites && body.allow_stage === '1';
      const grantPhysical =
        !browserSession.isResidentOnly && this.allowPhysical && body.allow_physical === '1';
      const hasRelayGrant = Object.keys(grantedRelays).length > 0;
      requestedScopes = [
        'doorking:read',
        ...(grantStage ? ['doorking:stage'] : []),
        ...(grantPhysical ? ['doorking:physical'] : []),
        ...(hasRelayGrant || allowActivity ? ['doorking:portal'] : []),
      ];
    }

    let mintRes: globalThis.Response;
    try {
      mintRes = await fetch(`${this.apiBaseUrl}/api/session/mint-bearer`, {
        method: 'POST',
        headers: {
          Accept: 'application/json',
          'Content-Type': 'application/json',
          ...(req.headers.cookie ? { Cookie: req.headers.cookie } : {}),
        },
        body: JSON.stringify({
          clientName: consent.clientName,
          scopes: requestedScopes,
          relays: grantedRelays,
          allowActivity,
          origin: consent.origin,
        }),
        signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
      });
    } catch {
      res
        .status(502)
        .type('text/html; charset=utf-8')
        .send(renderConsentErrorPage('Could not reach DoorKing API. Please try again.'));
      return;
    }

    const data = (await mintRes.json().catch(() => ({}))) as {
      error?: string;
      stepUp?: boolean;
      token?: string;
      user?: string;
      mcpGrant?: McpGrantData;
      expiresAt?: string | null;
    };
    if (mintRes.status === 403 && data.stepUp) {
      const session = await this.fetchBrowserSession(undefined, gateDomainHost);
      res
        .status(403)
        .type('text/html; charset=utf-8')
        .send(
          renderConsentPage({
            consentId,
            clientName: consent.clientName,
            redirectUri: consent.redirectUri,
            requestedScopes: consent.requestedScopes,
            allowWorkingCopyWrites: this.allowWorkingCopyWrites,
            allowPhysical: this.allowPhysical,
            ssoProviders: session.sso,
            socialProviders: session.social,
            siteName: session.siteName,
            error:
              data.error ||
              'Confirm with your passkey (or sign in again) to grant working-copy or physical gate permissions.',
          }),
        );
      return;
    }
    if (!mintRes.ok || !data.token || !data.user) {
      const session = await this.fetchBrowserSession(undefined, gateDomainHost);
      res
        .status(mintRes.status === 403 ? 403 : 401)
        .type('text/html; charset=utf-8')
        .send(
          renderConsentPage({
            consentId,
            clientName: consent.clientName,
            redirectUri: consent.redirectUri,
            requestedScopes: consent.requestedScopes,
            allowWorkingCopyWrites: this.allowWorkingCopyWrites,
            allowPhysical: this.allowPhysical,
            ssoProviders: session.sso,
            socialProviders: session.social,
            siteName: session.siteName,
            error: data.error || 'Your DoorKing session expired. Sign in below to continue.',
          }),
        );
      return;
    }

    const rawEffectiveScopes = data.mcpGrant?.scopes?.length
      ? data.mcpGrant.scopes
      : requestedScopes;
    const effectiveScopes = isSocialResident
      ? rawEffectiveScopes.filter((s) => s === 'doorking:portal')
      : rawEffectiveScopes;
    if (effectiveScopes.length === 0) {
      this.revokeDksTokenBestEffort(data.token);
      res
        .status(403)
        .type('text/html; charset=utf-8')
        .send(
          renderConsentErrorPage(
            'Social sign-in sessions are restricted to Resident Portal (doorking:portal) access.',
          ),
        );
      return;
    }

    const tokenExpiresAt = parseExpiresAtSeconds(data.expiresAt);

    this.pending.delete(consentId);
    evictOldestIfFull(this.codes, MAX_CODES, (evicted) =>
      this.revokeDksTokenBestEffort(evicted.dksToken),
    );
    const code = crypto.randomBytes(24).toString('base64url');
    this.codes.set(code, {
      clientId: consent.clientId,
      redirectUri: consent.redirectUri,
      codeChallenge: consent.codeChallenge,
      dksToken: data.token,
      user: data.user,
      scopes: effectiveScopes,
      origin: consent.origin,
      host: consent.host,
      expiresAt: Date.now() + CODE_TTL_MS,
      ...(tokenExpiresAt !== undefined ? { tokenExpiresAt } : {}),
    });
    this.clientsStore.markAuthorized(consent.clientId);

    res.setHeader('Set-Cookie', this.consentCookieHeader('', 0, consent.origin));
    const redirect = new URL(consent.redirectUri);
    redirect.searchParams.set('code', code);
    if (consent.state) redirect.searchParams.set('state', consent.state);
    res.redirect(302, redirect.toString());
  }

  challengeForAuthorizationCode(
    client: OAuthClientInformationFull,
    authorizationCode: string,
  ): Promise<string> {
    this.sweep();
    const entry = this.codes.get(authorizationCode);
    if (!entry || entry.clientId !== client.client_id) {
      return Promise.reject(new InvalidGrantError('Invalid or expired authorization code'));
    }
    return Promise.resolve(entry.codeChallenge);
  }

  exchangeAuthorizationCode(
    client: OAuthClientInformationFull,
    authorizationCode: string,
    _codeVerifier?: string,
    redirectUri?: string,
  ): Promise<OAuthTokens> {
    this.sweep();
    const entry = this.codes.get(authorizationCode);
    if (!entry || entry.clientId !== client.client_id) {
      return Promise.reject(new InvalidGrantError('Invalid or expired authorization code'));
    }
    this.codes.delete(authorizationCode);
    const currentTokenOrigin = this.requestOriginContext.getStore() ?? this.issuerUrl.origin;
    if (currentTokenOrigin !== entry.origin) {
      this.revokeDksTokenBestEffort(entry.dksToken);
      return Promise.reject(
        new InvalidGrantError('Authorization code was issued for a different host'),
      );
    }
    const singleRegisteredMatches =
      redirectUri === undefined &&
      Array.isArray(client.redirect_uris) &&
      client.redirect_uris.length === 1 &&
      client.redirect_uris[0] === entry.redirectUri;
    if (!singleRegisteredMatches && redirectUri !== entry.redirectUri) {
      this.revokeDksTokenBestEffort(entry.dksToken);
      return Promise.reject(
        new InvalidGrantError('redirect_uri does not match authorization request'),
      );
    }
    this.clientsStore.markAuthorized(client.client_id);
    const expiresIn =
      entry.tokenExpiresAt !== undefined
        ? Math.max(0, entry.tokenExpiresAt - Math.floor(Date.now() / 1000))
        : undefined;
    return Promise.resolve({
      access_token: entry.dksToken,
      token_type: 'bearer',
      ...(expiresIn !== undefined ? { expires_in: expiresIn } : {}),
      scope: entry.scopes.join(' '),
    });
  }

  exchangeRefreshToken(): Promise<OAuthTokens> {
    return Promise.reject(
      new UnsupportedGrantTypeError(
        'Refresh tokens are not enabled; re-authorize to obtain a new session token.',
      ),
    );
  }

  async verifyAccessToken(token: string): Promise<AuthInfo> {
    this.sweep();

    if (token.startsWith('dks_')) {
      const res = await fetch(`${this.apiBaseUrl}/api/session`, {
        headers: { Authorization: `Bearer ${token}`, Accept: 'application/json' },
        signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
      });
      if (res.status >= 500) {
        throw new ServerError('Upstream DoorKing API unavailable');
      }
      const data = (await res.json().catch(() => ({}))) as SessionInfoReply;
      if (!res.ok || !data.loggedIn || !data.user) {
        throw new InvalidTokenError('Session token is invalid or expired');
      }
      const expiresAt = parseExpiresAtSeconds(data.expiresAt);
      if (expiresAt === undefined || expiresAt <= Math.floor(Date.now() / 1000)) {
        throw new InvalidTokenError('Session token is invalid or expired');
      }
      // Fail closed: OAuth session tokens MUST carry a persisted mcpGrant from /api/session/mint-bearer.
      if (
        !data.mcpGrant ||
        !Array.isArray(data.mcpGrant.scopes) ||
        data.mcpGrant.scopes.length === 0
      ) {
        throw new InvalidTokenError('Session token does not carry an MCP OAuth grant');
      }
      const reqOrigin = this.requestOriginContext.getStore();
      if (reqOrigin && data.mcpGrant.origin !== reqOrigin) {
        throw new InvalidTokenError('Access token was issued for a different host');
      }
      const isSocialResident = data.authClass === 'social_resident';
      const scopes = isSocialResident
        ? data.mcpGrant.scopes.filter((s) => s === 'doorking:portal')
        : data.mcpGrant.scopes;
      if (scopes.length === 0) {
        throw new InvalidTokenError('Session token does not carry an allowed MCP scope');
      }
      return {
        token,
        clientId: data.mcpGrant.clientName
          ? `mcp:${data.mcpGrant.clientName}`
          : `user:${data.user}`,
        scopes,
        expiresAt,
        extra: {
          user: data.user,
          isResidentOnly: Boolean(data.isResidentOnly) || isSocialResident,
          authClass: isSocialResident ? 'social_resident' : 'full',
          mcpGrant: data.mcpGrant,
        },
      };
    }

    if (token.startsWith('dkg_')) {
      const res = await fetch(`${this.apiBaseUrl}/api/key-info`, {
        headers: { Authorization: `Bearer ${token}`, Accept: 'application/json' },
        signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
      });
      if (res.status >= 500) {
        throw new ServerError('Upstream DoorKing API unavailable');
      }
      const data = (await res.json().catch(() => ({}))) as KeyInfoReply;
      if (!res.ok || !data.phone || !data.role) {
        throw new InvalidTokenError('API key is invalid or expired');
      }
      const nowSec = Math.floor(Date.now() / 1000);
      const parsedExpiresAt = parseExpiresAtSeconds(data.expiresAt);
      if (parsedExpiresAt !== undefined && parsedExpiresAt <= nowSec) {
        throw new InvalidTokenError('API key is invalid or expired');
      }
      const hasWriteScope =
        !data.scopes ||
        data.scopes.some(
          (s) => s === 'directory:write' || s === 'settings:write' || s === 'gate:pull',
        );
      const hasPhysicalScope =
        !data.scopes || data.scopes.some((s) => s === 'gate:send' || s === 'relays:trigger');
      const scopes = ['doorking:read'];
      if (data.role !== 'readonly' && this.allowWorkingCopyWrites && hasWriteScope) {
        scopes.push('doorking:stage');
      }
      if (data.role === 'admin' && this.allowPhysical && hasPhysicalScope) {
        scopes.push('doorking:physical');
      }
      // MCP SDK requireBearerAuth rejects tokens without a numeric expiresAt; non-expiring API keys (expiresAt: null) get a short re-check horizon.
      return {
        token,
        clientId: `apikey:${data.id || data.phone}`,
        scopes,
        expiresAt: parsedExpiresAt ?? nowSec + 1800,
        extra: { role: data.role, gatePhone: data.phone, keyName: data.name || '' },
      };
    }

    throw new InvalidTokenError('Unsupported or invalid bearer token');
  }

  async revokeToken(
    _client: OAuthClientInformationFull,
    request: OAuthTokenRevocationRequest,
  ): Promise<void> {
    const token = request.token;
    if (token.startsWith('dks_')) {
      let res: globalThis.Response;
      try {
        res = await fetch(`${this.apiBaseUrl}/api/session`, {
          method: 'DELETE',
          headers: { Authorization: `Bearer ${token}` },
          signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
        });
      } catch (err) {
        logError('oauth', 'Upstream session revocation request failed', err);
        throw new ServerError('Upstream session revocation failed');
      }
      if (!res.ok && res.status !== 401 && res.status !== 404) {
        logError('oauth', `Upstream session revocation failed with HTTP ${res.status}`);
        throw new ServerError(`Upstream session revocation failed (HTTP ${res.status})`);
      }
    }
  }
}
