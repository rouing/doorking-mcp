/**
 * @module oauth-client
 *
 * OAuth 2.1 client flows for `doorking-mcp` `stdio` mode: strict RFC 8414 discovery,
 * fresh RFC 7591 Dynamic Client Registration, loopback PKCE S256 with safe browser launch,
 * RFC 8628 Device Authorization Grant, RFC 7009 revocation, and fail-closed `GET /api/session`
 * live policy resolution.
 */
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import {
  normalizeOrigin,
  validateSameOriginEndpoint,
  type StoredOAuthOriginRecord,
} from './auth-store.ts';
import type { McpGrantData } from './auth-verifier.ts';
import { logWarn } from './logger.ts';
import type { TokenProvider } from './token-provider.ts';

export const MCP_DEVICE_GRANT_TYPE = 'urn:ietf:params:oauth:grant-type:device_code';

const DEFAULT_OAUTH_TIMEOUT_MS = 10_000;
const DEFAULT_CALLBACK_TIMEOUT_MS = 5 * 60_000;
const MAX_TRANSIENT_BACKOFF_MS = 30_000;

export interface OAuthServerMetadata {
  readonly tokenEndpoint: string;
  readonly registrationEndpoint: string;
  readonly authorizationEndpoint?: string;
  readonly deviceAuthorizationEndpoint?: string;
  readonly revocationEndpoint?: string;
  readonly grantTypesSupported: readonly string[];
  readonly codeChallengeMethodsSupported: readonly string[];
}

export interface DeviceCodePromptInfo {
  readonly userCode: string;
  readonly verificationUri: string;
  readonly verificationUriComplete?: string;
  readonly expiresIn: number;
}

export interface LiveOAuthSession {
  readonly authClass: 'full' | 'social_resident';
  readonly isResidentOnly: boolean;
  readonly mcpGrant: McpGrantData & { origin: string };
}

/** Error raised during OAuth discovery, registration, authorization, or session verification. */
export class OAuthFlowError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = 'OAuthFlowError';
    this.code = code;
  }
}

/**
 * Reads a Fetch response body as a JSON object.
 * Propagates network/timeout/stream read failures to the caller; returns `{}` only for
 * malformed or non-object completed JSON payloads.
 */
export async function readJsonObject(res: Response): Promise<Record<string, unknown>> {
  const text = await res.text();
  if (!text.trim()) return {};
  let raw: unknown;
  try {
    raw = JSON.parse(text) as unknown;
  } catch {
    return {};
  }
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return {};
  return raw as Record<string, unknown>;
}

function toStringArray(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  return raw.filter((item): item is string => typeof item === 'string');
}

function parseValidatedRelays(raw: unknown): Record<string, number[]> | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const out: Record<string, number[]> = {};
  for (const [phone, relays] of Object.entries(raw as Record<string, unknown>)) {
    if (!Array.isArray(relays)) return null;
    const nums: number[] = [];
    for (const item of relays) {
      if (typeof item !== 'number' || !Number.isInteger(item) || item < 0) {
        return null;
      }
      nums.push(item);
    }
    out[phone] = nums;
  }
  return out;
}

/**
 * Fetches and strictly validates RFC 8414 Authorization Server Metadata against `credentialOrigin`.
 * Enforces exact `issuer === credentialOrigin`, same-origin endpoints, HTTPS (or loopback HTTP),
 * and `redirect: 'error'`.
 */
export async function discoverOAuthServer(
  credentialOrigin: string,
  opts: { fetchImpl?: typeof fetch } = {},
): Promise<OAuthServerMetadata> {
  const origin = normalizeOrigin(credentialOrigin);
  const fetchFn = opts.fetchImpl ?? globalThis.fetch;
  const url = `${origin}/.well-known/oauth-authorization-server`;

  let res: Response;
  let data: Record<string, unknown>;
  try {
    res = await fetchFn(url, {
      method: 'GET',
      headers: { Accept: 'application/json' },
      redirect: 'error',
      signal: AbortSignal.timeout(DEFAULT_OAUTH_TIMEOUT_MS),
    });
    if (!res.ok) {
      await res.body?.cancel().catch(() => {});
      throw new OAuthFlowError(
        'DISCOVERY_FAILED',
        `OAuth discovery at ${url} returned HTTP ${res.status}.`,
      );
    }
    data = await readJsonObject(res);
  } catch (err) {
    if (err instanceof OAuthFlowError) throw err;
    throw new OAuthFlowError(
      'DISCOVERY_FAILED',
      `Could not reach OAuth discovery at ${url}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  if (typeof data.issuer !== 'string' || data.issuer !== origin) {
    const got = typeof data.issuer === 'string' ? data.issuer : typeof data.issuer;
    throw new OAuthFlowError(
      'INVALID_METADATA',
      `OAuth discovery issuer mismatch: expected "${origin}", got "${got}".`,
    );
  }

  const tokenEndpoint = validateSameOriginEndpoint(data.token_endpoint, origin, 'token_endpoint');
  const registrationEndpoint = validateSameOriginEndpoint(
    data.registration_endpoint,
    origin,
    'registration_endpoint',
  );
  const authorizationEndpoint =
    data.authorization_endpoint !== undefined
      ? validateSameOriginEndpoint(data.authorization_endpoint, origin, 'authorization_endpoint')
      : undefined;
  const deviceAuthorizationEndpoint =
    data.device_authorization_endpoint !== undefined
      ? validateSameOriginEndpoint(
          data.device_authorization_endpoint,
          origin,
          'device_authorization_endpoint',
        )
      : undefined;
  const revocationEndpoint =
    data.revocation_endpoint !== undefined
      ? validateSameOriginEndpoint(data.revocation_endpoint, origin, 'revocation_endpoint')
      : undefined;

  return {
    tokenEndpoint,
    registrationEndpoint,
    ...(authorizationEndpoint ? { authorizationEndpoint } : {}),
    ...(deviceAuthorizationEndpoint ? { deviceAuthorizationEndpoint } : {}),
    ...(revocationEndpoint ? { revocationEndpoint } : {}),
    grantTypesSupported: toStringArray(data.grant_types_supported),
    codeChallengeMethodsSupported: toStringArray(data.code_challenge_methods_supported),
  };
}

export interface RegisterClientOptions {
  clientName: string;
  grantTypes: readonly string[];
  redirectUris: readonly string[];
  responseTypes: readonly string[];
  scope?: string;
  fetchImpl?: typeof fetch;
}

/**
 * Registers a fresh public OAuth 2.1 Dynamic Client (`token_endpoint_auth_method: 'none'`),
 * advertising only grant types supported by the Authorization Server.
 */
export async function registerDynamicClient(
  metadata: OAuthServerMetadata,
  opts: RegisterClientOptions,
): Promise<{ clientId: string }> {
  const fetchFn = opts.fetchImpl ?? globalThis.fetch;
  const supported = metadata.grantTypesSupported;
  const grantTypes =
    supported.length > 0
      ? opts.grantTypes.filter((g) => supported.includes(g))
      : [...opts.grantTypes];
  if (grantTypes.length === 0) {
    throw new OAuthFlowError(
      'UNSUPPORTED_GRANT_TYPE',
      'Authorization server does not support any of the requested OAuth grant types.',
    );
  }

  let res: Response;
  let data: Record<string, unknown>;
  try {
    res = await fetchFn(metadata.registrationEndpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: JSON.stringify({
        client_name: opts.clientName,
        token_endpoint_auth_method: 'none',
        grant_types: grantTypes,
        redirect_uris: [...opts.redirectUris],
        response_types: [...opts.responseTypes],
        ...(opts.scope ? { scope: opts.scope } : {}),
      }),
      redirect: 'error',
      signal: AbortSignal.timeout(DEFAULT_OAUTH_TIMEOUT_MS),
    });
    data = await readJsonObject(res);
  } catch (err) {
    throw new OAuthFlowError(
      'DCR_FAILED',
      `Dynamic client registration failed: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  if (res.status !== 201 && res.status !== 200) {
    const code = typeof data.error === 'string' ? data.error : `HTTP_${res.status}`;
    const desc = typeof data.error_description === 'string' ? data.error_description : '';
    throw new OAuthFlowError(
      code,
      `Dynamic client registration rejected (${res.status} ${code})${desc ? `: ${desc}` : ''}`,
    );
  }

  const clientId = typeof data.client_id === 'string' ? data.client_id.trim() : '';
  if (!clientId) {
    throw new OAuthFlowError('DCR_FAILED', 'Dynamic client registration did not return client_id.');
  }
  return { clientId };
}

/**
 * Revokes an OAuth refresh token via RFC 7009 (`POST /revoke`).
 * Enforces `redirect: 'error'` and a 10s timeout; throws on non-2xx or network error.
 */
export async function revokeRefreshToken(opts: {
  revocationEndpoint: string;
  clientId: string;
  refreshToken: string;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}): Promise<void> {
  const fetchFn = opts.fetchImpl ?? globalThis.fetch;
  const timeoutMs = opts.timeoutMs ?? DEFAULT_OAUTH_TIMEOUT_MS;
  const body = new URLSearchParams({
    token: opts.refreshToken,
    token_type_hint: 'refresh_token',
    client_id: opts.clientId,
  });

  let res: Response;
  try {
    res = await fetchFn(opts.revocationEndpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Accept: 'application/json',
      },
      body: body.toString(),
      redirect: 'error',
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (err) {
    throw new OAuthFlowError(
      'REVOKE_FAILED',
      `OAuth token revocation failed: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  await res.body?.cancel().catch(() => {});
  if (!res.ok) {
    throw new OAuthFlowError(
      'REVOKE_FAILED',
      `OAuth token revocation returned HTTP ${res.status}.`,
    );
  }
}

/** Returns true when headless/SSH environment or `--device` selects RFC 8628 Device Flow. */
export function shouldUseDeviceFlow(opts: {
  forceDevice?: boolean;
  env?: NodeJS.ProcessEnv;
  platform?: NodeJS.Platform;
}): boolean {
  if (opts.forceDevice) return true;
  const env = opts.env ?? process.env;
  const platform = opts.platform ?? process.platform;
  if (env.SSH_CONNECTION || env.SSH_CLIENT || env.SSH_TTY) return true;
  if (platform === 'linux' && !env.DISPLAY && !env.WAYLAND_DISPLAY) return true;
  return false;
}

/**
 * Launches a URL in the default browser via detached `spawn` with zero shell interpolation.
 * Resolves `false` only on spawn error or non-zero exit; unrefs the child so a foreground
 * launcher never keeps the CLI process open after sign-in completes.
 */
export function openBrowserUrl(
  url: string,
  platform: NodeJS.Platform = process.platform,
): Promise<boolean> {
  const parsed = new URL(url);
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return Promise.resolve(false);
  }
  const { promise, resolve } = Promise.withResolvers<boolean>();
  let cmd: string;
  let args: string[];
  if (platform === 'darwin') {
    cmd = 'open';
    args = [parsed.href];
  } else if (platform === 'win32') {
    cmd = 'rundll32.exe';
    args = ['url.dll,FileProtocolHandler', parsed.href];
  } else {
    cmd = 'xdg-open';
    args = [parsed.href];
  }

  let settled = false;
  const finish = (ok: boolean): void => {
    if (settled) return;
    settled = true;
    resolve(ok);
  };
  const child = spawn(cmd, args, { stdio: 'ignore', detached: true });
  child.unref();
  child.once('error', () => finish(false));
  child.once('exit', (code, signal) => finish(code === 0 && signal === null));
  return promise;
}

function buildRecordFromTokenResponse(
  data: Record<string, unknown>,
  ctx: {
    origin: string;
    clientId: string;
    metadata: OAuthServerMetadata;
    fallbackScope: string;
    nowMs: number;
  },
): StoredOAuthOriginRecord {
  const accessToken = typeof data.access_token === 'string' ? data.access_token.trim() : '';
  const refreshToken = typeof data.refresh_token === 'string' ? data.refresh_token.trim() : '';
  const expiresIn =
    typeof data.expires_in === 'number' && Number.isFinite(data.expires_in) && data.expires_in > 0
      ? data.expires_in
      : null;
  if (!accessToken || !refreshToken || expiresIn === null) {
    throw new OAuthFlowError(
      'INVALID_TOKEN_RESPONSE',
      'Token endpoint response was missing access_token, refresh_token, or expires_in.',
    );
  }
  const scope = typeof data.scope === 'string' ? data.scope : ctx.fallbackScope;
  return {
    origin: ctx.origin,
    resource: `${ctx.origin}/mcp`,
    clientId: ctx.clientId,
    tokenEndpoint: ctx.metadata.tokenEndpoint,
    ...(ctx.metadata.revocationEndpoint
      ? { revocationEndpoint: ctx.metadata.revocationEndpoint }
      : {}),
    accessToken,
    refreshToken,
    expiresAt: ctx.nowMs + expiresIn * 1000,
    scope,
    updatedAt: new Date(ctx.nowMs).toISOString(),
  };
}

function htmlCallbackPage(title: string, message: string): string {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${title}</title></head><body><h1>${title}</h1><p>${message}</p></body></html>`;
}

export type LoopbackPkceResult =
  { ok: true; record: StoredOAuthOriginRecord } | { ok: false; reason: 'browser_launch_failed' };

export interface LoopbackPkceOptions {
  credentialOrigin: string;
  metadata: OAuthServerMetadata;
  scope: string;
  clientName: string;
  openBrowser?: (url: string) => Promise<boolean>;
  onAuthorizeUrl?: (url: string) => void;
  fetchImpl?: typeof fetch;
  now?: () => number;
}

/**
 * Executes an OAuth 2.1 Authorization Code + PKCE S256 login over an ephemeral
 * `127.0.0.1:0` loopback callback server. Returns `{ ok: false, reason: 'browser_launch_failed' }`
 * if opening the browser fails so callers can automatically fall back to RFC 8628 Device Flow.
 */
export async function runLoopbackPkceFlow(opts: LoopbackPkceOptions): Promise<LoopbackPkceResult> {
  const origin = normalizeOrigin(opts.credentialOrigin);
  const { metadata } = opts;
  if (!metadata.authorizationEndpoint) {
    throw new OAuthFlowError(
      'UNSUPPORTED_FLOW',
      'Authorization server does not advertise authorization_endpoint.',
    );
  }
  if (
    metadata.codeChallengeMethodsSupported.length > 0 &&
    !metadata.codeChallengeMethodsSupported.includes('S256')
  ) {
    throw new OAuthFlowError(
      'UNSUPPORTED_FLOW',
      'Authorization server does not support PKCE S256.',
    );
  }

  const fetchFn = opts.fetchImpl ?? globalThis.fetch;
  const openFn = opts.openBrowser ?? openBrowserUrl;
  const nowFn = opts.now ?? (() => Date.now());

  const codeVerifier = crypto.randomBytes(32).toString('base64url');
  const codeChallenge = crypto.createHash('sha256').update(codeVerifier).digest('base64url');
  const expectedState = crypto.randomBytes(24).toString('base64url');

  type CallbackOutcome = { kind: 'code'; code: string } | { kind: 'error'; err: OAuthFlowError };
  const callbackResult = Promise.withResolvers<CallbackOutcome>();
  let settled = false;
  const resolveCallback = (outcome: CallbackOutcome): void => {
    if (settled) return;
    settled = true;
    callbackResult.resolve(outcome);
  };

  const server = http.createServer((req, res) => {
    const reqUrl = URL.parse(req.url || '/', 'http://127.0.0.1');
    if (!reqUrl) {
      res.writeHead(400, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Bad request');
      return;
    }
    if (req.method !== 'GET' || reqUrl.pathname !== '/callback') {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Not found');
      return;
    }
    const returnedState = reqUrl.searchParams.get('state') || '';
    const returnedError = reqUrl.searchParams.get('error') || '';
    const returnedCode = reqUrl.searchParams.get('code') || '';

    if (returnedState !== expectedState) {
      res.writeHead(400, {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
      });
      res.end(
        htmlCallbackPage('Invalid Request', 'State verification failed. Return to your terminal.'),
      );
      return;
    }

    if (returnedError) {
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
      });
      res.end(
        htmlCallbackPage(
          'Authorization Cancelled',
          'Authorization was denied or cancelled. You can close this tab.',
        ),
      );
      resolveCallback({
        kind: 'error',
        err: new OAuthFlowError(returnedError, `Authorization failed: ${returnedError}`),
      });
      return;
    }

    if (!returnedCode) {
      res.writeHead(400, {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
      });
      res.end(htmlCallbackPage('Missing Code', 'No authorization code was received.'));
      return;
    }

    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
    res.end(
      htmlCallbackPage(
        'DoorKing MCP Authorized',
        'Sign-in complete. You can close this tab and return to your terminal.',
      ),
    );
    resolveCallback({ kind: 'code', code: returnedCode });
  });

  const listening = Promise.withResolvers<void>();
  server.once('error', listening.reject);
  server.listen(0, '127.0.0.1', () => {
    server.off('error', listening.reject);
    listening.resolve();
  });

  const closeServer = async (): Promise<void> => {
    if (!server.listening) return;
    const closed = Promise.withResolvers<void>();
    server.close(() => closed.resolve());
    server.closeAllConnections();
    await closed.promise;
  };

  let timeoutTimer: ReturnType<typeof setTimeout> | undefined;
  try {
    await listening.promise;
    const addr = server.address() as AddressInfo | null;
    if (!addr) {
      throw new OAuthFlowError('LOOPBACK_FAILED', 'Could not bind loopback callback port.');
    }
    const redirectUri = `http://127.0.0.1:${addr.port}/callback`;

    const { clientId } = await registerDynamicClient(metadata, {
      clientName: opts.clientName,
      grantTypes: ['authorization_code', 'refresh_token'],
      redirectUris: [redirectUri],
      responseTypes: ['code'],
      scope: opts.scope,
      fetchImpl: fetchFn,
    });

    const authUrl = new URL(metadata.authorizationEndpoint);
    authUrl.searchParams.set('response_type', 'code');
    authUrl.searchParams.set('client_id', clientId);
    authUrl.searchParams.set('redirect_uri', redirectUri);
    authUrl.searchParams.set('scope', opts.scope);
    authUrl.searchParams.set('state', expectedState);
    authUrl.searchParams.set('code_challenge', codeChallenge);
    authUrl.searchParams.set('code_challenge_method', 'S256');
    authUrl.searchParams.set('resource', `${origin}/mcp`);

    opts.onAuthorizeUrl?.(authUrl.href);
    timeoutTimer = setTimeout(() => {
      resolveCallback({
        kind: 'error',
        err: new OAuthFlowError('TIMEOUT', 'Timed out waiting for browser OAuth callback.'),
      });
    }, DEFAULT_CALLBACK_TIMEOUT_MS);
    timeoutTimer.unref();

    // Race callback completion against browser launch failure so an early callback or denial
    // is handled immediately without waiting on a foreground launcher.
    type RaceOutcome = CallbackOutcome | { kind: 'launch_failed' };
    const launchStatus = openFn(authUrl.href).then(
      (ok) => (ok ? ('launched' as const) : ('failed' as const)),
      () => 'failed' as const,
    );
    const launchOutcome: Promise<RaceOutcome> = launchStatus.then(
      async (status): Promise<RaceOutcome> =>
        status === 'failed' ? { kind: 'launch_failed' } : callbackResult.promise,
    );
    const outcome = await Promise.race<RaceOutcome>([callbackResult.promise, launchOutcome]);
    if (outcome.kind === 'launch_failed') {
      return { ok: false, reason: 'browser_launch_failed' };
    }
    if (outcome.kind === 'error') {
      throw outcome.err;
    }

    const body = new URLSearchParams({
      grant_type: 'authorization_code',
      code: outcome.code,
      redirect_uri: redirectUri,
      code_verifier: codeVerifier,
      client_id: clientId,
      resource: `${origin}/mcp`,
    });

    let tokenRes: Response;
    let tokenData: Record<string, unknown>;
    try {
      tokenRes = await fetchFn(metadata.tokenEndpoint, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Accept: 'application/json',
        },
        body: body.toString(),
        redirect: 'error',
        signal: AbortSignal.timeout(DEFAULT_OAUTH_TIMEOUT_MS),
      });
      tokenData = await readJsonObject(tokenRes);
    } catch (err) {
      throw new OAuthFlowError(
        'TOKEN_EXCHANGE_FAILED',
        `Token exchange request failed: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
    if (!tokenRes.ok) {
      const codeName =
        typeof tokenData.error === 'string' ? tokenData.error : `HTTP_${tokenRes.status}`;
      const desc =
        typeof tokenData.error_description === 'string' ? tokenData.error_description : '';
      throw new OAuthFlowError(
        codeName,
        `Token exchange failed (${tokenRes.status} ${codeName})${desc ? `: ${desc}` : ''}`,
      );
    }

    return {
      ok: true,
      record: buildRecordFromTokenResponse(tokenData, {
        origin,
        clientId,
        metadata,
        fallbackScope: opts.scope,
        nowMs: nowFn(),
      }),
    };
  } finally {
    clearTimeout(timeoutTimer);
    await closeServer();
  }
}

export interface DeviceFlowOptions {
  credentialOrigin: string;
  metadata: OAuthServerMetadata;
  scope: string;
  clientName: string;
  onUserCode: (info: DeviceCodePromptInfo) => void;
  fetchImpl?: typeof fetch;
  sleep?: (ms: number) => Promise<void>;
  now?: () => number;
}

function defaultSleep(ms: number): Promise<void> {
  const { promise, resolve } = Promise.withResolvers<void>();
  setTimeout(resolve, ms);
  return promise;
}

/**
 * Executes an RFC 8628 Device Authorization Grant flow: fresh DCR client registration,
 * device authorization request, user prompt callback, and compliant interval/backoff polling.
 */
export async function runDeviceCodeFlow(opts: DeviceFlowOptions): Promise<StoredOAuthOriginRecord> {
  const origin = normalizeOrigin(opts.credentialOrigin);
  const { metadata } = opts;
  if (!metadata.deviceAuthorizationEndpoint) {
    throw new OAuthFlowError(
      'UNSUPPORTED_FLOW',
      `Server at ${origin} does not advertise device_authorization_endpoint. Upgrade api/ or use desktop login.`,
    );
  }
  if (
    metadata.grantTypesSupported.length > 0 &&
    !metadata.grantTypesSupported.includes(MCP_DEVICE_GRANT_TYPE)
  ) {
    throw new OAuthFlowError(
      'UNSUPPORTED_FLOW',
      `Server at ${origin} does not support ${MCP_DEVICE_GRANT_TYPE}.`,
    );
  }

  const fetchFn = opts.fetchImpl ?? globalThis.fetch;
  const sleepFn = opts.sleep ?? defaultSleep;
  const nowFn = opts.now ?? (() => Date.now());

  const { clientId } = await registerDynamicClient(metadata, {
    clientName: opts.clientName,
    grantTypes: [MCP_DEVICE_GRANT_TYPE, 'refresh_token'],
    redirectUris: [],
    responseTypes: [],
    scope: opts.scope,
    fetchImpl: fetchFn,
  });

  const authBody = new URLSearchParams({
    client_id: clientId,
    scope: opts.scope,
    resource: `${origin}/mcp`,
  });

  let authRes: Response;
  let authData: Record<string, unknown>;
  try {
    authRes = await fetchFn(metadata.deviceAuthorizationEndpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Accept: 'application/json',
      },
      body: authBody.toString(),
      redirect: 'error',
      signal: AbortSignal.timeout(DEFAULT_OAUTH_TIMEOUT_MS),
    });
    authData = await readJsonObject(authRes);
  } catch (err) {
    throw new OAuthFlowError(
      'DEVICE_AUTH_FAILED',
      `Device authorization request failed: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  if (!authRes.ok) {
    const code = typeof authData.error === 'string' ? authData.error : `HTTP_${authRes.status}`;
    const desc = typeof authData.error_description === 'string' ? authData.error_description : '';
    throw new OAuthFlowError(
      code,
      `Device authorization rejected (${authRes.status} ${code})${desc ? `: ${desc}` : ''}`,
    );
  }

  const deviceCode = typeof authData.device_code === 'string' ? authData.device_code.trim() : '';
  const userCode = typeof authData.user_code === 'string' ? authData.user_code.trim() : '';
  const verificationUri = validateSameOriginEndpoint(
    authData.verification_uri,
    origin,
    'verification_uri',
  );
  const verificationUriComplete =
    authData.verification_uri_complete !== undefined
      ? validateSameOriginEndpoint(
          authData.verification_uri_complete,
          origin,
          'verification_uri_complete',
        )
      : undefined;
  const expiresIn =
    typeof authData.expires_in === 'number' &&
    Number.isFinite(authData.expires_in) &&
    authData.expires_in > 0
      ? authData.expires_in
      : 600;
  const initialIntervalSec =
    typeof authData.interval === 'number' &&
    Number.isFinite(authData.interval) &&
    authData.interval > 0
      ? authData.interval
      : 5;

  if (!deviceCode || !userCode) {
    throw new OAuthFlowError(
      'DEVICE_AUTH_FAILED',
      'Device authorization response was missing device_code or user_code.',
    );
  }

  opts.onUserCode({
    userCode,
    verificationUri,
    ...(verificationUriComplete ? { verificationUriComplete } : {}),
    expiresIn,
  });

  let intervalMs = initialIntervalSec * 1000;
  let nextWaitMs = intervalMs;
  const deadline = nowFn() + expiresIn * 1000;

  while (nowFn() < deadline) {
    const remaining = deadline - nowFn();
    if (remaining <= 0) break;
    await sleepFn(Math.min(nextWaitMs, remaining));
    if (nowFn() >= deadline) break;

    const pollBody = new URLSearchParams({
      grant_type: MCP_DEVICE_GRANT_TYPE,
      device_code: deviceCode,
      client_id: clientId,
      resource: `${origin}/mcp`,
    });

    let pollRes: Response;
    let pollData: Record<string, unknown>;
    try {
      pollRes = await fetchFn(metadata.tokenEndpoint, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Accept: 'application/json',
        },
        body: pollBody.toString(),
        redirect: 'error',
        signal: AbortSignal.timeout(DEFAULT_OAUTH_TIMEOUT_MS),
      });
      if (pollRes.status === 429 || pollRes.status >= 500) {
        await pollRes.body?.cancel().catch(() => {});
        logWarn(
          'oauth',
          `Transient HTTP ${pollRes.status} polling device token; retrying after backoff`,
        );
        nextWaitMs = Math.max(intervalMs, Math.min(nextWaitMs * 2, MAX_TRANSIENT_BACKOFF_MS));
        continue;
      }
      pollData = await readJsonObject(pollRes);
    } catch (err) {
      logWarn(
        'oauth',
        `Transient network error polling device token: ${err instanceof Error ? err.message : String(err)}`,
      );
      nextWaitMs = Math.max(intervalMs, Math.min(nextWaitMs * 2, MAX_TRANSIENT_BACKOFF_MS));
      continue;
    }

    if (pollRes.status === 200) {
      return buildRecordFromTokenResponse(pollData, {
        origin,
        clientId,
        metadata,
        fallbackScope: opts.scope,
        nowMs: nowFn(),
      });
    }

    const errCode =
      typeof pollData.error === 'string' && pollData.error
        ? pollData.error
        : `HTTP_${pollRes.status}`;
    const errDesc =
      typeof pollData.error_description === 'string' ? pollData.error_description : '';

    if (pollRes.status === 400 && errCode === 'authorization_pending') {
      nextWaitMs = intervalMs;
      continue;
    }
    if (pollRes.status === 400 && errCode === 'slow_down') {
      intervalMs += 5_000;
      nextWaitMs = intervalMs;
      continue;
    }
    if (errCode === 'access_denied') {
      throw new OAuthFlowError('access_denied', 'Authorization was denied.');
    }
    if (errCode === 'expired_token') {
      throw new OAuthFlowError(
        'expired_token',
        'Device authorization code expired. Run "doorking-mcp login" again.',
      );
    }
    throw new OAuthFlowError(
      errCode,
      `Device authorization failed (${pollRes.status} ${errCode})${errDesc ? `: ${errDesc}` : ''}`,
    );
  }

  throw new OAuthFlowError(
    'expired_token',
    'Device authorization code expired before approval completed. Run "doorking-mcp login" again.',
  );
}

interface ProbeOutcome {
  readonly kind: 'valid' | 'unauthenticated' | 'invalid_payload';
  readonly session?: LiveOAuthSession;
  readonly reason?: string;
}

function validateSessionPayload(
  data: Record<string, unknown>,
  expectedOrigin: string,
): ProbeOutcome {
  if (data.loggedIn !== true) {
    return {
      kind: 'unauthenticated',
      reason: 'Session is not logged in (expired or revoked token).',
    };
  }
  const rawGrant = data.mcpGrant;
  if (!rawGrant || typeof rawGrant !== 'object' || Array.isArray(rawGrant)) {
    return { kind: 'invalid_payload', reason: 'Session response is missing mcpGrant metadata.' };
  }
  const grantObj = rawGrant as Record<string, unknown>;
  const grantOrigin = typeof grantObj.origin === 'string' ? grantObj.origin.toLowerCase() : '';
  if (!grantOrigin || grantOrigin !== expectedOrigin) {
    return {
      kind: 'invalid_payload',
      reason: `Session mcpGrant origin ("${grantOrigin}") does not match expected origin ("${expectedOrigin}").`,
    };
  }
  if (typeof data.isResidentOnly !== 'boolean') {
    return {
      kind: 'invalid_payload',
      reason: 'Session response is missing boolean isResidentOnly.',
    };
  }
  if (data.authClass !== 'full' && data.authClass !== 'social_resident') {
    const got = typeof data.authClass === 'string' ? data.authClass : typeof data.authClass;
    return {
      kind: 'invalid_payload',
      reason: `Unrecognized authClass "${got}".`,
    };
  }
  if (!Array.isArray(grantObj.scopes) || !grantObj.scopes.every((s) => typeof s === 'string')) {
    return { kind: 'invalid_payload', reason: 'Session mcpGrant.scopes must be a string array.' };
  }
  if (typeof grantObj.clientName !== 'string' || !grantObj.clientName.trim()) {
    return {
      kind: 'invalid_payload',
      reason: 'Session mcpGrant.clientName must be a non-empty string.',
    };
  }
  if (typeof grantObj.allowActivity !== 'boolean') {
    return { kind: 'invalid_payload', reason: 'Session mcpGrant.allowActivity must be a boolean.' };
  }
  const relays = parseValidatedRelays(grantObj.relays);
  if (!relays) {
    return {
      kind: 'invalid_payload',
      reason: 'Session mcpGrant.relays must map gate phones to non-negative integer arrays.',
    };
  }

  return {
    kind: 'valid',
    session: {
      authClass: data.authClass,
      isResidentOnly: data.isResidentOnly,
      mcpGrant: {
        clientName: grantObj.clientName.trim(),
        scopes: grantObj.scopes,
        relays,
        allowActivity: grantObj.allowActivity,
        origin: grantOrigin,
      },
    },
  };
}

async function probeApiSession(opts: {
  baseUrl: string;
  credentialOrigin: string;
  bearerToken: string;
  fetchFn: typeof fetch;
}): Promise<ProbeOutcome> {
  const url = `${opts.baseUrl.replace(/\/+$/, '')}/api/session`;
  let res: Response;
  let data: Record<string, unknown>;
  try {
    res = await opts.fetchFn(url, {
      method: 'GET',
      headers: {
        Authorization: `Bearer ${opts.bearerToken}`,
        Accept: 'application/json',
        'X-Doorking-Mcp-Origin': opts.credentialOrigin,
      },
      redirect: 'error',
      signal: AbortSignal.timeout(DEFAULT_OAUTH_TIMEOUT_MS),
    });
    if (res.status === 401) {
      await res.body?.cancel().catch(() => {});
      return { kind: 'unauthenticated', reason: 'API rejected access token with HTTP 401.' };
    }
    if (!res.ok) {
      await res.body?.cancel().catch(() => {});
      throw new OAuthFlowError(
        'API_ERROR',
        `Session verification at ${url} failed with HTTP ${res.status}.`,
      );
    }
    data = await readJsonObject(res);
  } catch (err) {
    if (err instanceof OAuthFlowError) throw err;
    throw new OAuthFlowError(
      'API_UNREACHABLE',
      `Could not verify OAuth session at ${url}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  return validateSessionPayload(data, opts.credentialOrigin);
}

/**
 * Resolves live `mcpGrant`, `isResidentOnly`, and `authClass` via `GET /api/session`.
 * Shared by `stdio` startup and `doorking-mcp status --verify`.
 *
 * Because `GET /api/session` is a `'public'` route returning `200 { loggedIn: false }` for
 * expired or revoked tokens, any invalid first probe triggers one forced refresh
 * (capturing `failedToken`) and one re-probe before failing closed.
 */
export async function resolveLiveOAuthSession(opts: {
  baseUrl: string;
  credentialOrigin: string;
  tokenProvider: TokenProvider;
  fetchImpl?: typeof fetch;
}): Promise<LiveOAuthSession> {
  const origin = normalizeOrigin(opts.credentialOrigin);
  const fetchFn = opts.fetchImpl ?? globalThis.fetch;

  const firstToken = await opts.tokenProvider.getToken();
  const firstProbe = await probeApiSession({
    baseUrl: opts.baseUrl,
    credentialOrigin: origin,
    bearerToken: firstToken,
    fetchFn,
  });

  if (firstProbe.kind === 'valid' && firstProbe.session) {
    return firstProbe.session;
  }

  if (opts.tokenProvider.canRefresh) {
    const refreshedToken = await opts.tokenProvider.getToken({
      forceRefresh: true,
      failedToken: firstToken,
    });
    const secondProbe = await probeApiSession({
      baseUrl: opts.baseUrl,
      credentialOrigin: origin,
      bearerToken: refreshedToken,
      fetchFn,
    });
    if (secondProbe.kind === 'valid' && secondProbe.session) {
      return secondProbe.session;
    }
    throw new OAuthFlowError(
      'SESSION_INVALID',
      `${secondProbe.reason ?? 'Could not validate OAuth session.'} Run "doorking-mcp login --url ${origin}".`,
    );
  }

  throw new OAuthFlowError(
    'SESSION_INVALID',
    `${firstProbe.reason ?? 'Could not validate OAuth session.'} Run "doorking-mcp login --url ${origin}".`,
  );
}
