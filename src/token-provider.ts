/**
 * @module token-provider
 *
 * Bearer token providers for `DoorkingApiClient`: static `dkg_`/`dkm_` credentials and
 * auto-refreshing OAuth 2.1 `dkm_`/`dkr_` credentials backed by `auth-store.ts`.
 */
import { updateStore, type StoredOAuthOriginRecord } from './auth-store.ts';
import { logWarn } from './logger.ts';
import { readJsonObject, revokeRefreshToken } from './oauth-client.ts';

export interface GetTokenOptions {
  /** Force a refresh (e.g. after HTTP 401 or invalid `GET /api/session` probe). */
  forceRefresh?: boolean;
  /** The exact access token that failed; prevents adopting the same failed token from disk. */
  failedToken?: string;
}

export interface TokenProvider {
  readonly isGateApiKey: boolean;
  readonly canRefresh: boolean;
  readonly mcpOrigin: string;
  getToken(opts?: GetTokenOptions): Promise<string>;
}

/** Raised when the server rejects a refresh token with `invalid_grant` and the local record is cleared. */
export class OAuthReauthRequiredError extends Error {
  readonly origin: string;

  constructor(origin: string, detail?: string) {
    const suffix = detail ? ` (${detail})` : '';
    super(
      `OAuth credentials for ${origin} are no longer valid${suffix}. Run "doorking-mcp login --url ${origin}".`,
    );
    this.name = 'OAuthReauthRequiredError';
    this.origin = origin;
  }
}

/** Raised when the on-disk credential record changed clientId or was removed while stdio was running. */
export class OAuthCredentialsChangedError extends Error {
  readonly origin: string;

  constructor(origin: string, detail?: string) {
    const suffix = detail ? ` (${detail})` : '';
    const hint =
      detail === 'record removed'
        ? ` Run "doorking-mcp login --url ${origin}" and restart your MCP client.`
        : ' Restart your MCP client so tools reload for the new grant.';
    super(`OAuth credentials for ${origin} changed on disk${suffix}.${hint}`);
    this.name = 'OAuthCredentialsChangedError';
    this.origin = origin;
  }
}

/** Raised on transient refresh failures (timeout, network error, 429, 5xx); keeps the stored record. */
export class OAuthRefreshRetryableError extends Error {
  readonly retryable = true;

  constructor(message: string) {
    super(message);
    this.name = 'OAuthRefreshRetryableError';
  }
}

/** Raised on non-retryable 4xx refresh errors other than `invalid_grant`; keeps the stored record. */
export class OAuthRefreshError extends Error {
  readonly oauthError: string;
  readonly status: number;
  readonly retryable = false;

  constructor(oauthError: string, status: number, description?: string) {
    const suffix = description ? `: ${description}` : '';
    super(`OAuth token refresh failed (${status} ${oauthError})${suffix}`);
    this.name = 'OAuthRefreshError';
    this.oauthError = oauthError;
    this.status = status;
  }
}

/** Wraps a static `dkg_` per-gate API key or manually supplied `dkm_` token without refresh. */
export class StaticTokenProvider implements TokenProvider {
  private readonly token: string;
  readonly isGateApiKey: boolean;
  readonly canRefresh = false;
  readonly mcpOrigin: string;

  constructor(token: string, mcpOrigin = '') {
    this.token = token.trim();
    if (!this.token) {
      throw new Error('DOORKING_API_KEY is required');
    }
    this.isGateApiKey = this.token.startsWith('dkg_');
    this.mcpOrigin = this.isGateApiKey ? '' : mcpOrigin.trim();
  }

  getToken(): Promise<string> {
    return Promise.resolve(this.token);
  }
}

export interface OAuthTokenProviderOptions {
  origin: string;
  credentialsPath: string;
  initialRecord: StoredOAuthOriginRecord;
  fetchImpl?: typeof fetch;
  /** Refresh POST timeout in ms (default 10_000). */
  refreshTimeoutMs?: number;
  /** Optional clock override for deterministic tests. */
  now?: () => number;
}

const DEFAULT_REFRESH_TIMEOUT_MS = 10_000;
const DEFAULT_PROACTIVE_SKEW_MS = 60_000;

interface PendingRevocation {
  revocationEndpoint: string;
  clientId: string;
  refreshToken: string;
}

/**
 * Auto-refreshing OAuth 2.1 bearer token provider with in-process single-flight coalescing,
 * OS-released SQLite cross-process synchronization, disk double-check adoption, and
 * compare-and-clear on `invalid_grant`.
 */
export class OAuthTokenProvider implements TokenProvider {
  readonly isGateApiKey = false;
  readonly canRefresh = true;
  readonly mcpOrigin: string;

  private readonly origin: string;
  private readonly credentialsPath: string;
  private readonly startupClientId: string;
  private readonly fetchFn: typeof fetch;
  private readonly refreshTimeoutMs: number;
  private readonly now: () => number;

  private currentRecord: StoredOAuthOriginRecord;
  private inFlightRefresh: Promise<string> | null = null;
  private lockedRefreshPromise: Promise<string> | null = null;
  private shuttingDown = false;
  private refreshRequestSent = false;
  private readonly lockWaitAbort = new AbortController();

  constructor(opts: OAuthTokenProviderOptions) {
    this.origin = opts.origin;
    this.credentialsPath = opts.credentialsPath;
    this.currentRecord = opts.initialRecord;
    this.startupClientId = opts.initialRecord.clientId;
    this.mcpOrigin = opts.initialRecord.origin;
    this.fetchFn = opts.fetchImpl ?? globalThis.fetch;
    this.refreshTimeoutMs = opts.refreshTimeoutMs ?? DEFAULT_REFRESH_TIMEOUT_MS;
    this.now = opts.now ?? (() => Date.now());
  }

  /**
   * Signals graceful shutdown: starts no new refresh, cancels any queued SQLite lock wait
   * that has not yet sent an HTTP request, and waits only for the locked refresh-and-save
   * operation to settle (never waiting on post-unlock best-effort revocation).
   */
  async beginShutdown(): Promise<void> {
    this.shuttingDown = true;
    this.lockWaitAbort.abort();
    if (this.refreshRequestSent && this.lockedRefreshPromise) {
      await this.lockedRefreshPromise.catch(() => {});
    }
  }

  async getToken(opts: GetTokenOptions = {}): Promise<string> {
    const forceRefresh = opts.forceRefresh === true;
    const failedToken = opts.failedToken;
    const usableInMemory =
      !forceRefresh &&
      this.currentRecord.accessToken !== failedToken &&
      this.now() < this.currentRecord.expiresAt - DEFAULT_PROACTIVE_SKEW_MS;

    if (usableInMemory) {
      return this.currentRecord.accessToken;
    }

    if (this.inFlightRefresh) {
      return this.inFlightRefresh;
    }

    if (this.shuttingDown) {
      throw new OAuthRefreshRetryableError(
        'Process is shutting down; skipping OAuth token refresh.',
      );
    }

    const promise = this.performRefresh(failedToken);
    this.inFlightRefresh = promise;
    try {
      return await promise;
    } finally {
      if (this.inFlightRefresh === promise) {
        this.inFlightRefresh = null;
      }
    }
  }

  private async performRefresh(failedToken?: string): Promise<string> {
    const revokeRef: { pending: PendingRevocation | null } = { pending: null };
    const lockedPromise = updateStore(
      this.credentialsPath,
      async ({ store, save }) => {
        const disk = store.origins[this.origin];
        if (!disk) {
          throw new OAuthCredentialsChangedError(this.origin, 'record removed');
        }
        if (disk.clientId !== this.startupClientId) {
          throw new OAuthCredentialsChangedError(this.origin, 'replaced by a new login');
        }

        // Adopt fresh token already rotated by another process without calling POST /token.
        if (
          disk.accessToken !== failedToken &&
          disk.expiresAt > this.now() + DEFAULT_PROACTIVE_SKEW_MS
        ) {
          this.currentRecord = disk;
          return disk.accessToken;
        }

        if (this.shuttingDown) {
          throw new OAuthRefreshRetryableError(
            'Process is shutting down; aborting OAuth token refresh before sending request.',
          );
        }

        const body = new URLSearchParams({
          grant_type: 'refresh_token',
          refresh_token: disk.refreshToken,
          client_id: disk.clientId,
          resource: disk.resource,
        });

        this.refreshRequestSent = true;
        let res: Response;
        let data: Record<string, unknown>;
        try {
          res = await this.fetchFn(disk.tokenEndpoint, {
            method: 'POST',
            headers: {
              'Content-Type': 'application/x-www-form-urlencoded',
              Accept: 'application/json',
            },
            body: body.toString(),
            redirect: 'error',
            signal: AbortSignal.timeout(this.refreshTimeoutMs),
          });
          if (res.status === 429 || res.status >= 500) {
            await res.body?.cancel().catch(() => {});
            throw new OAuthRefreshRetryableError(
              `OAuth token refresh failed with transient HTTP ${res.status}`,
            );
          }
          data = await readJsonObject(res);
        } catch (err) {
          if (err instanceof OAuthRefreshRetryableError) throw err;
          throw new OAuthRefreshRetryableError(
            `OAuth token refresh request failed: ${err instanceof Error ? err.message : String(err)}`,
          );
        }

        if (res.status === 200) {
          const accessToken = typeof data.access_token === 'string' ? data.access_token.trim() : '';
          const refreshToken =
            typeof data.refresh_token === 'string' ? data.refresh_token.trim() : '';
          const expiresIn =
            typeof data.expires_in === 'number' &&
            Number.isFinite(data.expires_in) &&
            data.expires_in > 0
              ? data.expires_in
              : null;
          if (!accessToken || !refreshToken || expiresIn === null) {
            throw new OAuthRefreshRetryableError(
              'OAuth token refresh returned an incomplete token response.',
            );
          }
          const scope = typeof data.scope === 'string' ? data.scope : disk.scope;
          const nowMs = this.now();
          const updated: StoredOAuthOriginRecord = {
            ...disk,
            accessToken,
            refreshToken,
            expiresAt: nowMs + expiresIn * 1000,
            scope,
            updatedAt: new Date(nowMs).toISOString(),
          };
          save({
            version: 1,
            origins: {
              ...store.origins,
              [this.origin]: updated,
            },
          });
          this.currentRecord = updated;
          return updated.accessToken;
        }

        const oauthError =
          typeof data.error === 'string' && data.error ? data.error : 'unknown_error';
        const errorDescription =
          typeof data.error_description === 'string' ? data.error_description : undefined;

        if (res.status === 400 && oauthError === 'invalid_grant') {
          // Compare-and-clear: only remove if disk still holds the exact refresh token we sent.
          const latest = store.origins[this.origin];
          if (latest && latest.refreshToken === disk.refreshToken) {
            const nextOrigins = { ...store.origins };
            delete nextOrigins[this.origin];
            save({ version: 1, origins: nextOrigins });
          }
          // Drop dead token from memory so subsequent calls fail without a doomed HTTP round-trip.
          this.currentRecord = { ...disk, expiresAt: 0 };
          if (disk.revocationEndpoint) {
            revokeRef.pending = {
              revocationEndpoint: disk.revocationEndpoint,
              clientId: disk.clientId,
              refreshToken: disk.refreshToken,
            };
          }
          throw new OAuthReauthRequiredError(this.origin, errorDescription || 'invalid_grant');
        }

        throw new OAuthRefreshError(oauthError, res.status, errorDescription);
      },
      {
        signal: this.lockWaitAbort.signal,
      },
    );
    this.lockedRefreshPromise = lockedPromise;

    try {
      try {
        return await lockedPromise;
      } finally {
        // Clear shutdown tracking once the locked refresh-and-save finishes, before optional revocation.
        this.refreshRequestSent = false;
        if (this.lockedRefreshPromise === lockedPromise) {
          this.lockedRefreshPromise = null;
        }
      }
    } catch (err) {
      if (revokeRef.pending && !this.shuttingDown) {
        try {
          await revokeRefreshToken({
            ...revokeRef.pending,
            fetchImpl: this.fetchFn,
            timeoutMs: this.refreshTimeoutMs,
          });
        } catch (revokeErr) {
          logWarn(
            'oauth',
            `Best-effort revocation failed: ${revokeErr instanceof Error ? revokeErr.message : String(revokeErr)}`,
          );
        }
      }
      throw err;
    }
  }
}
