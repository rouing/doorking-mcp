/**
 * @module auth-verifier
 *
 * Thin OAuth 2.1 token verifier delegating bearer token validation to `api/`'s
 * internal `POST /internal/mcp/verify-token` endpoint (Contract 1).
 */
import {
  OAuthError,
  OAuthErrorCode,
  type AuthInfo,
  type OAuthTokenVerifier,
} from '@modelcontextprotocol/server';
import { parseJsonObject } from './client.ts';

export interface McpGrantData {
  clientName: string;
  scopes: string[];
  relays: Record<string, number[]>;
  allowActivity: boolean;
  origin?: string;
}

export interface ApiTokenVerifierOptions {
  apiUrl: string;
  origin: string;
  resource: string;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}

const DEFAULT_VERIFY_TIMEOUT_MS = 10_000;

export function createApiTokenVerifier(opts: ApiTokenVerifierOptions): OAuthTokenVerifier {
  const endpoint = `${opts.apiUrl.replace(/\/+$/, '')}/internal/mcp/verify-token`;
  const fetchFn = opts.fetchImpl ?? globalThis.fetch;
  const timeoutMs = opts.timeoutMs ?? DEFAULT_VERIFY_TIMEOUT_MS;

  return {
    async verifyAccessToken(token: string): Promise<AuthInfo> {
      let res: Response;
      try {
        res = await fetchFn(endpoint, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Accept: 'application/json',
          },
          body: JSON.stringify({
            token,
            origin: opts.origin,
            resource: opts.resource,
          }),
          redirect: 'error',
          signal: AbortSignal.timeout(timeoutMs),
        });
      } catch {
        throw new OAuthError(OAuthErrorCode.ServerError, 'Token verification service unavailable');
      }

      if (res.status !== 200) {
        throw new OAuthError(OAuthErrorCode.ServerError, 'Token verification service error');
      }

      const data = await parseJsonObject(res);
      if (data.active !== true) {
        throw new OAuthError(OAuthErrorCode.InvalidToken, 'Invalid or expired access token');
      }

      const clientId = typeof data.clientId === 'string' && data.clientId ? data.clientId : null;
      const expiresAt =
        typeof data.expiresAt === 'number' && Number.isFinite(data.expiresAt)
          ? data.expiresAt
          : null;
      let resourceUrl: URL | null = null;
      if (typeof data.resource === 'string' && data.resource) {
        try {
          resourceUrl = new URL(data.resource);
        } catch {
          resourceUrl = null;
        }
      }
      if (!clientId || expiresAt === null || !resourceUrl) {
        throw new OAuthError(OAuthErrorCode.InvalidToken, 'Invalid or expired access token');
      }

      const scopes = Array.isArray(data.scopes)
        ? data.scopes.filter((s): s is string => typeof s === 'string')
        : [];
      const extra =
        data.extra && typeof data.extra === 'object' && !Array.isArray(data.extra)
          ? (data.extra as Record<string, unknown>)
          : undefined;

      return {
        token,
        clientId,
        scopes,
        expiresAt,
        resource: resourceUrl,
        ...(extra ? { extra } : {}),
      };
    },
  };
}
