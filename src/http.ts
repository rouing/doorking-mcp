#!/usr/bin/env node
/**
 * @module http
 *
 * Stateless thin Streamable HTTP MCP Resource Server on `@modelcontextprotocol/server@2.6.0`
 * and `@modelcontextprotocol/node@2.1.3`. Delegates all OAuth 2.1 Authorization Server and token
 * verification duties to `api/` (`POST /internal/mcp/verify-token`), serving per-origin RFC 9728
 * Protected Resource Metadata at both `/.well-known/oauth-protected-resource` and
 * `/.well-known/oauth-protected-resource/mcp`.
 */
import fs from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { pathToFileURL } from 'node:url';
import express, { type Express, type NextFunction, type Request, type Response } from 'express';
import { toNodeHandler } from '@modelcontextprotocol/node';
import {
  OAuthError,
  OAuthErrorCode,
  bearerAuthChallengeResponse,
  buildOAuthProtectedResourceMetadata,
  createMcpHandler,
  getOAuthProtectedResourceMetadataUrl,
  verifyBearerToken,
  type AuthInfo,
  type OAuthMetadata,
  type OAuthTokenVerifier,
} from '@modelcontextprotocol/server';
import { createApiTokenVerifier, type McpGrantData } from './auth-verifier.ts';
import { DoorkingApiClient } from './client.ts';
import { PACKAGE_VERSION, loadHttpConfig } from './config.ts';
import { HostRegistry, isLoopbackHostname, normalizeHostHeader } from './hosts.ts';
import { createRequestLogger, logError, logInfo } from './logger.ts';
import { createDoorkingMcpServer, type HttpOperatorPolicy } from './server.ts';
import { deriveMcpPolicy } from './tools/common.ts';

export interface HttpMcpServerOptions {
  apiBaseUrl: string;
  publicIssuerUrl: string;
  defaultGate?: string;
  host?: string;
  allowedHosts?: readonly string[];
  trustProxy?: boolean;
  iconUrl?: string;
  policy: HttpOperatorPolicy;
  dynamicHostsPollMs?: number;
  dynamicHostsMissCooldownMs?: number;
  disableDynamicHostsPoll?: boolean;
  fetchImpl?: typeof fetch;
}

interface AuthenticatedRequest extends Request {
  auth?: AuthInfo;
}

const MCP_CORS_EXPOSE_HEADERS = 'WWW-Authenticate, Mcp-Session-Id, MCP-Protocol-Version';
const MCP_CORS_DEFAULT_ALLOW_HEADERS =
  'Authorization, Content-Type, Accept, MCP-Protocol-Version, Mcp-Session-Id, Mcp-Method, Mcp-Name, Last-Event-ID';
const PRM_CORS_DEFAULT_ALLOW_HEADERS = 'Authorization, Content-Type, MCP-Protocol-Version';

function isLoopbackHttpOrigin(origin: string): boolean {
  try {
    const parsed = new URL(origin);
    return parsed.protocol === 'http:' && isLoopbackHostname(parsed.hostname.toLowerCase());
  } catch {
    return false;
  }
}

function isAllowedMcpOrigin(rawOrigin: string): boolean {
  if (!rawOrigin || rawOrigin === 'null') return false;
  try {
    const parsed = new URL(rawOrigin);
    if (parsed.origin !== rawOrigin) return false;
    if (parsed.protocol === 'https:') return true;
    return parsed.protocol === 'http:' && isLoopbackHostname(parsed.hostname.toLowerCase());
  } catch {
    return false;
  }
}

function getClientErrorStatus(err: unknown): number | null {
  if (!err || typeof err !== 'object') return null;
  const rec = err as { status?: unknown; statusCode?: unknown };
  const status = typeof rec.status === 'number' ? rec.status : rec.statusCode;
  if (typeof status === 'number' && status >= 400 && status < 500) return status;
  return null;
}

export function createDoorkingHttpApp(opts: HttpMcpServerOptions) {
  const host = opts.host || '127.0.0.1';
  const issuerUrl = new URL(opts.publicIssuerUrl.replace(/\/+$/, ''));
  const scopesSupported = [
    'doorking:read',
    'doorking:portal',
    ...(opts.policy.allowWorkingCopyWrites ? ['doorking:stage'] : []),
    ...(opts.policy.allowPhysical ? ['doorking:physical'] : []),
  ];

  // Always enable Host header validation even when binding 0.0.0.0 (e.g. Docker).
  const staticAllowedHosts = opts.allowedHosts?.length
    ? [...opts.allowedHosts]
    : Array.from(new Set([issuerUrl.hostname, '127.0.0.1', 'localhost', '[::1]']));

  const hostRegistry = new HostRegistry({
    apiBaseUrl: opts.apiBaseUrl,
    issuerUrl,
    staticAllowedHosts,
    pollIntervalMs: opts.dynamicHostsPollMs,
    onMissCooldownMs: opts.dynamicHostsMissCooldownMs,
    disablePoll: opts.disableDynamicHostsPoll,
  });

  const app = express();

  // Loopback deployments (e.g. systemd behind local Caddy) safely trust 1 proxy hop by default;
  // public bindings (0.0.0.0) require explicit MCP_TRUST_PROXY=1.
  const trustProxy =
    opts.trustProxy ?? (host === '127.0.0.1' || host === '::1' || host === '[::1]');
  if (trustProxy) {
    app.set('trust proxy', 1);
  }

  // Dynamic Host header validation: parses req.headers.host directly (never req.hostname / X-Forwarded-Host)
  // against static allowedHosts union verified custom domains polled from api/ /internal/allowed-hosts.
  app.use(async (req: Request, res: Response, next: NextFunction) => {
    const rawHost = req.headers.host;
    if (!rawHost) {
      res.status(403).json({
        jsonrpc: '2.0',
        error: { code: -32000, message: 'Missing Host header' },
        id: null,
      });
      return;
    }
    const resolved = await hostRegistry.resolve(rawHost);
    if (!resolved) {
      const parsed = normalizeHostHeader(rawHost);
      res.status(403).json({
        jsonrpc: '2.0',
        error: {
          code: -32000,
          message: parsed ? `Invalid Host: ${parsed.hostname}` : 'Invalid Host header',
        },
        id: null,
      });
      return;
    }
    res.locals.requestHost = resolved.hostname;
    res.locals.requestOrigin = resolved.origin;
    next();
  });

  app.use(createRequestLogger());

  const handleProtectedResourceMetadata = (req: Request, res: Response): void => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, HEAD, OPTIONS');
    const reqHeaders = req.headers['access-control-request-headers'];
    if (typeof reqHeaders === 'string' && reqHeaders.trim()) {
      res.setHeader('Access-Control-Allow-Headers', reqHeaders);
      res.vary('Access-Control-Request-Headers');
    } else {
      res.setHeader('Access-Control-Allow-Headers', PRM_CORS_DEFAULT_ALLOW_HEADERS);
    }
    if (req.method === 'OPTIONS') {
      res.status(204).end();
      return;
    }
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      res.setHeader('Allow', 'GET, HEAD, OPTIONS');
      res.status(405).json({ error: 'Method not allowed' });
      return;
    }
    const reqOrigin = String(res.locals.requestOrigin || issuerUrl.origin);
    const oauthMetadata: OAuthMetadata = {
      issuer: reqOrigin,
      authorization_endpoint: `${reqOrigin}/authorize`,
      token_endpoint: `${reqOrigin}/token`,
      response_types_supported: ['code'],
    };
    const metadata = buildOAuthProtectedResourceMetadata({
      oauthMetadata,
      resourceServerUrl: new URL('/mcp', reqOrigin),
      scopesSupported,
      resourceName: 'DoorKing Gate Manager',
      dangerouslyAllowInsecureIssuerUrl: isLoopbackHttpOrigin(reqOrigin),
    });
    res.status(200);
    if (req.method === 'HEAD') {
      res.type('application/json').end();
      return;
    }
    res.json(metadata);
  };

  app.all(
    ['/.well-known/oauth-protected-resource', '/.well-known/oauth-protected-resource/mcp'],
    handleProtectedResourceMetadata,
  );

  app.get('/mcp/health', (_req, res) => {
    res.json({ ok: true, version: PACKAGE_VERSION });
  });

  const getVerifier = (origin: string): OAuthTokenVerifier =>
    createApiTokenVerifier({
      apiUrl: opts.apiBaseUrl,
      origin,
      resource: new URL('/mcp', origin).href,
      fetchImpl: opts.fetchImpl,
    });

  const mcpHandler = createMcpHandler(
    (ctx) => {
      const auth = ctx.authInfo;
      if (!auth) {
        throw new OAuthError(OAuthErrorCode.InvalidToken, 'Unauthorized');
      }
      const authClass = auth.extra?.authClass === 'social_resident' ? 'social_resident' : 'full';
      const mcpGrant = (auth.extra?.mcpGrant as McpGrantData | undefined) || undefined;
      const effectivePolicy = deriveMcpPolicy(
        {
          isResidentOnly: auth.extra?.isResidentOnly === true,
          authClass,
          scopes: auth.scopes,
          relays: mcpGrant?.relays,
          allowActivity: mcpGrant?.allowActivity,
        },
        opts.policy,
      );
      const rawApiKey = auth.extra?.apiKey;
      const defaultGate =
        rawApiKey &&
        typeof rawApiKey === 'object' &&
        !Array.isArray(rawApiKey) &&
        'phone' in rawApiKey &&
        typeof rawApiKey.phone === 'string' &&
        rawApiKey.phone
          ? rawApiKey.phone
          : opts.defaultGate;
      const reqOrigin =
        typeof auth.extra?.origin === 'string' && auth.extra.origin
          ? auth.extra.origin
          : (auth.resource?.origin ?? issuerUrl.origin);
      const client = new DoorkingApiClient({
        baseUrl: opts.apiBaseUrl,
        token: auth.token,
        defaultGate,
        mcpOrigin: reqOrigin,
      });
      return createDoorkingMcpServer(client, effectivePolicy, {
        websiteUrl: reqOrigin,
        iconUrl: opts.iconUrl,
      });
    },
    {
      onerror: (err) => logError('mcp', 'MCP handler error', err),
    },
  );

  const nodeHandler = toNodeHandler(mcpHandler, {
    onerror: (err) => logError('mcp', 'Node MCP adapter error', err),
  });

  const bearerAuth = async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    const reqOrigin = String(res.locals.requestOrigin || issuerUrl.origin);
    const resourceUrl = new URL('/mcp', reqOrigin);
    const resourceMetadataUrl = getOAuthProtectedResourceMetadataUrl(resourceUrl);
    try {
      const authInfo = await verifyBearerToken(req.headers.authorization, {
        verifier: getVerifier(reqOrigin),
        expectedResource: resourceUrl,
        resourceMetadataUrl,
      });
      (req as AuthenticatedRequest).auth = authInfo;
      next();
    } catch (err) {
      const challenge = bearerAuthChallengeResponse(err, { resourceMetadataUrl });
      res.status(challenge.status);
      challenge.headers.forEach((value, key) => {
        res.setHeader(key, value);
      });
      const body = await challenge.text();
      res.send(body);
    }
  };

  const validateMcpOrigin = (req: Request, res: Response, next: NextFunction): void => {
    const rawOrigin = req.headers.origin;
    if (rawOrigin === undefined) {
      next();
      return;
    }
    if (typeof rawOrigin !== 'string' || !isAllowedMcpOrigin(rawOrigin)) {
      res.status(403).json({
        jsonrpc: '2.0',
        error: { code: -32000, message: 'Invalid Origin header' },
        id: null,
      });
      return;
    }
    next();
  };

  const applyMcpCors = (req: Request, res: Response, next: NextFunction): void => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Expose-Headers', MCP_CORS_EXPOSE_HEADERS);
    if (req.method === 'OPTIONS') {
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, DELETE, OPTIONS');
      const reqHeaders = req.headers['access-control-request-headers'];
      if (typeof reqHeaders === 'string' && reqHeaders.trim()) {
        res.setHeader('Access-Control-Allow-Headers', reqHeaders);
        res.vary('Access-Control-Request-Headers');
      } else {
        res.setHeader('Access-Control-Allow-Headers', MCP_CORS_DEFAULT_ALLOW_HEADERS);
      }
      res.setHeader('Access-Control-Max-Age', '600');
      res.status(204).end();
      return;
    }
    next();
  };

  const mcpJsonParser = express.json({ inflate: false });

  app.options('/mcp', validateMcpOrigin, applyMcpCors);
  app.post(
    '/mcp',
    validateMcpOrigin,
    applyMcpCors,
    mcpJsonParser,
    bearerAuth,
    (req: AuthenticatedRequest, res: Response) => {
      void nodeHandler(req, res, req.body);
    },
  );
  app.get('/mcp', validateMcpOrigin, applyMcpCors, bearerAuth, (_req, res) => {
    res.status(405).json({ error: 'Use POST /mcp for stateless Streamable HTTP MCP requests.' });
  });
  app.delete('/mcp', validateMcpOrigin, applyMcpCors, bearerAuth, (_req, res) => {
    res.status(200).json({ ok: true });
  });

  // Centralized Express 5 error middleware: preserves 4xx body-parser/compression errors,
  // hides internal error details for 5xx.
  app.use((err: unknown, req: Request, res: Response, _next: NextFunction) => {
    if (res.headersSent) return;
    const clientStatus = getClientErrorStatus(err);
    if (clientStatus !== null) {
      const message = err instanceof Error ? err.message : 'Bad request';
      res.status(clientStatus).json({ error: message });
      return;
    }
    logError('http', `Unhandled error on ${req.method} ${req.path}`, err);
    res.status(500).json({ error: 'Internal server error' });
  });

  const start = (): void => {
    hostRegistry.start();
  };

  const stop = async (): Promise<void> => {
    hostRegistry.stop();
    await mcpHandler.close();
  };

  return { app, hostRegistry, start, stop };
}

export interface HttpMcpServerHandle {
  start: () => Promise<number>;
  stop: () => Promise<void>;
  server: http.Server;
  app: Express;
}

export function createDoorkingHttpServer(
  opts: HttpMcpServerOptions & { port: number },
): HttpMcpServerHandle {
  const host = opts.host || '127.0.0.1';
  const { app, start: startApp, stop: stopApp } = createDoorkingHttpApp(opts);
  const server = http.createServer(app);
  let stopped = false;

  const start = async (): Promise<number> => {
    const listening = Promise.withResolvers<void>();
    server.once('error', listening.reject);
    server.listen(opts.port, host, () => {
      server.off('error', listening.reject);
      listening.resolve();
    });
    await listening.promise;
    startApp();
    const addr = server.address() as AddressInfo | null;
    return addr?.port ?? opts.port;
  };

  const stop = async (): Promise<void> => {
    if (stopped) return;
    stopped = true;
    await stopApp();
    if (server.listening) {
      const closed = Promise.withResolvers<void>();
      server.close(() => closed.resolve());
      server.closeAllConnections();
      await closed.promise;
    }
  };

  return { start, stop, server, app };
}

function isDirectExecution(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    // eslint-disable-next-line security/detect-non-literal-fs-filename -- Checks process.argv[1] to detect direct CLI execution.
    return import.meta.url === pathToFileURL(fs.realpathSync(entry)).href;
  } catch {
    return false;
  }
}

if (isDirectExecution()) {
  const cfg = loadHttpConfig();
  const handle = createDoorkingHttpServer({
    port: cfg.port,
    host: cfg.host,
    apiBaseUrl: cfg.apiBaseUrl,
    publicIssuerUrl: cfg.publicIssuerUrl,
    defaultGate: cfg.defaultGate,
    allowedHosts: cfg.allowedHosts,
    trustProxy: cfg.trustProxy,
    iconUrl: cfg.iconUrl,
    policy: cfg.policy,
  });

  const shutdown = (signal: string): void => {
    logInfo('http', `Received ${signal}; shutting down`);
    void handle.stop().then(
      () => process.exit(0),
      (err) => {
        logError('http', 'Error during shutdown', err);
        process.exit(1);
      },
    );
  };

  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));

  await handle.start();
  logInfo(
    'http',
    `Listening on http://${cfg.host}:${cfg.port}/mcp (issuer ${cfg.publicIssuerUrl}, api ${cfg.apiBaseUrl})`,
  );
}
