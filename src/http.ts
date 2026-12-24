#!/usr/bin/env node
/**
 * @module http
 *
 * Remote Streamable HTTP MCP server + OAuth 2.1 Authorization Server powered by `@modelcontextprotocol/sdk`
 * (`mcpAuthRouter`, `requireBearerAuth`, `StreamableHTTPServerTransport`) with dynamic custom-domain Host
 * validation and per-origin OAuth 2.1 metadata/router dispatch.
 *
 * Every request is authenticated with the caller's own Bearer token (OAuth-issued `dks_` user session or scoped
 * `dkg_` gate API key) and forwarded directly to `api/` over REST — zero shared credentials.
 */
import fs from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { pathToFileURL } from 'node:url';
import express, { type NextFunction, type Request, type Response } from 'express';
import { MemoryStore, ipKeyGenerator, rateLimit } from 'express-rate-limit';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import {
  getOAuthProtectedResourceMetadataUrl,
  mcpAuthRouter,
} from '@modelcontextprotocol/sdk/server/auth/router.js';
import { requireBearerAuth } from '@modelcontextprotocol/sdk/server/auth/middleware/bearerAuth.js';
import { DoorkingApiClient } from './client.ts';
import { loadHttpConfig } from './config.ts';
import { HostRegistry, normalizeHostHeader } from './hosts.ts';
import { createRequestLogger, logError, logInfo } from './logger.ts';
import { DoorkingOAuthProvider, type McpGrantData } from './oauth.ts';
import { createDoorkingMcpServer, type McpPolicy } from './server.ts';

export interface HttpMcpServerOptions {
  apiBaseUrl: string;
  publicIssuerUrl: string;
  defaultGate?: string;
  host?: string;
  allowedHosts?: readonly string[];
  trustProxy?: boolean;
  clientsFile?: string;
  iconUrl?: string;
  policy: McpPolicy;
  consentRateLimit?: { windowMs: number; max: number };
  approveRateLimit?: { windowMs: number; max: number };
  dynamicHostsPollMs?: number;
  dynamicHostsMissCooldownMs?: number;
  disableDynamicHostsPoll?: boolean;
}

const MAX_ORIGIN_ROUTERS = 200;

interface OriginHandlers {
  authRouter: express.RequestHandler;
  bearerAuth: express.RequestHandler;
  stores: MemoryStore[];
}

function shutdownOriginHandlers(handlers: OriginHandlers): void {
  for (const store of handlers.stores) {
    store.shutdown();
  }
}

function isLoopbackHost(host: string): boolean {
  return host === '127.0.0.1' || host === '::1';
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
    : Array.from(new Set([issuerUrl.hostname, '127.0.0.1', 'localhost']));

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
  const trustProxy = opts.trustProxy ?? isLoopbackHost(host);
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
    res.locals.isGateDomain = resolved.isGateDomain;
    next();
  });

  app.use(express.json());
  app.use(createRequestLogger());

  const provider = new DoorkingOAuthProvider({
    apiBaseUrl: opts.apiBaseUrl,
    issuerUrl,
    allowWorkingCopyWrites: opts.policy.allowWorkingCopyWrites,
    allowPhysical: opts.policy.allowPhysical,
    clientsFile: opts.clientsFile,
  });

  const lazyRateLimit = { validate: { creationStack: false } };
  const limiterStores: MemoryStore[] = [];
  let consentLimiter: express.RequestHandler | null = null;
  let approveLimiter: express.RequestHandler | null = null;
  const createEndpointLimiter = (cfg: {
    windowMs: number;
    max: number;
  }): express.RequestHandler => {
    const store = new MemoryStore();
    limiterStores.push(store);
    return rateLimit({
      windowMs: cfg.windowMs,
      limit: cfg.max,
      store,
      standardHeaders: 'draft-8',
      legacyHeaders: false,
      ...lazyRateLimit,
      keyGenerator: (req) => ipKeyGenerator(req.ip || req.socket.remoteAddress || 'unknown'),
      message: { error: 'Too many requests, please try again later.' },
    });
  };
  const getConsentLimiter = (): express.RequestHandler =>
    (consentLimiter ??= createEndpointLimiter(
      opts.consentRateLimit ?? { windowMs: 15 * 60_000, max: 60 },
    ));
  const getApproveLimiter = (): express.RequestHandler =>
    (approveLimiter ??= createEndpointLimiter(
      opts.approveRateLimit ?? { windowMs: 15 * 60_000, max: 30 },
    ));

  // Bounded LRU cache of per-origin OAuth 2.1 routers + Bearer auth middlewares sharing the single provider.
  const originHandlersCache = new Map<string, OriginHandlers>();

  const getOriginHandlers = (origin: string): OriginHandlers => {
    const cached = originHandlersCache.get(origin);
    if (cached) {
      originHandlersCache.delete(origin);
      originHandlersCache.set(origin, cached);
      return cached;
    }
    while (originHandlersCache.size >= MAX_ORIGIN_ROUTERS) {
      const oldest = originHandlersCache.keys().next().value;
      if (oldest === undefined) break;
      const evicted = originHandlersCache.get(oldest);
      originHandlersCache.delete(oldest);
      if (evicted) shutdownOriginHandlers(evicted);
    }
    const originUrl = new URL(origin);
    const resourceUrl = new URL('/mcp', originUrl);
    const authStore = new MemoryStore();
    const tokenStore = new MemoryStore();
    const registerStore = new MemoryStore();
    const revokeStore = new MemoryStore();
    const handlers: OriginHandlers = {
      authRouter: mcpAuthRouter({
        provider,
        issuerUrl: originUrl,
        resourceServerUrl: resourceUrl,
        scopesSupported,
        resourceName: 'DoorKing Gate Manager MCP',
        authorizationOptions: { rateLimit: { ...lazyRateLimit, store: authStore } },
        tokenOptions: { rateLimit: { ...lazyRateLimit, store: tokenStore } },
        clientRegistrationOptions: { rateLimit: { ...lazyRateLimit, store: registerStore } },
        revocationOptions: { rateLimit: { ...lazyRateLimit, store: revokeStore } },
      }),
      bearerAuth: requireBearerAuth({
        verifier: provider,
        resourceMetadataUrl: getOAuthProtectedResourceMetadataUrl(resourceUrl),
      }),
      stores: [authStore, tokenStore, registerStore, revokeStore],
    };
    originHandlersCache.set(origin, handlers);
    return handlers;
  };

  // Official MCP OAuth 2.1 router dispatched per validated origin:
  // /.well-known/oauth-authorization-server, /.well-known/oauth-protected-resource/mcp,
  // /authorize, /token, /register, /revoke.
  app.use((req: Request, res: Response, next: NextFunction) => {
    const reqOrigin = String(res.locals.requestOrigin || issuerUrl.origin);
    const { authRouter } = getOriginHandlers(reqOrigin);
    provider.runWithRequestOrigin(reqOrigin, () => authRouter(req, res, next));
  });

  // Consent page (checks existing same-origin DoorKing session cookie + offers Passkey & SSO) and form submission.
  app.get(
    '/oauth/consent/:id',
    (req, res, next) => getConsentLimiter()(req, res, next),
    (req, res) => provider.renderConsentRequest(req, res),
  );
  app.post(
    '/oauth/approve',
    (req, res, next) => getApproveLimiter()(req, res, next),
    express.urlencoded({ extended: false }),
    (req, res) => provider.handleConsentSubmit(req, res),
  );

  app.get('/mcp/health', (_req, res) => {
    const reqOrigin = String(res.locals.requestOrigin || issuerUrl.origin);
    res.json({
      ok: true,
      service: 'doorking-mcp',
      transport: 'streamable-http',
      oauthIssuer: reqOrigin,
    });
  });

  const bearerAuth: express.RequestHandler = (req, res, next) => {
    const reqOrigin = String(res.locals.requestOrigin || issuerUrl.origin);
    const { bearerAuth: perOriginBearer } = getOriginHandlers(reqOrigin);
    provider.runWithRequestOrigin(reqOrigin, () => perOriginBearer(req, res, next));
  };

  const handleMcp = async (req: Request, res: Response): Promise<void> => {
    const auth = req.auth;
    if (!auth) {
      res.status(401).json({ error: 'Unauthorized' });
      return;
    }
    const isResidentOnly =
      auth.extra?.isResidentOnly === true || auth.extra?.authClass === 'social_resident';
    const mcpGrant = (auth.extra?.mcpGrant as McpGrantData | undefined) || undefined;
    const effectivePolicy: McpPolicy = {
      allowWorkingCopyWrites:
        !isResidentOnly &&
        opts.policy.allowWorkingCopyWrites &&
        auth.scopes.includes('doorking:stage'),
      allowPhysical:
        !isResidentOnly && opts.policy.allowPhysical && auth.scopes.includes('doorking:physical'),
      residentOnly: isResidentOnly,
      grantedRelays: mcpGrant?.relays,
      allowResidentActivity: mcpGrant?.allowActivity === true,
    };
    const defaultGate =
      typeof auth.extra?.gatePhone === 'string' && auth.extra.gatePhone
        ? auth.extra.gatePhone
        : opts.defaultGate;
    const client = new DoorkingApiClient({
      baseUrl: opts.apiBaseUrl,
      token: auth.token,
      defaultGate,
    });
    const reqOrigin = String(res.locals.requestOrigin || issuerUrl.origin);
    const mcpServer = createDoorkingMcpServer(client, effectivePolicy, {
      websiteUrl: reqOrigin,
      iconUrl: opts.iconUrl,
    });
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
    res.on('close', () => {
      void transport.close();
      void mcpServer.close();
    });
    await mcpServer.connect(transport);
    await transport.handleRequest(req, res, req.body);
  };

  app.post('/mcp', bearerAuth, (req, res) => handleMcp(req, res));
  app.get('/mcp', bearerAuth, (_req, res) => {
    res.status(405).json({ error: 'Use POST /mcp for stateless Streamable HTTP MCP requests.' });
  });
  app.delete('/mcp', bearerAuth, (_req, res) => {
    res.status(200).json({ ok: true });
  });

  // Centralized Express 5 error middleware: logs to stderr without leaking internal error details.
  app.use((err: unknown, req: Request, res: Response, _next: NextFunction) => {
    logError('http', `Unhandled error on ${req.method} ${req.path}`, err);
    if (res.headersSent) return;
    res.status(500).json({ error: 'Internal server error' });
  });

  const start = (): void => {
    hostRegistry.start();
    provider.start();
    getConsentLimiter();
    getApproveLimiter();
  };

  const stop = (): void => {
    hostRegistry.stop();
    provider.stop();
    for (const store of limiterStores) {
      store.shutdown();
    }
    limiterStores.length = 0;
    consentLimiter = null;
    approveLimiter = null;
    for (const handlers of originHandlersCache.values()) {
      shutdownOriginHandlers(handlers);
    }
    originHandlersCache.clear();
  };

  return { app, provider, hostRegistry, start, stop };
}

export interface HttpMcpServerHandle {
  start: () => Promise<number>;
  stop: () => Promise<void>;
  server: http.Server;
  app: ReturnType<typeof createDoorkingHttpApp>['app'];
  provider: DoorkingOAuthProvider;
}

export function createDoorkingHttpServer(
  opts: HttpMcpServerOptions & { port: number },
): HttpMcpServerHandle {
  const host = opts.host || '127.0.0.1';
  const { app, provider, start: startApp, stop: stopApp } = createDoorkingHttpApp(opts);
  const server = http.createServer(app);
  let stopped = false;

  const start = async (): Promise<number> => {
    await new Promise<void>((resolve, reject) => {
      server.once('error', reject);
      server.listen(opts.port, host, () => {
        server.off('error', reject);
        resolve();
      });
    });
    startApp();
    const addr = server.address() as AddressInfo | null;
    return addr?.port ?? opts.port;
  };

  const stop = async (): Promise<void> => {
    if (stopped) return;
    stopped = true;
    stopApp();
    if (server.listening) {
      await new Promise<void>((resolve) => {
        server.close(() => resolve());
        server.closeIdleConnections();
      });
    }
    await provider.clientsStore.flush();
  };

  return { start, stop, server, app, provider };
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
    clientsFile: cfg.clientsFile,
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
