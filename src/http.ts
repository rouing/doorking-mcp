#!/usr/bin/env node
/**
 * @module http
 *
 * Remote Streamable HTTP MCP server + OAuth 2.1 Authorization Server powered by `@modelcontextprotocol/sdk`
 * (`createMcpExpressApp`, `mcpAuthRouter`, `requireBearerAuth`, `StreamableHTTPServerTransport`).
 *
 * Every request is authenticated with the caller's own Bearer token (OAuth-issued `dks_` user session or scoped
 * `dkg_` gate API key) and forwarded directly to `api/` over REST — zero shared credentials.
 */
import fs from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { pathToFileURL } from 'node:url';
import express, { type NextFunction, type Request, type Response } from 'express';
import { createMcpExpressApp } from '@modelcontextprotocol/sdk/server/express.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { getOAuthProtectedResourceMetadataUrl, mcpAuthRouter } from '@modelcontextprotocol/sdk/server/auth/router.js';
import { requireBearerAuth } from '@modelcontextprotocol/sdk/server/auth/middleware/bearerAuth.js';
import { DoorkingApiClient } from './client.ts';
import { loadHttpConfig } from './config.ts';
import { createRequestLogger, logError, logInfo } from './logger.ts';
import { DoorkingOAuthProvider, type McpGrantData } from './oauth.ts';
import { createRateLimiter } from './rate-limit.ts';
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
}

function isLoopbackHost(host: string): boolean {
  return host === '127.0.0.1' || host === '::1';
}

export function createDoorkingHttpApp(opts: HttpMcpServerOptions) {
  const host = opts.host || '127.0.0.1';
  const issuerUrl = new URL(opts.publicIssuerUrl.replace(/\/+$/, ''));
  const mcpResourceUrl = new URL('/mcp', issuerUrl);
  const scopesSupported = [
    'doorking:read',
    'doorking:portal',
    ...(opts.policy.allowWorkingCopyWrites ? ['doorking:stage'] : []),
    ...(opts.policy.allowPhysical ? ['doorking:physical'] : []),
  ];

  // Always enable Host header validation even when binding 0.0.0.0 (e.g. Docker).
  const allowedHosts = opts.allowedHosts?.length
    ? [...opts.allowedHosts]
    : Array.from(new Set([issuerUrl.hostname, '127.0.0.1', 'localhost']));

  const app = createMcpExpressApp({ host, allowedHosts });

  // Loopback deployments (e.g. systemd behind local Caddy) safely trust 1 proxy hop by default;
  // public bindings (0.0.0.0) require explicit MCP_TRUST_PROXY=1.
  const trustProxy = opts.trustProxy ?? isLoopbackHost(host);
  if (trustProxy) {
    app.set('trust proxy', 1);
  }

  app.use(createRequestLogger());

  const provider = new DoorkingOAuthProvider({
    apiBaseUrl: opts.apiBaseUrl,
    issuerUrl,
    allowWorkingCopyWrites: opts.policy.allowWorkingCopyWrites,
    allowPhysical: opts.policy.allowPhysical,
    clientsFile: opts.clientsFile,
  });

  const consentLimiter = createRateLimiter(opts.consentRateLimit ?? { windowMs: 15 * 60_000, max: 60 });
  const approveLimiter = createRateLimiter(opts.approveRateLimit ?? { windowMs: 15 * 60_000, max: 30 });

  // Official MCP OAuth 2.1 router: /.well-known/oauth-authorization-server,
  // /.well-known/oauth-protected-resource/mcp, /authorize, /token, /register, /revoke.
  app.use(mcpAuthRouter({
    provider,
    issuerUrl,
    resourceServerUrl: mcpResourceUrl,
    scopesSupported,
    resourceName: 'DoorKing Gate Manager MCP',
  }));

  // Consent page (checks existing same-origin DoorKing session cookie + offers Passkey & SSO) and form submission.
  app.get('/oauth/consent/:id', consentLimiter.middleware, (req, res) => provider.renderConsentRequest(req, res));
  app.post(
    '/oauth/approve',
    approveLimiter.middleware,
    express.urlencoded({ extended: false }),
    (req, res) => provider.handleConsentSubmit(req, res),
  );

  app.get('/mcp/health', (_req, res) => {
    res.json({
      ok: true,
      service: 'doorking-mcp',
      transport: 'streamable-http',
      oauthIssuer: issuerUrl.toString(),
    });
  });

  const bearerAuth = requireBearerAuth({
    verifier: provider,
    resourceMetadataUrl: getOAuthProtectedResourceMetadataUrl(mcpResourceUrl),
  });

  const handleMcp = async (req: Request, res: Response): Promise<void> => {
    const auth = req.auth;
    if (!auth) {
      res.status(401).json({ error: 'Unauthorized' });
      return;
    }
    const isResidentOnly = auth.extra?.isResidentOnly === true;
    const mcpGrant = (auth.extra?.mcpGrant as McpGrantData | undefined) || undefined;
    const effectivePolicy: McpPolicy = {
      allowWorkingCopyWrites: !isResidentOnly && opts.policy.allowWorkingCopyWrites && auth.scopes.includes('doorking:stage'),
      allowPhysical: !isResidentOnly && opts.policy.allowPhysical && auth.scopes.includes('doorking:physical'),
      residentOnly: isResidentOnly,
      grantedRelays: mcpGrant?.relays,
      allowResidentActivity: mcpGrant?.allowActivity === true,
    };
    const defaultGate = typeof auth.extra?.gatePhone === 'string' && auth.extra.gatePhone
      ? auth.extra.gatePhone
      : opts.defaultGate;
    const client = new DoorkingApiClient({
      baseUrl: opts.apiBaseUrl,
      token: auth.token,
      defaultGate,
    });
    const mcpServer = createDoorkingMcpServer(client, effectivePolicy, {
      websiteUrl: issuerUrl.origin,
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

  const stop = (): void => {
    provider.stop();
    consentLimiter.stop();
    approveLimiter.stop();
  };

  return { app, provider, stop };
}

export interface HttpMcpServerHandle {
  start: () => Promise<number>;
  stop: () => Promise<void>;
  server: http.Server;
  app: ReturnType<typeof createDoorkingHttpApp>['app'];
  provider: DoorkingOAuthProvider;
}

export function createDoorkingHttpServer(opts: HttpMcpServerOptions & { port: number }): HttpMcpServerHandle {
  const host = opts.host || '127.0.0.1';
  const { app, provider, stop: stopApp } = createDoorkingHttpApp(opts);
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
    const addr = server.address() as AddressInfo | null;
    return addr?.port ?? opts.port;
  };

  const stop = async (): Promise<void> => {
    if (stopped) return;
    stopped = true;
    stopApp();
    if (!server.listening) return;
    await new Promise<void>((resolve) => {
      server.close(() => resolve());
      server.closeIdleConnections();
    });
  };

  return { start, stop, server, app, provider };
}

function isDirectExecution(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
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
