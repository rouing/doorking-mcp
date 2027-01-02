#!/usr/bin/env node
/**
 * @module index
 *
 * Stdio entrypoint and CLI dispatcher for the DoorKing MCP server.
 * IMPORTANT: Never write to stdout in stdio server mode — stdout is reserved for MCP JSON-RPC frames.
 * Log only to stderr.
 */
import path from 'node:path';
import type { McpServer } from '@modelcontextprotocol/server';
import { StdioServerTransport } from '@modelcontextprotocol/server/stdio';
import { defaultCredentialsPath, getOriginCredential } from './auth-store.ts';
import { runCli } from './cli.ts';
import { DoorkingApiClient } from './client.ts';
import { loadStdioConfig, validateStdioDestination } from './config.ts';
import { logError, logInfo } from './logger.ts';
import { resolveLiveOAuthSession } from './oauth-client.ts';
import { createDoorkingMcpServer } from './server.ts';
import { OAuthTokenProvider, StaticTokenProvider } from './token-provider.ts';
import { deriveMcpPolicy, type McpPolicy } from './tools/common.ts';

async function main(): Promise<void> {
  if (process.argv[2]) {
    process.exitCode = await runCli(process.argv.slice(2));
    return;
  }

  let oauthProvider: OAuthTokenProvider | null = null;
  let transport: StdioServerTransport | null = null;
  let server: McpServer | null = null;
  let shuttingDown = false;

  const shutdown = (signal: string): void => {
    if (shuttingDown) return;
    shuttingDown = true;
    logInfo('stdio', `Received ${signal}; shutting down`);
    void (async () => {
      try {
        if (oauthProvider) {
          await oauthProvider.beginShutdown();
        }
        const tasks: Array<Promise<unknown>> = [];
        if (transport) tasks.push(transport.close());
        if (server) tasks.push(server.close());
        await Promise.allSettled(tasks);
      } finally {
        process.exit(0);
      }
    })();
  };

  // Register signal handlers BEFORE the startup probe so shutdown can safely finish an in-flight refresh.
  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));

  const cfg = loadStdioConfig();
  let client: DoorkingApiClient;
  let effectivePolicy: McpPolicy;
  let websiteUrl: string | undefined;

  if (cfg.token.trim()) {
    const provider = new StaticTokenProvider(cfg.token, cfg.mcpOrigin);
    client = new DoorkingApiClient({
      baseUrl: cfg.baseUrl,
      token: provider,
      defaultGate: cfg.defaultGate,
    });
    effectivePolicy = cfg.policy;
  } else {
    let destination: { apiBaseUrl: string; credentialOrigin: string };
    try {
      destination = validateStdioDestination(cfg.baseUrl, cfg.mcpOrigin);
    } catch (err) {
      logError('stdio', 'Invalid OAuth destination configuration', err);
      process.exit(1);
    }

    const credentialsPath = cfg.credentialsFile
      ? path.resolve(cfg.credentialsFile)
      : defaultCredentialsPath();

    let credential;
    try {
      credential = getOriginCredential(destination.credentialOrigin, credentialsPath);
    } catch (err) {
      logError('stdio', 'Failed to read OAuth credential store', err);
      process.exit(1);
    }

    if (!credential) {
      logError(
        'stdio',
        `No credentials for ${destination.credentialOrigin}. Run "doorking-mcp login --url ${destination.credentialOrigin}" or set DOORKING_API_KEY.`,
      );
      process.exit(1);
    }

    oauthProvider = new OAuthTokenProvider({
      origin: credential.origin,
      credentialsPath,
      initialRecord: credential,
    });

    let liveSession;
    try {
      liveSession = await resolveLiveOAuthSession({
        baseUrl: destination.apiBaseUrl,
        credentialOrigin: credential.origin,
        tokenProvider: oauthProvider,
      });
    } catch (err) {
      if (shuttingDown) return;
      logError(
        'stdio',
        `Failed to resolve live OAuth session for ${credential.origin}. Run "doorking-mcp login --url ${credential.origin}" or check API connectivity`,
        err,
      );
      process.exit(1);
    }

    if (shuttingDown) {
      return;
    }

    effectivePolicy = deriveMcpPolicy(
      {
        isResidentOnly: liveSession.isResidentOnly,
        authClass: liveSession.authClass,
        scopes: liveSession.mcpGrant.scopes,
        relays: liveSession.mcpGrant.relays,
        allowActivity: liveSession.mcpGrant.allowActivity,
      },
      cfg.policy,
    );
    websiteUrl = credential.origin;
    client = new DoorkingApiClient({
      baseUrl: destination.apiBaseUrl,
      token: oauthProvider,
      defaultGate: cfg.defaultGate,
    });
  }

  server = createDoorkingMcpServer(
    client,
    effectivePolicy,
    websiteUrl ? { websiteUrl } : undefined,
  );
  transport = new StdioServerTransport();

  await server.connect(transport);
  logInfo(
    'stdio',
    `Running on stdio -> ${client.baseUrl} (read=${effectivePolicy.allowRead}, writes=${effectivePolicy.allowWorkingCopyWrites}, physical=${effectivePolicy.allowPhysical})`,
  );
}

await main();
