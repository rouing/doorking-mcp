#!/usr/bin/env node
/**
 * @module index
 *
 * Stdio entrypoint for the DoorKing MCP server.
 * IMPORTANT: Never write to stdout — stdout is reserved for MCP JSON-RPC frames. Log only to stderr.
 */
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { DoorkingApiClient } from './client.ts';
import { loadStdioConfig } from './config.ts';
import { logError, logInfo } from './logger.ts';
import { createDoorkingMcpServer } from './server.ts';

const cfg = loadStdioConfig();

if (!cfg.token) {
  logError('stdio', 'Set DOORKING_API_KEY (dkg_...) or DOORKING_BEARER_TOKEN (dks_...)');
  process.exit(1);
}

const client = new DoorkingApiClient({
  baseUrl: cfg.baseUrl,
  token: cfg.token,
  defaultGate: cfg.defaultGate,
});
const server = createDoorkingMcpServer(client, cfg.policy);
const transport = new StdioServerTransport();

const shutdown = (signal: string): void => {
  logInfo('stdio', `Received ${signal}; shutting down`);
  void Promise.allSettled([transport.close(), server.close()]).then(() => process.exit(0));
};

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));

await server.connect(transport);
logInfo(
  'stdio',
  `Running on stdio -> ${client.baseUrl} (writes=${cfg.policy.allowWorkingCopyWrites}, physical=${cfg.policy.allowPhysical})`,
);
