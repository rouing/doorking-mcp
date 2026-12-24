/**
 * @module config
 *
 * Environment parsing, port validation, and frozen runtime configuration for stdio and HTTP MCP entrypoints.
 */
import fs from 'node:fs';
import path from 'node:path';
import type { McpPolicy } from './tools/common.ts';

const pkgJson = JSON.parse(
  // eslint-disable-next-line security/detect-non-literal-fs-filename -- Static package.json path resolved relative to import.meta.url.
  fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8'),
) as { version: string };

export const PACKAGE_VERSION: string = pkgJson.version;

export function boolEnv(name: string, fallback = false): boolean {
  const raw = (process.env[name] || '').trim().toLowerCase();
  if (!raw) return fallback;
  return raw === '1' || raw === 'true' || raw === 'yes';
}

export function optionalBoolEnv(name: string): boolean | undefined {
  const raw = (process.env[name] || '').trim().toLowerCase();
  if (!raw) return undefined;
  return raw === '1' || raw === 'true' || raw === 'yes';
}

export function parsePort(raw: string | undefined, fallback = 8081): number {
  if (raw === undefined || raw.trim() === '') return fallback;
  if (!/^\d+$/.test(raw.trim())) {
    throw new Error(`Invalid MCP_PORT "${raw}": must be an integer between 1 and 65535`);
  }
  const port = Number(raw.trim());
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Invalid MCP_PORT "${raw}": must be an integer between 1 and 65535`);
  }
  return port;
}

export interface StdioConfig {
  readonly baseUrl: string;
  readonly token: string;
  readonly defaultGate: string;
  readonly policy: Readonly<McpPolicy>;
}

export function loadStdioConfig(): Readonly<StdioConfig> {
  const baseUrl = process.env.DOORKING_API_URL || 'http://127.0.0.1:8080';
  const token = process.env.DOORKING_API_KEY || '';
  const defaultGate = process.env.DOORKING_DEFAULT_GATE || '';
  const policy: Readonly<McpPolicy> = Object.freeze({
    allowWorkingCopyWrites: boolEnv('DOORKING_ALLOW_WRITES', false),
    allowPhysical: boolEnv('DOORKING_ALLOW_PHYSICAL', false),
  });
  return Object.freeze({ baseUrl, token, defaultGate, policy });
}

export interface HttpConfig {
  readonly port: number;
  readonly host: string;
  readonly apiBaseUrl: string;
  readonly publicIssuerUrl: string;
  readonly defaultGate: string;
  readonly allowedHosts: readonly string[];
  readonly trustProxy: boolean | undefined;
  readonly clientsFile: string;
  readonly iconUrl: string | undefined;
  readonly policy: Readonly<McpPolicy>;
}

export function loadHttpConfig(): Readonly<HttpConfig> {
  const port = parsePort(process.env.MCP_PORT, 8081);
  const host = (process.env.MCP_HOST || '127.0.0.1').trim() || '127.0.0.1';
  const apiBaseUrl = process.env.DOORKING_API_URL || 'http://127.0.0.1:8080';
  const publicIssuerUrl = process.env.MCP_PUBLIC_URL || `http://127.0.0.1:${port}`;
  const defaultGate = process.env.DOORKING_DEFAULT_GATE || '';
  const allowedHosts = Object.freeze(
    (process.env.MCP_ALLOWED_HOSTS || '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean),
  );
  const trustProxy = optionalBoolEnv('MCP_TRUST_PROXY');
  const clientsFile =
    (process.env.MCP_CLIENTS_FILE || '').trim() ||
    path.resolve(process.cwd(), 'data', 'oauth-clients.json');
  const iconUrl = (process.env.MCP_ICON_URL || '').trim() || undefined;
  const policy: Readonly<McpPolicy> = Object.freeze({
    allowWorkingCopyWrites: boolEnv('DOORKING_ALLOW_WRITES', false),
    allowPhysical: boolEnv('DOORKING_ALLOW_PHYSICAL', false),
  });
  return Object.freeze({
    port,
    host,
    apiBaseUrl,
    publicIssuerUrl,
    defaultGate,
    allowedHosts,
    trustProxy,
    clientsFile,
    iconUrl,
    policy,
  });
}
