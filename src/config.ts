/**
 * @module config
 *
 * Environment parsing, zod validation, and frozen runtime configuration for stdio and HTTP MCP entrypoints.
 */
import fs from 'node:fs';
import * as z from 'zod';
import { normalizeOrigin } from './auth-store.ts';
import { isLoopbackHostname } from './hosts.ts';
import type { HttpOperatorPolicy, McpPolicy } from './tools/common.ts';

const pkgJson = JSON.parse(
  // eslint-disable-next-line security/detect-non-literal-fs-filename -- Static package.json path resolved relative to import.meta.url.
  fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8'),
) as { version: string };

export const PACKAGE_VERSION: string = pkgJson.version;

export function boolEnv(
  name: string,
  fallback = false,
  env: NodeJS.ProcessEnv = process.env,
): boolean {
  const raw = (env[name] || '').trim().toLowerCase();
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

const httpUrlSchema = z
  .url()
  .refine((v) => v.startsWith('http://') || v.startsWith('https://'), 'Must be an http(s) URL');

const stdioConfigSchema = z.object({
  baseUrl: httpUrlSchema,
  token: z.string(),
  defaultGate: z.string().regex(/^\d*$/, 'DOORKING_DEFAULT_GATE must contain digits only'),
  mcpOrigin: z.string(),
  credentialsFile: z.string(),
  policy: z.object({
    allowRead: z.boolean(),
    allowWorkingCopyWrites: z.boolean(),
    allowPhysical: z.boolean(),
  }),
});

const httpConfigSchema = z.object({
  port: z.number().int().min(1).max(65535),
  host: z.string().min(1),
  apiBaseUrl: httpUrlSchema,
  publicIssuerUrl: httpUrlSchema,
  defaultGate: z.string().regex(/^\d*$/, 'DOORKING_DEFAULT_GATE must contain digits only'),
  allowedHosts: z.array(z.string().min(1)).readonly(),
  trustProxy: z.boolean().optional(),
  iconUrl: httpUrlSchema.optional(),
  policy: z.object({
    allowWorkingCopyWrites: z.boolean(),
    allowPhysical: z.boolean(),
  }),
});

export interface StdioConfig {
  readonly baseUrl: string;
  readonly token: string;
  readonly defaultGate: string;
  readonly mcpOrigin: string;
  readonly credentialsFile: string;
  readonly policy: Readonly<McpPolicy>;
}

export interface ValidatedStdioDestination {
  readonly apiBaseUrl: string;
  readonly credentialOrigin: string;
}

/**
 * Validates the `stdio` OAuth destination rule:
 * - `DOORKING_API_URL` must be HTTPS or loopback HTTP (no credentials or fragment).
 * - If `DOORKING_MCP_ORIGIN` is set, it must be a valid HTTPS or loopback HTTP origin and
 *   selects the credential-store origin key + `X-Doorking-Mcp-Origin` header even when
 *   `DOORKING_API_URL` points to an internal loopback address.
 * - Otherwise `credentialOrigin` defaults to `new URL(baseUrl).origin`.
 */
export function validateStdioDestination(
  baseUrl: string,
  explicitMcpOrigin = '',
): ValidatedStdioDestination {
  const trimmedBase = baseUrl.trim();
  let parsedBase: URL;
  try {
    parsedBase = new URL(trimmedBase);
  } catch {
    throw new Error('Invalid DOORKING_API_URL.');
  }
  if (parsedBase.username || parsedBase.password || parsedBase.hash) {
    throw new Error('DOORKING_API_URL must not contain credentials or a URL fragment.');
  }
  const baseIsHttps = parsedBase.protocol === 'https:';
  const baseIsLoopbackHttp =
    parsedBase.protocol === 'http:' && isLoopbackHostname(parsedBase.hostname.toLowerCase());
  if (!baseIsHttps && !baseIsLoopbackHttp) {
    throw new Error(
      `Refusing to send OAuth credentials over insecure DOORKING_API_URL "${trimmedBase}": use https:// or loopback http://.`,
    );
  }
  const normalizedBaseOrigin = normalizeOrigin(parsedBase.origin);
  const trimmedOrigin = explicitMcpOrigin.trim();
  const credentialOrigin = trimmedOrigin ? normalizeOrigin(trimmedOrigin) : normalizedBaseOrigin;
  return {
    apiBaseUrl: trimmedBase.replace(/\/+$/, ''),
    credentialOrigin,
  };
}

export function loadStdioConfig(): Readonly<StdioConfig> {
  const parsed = stdioConfigSchema.parse({
    baseUrl: (process.env.DOORKING_API_URL || 'http://127.0.0.1:8080').trim(),
    token: process.env.DOORKING_API_KEY || '',
    defaultGate: (process.env.DOORKING_DEFAULT_GATE || '').trim(),
    mcpOrigin: (process.env.DOORKING_MCP_ORIGIN || '').trim(),
    credentialsFile: (process.env.DOORKING_MCP_CREDENTIALS_FILE || '').trim(),
    policy: {
      allowRead: true,
      allowWorkingCopyWrites: boolEnv('DOORKING_ALLOW_WRITES', false),
      allowPhysical: boolEnv('DOORKING_ALLOW_PHYSICAL', false),
    },
  });
  return Object.freeze({ ...parsed, policy: Object.freeze(parsed.policy) });
}

export interface HttpConfig {
  readonly port: number;
  readonly host: string;
  readonly apiBaseUrl: string;
  readonly publicIssuerUrl: string;
  readonly defaultGate: string;
  readonly allowedHosts: readonly string[];
  readonly trustProxy?: boolean | undefined;
  readonly iconUrl?: string | undefined;
  readonly policy: Readonly<HttpOperatorPolicy>;
}

export function loadHttpConfig(): Readonly<HttpConfig> {
  const port = parsePort(process.env.MCP_PORT, 8081);
  const iconRaw = (process.env.MCP_ICON_URL || '').trim();
  const parsed = httpConfigSchema.parse({
    port,
    host: (process.env.MCP_HOST || '127.0.0.1').trim() || '127.0.0.1',
    apiBaseUrl: (process.env.DOORKING_API_URL || 'http://127.0.0.1:8080').trim(),
    publicIssuerUrl: (process.env.MCP_PUBLIC_URL || `http://127.0.0.1:${port}`).trim(),
    defaultGate: (process.env.DOORKING_DEFAULT_GATE || '').trim(),
    allowedHosts: Object.freeze(
      (process.env.MCP_ALLOWED_HOSTS || '')
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean),
    ),
    trustProxy: optionalBoolEnv('MCP_TRUST_PROXY'),
    iconUrl: iconRaw || undefined,
    policy: {
      allowWorkingCopyWrites: boolEnv('DOORKING_ALLOW_WRITES', false),
      allowPhysical: boolEnv('DOORKING_ALLOW_PHYSICAL', false),
    },
  });
  return Object.freeze({ ...parsed, policy: Object.freeze(parsed.policy) });
}
