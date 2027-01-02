/**
 * @module cli
 *
 * Interactive CLI subcommands for `doorking-mcp`: `login`, `logout`, `status`, `--help`, and `--version`.
 * This is the ONLY source module permitted to write to `process.stdout` (guarded by `eslint.config.mjs`);
 * raw `dkm_`, `dkr_`, and `dkg_` credentials are never printed to stdout or stderr.
 */
import os from 'node:os';
import path from 'node:path';
import {
  defaultCredentialsPath,
  getOriginCredential,
  normalizeOrigin,
  readCredentialStore,
  updateStore,
  type StoredOAuthOriginRecord,
} from './auth-store.ts';
import { boolEnv, PACKAGE_VERSION, validateStdioDestination } from './config.ts';
import { redactTokens } from './logger.ts';
import {
  discoverOAuthServer,
  resolveLiveOAuthSession,
  revokeRefreshToken,
  runDeviceCodeFlow,
  runLoopbackPkceFlow,
  shouldUseDeviceFlow,
} from './oauth-client.ts';
import { OAuthTokenProvider } from './token-provider.ts';

export interface CliIo {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
}

export interface CliDependencies {
  io?: CliIo;
  env?: NodeJS.ProcessEnv;
  platform?: NodeJS.Platform;
  credentialsPath?: string;
  fetchImpl?: typeof fetch;
  openBrowser?: (url: string) => Promise<boolean>;
  sleep?: (ms: number) => Promise<void>;
  now?: () => number;
}

const DEFAULT_CLIENT_NAME = 'DoorKing MCP CLI';
const ALLOWED_SCOPES: Record<string, true> = {
  'doorking:read': true,
  'doorking:portal': true,
  'doorking:stage': true,
  'doorking:physical': true,
};

function parseExplicitScopes(raw: string): string {
  const parts = raw.trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0 || !parts.every((s) => Object.hasOwn(ALLOWED_SCOPES, s))) {
    throw new Error(
      'Invalid --scopes value. Supported scopes are: doorking:read, doorking:portal, doorking:stage, doorking:physical.',
    );
  }
  return [...new Set(parts)].join(' ');
}

function defaultIo(): CliIo {
  return {
    stdout: (text: string) => {
      // ast-grep-ignore: mcp-no-stdout-console -- CLI subcommands own stdout; stdio JSON-RPC server never runs cli.ts.
      process.stdout.write(text);
    },
    stderr: (text: string) => {
      process.stderr.write(text);
    },
  };
}

function formatError(err: unknown): string {
  const raw = err instanceof Error ? err.message : String(err);
  return redactTokens(raw);
}

function printHelp(io: CliIo): void {
  io.stdout(
    [
      `doorking-mcp v${PACKAGE_VERSION}`,
      '',
      'Usage:',
      '  doorking-mcp                         Start the MCP server over stdio',
      '  doorking-mcp login [options]         Sign in via OAuth 2.1 (loopback PKCE or RFC 8628 device flow)',
      '  doorking-mcp logout [options]        Revoke and remove stored OAuth credentials',
      '  doorking-mcp status [options]        Show stored OAuth credential status',
      '  doorking-mcp --help | -h             Show this help',
      '  doorking-mcp --version | -v          Show package version',
      '',
      'Login options:',
      '  --url <url>          DoorKing server origin (default: DOORKING_MCP_ORIGIN or DOORKING_API_URL)',
      '  --scopes <scopes>    Space-separated scopes (overrides --writes / --physical)',
      '  --writes             Also request doorking:stage',
      '  --physical           Also request doorking:physical',
      '  --device             Force headless RFC 8628 Device Flow',
      '  --client-name <name> Client display name shown on the consent page',
      '',
      'Logout options:',
      '  --url <url>          Target server origin to revoke and remove',
      '  --all                Revoke and remove every stored server origin',
      '',
      'Status options:',
      '  --url <url>          Inspect a specific server origin',
      '  --verify             Verify live session & policy via GET /api/session',
      '  --json               Output machine-readable JSON (never includes raw tokens)',
      '',
    ].join('\n'),
  );
}

const LOGIN_VALUE_FLAGS: Record<string, true> = {
  '--url': true,
  '--scopes': true,
  '--client-name': true,
};
const LOGIN_BOOL_FLAGS: Record<string, true> = {
  '--writes': true,
  '--physical': true,
  '--device': true,
  '--help': true,
  '-h': true,
};
const LOGOUT_VALUE_FLAGS: Record<string, true> = {
  '--url': true,
};
const LOGOUT_BOOL_FLAGS: Record<string, true> = {
  '--all': true,
  '--help': true,
  '-h': true,
};
const STATUS_VALUE_FLAGS: Record<string, true> = {
  '--url': true,
};
const STATUS_BOOL_FLAGS: Record<string, true> = {
  '--verify': true,
  '--json': true,
  '--help': true,
  '-h': true,
};

function parseFlags(
  args: readonly string[],
  valueFlags: Record<string, true>,
  boolFlags: Record<string, true>,
): Record<string, string | boolean> {
  const flags: Record<string, string | boolean> = {};

  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i] ?? '';
    if (!arg.startsWith('-')) {
      throw new Error(
        'Unexpected positional argument. Use --url <url> to specify a server origin, or run "doorking-mcp --help".',
      );
    }
    const eqIdx = arg.indexOf('=');
    const name = eqIdx >= 0 ? arg.slice(0, eqIdx) : arg;
    const inlineValue = eqIdx >= 0 ? arg.slice(eqIdx + 1) : undefined;

    if (Object.hasOwn(boolFlags, name)) {
      if (inlineValue !== undefined) {
        throw new Error(`Flag ${name} does not accept a value.`);
      }
      flags[name] = true;
      continue;
    }
    if (Object.hasOwn(valueFlags, name)) {
      const value = inlineValue !== undefined ? inlineValue : args[++i];
      if (value === undefined || !value.trim()) {
        throw new Error(`Flag ${name} requires a value.`);
      }
      flags[name] = value.trim();
      continue;
    }
    throw new Error('Unknown option. Run "doorking-mcp --help" for usage.');
  }

  return flags;
}

function resolveCredsPath(deps: CliDependencies, env: NodeJS.ProcessEnv): string {
  if (deps.credentialsPath) return path.resolve(deps.credentialsPath);
  return defaultCredentialsPath(env, deps.platform ?? process.platform, os.homedir());
}

function resolveTargetOrigin(
  urlFlag: string | undefined,
  env: NodeJS.ProcessEnv,
): { apiBaseUrl: string; credentialOrigin: string } {
  if (urlFlag) {
    const origin = normalizeOrigin(urlFlag);
    return { apiBaseUrl: origin, credentialOrigin: origin };
  }
  const baseUrl = (env.DOORKING_API_URL || 'http://127.0.0.1:8080').trim();
  const explicitOrigin = (env.DOORKING_MCP_ORIGIN || '').trim();
  return validateStdioDestination(baseUrl, explicitOrigin);
}

async function handleLogin(
  args: readonly string[],
  deps: CliDependencies,
  io: CliIo,
): Promise<number> {
  const env = deps.env ?? process.env;
  const platform = deps.platform ?? process.platform;
  const flags = parseFlags(args, LOGIN_VALUE_FLAGS, LOGIN_BOOL_FLAGS);
  if (flags['--help'] || flags['-h']) {
    printHelp(io);
    return 0;
  }

  const { credentialOrigin } = resolveTargetOrigin(
    typeof flags['--url'] === 'string' ? flags['--url'] : undefined,
    env,
  );
  const credentialsPath = resolveCredsPath(deps, env);
  // Fail fast before issuing a server grant if the credential store is insecure, a symlink, or corrupt.
  readCredentialStore(credentialsPath);

  const clientName =
    typeof flags['--client-name'] === 'string' ? flags['--client-name'] : DEFAULT_CLIENT_NAME;
  const requestWrites = flags['--writes'] === true || boolEnv('DOORKING_ALLOW_WRITES', false, env);
  const requestPhysical =
    flags['--physical'] === true || boolEnv('DOORKING_ALLOW_PHYSICAL', false, env);
  const scope =
    typeof flags['--scopes'] === 'string'
      ? parseExplicitScopes(flags['--scopes'])
      : [
          'doorking:read',
          'doorking:portal',
          ...(requestWrites ? ['doorking:stage'] : []),
          ...(requestPhysical ? ['doorking:physical'] : []),
        ].join(' ');

  const metadata = await discoverOAuthServer(credentialOrigin, {
    fetchImpl: deps.fetchImpl,
  });

  const forceDevice = flags['--device'] === true;
  let useDevice = shouldUseDeviceFlow({ forceDevice, env, platform });
  let newRecord: StoredOAuthOriginRecord | null = null;

  if (!useDevice) {
    const pkceResult = await runLoopbackPkceFlow({
      credentialOrigin,
      metadata,
      scope,
      clientName,
      openBrowser: deps.openBrowser,
      onAuthorizeUrl: (url) => {
        io.stderr(`Opening browser for sign-in: ${url}\n`);
      },
      fetchImpl: deps.fetchImpl,
      now: deps.now,
    });
    if (pkceResult.ok) {
      newRecord = pkceResult.record;
    } else if (metadata.deviceAuthorizationEndpoint) {
      io.stderr('Could not open a local browser; falling back to RFC 8628 device sign-in.\n');
      useDevice = true;
    } else {
      throw new Error(
        `Could not open a local browser and ${credentialOrigin} does not advertise device_authorization_endpoint.`,
      );
    }
  }

  if (useDevice || !newRecord) {
    newRecord = await runDeviceCodeFlow({
      credentialOrigin,
      metadata,
      scope,
      clientName,
      onUserCode: (info) => {
        io.stdout(
          [
            '',
            `Open: ${info.verificationUri}`,
            `Code: ${info.userCode}`,
            ...(info.verificationUriComplete
              ? [`Direct link: ${info.verificationUriComplete}`]
              : []),
            `Expires in ${Math.round(info.expiresIn / 60)} minutes. Waiting for approval...`,
            '',
          ].join('\n'),
        );
      },
      fetchImpl: deps.fetchImpl,
      sleep: deps.sleep,
      now: deps.now,
    });
  }

  let replaced: StoredOAuthOriginRecord | null;
  try {
    replaced = await updateStore(credentialsPath, ({ store, save }) => {
      const prev = store.origins[credentialOrigin] ?? null;
      save({
        version: 1,
        origins: {
          ...store.origins,
          [credentialOrigin]: newRecord,
        },
      });
      return prev;
    });
  } catch (saveErr) {
    await bestEffortRevokeLoginGrant(newRecord, 'unsaved grant', io, deps.fetchImpl);
    throw saveErr;
  }

  if (replaced) {
    await bestEffortRevokeLoginGrant(replaced, 'replaced grant', io, deps.fetchImpl);
  }

  io.stdout(
    [
      `Signed in to ${newRecord.origin}`,
      `Scopes: ${newRecord.scope}`,
      `Expires: ${new Date(newRecord.expiresAt).toISOString()}`,
      `Stored in: ${credentialsPath}`,
      '',
    ].join('\n'),
  );
  return 0;
}

function missingRevocationEndpointWarning(origin: string, detail: string): string {
  return `No revocation endpoint stored for ${origin}; ${detail}. Revoke the grant in User Settings if still active.`;
}

async function bestEffortRevokeLoginGrant(
  record: StoredOAuthOriginRecord,
  label: string,
  io: CliIo,
  fetchImpl?: typeof fetch,
): Promise<void> {
  if (!record.revocationEndpoint) {
    io.stderr(
      `Warning: ${missingRevocationEndpointWarning(record.origin, `${label} was not revoked server-side`)}\n`,
    );
    return;
  }
  try {
    await revokeRefreshToken({
      revocationEndpoint: record.revocationEndpoint,
      clientId: record.clientId,
      refreshToken: record.refreshToken,
      fetchImpl,
    });
  } catch (err) {
    io.stderr(`Warning: failed to revoke ${label} for ${record.origin}: ${formatError(err)}\n`);
  }
}

async function revokeSingleOrigin(
  origin: string,
  credentialsPath: string,
  fetchImpl?: typeof fetch,
): Promise<{ status: 'removed' | 'missing' | 'failed'; error?: string; warning?: string }> {
  try {
    return await updateStore(credentialsPath, async ({ store, save }) => {
      const record = store.origins[origin];
      if (!record) {
        return { status: 'missing' as const };
      }
      let warning: string | undefined;
      if (record.revocationEndpoint) {
        await revokeRefreshToken({
          revocationEndpoint: record.revocationEndpoint,
          clientId: record.clientId,
          refreshToken: record.refreshToken,
          fetchImpl,
        });
      } else {
        warning = missingRevocationEndpointWarning(origin, 'removed local credentials only');
      }
      const nextOrigins = { ...store.origins };
      delete nextOrigins[origin];
      save({ version: 1, origins: nextOrigins });
      return { status: 'removed' as const, ...(warning ? { warning } : {}) };
    });
  } catch (err) {
    return { status: 'failed', error: formatError(err) };
  }
}

async function handleLogout(
  args: readonly string[],
  deps: CliDependencies,
  io: CliIo,
): Promise<number> {
  const env = deps.env ?? process.env;
  const flags = parseFlags(args, LOGOUT_VALUE_FLAGS, LOGOUT_BOOL_FLAGS);
  if (flags['--help'] || flags['-h']) {
    printHelp(io);
    return 0;
  }
  if (flags['--all'] === true && typeof flags['--url'] === 'string') {
    throw new Error('Cannot combine --all with --url.');
  }

  const credentialsPath = resolveCredsPath(deps, env);
  if (flags['--all'] === true) {
    const store = readCredentialStore(credentialsPath);
    const origins = Object.keys(store.origins);
    if (origins.length === 0) {
      io.stdout('No stored OAuth credentials to remove.\n');
      return 0;
    }
    let failedCount = 0;
    for (const origin of origins) {
      const outcome = await revokeSingleOrigin(origin, credentialsPath, deps.fetchImpl);
      if (outcome.status === 'removed') {
        if (outcome.warning) io.stderr(`Warning: ${outcome.warning}\n`);
        io.stdout(`Logged out of ${origin}\n`);
      } else if (outcome.status === 'failed') {
        failedCount += 1;
        io.stderr(
          `Failed to revoke ${origin} (kept local record): ${outcome.error ?? 'unknown error'}\n`,
        );
      }
    }
    return failedCount > 0 ? 1 : 0;
  }

  const { credentialOrigin } = resolveTargetOrigin(
    typeof flags['--url'] === 'string' ? flags['--url'] : undefined,
    env,
  );
  const outcome = await revokeSingleOrigin(credentialOrigin, credentialsPath, deps.fetchImpl);
  if (outcome.status === 'missing') {
    io.stdout(`No stored OAuth credentials for ${credentialOrigin}.\n`);
    return 0;
  }
  if (outcome.status === 'failed') {
    io.stderr(
      `Failed to revoke ${credentialOrigin} (kept local record): ${outcome.error ?? 'unknown error'}\n`,
    );
    return 1;
  }
  if (outcome.warning) io.stderr(`Warning: ${outcome.warning}\n`);
  io.stdout(`Logged out of ${credentialOrigin}\n`);
  return 0;
}

interface StatusEntry {
  origin: string;
  clientId: string;
  scope: string;
  expiresAt: string;
  expired: boolean;
  updatedAt: string;
  verified?: boolean;
  authClass?: 'full' | 'social_resident';
  isResidentOnly?: boolean;
  relays?: Record<string, number[]>;
  allowActivity?: boolean;
  verifyError?: string;
}

async function handleStatus(
  args: readonly string[],
  deps: CliDependencies,
  io: CliIo,
): Promise<number> {
  const env = deps.env ?? process.env;
  const nowFn = deps.now ?? (() => Date.now());
  const flags = parseFlags(args, STATUS_VALUE_FLAGS, STATUS_BOOL_FLAGS);
  if (flags['--help'] || flags['-h']) {
    printHelp(io);
    return 0;
  }

  const credentialsPath = resolveCredsPath(deps, env);
  const store = readCredentialStore(credentialsPath);
  const verify = flags['--verify'] === true;
  const asJson = flags['--json'] === true;
  const apiKeyOverride = Boolean((env.DOORKING_API_KEY || '').trim());
  const urlFlag = typeof flags['--url'] === 'string' ? flags['--url'] : undefined;

  const targetOrigin = urlFlag ? normalizeOrigin(urlFlag) : null;
  const configuredDest = verify && !urlFlag ? resolveTargetOrigin(undefined, env) : null;

  const targetRec = targetOrigin ? store.origins[targetOrigin] : undefined;
  const records: StoredOAuthOriginRecord[] = targetOrigin
    ? targetRec
      ? [targetRec]
      : []
    : Object.values(store.origins);

  const entries: StatusEntry[] = [];
  let verifyFailed = false;

  if (verify && records.length === 0) {
    verifyFailed = true;
  }

  for (const rec of records) {
    const entry: StatusEntry = {
      origin: rec.origin,
      clientId: rec.clientId,
      scope: rec.scope,
      expiresAt: new Date(rec.expiresAt).toISOString(),
      expired: nowFn() >= rec.expiresAt,
      updatedAt: rec.updatedAt,
    };

    if (verify) {
      const verifyBaseUrl =
        configuredDest && configuredDest.credentialOrigin === rec.origin
          ? configuredDest.apiBaseUrl
          : rec.origin;
      const provider = new OAuthTokenProvider({
        origin: rec.origin,
        credentialsPath,
        initialRecord: rec,
        fetchImpl: deps.fetchImpl,
        now: nowFn,
      });
      try {
        const live = await resolveLiveOAuthSession({
          baseUrl: verifyBaseUrl,
          credentialOrigin: rec.origin,
          tokenProvider: provider,
          fetchImpl: deps.fetchImpl,
        });
        entry.verified = true;
        entry.authClass = live.authClass;
        entry.isResidentOnly = live.isResidentOnly;
        entry.scope = live.mcpGrant.scopes.join(' ');
        entry.relays = live.mcpGrant.relays;
        entry.allowActivity = live.mcpGrant.allowActivity;
      } catch (err) {
        entry.verified = false;
        entry.verifyError = formatError(err);
        verifyFailed = true;
      }
      // Reflect any rotated/adopted credential metadata persisted during verification,
      // even if the subsequent live session probe failed.
      const latest = getOriginCredential(rec.origin, credentialsPath);
      if (latest && latest.clientId === rec.clientId) {
        entry.expiresAt = new Date(latest.expiresAt).toISOString();
        entry.expired = nowFn() >= latest.expiresAt;
        entry.updatedAt = latest.updatedAt;
      }
    }
    entries.push(entry);
  }

  if (asJson) {
    io.stdout(
      `${JSON.stringify(
        {
          credentialsPath,
          apiKeyEnvOverride: apiKeyOverride,
          origins: entries,
        },
        null,
        2,
      )}\n`,
    );
    return verifyFailed ? 1 : 0;
  }

  if (apiKeyOverride) {
    io.stdout(
      'Note: DOORKING_API_KEY is set and overrides stored OAuth credentials in stdio mode.\n',
    );
  }
  if (entries.length === 0) {
    const scopeMsg = targetOrigin ? ` for ${targetOrigin}` : '';
    io.stdout(`No stored OAuth credentials${scopeMsg} (${credentialsPath}).\n`);
    return verifyFailed ? 1 : 0;
  }

  for (const e of entries) {
    const lines = [
      `Origin: ${e.origin}`,
      `  Client: ${e.clientId}`,
      `  Scopes: ${e.scope || '(none)'}`,
      `  Expires: ${e.expiresAt}${e.expired ? ' (expired; refreshes on next use)' : ''}`,
    ];
    if (e.verified === true) {
      lines.push(
        `  Live session: verified (authClass=${e.authClass}, residentOnly=${String(e.isResidentOnly)})`,
      );
    } else if (e.verified === false) {
      lines.push(`  Live session: FAILED (${e.verifyError ?? 'unknown error'})`);
    }
    io.stdout(`${lines.join('\n')}\n`);
  }
  return verifyFailed ? 1 : 0;
}

/** Dispatches `doorking-mcp` CLI subcommands (`login`, `logout`, `status`, `--help`, `--version`). */
export async function runCli(argv: readonly string[], deps: CliDependencies = {}): Promise<number> {
  const io = deps.io ?? defaultIo();
  const cmd = argv[0] ?? '';
  const rest = argv.slice(1);

  try {
    if (cmd === '--help' || cmd === '-h' || cmd === 'help') {
      printHelp(io);
      return 0;
    }
    if (cmd === '--version' || cmd === '-v') {
      io.stdout(`${PACKAGE_VERSION}\n`);
      return 0;
    }
    if (cmd === 'login') {
      return await handleLogin(rest, deps, io);
    }
    if (cmd === 'logout') {
      return await handleLogout(rest, deps, io);
    }
    if (cmd === 'status') {
      return await handleStatus(rest, deps, io);
    }
    io.stderr('Unknown command. Run "doorking-mcp --help" for usage.\n');
    return 1;
  } catch (err) {
    io.stderr(`Error: ${formatError(err)}\n`);
    return 1;
  }
}
