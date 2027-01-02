/**
 * @module auth-store
 *
 * File-backed `0600` per-origin OAuth 2.1 credential store for `doorking-mcp` `stdio` mode,
 * synchronized across processes via an OS-released `node:sqlite` (`BEGIN IMMEDIATE`) lock file.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { isLoopbackHostname } from './hosts.ts';

export interface StoredOAuthOriginRecord {
  origin: string;
  resource: string;
  clientId: string;
  tokenEndpoint: string;
  revocationEndpoint?: string;
  accessToken: string;
  refreshToken: string;
  expiresAt: number;
  scope: string;
  updatedAt: string;
}

export interface CredentialStoreFile {
  version: 1;
  origins: Record<string, StoredOAuthOriginRecord>;
}

export interface UpdateStoreContext {
  readonly store: CredentialStoreFile;
  save: (next: CredentialStoreFile) => void;
}

export interface UpdateStoreOptions {
  /** Max time to wait for cross-process lock acquisition (default 25_000 ms). */
  timeoutMs?: number;
  /** Optional abort signal used to cancel waiting for the lock before acquiring it. */
  signal?: AbortSignal;
}

/** Error raised for credential store permission, integrity, or lock-acquisition failures. */
export class AuthStoreError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = 'AuthStoreError';
    this.code = code;
  }
}

const DEFAULT_LOCK_TIMEOUT_MS = 25_000;
const LOCK_RETRY_MIN_MS = 50;
const LOCK_RETRY_MAX_MS = 200;

/**
 * Validates and normalizes an origin URL (`https://...` or loopback `http://...`).
 * Returns the canonical lowercase `origin` (scheme + host + non-default port).
 */
export function normalizeOrigin(rawUrl: string): string {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    throw new AuthStoreError('INVALID_ORIGIN', 'Origin URL is required.');
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new AuthStoreError('INVALID_ORIGIN', 'Invalid origin URL.');
  }
  if (parsed.username || parsed.password) {
    throw new AuthStoreError('INVALID_ORIGIN', 'Origin URL must not contain credentials.');
  }
  const hostname = parsed.hostname.toLowerCase();
  const isHttps = parsed.protocol === 'https:';
  const isLoopbackHttp = parsed.protocol === 'http:' && isLoopbackHostname(hostname);
  if (!isHttps && !isLoopbackHttp) {
    throw new AuthStoreError(
      'INVALID_ORIGIN',
      `Origin must use https:// (or http:// on loopback): ${trimmed}`,
    );
  }
  return parsed.origin.toLowerCase();
}

/**
 * Validates an OAuth endpoint URL: requires `https:` (or loopback `http:`), no credentials/fragment,
 * and exact origin match against `expectedOrigin`.
 */
export function validateSameOriginEndpoint(
  rawUrl: unknown,
  expectedOrigin: string,
  label: string,
): string {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    throw new AuthStoreError('INVALID_RECORD', `${label} must be a non-empty URL.`);
  }
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new AuthStoreError('INVALID_RECORD', `${label} is not a valid URL.`);
  }
  if (parsed.username || parsed.password || parsed.hash) {
    throw new AuthStoreError(
      'INVALID_RECORD',
      `${label} must not contain credentials or a fragment.`,
    );
  }
  const normalized = normalizeOrigin(parsed.origin);
  if (normalized !== expectedOrigin) {
    throw new AuthStoreError(
      'INVALID_RECORD',
      `${label} origin (${normalized}) does not match expected origin (${expectedOrigin}).`,
    );
  }
  return parsed.href;
}

/** Validates a single stored origin record loaded from disk or prepared for saving. */
export function validateStoredRecord(key: string, raw: unknown): StoredOAuthOriginRecord {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new AuthStoreError('INVALID_RECORD', `Credential record for "${key}" is malformed.`);
  }
  const rec = raw as Record<string, unknown>;
  if (typeof rec.origin !== 'string') {
    throw new AuthStoreError('INVALID_RECORD', `Credential record for "${key}" is missing origin.`);
  }
  const origin = normalizeOrigin(rec.origin);
  if (origin !== rec.origin || origin !== key) {
    throw new AuthStoreError(
      'INVALID_RECORD',
      `Credential record origin "${rec.origin}" does not match store key "${key}".`,
    );
  }
  const expectedResource = `${origin}/mcp`;
  if (rec.resource !== expectedResource) {
    throw new AuthStoreError(
      'INVALID_RECORD',
      `Credential record resource for "${origin}" must equal "${expectedResource}".`,
    );
  }
  if (typeof rec.clientId !== 'string' || !rec.clientId.trim()) {
    throw new AuthStoreError(
      'INVALID_RECORD',
      `Credential record for "${origin}" is missing clientId.`,
    );
  }
  if (typeof rec.accessToken !== 'string' || !rec.accessToken.trim()) {
    throw new AuthStoreError(
      'INVALID_RECORD',
      `Credential record for "${origin}" is missing accessToken.`,
    );
  }
  if (typeof rec.refreshToken !== 'string' || !rec.refreshToken.trim()) {
    throw new AuthStoreError(
      'INVALID_RECORD',
      `Credential record for "${origin}" is missing refreshToken.`,
    );
  }
  if (typeof rec.expiresAt !== 'number' || !Number.isFinite(rec.expiresAt)) {
    throw new AuthStoreError(
      'INVALID_RECORD',
      `Credential record for "${origin}" has invalid expiresAt.`,
    );
  }
  if (typeof rec.scope !== 'string') {
    throw new AuthStoreError(
      'INVALID_RECORD',
      `Credential record for "${origin}" has invalid scope.`,
    );
  }
  if (typeof rec.updatedAt !== 'string' || !rec.updatedAt.trim()) {
    throw new AuthStoreError(
      'INVALID_RECORD',
      `Credential record for "${origin}" is missing updatedAt.`,
    );
  }

  const tokenEndpoint = validateSameOriginEndpoint(rec.tokenEndpoint, origin, 'tokenEndpoint');
  const revocationEndpoint =
    rec.revocationEndpoint !== undefined
      ? validateSameOriginEndpoint(rec.revocationEndpoint, origin, 'revocationEndpoint')
      : undefined;

  return {
    origin,
    resource: expectedResource,
    clientId: rec.clientId.trim(),
    tokenEndpoint,
    ...(revocationEndpoint ? { revocationEndpoint } : {}),
    accessToken: rec.accessToken.trim(),
    refreshToken: rec.refreshToken.trim(),
    expiresAt: rec.expiresAt,
    scope: rec.scope,
    updatedAt: rec.updatedAt.trim(),
  };
}

/**
 * Resolves the credential store path:
 * 1. `DOORKING_MCP_CREDENTIALS_FILE` (resolved against cwd; `~` is taken literally)
 * 2. Windows: `${APPDATA || ~/AppData/Roaming}/doorking-mcp/credentials.json`
 * 3. POSIX: `${absolute XDG_CONFIG_HOME || ~/.config}/doorking-mcp/credentials.json`
 */
export function defaultCredentialsPath(
  env: NodeJS.ProcessEnv = process.env,
  platform: NodeJS.Platform = process.platform,
  homeDir: string = os.homedir(),
): string {
  const explicit = (env.DOORKING_MCP_CREDENTIALS_FILE || '').trim();
  if (explicit) {
    return path.resolve(explicit);
  }
  if (platform === 'win32') {
    const appData = (env.APPDATA || '').trim();
    const base = appData || path.join(homeDir, 'AppData', 'Roaming');
    return path.join(base, 'doorking-mcp', 'credentials.json');
  }
  const xdg = (env.XDG_CONFIG_HOME || '').trim();
  const base = xdg && path.isAbsolute(xdg) ? xdg : path.join(homeDir, '.config');
  return path.join(base, 'doorking-mcp', 'credentials.json');
}

/** Returns the sibling SQLite lock database path for a given credentials file path. */
export function credentialsLockPath(credentialsPath: string): string {
  return `${credentialsPath}.lock.sqlite`;
}

function assertSecureRegularFile(filePath: string, label: string): fs.Stats {
  // eslint-disable-next-line security/detect-non-literal-fs-filename -- Validated user-configured credential/lock store path.
  const st = fs.lstatSync(filePath);
  if (!st.isFile()) {
    throw new AuthStoreError(
      'UNSAFE_FILE_TYPE',
      `${label} "${filePath}" must be a regular file (symlinks and directories are refused).`,
    );
  }
  if (process.platform !== 'win32' && (st.mode & 0o077) !== 0) {
    const modeOctal = (st.mode & 0o777).toString(8).padStart(3, '0');
    throw new AuthStoreError(
      'INSECURE_PERMISSIONS',
      `${label} "${filePath}" has insecure permissions (${modeOctal}); run: chmod 600 "${filePath}"`,
    );
  }
  return st;
}

function isErrnoCode(err: unknown, code: string): boolean {
  return Boolean(err && typeof err === 'object' && 'code' in err && err.code === code);
}

/**
 * Reads and validates the credential store file. Returns an empty v1 store if the file does not exist.
 * Fails closed on symlinks, insecure POSIX permissions (`mode & 0o077 !== 0`), or malformed/cross-origin records.
 */
export function readCredentialStore(
  credentialsPath: string = defaultCredentialsPath(),
): CredentialStoreFile {
  try {
    assertSecureRegularFile(credentialsPath, 'Credentials file');
  } catch (err) {
    if (isErrnoCode(err, 'ENOENT')) {
      return { version: 1, origins: {} };
    }
    throw err;
  }

  // eslint-disable-next-line security/detect-non-literal-fs-filename -- Validated regular 0600 credential store path.
  const text = fs.readFileSync(credentialsPath, 'utf8');
  let parsed: unknown;
  try {
    parsed = JSON.parse(text) as unknown;
  } catch {
    throw new AuthStoreError(
      'CORRUPT_STORE',
      `Credentials file "${credentialsPath}" is not valid JSON.`,
    );
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new AuthStoreError(
      'CORRUPT_STORE',
      `Credentials file "${credentialsPath}" must be a JSON object.`,
    );
  }
  const obj = parsed as Record<string, unknown>;
  if (
    obj.version !== 1 ||
    !obj.origins ||
    typeof obj.origins !== 'object' ||
    Array.isArray(obj.origins)
  ) {
    throw new AuthStoreError(
      'CORRUPT_STORE',
      `Credentials file "${credentialsPath}" has unsupported schema version or origins map.`,
    );
  }
  return {
    version: 1,
    origins: validateOriginsMap(obj.origins as Record<string, unknown>),
  };
}

function validateOriginsMap(
  rawOrigins: Record<string, unknown>,
): Record<string, StoredOAuthOriginRecord> {
  const validated: Record<string, StoredOAuthOriginRecord> = {};
  for (const [key, value] of Object.entries(rawOrigins)) {
    validated[key] = validateStoredRecord(key, value);
  }
  return validated;
}

/** Reads a single validated origin record from the credential store, or returns `null` if absent. */
export function getOriginCredential(
  origin: string,
  credentialsPath: string = defaultCredentialsPath(),
): StoredOAuthOriginRecord | null {
  const normalized = normalizeOrigin(origin);
  const store = readCredentialStore(credentialsPath);
  return store.origins[normalized] ?? null;
}

function writeStoreAtomic(credentialsPath: string, data: CredentialStoreFile): void {
  const validated: CredentialStoreFile = {
    version: 1,
    origins: validateOriginsMap(data.origins),
  };
  const dir = path.dirname(credentialsPath);
  const tmpName = `.credentials.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`;
  const tmpPath = path.join(dir, tmpName);
  const payload = `${JSON.stringify(validated, null, 2)}\n`;

  const flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL;
  // eslint-disable-next-line security/detect-non-literal-fs-filename -- Atomic exclusive temp sibling in credential directory.
  const fd = fs.openSync(tmpPath, flags, 0o600);
  let closed = false;
  try {
    // eslint-disable-next-line security/detect-non-literal-fs-filename -- Numeric file descriptor from exclusive temp openSync.
    fs.writeFileSync(fd, payload, 'utf8');
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    closed = true;
    // eslint-disable-next-line security/detect-non-literal-fs-filename -- Atomic rename over target credential store path.
    fs.renameSync(tmpPath, credentialsPath);
  } catch (err) {
    if (!closed) {
      try {
        fs.closeSync(fd);
      } catch {
        // Ignore close errors during cleanup.
      }
    }
    try {
      // eslint-disable-next-line security/detect-non-literal-fs-filename -- Removes failed atomic temp file.
      fs.unlinkSync(tmpPath);
    } catch {
      // Ignore cleanup errors.
    }
    throw err;
  }
}

function ensureLockFile(credentialsPath: string): string {
  const dir = path.dirname(credentialsPath);
  // eslint-disable-next-line security/detect-non-literal-fs-filename -- Ensures credential store directory exists before lock creation.
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });

  const lockPath = credentialsLockPath(credentialsPath);
  const flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL;
  try {
    // Never open an existing lock file via fs (closing it on POSIX can drop SQLite fcntl locks).
    // O_CREAT | O_EXCL atomically creates it with 0600 if absent or fails with EEXIST without opening.
    // eslint-disable-next-line security/detect-non-literal-fs-filename -- Exclusive lock file pre-creation with 0600 mode.
    const fd = fs.openSync(lockPath, flags, 0o600);
    fs.closeSync(fd);
  } catch (err) {
    if (!isErrnoCode(err, 'EEXIST')) {
      throw err;
    }
  }
  assertSecureRegularFile(lockPath, 'Credential lock file');
  return lockPath;
}

function isSqliteBusyError(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false;
  const rec = err as { errcode?: unknown; code?: unknown; message?: unknown };
  if (rec.errcode === 5 || rec.errcode === 6) return true;
  const msg = typeof rec.message === 'string' ? rec.message : '';
  return rec.code === 'ERR_SQLITE_ERROR' && /locked|busy/i.test(msg);
}

function abortableDelay(ms: number, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) {
    return Promise.reject(
      new AuthStoreError('LOCK_ABORTED', 'Aborted while waiting for credential store lock.'),
    );
  }
  const { promise, resolve, reject } = Promise.withResolvers<void>();
  const onAbort = (): void => {
    clearTimeout(timer);
    reject(new AuthStoreError('LOCK_ABORTED', 'Aborted while waiting for credential store lock.'));
  };
  const timer = setTimeout(() => {
    signal?.removeEventListener('abort', onAbort);
    resolve();
  }, ms);
  signal?.addEventListener('abort', onAbort, { once: true });
  return promise;
}

/**
 * Executes a transactional credential-store operation under an OS-released `node:sqlite`
 * `BEGIN IMMEDIATE` lock (`<credentialsPath>.lock.sqlite`, rollback journal mode).
 *
 * The kernel automatically releases the lock if a holder dies (including `SIGKILL`);
 * there is zero age-based lock stealing. Waiters retry asynchronously with 50–200ms jittered
 * backoff up to `timeoutMs` (default 25s).
 */
export async function updateStore<T>(
  credentialsPath: string,
  fn: (ctx: UpdateStoreContext) => Promise<T> | T,
  opts: UpdateStoreOptions = {},
): Promise<T> {
  const timeoutMs = opts.timeoutMs ?? DEFAULT_LOCK_TIMEOUT_MS;
  const lockPath = ensureLockFile(credentialsPath);
  const db = new DatabaseSync(lockPath, { timeout: 0 });
  let locked = false;

  try {
    const deadline = Date.now() + timeoutMs;
    while (!locked) {
      if (opts.signal?.aborted) {
        throw new AuthStoreError(
          'LOCK_ABORTED',
          'Aborted while waiting for credential store lock.',
        );
      }
      try {
        db.exec('BEGIN IMMEDIATE');
        locked = true;
      } catch (err) {
        if (!isSqliteBusyError(err)) {
          throw err;
        }
        const remaining = deadline - Date.now();
        if (remaining <= 0) {
          throw new AuthStoreError(
            'LOCK_TIMEOUT',
            `Timed out waiting for credential store lock "${lockPath}".`,
          );
        }
        const jitterMs =
          LOCK_RETRY_MIN_MS + crypto.randomInt(LOCK_RETRY_MAX_MS - LOCK_RETRY_MIN_MS + 1);
        await abortableDelay(Math.min(jitterMs, remaining), opts.signal);
      }
    }

    const store = readCredentialStore(credentialsPath);
    const save = (next: CredentialStoreFile): void => {
      writeStoreAtomic(credentialsPath, next);
    };
    const result = await fn({ store, save });
    db.exec('COMMIT');
    locked = false;
    return result;
  } finally {
    if (locked) {
      try {
        db.exec('ROLLBACK');
      } catch {
        // Ignore rollback failure during cleanup.
      }
    }
    db.close();
  }
}
