import assert from 'node:assert';
import { spawn, type ChildProcess } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  AuthStoreError,
  credentialsLockPath,
  defaultCredentialsPath,
  getOriginCredential,
  normalizeOrigin,
  readCredentialStore,
  updateStore,
  type StoredOAuthOriginRecord,
} from '../src/auth-store.ts';
import { runCli } from '../src/cli.ts';
import { DoorkingApiClient, DoorkingApiError } from '../src/client.ts';
import { validateStdioDestination } from '../src/config.ts';
import {
  discoverOAuthServer,
  MCP_DEVICE_GRANT_TYPE,
  OAuthFlowError,
  resolveLiveOAuthSession,
  runDeviceCodeFlow,
  runLoopbackPkceFlow,
  shouldUseDeviceFlow,
} from '../src/oauth-client.ts';
import { createDoorkingMcpServer } from '../src/server.ts';
import {
  OAuthCredentialsChangedError,
  OAuthReauthRequiredError,
  OAuthRefreshError,
  OAuthRefreshRetryableError,
  OAuthTokenProvider,
  StaticTokenProvider,
} from '../src/token-provider.ts';
import { deriveMcpPolicy } from '../src/tools/common.ts';
import { createMcpTestClient, withMockApiServer } from './helpers/harness.ts';

function makeTempDir(prefix = 'doorking-mcp-test-'): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function makeRecord(
  origin: string,
  overrides: Partial<StoredOAuthOriginRecord> = {},
): StoredOAuthOriginRecord {
  const norm = normalizeOrigin(origin);
  return {
    origin: norm,
    resource: `${norm}/mcp`,
    clientId: 'dkc_client_initial',
    tokenEndpoint: `${norm}/token`,
    revocationEndpoint: `${norm}/revoke`,
    accessToken: 'dkm_access_initial',
    refreshToken: 'dkr_refresh_initial',
    expiresAt: Date.now() + 3600_000,
    scope: 'doorking:read doorking:portal',
    updatedAt: new Date().toISOString(),
    ...overrides,
  };
}

function waitForLine(child: ChildProcess, match: RegExp, timeoutMs = 10_000): Promise<string> {
  const { promise, resolve, reject } = Promise.withResolvers<string>();
  let buf = '';
  const timer = setTimeout(() => {
    reject(new Error(`Timed out waiting for line ${String(match)}; got:\n${buf}`));
  }, timeoutMs);
  timer.unref();
  const onData = (chunk: Buffer): void => {
    buf += chunk.toString('utf8');
    const lines = buf.split(/\r?\n/);
    for (const line of lines) {
      if (match.test(line)) {
        clearTimeout(timer);
        child.stdout?.off('data', onData);
        child.stderr?.off('data', onData);
        resolve(line);
        return;
      }
    }
  };
  child.stdout?.on('data', onData);
  child.stderr?.on('data', onData);
  child.once('exit', (code, signal) => {
    clearTimeout(timer);
    reject(
      new Error(
        `Child exited (${String(code)}/${String(signal)}) before matching ${String(match)}; got:\n${buf}`,
      ),
    );
  });
  return promise;
}

function waitForExit(
  child: ChildProcess,
  timeoutMs = 10_000,
): Promise<{ code: number | null; signal: NodeJS.Signals | null }> {
  if (child.exitCode !== null || child.signalCode !== null) {
    return Promise.resolve({ code: child.exitCode, signal: child.signalCode });
  }
  const { promise, resolve, reject } = Promise.withResolvers<{
    code: number | null;
    signal: NodeJS.Signals | null;
  }>();
  const timer = setTimeout(() => {
    reject(new Error('Timed out waiting for child process exit'));
  }, timeoutMs);
  timer.unref();
  child.once('exit', (code, signal) => {
    clearTimeout(timer);
    resolve({ code, signal });
  });
  return promise;
}

function trackChild<T extends ChildProcess>(t: { after: (fn: () => void) => void }, child: T): T {
  t.after(() => {
    if (child.exitCode === null && child.signalCode === null) {
      child.kill('SIGKILL');
    }
  });
  return child;
}

test('defaultCredentialsPath enforces exact precedence across override, Windows APPDATA, and POSIX XDG', () => {
  const cwd = process.cwd();
  assert.strictEqual(
    defaultCredentialsPath(
      { DOORKING_MCP_CREDENTIALS_FILE: 'rel/store.json', XDG_CONFIG_HOME: '/ignored' },
      'linux',
      '/home/alice',
    ),
    path.resolve(cwd, 'rel/store.json'),
  );
  // Tilde is taken literally (no home expansion).
  assert.strictEqual(
    defaultCredentialsPath(
      { DOORKING_MCP_CREDENTIALS_FILE: '~/literal-tilde.json' },
      'linux',
      '/home/alice',
    ),
    path.resolve(cwd, '~/literal-tilde.json'),
  );
  // Windows APPDATA and fallback.
  assert.strictEqual(
    defaultCredentialsPath({ APPDATA: 'C:\\CustomRoaming' }, 'win32', 'C:\\Users\\alice'),
    path.join('C:\\CustomRoaming', 'doorking-mcp', 'credentials.json'),
  );
  assert.strictEqual(
    defaultCredentialsPath({}, 'win32', 'C:\\Users\\alice'),
    path.join('C:\\Users\\alice', 'AppData', 'Roaming', 'doorking-mcp', 'credentials.json'),
  );
  // POSIX absolute XDG_CONFIG_HOME honored; relative XDG_CONFIG_HOME ignored per XDG spec.
  assert.strictEqual(
    defaultCredentialsPath({ XDG_CONFIG_HOME: '/xdg/cfg' }, 'linux', '/home/alice'),
    path.join('/xdg/cfg', 'doorking-mcp', 'credentials.json'),
  );
  assert.strictEqual(
    defaultCredentialsPath({ XDG_CONFIG_HOME: 'relative/xdg' }, 'linux', '/home/alice'),
    path.join('/home/alice', '.config', 'doorking-mcp', 'credentials.json'),
  );
});

test('AuthStore creates missing directory on first write, enforces 0600, rejects symlinks/insecure modes, and validates records', async () => {
  const dir = makeTempDir();
  try {
    const credsPath = path.join(dir, 'nested', 'doorking-mcp', 'credentials.json');
    const origin = 'https://gate.example.com';
    const rec = makeRecord(origin);

    // First write creates missing directory (0700), lock file (0600), and credentials file (0600).
    await updateStore(credsPath, ({ save }) => {
      save({ version: 1, origins: { [origin]: rec } });
    });

    const loaded = getOriginCredential(origin, credsPath);
    assert.deepStrictEqual(loaded, rec);

    if (process.platform !== 'win32') {
      assert.strictEqual(fs.lstatSync(credsPath).mode & 0o777, 0o600);
      assert.strictEqual(fs.lstatSync(credentialsLockPath(credsPath)).mode & 0o777, 0o600);

      // Insecure credentials permissions (0644) fail closed on read.
      fs.chmodSync(credsPath, 0o644);
      assert.throws(
        () => readCredentialStore(credsPath),
        (err: unknown) => err instanceof AuthStoreError && err.code === 'INSECURE_PERMISSIONS',
      );
      fs.chmodSync(credsPath, 0o600);

      // Insecure lock permissions (0644) fail closed on updateStore.
      fs.chmodSync(credentialsLockPath(credsPath), 0o644);
      await assert.rejects(
        () => updateStore(credsPath, () => undefined),
        (err: unknown) => err instanceof AuthStoreError && err.code === 'INSECURE_PERMISSIONS',
      );
      fs.chmodSync(credentialsLockPath(credsPath), 0o600);
    }

    // Lock path that is a symlink fails closed.
    const symlinkDir = path.join(dir, 'sym-lock-case');
    fs.mkdirSync(symlinkDir, { recursive: true });
    const symCreds = path.join(symlinkDir, 'credentials.json');
    const decoyTarget = path.join(symlinkDir, 'decoy.txt');
    fs.writeFileSync(decoyTarget, 'x', { mode: 0o600 });
    fs.symlinkSync(decoyTarget, credentialsLockPath(symCreds));
    await assert.rejects(
      () => updateStore(symCreds, () => undefined),
      (err: unknown) => err instanceof AuthStoreError && err.code === 'UNSAFE_FILE_TYPE',
    );

    // Symlink credentials file fails closed.
    const symStorePath = path.join(symlinkDir, 'linked.json');
    fs.symlinkSync(credsPath, symStorePath);
    assert.throws(
      () => readCredentialStore(symStorePath),
      (err: unknown) => err instanceof AuthStoreError && err.code === 'UNSAFE_FILE_TYPE',
    );

    // Stored-record URL/origin validation rejects cross-origin endpoint and mismatched resource.
    const badCrossOrigin = path.join(dir, 'bad-origin.json');
    fs.writeFileSync(
      badCrossOrigin,
      JSON.stringify({
        version: 1,
        origins: {
          [origin]: { ...rec, tokenEndpoint: 'https://evil.example.com/token' },
        },
      }),
      { mode: 0o600 },
    );
    assert.throws(
      () => readCredentialStore(badCrossOrigin),
      (err: unknown) => err instanceof AuthStoreError && err.code === 'INVALID_RECORD',
    );

    const badResource = path.join(dir, 'bad-resource.json');
    fs.writeFileSync(
      badResource,
      JSON.stringify({
        version: 1,
        origins: {
          [origin]: { ...rec, resource: `${origin}/wrong` },
        },
      }),
      { mode: 0o600 },
    );
    assert.throws(
      () => readCredentialStore(badResource),
      (err: unknown) => err instanceof AuthStoreError && err.code === 'INVALID_RECORD',
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('OAuthTokenProvider coalesces 10 concurrent refreshes, obeys disk adoption rules, and handles errors', async () => {
  const dir = makeTempDir();
  try {
    const credsPath = path.join(dir, 'credentials.json');
    let tokenCalls = 0;
    let revokeCalls = 0;
    let refreshMode: 'ok' | 'invalid_grant' | '429' | '503' | '400_other' | 'timeout' = 'ok';
    let expectedRefresh = 'dkr_refresh_initial';

    await withMockApiServer(
      (req, res) => {
        const chunks: Buffer[] = [];
        req.on('data', (c: Buffer) => chunks.push(c));
        req.on('end', () => {
          const body = new URLSearchParams(Buffer.concat(chunks).toString('utf8'));
          if (req.url === '/revoke') {
            revokeCalls += 1;
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end('{}');
            return;
          }
          if (req.url === '/token') {
            tokenCalls += 1;
            if (refreshMode === 'timeout') {
              // Deliberately leave open until client AbortSignal fires.
              return;
            }
            if (refreshMode === '429') {
              res.writeHead(429, { 'Content-Type': 'application/json' });
              res.end(JSON.stringify({ error: 'temporarily_unavailable' }));
              return;
            }
            if (refreshMode === '503') {
              res.writeHead(503, { 'Content-Type': 'application/json' });
              res.end(JSON.stringify({ error: 'server_error' }));
              return;
            }
            if (refreshMode === '400_other') {
              res.writeHead(400, { 'Content-Type': 'application/json' });
              res.end(JSON.stringify({ error: 'invalid_client', error_description: 'bad client' }));
              return;
            }
            if (refreshMode === 'invalid_grant' || body.get('refresh_token') !== expectedRefresh) {
              res.writeHead(400, { 'Content-Type': 'application/json' });
              res.end(JSON.stringify({ error: 'invalid_grant' }));
              return;
            }
            expectedRefresh = `dkr_rotated_${tokenCalls}`;
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(
              JSON.stringify({
                access_token: `dkm_fresh_${tokenCalls}`,
                refresh_token: expectedRefresh,
                expires_in: 3600,
                scope: 'doorking:read doorking:portal',
              }),
            );
            return;
          }
          res.writeHead(404);
          res.end();
        });
      },
      async ({ url }) => {
        const origin = normalizeOrigin(url);
        const expired = makeRecord(origin, { expiresAt: Date.now() - 1_000 });
        await updateStore(credsPath, ({ save }) => {
          save({ version: 1, origins: { [origin]: expired } });
        });

        // 1. Single-flight: 10 concurrent getToken() calls issue exactly 1 POST /token.
        const provider = new OAuthTokenProvider({
          origin,
          credentialsPath: credsPath,
          initialRecord: expired,
          refreshTimeoutMs: 500,
        });
        const results = await Promise.all(Array.from({ length: 10 }, () => provider.getToken()));
        assert.strictEqual(tokenCalls, 1);
        assert.ok(results.every((t) => t === 'dkm_fresh_1'));

        // 2. Disk adoption: fresh disk token (!== failedToken) adopted with 0 extra POSTs.
        const peer = new OAuthTokenProvider({
          origin,
          credentialsPath: credsPath,
          initialRecord: expired,
        });
        const adopted = await peer.getToken();
        assert.strictEqual(adopted, 'dkm_fresh_1');
        assert.strictEqual(tokenCalls, 1);

        // 3. Disk token equal to failedToken is NOT adopted -> triggers refresh using disk's latest dkr_.
        const refreshed = await peer.getToken({ forceRefresh: true, failedToken: 'dkm_fresh_1' });
        assert.strictEqual(refreshed, 'dkm_fresh_2');
        assert.strictEqual(tokenCalls, 2);

        // 4. Transient 429, 503, and timeout keep the stored record unchanged.
        for (const mode of ['429', '503', 'timeout'] as const) {
          refreshMode = mode;
          await assert.rejects(
            () => provider.getToken({ forceRefresh: true, failedToken: 'dkm_fresh_2' }),
            (err: unknown) => err instanceof OAuthRefreshRetryableError && err.retryable === true,
          );
          assert.strictEqual(getOriginCredential(origin, credsPath)?.refreshToken, expectedRefresh);
        }

        // 5. Other 4xx keeps the record and throws non-retryable OAuthRefreshError naming the code.
        refreshMode = '400_other';
        await assert.rejects(
          () => provider.getToken({ forceRefresh: true, failedToken: 'dkm_fresh_2' }),
          (err: unknown) =>
            err instanceof OAuthRefreshError &&
            err.oauthError === 'invalid_client' &&
            err.retryable === false,
        );
        assert.strictEqual(getOriginCredential(origin, credsPath)?.refreshToken, expectedRefresh);

        // 6. clientId mismatch throws OAuthCredentialsChangedError without calling POST /token.
        const callsBeforeMismatch = tokenCalls;
        await updateStore(credsPath, ({ store, save }) => {
          const cur = store.origins[origin];
          if (cur) {
            save({
              version: 1,
              origins: { ...store.origins, [origin]: { ...cur, clientId: 'dkc_different' } },
            });
          }
        });
        await assert.rejects(
          () => provider.getToken({ forceRefresh: true, failedToken: 'dkm_fresh_2' }),
          (err: unknown) => err instanceof OAuthCredentialsChangedError,
        );
        assert.strictEqual(tokenCalls, callsBeforeMismatch);

        // Restore original clientId, then test invalid_grant compare-and-clear + post-unlock revoke.
        await updateStore(credsPath, ({ store, save }) => {
          const cur = store.origins[origin];
          if (cur) {
            save({
              version: 1,
              origins: { ...store.origins, [origin]: { ...cur, clientId: 'dkc_client_initial' } },
            });
          }
        });
        refreshMode = 'invalid_grant';
        await assert.rejects(
          () => provider.getToken({ forceRefresh: true, failedToken: 'dkm_fresh_2' }),
          (err: unknown) => err instanceof OAuthReauthRequiredError,
        );
        assert.strictEqual(getOriginCredential(origin, credsPath), null);
        assert.strictEqual(revokeCalls, 1);
      },
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('Real multi-process SQLite lock: SIGKILL recovery, delayed holder (no theft), concurrent origins, logout race, interrupted rotation, and SIGTERM refresh save', async (t) => {
  const dir = makeTempDir();
  const helperScript = path.join(dir, 'worker.mjs');
  const authStoreUrl = new URL('../src/auth-store.ts', import.meta.url).href;
  const tokenProviderUrl = new URL('../src/token-provider.ts', import.meta.url).href;

  fs.writeFileSync(
    helperScript,
    `
import { updateStore, getOriginCredential } from ${JSON.stringify(authStoreUrl)};
import { OAuthTokenProvider } from ${JSON.stringify(tokenProviderUrl)};

const mode = process.argv[2];
const credsPath = process.argv[3];
const origin = process.argv[4];

if (mode === 'hold-until-kill') {
  await updateStore(credsPath, async () => {
    const { promise, resolve } = Promise.withResolvers();
    setInterval(() => {
      void resolve;
    }, 1000);
    process.stdout.write('LOCK_HELD\\n');
    await promise;
  });
} else if (mode === 'hold-and-write') {
  const ms = Number(process.argv[5] || '350');
  const tag = process.argv[6] || 'holder';
  await updateStore(credsPath, async ({ store, save }) => {
    process.stdout.write('LOCK_HELD\\n');
    await new Promise((r) => setTimeout(r, ms));
    const cur = store.origins[origin];
    save({ version: 1, origins: { ...store.origins, [origin]: { ...cur, scope: tag } } });
  });
  process.stdout.write('DONE\\n');
} else if (mode === 'refresh-once') {
  const rec = getOriginCredential(origin, credsPath);
  const provider = new OAuthTokenProvider({ origin, credentialsPath: credsPath, initialRecord: rec });
  const tok = await provider.getToken({ forceRefresh: true });
  process.stdout.write('TOKEN:' + tok + '\\n');
} else if (mode === 'refresh-sigterm') {
  const rec = getOriginCredential(origin, credsPath);
  const provider = new OAuthTokenProvider({ origin, credentialsPath: credsPath, initialRecord: rec });
  process.on('SIGTERM', () => {
    void provider.beginShutdown().then(() => {
      process.stdout.write('SHUTDOWN_COMPLETE\\n');
      process.exit(0);
    });
  });
  const tok = await provider.getToken({ forceRefresh: true });
  process.stdout.write('TOKEN:' + tok + '\\n');
}
`,
  );

  try {
    const credsPath = path.join(dir, 'credentials.json');
    const originA = 'https://a.example.com';
    const originB = 'https://b.example.com';
    await updateStore(credsPath, ({ save }) => {
      save({
        version: 1,
        origins: { [originA]: makeRecord(originA), [originB]: makeRecord(originB) },
      });
    });

    // 1. SIGKILL of live lock holder releases SQLite lock immediately via OS kernel.
    const holder = trackChild(
      t,
      spawn(process.execPath, [helperScript, 'hold-until-kill', credsPath, originA], {
        stdio: ['ignore', 'pipe', 'pipe'],
      }),
    );
    await waitForLine(holder, /^LOCK_HELD$/);

    let acquiredAt = 0;
    const waiterPromise = updateStore(credsPath, ({ store, save }) => {
      acquiredAt = Date.now();
      const cur = store.origins[originA];
      assert.ok(cur);
      save({
        version: 1,
        origins: { ...store.origins, [originA]: { ...cur, scope: 'after-kill' } },
      });
    });

    // Deliberate real-clock pause while child holds OS SQLite lock before SIGKILL.
    await new Promise((r) => setTimeout(r, 150));
    assert.strictEqual(holder.exitCode, null, 'Holder child must still be alive before SIGKILL');
    assert.strictEqual(acquiredAt, 0, 'Waiter must not steal lock while holder is alive');
    holder.kill('SIGKILL');
    await waitForExit(holder);
    await waiterPromise;
    assert.ok(acquiredAt > 0);
    assert.strictEqual(getOriginCredential(originA, credsPath)?.scope, 'after-kill');

    // 2. Delayed lock holder (350ms) is never stolen; second writer strictly sees first writer's value.
    const slow = trackChild(
      t,
      spawn(
        process.execPath,
        [helperScript, 'hold-and-write', credsPath, originA, '350', 'from-slow'],
        { stdio: ['ignore', 'pipe', 'pipe'] },
      ),
    );
    await waitForLine(slow, /^LOCK_HELD$/);
    let observedScope = '';
    await updateStore(credsPath, ({ store, save }) => {
      observedScope = store.origins[originA]?.scope ?? '';
      const cur = store.origins[originA];
      assert.ok(cur);
      save({
        version: 1,
        origins: { ...store.origins, [originA]: { ...cur, scope: 'from-second' } },
      });
    });
    await waitForExit(slow);
    assert.strictEqual(observedScope, 'from-slow');
    assert.strictEqual(getOriginCredential(originA, credsPath)?.scope, 'from-second');

    // 3. Concurrent login (origin B) + refresh (origin A) across two processes preserve both origins.
    let grantAlive = true;
    let activeRefreshToken = 'dkr_server_1';
    const grantClientId = 'dkc_client_initial';
    const issuedRefreshTokens = new Set<string>([
      'dkr_server_1',
      'dkr_stale_before_save',
      'dkr_stale_before_login',
      'dkr_sigterm_start',
    ]);
    const refreshRequests: Array<{ clientId: string; refreshToken: string }> = [];
    const revokeRequests: Array<{ clientId: string; token: string }> = [];
    const tokenGate: {
      holdResponse: (() => void) | null;
      onArrived: (() => void) | null;
    } = { holdResponse: null, onArrived: null };
    const releaseHeldTokenResponse = (): void => {
      const fn = tokenGate.holdResponse;
      tokenGate.holdResponse = null;
      fn?.();
    };

    await withMockApiServer(
      (req, res) => {
        const chunks: Buffer[] = [];
        req.on('data', (c: Buffer) => chunks.push(c));
        req.on('end', () => {
          const raw = Buffer.concat(chunks).toString('utf8');
          const body = new URLSearchParams(raw);
          const host = req.headers.host || '127.0.0.1';
          const origin = `http://${host}`;
          if (req.url === '/.well-known/oauth-authorization-server') {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(
              JSON.stringify({
                issuer: origin,
                device_authorization_endpoint: `${origin}/oauth/device_authorization`,
                token_endpoint: `${origin}/token`,
                registration_endpoint: `${origin}/register`,
                revocation_endpoint: `${origin}/revoke`,
                grant_types_supported: [MCP_DEVICE_GRANT_TYPE, 'refresh_token'],
              }),
            );
            return;
          }
          if (req.url === '/register') {
            res.writeHead(201, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ client_id: 'dkc_replacement' }));
            return;
          }
          if (req.url === '/oauth/device_authorization') {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(
              JSON.stringify({
                device_code: 'dev_repl_1',
                user_code: 'BCDF-REPL',
                verification_uri: `${origin}/oauth/device`,
                expires_in: 600,
                interval: 5,
              }),
            );
            return;
          }
          if (req.url === '/revoke') {
            const clientId = body.get('client_id') || '';
            const token = body.get('token') || '';
            revokeRequests.push({ clientId, token });
            if (clientId === grantClientId && issuedRefreshTokens.has(token)) {
              grantAlive = false;
            }
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end('{}');
            return;
          }
          if (req.url === '/token') {
            if (body.get('grant_type') === MCP_DEVICE_GRANT_TYPE) {
              res.writeHead(200, { 'Content-Type': 'application/json' });
              res.end(
                JSON.stringify({
                  access_token: 'dkm_replacement',
                  refresh_token: 'dkr_replacement',
                  expires_in: 3600,
                  scope: 'doorking:read doorking:portal',
                }),
              );
              return;
            }
            const clientId = body.get('client_id') || '';
            const sent = body.get('refresh_token') || '';
            refreshRequests.push({ clientId, refreshToken: sent });
            if (!grantAlive || clientId !== grantClientId || sent !== activeRefreshToken) {
              res.writeHead(400, { 'Content-Type': 'application/json' });
              res.end(JSON.stringify({ error: 'invalid_grant' }));
              return;
            }
            const nextRefresh = `${activeRefreshToken}_next`;
            activeRefreshToken = nextRefresh;
            issuedRefreshTokens.add(nextRefresh);
            const sendOk = (): void => {
              res.writeHead(200, { 'Content-Type': 'application/json' });
              res.end(
                JSON.stringify({
                  access_token: `dkm_for_${nextRefresh}`,
                  refresh_token: nextRefresh,
                  expires_in: 3600,
                  scope: 'doorking:read doorking:portal',
                }),
              );
            };
            if (tokenGate.onArrived) {
              const notify = tokenGate.onArrived;
              tokenGate.onArrived = null;
              tokenGate.holdResponse = sendOk;
              notify();
              return;
            }
            sendOk();
            return;
          }
          res.writeHead(404);
          res.end();
        });
      },
      async ({ url }) => {
        const localOrigin = normalizeOrigin(url);
        const liveStorePath = path.join(dir, 'live-creds.json');
        await updateStore(liveStorePath, ({ save }) => {
          save({
            version: 1,
            origins: {
              [localOrigin]: makeRecord(localOrigin, {
                refreshToken: activeRefreshToken,
                expiresAt: Date.now() - 1_000,
              }),
            },
          });
        });

        // 3a. Real overlapping race: hold child's refresh HTTP response so child holds the SQLite
        //     lock while parent runs real `runCli(['login', ...])` against a second mock server (B-7/C-3).
        const secondTokenRequests: Array<{
          grantType: string;
          clientId: string;
          deviceCode: string;
        }> = [];
        let secondRevokeCount = 0;
        const secondTokenAnswered = Promise.withResolvers<void>();
        await withMockApiServer(
          (req2, res2) => {
            const chunks2: Buffer[] = [];
            req2.on('data', (c: Buffer) => chunks2.push(c));
            req2.on('end', () => {
              const raw2 = Buffer.concat(chunks2).toString('utf8');
              const host2 = req2.headers.host || '127.0.0.1';
              const orig2 = `http://${host2}`;
              if (req2.url === '/.well-known/oauth-authorization-server') {
                res2.writeHead(200, { 'Content-Type': 'application/json' });
                res2.end(
                  JSON.stringify({
                    issuer: orig2,
                    device_authorization_endpoint: `${orig2}/oauth/device_authorization`,
                    token_endpoint: `${orig2}/token`,
                    registration_endpoint: `${orig2}/register`,
                    revocation_endpoint: `${orig2}/revoke`,
                    grant_types_supported: [MCP_DEVICE_GRANT_TYPE, 'refresh_token'],
                  }),
                );
                return;
              }
              if (req2.url === '/register') {
                res2.writeHead(201, { 'Content-Type': 'application/json' });
                res2.end(JSON.stringify({ client_id: 'dkc_origin2' }));
                return;
              }
              if (req2.url === '/oauth/device_authorization') {
                res2.writeHead(200, { 'Content-Type': 'application/json' });
                res2.end(
                  JSON.stringify({
                    device_code: 'dev_orig2',
                    user_code: 'BCDF-ORIG',
                    verification_uri: `${orig2}/oauth/device`,
                    expires_in: 600,
                    interval: 5,
                  }),
                );
                return;
              }
              if (req2.url === '/revoke') {
                secondRevokeCount += 1;
                res2.writeHead(200, { 'Content-Type': 'application/json' });
                res2.end('{}');
                return;
              }
              if (req2.url === '/token') {
                const form2 = new URLSearchParams(raw2);
                secondTokenRequests.push({
                  grantType: form2.get('grant_type') || '',
                  clientId: form2.get('client_id') || '',
                  deviceCode: form2.get('device_code') || '',
                });
                res2.writeHead(200, { 'Content-Type': 'application/json' });
                res2.end(
                  JSON.stringify({
                    access_token: 'dkm_orig2',
                    refresh_token: 'dkr_orig2',
                    expires_in: 3600,
                    scope: 'doorking:read',
                  }),
                );
                secondTokenAnswered.resolve();
                return;
              }
              res2.writeHead(404);
              res2.end();
            });
          },
          async ({ url: url2 }) => {
            const secondOrigin = normalizeOrigin(url2);
            const refreshCountBefore = refreshRequests.length;
            const revokeCountBefore = revokeRequests.length;
            const overlapArrived = Promise.withResolvers<void>();
            tokenGate.onArrived = overlapArrived.resolve;
            const refreshChild = trackChild(
              t,
              spawn(process.execPath, [helperScript, 'refresh-once', liveStorePath, localOrigin], {
                stdio: ['ignore', 'pipe', 'pipe'],
              }),
            );
            await Promise.race([
              overlapArrived.promise,
              waitForExit(refreshChild).then((r) => {
                throw new Error(`refreshChild exited early: ${JSON.stringify(r)}`);
              }),
            ]);
            let loginDone = false;
            const loginPromise = runCli(['login', '--url', secondOrigin, '--device'], {
              credentialsPath: liveStorePath,
              io: { stdout: () => {}, stderr: () => {} },
              sleep: () => Promise.resolve(),
            }).then((code) => {
              loginDone = true;
              return code;
            });
            // Wait until second server has answered /token so login is blocked specifically at updateStore().
            await Promise.race([
              secondTokenAnswered.promise,
              loginPromise.then((code) => {
                throw new Error(`loginPromise settled early before /token: exit=${String(code)}`);
              }),
            ]);
            await new Promise((r) => setTimeout(r, 120));
            assert.strictEqual(loginDone, false, 'Concurrent login must wait for refresh lock');
            releaseHeldTokenResponse();
            const [refreshExit, loginExit] = await Promise.all([
              waitForExit(refreshChild),
              loginPromise,
            ]);
            assert.strictEqual(refreshExit.code, 0);
            assert.strictEqual(loginExit, 0);
            assert.strictEqual(refreshRequests.length, refreshCountBefore + 1);
            assert.strictEqual(revokeRequests.length, revokeCountBefore);
            assert.strictEqual(secondRevokeCount, 0);
            assert.deepStrictEqual(secondTokenRequests, [
              {
                grantType: MCP_DEVICE_GRANT_TYPE,
                clientId: 'dkc_origin2',
                deviceCode: 'dev_orig2',
              },
            ]);
            const afterBoth = readCredentialStore(liveStorePath);
            assert.ok(afterBoth.origins[localOrigin]);
            assert.ok(afterBoth.origins[secondOrigin]);
            assert.strictEqual(afterBoth.origins[localOrigin].refreshToken, activeRefreshToken);
            assert.strictEqual(afterBoth.origins[secondOrigin].refreshToken, 'dkr_orig2');
          },
        );

        // 3b. Kill child AFTER server rotates activeRefreshToken but BEFORE local rename.
        await updateStore(liveStorePath, ({ store, save }) => {
          const cur = store.origins[localOrigin];
          assert.ok(cur);
          save({
            version: 1,
            origins: { ...store.origins, [localOrigin]: { ...cur, expiresAt: Date.now() - 1_000 } },
          });
        });
        const arrived = Promise.withResolvers<void>();
        tokenGate.onArrived = arrived.resolve;
        const doomed = trackChild(
          t,
          spawn(process.execPath, [helperScript, 'refresh-once', liveStorePath, localOrigin], {
            stdio: ['ignore', 'pipe', 'pipe'],
          }),
        );
        await Promise.race([
          arrived.promise,
          waitForExit(doomed).then((r) => {
            throw new Error(`doomed exited before POST /token: ${JSON.stringify(r)}`);
          }),
        ]);
        // Server already rotated activeRefreshToken; kill child before it receives/saves response!
        doomed.kill('SIGKILL');
        await waitForExit(doomed);
        releaseHeldTokenResponse();

        // Next refresh hits invalid_grant, clears record, revokes orphaned server grant, throws once (no loop).
        const staleRec = getOriginCredential(localOrigin, liveStorePath);
        assert.ok(staleRec);
        assert.notStrictEqual(staleRec.refreshToken, activeRefreshToken);
        assert.strictEqual(grantAlive, true);
        const nextProvider = new OAuthTokenProvider({
          origin: localOrigin,
          credentialsPath: liveStorePath,
          initialRecord: staleRec,
        });
        await assert.rejects(
          () => nextProvider.getToken({ forceRefresh: true }),
          (err: unknown) => err instanceof OAuthReauthRequiredError,
        );
        assert.strictEqual(getOriginCredential(localOrigin, liveStorePath), null);
        assert.strictEqual(grantAlive, false, 'Post-unlock revocation must delete orphaned grant');

        // 3c. After an interrupted rotation, both logout and replacement login delete the orphaned server grant.
        grantAlive = true;
        activeRefreshToken = 'dkr_server_rotated_already';
        await updateStore(liveStorePath, ({ save }) => {
          save({
            version: 1,
            origins: {
              [localOrigin]: makeRecord(localOrigin, { refreshToken: 'dkr_stale_before_save' }),
            },
          });
        });
        const logoutCode = await runCli(['logout', '--url', localOrigin], {
          credentialsPath: liveStorePath,
          io: { stdout: () => {}, stderr: () => {} },
        });
        assert.strictEqual(logoutCode, 0);
        assert.strictEqual(grantAlive, false);

        grantAlive = true;
        await updateStore(liveStorePath, ({ save }) => {
          save({
            version: 1,
            origins: {
              [localOrigin]: makeRecord(localOrigin, { refreshToken: 'dkr_stale_before_login' }),
            },
          });
        });
        const replLoginCode = await runCli(['login', '--url', localOrigin, '--device'], {
          credentialsPath: liveStorePath,
          io: { stdout: () => {}, stderr: () => {} },
          sleep: () => Promise.resolve(),
        });
        assert.strictEqual(replLoginCode, 0);
        assert.strictEqual(grantAlive, false);

        // 3d. SIGTERM during an in-flight refresh still finishes saving the rotated token!
        grantAlive = true;
        activeRefreshToken = 'dkr_sigterm_start';
        await updateStore(liveStorePath, ({ save }) => {
          save({
            version: 1,
            origins: {
              [localOrigin]: makeRecord(localOrigin, {
                refreshToken: activeRefreshToken,
                expiresAt: Date.now() - 1_000,
              }),
            },
          });
        });
        const sigtermArrived = Promise.withResolvers<void>();
        tokenGate.onArrived = sigtermArrived.resolve;
        const termChild = trackChild(
          t,
          spawn(process.execPath, [helperScript, 'refresh-sigterm', liveStorePath, localOrigin], {
            stdio: ['ignore', 'pipe', 'pipe'],
          }),
        );
        await Promise.race([
          sigtermArrived.promise,
          waitForExit(termChild).then((r) => {
            throw new Error(`termChild exited before POST /token: ${JSON.stringify(r)}`);
          }),
        ]);
        termChild.kill('SIGTERM');
        // Real signal delivery needs a brief pause before releasing the HTTP response.
        await new Promise((r) => setTimeout(r, 80));
        releaseHeldTokenResponse();
        const termExit = await waitForExit(termChild);
        assert.strictEqual(termExit.code, 0);
        assert.strictEqual(
          getOriginCredential(localOrigin, liveStorePath)?.refreshToken,
          'dkr_sigterm_start_next',
        );

        // 3e. Real overlapping logout during refresh: child holds SQLite lock on refresh while
        //     logout starts; logout waits until refresh commits, revokes & deletes the record,
        //     and subsequent refresh from an in-memory provider throws OAuthCredentialsChangedError.
        await updateStore(liveStorePath, ({ store, save }) => {
          const cur = store.origins[localOrigin];
          assert.ok(cur);
          save({
            version: 1,
            origins: { ...store.origins, [localOrigin]: { ...cur, expiresAt: Date.now() - 1_000 } },
          });
        });
        const runningRec = getOriginCredential(localOrigin, liveStorePath);
        assert.ok(runningRec);
        const runningProvider = new OAuthTokenProvider({
          origin: localOrigin,
          credentialsPath: liveStorePath,
          initialRecord: runningRec,
        });
        const refreshBeforeLogout = refreshRequests.length;
        const revokeBeforeLogout = revokeRequests.length;
        const raceLogoutArrived = Promise.withResolvers<void>();
        tokenGate.onArrived = raceLogoutArrived.resolve;
        const racingRefresh = trackChild(
          t,
          spawn(process.execPath, [helperScript, 'refresh-once', liveStorePath, localOrigin], {
            stdio: ['ignore', 'pipe', 'pipe'],
          }),
        );
        await Promise.race([
          raceLogoutArrived.promise,
          waitForExit(racingRefresh).then((r) => {
            throw new Error(`racingRefresh exited early: ${JSON.stringify(r)}`);
          }),
        ]);
        let logoutDone = false;
        const logoutPromise = runCli(['logout', '--url', localOrigin], {
          credentialsPath: liveStorePath,
          io: { stdout: () => {}, stderr: () => {} },
        }).then((code) => {
          logoutDone = true;
          return code;
        });
        await new Promise((r) => setTimeout(r, 120));
        assert.strictEqual(logoutDone, false, 'Logout must wait while refresh holds SQLite lock');
        releaseHeldTokenResponse();
        const [racingExit, outCode] = await Promise.all([
          waitForExit(racingRefresh),
          logoutPromise,
        ]);
        assert.strictEqual(racingExit.code, 0);
        assert.strictEqual(outCode, 0);
        assert.strictEqual(refreshRequests.length, refreshBeforeLogout + 1);
        assert.strictEqual(revokeRequests.length, revokeBeforeLogout + 1);
        assert.strictEqual(revokeRequests.at(-1)?.clientId, grantClientId);
        assert.strictEqual(revokeRequests.at(-1)?.token, activeRefreshToken);
        assert.strictEqual(getOriginCredential(localOrigin, liveStorePath), null);
        assert.strictEqual(grantAlive, false);
        await assert.rejects(
          () => runningProvider.getToken({ forceRefresh: true }),
          (err: unknown) =>
            err instanceof OAuthCredentialsChangedError && /doorking-mcp login/.test(err.message),
        );
      },
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('DoorkingApiClient retries once on 401 with unchanged method/body/origin, fresh per-attempt timers, and never retries static or non-401', async () => {
  const seenRequests: Array<{
    method: string;
    auth: string;
    origin: string;
    body: string;
    signal: AbortSignal | null;
  }> = [];
  const seenFailedTokens: Array<string | undefined> = [];
  let responsePlan: Array<{ status: number; delayMs?: number; body: Record<string, unknown> }> = [];

  const mockFetch: typeof fetch = async (_input, init) => {
    const signal = init?.signal ?? null;
    assert.ok(signal, 'Expected per-attempt AbortSignal');
    assert.strictEqual(signal.aborted, false, 'Attempt signal must start live, not pre-aborted');
    const headers = (init?.headers ?? {}) as Record<string, string>;
    seenRequests.push({
      method: init?.method || 'GET',
      auth: headers.Authorization || '',
      origin: headers['X-Doorking-Mcp-Origin'] || '',
      body: typeof init?.body === 'string' ? init.body : '',
      signal,
    });
    const next = responsePlan.shift() ?? { status: 200, body: { ok: true } };
    if (next.delayMs) {
      await new Promise<void>((resolve, reject) => {
        if (signal.aborted) {
          reject(new Error('Aborted'));
          return;
        }
        const timer = setTimeout(resolve, next.delayMs);
        timer.unref();
        signal.addEventListener(
          'abort',
          () => {
            clearTimeout(timer);
            reject(new Error('Aborted'));
          },
          { once: true },
        );
      });
    }
    return new Response(JSON.stringify(next.body), {
      status: next.status,
      headers: { 'Content-Type': 'application/json' },
    });
  };

  let tokenIndex = 0;
  let refreshDelayMs = 0;
  const provider = {
    isGateApiKey: false,
    canRefresh: true,
    mcpOrigin: 'https://gate.example.com',
    async getToken(opts?: { forceRefresh?: boolean; failedToken?: string }) {
      if (refreshDelayMs) await new Promise((r) => setTimeout(r, refreshDelayMs));
      if (opts?.forceRefresh) {
        seenFailedTokens.push(opts.failedToken);
        tokenIndex += 1;
      }
      return `dkm_tok_${tokenIndex}`;
    },
  };

  const client = new DoorkingApiClient({
    baseUrl: 'http://127.0.0.1:8080',
    token: provider,
    timeoutMs: 120,
    fetchImpl: mockFetch,
  });

  // 1. 401 -> one refresh + one retry with unchanged method, body, and X-Doorking-Mcp-Origin.
  responsePlan = [
    { status: 401, body: { error: 'expired' } },
    { status: 200, body: { saved: true } },
  ];
  const res = await client.request('POST', '/api/test', { a: 1 });
  assert.deepStrictEqual(res, { saved: true });
  assert.strictEqual(seenRequests.length, 2);
  assert.strictEqual(seenRequests[0]?.method, 'POST');
  assert.strictEqual(seenRequests[0]?.body, '{"a":1}');
  assert.strictEqual(seenRequests[0]?.origin, 'https://gate.example.com');
  assert.strictEqual(seenRequests[1]?.method, 'POST');
  assert.strictEqual(seenRequests[1]?.body, '{"a":1}');
  assert.strictEqual(seenRequests[1]?.origin, 'https://gate.example.com');
  assert.strictEqual(seenRequests[0]?.auth, 'Bearer dkm_tok_0');
  assert.strictEqual(seenRequests[1]?.auth, 'Bearer dkm_tok_1');
  assert.deepStrictEqual(seenFailedTokens, ['dkm_tok_0']);
  assert.notStrictEqual(seenRequests[0]?.signal, seenRequests[1]?.signal);

  // 2. Second 401 is final.
  seenRequests.length = 0;
  responsePlan = [
    { status: 401, body: { error: 'expired1' } },
    { status: 401, body: { error: 'expired2' } },
  ];
  await assert.rejects(
    () => client.request('GET', '/api/gates'),
    (err: unknown) => err instanceof DoorkingApiError && err.status === 401,
  );
  assert.strictEqual(seenRequests.length, 2);

  // 3. No retry on 403, 409, 429, or 500.
  for (const status of [403, 409, 429, 500]) {
    seenRequests.length = 0;
    responsePlan = [{ status, body: { error: `err_${status}` } }];
    await assert.rejects(
      () => client.request('GET', '/api/gates'),
      (err: unknown) => err instanceof DoorkingApiError && err.status === status,
    );
    assert.strictEqual(seenRequests.length, 1);
  }

  // 4. Slow lock wait + refresh (> timeoutMs) does NOT abort the following HTTP request;
  //    each HTTP attempt has its own timer (first takes 70ms -> 401, retry takes 70ms -> 200; total > 120ms).
  refreshDelayMs = 150;
  seenRequests.length = 0;
  responsePlan = [
    { status: 401, delayMs: 70, body: { error: 'expired' } },
    { status: 200, delayMs: 70, body: { ok: true } },
  ];
  const timedOk = await client.request('GET', '/api/gates');
  assert.deepStrictEqual(timedOk, { ok: true });
  assert.strictEqual(seenRequests.length, 2);
  assert.notStrictEqual(seenRequests[0]?.signal, seenRequests[1]?.signal);

  // 4b. A single attempt that exceeds timeoutMs still aborts cleanly.
  refreshDelayMs = 0;
  seenRequests.length = 0;
  responsePlan = [{ status: 200, delayMs: 250, body: { ok: true } }];
  await assert.rejects(() => client.request('GET', '/api/gates'), /Aborted/);

  // 5. Static credentials never retry on 401; static dkm_ forwards explicit DOORKING_MCP_ORIGIN, dkg_ does not.
  seenRequests.length = 0;
  responsePlan = [{ status: 401, body: { error: 'unauthorized' } }];
  const staticDkm = new DoorkingApiClient({
    baseUrl: 'http://127.0.0.1:8080',
    token: new StaticTokenProvider('dkm_static_1', 'https://gate.example.com'),
    fetchImpl: mockFetch,
  });
  await assert.rejects(() => staticDkm.request('GET', '/api/gates'));
  assert.strictEqual(seenRequests.length, 1);
  assert.strictEqual(seenRequests[0]?.origin, 'https://gate.example.com');

  seenRequests.length = 0;
  responsePlan = [{ status: 200, body: { ok: true } }];
  const staticDkg = new DoorkingApiClient({
    baseUrl: 'http://127.0.0.1:8080',
    token: new StaticTokenProvider('dkg_key_1', 'https://gate.example.com'),
    fetchImpl: mockFetch,
  });
  await staticDkg.request('GET', '/api/gates');
  assert.strictEqual(seenRequests[0]?.origin, '');
});

test('resolveLiveOAuthSession fails closed on invalid payloads/origins, retries once on loggedIn:false, and deriveMcpPolicy blocks staff tools for full-auth residents', async () => {
  const origin = 'https://gate.example.com';
  let refreshCount = 0;
  let probeCalls = 0;
  const seenProbeFailedTokens: Array<string | undefined> = [];
  let probeBodies: Array<{ status: number; body: Record<string, unknown> }> = [];

  const mockFetch: typeof fetch = () => {
    probeCalls += 1;
    const next = probeBodies.shift() ?? { status: 200, body: { loggedIn: false } };
    return Promise.resolve(
      new Response(JSON.stringify(next.body), {
        status: next.status,
        headers: { 'Content-Type': 'application/json' },
      }),
    );
  };

  const tokenProvider = {
    isGateApiKey: false,
    canRefresh: true,
    mcpOrigin: origin,
    getToken(opts?: { forceRefresh?: boolean; failedToken?: string }) {
      if (opts?.forceRefresh) {
        seenProbeFailedTokens.push(opts.failedToken);
        refreshCount += 1;
      }
      return Promise.resolve(`dkm_${refreshCount}`);
    },
  };

  // 1. First probe returns 200 { loggedIn: false } -> triggers 1 refresh + 1 re-probe -> succeeds.
  probeBodies = [
    { status: 200, body: { loggedIn: false } },
    {
      status: 200,
      body: {
        loggedIn: true,
        username: 'res1',
        authClass: 'full',
        isResidentOnly: true,
        mcpGrant: {
          clientName: 'CLI',
          scopes: ['doorking:read', 'doorking:stage', 'doorking:physical', 'doorking:portal'],
          relays: { '5550100': [1] },
          allowActivity: true,
          origin,
        },
      },
    },
  ];
  const session = await resolveLiveOAuthSession({
    baseUrl: 'http://127.0.0.1:8080',
    credentialOrigin: origin,
    tokenProvider,
    fetchImpl: mockFetch,
  });
  assert.strictEqual(refreshCount, 1);
  assert.strictEqual(session.isResidentOnly, true);

  // Full-auth resident with staff scopes receives ZERO staff tools from deriveMcpPolicy + server.
  const residentPolicy = deriveMcpPolicy(
    {
      isResidentOnly: session.isResidentOnly,
      authClass: session.authClass,
      scopes: session.mcpGrant.scopes,
      relays: session.mcpGrant.relays,
      allowActivity: session.mcpGrant.allowActivity,
    },
    { allowWorkingCopyWrites: true, allowPhysical: true },
  );
  assert.strictEqual(residentPolicy.allowRead, false);
  assert.strictEqual(residentPolicy.allowWorkingCopyWrites, false);
  assert.strictEqual(residentPolicy.allowPhysical, false);
  assert.deepStrictEqual(residentPolicy.grantedRelays, { '5550100': [1] });
  assert.strictEqual(residentPolicy.allowResidentActivity, true);

  const client = new DoorkingApiClient({ baseUrl: 'http://127.0.0.1:8080', token: tokenProvider });
  const mcp = createMcpTestClient(() => createDoorkingMcpServer(client, residentPolicy));
  const { tools } = await mcp.listTools();
  const names = tools.map((t) => t.name);
  assert.ok(names.includes('open_my_gate'));
  assert.ok(!names.includes('list_gates'));
  assert.ok(!names.includes('send_to_gate'));
  await mcp.close();

  // 1b. Relay 0 and [0, 1] are preserved intact; empty relays {} and allowActivity: false are valid.
  probeBodies = [
    {
      status: 200,
      body: {
        loggedIn: true,
        authClass: 'social_resident',
        isResidentOnly: true,
        mcpGrant: {
          clientName: 'CLI',
          scopes: ['doorking:portal'],
          relays: { '5550100': [0], '5550200': [0, 1] },
          allowActivity: false,
          origin,
        },
      },
    },
  ];
  const relayZeroSession = await resolveLiveOAuthSession({
    baseUrl: 'http://127.0.0.1:8080',
    credentialOrigin: origin,
    tokenProvider,
    fetchImpl: mockFetch,
  });
  assert.deepStrictEqual(relayZeroSession.mcpGrant.relays, { '5550100': [0], '5550200': [0, 1] });
  const relayZeroPolicy = deriveMcpPolicy(
    {
      isResidentOnly: relayZeroSession.isResidentOnly,
      authClass: relayZeroSession.authClass,
      scopes: relayZeroSession.mcpGrant.scopes,
      relays: relayZeroSession.mcpGrant.relays,
      allowActivity: relayZeroSession.mcpGrant.allowActivity,
    },
    { allowWorkingCopyWrites: false, allowPhysical: false },
  );
  const relayZeroMcp = createMcpTestClient(() => createDoorkingMcpServer(client, relayZeroPolicy));
  const relayZeroTools = (await relayZeroMcp.listTools()).tools.map((t) => t.name);
  assert.ok(relayZeroTools.includes('open_my_gate'));
  assert.ok(relayZeroTools.includes('list_my_gate_entrances'));
  await relayZeroMcp.close();

  // 1c. Invalid first payload -> 1 refresh (with exact failedToken) -> valid second payload recovers cleanly.
  const beforeRecoverRefresh = refreshCount;
  const beforeRecoverProbes = probeCalls;
  const expectedFailedBeforeRecover = `dkm_${refreshCount}`;
  probeBodies = [
    {
      status: 200,
      body: {
        loggedIn: true,
        authClass: 'full',
        isResidentOnly: false,
        mcpGrant: {
          clientName: 'CLI',
          scopes: ['doorking:read'],
          relays: {},
          allowActivity: false,
          origin: 'https://stale-origin.example.com',
        },
      },
    },
    {
      status: 200,
      body: {
        loggedIn: true,
        authClass: 'full',
        isResidentOnly: false,
        mcpGrant: {
          clientName: 'CLI',
          scopes: ['doorking:read'],
          relays: {},
          allowActivity: false,
          origin,
        },
      },
    },
  ];
  const recovered = await resolveLiveOAuthSession({
    baseUrl: 'http://127.0.0.1:8080',
    credentialOrigin: origin,
    tokenProvider,
    fetchImpl: mockFetch,
  });
  assert.strictEqual(refreshCount, beforeRecoverRefresh + 1);
  assert.strictEqual(probeCalls, beforeRecoverProbes + 2);
  assert.strictEqual(seenProbeFailedTokens.at(-1), expectedFailedBeforeRecover);
  assert.deepStrictEqual(recovered.mcpGrant.relays, {});
  assert.strictEqual(recovered.mcpGrant.allowActivity, false);

  // 2. Missing/malformed grant or session fields retry once and fail closed (2 probes, 1 refresh each).
  const invalidCases: Array<Record<string, unknown>> = [
    {
      loggedIn: true,
      authClass: 'full',
      mcpGrant: {
        clientName: 'CLI',
        scopes: ['doorking:read'],
        relays: {},
        allowActivity: false,
        origin,
      },
    },
    {
      loggedIn: true,
      authClass: 'full',
      isResidentOnly: 'false',
      mcpGrant: {
        clientName: 'CLI',
        scopes: ['doorking:read'],
        relays: {},
        allowActivity: false,
        origin,
      },
    },
    {
      loggedIn: true,
      authClass: 'full',
      isResidentOnly: false,
      mcpGrant: {
        clientName: 'CLI',
        scopes: ['doorking:read'],
        relays: {},
        allowActivity: false,
        origin: 'https://other.example.com',
      },
    },
    {
      loggedIn: true,
      authClass: 'unknown_class',
      isResidentOnly: false,
      mcpGrant: {
        clientName: 'CLI',
        scopes: ['doorking:read'],
        relays: {},
        allowActivity: false,
        origin,
      },
    },
    {
      loggedIn: true,
      authClass: 'full',
      isResidentOnly: false,
      mcpGrant: {
        clientName: '',
        scopes: ['doorking:read'],
        relays: {},
        allowActivity: false,
        origin,
      },
    },
    {
      loggedIn: true,
      authClass: 'full',
      isResidentOnly: false,
      mcpGrant: {
        clientName: 'CLI',
        scopes: ['doorking:read'],
        relays: {},
        origin,
      },
    },
    {
      loggedIn: true,
      authClass: 'full',
      isResidentOnly: false,
      mcpGrant: {
        clientName: 'CLI',
        scopes: ['doorking:read'],
        relays: { '5550100': [-1] },
        allowActivity: false,
        origin,
      },
    },
    {
      loggedIn: true,
      authClass: 'full',
      isResidentOnly: false,
      mcpGrant: {
        clientName: 'CLI',
        scopes: ['doorking:read'],
        relays: 'bad',
        allowActivity: false,
        origin,
      },
    },
  ];
  for (const body of invalidCases) {
    const beforeCase: number = refreshCount;
    const beforeCaseProbes: number = probeCalls;
    const expectedFailed: string = `dkm_${refreshCount}`;
    probeBodies = [
      { status: 200, body },
      { status: 200, body },
    ];
    await assert.rejects(
      () =>
        resolveLiveOAuthSession({
          baseUrl: 'http://127.0.0.1:8080',
          credentialOrigin: origin,
          tokenProvider,
          fetchImpl: mockFetch,
        }),
      (err: unknown) => err instanceof OAuthFlowError && err.code === 'SESSION_INVALID',
    );
    assert.strictEqual(refreshCount, beforeCase + 1);
    assert.strictEqual(probeCalls, beforeCaseProbes + 2);
    assert.strictEqual(seenProbeFailedTokens.at(-1), expectedFailed);
  }

  // 3. Revoked token (loggedIn:false on both probes) fails closed.
  probeBodies = [
    { status: 200, body: { loggedIn: false } },
    { status: 200, body: { loggedIn: false } },
  ];
  await assert.rejects(
    () =>
      resolveLiveOAuthSession({
        baseUrl: 'http://127.0.0.1:8080',
        credentialOrigin: origin,
        tokenProvider,
        fetchImpl: mockFetch,
      }),
    (err: unknown) => err instanceof OAuthFlowError && err.code === 'SESSION_INVALID',
  );

  // 4. Unreachable / 503 API fails closed.
  probeBodies = [{ status: 503, body: { error: 'down' } }];
  await assert.rejects(
    () =>
      resolveLiveOAuthSession({
        baseUrl: 'http://127.0.0.1:8080',
        credentialOrigin: origin,
        tokenProvider,
        fetchImpl: mockFetch,
      }),
    (err: unknown) => err instanceof OAuthFlowError && err.code === 'API_ERROR',
  );
});

test('Discovery & destination validation reject insecure/cross-origin URLs and redirects', async () => {
  // Destination rules
  assert.throws(() => validateStdioDestination('http://gate.example.com'));
  assert.throws(() => validateStdioDestination('https://user:pass@gate.example.com'));
  assert.throws(() => validateStdioDestination('http://127.0.0.1:8080', 'http://gate.example.com'));
  assert.deepStrictEqual(
    validateStdioDestination('http://127.0.0.1:8080', 'https://gate.example.com'),
    { apiBaseUrl: 'http://127.0.0.1:8080', credentialOrigin: 'https://gate.example.com' },
  );

  // Issuer mismatch
  await assert.rejects(
    () =>
      discoverOAuthServer('https://gate.example.com', {
        fetchImpl: () =>
          Promise.resolve(
            new Response(
              JSON.stringify({
                issuer: 'https://evil.example.com',
                token_endpoint: 'https://gate.example.com/token',
                registration_endpoint: 'https://gate.example.com/register',
              }),
              { status: 200 },
            ),
          ),
      }),
    (err: unknown) => err instanceof OAuthFlowError && err.code === 'INVALID_METADATA',
  );

  // URL credentials are never echoed in error messages, including unparseable URLs (A-14).
  assert.throws(
    () => normalizeOrigin('https://bob:hunter2@gate.example.com'),
    (err: unknown) => err instanceof Error && !err.message.includes('hunter2'),
  );
  assert.throws(
    () => normalizeOrigin('not a url https://bob:hunter2@::bad'),
    (err: unknown) => err instanceof Error && !err.message.includes('hunter2'),
  );
  assert.throws(
    () => validateStdioDestination('not a url hunter2'),
    (err: unknown) => err instanceof Error && !err.message.includes('hunter2'),
  );

  // Case-only issuer mismatch rejected (exact issuer === credentialOrigin, A-10).
  await assert.rejects(
    () =>
      discoverOAuthServer('https://gate.example.com', {
        fetchImpl: () =>
          Promise.resolve(
            new Response(
              JSON.stringify({
                issuer: 'https://GATE.example.com',
                token_endpoint: 'https://gate.example.com/token',
                registration_endpoint: 'https://gate.example.com/register',
              }),
              { status: 200 },
            ),
          ),
      }),
    (err: unknown) => err instanceof OAuthFlowError && err.code === 'INVALID_METADATA',
  );

  // All 5 endpoints reject cross-origin AND non-loopback http:// (A-8).
  const baseValidMeta = {
    issuer: 'https://gate.example.com',
    token_endpoint: 'https://gate.example.com/token',
    registration_endpoint: 'https://gate.example.com/register',
    authorization_endpoint: 'https://gate.example.com/authorize',
    device_authorization_endpoint: 'https://gate.example.com/oauth/device_authorization',
    revocation_endpoint: 'https://gate.example.com/revoke',
  };
  for (const field of [
    'token_endpoint',
    'registration_endpoint',
    'authorization_endpoint',
    'device_authorization_endpoint',
    'revocation_endpoint',
  ] as const) {
    for (const badUrl of ['https://evil.example.com/x', 'http://gate.example.com/x']) {
      await assert.rejects(
        () =>
          discoverOAuthServer('https://gate.example.com', {
            fetchImpl: () =>
              Promise.resolve(
                new Response(JSON.stringify({ ...baseValidMeta, [field]: badUrl }), {
                  status: 200,
                }),
              ),
          }),
        (err: unknown) =>
          err instanceof AuthStoreError &&
          (err.code === 'INVALID_RECORD' || err.code === 'INVALID_ORIGIN'),
      );
    }
  }

  // Redirect rejected: assert redirect option OUTSIDE the fetch wrapper (A-8).
  let seenRedirect: string | undefined;
  await assert.rejects(
    () =>
      discoverOAuthServer('https://gate.example.com', {
        fetchImpl: (_input, init) => {
          seenRedirect = init?.redirect;
          return Promise.reject(new TypeError('redirect mode is error'));
        },
      }),
    (err: unknown) => err instanceof OAuthFlowError && err.code === 'DISCOVERY_FAILED',
  );
  assert.strictEqual(seenRedirect, 'error');
});

test('CLI login (loopback PKCE + fresh DCR + replaced-grant revocation + RFC 8628 device flow), logout (--all partial failure), and status (--verify --json)', async () => {
  const dir = makeTempDir();
  try {
    const credsPath = path.join(dir, 'credentials.json');
    const revokedClients: Array<{ clientId: string; token: string }> = [];
    const seenDcrBodies: Array<Record<string, unknown>> = [];
    const seenDeviceAuthScopes: string[] = [];
    let lastPkceChallenge = '';
    let dcrCounter = 0;
    let pollSequence: Array<{
      status: number;
      body?: Record<string, unknown>;
      throwErr?: boolean;
      dropBodyAfterHeaders?: boolean;
    }> = [];
    let revokeFailOrigins = new Set<string>();
    let advertiseDevice = true;

    await withMockApiServer(
      (req, res) => {
        const chunks: Buffer[] = [];
        req.on('data', (c: Buffer) => chunks.push(c));
        req.on('end', () => {
          const raw = Buffer.concat(chunks).toString('utf8');
          const host = req.headers.host || '127.0.0.1';
          const origin = `http://${host}`;

          if (req.url === '/.well-known/oauth-authorization-server') {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(
              JSON.stringify({
                issuer: origin,
                authorization_endpoint: `${origin}/authorize`,
                ...(advertiseDevice
                  ? { device_authorization_endpoint: `${origin}/oauth/device_authorization` }
                  : {}),
                token_endpoint: `${origin}/token`,
                registration_endpoint: `${origin}/register`,
                revocation_endpoint: `${origin}/revoke`,
                grant_types_supported: [
                  'authorization_code',
                  'refresh_token',
                  ...(advertiseDevice ? [MCP_DEVICE_GRANT_TYPE] : []),
                ],
                code_challenge_methods_supported: ['S256'],
              }),
            );
            return;
          }

          if (req.url === '/register') {
            dcrCounter += 1;
            const body = JSON.parse(raw) as Record<string, unknown>;
            seenDcrBodies.push(body);
            res.writeHead(201, { 'Content-Type': 'application/json' });
            res.end(
              JSON.stringify({
                client_id: `dkc_fresh_${dcrCounter}`,
                client_name: body.client_name,
              }),
            );
            return;
          }

          if (req.url === '/oauth/device_authorization') {
            const form = new URLSearchParams(raw);
            seenDeviceAuthScopes.push(form.get('scope') || '');
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(
              JSON.stringify({
                device_code: 'dev_code_123',
                user_code: 'BCDF-GHJK',
                verification_uri: `${origin}/oauth/device`,
                verification_uri_complete: `${origin}/oauth/device?user_code=BCDF-GHJK`,
                expires_in: 600,
                interval: 5,
              }),
            );
            return;
          }

          if (req.url === '/token') {
            const form = new URLSearchParams(raw);
            const grantType = form.get('grant_type');
            assert.strictEqual(form.get('resource'), `${origin}/mcp`);

            if (grantType === 'authorization_code') {
              const verifier = form.get('code_verifier') || '';
              const expectedChallenge = crypto
                .createHash('sha256')
                .update(verifier)
                .digest('base64url');
              assert.strictEqual(expectedChallenge, lastPkceChallenge);
              res.writeHead(200, { 'Content-Type': 'application/json' });
              res.end(
                JSON.stringify({
                  access_token: 'dkm_pkce_access',
                  refresh_token: 'dkr_pkce_refresh',
                  expires_in: 3600,
                  scope: 'doorking:read doorking:portal',
                }),
              );
              return;
            }

            if (grantType === MCP_DEVICE_GRANT_TYPE) {
              const step = pollSequence.shift() ?? {
                status: 200,
                body: {
                  access_token: 'dkm_dev_access',
                  refresh_token: 'dkr_dev_refresh',
                  expires_in: 3600,
                  scope: 'doorking:read doorking:portal doorking:stage',
                },
              };
              if (step.throwErr) {
                req.socket.destroy();
                return;
              }
              if (step.dropBodyAfterHeaders) {
                res.writeHead(step.status, {
                  'Content-Type': 'application/json',
                  'Content-Length': '500',
                });
                res.write('{"error":"trunc');
                res.flushHeaders();
                setTimeout(() => req.socket.destroy(), 10);
                return;
              }
              res.writeHead(step.status, { 'Content-Type': 'application/json' });
              res.end(JSON.stringify(step.body ?? {}));
              return;
            }
          }

          if (req.url === '/revoke') {
            const form = new URLSearchParams(raw);
            if (revokeFailOrigins.has(origin)) {
              res.writeHead(500, { 'Content-Type': 'application/json' });
              res.end(JSON.stringify({ error: 'server_error' }));
              return;
            }
            revokedClients.push({
              clientId: form.get('client_id') || '',
              token: form.get('token') || '',
            });
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end('{}');
            return;
          }

          if (req.url === '/api/session') {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(
              JSON.stringify({
                loggedIn: true,
                username: 'staff1',
                authClass: 'full',
                isResidentOnly: false,
                mcpGrant: {
                  clientName: 'DoorKing MCP CLI',
                  scopes: ['doorking:read', 'doorking:portal', 'doorking:stage'],
                  relays: { '5550100': [1, 2] },
                  allowActivity: false,
                  origin,
                },
              }),
            );
            return;
          }

          res.writeHead(404);
          res.end();
        });
      },
      async ({ url }) => {
        const origin = normalizeOrigin(url);
        let stdout = '';
        let stderr = '';
        const io = {
          stdout: (t: string) => {
            stdout += t;
          },
          stderr: (t: string) => {
            stderr += t;
          },
        };

        // 1. Desktop loopback PKCE login: verifies DCR body, SHA-256 PKCE, GET // 400 (A-13),
        //    bad state -> 400, and valid callback arriving BEFORE openBrowser returns (A-3).
        const pkceCode = await runCli(['login', '--url', origin], {
          credentialsPath: credsPath,
          env: { DISPLAY: ':0' },
          platform: 'linux',
          io,
          openBrowser: async (authUrl) => {
            const parsed = new URL(authUrl);
            const redirectUri = parsed.searchParams.get('redirect_uri') || '';
            const state = parsed.searchParams.get('state') || '';
            lastPkceChallenge = parsed.searchParams.get('code_challenge') || '';
            assert.strictEqual(parsed.searchParams.get('code_challenge_method'), 'S256');
            assert.strictEqual(parsed.searchParams.get('resource'), `${origin}/mcp`);

            // Malformed request path GET // returns 400 without crashing login (A-13).
            const cbOrigin = new URL(redirectUri);
            const malformedStatus = await new Promise<number>((resolve, reject) => {
              const r = http.request(
                { hostname: cbOrigin.hostname, port: cbOrigin.port, path: '//', method: 'GET' },
                (resp) => {
                  resp.resume();
                  resolve(resp.statusCode ?? 0);
                },
              );
              r.on('error', reject);
              r.end();
            });
            assert.strictEqual(malformedStatus, 400);

            // Wrong state returns 400 and does not finish login.
            const badCb = await fetch(`${redirectUri}?code=bad&state=wrong`);
            assert.strictEqual(badCb.status, 400);

            // Valid callback completes login while openBrowser is still pending (never resolves!).
            const okCb = await fetch(
              `${redirectUri}?code=auth_code_1&state=${encodeURIComponent(state)}`,
            );
            assert.strictEqual(okCb.status, 200);
            // Simulate a foreground browser launcher that stays running indefinitely.
            return new Promise<boolean>(() => {});
          },
        });
        assert.strictEqual(pkceCode, 0, stderr);
        assert.strictEqual(getOriginCredential(origin, credsPath)?.clientId, 'dkc_fresh_1');
        assert.strictEqual(seenDcrBodies[0]?.token_endpoint_auth_method, 'none');
        assert.deepStrictEqual(seenDcrBodies[0]?.grant_types, [
          'authorization_code',
          'refresh_token',
        ]);
        assert.deepStrictEqual(seenDcrBodies[0]?.response_types, ['code']);
        assert.ok(
          Array.isArray(seenDcrBodies[0]?.redirect_uris) &&
            seenDcrBodies[0].redirect_uris.length === 1,
        );
        assert.ok(!stdout.includes('dkm_pkce_access'));
        assert.ok(!stdout.includes('dkr_pkce_refresh'));

        // 1b. Early denial callback before openBrowser resolves is handled cleanly (no unhandled rejection, A-3).
        const pkceDenyMeta = await discoverOAuthServer(origin);
        await assert.rejects(
          () =>
            runLoopbackPkceFlow({
              credentialOrigin: origin,
              metadata: pkceDenyMeta,
              scope: 'doorking:read',
              clientName: 'DenyTest',
              openBrowser: async (authUrl) => {
                const parsed = new URL(authUrl);
                const redirectUri = parsed.searchParams.get('redirect_uri') || '';
                const state = parsed.searchParams.get('state') || '';
                await fetch(
                  `${redirectUri}?error=access_denied&state=${encodeURIComponent(state)}`,
                );
                return new Promise<boolean>(() => {});
              },
            }),
          (err: unknown) => err instanceof OAuthFlowError && err.code === 'access_denied',
        );

        // 2. Second login (--device) expands scopes from DOORKING_ALLOW_WRITES/PHYSICAL (A-6),
        //    asserts device-only DCR body (A-8), exercises repeated slow_down (>30s) + 429/503/dropped-body
        //    backoff never falling below intervalMs (A-7, A-11), and revokes replaced grant dkc_fresh_1.
        const waits: number[] = [];
        pollSequence = [
          { status: 400, body: { error: 'authorization_pending' } },
          { status: 400, body: { error: 'slow_down' } },
          { status: 400, body: { error: 'slow_down' } },
          { status: 400, body: { error: 'slow_down' } },
          { status: 400, body: { error: 'slow_down' } },
          { status: 400, body: { error: 'slow_down' } },
          { status: 400, body: { error: 'slow_down' } }, // interval now 35s (> 30s transient cap!)
          { status: 429, body: { error: 'temporarily_unavailable' } },
          { status: 503, body: { error: 'server_error' } },
          { status: 400, dropBodyAfterHeaders: true },
          { status: 200, throwErr: true },
          {
            status: 200,
            body: {
              access_token: 'dkm_dev_access',
              refresh_token: 'dkr_dev_refresh',
              expires_in: 3600,
              scope: 'doorking:read doorking:portal doorking:stage doorking:physical',
            },
          },
        ];
        stdout = '';
        stderr = '';
        const devCode = await runCli(['login', '--url', origin, '--device'], {
          credentialsPath: credsPath,
          env: { DOORKING_ALLOW_WRITES: 'true', DOORKING_ALLOW_PHYSICAL: 'true' },
          io,
          sleep: (ms) => {
            waits.push(ms);
            return Promise.resolve();
          },
        });
        assert.strictEqual(devCode, 0, stderr);
        assert.ok(stdout.includes('BCDF-GHJK'));
        assert.ok(!stdout.includes('dkm_dev_access'));
        assert.ok(!stdout.includes('dkr_dev_refresh'));
        assert.strictEqual(waits[0], 5000);
        assert.strictEqual(waits[1], 5000);
        assert.strictEqual(waits[2], 10_000, 'slow_down must bump interval by +5s');
        assert.strictEqual(waits[7], 35_000, '6 slow_down replies must reach 35s');
        assert.strictEqual(waits[8], 35_000, '429 backoff must never drop below intervalMs (35s)');
        assert.strictEqual(waits[9], 35_000, '503 backoff must never drop below intervalMs (35s)');
        assert.strictEqual(
          waits[10],
          35_000,
          'dropped body after headers must back off >= intervalMs',
        );
        assert.strictEqual(waits[11], 35_000, 'network error must back off >= intervalMs');
        const deviceDcr = seenDcrBodies.at(-1);
        assert.strictEqual(deviceDcr?.token_endpoint_auth_method, 'none');
        assert.deepStrictEqual(deviceDcr?.grant_types, [MCP_DEVICE_GRANT_TYPE, 'refresh_token']);
        assert.deepStrictEqual(deviceDcr?.redirect_uris, []);
        assert.deepStrictEqual(deviceDcr?.response_types, []);
        assert.strictEqual(
          deviceDcr?.scope,
          'doorking:read doorking:portal doorking:stage doorking:physical',
        );
        assert.strictEqual(
          seenDeviceAuthScopes.at(-1),
          'doorking:read doorking:portal doorking:stage doorking:physical',
        );
        assert.strictEqual(getOriginCredential(origin, credsPath)?.clientId, 'dkc_fresh_3');
        assert.deepStrictEqual(revokedClients, [
          { clientId: 'dkc_fresh_1', token: 'dkr_pkce_refresh' },
        ]);

        // 3. Device flow access_denied and expired_token stop cleanly.
        const metadata = await discoverOAuthServer(origin);
        pollSequence = [{ status: 400, body: { error: 'access_denied' } }];
        await assert.rejects(
          () =>
            runDeviceCodeFlow({
              credentialOrigin: origin,
              metadata,
              scope: 'doorking:read',
              clientName: 'Test',
              onUserCode: () => {},
              sleep: () => Promise.resolve(),
            }),
          (err: unknown) => err instanceof OAuthFlowError && err.code === 'access_denied',
        );

        pollSequence = [{ status: 400, body: { error: 'expired_token' } }];
        await assert.rejects(
          () =>
            runDeviceCodeFlow({
              credentialOrigin: origin,
              metadata,
              scope: 'doorking:read',
              clientName: 'Test',
              onUserCode: () => {},
              sleep: () => Promise.resolve(),
            }),
          (err: unknown) => err instanceof OAuthFlowError && err.code === 'expired_token',
        );

        // 4. Headless detection + automatic fallback when browser launch fails.
        assert.strictEqual(
          shouldUseDeviceFlow({ env: { SSH_CONNECTION: '1' }, platform: 'darwin' }),
          true,
        );
        assert.strictEqual(shouldUseDeviceFlow({ env: {}, platform: 'linux' }), true);
        assert.strictEqual(
          shouldUseDeviceFlow({ env: { DISPLAY: ':0' }, platform: 'linux' }),
          false,
        );

        const pkceFail = await runLoopbackPkceFlow({
          credentialOrigin: origin,
          metadata,
          scope: 'doorking:read',
          clientName: 'Test',
          openBrowser: () => Promise.resolve(false),
        });
        assert.deepStrictEqual(pkceFail, { ok: false, reason: 'browser_launch_failed' });

        // 5. status --verify --json reports live session without leaking raw tokens.
        stdout = '';
        stderr = '';
        const statusCode = await runCli(['status', '--url', origin, '--verify', '--json'], {
          credentialsPath: credsPath,
          io,
        });
        assert.strictEqual(statusCode, 0, stderr);
        assert.ok(!stdout.includes('dkm_'));
        assert.ok(!stdout.includes('dkr_'));
        const statusJson = JSON.parse(stdout) as {
          origins: Array<{
            origin: string;
            verified: boolean;
            authClass: string;
            isResidentOnly: boolean;
          }>;
        };
        assert.strictEqual(statusJson.origins[0]?.verified, true);
        assert.strictEqual(statusJson.origins[0]?.authClass, 'full');
        assert.strictEqual(statusJson.origins[0]?.isResidentOnly, false);

        // 5b. Explicit --scopes overrides DOORKING_ALLOW_WRITES & DOORKING_ALLOW_PHYSICAL (A-6/B-8).
        pollSequence = [
          {
            status: 200,
            body: {
              access_token: 'dkm_explicit_scope',
              refresh_token: 'dkr_explicit_scope',
              expires_in: 3600,
              scope: 'doorking:read',
            },
          },
        ];
        const explicitScopeCode = await runCli(
          ['login', '--url', origin, '--device', '--scopes', 'doorking:read'],
          {
            credentialsPath: credsPath,
            env: { DOORKING_ALLOW_WRITES: 'true', DOORKING_ALLOW_PHYSICAL: 'true' },
            io,
            sleep: () => Promise.resolve(),
          },
        );
        assert.strictEqual(explicitScopeCode, 0);
        assert.strictEqual(seenDcrBodies.at(-1)?.scope, 'doorking:read');
        assert.strictEqual(seenDeviceAuthScopes.at(-1), 'doorking:read');

        // 5b2. Invalid --scopes (alone or mixed with valid scope) rejected before any network or browser launch (C-1/D-1).
        const dcrBeforeBadScope = seenDcrBodies.length;
        for (const badScope of ['dkr_secret_scope', 'doorking:read dkr_secret_scope']) {
          let browserCalled = false;
          let fetchCalls = 0;
          stdout = '';
          stderr = '';
          const badScopeCode = await runCli(['login', '--url', origin, '--scopes', badScope], {
            credentialsPath: credsPath,
            env: { DISPLAY: ':0' },
            platform: 'linux',
            io,
            fetchImpl: () => {
              fetchCalls += 1;
              return Promise.reject(new Error('Unexpected network call for invalid --scopes'));
            },
            openBrowser: () => {
              browserCalled = true;
              return Promise.resolve(true);
            },
          });
          assert.strictEqual(badScopeCode, 1);
          assert.strictEqual(fetchCalls, 0);
          assert.strictEqual(browserCalled, false);
          assert.strictEqual(seenDcrBodies.length, dcrBeforeBadScope);
          assert.ok(!stdout.includes('dkr_secret_scope') && !stderr.includes('dkr_secret_scope'));
          assert.match(stderr, /doorking:read, doorking:portal, doorking:stage, doorking:physical/);
        }

        // 5c. CLI parser errors reject positional args, unknown options, unknown commands, and --all + --url
        //     WHILE revocation would succeed, with zero network calls and zero secret echoes (B-1, B-8).
        const revokesBeforeParseErrors = revokedClients.length;
        for (const badArgs of [
          ['logout', 'https://bob:hunter2@other.example.com'],
          ['logout', '--all', '--url', origin],
          ['login', 'https://bob:hunter2@other.example.com'],
          ['login', 'dkr_secret_positional'],
          ['status', '--dkr_secret_option'],
          ['dkr_secret_unknown_cmd'],
          ['https://bob:hunter2@unknown.example.com'],
        ]) {
          stdout = '';
          stderr = '';
          const badCode = await runCli(badArgs, { credentialsPath: credsPath, io });
          assert.strictEqual(badCode, 1);
          assert.ok(!stdout.includes('hunter2') && !stderr.includes('hunter2'));
          assert.ok(!stdout.includes('dkr_secret_') && !stderr.includes('dkr_secret_'));
          if (badArgs[1] === '--all') {
            assert.match(stderr, /Cannot combine --all with --url/);
          }
        }
        assert.strictEqual(revokedClients.length, revokesBeforeParseErrors);
        assert.ok(getOriginCredential(origin, credsPath));

        // 6. logout keeps record and exits non-zero when /revoke fails.
        revokeFailOrigins = new Set([origin]);
        stdout = '';
        stderr = '';
        const failLogout = await runCli(['logout', '--url', origin], {
          credentialsPath: credsPath,
          io,
        });
        assert.strictEqual(failLogout, 1);
        assert.ok(getOriginCredential(origin, credsPath), 'Record must stay when /revoke fails');

        // 7. logout --all partial failure with TWO real HTTP revocation servers (A-8) + warning when no revocationEndpoint (A-18).
        const secondRevoked: Array<{ clientId: string; token: string }> = [];
        await withMockApiServer(
          (req, res) => {
            const chunks: Buffer[] = [];
            req.on('data', (c: Buffer) => chunks.push(c));
            req.on('end', () => {
              const form = new URLSearchParams(Buffer.concat(chunks).toString('utf8'));
              if (req.url === '/revoke') {
                secondRevoked.push({
                  clientId: form.get('client_id') || '',
                  token: form.get('token') || '',
                });
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end('{}');
                return;
              }
              res.writeHead(404);
              res.end();
            });
          },
          async ({ url: url2 }) => {
            const secondOrigin = normalizeOrigin(url2);
            const noRevokeOrigin = 'https://norevoke.example.com';
            await updateStore(credsPath, ({ store, save }) => {
              save({
                version: 1,
                origins: {
                  ...store.origins,
                  [secondOrigin]: makeRecord(secondOrigin, {
                    clientId: 'dkc_second',
                    refreshToken: 'dkr_second',
                  }),
                  [noRevokeOrigin]: makeRecord(noRevokeOrigin, {
                    revocationEndpoint: undefined,
                  }),
                },
              });
            });
            stdout = '';
            stderr = '';
            const partialAll = await runCli(['logout', '--all'], {
              credentialsPath: credsPath,
              io,
            });
            assert.strictEqual(partialAll, 1);
            assert.deepStrictEqual(secondRevoked, [
              { clientId: 'dkc_second', token: 'dkr_second' },
            ]);
            assert.strictEqual(getOriginCredential(secondOrigin, credsPath), null);
            assert.strictEqual(getOriginCredential(noRevokeOrigin, credsPath), null);
            assert.match(stderr, /User Settings/);
            assert.ok(getOriginCredential(origin, credsPath));
          },
        );

        // 8. --device fails clearly when server does not advertise device_authorization_endpoint.
        advertiseDevice = false;
        const noDeviceCode = await runCli(['login', '--url', origin, '--device'], {
          credentialsPath: credsPath,
          io,
        });
        assert.strictEqual(noDeviceCode, 1);
      },
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('Real stdio child process: zero non-JSON-RPC stdout bytes, resident-only vs staff policy, DOORKING_API_KEY precedence, and fail-closed on revoked session', async (t) => {
  const dir = makeTempDir();
  const entryPath = path.resolve(import.meta.dirname, '../src/index.ts');
  let sessionMode: 'resident' | 'staff' | 'revoked' = 'resident';
  let lastSessionOriginHeader = '';

  try {
    await withMockApiServer(
      (req, res) => {
        if (req.url === '/api/session') {
          lastSessionOriginHeader = String(req.headers['x-doorking-mcp-origin'] || '');
          const origin = lastSessionOriginHeader || `http://${req.headers.host || '127.0.0.1'}`;
          res.writeHead(200, { 'Content-Type': 'application/json' });
          if (sessionMode === 'revoked') {
            res.end(JSON.stringify({ loggedIn: false }));
            return;
          }
          res.end(
            JSON.stringify({
              loggedIn: true,
              username: sessionMode === 'resident' ? 'res1' : 'staff1',
              authClass: 'full',
              isResidentOnly: sessionMode === 'resident',
              mcpGrant: {
                clientName: 'Stdio CLI',
                scopes: ['doorking:read', 'doorking:portal', 'doorking:stage'],
                relays: { '5550100': [1] },
                allowActivity: false,
                origin,
              },
            }),
          );
          return;
        }
        if (req.url === '/token') {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'invalid_grant' }));
          return;
        }
        if (req.url === '/revoke') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end('{}');
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ gates: [] }));
      },
      async ({ url }) => {
        const origin = normalizeOrigin(url);
        const credsPath = path.join(dir, 'credentials.json');
        await updateStore(credsPath, ({ save }) => {
          save({ version: 1, origins: { [origin]: makeRecord(origin) } });
        });

        const runStdioListTools = async (
          extraEnv: Record<string, string>,
        ): Promise<{ toolNames: string[]; rawStdout: string }> => {
          const child = trackChild(
            t,
            spawn(process.execPath, [entryPath], {
              env: {
                ...process.env,
                DOORKING_API_URL: url,
                DOORKING_MCP_CREDENTIALS_FILE: credsPath,
                DOORKING_ALLOW_WRITES: 'true',
                DOORKING_ALLOW_PHYSICAL: 'false',
                DOORKING_API_KEY: '',
                DOORKING_MCP_ORIGIN: '',
                ...extraEnv,
              },
              stdio: ['pipe', 'pipe', 'pipe'],
            }),
          );
          let rawStdout = '';
          child.stdout.on('data', (c: Buffer) => {
            rawStdout += c.toString('utf8');
          });

          await waitForLine(child, /Running on stdio/);
          // Zero non-JSON-RPC bytes on stdout during boot!
          assert.strictEqual(rawStdout, '');

          child.stdin.write(
            `${JSON.stringify({
              jsonrpc: '2.0',
              id: 1,
              method: 'initialize',
              params: {
                protocolVersion: '2025-11-25',
                capabilities: {},
                clientInfo: { name: 'test', version: '1.0.0' },
              },
            })}\n`,
          );
          await waitForLine(child, /"id":1/);

          child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' })}\n`);
          const toolsLine = await waitForLine(child, /"id":2/);
          child.kill('SIGTERM');
          await waitForExit(child);

          // Every single line on stdout must be valid JSON-RPC.
          for (const line of rawStdout.trim().split('\n')) {
            const parsed = JSON.parse(line) as { jsonrpc?: string };
            assert.strictEqual(parsed.jsonrpc, '2.0');
          }
          const resp = JSON.parse(toolsLine) as { result: { tools: Array<{ name: string }> } };
          return { toolNames: resp.result.tools.map((t) => t.name), rawStdout };
        };

        // 1. Resident-only OAuth session registers ONLY portal tools.
        sessionMode = 'resident';
        const resTools = await runStdioListTools({});
        assert.ok(resTools.toolNames.includes('open_my_gate'));
        assert.ok(!resTools.toolNames.includes('list_gates'));
        assert.strictEqual(lastSessionOriginHeader, origin);

        // 2. Staff + portal OAuth session registers intersected staff + portal tools (writes=true, physical=false).
        sessionMode = 'staff';
        const staffTools = await runStdioListTools({});
        assert.ok(staffTools.toolNames.includes('list_gates'));
        assert.ok(staffTools.toolNames.includes('open_my_gate'));
        assert.ok(staffTools.toolNames.includes('upsert_directory_entry'));
        assert.ok(!staffTools.toolNames.includes('send_to_gate'));

        // 3. DOORKING_API_KEY overrides stored OAuth credentials (even when session would be revoked).
        sessionMode = 'revoked';
        const keyTools = await runStdioListTools({ DOORKING_API_KEY: 'dkg_override_key' });
        assert.ok(keyTools.toolNames.includes('list_gates'));
        assert.ok(!keyTools.toolNames.includes('open_my_gate'));

        // 4. Revoked OAuth session fails closed with exit 1 and zero stdout bytes.
        const revokedChild = trackChild(
          t,
          spawn(process.execPath, [entryPath], {
            env: {
              ...process.env,
              DOORKING_API_URL: url,
              DOORKING_MCP_CREDENTIALS_FILE: credsPath,
              DOORKING_API_KEY: '',
              DOORKING_MCP_ORIGIN: '',
            },
            stdio: ['pipe', 'pipe', 'pipe'],
          }),
        );
        let revokedStdout = '';
        revokedChild.stdout.on('data', (c: Buffer) => {
          revokedStdout += c.toString('utf8');
        });
        const exit = await waitForExit(revokedChild);
        assert.strictEqual(exit.code, 1);
        assert.strictEqual(revokedStdout, '');
      },
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('Real src/index.ts: SIGTERM mid-body saves rotated token (A-2/A-16), relay 0 exposes entrance tools (A-1), static dkg_/dkm_ origin headers (A-12), and >100KB piped status --json drains cleanly (A-15)', async (t) => {
  const dir = makeTempDir();
  const entryPath = path.resolve(import.meta.dirname, '../src/index.ts');
  let mode: 'midbody-refresh' | 'relay0' | 'static-headers' = 'midbody-refresh';
  const seenGatesHeaders: Array<{ auth: string; origin: string }> = [];
  const bodyGate: {
    onHeadersSent: (() => void) | null;
    sendBody: (() => void) | null;
  } = { onHeadersSent: null, sendBody: null };

  try {
    await withMockApiServer(
      (req, res) => {
        if (req.url === '/api/session') {
          const origin = String(
            req.headers['x-doorking-mcp-origin'] || `http://${req.headers.host || '127.0.0.1'}`,
          );
          res.writeHead(200, { 'Content-Type': 'application/json' });
          if (mode === 'midbody-refresh' && req.headers.authorization === 'Bearer dkm_stale') {
            res.end(JSON.stringify({ loggedIn: false }));
            return;
          }
          res.end(
            JSON.stringify({
              loggedIn: true,
              authClass: 'social_resident',
              isResidentOnly: true,
              mcpGrant: {
                clientName: 'Stdio CLI',
                scopes: ['doorking:portal'],
                relays: { '5550100': [0] },
                allowActivity: false,
                origin,
              },
            }),
          );
          return;
        }
        if (req.url === '/token') {
          // Send 200 HTTP headers immediately, then hold the JSON body until SIGTERM arrives!
          const payload = JSON.stringify({
            access_token: 'dkm_rotated_midbody',
            refresh_token: 'dkr_rotated_midbody',
            expires_in: 3600,
            scope: 'doorking:portal',
          });
          res.writeHead(200, {
            'Content-Type': 'application/json',
            'Content-Length': String(Buffer.byteLength(payload)),
          });
          res.flushHeaders();
          const notify = bodyGate.onHeadersSent;
          bodyGate.onHeadersSent = null;
          bodyGate.sendBody = () => {
            res.end(payload);
          };
          notify?.();
          return;
        }
        if (req.url === '/api/gates' || req.url === '/api/key-info') {
          seenGatesHeaders.push({
            auth: String(req.headers.authorization || ''),
            origin: String(req.headers['x-doorking-mcp-origin'] || ''),
          });
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            req.url === '/api/key-info'
              ? JSON.stringify({ phone: '5550100', name: 'Gate A', scopes: ['read'] })
              : JSON.stringify({ gates: [] }),
          );
          return;
        }
        res.writeHead(404);
        res.end();
      },
      async ({ url }) => {
        const origin = normalizeOrigin(url);
        const credsPath = path.join(dir, 'credentials.json');
        await updateStore(credsPath, ({ save }) => {
          save({
            version: 1,
            origins: {
              [origin]: makeRecord(origin, {
                accessToken: 'dkm_stale',
                refreshToken: 'dkr_stale',
                expiresAt: Date.now() + 3600_000,
              }),
            },
          });
        });

        // 1. Real src/index.ts receives SIGTERM after /token 200 headers arrive and before body finishes.
        mode = 'midbody-refresh';
        const headersArrived = Promise.withResolvers<void>();
        bodyGate.onHeadersSent = headersArrived.resolve;
        const termProc = trackChild(
          t,
          spawn(process.execPath, [entryPath], {
            env: {
              ...process.env,
              DOORKING_API_URL: url,
              DOORKING_MCP_CREDENTIALS_FILE: credsPath,
              DOORKING_API_KEY: '',
              DOORKING_MCP_ORIGIN: '',
            },
            stdio: ['pipe', 'pipe', 'pipe'],
          }),
        );
        let termStderr = '';
        termProc.stderr.on('data', (c: Buffer) => {
          termStderr += c.toString('utf8');
        });
        await Promise.race([
          headersArrived.promise,
          waitForExit(termProc).then((r) => {
            throw new Error(`termProc exited before headers: ${JSON.stringify(r)} ${termStderr}`);
          }),
        ]);
        termProc.kill('SIGTERM');
        // Brief real delay for SIGTERM delivery while response body is still in-flight.
        await new Promise((r) => setTimeout(r, 80));
        const finishBody = bodyGate.sendBody;
        bodyGate.sendBody = null;
        finishBody?.();
        const termExit = await waitForExit(termProc);
        assert.strictEqual(termExit.code, 0, termStderr);
        assert.strictEqual(
          getOriginCredential(origin, credsPath)?.refreshToken,
          'dkr_rotated_midbody',
        );

        // 2. Real src/index.ts with Relay 0 grant exposes open_my_gate and list_my_gate_entrances (A-1).
        mode = 'relay0';
        const r0Proc = trackChild(
          t,
          spawn(process.execPath, [entryPath], {
            env: {
              ...process.env,
              DOORKING_API_URL: url,
              DOORKING_MCP_CREDENTIALS_FILE: credsPath,
              DOORKING_API_KEY: '',
              DOORKING_MCP_ORIGIN: '',
            },
            stdio: ['pipe', 'pipe', 'pipe'],
          }),
        );
        await waitForLine(r0Proc, /Running on stdio/);
        r0Proc.stdin.write(
          `${JSON.stringify({
            jsonrpc: '2.0',
            id: 1,
            method: 'initialize',
            params: {
              protocolVersion: '2025-11-25',
              capabilities: {},
              clientInfo: { name: 'r0', version: '1.0.0' },
            },
          })}\n`,
        );
        await waitForLine(r0Proc, /"id":1/);
        r0Proc.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' })}\n`);
        const r0ToolsLine = await waitForLine(r0Proc, /"id":2/);
        r0Proc.kill('SIGTERM');
        await waitForExit(r0Proc);
        const r0Names = (
          JSON.parse(r0ToolsLine) as { result: { tools: Array<{ name: string }> } }
        ).result.tools.map((t) => t.name);
        assert.ok(r0Names.includes('open_my_gate'));
        assert.ok(r0Names.includes('list_my_gate_entrances'));
        assert.ok(!r0Names.includes('list_gates'));

        // 3. Static dkg_ omits X-Doorking-Mcp-Origin while static dkm_ forwards it through real index.ts (A-12).
        mode = 'static-headers';
        for (const [key, expectedOrigin] of [
          ['dkg_static_gate_key', ''],
          ['dkm_static_oauth_tok', 'https://gate.example.com'],
        ] as const) {
          seenGatesHeaders.length = 0;
          const p = trackChild(
            t,
            spawn(process.execPath, [entryPath], {
              env: {
                ...process.env,
                DOORKING_API_URL: url,
                DOORKING_API_KEY: key,
                DOORKING_MCP_ORIGIN: 'https://gate.example.com',
                DOORKING_MCP_CREDENTIALS_FILE: credsPath,
              },
              stdio: ['pipe', 'pipe', 'pipe'],
            }),
          );
          await waitForLine(p, /Running on stdio/);
          p.stdin.write(
            `${JSON.stringify({
              jsonrpc: '2.0',
              id: 1,
              method: 'initialize',
              params: {
                protocolVersion: '2025-11-25',
                capabilities: {},
                clientInfo: { name: 'hdr', version: '1.0.0' },
              },
            })}\n`,
          );
          await waitForLine(p, /"id":1/);
          p.stdin.write(
            `${JSON.stringify({
              jsonrpc: '2.0',
              id: 2,
              method: 'tools/call',
              params: { name: 'list_gates', arguments: {} },
            })}\n`,
          );
          await waitForLine(p, /"id":2/);
          p.kill('SIGTERM');
          await waitForExit(p);
          assert.strictEqual(seenGatesHeaders[0]?.origin, expectedOrigin);
        }

        // 4. Large piped status --json (>100KB) drains completely without truncation (A-15).
        const bigPath = path.join(dir, 'big-credentials.json');
        const manyOrigins: Record<string, StoredOAuthOriginRecord> = {};
        for (let i = 0; i < 400; i += 1) {
          const o = `https://gate-${i}.example.com`;
          manyOrigins[o] = makeRecord(o, { clientId: `dkc_client_${i}` });
        }
        await updateStore(bigPath, ({ save }) => {
          save({ version: 1, origins: manyOrigins });
        });
        const pipeProc = trackChild(
          t,
          spawn(process.execPath, [entryPath, 'status', '--json'], {
            env: { ...process.env, DOORKING_MCP_CREDENTIALS_FILE: bigPath },
            stdio: ['ignore', 'pipe', 'pipe'],
          }),
        );
        const outChunks: Buffer[] = [];
        pipeProc.stdout.on('data', (c: Buffer) => outChunks.push(c));
        const pipeClosed = Promise.withResolvers<number | null>();
        pipeProc.once('close', (code) => pipeClosed.resolve(code));
        assert.strictEqual(await pipeClosed.promise, 0);
        const fullOut = Buffer.concat(outChunks).toString('utf8');
        assert.ok(fullOut.length > 100_000, `Expected >100KB JSON, got ${fullOut.length}`);
        const parsedBig = JSON.parse(fullOut) as { origins: unknown[] };
        assert.strictEqual(parsedBig.origins.length, 400);
      },
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('Pre-login store check + rollback revoke on save failure (A-5), dropped refresh body (A-7), invalid_grant in-memory clear (A-17), and status --verify multi-origin & updatedAt refresh (A-19/A-20)', async () => {
  const dir = makeTempDir();
  try {
    let discoveryCalls = 0;
    let revokeCalls = 0;
    let refreshMode: 'drop-body' | 'rotate' | 'invalid_grant' = 'drop-body';

    await withMockApiServer(
      (req, res) => {
        const chunks: Buffer[] = [];
        req.on('data', (c: Buffer) => chunks.push(c));
        req.on('end', () => {
          const host = req.headers.host || '127.0.0.1';
          const origin = `http://${host}`;
          if (req.url === '/.well-known/oauth-authorization-server') {
            discoveryCalls += 1;
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(
              JSON.stringify({
                issuer: origin,
                device_authorization_endpoint: `${origin}/oauth/device_authorization`,
                token_endpoint: `${origin}/token`,
                registration_endpoint: `${origin}/register`,
                revocation_endpoint: `${origin}/revoke`,
                grant_types_supported: [MCP_DEVICE_GRANT_TYPE, 'refresh_token'],
              }),
            );
            return;
          }
          if (req.url === '/register') {
            res.writeHead(201, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ client_id: 'dkc_savefail' }));
            return;
          }
          if (req.url === '/oauth/device_authorization') {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(
              JSON.stringify({
                device_code: 'dev_sf',
                user_code: 'BCDF-SAVE',
                verification_uri: `${origin}/oauth/device`,
                expires_in: 600,
                interval: 5,
              }),
            );
            return;
          }
          if (req.url === '/revoke') {
            revokeCalls += 1;
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end('{}');
            return;
          }
          if (req.url === '/token') {
            const form = new URLSearchParams(Buffer.concat(chunks).toString('utf8'));
            if (form.get('grant_type') === MCP_DEVICE_GRANT_TYPE) {
              res.writeHead(200, { 'Content-Type': 'application/json' });
              res.end(
                JSON.stringify({
                  access_token: 'dkm_unsaved',
                  refresh_token: 'dkr_unsaved',
                  expires_in: 3600,
                  scope: 'doorking:read',
                }),
              );
              return;
            }
            if (refreshMode === 'drop-body') {
              res.writeHead(400, { 'Content-Type': 'application/json', 'Content-Length': '500' });
              res.write('{"error":"trunc');
              res.flushHeaders();
              setTimeout(() => req.socket.destroy(), 10);
              return;
            }
            if (refreshMode === 'invalid_grant') {
              res.writeHead(400, { 'Content-Type': 'application/json' });
              res.end(JSON.stringify({ error: 'invalid_grant' }));
              return;
            }
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(
              JSON.stringify({
                access_token: 'dkm_status_fresh',
                refresh_token: 'dkr_status_fresh',
                expires_in: 3600,
                scope: 'doorking:read',
              }),
            );
            return;
          }
          if (req.url === '/api/session') {
            if (req.headers.authorization === 'Bearer dkm_status_old') {
              res.writeHead(200, { 'Content-Type': 'application/json' });
              res.end(JSON.stringify({ loggedIn: false }));
              return;
            }
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(
              JSON.stringify({
                loggedIn: true,
                authClass: 'full',
                isResidentOnly: false,
                mcpGrant: {
                  clientName: 'CLI',
                  scopes: ['doorking:read'],
                  relays: {},
                  allowActivity: false,
                  origin,
                },
              }),
            );
            return;
          }
          res.writeHead(404);
          res.end();
        });
      },
      async ({ url }) => {
        const origin = normalizeOrigin(url);

        // 1. Pre-login store check fails BEFORE discovery on corrupt store (A-5).
        const corruptPath = path.join(dir, 'corrupt.json');
        fs.writeFileSync(corruptPath, '{not json', { mode: 0o600 });
        const corruptCode = await runCli(['login', '--url', origin, '--device'], {
          credentialsPath: corruptPath,
          io: { stdout: () => {}, stderr: () => {} },
        });
        assert.strictEqual(corruptCode, 1);
        assert.strictEqual(
          discoveryCalls,
          0,
          'Login must fail before contacting AS on corrupt store',
        );

        // 2. If final updateStore fails (symlink lock), login revokes the unsaved grant before failing (A-5).
        const sfDir = path.join(dir, 'savefail');
        fs.mkdirSync(sfDir, { recursive: true });
        const sfPath = path.join(sfDir, 'credentials.json');
        const decoy = path.join(sfDir, 'decoy');
        fs.writeFileSync(decoy, 'x', { mode: 0o600 });
        fs.symlinkSync(decoy, credentialsLockPath(sfPath));
        revokeCalls = 0;
        const sfCode = await runCli(['login', '--url', origin, '--device'], {
          credentialsPath: sfPath,
          io: { stdout: () => {}, stderr: () => {} },
          sleep: () => Promise.resolve(),
        });
        assert.strictEqual(sfCode, 1);
        assert.strictEqual(revokeCalls, 1, 'Unsaved grant must be revoked when final save fails');

        // 3. Dropped body after 400 headers on refresh throws OAuthRefreshRetryableError and keeps record (A-7).
        const credsPath = path.join(dir, 'creds.json');
        const oldUpdatedAt = '2026-01-01T00:00:00.000Z';
        const initial = makeRecord(origin, {
          accessToken: 'dkm_status_old',
          refreshToken: 'dkr_status_old',
          expiresAt: Date.now() - 1_000,
          updatedAt: oldUpdatedAt,
        });
        await updateStore(credsPath, ({ save }) => {
          save({ version: 1, origins: { [origin]: initial } });
        });
        refreshMode = 'drop-body';
        const dropProv = new OAuthTokenProvider({
          origin,
          credentialsPath: credsPath,
          initialRecord: initial,
        });
        await assert.rejects(
          () => dropProv.getToken({ forceRefresh: true }),
          (err: unknown) => err instanceof OAuthRefreshRetryableError,
        );
        assert.ok(
          getOriginCredential(origin, credsPath),
          'Record must stay after dropped refresh body',
        );

        // 4. status --verify without --url verifies all stored origins and updates both expiresAt & updatedAt (A-19/A-20).
        refreshMode = 'rotate';
        let stOut = '';
        const stCode = await runCli(['status', '--verify', '--json'], {
          credentialsPath: credsPath,
          env: {},
          io: {
            stdout: (t) => {
              stOut += t;
            },
            stderr: () => {},
          },
        });
        assert.strictEqual(stCode, 0);
        const stJson = JSON.parse(stOut) as {
          origins: Array<{
            origin: string;
            verified: boolean;
            updatedAt: string;
            expired: boolean;
          }>;
        };
        assert.strictEqual(stJson.origins.length, 1);
        assert.strictEqual(stJson.origins[0]?.verified, true);
        assert.strictEqual(stJson.origins[0]?.expired, false);
        assert.notStrictEqual(stJson.origins[0]?.updatedAt, oldUpdatedAt);

        // 5. After invalid_grant clear, dead token is invalidated in memory (no extra HTTP round-trip, A-17).
        const curRec = getOriginCredential(origin, credsPath);
        assert.ok(curRec);
        const igProv = new OAuthTokenProvider({
          origin,
          credentialsPath: credsPath,
          initialRecord: curRec,
        });
        refreshMode = 'invalid_grant';
        await assert.rejects(
          () => igProv.getToken({ forceRefresh: true, failedToken: curRec.accessToken }),
          (err: unknown) => err instanceof OAuthReauthRequiredError,
        );
        // Immediate next getToken() must NOT return the dead token from memory; it sees missing disk record!
        await assert.rejects(
          () => igProv.getToken(),
          (err: unknown) =>
            err instanceof OAuthCredentialsChangedError && /doorking-mcp login/.test(err.message),
        );
      },
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('Round 2 regressions: B-2 invalid destination on verify vs offline status, B-3 shutdown skips stalled revoke, B-4 refresh-then-503 metadata, B-5 login missing-endpoint warnings, B-6 large 502 exit, A-16 SIGTERM startup failure, A-19 two-origin routing', async (t) => {
  const dir = makeTempDir();
  const entryPath = path.resolve(import.meta.dirname, '../src/index.ts');

  try {
    // 1. B-6: Large 100KB 502 body on discovery cancels body and exits well under 3s.
    await withMockApiServer(
      (_req, res) => {
        const big = 'x'.repeat(100_000);
        res.writeHead(502, {
          'Content-Type': 'text/plain',
          'Content-Length': String(big.length),
        });
        res.end(big);
      },
      async ({ url }) => {
        const credsPath = path.join(dir, 'b6.json');
        const started = Date.now();
        const proc = trackChild(
          t,
          spawn(process.execPath, [entryPath, 'login', '--url', url, '--device'], {
            env: { ...process.env, DOORKING_MCP_CREDENTIALS_FILE: credsPath },
            stdio: ['ignore', 'pipe', 'pipe'],
          }),
        );
        const closed = Promise.withResolvers<number | null>();
        proc.once('close', (code) => closed.resolve(code));
        assert.strictEqual(await closed.promise, 1);
        assert.ok(Date.now() - started < 3_000, 'CLI must cancel unread 502 body and exit quickly');
      },
    );

    // 2. B-3 / C-4: beginShutdown() skips revocation when already shutting down AND returns
    //    immediately without waiting when SIGTERM arrives while post-unlock /revoke is already held!
    let revokeStarted = false;
    const revokeHold: { onArrived: (() => void) | null; release: (() => void) | null } = {
      onArrived: null,
      release: null,
    };
    await withMockApiServer(
      (req, res) => {
        if (req.url === '/token') {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'invalid_grant' }));
          return;
        }
        if (req.url === '/revoke') {
          revokeStarted = true;
          const notify = revokeHold.onArrived;
          revokeHold.onArrived = null;
          revokeHold.release = () => {
            res.writeHead(200);
            res.end('{}');
          };
          notify?.();
          return;
        }
        res.writeHead(404);
        res.end();
      },
      async ({ url }) => {
        const origin = normalizeOrigin(url);
        const b3Path = path.join(dir, 'b3.json');
        const rec = makeRecord(origin, { expiresAt: Date.now() - 1_000 });
        await updateStore(b3Path, ({ save }) => {
          save({ version: 1, origins: { [origin]: rec } });
        });

        // 2a. Shutdown starts before /revoke is sent -> skips optional revocation.
        const prov1 = new OAuthTokenProvider({
          origin,
          credentialsPath: b3Path,
          initialRecord: rec,
        });
        const refreshP1 = prov1.getToken({ forceRefresh: true }).catch((e: unknown) => e);
        const t0 = Date.now();
        await prov1.beginShutdown();
        assert.ok(Date.now() - t0 < 1_000, 'beginShutdown must not wait on /revoke');
        assert.ok((await refreshP1) instanceof OAuthReauthRequiredError);
        assert.strictEqual(revokeStarted, false, 'Shutdown skips optional post-unlock revocation');

        // 2b. Shutdown arrives AFTER /revoke is already in-flight & held -> beginShutdown returns
        //     immediately (<1s) while /revoke is still held (proves lockedRefreshPromise separation!).
        await updateStore(b3Path, ({ save }) => {
          save({ version: 1, origins: { [origin]: rec } });
        });
        const revokeArrived = Promise.withResolvers<void>();
        revokeHold.onArrived = revokeArrived.resolve;
        const prov2 = new OAuthTokenProvider({
          origin,
          credentialsPath: b3Path,
          initialRecord: rec,
        });
        const refreshP2 = prov2.getToken({ forceRefresh: true }).catch((e: unknown) => e);
        await Promise.race([
          revokeArrived.promise,
          refreshP2.then((settled) => {
            throw new Error('refreshP2 settled early before /revoke arrived', { cause: settled });
          }),
        ]);
        assert.strictEqual(revokeStarted, true);
        const t1 = Date.now();
        await prov2.beginShutdown();
        assert.ok(
          Date.now() - t1 < 1_000,
          'beginShutdown must return immediately while post-unlock /revoke is still held',
        );
        const releaseRevoke = revokeHold.release;
        revokeHold.release = null;
        releaseRevoke?.();
        assert.ok((await refreshP2) instanceof OAuthReauthRequiredError);
      },
    );

    // 3. A-16: Real src/index.ts receives SIGTERM while startup refresh is held, then refresh fails 503 -> exit 0!
    const failGate: { onArrived: (() => void) | null; failNow: (() => void) | null } = {
      onArrived: null,
      failNow: null,
    };
    await withMockApiServer(
      (req, res) => {
        if (req.url === '/api/session') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ loggedIn: false }));
          return;
        }
        if (req.url === '/token') {
          const notify = failGate.onArrived;
          failGate.onArrived = null;
          failGate.failNow = () => {
            res.writeHead(503, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ error: 'server_error' }));
          };
          notify?.();
          return;
        }
        res.writeHead(404);
        res.end();
      },
      async ({ url }) => {
        const origin = normalizeOrigin(url);
        const a16Path = path.join(dir, 'a16.json');
        await updateStore(a16Path, ({ save }) => {
          save({
            version: 1,
            origins: { [origin]: makeRecord(origin, { expiresAt: Date.now() + 3600_000 }) },
          });
        });
        const arrived = Promise.withResolvers<void>();
        failGate.onArrived = arrived.resolve;
        const p = trackChild(
          t,
          spawn(process.execPath, [entryPath], {
            env: {
              ...process.env,
              DOORKING_API_URL: url,
              DOORKING_MCP_CREDENTIALS_FILE: a16Path,
              DOORKING_API_KEY: '',
              DOORKING_MCP_ORIGIN: '',
            },
            stdio: ['pipe', 'pipe', 'pipe'],
          }),
        );
        await Promise.race([
          arrived.promise,
          waitForExit(p).then((exitRes) => {
            throw new Error(
              `stdio child exited early before startup /token arrived: ${JSON.stringify(exitRes)}`,
            );
          }),
        ]);
        p.kill('SIGTERM');
        await new Promise((r) => setTimeout(r, 80));
        const triggerFail = failGate.failNow;
        failGate.failNow = null;
        triggerFail?.();
        const res = await waitForExit(p);
        assert.strictEqual(
          res.code,
          0,
          'Startup catch must return cleanly when shuttingDown is true',
        );
      },
    );

    // 4. B-2 + B-4 + A-19: Two origins, internal API URL mapping, invalid destination failure, and refresh-then-503 metadata.
    let origin1DirectCalls = 0;
    let internalCalls = 0;
    let origin2DirectCalls = 0;
    let internalSessionStatus = 200;

    await withMockApiServer(
      (req, res) => {
        if (req.url === '/api/session') {
          origin1DirectCalls += 1;
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ loggedIn: false }));
          return;
        }
        if (req.url === '/token') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              access_token: 'dkm_rotated_b4',
              refresh_token: 'dkr_rotated_b4',
              expires_in: 3600,
              scope: 'doorking:read',
            }),
          );
          return;
        }
        res.writeHead(404);
        res.end();
      },
      async ({ url: url1 }) => {
        await withMockApiServer(
          (req, res) => {
            if (req.url === '/api/session') {
              internalCalls += 1;
              if (internalSessionStatus !== 200) {
                res.writeHead(internalSessionStatus, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ error: 'down' }));
                return;
              }
              res.writeHead(200, { 'Content-Type': 'application/json' });
              res.end(
                JSON.stringify({
                  loggedIn: true,
                  authClass: 'full',
                  isResidentOnly: false,
                  mcpGrant: {
                    clientName: 'CLI',
                    scopes: ['doorking:read'],
                    relays: {},
                    allowActivity: false,
                    origin: String(req.headers['x-doorking-mcp-origin'] || ''),
                  },
                }),
              );
              return;
            }
            res.writeHead(404);
            res.end();
          },
          async ({ url: internalUrl }) => {
            await withMockApiServer(
              (req, res) => {
                if (req.url === '/api/session') {
                  origin2DirectCalls += 1;
                  res.writeHead(200, { 'Content-Type': 'application/json' });
                  res.end(
                    JSON.stringify({
                      loggedIn: true,
                      authClass: 'full',
                      isResidentOnly: false,
                      mcpGrant: {
                        clientName: 'CLI',
                        scopes: ['doorking:read'],
                        relays: {},
                        allowActivity: false,
                        origin: `http://${req.headers.host || '127.0.0.1'}`,
                      },
                    }),
                  );
                  return;
                }
                res.writeHead(404);
                res.end();
              },
              async ({ url: url2 }) => {
                const o1 = normalizeOrigin(url1);
                const o2 = normalizeOrigin(url2);
                const multiPath = path.join(dir, 'multi.json');
                await updateStore(multiPath, ({ save }) => {
                  save({
                    version: 1,
                    origins: {
                      [o1]: makeRecord(o1),
                      [o2]: makeRecord(o2),
                    },
                  });
                });

                // 4a. B-2: Invalid configured destination fails `status --verify` with 0 HTTP calls,
                //     while plain offline `status --json` still succeeds!
                let out = '';
                const offlineCode = await runCli(['status', '--json'], {
                  credentialsPath: multiPath,
                  env: { DOORKING_API_URL: 'http://insecure.example.com' },
                  io: {
                    stdout: (t) => {
                      out += t;
                    },
                    stderr: () => {},
                  },
                });
                assert.strictEqual(offlineCode, 0);
                assert.strictEqual((JSON.parse(out) as { origins: unknown[] }).origins.length, 2);

                const badVerifyCode = await runCli(['status', '--verify', '--json'], {
                  credentialsPath: multiPath,
                  env: { DOORKING_API_URL: 'http://insecure.example.com' },
                  io: { stdout: () => {}, stderr: () => {} },
                });
                assert.strictEqual(badVerifyCode, 1);
                assert.strictEqual(origin1DirectCalls, 0);
                assert.strictEqual(origin2DirectCalls, 0);

                // 4a2. C-2: Spaces-only DOORKING_API_URL fails `status --verify` with Invalid DOORKING_API_URL.
                //      and 0 probes, while plain offline `status` still exits 0.
                assert.strictEqual(
                  await runCli(['status', '--json'], {
                    credentialsPath: multiPath,
                    env: { DOORKING_API_URL: '   ' },
                    io: { stdout: () => {}, stderr: () => {} },
                  }),
                  0,
                );
                let spacesErr = '';
                const spacesVerifyCode = await runCli(['status', '--verify', '--json'], {
                  credentialsPath: multiPath,
                  env: { DOORKING_API_URL: '   ' },
                  io: {
                    stdout: () => {},
                    stderr: (t) => {
                      spacesErr += t;
                    },
                  },
                });
                assert.strictEqual(spacesVerifyCode, 1);
                assert.match(spacesErr, /Invalid DOORKING_API_URL\./);
                assert.strictEqual(origin1DirectCalls, 0);
                assert.strictEqual(origin2DirectCalls, 0);

                // 4b. A-19: Two origins with DOORKING_API_URL mapping o1 to internalUrl while o2 probes directly!
                out = '';
                const multiCode = await runCli(['status', '--verify', '--json'], {
                  credentialsPath: multiPath,
                  env: { DOORKING_API_URL: internalUrl, DOORKING_MCP_ORIGIN: o1 },
                  io: {
                    stdout: (t) => {
                      out += t;
                    },
                    stderr: () => {},
                  },
                });
                assert.strictEqual(multiCode, 0);
                assert.strictEqual(origin1DirectCalls, 0, 'o1 must route via internalUrl');
                assert.strictEqual(internalCalls, 1, 'o1 must hit internalUrl');
                assert.strictEqual(origin2DirectCalls, 1, 'o2 must probe its own origin directly');

                // 4c. B-4: Proactive refresh succeeds and saves new record, then probe returns 503 ->
                //     status --verify --json reports verified:false AND the newly saved expiresAt/updatedAt!
                const oldUpdated = '2026-01-01T00:00:00.000Z';
                await updateStore(multiPath, ({ store, save }) => {
                  const cur = store.origins[o1];
                  assert.ok(cur);
                  save({
                    version: 1,
                    origins: {
                      ...store.origins,
                      [o1]: { ...cur, expiresAt: Date.now() - 1_000, updatedAt: oldUpdated },
                    },
                  });
                });
                internalSessionStatus = 503;
                out = '';
                const b4Code = await runCli(['status', '--verify', '--json'], {
                  credentialsPath: multiPath,
                  env: { DOORKING_API_URL: internalUrl, DOORKING_MCP_ORIGIN: o1 },
                  io: {
                    stdout: (t) => {
                      out += t;
                    },
                    stderr: () => {},
                  },
                });
                assert.strictEqual(b4Code, 1);
                const savedAfterB4 = getOriginCredential(o1, multiPath);
                assert.ok(savedAfterB4);
                const b4Json = JSON.parse(out) as {
                  origins: Array<{
                    origin: string;
                    verified: boolean;
                    expired: boolean;
                    updatedAt: string;
                    expiresAt: string;
                  }>;
                };
                const entry1 = b4Json.origins.find((e) => e.origin === o1);
                assert.ok(entry1);
                assert.strictEqual(entry1.verified, false);
                assert.strictEqual(entry1.expired, false);
                assert.strictEqual(entry1.updatedAt, savedAfterB4.updatedAt);
                assert.strictEqual(
                  entry1.expiresAt,
                  new Date(savedAfterB4.expiresAt).toISOString(),
                );
              },
            );
          },
        );
      },
    );

    // 5. B-5: Login without revocation_endpoint warns on BOTH replacement login (exit 0) and save failure (exit 1).
    await withMockApiServer(
      (req, res) => {
        const host = req.headers.host || '127.0.0.1';
        const origin = `http://${host}`;
        if (req.url === '/.well-known/oauth-authorization-server') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              issuer: origin,
              device_authorization_endpoint: `${origin}/oauth/device_authorization`,
              token_endpoint: `${origin}/token`,
              registration_endpoint: `${origin}/register`,
              grant_types_supported: [MCP_DEVICE_GRANT_TYPE, 'refresh_token'],
            }),
          );
          return;
        }
        if (req.url === '/register') {
          res.writeHead(201, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ client_id: 'dkc_norev' }));
          return;
        }
        if (req.url === '/oauth/device_authorization') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              device_code: 'dev_nr',
              user_code: 'BCDF-NOREV',
              verification_uri: `${origin}/oauth/device`,
              expires_in: 600,
              interval: 5,
            }),
          );
          return;
        }
        if (req.url === '/token') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              access_token: 'dkm_nr',
              refresh_token: 'dkr_nr',
              expires_in: 3600,
              scope: 'doorking:read',
            }),
          );
          return;
        }
        res.writeHead(404);
        res.end();
      },
      async ({ url }) => {
        const origin = normalizeOrigin(url);
        const nrPath = path.join(dir, 'norev.json');
        await updateStore(nrPath, ({ save }) => {
          save({
            version: 1,
            origins: { [origin]: makeRecord(origin, { revocationEndpoint: undefined }) },
          });
        });
        let errText = '';
        const replCode = await runCli(['login', '--url', origin, '--device'], {
          credentialsPath: nrPath,
          io: {
            stdout: () => {},
            stderr: (t) => {
              errText += t;
            },
          },
          sleep: () => Promise.resolve(),
        });
        assert.strictEqual(replCode, 0);
        assert.match(errText, /User Settings/);

        const nrFailDir = path.join(dir, 'norev-fail');
        fs.mkdirSync(nrFailDir, { recursive: true });
        const nrFailPath = path.join(nrFailDir, 'credentials.json');
        const decoy = path.join(nrFailDir, 'decoy');
        fs.writeFileSync(decoy, 'x', { mode: 0o600 });
        fs.symlinkSync(decoy, credentialsLockPath(nrFailPath));
        errText = '';
        const failCode = await runCli(['login', '--url', origin, '--device'], {
          credentialsPath: nrFailPath,
          io: {
            stdout: () => {},
            stderr: (t) => {
              errText += t;
            },
          },
          sleep: () => Promise.resolve(),
        });
        assert.strictEqual(failCode, 1);
        assert.match(errText, /User Settings/);
      },
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
