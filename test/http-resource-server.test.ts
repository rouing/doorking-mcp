import test from 'node:test';
import assert from 'node:assert';
import http from 'node:http';
import zlib from 'node:zlib';
import { OAuthError, OAuthErrorCode } from '@modelcontextprotocol/server';
import { createApiTokenVerifier } from '../src/auth-verifier.ts';
import { loadHttpConfig, loadStdioConfig } from '../src/config.ts';
import { HostRegistry, normalizeHostHeader } from '../src/hosts.ts';
import { sanitizePath } from '../src/logger.ts';
import { parseJsonRpcResponse, withHttpTestHarness, withMockApiServer } from './helpers/harness.ts';

function readBody(req: http.IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  const done = Promise.withResolvers<string>();
  req.on('data', (chunk: Buffer) => chunks.push(chunk));
  req.on('end', () => done.resolve(Buffer.concat(chunks).toString('utf8')));
  req.on('error', done.reject);
  return done.promise;
}

function httpGet(
  url: string,
  headers: Record<string, string> = {},
): Promise<{ status: number; headers: http.IncomingHttpHeaders; body: string }> {
  const done = Promise.withResolvers<{
    status: number;
    headers: http.IncomingHttpHeaders;
    body: string;
  }>();
  const req = http.request(url, { method: 'GET', headers }, (res) => {
    const chunks: Buffer[] = [];
    res.on('data', (c: Buffer) => chunks.push(c));
    res.on('end', () =>
      done.resolve({
        status: res.statusCode ?? 0,
        headers: res.headers,
        body: Buffer.concat(chunks).toString('utf8'),
      }),
    );
  });
  req.on('error', done.reject);
  req.end();
  return done.promise;
}

test('HostRegistry allows arbitrary ports only on loopback hosts and handles IPv6 [::1]', async () => {
  const registry = new HostRegistry({
    apiBaseUrl: 'http://127.0.0.1:8080',
    issuerUrl: new URL('https://gate.example.com'),
    staticAllowedHosts: ['gate.example.com', '127.0.0.1', 'localhost', '[::1]'],
    disablePoll: true,
  });

  // Loopback hosts allow arbitrary ports and preserve scheme/port cleanly.
  assert.deepStrictEqual(await registry.resolve('127.0.0.1:18081'), {
    hostname: '127.0.0.1',
    origin: 'https://127.0.0.1:18081',
  });
  assert.deepStrictEqual(await registry.resolve('localhost:9999'), {
    hostname: 'localhost',
    origin: 'https://localhost:9999',
  });
  assert.deepStrictEqual(await registry.resolve('[::1]:8081'), {
    hostname: '[::1]',
    origin: 'https://[::1]:8081',
  });
  assert.deepStrictEqual(await registry.resolve('[::1]'), {
    hostname: '[::1]',
    origin: 'https://[::1]',
  });

  // Non-loopback host accepts default port / omitted port, rejects arbitrary ports.
  assert.deepStrictEqual(await registry.resolve('gate.example.com'), {
    hostname: 'gate.example.com',
    origin: 'https://gate.example.com',
  });
  assert.deepStrictEqual(await registry.resolve('gate.example.com:443'), {
    hostname: 'gate.example.com',
    origin: 'https://gate.example.com',
  });
  assert.strictEqual(await registry.resolve('gate.example.com:8443'), null);
  assert.strictEqual(await registry.resolve('evil.example.com'), null);
  assert.strictEqual(normalizeHostHeader('::1'), null);
  assert.deepStrictEqual(normalizeHostHeader('[::1]:8081'), {
    host: '[::1]:8081',
    hostname: '[::1]',
    port: '8081',
  });
});

test('HostRegistry tolerates JSON null from /internal/allowed-hosts and rejects arbitrary ports on dynamic domains', async () => {
  let payload: unknown = {
    hosts: ['community.example.org'],
  };
  await withMockApiServer(
    (req, res) => {
      if (req.url === '/internal/allowed-hosts') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(payload));
        return;
      }
      res.writeHead(404);
      res.end();
    },
    async ({ url }) => {
      const registry = new HostRegistry({
        apiBaseUrl: url,
        issuerUrl: new URL('https://hub.example.com'),
        staticAllowedHosts: ['hub.example.com'],
        disablePoll: true,
      });
      assert.strictEqual(await registry.refresh(), true);
      assert.deepStrictEqual(await registry.resolve('community.example.org'), {
        hostname: 'community.example.org',
        origin: 'https://community.example.org',
      });
      assert.strictEqual(await registry.resolve('community.example.org:9443'), null);

      payload = null;
      assert.strictEqual(await registry.refresh(), false);
      // Last-known dynamic hosts are preserved on malformed/null upstream payload.
      assert.strictEqual(registry.isHostnameAllowed('community.example.org'), true);
      registry.stop();
    },
  );
});

test('HTTP resource server serves RFC 9728 metadata at root and /mcp, handles CORS/405, and supports [::1] HTTP Host', async () => {
  await withHttpTestHarness(
    {
      publicIssuerUrl: 'http://[::1]:8081',
      allowedHosts: ['127.0.0.1', 'localhost', '[::1]', 'hub.example.com'],
      policy: { allowWorkingCopyWrites: true, allowPhysical: false },
    },
    async ({ mcpUrl }) => {
      const health = await fetch(`${mcpUrl}/mcp/health`);
      assert.strictEqual(health.status, 200);
      const healthJson = (await health.json()) as { ok: boolean; version: string };
      assert.strictEqual(healthJson.ok, true);
      assert.ok(healthJson.version.length > 0);

      for (const metaPath of [
        '/.well-known/oauth-protected-resource',
        '/.well-known/oauth-protected-resource/mcp',
      ]) {
        const res = await httpGet(`${mcpUrl}${metaPath}`, { Host: '[::1]:8081' });
        assert.strictEqual(res.status, 200, `${metaPath} should return 200 for HTTP [::1]`);
        assert.strictEqual(res.headers['access-control-allow-origin'], '*');
        const body = JSON.parse(res.body) as {
          resource: string;
          authorization_servers: string[];
          scopes_supported: string[];
          resource_name: string;
        };
        assert.strictEqual(body.resource, 'http://[::1]:8081/mcp');
        assert.deepStrictEqual(body.authorization_servers, ['http://[::1]:8081']);
        assert.deepStrictEqual(body.scopes_supported, [
          'doorking:read',
          'doorking:portal',
          'doorking:stage',
        ]);
        assert.strictEqual(body.resource_name, 'DoorKing Gate Manager');

        const optionsRes = await fetch(`${mcpUrl}${metaPath}`, { method: 'OPTIONS' });
        assert.strictEqual(optionsRes.status, 204);

        const postRes = await fetch(`${mcpUrl}${metaPath}`, { method: 'POST' });
        assert.strictEqual(postRes.status, 405);
      }

      // Disallowed Host header is rejected with 403.
      const badHost = await httpGet(`${mcpUrl}/.well-known/oauth-protected-resource`, {
        Host: 'attacker.example.com',
      });
      assert.strictEqual(badHost.status, 403);

      // Non-loopback host with arbitrary port is rejected with 403.
      const badPort = await httpGet(`${mcpUrl}/.well-known/oauth-protected-resource`, {
        Host: 'hub.example.com:9999',
      });
      assert.strictEqual(badPort.status, 403);
    },
  );
});

test('POST /mcp verifies dkm_ and dkg_ tokens via /internal/mcp/verify-token and maps failures to RFC 9728 challenges', async () => {
  const verifyCalls: Array<Record<string, unknown>> = [];
  const apiOriginHeaders: Array<string | undefined> = [];
  const dkmToken = `dkm_${'a'.repeat(32)}`;
  const dkgToken = `dkg_${'b'.repeat(32)}`;
  const wrongResourceToken = `dkm_${'c'.repeat(32)}`;
  const inactiveToken = `dkm_${'d'.repeat(32)}`;
  const expiredToken = `dkm_${'1'.repeat(32)}`;
  const noContentToken = `dkm_${'2'.repeat(32)}`;
  const outageToken = `dkm_${'e'.repeat(32)}`;

  await withHttpTestHarness(
    {
      policy: { allowWorkingCopyWrites: false, allowPhysical: false },
      apiHandler: (req, res) => {
        void (async () => {
          const send = (code: number, data: unknown) => {
            res.writeHead(code, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify(data));
          };
          if (req.method === 'POST' && req.url === '/internal/mcp/verify-token') {
            const body = JSON.parse(await readBody(req)) as {
              token?: string;
              origin?: string;
              resource?: string;
            };
            verifyCalls.push(body);
            const nowSec = Math.floor(Date.now() / 1000);
            if (body.token === dkmToken) {
              return send(200, {
                active: true,
                tokenType: 'oauth_mcp',
                clientId: 'client-123',
                scopes: ['doorking:read'],
                expiresAt: nowSec + 3600,
                resource: body.resource,
                user: 'alice',
                authClass: 'full',
                extra: { user: 'alice', authClass: 'full', origin: body.origin },
              });
            }
            if (body.token === dkgToken) {
              return send(200, {
                active: true,
                tokenType: 'api_key',
                clientId: 'api-key:k1',
                scopes: ['doorking:read'],
                expiresAt: nowSec + 1800,
                resource: body.resource,
                user: 'key-owner',
                authClass: 'full',
                extra: {
                  user: 'key-owner',
                  authClass: 'full',
                  origin: body.origin,
                  isResidentOnly: false,
                  apiKey: {
                    id: 'k1',
                    name: 'Main Key',
                    phone: '5550100',
                    role: 'readonly',
                    scopes: ['doorking:read'],
                  },
                },
              });
            }
            if (body.token === wrongResourceToken) {
              return send(200, {
                active: true,
                tokenType: 'oauth_mcp',
                clientId: 'client-123',
                scopes: ['doorking:read'],
                expiresAt: nowSec + 3600,
                resource: 'https://other.example.com/mcp',
                user: 'alice',
                authClass: 'full',
                extra: { user: 'alice', authClass: 'full', origin: 'https://other.example.com' },
              });
            }
            if (body.token === inactiveToken) {
              return send(200, { active: false });
            }
            if (body.token === expiredToken) {
              return send(200, {
                active: true,
                tokenType: 'oauth_mcp',
                clientId: 'client-123',
                scopes: ['doorking:read'],
                expiresAt: nowSec - 10,
                resource: body.resource,
                user: 'alice',
                authClass: 'full',
                extra: { user: 'alice', authClass: 'full', origin: body.origin },
              });
            }
            if (body.token === noContentToken) {
              res.writeHead(204);
              res.end();
              return;
            }
            if (body.token === outageToken) {
              return send(500, { error: 'boom' });
            }
            return send(200, null);
          }
          if (req.method === 'GET' && req.url === '/api/gates') {
            const h = req.headers['x-doorking-mcp-origin'];
            apiOriginHeaders.push(typeof h === 'string' ? h : undefined);
            return send(200, { gates: [] });
          }
          if (req.method === 'GET' && req.url === '/api/key-info') {
            return send(200, { id: 'k1', phone: '5550100', role: 'readonly' });
          }
          if (req.method === 'GET' && req.url === '/api/gates/5550100') {
            return send(200, {
              phoneNumber: '5550100',
              siteName: 'Synthetic Gate',
              addedAt: '2026-11-01T00:00:00Z',
              role: 'readonly',
              connType: 'dks_cellular',
              systemFamily: 'series30',
              openableRelays: [0],
              capabilities: { systemFamily: 'series30', liveRelays: true, maxRelays: 19 },
            });
          }
          return send(404, { error: 'Not found' });
        })();
      },
    },
    async ({ mcpUrl }) => {
      const callMcp = (token?: string) =>
        fetch(`${mcpUrl}/mcp`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Accept: 'application/json, text/event-stream',
            ...(token ? { Authorization: `Bearer ${token}` } : {}),
          },
          body: JSON.stringify({
            jsonrpc: '2.0',
            id: 1,
            method: 'tools/call',
            params: { name: 'list_gates', arguments: {} },
          }),
        });

      // Valid dkm_ token succeeds and binds expected origin/resource.
      const okDkm = await callMcp(dkmToken);
      assert.strictEqual(okDkm.status, 200);
      const dkmRpc = await parseJsonRpcResponse(okDkm);
      assert.ok(dkmRpc.result);
      assert.strictEqual(verifyCalls[0]?.origin, mcpUrl);
      assert.strictEqual(verifyCalls[0]?.resource, `${mcpUrl}/mcp`);
      assert.strictEqual(apiOriginHeaders[0], mcpUrl);

      // Valid dkg_ token uses apiKey.phone as default gate.
      const okDkg = await callMcp(dkgToken);
      assert.strictEqual(okDkg.status, 200);
      const dkgRpc = await parseJsonRpcResponse(okDkg);
      const dkgText =
        (dkgRpc.result as { content?: Array<{ text?: string }> }).content?.[0]?.text ?? '';
      assert.match(dkgText, /5550100/);

      // Missing token, inactive, expired, wrong-resource, and JSON null all return 401 with WWW-Authenticate.
      for (const tok of [
        undefined,
        inactiveToken,
        expiredToken,
        wrongResourceToken,
        `dkm_${'f'.repeat(32)}`,
      ]) {
        const res = await callMcp(tok);
        assert.strictEqual(res.status, 401);
        const wwwAuth = res.headers.get('www-authenticate') || '';
        assert.match(wwwAuth, /^Bearer /);
        assert.match(wwwAuth, /resource_metadata="/);
      }

      // Upstream non-200 (204 and 500) returns 500 server_error.
      for (const tok of [noContentToken, outageToken]) {
        const errRes = await callMcp(tok);
        assert.strictEqual(errRes.status, 500);
      }
    },
  );
});

test('dkg_ apiKey.phone overrides opts.defaultGate without calling /api/key-info', async () => {
  const seenPaths: string[] = [];
  const dkgToken = `dkg_${'9'.repeat(32)}`;

  await withHttpTestHarness(
    {
      defaultGate: '5559999',
      policy: { allowWorkingCopyWrites: false, allowPhysical: false },
      apiHandler: (req, res) => {
        void (async () => {
          const send = (code: number, data: unknown) => {
            res.writeHead(code, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify(data));
          };
          seenPaths.push(req.url ?? '');
          if (req.method === 'POST' && req.url === '/internal/mcp/verify-token') {
            const body = JSON.parse(await readBody(req)) as {
              token?: string;
              origin?: string;
              resource?: string;
            };
            const nowSec = Math.floor(Date.now() / 1000);
            return send(200, {
              active: true,
              tokenType: 'api_key',
              clientId: 'api-key:k1',
              scopes: ['doorking:read'],
              expiresAt: nowSec + 1800,
              resource: body.resource,
              user: 'key-owner',
              authClass: 'full',
              extra: {
                user: 'key-owner',
                authClass: 'full',
                origin: body.origin,
                isResidentOnly: false,
                apiKey: {
                  id: 'k1',
                  name: 'Main Key',
                  phone: '5550100',
                  role: 'readonly',
                  scopes: ['doorking:read'],
                },
              },
            });
          }
          if (req.method === 'GET' && req.url === '/api/gates/5550100') {
            return send(200, {
              phoneNumber: '5550100',
              siteName: 'Synthetic Gate',
              addedAt: '2026-11-01T00:00:00Z',
              role: 'readonly',
              connType: 'dks_cellular',
              systemFamily: 'series30',
              openableRelays: [0],
              capabilities: { systemFamily: 'series30', liveRelays: true, maxRelays: 19 },
            });
          }
          return send(404, { error: 'Not found' });
        })();
      },
    },
    async ({ mcpUrl }) => {
      const res = await fetch(`${mcpUrl}/mcp`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json, text/event-stream',
          Authorization: `Bearer ${dkgToken}`,
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'tools/call',
          params: { name: 'list_gates', arguments: {} },
        }),
      });
      assert.strictEqual(res.status, 200);
      const rpc = await parseJsonRpcResponse(res);
      const text = (rpc.result as { content?: Array<{ text?: string }> }).content?.[0]?.text ?? '';
      assert.match(text, /5550100/);
      assert.ok(seenPaths.includes('/api/gates/5550100'));
      assert.strictEqual(seenPaths.includes('/api/key-info'), false);
      assert.strictEqual(seenPaths.includes('/api/gates/5559999'), false);
    },
  );
});

test('non-social resident (authClass full, isResidentOnly true) only receives resident portal tools', async () => {
  const residentToken = `dkm_${'8'.repeat(32)}`;

  await withHttpTestHarness(
    {
      policy: { allowWorkingCopyWrites: true, allowPhysical: true },
      apiHandler: (req, res) => {
        void (async () => {
          const send = (code: number, data: unknown) => {
            res.writeHead(code, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify(data));
          };
          if (req.method === 'POST' && req.url === '/internal/mcp/verify-token') {
            const body = JSON.parse(await readBody(req)) as {
              token?: string;
              origin?: string;
              resource?: string;
            };
            const nowSec = Math.floor(Date.now() / 1000);
            return send(200, {
              active: true,
              tokenType: 'oauth_mcp',
              clientId: 'client-resident',
              scopes: ['doorking:portal'],
              expiresAt: nowSec + 3600,
              resource: body.resource,
              user: 'resident-passkey',
              authClass: 'full',
              extra: {
                user: 'resident-passkey',
                authClass: 'full',
                origin: body.origin,
                isResidentOnly: true,
                mcpGrant: {
                  clientName: 'Resident Assistant',
                  scopes: ['doorking:portal'],
                  relays: { '5550100': [0] },
                  allowActivity: false,
                },
              },
            });
          }
          return send(404, { error: 'Not found' });
        })();
      },
    },
    async ({ mcpUrl }) => {
      const res = await fetch(`${mcpUrl}/mcp`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json, text/event-stream',
          Authorization: `Bearer ${residentToken}`,
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'tools/list',
          params: {},
        }),
      });
      assert.strictEqual(res.status, 200);
      const rpc = await parseJsonRpcResponse(res);
      const tools = ((rpc.result as { tools?: Array<{ name: string }> }).tools ?? []).map(
        (t) => t.name,
      );
      assert.ok(tools.includes('list_my_gate_entrances'));
      assert.ok(tools.includes('open_my_gate'));
      assert.strictEqual(tools.includes('list_gates'), false);
      assert.strictEqual(tools.includes('set_relay'), false);
      assert.strictEqual(tools.includes('send_to_gate'), false);
    },
  );
});

async function listCatalogForToken(verifyPayload: {
  scopes: string[];
  isResidentOnly?: boolean;
  mcpGrant?: {
    clientName: string;
    scopes: string[];
    relays: Record<string, number[]>;
    allowActivity: boolean;
  };
}): Promise<{ tools: string[]; resources: string[] }> {
  const token = `dkm_${'9'.repeat(32)}`;
  let result = { tools: [] as string[], resources: [] as string[] };
  await withHttpTestHarness(
    {
      policy: { allowWorkingCopyWrites: true, allowPhysical: true },
      apiHandler: (req, res) => {
        void (async () => {
          const send = (code: number, data: unknown) => {
            res.writeHead(code, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify(data));
          };
          if (req.method === 'POST' && req.url === '/internal/mcp/verify-token') {
            const body = JSON.parse(await readBody(req)) as {
              origin?: string;
              resource?: string;
            };
            const nowSec = Math.floor(Date.now() / 1000);
            return send(200, {
              active: true,
              tokenType: 'oauth_mcp',
              clientId: 'client-cap-test',
              scopes: verifyPayload.scopes,
              expiresAt: nowSec + 3600,
              resource: body.resource,
              user: verifyPayload.isResidentOnly ? 'resident-user' : 'staff-user',
              authClass: 'full',
              extra: {
                user: verifyPayload.isResidentOnly ? 'resident-user' : 'staff-user',
                authClass: 'full',
                origin: body.origin,
                ...(verifyPayload.isResidentOnly ? { isResidentOnly: true } : {}),
                ...(verifyPayload.mcpGrant ? { mcpGrant: verifyPayload.mcpGrant } : {}),
              },
            });
          }
          return send(404, { error: 'Not found' });
        })();
      },
    },
    async ({ mcpUrl }) => {
      const rpcPost = async (id: number, method: string) => {
        const res = await fetch(`${mcpUrl}/mcp`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Accept: 'application/json, text/event-stream',
            Authorization: `Bearer ${token}`,
          },
          body: JSON.stringify({ jsonrpc: '2.0', id, method, params: {} }),
        });
        assert.strictEqual(res.status, 200);
        return parseJsonRpcResponse(res);
      };
      const extractListField = (
        rpc: Record<string, unknown>,
        listKey: string,
        itemKey: string,
      ): string[] => {
        const resObj = rpc.result;
        if (!resObj || typeof resObj !== 'object' || !(listKey in resObj)) return [];
        const items = (resObj as Record<string, unknown>)[listKey];
        if (!Array.isArray(items)) return [];
        return items.flatMap((item: unknown) => {
          if (!item || typeof item !== 'object' || !(itemKey in item)) return [];
          const val = (item as Record<string, unknown>)[itemKey];
          return typeof val === 'string' ? [val] : [];
        });
      };
      const toolsRpc = await rpcPost(1, 'tools/list');
      const resourcesRpc = await rpcPost(2, 'resources/list');
      result = {
        tools: extractListField(toolsRpc, 'tools', 'name'),
        resources: extractListField(resourcesRpc, 'resources', 'uri'),
      };
    },
  );
  return result;
}

test('staff with doorking:read and relays in mcpGrant without doorking:portal sees only staff read tools', async () => {
  const { tools } = await listCatalogForToken({
    scopes: ['doorking:read'],
    mcpGrant: {
      clientName: 'Staff Read Client',
      scopes: ['doorking:read'],
      relays: { '5550100': [0] },
      allowActivity: true,
    },
  });
  assert.ok(tools.includes('list_gates'));
  assert.strictEqual(tools.includes('open_my_gate'), false);
  assert.strictEqual(tools.includes('list_my_gate_entrances'), false);
  assert.strictEqual(tools.includes('get_my_recent_activity'), false);
});

test('staff with doorking:portal only receives portal tools and no staff tools or resources', async () => {
  const { tools, resources } = await listCatalogForToken({
    scopes: ['doorking:portal'],
    mcpGrant: {
      clientName: 'Staff Portal Client',
      scopes: ['doorking:portal'],
      relays: { '5550100': [0] },
      allowActivity: false,
    },
  });
  assert.deepStrictEqual(tools.sort(), ['list_my_gate_entrances', 'open_my_gate']);
  assert.strictEqual(tools.includes('list_gates'), false);
  assert.strictEqual(tools.includes('get_gate'), false);
  assert.strictEqual(tools.includes('search_directory'), false);
  assert.deepStrictEqual(resources, []);
});

test('resident-only without doorking:portal receives zero entrance tools and zero staff tools', async () => {
  const { tools, resources } = await listCatalogForToken({
    scopes: [],
    isResidentOnly: true,
    mcpGrant: {
      clientName: 'Resident No Portal',
      scopes: [],
      relays: { '5550100': [0] },
      allowActivity: true,
    },
  });
  assert.deepStrictEqual(tools, []);
  assert.deepStrictEqual(resources, []);
});

test('express.json({ inflate: false }) rejects gzip-compressed POST bodies', async () => {
  await withHttpTestHarness({}, async ({ mcpUrl }) => {
    const compressed = zlib.gzipSync(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }));
    const res = await fetch(`${mcpUrl}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Content-Encoding': 'gzip',
      },
      body: compressed,
    });
    assert.strictEqual(res.status, 415);
  });
});

test('createApiTokenVerifier handles invalid JSON, null payloads, and network errors safely', async () => {
  const nullVerifier = createApiTokenVerifier({
    apiUrl: 'http://api.internal:8080',
    origin: 'https://hub.example.com',
    resource: 'https://hub.example.com/mcp',
    fetchImpl: () => Promise.resolve(new Response('null', { status: 200 })),
  });
  await assert.rejects(
    () => nullVerifier.verifyAccessToken('dkm_test'),
    (err: unknown) => err instanceof OAuthError && err.code === String(OAuthErrorCode.InvalidToken),
  );

  const downVerifier = createApiTokenVerifier({
    apiUrl: 'http://api.internal:8080',
    origin: 'https://hub.example.com',
    resource: 'https://hub.example.com/mcp',
    fetchImpl: () => Promise.reject(new Error('ECONNREFUSED')),
  });
  await assert.rejects(
    () => downVerifier.verifyAccessToken('dkm_test'),
    (err: unknown) => err instanceof OAuthError && err.code === String(OAuthErrorCode.ServerError),
  );
});

test('sanitizePath strips queries, fragments, consent IDs, and embedded DoorKing tokens', () => {
  assert.strictEqual(sanitizePath('/oauth/consent/abc123?foo=bar#frag'), '/oauth/consent/:id');
  assert.strictEqual(sanitizePath('/OAUTH/CONSENT/abc123/extra'), '/oauth/consent/:id');
  assert.strictEqual(
    sanitizePath('/mcp/dkm_secret12345?token=dks_also_secret'),
    '/mcp/dk[redacted]',
  );
  assert.strictEqual(
    sanitizePath('/verify/dkg_key99/dkr_ref88'),
    '/verify/dk[redacted]/dk[redacted]',
  );
});

test('loadHttpConfig and loadStdioConfig validate environment variables with zod', () => {
  const prevApi = process.env.DOORKING_API_URL;
  const prevGate = process.env.DOORKING_DEFAULT_GATE;
  const prevPublic = process.env.MCP_PUBLIC_URL;
  try {
    process.env.DOORKING_API_URL = 'https://api.example.com';
    process.env.DOORKING_DEFAULT_GATE = '5550100';
    process.env.MCP_PUBLIC_URL = 'https://mcp.example.com';
    const httpCfg = loadHttpConfig();
    assert.strictEqual(httpCfg.apiBaseUrl, 'https://api.example.com');
    assert.strictEqual(httpCfg.publicIssuerUrl, 'https://mcp.example.com');
    assert.strictEqual(httpCfg.defaultGate, '5550100');

    const stdioCfg = loadStdioConfig();
    assert.strictEqual(stdioCfg.baseUrl, 'https://api.example.com');
    assert.strictEqual(stdioCfg.defaultGate, '5550100');

    process.env.DOORKING_API_URL = 'ftp://invalid.example.com';
    assert.throws(() => loadHttpConfig());
    assert.throws(() => loadStdioConfig());

    process.env.DOORKING_API_URL = 'https://api.example.com';
    process.env.DOORKING_DEFAULT_GATE = 'not-digits';
    assert.throws(() => loadHttpConfig());
    assert.throws(() => loadStdioConfig());
  } finally {
    if (prevApi === undefined) delete process.env.DOORKING_API_URL;
    else process.env.DOORKING_API_URL = prevApi;
    if (prevGate === undefined) delete process.env.DOORKING_DEFAULT_GATE;
    else process.env.DOORKING_DEFAULT_GATE = prevGate;
    if (prevPublic === undefined) delete process.env.MCP_PUBLIC_URL;
    else process.env.MCP_PUBLIC_URL = prevPublic;
  }
});

test('Streamable HTTP /mcp enforces Origin validation, CORS headers, OPTIONS 204 preflight, and PRM Vary reflection', async () => {
  await withHttpTestHarness(
    {
      publicIssuerUrl: 'https://hub.example.com',
      allowedHosts: ['127.0.0.1', 'localhost', '[::1]', 'hub.example.com'],
      policy: { allowWorkingCopyWrites: false, allowPhysical: false },
    },
    async ({ mcpUrl }) => {
      // 1. OPTIONS /mcp preflight succeeds without bearer auth and reflects Access-Control-Request-Headers
      const preflight = await fetch(`${mcpUrl}/mcp`, {
        method: 'OPTIONS',
        headers: {
          Origin: 'https://client.example.com',
          'Access-Control-Request-Method': 'POST',
          'Access-Control-Request-Headers': 'Authorization, Content-Type, Mcp-Param-Gate',
        },
      });
      assert.strictEqual(preflight.status, 204);
      assert.strictEqual(preflight.headers.get('access-control-allow-origin'), '*');
      assert.strictEqual(
        preflight.headers.get('access-control-allow-methods'),
        'GET, POST, DELETE, OPTIONS',
      );
      assert.strictEqual(
        preflight.headers.get('access-control-allow-headers'),
        'Authorization, Content-Type, Mcp-Param-Gate',
      );
      assert.match(preflight.headers.get('vary') || '', /Access-Control-Request-Headers/i);
      assert.strictEqual(preflight.headers.get('access-control-max-age'), '600');
      assert.strictEqual(
        preflight.headers.get('access-control-expose-headers'),
        'WWW-Authenticate, Mcp-Session-Id, MCP-Protocol-Version',
      );

      // 1b. OPTIONS /mcp without Access-Control-Request-Headers uses default allowlist
      const preflightDefault = await fetch(`${mcpUrl}/mcp`, {
        method: 'OPTIONS',
        headers: { Origin: 'http://127.0.0.1:5173' },
      });
      assert.strictEqual(preflightDefault.status, 204);
      assert.match(
        preflightDefault.headers.get('access-control-allow-headers') || '',
        /MCP-Protocol-Version/,
      );

      // 2. OPTIONS /.well-known/oauth-protected-resource reflects requested headers + Vary
      for (const prmPath of [
        '/.well-known/oauth-protected-resource',
        '/.well-known/oauth-protected-resource/mcp',
      ]) {
        const prmOpt = await fetch(`${mcpUrl}${prmPath}`, {
          method: 'OPTIONS',
          headers: {
            'Access-Control-Request-Headers': 'Authorization, MCP-Protocol-Version, X-Custom',
          },
        });
        assert.strictEqual(prmOpt.status, 204);
        assert.strictEqual(
          prmOpt.headers.get('access-control-allow-headers'),
          'Authorization, MCP-Protocol-Version, X-Custom',
        );
        assert.match(prmOpt.headers.get('vary') || '', /Access-Control-Request-Headers/i);
      }

      // 3. Unauthenticated POST /mcp returns 401 with WWW-Authenticate AND CORS headers
      const unauth = await fetch(`${mcpUrl}/mcp`, {
        method: 'POST',
        headers: {
          Origin: 'https://app.example.com',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
      });
      assert.strictEqual(unauth.status, 401);
      assert.match(unauth.headers.get('www-authenticate') || '', /Bearer/i);
      assert.strictEqual(unauth.headers.get('access-control-allow-origin'), '*');
      assert.strictEqual(
        unauth.headers.get('access-control-expose-headers'),
        'WWW-Authenticate, Mcp-Session-Id, MCP-Protocol-Version',
      );

      // 4. Invalid Origin values are rejected 403 BEFORE CORS or JSON parsing
      for (const badOrigin of [
        'null',
        'not-a-url',
        'http://evil.example.com',
        'https://evil.example.com/path',
        'ftp://example.com',
      ]) {
        const badRes = await fetch(`${mcpUrl}/mcp`, {
          method: 'POST',
          headers: {
            Origin: badOrigin,
            'Content-Type': 'application/json',
          },
          body: '{malformed-json',
        });
        assert.strictEqual(badRes.status, 403, `Expected 403 for Origin=${badOrigin}`);
        assert.strictEqual(badRes.headers.get('access-control-allow-origin'), null);

        const badOpt = await fetch(`${mcpUrl}/mcp`, {
          method: 'OPTIONS',
          headers: { Origin: badOrigin },
        });
        assert.strictEqual(badOpt.status, 403, `Expected 403 on OPTIONS for Origin=${badOrigin}`);
      }

      // 5. Invalid Host header still returns 403
      const badHost = await httpGet(`${mcpUrl}/mcp`, { Host: 'evil.example.com' });
      assert.strictEqual(badHost.status, 403);

      // 6. Malformed JSON with valid Origin returns 400 WITH CORS headers
      const malformed = await fetch(`${mcpUrl}/mcp`, {
        method: 'POST',
        headers: {
          Origin: 'https://app.example.com',
          'Content-Type': 'application/json',
        },
        body: '{not valid json',
      });
      assert.strictEqual(malformed.status, 400);
      assert.strictEqual(malformed.headers.get('access-control-allow-origin'), '*');
      assert.strictEqual(
        malformed.headers.get('access-control-expose-headers'),
        'WWW-Authenticate, Mcp-Session-Id, MCP-Protocol-Version',
      );
    },
  );
});
