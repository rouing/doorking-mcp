import test from 'node:test';
import assert from 'node:assert';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { createDoorkingHttpApp, createDoorkingHttpServer } from '../src/http.ts';
import { InMemoryClientsStore, type McpGrantData } from '../src/oauth.ts';

function extractCookiePair(setCookie: string | null, name: string): string | null {
  if (!setCookie) return null;
  const re = new RegExp(`(?:^|,\\s*)${name}=([^;]+)`);
  const m = re.exec(setCookie);
  return m?.[1] ? `${name}=${m[1]}` : null;
}

interface MockApiOptions {
  validToken?: string;
  sessionRevoked?: boolean;
  omitMcpGrant?: boolean;
  ssoProviders?: Array<{ id: string; name: string }>;
  onMintBearer?: (body: Record<string, unknown>) => McpGrantData;
}

async function createMockApi(opts: MockApiOptions = {}) {
  const state = {
    validToken: opts.validToken ?? `dks_${'a'.repeat(64)}`,
    ungrantedToken: `dks_${'b'.repeat(64)}`,
    sessionRevoked: opts.sessionRevoked ?? false,
    omitMcpGrant: opts.omitMcpGrant ?? false,
    revokeStatus: 200,
    sessionGetStatus: 200,
    keyInfoStatus: 200,
    mintStepUpRequired: false,
    revokeCalls: [] as string[],
    lastMintBody: null as Record<string, unknown> | null,
    passwordPostCalls: 0,
    grantedByToken: new Map<string, McpGrantData>(),
  };

  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      const body = raw ? (JSON.parse(raw) as Record<string, unknown>) : {};
      const send = (code: number, payload: unknown) => {
        res.writeHead(code, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(payload));
      };

      if (req.method === 'POST' && req.url === '/api/session') {
        state.passwordPostCalls += 1;
        return send(200, { ok: true, token: state.validToken });
      }
      if (req.method === 'POST' && req.url === '/api/session/mint-bearer') {
        if (!String(req.headers.cookie || '').includes('sid=browser-session')) {
          return send(401, { error: 'Not signed in' });
        }
        if (state.mintStepUpRequired) {
          return send(403, {
            stepUp: true,
            error: 'Confirm with your passkey to grant privileged permissions.',
          });
        }
        state.lastMintBody = body;
        const grant: McpGrantData = opts.onMintBearer
          ? opts.onMintBearer(body)
          : {
              clientName: String(body.clientName || 'Test MCP Client'),
              scopes: Array.isArray(body.scopes) ? (body.scopes as string[]) : ['doorking:read'],
              relays: (body.relays as Record<string, number[]>) || {},
              allowActivity: Boolean(body.allowActivity),
            };
        state.grantedByToken.set(state.validToken, grant);
        return send(200, {
          ok: true,
          token: state.validToken,
          user: 'alice',
          mcpGrant: grant,
        });
      }
      if (req.method === 'GET' && req.url === '/api/session') {
        const auth = String(req.headers.authorization || '');
        if (auth && state.sessionGetStatus !== 200) {
          return send(state.sessionGetStatus, { error: 'Service temporarily unavailable' });
        }
        if (auth === `Bearer ${state.validToken}`) {
          if (state.sessionRevoked) return send(200, { loggedIn: false });
          const grant = state.omitMcpGrant ? null : state.grantedByToken.get(state.validToken) ?? null;
          return send(200, { loggedIn: true, user: 'alice', isResidentOnly: false, mcpGrant: grant });
        }
        if (auth === `Bearer ${state.ungrantedToken}`) {
          return send(200, { loggedIn: true, user: 'alice', isResidentOnly: false, mcpGrant: null });
        }
        const sso = opts.ssoProviders ?? [];
        if (String(req.headers.cookie || '').includes('sid=browser-session')) {
          return send(200, { loggedIn: true, user: 'alice', isResidentOnly: false, sso });
        }
        return send(200, { loggedIn: false, sso });
      }
      if (req.method === 'GET' && req.url === '/api/me') {
        return send(200, {
          portalRelays: [
            { phone: '5550100', siteName: 'Main Gate', relays: [{ relay: 0, name: 'Entry', hidden: false }] },
          ],
        });
      }
      if (req.method === 'DELETE' && req.url === '/api/session') {
        state.revokeCalls.push(String(req.headers.authorization || ''));
        if (state.revokeStatus === 200) {
          state.sessionRevoked = true;
          return send(200, { ok: true });
        }
        return send(state.revokeStatus, { error: `Revoke failed (${state.revokeStatus})` });
      }
      if (req.method === 'GET' && req.url === '/api/gates') {
        if (req.headers.authorization !== `Bearer ${state.validToken}`) return send(401, { error: 'Not logged in' });
        return send(200, {
          gates: [{ phoneNumber: '5550100', siteName: 'Main Gate', addedAt: '2026-11-01T00:00:00Z', role: 'admin' }],
        });
      }
      if (req.method === 'GET' && req.url === '/api/key-info') {
        if (state.keyInfoStatus !== 200) {
          return send(state.keyInfoStatus, { error: 'Service temporarily unavailable' });
        }
        if (req.headers.authorization === 'Bearer dkg_relay_admin') {
          return send(200, {
            id: 'abcdef012345',
            phone: '5550100',
            name: 'relay-admin',
            role: 'admin',
            scopes: ['gate:read', 'relays:trigger'],
          });
        }
        if (req.headers.authorization === 'Bearer dkg_editor_key_123') {
          return send(200, {
            id: '0123456789ab',
            phone: '5550100',
            name: 'auggie-staging',
            role: 'editor',
            scopes: ['gate:read', 'directory:read', 'directory:write', 'transactions:read'],
          });
        }
        return send(401, { error: 'Invalid or expired API key' });
      }
      if (req.method === 'GET' && req.url === '/api/gates/5550100') {
        return send(200, { phoneNumber: '5550100', siteName: 'Main Gate', addedAt: '2026-11-01T00:00:00Z', role: 'editor' });
      }
      return send(404, { error: 'Not found' });
    });
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = (server.address() as AddressInfo).port;
  return {
    state,
    port,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

async function startConsentFlow(
  asMeta: { registration_endpoint: string; authorization_endpoint: string },
  scope = 'doorking:read',
  redirectUris: string[] = ['http://127.0.0.1:9999/cb'],
) {
  const reg = await (await fetch(asMeta.registration_endpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      client_name: 'Test MCP Client',
      redirect_uris: redirectUris,
      grant_types: ['authorization_code'],
      response_types: ['code'],
      token_endpoint_auth_method: 'none',
    }),
  })).json() as { client_id: string };

  const verifier = crypto.randomBytes(32).toString('base64url');
  const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
  const authUrl = new URL(asMeta.authorization_endpoint);
  authUrl.searchParams.set('response_type', 'code');
  authUrl.searchParams.set('client_id', reg.client_id);
  authUrl.searchParams.set('redirect_uri', redirectUris[0]!);
  authUrl.searchParams.set('code_challenge', challenge);
  authUrl.searchParams.set('code_challenge_method', 'S256');
  authUrl.searchParams.set('state', 'xyz123');
  authUrl.searchParams.set('scope', scope);

  const authRes = await fetch(authUrl, { redirect: 'manual' });
  assert.strictEqual(authRes.status, 302);
  const consentPath = authRes.headers.get('location')!;
  const consentCookie = extractCookiePair(authRes.headers.get('set-cookie'), 'dk_mcp_consent');
  assert.ok(consentCookie, 'authorize sets dk_mcp_consent cookie');
  const consentId = consentPath.split('/').pop()!;
  return { clientId: reg.client_id, verifier, consentPath, consentId, consentCookie, authRes };
}

test('Streamable HTTP MCP: 2-step use_session=1 mint-bearer flow, security headers, instant revocation, and dkg_ API key', async () => {
  const api = await createMockApi();
  const handle = createDoorkingHttpServer({
    port: 0,
    host: '127.0.0.1',
    apiBaseUrl: `http://127.0.0.1:${api.port}`,
    publicIssuerUrl: 'http://127.0.0.1:1', // placeholder, replaced below with createDoorkingHttpApp on known port
    policy: { allowWorkingCopyWrites: true, allowPhysical: false },
  });
  await handle.stop();

  const mcpServer = http.createServer();
  await new Promise<void>((resolve) => mcpServer.listen(0, '127.0.0.1', resolve));
  const mcpPort = (mcpServer.address() as AddressInfo).port;
  const mcpOrigin = `http://127.0.0.1:${mcpPort}`;

  const { app, stop } = createDoorkingHttpApp({
    apiBaseUrl: `http://127.0.0.1:${api.port}`,
    publicIssuerUrl: mcpOrigin,
    host: '127.0.0.1',
    policy: { allowWorkingCopyWrites: true, allowPhysical: false },
  });
  mcpServer.on('request', app);

  try {
    // 1. OAuth metadata
    const prm = await (await fetch(`${mcpOrigin}/.well-known/oauth-protected-resource/mcp`)).json() as {
      resource: string; authorization_servers: string[];
    };
    assert.strictEqual(prm.resource, `${mcpOrigin}/mcp`);
    assert.ok(prm.authorization_servers.length >= 1);

    const asMeta = await (await fetch(`${mcpOrigin}/.well-known/oauth-authorization-server`)).json() as {
      authorization_endpoint: string; token_endpoint: string; registration_endpoint: string; scopes_supported: string[];
    };
    assert.ok(asMeta.authorization_endpoint.endsWith('/authorize'));
    assert.ok(asMeta.token_endpoint.endsWith('/token'));
    assert.ok(asMeta.scopes_supported.includes('doorking:stage'));
    assert.ok(!asMeta.scopes_supported.includes('doorking:physical'));

    // 2. Unauthenticated POST /mcp returns 401 with WWW-Authenticate resource_metadata
    const unauth = await fetch(`${mcpOrigin}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{}',
    });
    assert.strictEqual(unauth.status, 401);
    assert.match(unauth.headers.get('www-authenticate') || '', /resource_metadata=/);

    // 3. Start authorization -> consent binding cookie + Step 1 & Step 2 consent pages
    const flow = await startConsentFlow(asMeta);
    assert.strictEqual(flow.authRes.headers.get('x-frame-options'), 'DENY');
    assert.strictEqual(flow.authRes.headers.get('x-content-type-options'), 'nosniff');
    assert.match(flow.authRes.headers.get('set-cookie') || '', /HttpOnly/i);
    assert.match(flow.authRes.headers.get('set-cookie') || '', /SameSite=Lax/i);

    // Step 1 (logged out) shows redirect host and puts Continue before Deny in DOM order
    const step1Res = await fetch(`${mcpOrigin}${flow.consentPath}`, {
      headers: { Cookie: flow.consentCookie },
    });
    assert.strictEqual(step1Res.status, 200);
    assert.strictEqual(step1Res.headers.get('x-frame-options'), 'DENY');
    assert.match(step1Res.headers.get('content-security-policy') || '', /frame-ancestors 'none'/);
    assert.doesNotMatch(step1Res.headers.get('content-security-policy') || '', /form-action/);
    assert.match(step1Res.headers.get('content-security-policy') || '', /frame-ancestors 'none'/);
    assert.strictEqual(step1Res.headers.get('cache-control'), 'no-store');
    const step1Html = await step1Res.text();
    assert.match(step1Html, /127\.0\.0\.1:9999/, 'displays redirect_uri host');
    assert.ok(step1Html.indexOf('id="pwNextBtn"') < step1Html.indexOf('value="deny"'), 'Continue precedes Deny in DOM order');
    assert.match(step1Html, /form\.addEventListener\('submit'/, 'Step 1 attaches handler to form submit event');

    // Step 2 (logged in with sid cookie) shows Authorize before Deny in DOM order and use_session=1
    const step2Res = await fetch(`${mcpOrigin}${flow.consentPath}`, {
      headers: { Cookie: `${flow.consentCookie}; sid=browser-session` },
    });
    assert.strictEqual(step2Res.status, 200);
    const step2Html = await step2Res.text();
    assert.match(step2Html, /name="use_session" value="1"/);
    assert.ok(step2Html.indexOf('value="approve"') < step2Html.indexOf('value="deny"'), 'Authorize precedes Deny in DOM order');

    // Approve via 2-step use_session=1 -> calls /api/session/mint-bearer
    const approveRes = await fetch(`${mcpOrigin}/oauth/approve`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Origin: mcpOrigin,
        Cookie: `${flow.consentCookie}; sid=browser-session`,
      },
      body: new URLSearchParams({
        consent_id: flow.consentId,
        use_session: '1',
        decision: 'approve',
      }),
    });
    assert.strictEqual(approveRes.status, 302);
    assert.ok(api.state.lastMintBody, 'mint-bearer was called');
    assert.strictEqual(api.state.passwordPostCalls, 0, 'legacy password POST /api/session is never called');
    const loc = new URL(approveRes.headers.get('location')!);
    assert.strictEqual(loc.searchParams.get('state'), 'xyz123');
    const authCode = loc.searchParams.get('code')!;
    assert.ok(authCode);

    // Token exchange
    const tokenRes = await (await fetch(asMeta.token_endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: flow.clientId,
        code: authCode,
        redirect_uri: 'http://127.0.0.1:9999/cb',
        code_verifier: flow.verifier,
      }),
    })).json() as { access_token: string; scope: string };
    assert.strictEqual(tokenRes.access_token, api.state.validToken);
    assert.strictEqual(tokenRes.scope, 'doorking:read');

    // Authenticated MCP tool call
    const transport = new StreamableHTTPClientTransport(new URL(`${mcpOrigin}/mcp`), {
      requestInit: { headers: { Authorization: `Bearer ${tokenRes.access_token}` } },
    });
    const client = new Client({ name: 'http-test-client', version: '1.0.0' });
    await client.connect(transport);
    try {
      const tools = (await client.listTools()).tools.map((t) => t.name);
      assert.ok(tools.includes('list_gates'));
      assert.ok(!tools.includes('upsert_directory_entry'), 'doorking:read scope must not expose Tier 1 writes');
      const gatesRes = await client.callTool({ name: 'list_gates', arguments: {} });
      const firstBlock = (gatesRes.content as Array<{ text: string }>)[0];
      assert.ok(firstBlock);
      const parsed = JSON.parse(firstBlock.text) as { gates: Array<{ siteName: string }> };
      assert.strictEqual(parsed.gates[0]?.siteName, 'Main Gate');
    } finally {
      await client.close();
    }

    // Instant revocation: immediately after API revokes session, POST /mcp returns 401 (no stale verifyCache!)
    api.state.sessionRevoked = true;
    const afterRevoke = await fetch(`${mcpOrigin}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${tokenRes.access_token}`,
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
    });
    assert.strictEqual(afterRevoke.status, 401, 'revocation takes effect immediately without cache lag');

    // Fail-closed: dks_ token without mcpGrant is rejected with 401
    const noGrantRes = await fetch(`${mcpOrigin}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${api.state.ungrantedToken}`,
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
    });
    assert.strictEqual(noGrantRes.status, 401, 'dks_ token without mcpGrant fails closed');

    // Direct scoped dkg_ API key continues working
    const apiKeyTransport = new StreamableHTTPClientTransport(new URL(`${mcpOrigin}/mcp`), {
      requestInit: { headers: { Authorization: 'Bearer dkg_editor_key_123' } },
    });
    const keyClient = new Client({ name: 'apikey-http-client', version: '1.0.0' });
    await keyClient.connect(apiKeyTransport);
    try {
      const tools = (await keyClient.listTools()).tools.map((t) => t.name);
      assert.ok(tools.includes('upsert_directory_entry'), 'staging-scoped editor key enables Tier 1 working-copy writes');
      assert.ok(!tools.includes('send_to_gate'), 'physical tools remain disabled');
      const gatesRes = await keyClient.callTool({ name: 'list_gates', arguments: {} });
      const firstBlock = (gatesRes.content as Array<{ text: string }>)[0];
      assert.ok(firstBlock);
      const parsed = JSON.parse(firstBlock.text) as { gates: Array<{ phoneNumber: string }> };
      assert.strictEqual(parsed.gates[0]?.phoneNumber, '5550100');
    } finally {
      await keyClient.close();
    }
  } finally {
    stop();
    await new Promise<void>((resolve) => mcpServer.close(() => resolve()));
    await api.close();
  }
});

test('OAuth 2.1 security: CSRF cookie, Origin check, legacy password rejection, decision=deny, and redirect_uri mismatch -> 400 invalid_grant', async () => {
  const api = await createMockApi();
  const mcpServer = http.createServer();
  await new Promise<void>((resolve) => mcpServer.listen(0, '127.0.0.1', resolve));
  const mcpPort = (mcpServer.address() as AddressInfo).port;
  const mcpOrigin = `http://127.0.0.1:${mcpPort}`;

  const { app, stop } = createDoorkingHttpApp({
    apiBaseUrl: `http://127.0.0.1:${api.port}`,
    publicIssuerUrl: mcpOrigin,
    host: '127.0.0.1',
    policy: { allowWorkingCopyWrites: true, allowPhysical: false },
  });
  mcpServer.on('request', app);

  try {
    const asMeta = await (await fetch(`${mcpOrigin}/.well-known/oauth-authorization-server`)).json() as {
      authorization_endpoint: string; token_endpoint: string; registration_endpoint: string;
    };

    const flow = await startConsentFlow(asMeta);

    // Missing consent cookie on GET /oauth/consent/:id -> 403
    const noCookieConsent = await fetch(`${mcpOrigin}${flow.consentPath}`);
    assert.strictEqual(noCookieConsent.status, 403);

    // Wrong consent cookie on GET /oauth/consent/:id -> 403
    const badCookieConsent = await fetch(`${mcpOrigin}${flow.consentPath}`, {
      headers: { Cookie: 'dk_mcp_consent=wrong-binding' },
    });
    assert.strictEqual(badCookieConsent.status, 403);

    // Missing or mismatched Origin on POST /oauth/approve -> 403
    const badOrigin = await fetch(`${mcpOrigin}/oauth/approve`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Origin: 'https://evil.example',
        Cookie: `${flow.consentCookie}; sid=browser-session`,
      },
      body: new URLSearchParams({ consent_id: flow.consentId, use_session: '1', decision: 'approve' }),
    });
    assert.strictEqual(badOrigin.status, 403);

    // Wrong consent cookie on POST /oauth/approve -> 403
    const badCookieApprove = await fetch(`${mcpOrigin}/oauth/approve`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Origin: mcpOrigin,
        Cookie: 'dk_mcp_consent=wrong; sid=browser-session',
      },
      body: new URLSearchParams({ consent_id: flow.consentId, use_session: '1', decision: 'approve' }),
    });
    assert.strictEqual(badCookieApprove.status, 403);

    // Legacy password POST (without use_session=1) -> 400 and never calls /api/session
    const legacyRes = await fetch(`${mcpOrigin}/oauth/approve`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Origin: mcpOrigin,
        Cookie: flow.consentCookie,
      },
      body: new URLSearchParams({ consent_id: flow.consentId, user: 'alice', password: 'secret', decision: 'approve' }),
    });
    assert.strictEqual(legacyRes.status, 400);
    assert.strictEqual(api.state.passwordPostCalls, 0);

    // decision=deny -> 302 with error=access_denied and state
    const denyRes = await fetch(`${mcpOrigin}/oauth/approve`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Origin: mcpOrigin,
        Cookie: flow.consentCookie,
      },
      body: new URLSearchParams({ consent_id: flow.consentId, decision: 'deny' }),
    });
    assert.strictEqual(denyRes.status, 302);
    const denyLoc = new URL(denyRes.headers.get('location')!);
    assert.strictEqual(denyLoc.searchParams.get('error'), 'access_denied');
    assert.strictEqual(denyLoc.searchParams.get('state'), 'xyz123');

    // Second flow: redirect_uri mismatch on POST /token -> HTTP 400 invalid_grant
    const flow2 = await startConsentFlow(asMeta);
    const approve2 = await fetch(`${mcpOrigin}/oauth/approve`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Origin: mcpOrigin,
        Cookie: `${flow2.consentCookie}; sid=browser-session`,
      },
      body: new URLSearchParams({ consent_id: flow2.consentId, use_session: '1', decision: 'approve' }),
    });
    const code2 = new URL(approve2.headers.get('location')!).searchParams.get('code')!;

    const mismatchTokenRes = await fetch(asMeta.token_endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: flow2.clientId,
        code: code2,
        redirect_uri: 'http://127.0.0.1:9999/wrong-cb',
        code_verifier: flow2.verifier,
      }),
    });
    assert.strictEqual(mismatchTokenRes.status, 400);
    const mismatchBody = await mismatchTokenRes.json() as { error: string };
    assert.strictEqual(mismatchBody.error, 'invalid_grant');

    // Invalid code returns HTTP 400 invalid_grant (not 500)
    const badCodeRes = await fetch(asMeta.token_endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: flow2.clientId,
        code: 'nonexistent-code',
        redirect_uri: 'http://127.0.0.1:9999/cb',
        code_verifier: flow2.verifier,
      }),
    });
    assert.strictEqual(badCodeRes.status, 400);
    const badCodeBody = await badCodeRes.json() as { error: string };
    assert.strictEqual(badCodeBody.error, 'invalid_grant');

    // Unsupported refresh_token grant returns HTTP 400 unsupported_grant_type (not 500)
    const refreshRes = await fetch(asMeta.token_endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'refresh_token',
        client_id: flow2.clientId,
        refresh_token: 'rt_dummy',
      }),
    });
    assert.strictEqual(refreshRes.status, 400);
    const refreshBody = await refreshRes.json() as { error: string };
    assert.strictEqual(refreshBody.error, 'unsupported_grant_type');
  } finally {
    stop();
    await new Promise<void>((resolve) => mcpServer.close(() => resolve()));
    await api.close();
  }
});

test('Physical-only HTTP mode uses doorking:physical scope; 0.0.0.0 enforces default Host validation and consent rate limiting', async () => {
  const api = await createMockApi();
  const mcpServer = http.createServer();
  await new Promise<void>((resolve) => mcpServer.listen(0, '127.0.0.1', resolve));
  const mcpPort = (mcpServer.address() as AddressInfo).port;
  const mcpOrigin = `http://127.0.0.1:${mcpPort}`;

  const { app, stop } = createDoorkingHttpApp({
    apiBaseUrl: `http://127.0.0.1:${api.port}`,
    publicIssuerUrl: mcpOrigin,
    host: '0.0.0.0',
    policy: { allowWorkingCopyWrites: false, allowPhysical: true },
    consentRateLimit: { windowMs: 60_000, max: 2 },
  });
  mcpServer.on('request', app);

  try {
    // 1. Default Host validation blocks untrusted Host even when host='0.0.0.0'
    const badHostRes = await new Promise<number>((resolve, reject) => {
      const req = http.request(
        { hostname: '127.0.0.1', port: mcpPort, path: '/mcp/health', method: 'GET', headers: { Host: 'evil.example.com' } },
        (res) => {
          res.resume();
          resolve(res.statusCode || 0);
        },
      );
      req.on('error', reject);
      req.end();
    });
    assert.strictEqual(badHostRes, 403, 'Host header validation rejects unknown hosts on 0.0.0.0');

    // 2. Physical-only AS metadata advertises doorking:physical (and not doorking:stage)
    const asMeta = await (await fetch(`${mcpOrigin}/.well-known/oauth-authorization-server`)).json() as {
      authorization_endpoint: string; token_endpoint: string; registration_endpoint: string; scopes_supported: string[];
    };
    assert.ok(asMeta.scopes_supported.includes('doorking:physical'));
    assert.ok(!asMeta.scopes_supported.includes('doorking:stage'));

    const flow = await startConsentFlow(asMeta, 'doorking:read doorking:physical');

    // Rate limit allows 2 GET /oauth/consent/:id calls, blocks 3rd with 429
    const r1 = await fetch(`${mcpOrigin}${flow.consentPath}`, { headers: { Cookie: `${flow.consentCookie}; sid=browser-session` } });
    assert.strictEqual(r1.status, 200);
    const html = await r1.text();
    assert.match(html, /name="allow_physical"/);
    assert.ok(!html.includes('name="allow_stage"'));

    const r2 = await fetch(`${mcpOrigin}${flow.consentPath}`, { headers: { Cookie: `${flow.consentCookie}; sid=browser-session` } });
    assert.strictEqual(r2.status, 200);
    const r3 = await fetch(`${mcpOrigin}${flow.consentPath}`, { headers: { Cookie: `${flow.consentCookie}; sid=browser-session` } });
    assert.strictEqual(r3.status, 429);

    // Approve with allow_physical=1
    const approveRes = await fetch(`${mcpOrigin}/oauth/approve`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Origin: mcpOrigin,
        Cookie: `${flow.consentCookie}; sid=browser-session`,
      },
      body: new URLSearchParams({
        consent_id: flow.consentId,
        use_session: '1',
        allow_physical: '1',
        decision: 'approve',
      }),
    });
    assert.strictEqual(approveRes.status, 302);
    assert.deepStrictEqual(api.state.lastMintBody?.scopes, ['doorking:read', 'doorking:physical']);
    const authCode = new URL(approveRes.headers.get('location')!).searchParams.get('code')!;

    const tokenRes = await (await fetch(asMeta.token_endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: flow.clientId,
        code: authCode,
        redirect_uri: 'http://127.0.0.1:9999/cb',
        code_verifier: flow.verifier,
      }),
    })).json() as { access_token: string; scope: string };
    assert.strictEqual(tokenRes.scope, 'doorking:read doorking:physical');

    const transport = new StreamableHTTPClientTransport(new URL(`${mcpOrigin}/mcp`), {
      requestInit: { headers: { Authorization: `Bearer ${tokenRes.access_token}` } },
    });
    const client = new Client({ name: 'physical-only-client', version: '1.0.0' });
    await client.connect(transport);
    try {
      const serverInfo = client.getServerVersion() as {
        name?: string; title?: string; websiteUrl?: string; icons?: Array<{ src: string }>;
      } | undefined;
      assert.strictEqual(serverInfo?.title, 'DoorKing Gate Manager');
      assert.strictEqual(serverInfo?.websiteUrl, mcpOrigin);
      assert.ok(serverInfo?.icons?.some((i) => i.src === `${mcpOrigin}/pwa-512x512.png`));
      assert.ok(serverInfo?.icons?.some((i) => i.src === `${mcpOrigin}/icon.svg`));
      const tools = (await client.listTools()).tools.map((t) => t.name);
      assert.ok(tools.includes('send_to_gate'));
      assert.ok(tools.includes('pulse_gate_relay'));
      assert.ok(!tools.includes('upsert_directory_entry'), 'Tier 1 staging tools remain disabled in physical-only mode');
    } finally {
      await client.close();
    }
  } finally {
    stop();
    await new Promise<void>((resolve) => mcpServer.close(() => resolve()));
    await api.close();
  }
});

test('OAuth dynamic client registrations persist to disk across restarts', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dkmcp-clients-'));
  const file = path.join(dir, 'oauth-clients.json');
  try {
    const store1 = new InMemoryClientsStore(file);
    const reg = store1.registerClient({
      client_name: 'Gemini Client',
      redirect_uris: ['https://oauth-redirect.googleusercontent.com/r/test'],
      grant_types: ['authorization_code'],
      response_types: ['code'],
      token_endpoint_auth_method: 'none',
    });
    assert.ok(fs.existsSync(file));

    // Simulate process restart: new store instance loads persisted client_id.
    const store2 = new InMemoryClientsStore(file);
    const reloaded = store2.getClient(reg.client_id);
    assert.ok(reloaded);
    assert.strictEqual(reloaded.client_name, 'Gemini Client');
    assert.deepStrictEqual(reloaded.redirect_uris, ['https://oauth-redirect.googleusercontent.com/r/test']);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('InMemoryClientsStore.getClient promotes hits to MRU so LRU eviction keeps active clients', () => {
  const store = new InMemoryClientsStore();
  const first = store.registerClient({
    client_name: 'Active Long-Lived Client',
    redirect_uris: ['https://example.com/cb'],
    grant_types: ['authorization_code'],
    response_types: ['code'],
    token_endpoint_auth_method: 'none',
  });
  const second = store.registerClient({
    client_name: 'Idle Client',
    redirect_uris: ['https://example.com/cb'],
    grant_types: ['authorization_code'],
    response_types: ['code'],
    token_endpoint_auth_method: 'none',
  });
  for (let i = 0; i < 198; i++) {
    store.registerClient({
      client_name: `Filler ${i}`,
      redirect_uris: ['https://example.com/cb'],
      grant_types: ['authorization_code'],
      response_types: ['code'],
      token_endpoint_auth_method: 'none',
    });
  }
  // Touch `first` so it becomes most-recently-used; `second` is now the LRU entry.
  assert.ok(store.getClient(first.client_id));
  store.registerClient({
    client_name: 'Client 201',
    redirect_uris: ['https://example.com/cb'],
    grant_types: ['authorization_code'],
    response_types: ['code'],
    token_endpoint_auth_method: 'none',
  });
  assert.ok(store.getClient(first.client_id), 'recently used client survives LRU eviction');
  assert.strictEqual(store.getClient(second.client_id), undefined, 'least-recently-used client is evicted');
});

test('POST /revoke returns 200 on upstream 200/401 and 500 server_error on upstream 403/500', async () => {
  const api = await createMockApi();
  const mcpServer = http.createServer();
  await new Promise<void>((resolve) => mcpServer.listen(0, '127.0.0.1', resolve));
  const mcpPort = (mcpServer.address() as AddressInfo).port;
  const mcpOrigin = `http://127.0.0.1:${mcpPort}`;

  const { app, stop } = createDoorkingHttpApp({
    apiBaseUrl: `http://127.0.0.1:${api.port}`,
    publicIssuerUrl: mcpOrigin,
    host: '127.0.0.1',
    policy: { allowWorkingCopyWrites: false, allowPhysical: false },
  });
  mcpServer.on('request', app);

  try {
    const asMeta = await (await fetch(`${mcpOrigin}/.well-known/oauth-authorization-server`)).json() as {
      registration_endpoint: string; revocation_endpoint: string;
    };
    const reg = await (await fetch(asMeta.registration_endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client_name: 'Revoke Test Client',
        redirect_uris: ['http://127.0.0.1:9999/cb'],
        grant_types: ['authorization_code'],
        response_types: ['code'],
        token_endpoint_auth_method: 'none',
      }),
    })).json() as { client_id: string };

    const callRevoke = () => fetch(asMeta.revocation_endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ client_id: reg.client_id, token: api.state.validToken }),
    });

    api.state.revokeStatus = 200;
    const r200 = await callRevoke();
    assert.strictEqual(r200.status, 200);

    api.state.revokeStatus = 401;
    const r401 = await callRevoke();
    assert.strictEqual(r401.status, 200);

    api.state.revokeStatus = 403;
    const r403 = await callRevoke();
    assert.strictEqual(r403.status, 500);
    const b403 = await r403.json() as { error: string };
    assert.strictEqual(b403.error, 'server_error');

    api.state.revokeStatus = 500;
    const r500 = await callRevoke();
    assert.strictEqual(r500.status, 500);
    const b500 = await r500.json() as { error: string };
    assert.strictEqual(b500.error, 'server_error');
  } finally {
    stop();
    await new Promise<void>((resolve) => mcpServer.close(() => resolve()));
    await api.close();
  }
});

test('OAuth consent: ?switch=1 skips auto-probe, stepUp 403 renders Step 1 with error and no auto-probe, activity-only grants doorking:portal', async () => {
  const api = await createMockApi({ ssoProviders: [{ id: 'google', name: 'Google' }] });
  const mcpServer = http.createServer();
  await new Promise<void>((resolve) => mcpServer.listen(0, '127.0.0.1', resolve));
  const mcpPort = (mcpServer.address() as AddressInfo).port;
  const mcpOrigin = `http://127.0.0.1:${mcpPort}`;

  const { app, stop } = createDoorkingHttpApp({
    apiBaseUrl: `http://127.0.0.1:${api.port}`,
    publicIssuerUrl: mcpOrigin,
    host: '127.0.0.1',
    policy: { allowWorkingCopyWrites: true, allowPhysical: true },
  });
  mcpServer.on('request', app);

  try {
    const asMeta = await (await fetch(`${mcpOrigin}/.well-known/oauth-authorization-server`)).json() as {
      authorization_endpoint: string; token_endpoint: string; registration_endpoint: string;
    };
    const flow = await startConsentFlow(asMeta);

    // ?switch=1 renders Step 1 (even with sid cookie) and guards auto-probe against switch=1
    const switchRes = await fetch(`${mcpOrigin}${flow.consentPath}?switch=1`, {
      headers: { Cookie: `${flow.consentCookie}; sid=browser-session` },
    });
    assert.strictEqual(switchRes.status, 200);
    const switchHtml = await switchRes.text();
    assert.match(switchHtml, /id="pkBtn"/, 'switch=1 shows Step 1 sign-in');
    assert.match(switchHtml, /!window\.location\.search\.includes\('switch=1'\)/, 'auto-probe checks switch=1');

    // Upstream 403 { stepUp: true } renders Step 1 with SSO buttons, error text, and disabled auto-probe
    api.state.mintStepUpRequired = true;
    const stepUpRes = await fetch(`${mcpOrigin}/oauth/approve`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Origin: mcpOrigin,
        Cookie: `${flow.consentCookie}; sid=browser-session`,
      },
      body: new URLSearchParams({
        consent_id: flow.consentId,
        use_session: '1',
        allow_stage: '1',
        decision: 'approve',
      }),
    });
    assert.strictEqual(stepUpRes.status, 403);
    const stepUpHtml = await stepUpRes.text();
    assert.match(stepUpHtml, /Confirm with your passkey/);
    assert.match(stepUpHtml, /Sign in with Google/);
    assert.match(stepUpHtml, /if \(false && !window\.location\.search\.includes\('s=1'\)/, 'auto-probe disabled when error is shown');

    // Activity-only consent (allow_activity=1, no relays) includes doorking:portal in requestedScopes
    api.state.mintStepUpRequired = false;
    const actApprove = await fetch(`${mcpOrigin}/oauth/approve`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Origin: mcpOrigin,
        Cookie: `${flow.consentCookie}; sid=browser-session`,
      },
      body: new URLSearchParams({
        consent_id: flow.consentId,
        use_session: '1',
        allow_activity: '1',
        decision: 'approve',
      }),
    });
    assert.strictEqual(actApprove.status, 302);
    assert.deepStrictEqual(api.state.lastMintBody?.scopes, ['doorking:read', 'doorking:portal']);
    assert.strictEqual(api.state.lastMintBody?.allowActivity, true);
  } finally {
    stop();
    await new Promise<void>((resolve) => mcpServer.close(() => resolve()));
    await api.close();
  }
});

test('Upstream 503 returns 500 server_error (not 401), dkg_ relays:trigger unlocks physical tools, and OAuth 2.1 single-URI redirect_uri omission works', async () => {
  const api = await createMockApi();
  const mcpServer = http.createServer();
  await new Promise<void>((resolve) => mcpServer.listen(0, '127.0.0.1', resolve));
  const mcpPort = (mcpServer.address() as AddressInfo).port;
  const mcpOrigin = `http://127.0.0.1:${mcpPort}`;

  const { app, stop } = createDoorkingHttpApp({
    apiBaseUrl: `http://127.0.0.1:${api.port}`,
    publicIssuerUrl: mcpOrigin,
    host: '127.0.0.1',
    policy: { allowWorkingCopyWrites: false, allowPhysical: true },
  });
  mcpServer.on('request', app);

  try {
    const asMeta = await (await fetch(`${mcpOrigin}/.well-known/oauth-authorization-server`)).json() as {
      authorization_endpoint: string; token_endpoint: string; registration_endpoint: string;
    };

    // 1. Upstream 503 on GET /api/session (dks_) returns 500 server_error, NOT 401 invalid_token
    api.state.sessionGetStatus = 503;
    const dks503 = await fetch(`${mcpOrigin}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${api.state.validToken}` },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
    });
    assert.strictEqual(dks503.status, 500);
    assert.strictEqual(((await dks503.json()) as { error: string }).error, 'server_error');
    api.state.sessionGetStatus = 200;

    // 2. Upstream 503 on GET /api/key-info (dkg_) returns 500 server_error, NOT 401 invalid_token
    api.state.keyInfoStatus = 503;
    const dkg503 = await fetch(`${mcpOrigin}/mcp`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer dkg_relay_admin' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
    });
    assert.strictEqual(dkg503.status, 500);
    assert.strictEqual(((await dkg503.json()) as { error: string }).error, 'server_error');
    api.state.keyInfoStatus = 200;

    // 3. dkg_ admin key with relays:trigger scope unlocks doorking:physical / pulse_gate_relay
    const relayTransport = new StreamableHTTPClientTransport(new URL(`${mcpOrigin}/mcp`), {
      requestInit: { headers: { Authorization: 'Bearer dkg_relay_admin' } },
    });
    const relayClient = new Client({ name: 'relay-key-client', version: '1.0.0' });
    await relayClient.connect(relayTransport);
    try {
      const tools = (await relayClient.listTools()).tools.map((t) => t.name);
      assert.ok(tools.includes('pulse_gate_relay'), 'relays:trigger API key unlocks pulse_gate_relay');
      assert.ok(tools.includes('send_to_gate'), 'relays:trigger API key unlocks doorking:physical');
    } finally {
      await relayClient.close();
    }

    // 4. Single-URI OAuth 2.1 redirect_uri omission succeeds on POST /token
    const singleFlow = await startConsentFlow(asMeta, 'doorking:read', ['http://127.0.0.1:9999/only-cb']);
    const singleApprove = await fetch(`${mcpOrigin}/oauth/approve`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Origin: mcpOrigin,
        Cookie: `${singleFlow.consentCookie}; sid=browser-session`,
      },
      body: new URLSearchParams({ consent_id: singleFlow.consentId, use_session: '1', decision: 'approve' }),
    });
    const singleCode = new URL(singleApprove.headers.get('location')!).searchParams.get('code')!;
    const singleTokenRes = await fetch(asMeta.token_endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: singleFlow.clientId,
        code: singleCode,
        code_verifier: singleFlow.verifier,
      }),
    });
    assert.strictEqual(singleTokenRes.status, 200);
    const singleTokenBody = await singleTokenRes.json() as { access_token: string };
    assert.strictEqual(singleTokenBody.access_token, api.state.validToken);

    // 5. Multi-URI client omitting redirect_uri fails with 400 invalid_grant and revokes orphaned dks_ token
    const revokeCountBefore = api.state.revokeCalls.length;
    const multiFlow = await startConsentFlow(asMeta, 'doorking:read', [
      'http://127.0.0.1:9999/cb1',
      'http://127.0.0.1:9999/cb2',
    ]);
    const multiApprove = await fetch(`${mcpOrigin}/oauth/approve`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Origin: mcpOrigin,
        Cookie: `${multiFlow.consentCookie}; sid=browser-session`,
      },
      body: new URLSearchParams({ consent_id: multiFlow.consentId, use_session: '1', decision: 'approve' }),
    });
    const multiCode = new URL(multiApprove.headers.get('location')!).searchParams.get('code')!;
    const multiTokenRes = await fetch(asMeta.token_endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: multiFlow.clientId,
        code: multiCode,
        code_verifier: multiFlow.verifier,
      }),
    });
    assert.strictEqual(multiTokenRes.status, 400);
    assert.strictEqual(((await multiTokenRes.json()) as { error: string }).error, 'invalid_grant');
    // Allow best-effort fire-and-forget DELETE /api/session to land on local mock server
    await new Promise((r) => setTimeout(r, 30));
    assert.ok(api.state.revokeCalls.length > revokeCountBefore, 'rejected authorization code triggers orphan session cleanup');
  } finally {
    stop();
    await new Promise<void>((resolve) => mcpServer.close(() => resolve()));
    await api.close();
  }
});

interface FakeElement {
  tagName: string;
  type: string;
  className: string;
  value: string;
  textContent: string;
  disabled: boolean;
  required: boolean;
  dataset: Record<string, string>;
  style: Record<string, string>;
  children: FakeElement[];
  addEventListener: (ev: string, fn: (arg?: unknown) => unknown) => void;
  appendChild: (child: FakeElement) => FakeElement;
  replaceChildren: () => void;
  trigger: (ev: string, arg?: unknown) => Promise<void>;
}

function makeFakeElement(tagName: string, init: Partial<FakeElement> = {}): FakeElement {
  const listeners = new Map<string, Array<(arg?: unknown) => unknown>>();
  const el: FakeElement = {
    tagName,
    type: init.type ?? '',
    className: init.className ?? '',
    value: init.value ?? '',
    textContent: init.textContent ?? '',
    disabled: init.disabled ?? false,
    required: init.required ?? false,
    dataset: { ...(init.dataset ?? {}) },
    style: { ...(init.style ?? {}) },
    children: [],
    addEventListener(ev, fn) {
      const list = listeners.get(ev) ?? [];
      list.push(fn);
      listeners.set(ev, list);
    },
    appendChild(child) {
      el.children.push(child);
      return child;
    },
    replaceChildren() {
      el.children = [];
    },
    async trigger(ev, arg) {
      for (const fn of listeners.get(ev) ?? []) {
        await fn(arg);
      }
    },
  };
  return el;
}

function runConsentScript(
  html: string,
  opts: {
    staticSsoIds?: string[];
    fetchImpl: (url: string, init?: { method?: string; headers?: Record<string, string>; body?: string }) => Promise<{
      ok: boolean;
      json: () => Promise<unknown>;
    }>;
  },
) {
  const match = /<script>([\s\S]*?)<\/script>/.exec(html);
  assert.ok(match?.[1], 'consent HTML contains inline <script>');
  const scriptSrc = match[1];

  const elements: Record<string, FakeElement> = {
    errBox: makeFakeElement('div', { style: { display: 'none' } }),
    consentForm: makeFakeElement('form'),
    pwNextBtn: makeFakeElement('button', { type: 'submit', className: 'ok', style: { display: '' } }),
    pwWrap: makeFakeElement('div', { style: { display: '' } }),
    pkBtn: makeFakeElement('button', { type: 'button', className: 'ok', style: { display: '' } }),
    u: makeFakeElement('input', { type: 'text', required: true }),
    p: makeFakeElement('input', { type: 'password', required: true }),
    dynSso: makeFakeElement('div', { className: 'stack' }),
    ssoReqNote: makeFakeElement('div', { style: { display: 'none' } }),
  };
  const staticSsoBtns = (opts.staticSsoIds ?? []).map((id) =>
    makeFakeElement('button', { type: 'button', className: 'alt', dataset: { sso: id } }),
  );

  let nextTimerId = 1;
  const timers = new Map<number, { fn: () => unknown; ms: number }>();
  const windowObj = {
    location: { search: '?switch=1', href: '', replace: () => {} },
    PublicKeyCredential: undefined,
  };
  const documentObj = {
    cookie: '',
    getElementById: (id: string) => elements[id] ?? null,
    querySelectorAll: (sel: string) => (sel === '[data-sso]' ? [...staticSsoBtns, ...elements.dynSso!.children] : []),
    createElement: (tag: string) => makeFakeElement(tag),
  };

  vm.runInNewContext(scriptSrc, {
    window: windowObj,
    document: documentObj,
    fetch: opts.fetchImpl,
    encodeURIComponent,
    setTimeout: (fn: () => unknown, ms: number) => {
      const id = nextTimerId++;
      timers.set(id, { fn, ms });
      return id;
    },
    clearTimeout: (id: number) => {
      timers.delete(id);
    },
  });

  const flushTimers = async () => {
    const pending = [...timers.entries()];
    timers.clear();
    for (const [, t] of pending) {
      await t.fn();
    }
    await new Promise((r) => setImmediate(r));
  };

  return { elements, staticSsoBtns, timers, windowObj, documentObj, flushTimers };
}

test('OAuth consent Step 1 supports email-first /api/auth/lookup dynamic SSO reveal without breaking CSP', async () => {
  const api = await createMockApi({ ssoProviders: [{ id: 'google', name: 'Google' }] });
  const mcpServer = http.createServer();
  await new Promise<void>((resolve) => mcpServer.listen(0, '127.0.0.1', resolve));
  const mcpPort = (mcpServer.address() as AddressInfo).port;
  const mcpOrigin = `http://127.0.0.1:${mcpPort}`;

  const { app, stop } = createDoorkingHttpApp({
    apiBaseUrl: `http://127.0.0.1:${api.port}`,
    publicIssuerUrl: mcpOrigin,
    host: '127.0.0.1',
    policy: { allowWorkingCopyWrites: true, allowPhysical: false },
  });
  mcpServer.on('request', app);

  try {
    const asMeta = await (await fetch(`${mcpOrigin}/.well-known/oauth-authorization-server`)).json() as {
      authorization_endpoint: string; token_endpoint: string; registration_endpoint: string;
    };
    const flow = await startConsentFlow(asMeta);

    const step1Res = await fetch(`${mcpOrigin}${flow.consentPath}`, {
      headers: { Cookie: flow.consentCookie },
    });
    assert.strictEqual(step1Res.status, 200);
    const csp = step1Res.headers.get('content-security-policy') || '';
    assert.match(csp, /default-src 'none'/);
    assert.match(csp, /connect-src 'self'/);
    assert.match(csp, /script-src 'unsafe-inline'/);
    assert.match(csp, /style-src 'unsafe-inline'/);
    assert.match(csp, /frame-ancestors 'none'/);
    assert.match(csp, /base-uri 'none'/);

    const step1Html = await step1Res.text();
    assert.match(step1Html, /<div id="dynSso" class="stack"><\/div>/, 'includes dynamic SSO container');
    assert.match(step1Html, /<div id="pwWrap"><label for="p">Password<\/label><input id="p"/, 'wraps password field in #pwWrap');
    assert.match(
      step1Html,
      /<div id="ssoReqNote"[^>]*display:none[^>]*>Your organization requires single sign-on for this account\.<\/div>/,
      'includes hidden SSO-required helper notice',
    );
    assert.match(step1Html, /fetch\('\/api\/auth\/lookup'/, 'wires /api/auth/lookup fetch');
    assert.match(step1Html, /const bindSsoButton =/, 'wires shared bindSsoButton helper');
    assert.doesNotMatch(step1Html, /innerHTML/, 'never uses innerHTML (XSS-safe)');

    // Step 2 (logged in) omits Step 1 dynamic SSO and password elements
    const step2Res = await fetch(`${mcpOrigin}${flow.consentPath}`, {
      headers: { Cookie: `${flow.consentCookie}; sid=browser-session` },
    });
    assert.strictEqual(step2Res.status, 200);
    const step2Html = await step2Res.text();
    assert.doesNotMatch(step2Html, /id="dynSso"/);
    assert.doesNotMatch(step2Html, /id="pwWrap"/);
    assert.doesNotMatch(step2Html, /id="ssoReqNote"/);

    // Runtime verification of rendered Step 1 inline script: debounce, dedupe, XSS-safe textContent,
    // ssoRequired toggle, stale sequence ignoring, blank reset, and shared bindSsoButton click handler.
    const calls: Array<{ url: string; body: Record<string, unknown> }> = [];
    const lookupResolvers = new Map<string, (val: { ok: boolean; json: () => Promise<unknown> }) => void>();
    const ctx = runConsentScript(step1Html, {
      staticSsoIds: ['google'],
      fetchImpl: (url, init) => {
        const body = init?.body ? (JSON.parse(init.body) as Record<string, unknown>) : {};
        calls.push({ url, body });
        if (url === '/api/sso/start') {
          return Promise.resolve({
            ok: true,
            json: async () => ({ url: `https://idp.example/start?p=${String(body.provider)}` }),
          });
        }
        const id = String(body.identifier || '');
        if (id.startsWith('deferred-')) {
          return new Promise((resolve) => {
            lookupResolvers.set(id, resolve);
          });
        }
        if (id === 'optional@hoa.example') {
          return Promise.resolve({
            ok: true,
            json: async () => ({
              providers: [
                { id: 'google', name: 'Google' },
                { id: 'g_okta', name: 'Okta <img src=x onerror=alert(1)>' },
              ],
              ssoRequired: false,
            }),
          });
        }
        if (id === 'required@hoa.example') {
          return Promise.resolve({
            ok: true,
            json: async () => ({
              providers: [{ id: 'g_entra', name: 'Microsoft Entra' }],
              ssoRequired: true,
            }),
          });
        }
        return Promise.resolve({ ok: true, json: async () => ({ providers: [], ssoRequired: false }) });
      },
    });

    // 1. Debounced input (300ms) -> deduplicates static 'google' and renders dynamic button safely via textContent
    ctx.elements.u!.value = 'optional@hoa.example';
    await ctx.elements.u!.trigger('input');
    assert.strictEqual(ctx.timers.size, 1);
    assert.strictEqual([...ctx.timers.values()][0]?.ms, 300);
    await ctx.flushTimers();

    assert.strictEqual(ctx.elements.dynSso!.children.length, 1, 'static google provider is deduplicated');
    const dynBtn = ctx.elements.dynSso!.children[0]!;
    assert.strictEqual(dynBtn.dataset.sso, 'g_okta');
    assert.strictEqual(dynBtn.className, 'alt');
    assert.strictEqual(dynBtn.textContent, 'Sign in with Okta <img src=x onerror=alert(1)>');
    assert.strictEqual(ctx.elements.pwWrap!.style.display, '');
    assert.strictEqual(ctx.elements.pwNextBtn!.style.display, '');
    assert.strictEqual(ctx.elements.p!.required, true);
    assert.strictEqual(ctx.elements.ssoReqNote!.style.display, 'none');

    // Clicking dynamically revealed button uses shared bindSsoButton handler -> POST /api/sso/start
    await dynBtn.trigger('click');
    assert.strictEqual(ctx.windowObj.location.href, 'https://idp.example/start?p=g_okta');
    assert.ok(calls.some((c) => c.url === '/api/sso/start' && c.body.provider === 'g_okta'));

    // 2. ssoRequired: true hides password + Continue, sets required=false, shows note, styles button 'ok'
    ctx.elements.u!.value = 'required@hoa.example';
    await ctx.elements.u!.trigger('blur');
    await new Promise((r) => setImmediate(r));

    assert.strictEqual(ctx.elements.dynSso!.children.length, 1);
    assert.strictEqual(ctx.elements.dynSso!.children[0]!.dataset.sso, 'g_entra');
    assert.strictEqual(ctx.elements.dynSso!.children[0]!.className, 'ok');
    assert.strictEqual(ctx.elements.pwWrap!.style.display, 'none');
    assert.strictEqual(ctx.elements.pwNextBtn!.style.display, 'none');
    assert.strictEqual(ctx.elements.p!.required, false);
    assert.strictEqual(ctx.elements.ssoReqNote!.style.display, 'block');

    // 3. Stale out-of-order response is ignored
    ctx.elements.u!.value = 'deferred-stale@hoa.example';
    await ctx.elements.u!.trigger('blur');
    ctx.elements.u!.value = 'deferred-fresh@hoa.example';
    await ctx.elements.u!.trigger('blur');

    lookupResolvers.get('deferred-fresh@hoa.example')!({
      ok: true,
      json: async () => ({ providers: [{ id: 'g_fresh', name: 'Fresh IdP' }], ssoRequired: false }),
    });
    await new Promise((r) => setImmediate(r));
    lookupResolvers.get('deferred-stale@hoa.example')!({
      ok: true,
      json: async () => ({ providers: [{ id: 'g_stale', name: 'Stale IdP' }], ssoRequired: true }),
    });
    await new Promise((r) => setImmediate(r));

    assert.strictEqual(ctx.elements.dynSso!.children.length, 1);
    assert.strictEqual(ctx.elements.dynSso!.children[0]!.dataset.sso, 'g_fresh');
    assert.strictEqual(ctx.elements.pwWrap!.style.display, '', 'stale ssoRequired response is ignored');

    // 4. Clearing #u restores password UI and removes dynamic SSO buttons
    ctx.elements.u!.value = '   ';
    await ctx.elements.u!.trigger('input');
    assert.strictEqual(ctx.elements.dynSso!.children.length, 0);
    assert.strictEqual(ctx.elements.pwWrap!.style.display, '');
    assert.strictEqual(ctx.elements.pwNextBtn!.style.display, '');
    assert.strictEqual(ctx.elements.p!.required, true);
    assert.strictEqual(ctx.elements.ssoReqNote!.style.display, 'none');

    // 5. ssoRequired: true with zero static or dynamic SSO buttons never hides password login
    const noStaticCtx = runConsentScript(step1Html, {
      staticSsoIds: [],
      fetchImpl: async () => ({ ok: true, json: async () => ({ providers: [], ssoRequired: true }) }),
    });
    noStaticCtx.elements.u!.value = 'nobody@hoa.example';
    await noStaticCtx.elements.u!.trigger('blur');
    await new Promise((r) => setImmediate(r));
    assert.strictEqual(noStaticCtx.elements.pwWrap!.style.display, '');
    assert.strictEqual(noStaticCtx.elements.pwNextBtn!.style.display, '');
    assert.strictEqual(noStaticCtx.elements.p!.required, true);
    assert.strictEqual(noStaticCtx.elements.ssoReqNote!.style.display, 'none');
  } finally {
    stop();
    await new Promise<void>((resolve) => mcpServer.close(() => resolve()));
    await api.close();
  }
});
