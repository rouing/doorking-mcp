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
import { MemoryStore } from 'express-rate-limit';
import { createDoorkingHttpApp, createDoorkingHttpServer } from '../src/http.ts';
import { HostRegistry, normalizeHostHeader, type GateDomainEntry } from '../src/hosts.ts';
import { DoorkingOAuthProvider, InMemoryClientsStore, type McpGrantData } from '../src/oauth.ts';

function must<T>(value: T | null | undefined, msg = 'expected value to be defined'): T {
  assert.ok(value !== null && value !== undefined, msg);
  return value;
}

function extractCookiePair(setCookie: string | null, name: string): string | null {
  if (!setCookie) return null;
  for (const m of setCookie.matchAll(/(?:^|,\s*)([^=;\s]+)=([^;]+)/g)) {
    if (m[1] === name && m[2]) return `${name}=${m[2]}`;
  }
  return null;
}

interface MockApiOptions {
  validToken?: string;
  sessionRevoked?: boolean;
  omitMcpGrant?: boolean;
  ssoProviders?: Array<{ id: string; name: string }>;
  socialProviders?: Array<{ id: string; kind: string; name: string; googleClientId?: string }>;
  browserAuthClass?: 'full' | 'social_resident';
  browserHasHiddenStaffGates?: boolean;
  browserIsResidentOnly?: boolean;
  browserPortalRelays?: Array<{
    phone: string;
    siteName: string;
    relays: Array<{ relay: number; name: string; hidden: boolean }>;
  }>;
  browserGates?: Array<{
    phoneNumber: string;
    siteName: string;
    addedAt: string;
    role: string;
    connType?: string;
    systemFamily?: 'series30' | 'series4e' | 'series1812';
    openableRelays?: number[];
    capabilities?: {
      systemFamily?: 'series30' | 'series4e' | 'series1812';
      liveRelays?: boolean;
      liveRelaysReason?: 'connection' | 'family' | 'boardRevision';
      liveRelaysMessage?: string | null;
      maxRelays?: number;
    };
  }>;
  sessionExpiresAt?: string | null;
  keyInfoExpiresAt?: string | null;
  strictSocialMint?: boolean;
  onMintBearer?: (body: Record<string, unknown>) => McpGrantData;
  allowedHosts?: string[];
  gateDomains?: GateDomainEntry[];
  domainBranding?: Record<
    string,
    {
      siteName: string;
      sso?: Array<{ id: string; name: string }>;
      social?: Array<{ id: string; kind: string; name: string; googleClientId?: string }>;
    }
  >;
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
    allowedHosts: [...(opts.allowedHosts ?? [])],
    gateDomains: [...(opts.gateDomains ?? [])] as GateDomainEntry[],
    allowedHostsStatus: 200,
    allowedHostsCalls: 0,
    sessionUrls: [] as string[],
  };

  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer) => chunks.push(chunk));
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
      if (req.method === 'POST' && req.url === '/api/social/start') {
        const provider = typeof body.provider === 'string' ? body.provider : '';
        const available = opts.socialProviders ?? [];
        if (!available.some((p) => p.id === provider)) {
          return send(404, { error: 'That social sign-in provider is not available.' });
        }
        res.writeHead(200, {
          'Content-Type': 'application/json',
          'Set-Cookie':
            'dk_social_init=mock-init-binding; Path=/api/social/finish; Max-Age=600; HttpOnly; SameSite=Lax',
        });
        res.end(
          JSON.stringify({ url: `https://hub.example.com/api/social/begin?t=mock-${provider}` }),
        );
        return;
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
        if (opts.strictSocialMint && opts.browserAuthClass === 'social_resident') {
          const rawScopes = Array.isArray(body.scopes) ? body.scopes.map(String) : [];
          if (!rawScopes.length || rawScopes.some((s) => s !== 'doorking:portal')) {
            return send(403, {
              error:
                'Social sign-in sessions can only mint Resident Portal (doorking:portal) tokens.',
            });
          }
        }
        state.lastMintBody = body;
        const grant: McpGrantData = opts.onMintBearer
          ? opts.onMintBearer(body)
          : {
              clientName:
                typeof body.clientName === 'string' && body.clientName
                  ? body.clientName
                  : 'Test MCP Client',
              scopes: Array.isArray(body.scopes) ? (body.scopes as string[]) : ['doorking:read'],
              relays: (body.relays as Record<string, number[]>) || {},
              allowActivity: Boolean(body.allowActivity),
              ...(typeof body.origin === 'string' && body.origin ? { origin: body.origin } : {}),
            };
        state.grantedByToken.set(state.validToken, grant);
        return send(200, {
          ok: true,
          token: state.validToken,
          user: 'alice',
          mcpGrant: grant,
          expiresAt:
            opts.sessionExpiresAt !== undefined
              ? opts.sessionExpiresAt
              : new Date(Date.now() + 7200_000).toISOString(),
        });
      }
      const reqUrl = new URL(req.url || '/', 'http://127.0.0.1');
      if (req.method === 'GET' && reqUrl.pathname === '/internal/allowed-hosts') {
        state.allowedHostsCalls += 1;
        if (state.allowedHostsStatus !== 200) {
          return send(state.allowedHostsStatus, { error: 'Service temporarily unavailable' });
        }
        return send(200, { hosts: state.allowedHosts, gateDomains: state.gateDomains });
      }
      if (req.method === 'GET' && reqUrl.pathname === '/api/session') {
        state.sessionUrls.push(req.url || '/api/session');
        const auth = String(req.headers.authorization || '');
        if (auth && state.sessionGetStatus !== 200) {
          return send(state.sessionGetStatus, { error: 'Service temporarily unavailable' });
        }
        if (auth === `Bearer ${state.validToken}`) {
          if (state.sessionRevoked) return send(200, { loggedIn: false });
          const grant = state.omitMcpGrant
            ? null
            : (state.grantedByToken.get(state.validToken) ?? null);
          return send(200, {
            loggedIn: true,
            user: 'alice',
            isResidentOnly:
              opts.browserIsResidentOnly ?? opts.browserAuthClass === 'social_resident',
            authClass: opts.browserAuthClass ?? 'full',
            hasHiddenStaffGates: opts.browserHasHiddenStaffGates ?? false,
            expiresAt:
              opts.sessionExpiresAt !== undefined
                ? opts.sessionExpiresAt
                : new Date(Date.now() + 7200_000).toISOString(),
            mcpGrant: grant,
          });
        }
        if (auth === `Bearer ${state.ungrantedToken}`) {
          return send(200, {
            loggedIn: true,
            user: 'alice',
            isResidentOnly: false,
            mcpGrant: null,
          });
        }
        const domainParam = reqUrl.searchParams.get('domain');
        const domainBrand = domainParam ? opts.domainBranding?.[domainParam] : undefined;
        const sso = domainBrand?.sso ?? opts.ssoProviders ?? [];
        const social = domainBrand?.social ?? opts.socialProviders ?? [];
        const branding = domainBrand ? { siteName: domainBrand.siteName } : null;
        if (String(req.headers.cookie || '').includes('sid=browser-session')) {
          return send(200, {
            loggedIn: true,
            user: 'alice',
            isResidentOnly:
              opts.browserIsResidentOnly ?? opts.browserAuthClass === 'social_resident',
            authClass: opts.browserAuthClass ?? 'full',
            hasHiddenStaffGates: opts.browserHasHiddenStaffGates ?? false,
            sso,
            social,
            branding,
          });
        }
        return send(200, { loggedIn: false, sso, social, branding });
      }
      if (req.method === 'GET' && req.url === '/api/me') {
        return send(200, {
          portalRelays: opts.browserPortalRelays ?? [
            {
              phone: '5550100',
              siteName: 'Main Gate',
              relays: [{ relay: 0, name: 'Entry', hidden: false }],
            },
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
        const isBearer = req.headers.authorization === `Bearer ${state.validToken}`;
        const isCookie = String(req.headers.cookie || '').includes('sid=browser-session');
        if (!isBearer && !isCookie) return send(401, { error: 'Not logged in' });
        const rawGates = opts.browserGates ?? [
          {
            phoneNumber: '5550100',
            siteName: 'Main Gate',
            addedAt: '2026-11-01T00:00:00Z',
            role: 'admin',
          },
        ];
        return send(200, {
          gates: rawGates.map((g) => {
            const systemFamily = g.systemFamily ?? g.capabilities?.systemFamily ?? 'series30';
            const maxRelays = g.capabilities?.maxRelays ?? (systemFamily === 'series1812' ? 8 : 19);
            const liveRelays = g.capabilities?.liveRelays ?? true;
            return {
              phoneNumber: g.phoneNumber,
              siteName: g.siteName,
              addedAt: g.addedAt,
              role: g.role,
              logoUrl: null,
              logoDarkUrl: null,
              bannerUrl: null,
              bannerDarkUrl: null,
              logoMode: 'with_name',
              logoSlug: null,
              customDomain: null,
              systemFamily,
              connType: g.connType ?? 'dks_cellular',
              openableRelays: g.openableRelays ?? Array.from({ length: maxRelays }, (_, i) => i),
              boardModel: null,
              boardRevision: null,
              memPlus: null,
              capabilities: {
                systemFamily,
                liveRelays,
                ...(g.capabilities?.liveRelaysReason
                  ? { liveRelaysReason: g.capabilities.liveRelaysReason }
                  : {}),
                ...(g.capabilities?.liveRelaysMessage !== undefined
                  ? { liveRelaysMessage: g.capabilities.liveRelaysMessage }
                  : {}),
                fullImageSync: false,
                incrementalTransactions: false,
                serverInitiated: g.connType !== 'local_serial',
                maxRelays,
                builtInRelays: systemFamily === 'series1812' ? 2 : 3,
                maxDirectorySlots: systemFamily === 'series1812' ? 100 : 3000,
                imageSizeBytes: systemFamily === 'series1812' ? 6144 : 131072,
                writesEnabled: systemFamily !== 'series1812',
                supportsTracker: systemFamily !== 'series1812',
                supportsElevators: systemFamily !== 'series1812',
                supportsApb: systemFamily === 'series30',
                supportsAreaCodes: systemFamily !== 'series1812',
                supportsDirDigits: systemFamily !== 'series1812',
                supportsHiddenDirectory: systemFamily !== 'series1812',
                supportsFlashCodes: systemFamily === 'series1812',
                supportsCallForward: systemFamily === 'series1812',
                supportsDnd: systemFamily === 'series1812',
                supportsBoardEmail: systemFamily === 'series1812',
                supportsDeviceTypes: systemFamily === 'series1812',
                supportsResidentTimeZones: systemFamily === 'series1812',
                entryCodeDigits: systemFamily === 'series1812' ? 5 : 4,
                allowedConnTypes: ['dks_cellular'],
                areaCodeModes: systemFamily === 'series1812' ? [] : [10, 255],
                supportsOutsideLineDigit: systemFamily === 'series30',
                supportsDownloadStamps: systemFamily !== 'series1812',
                supportsMemPlus: false,
                supportsRelay0: true,
                supportsCards: systemFamily !== 'series1812',
                supportsSecurityLevels: systemFamily !== 'series1812',
                serialBauds: [9600, 19200],
                localRelays: systemFamily === 'series30',
                manualRelayRefreshOnly: false,
              },
            };
          }),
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
            expiresAt: opts.keyInfoExpiresAt ?? null,
          });
        }
        if (req.headers.authorization === 'Bearer dkg_editor_key_123') {
          return send(200, {
            id: '0123456789ab',
            phone: '5550100',
            name: 'auggie-staging',
            role: 'editor',
            scopes: ['gate:read', 'directory:read', 'directory:write', 'transactions:read'],
            expiresAt: opts.keyInfoExpiresAt ?? null,
          });
        }
        return send(401, { error: 'Invalid or expired API key' });
      }
      if (req.method === 'GET' && req.url === '/api/gates/5550100') {
        return send(200, {
          phoneNumber: '5550100',
          siteName: 'Main Gate',
          addedAt: '2026-11-01T00:00:00Z',
          role: 'editor',
          logoUrl: null,
          logoDarkUrl: null,
          bannerUrl: null,
          bannerDarkUrl: null,
          logoMode: 'with_name',
          logoSlug: null,
          customDomain: null,
          systemFamily: 'series30',
          connType: 'dks_cellular',
          openableRelays: Array.from({ length: 19 }, (_, i) => i),
          boardModel: null,
          boardRevision: null,
          memPlus: null,
          capabilities: {
            systemFamily: 'series30',
            liveRelays: true,
            fullImageSync: false,
            incrementalTransactions: false,
            serverInitiated: true,
            maxRelays: 19,
            builtInRelays: 3,
            maxDirectorySlots: 3000,
            imageSizeBytes: 131072,
            writesEnabled: true,
            supportsTracker: true,
            supportsElevators: true,
            supportsApb: true,
            supportsAreaCodes: true,
            supportsDirDigits: true,
            supportsHiddenDirectory: true,
            supportsFlashCodes: false,
            supportsCallForward: false,
            supportsDnd: false,
            supportsBoardEmail: false,
            supportsDeviceTypes: false,
            supportsResidentTimeZones: false,
            entryCodeDigits: 4,
            allowedConnTypes: ['dks_cellular'],
            areaCodeModes: [10, 255],
            supportsOutsideLineDigit: true,
            supportsDownloadStamps: true,
            supportsMemPlus: false,
            supportsRelay0: true,
            supportsCards: true,
            supportsSecurityLevels: true,
            serialBauds: [9600, 19200],
            localRelays: true,
            manualRelayRefreshOnly: false,
          },
        });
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
  const reg = (await (
    await fetch(asMeta.registration_endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client_name: 'Test MCP Client',
        redirect_uris: redirectUris,
        grant_types: ['authorization_code'],
        response_types: ['code'],
        token_endpoint_auth_method: 'none',
      }),
    })
  ).json()) as { client_id: string };

  const verifier = crypto.randomBytes(32).toString('base64url');
  const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
  const authUrl = new URL(asMeta.authorization_endpoint);
  authUrl.searchParams.set('response_type', 'code');
  authUrl.searchParams.set('client_id', reg.client_id);
  authUrl.searchParams.set('redirect_uri', must(redirectUris[0], 'redirect_uri'));
  authUrl.searchParams.set('code_challenge', challenge);
  authUrl.searchParams.set('code_challenge_method', 'S256');
  authUrl.searchParams.set('state', 'xyz123');
  authUrl.searchParams.set('scope', scope);

  const authRes = await fetch(authUrl, { redirect: 'manual' });
  assert.strictEqual(authRes.status, 302);
  const consentPath = must(authRes.headers.get('location'), 'authorize location');
  const consentCookie = extractCookiePair(authRes.headers.get('set-cookie'), 'dk_mcp_consent');
  assert.ok(consentCookie, 'authorize sets dk_mcp_consent cookie');
  const consentId = must(consentPath.split('/').pop(), 'consent id');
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
    const prm = (await (
      await fetch(`${mcpOrigin}/.well-known/oauth-protected-resource/mcp`)
    ).json()) as {
      resource: string;
      authorization_servers: string[];
    };
    assert.strictEqual(prm.resource, `${mcpOrigin}/mcp`);
    assert.ok(prm.authorization_servers.length >= 1);

    const asMeta = (await (
      await fetch(`${mcpOrigin}/.well-known/oauth-authorization-server`)
    ).json()) as {
      authorization_endpoint: string;
      token_endpoint: string;
      registration_endpoint: string;
      scopes_supported: string[];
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
    assert.ok(
      step1Html.indexOf('id="pwNextBtn"') < step1Html.indexOf('value="deny"'),
      'Continue precedes Deny in DOM order',
    );
    assert.match(
      step1Html,
      /form\.addEventListener\('submit'/,
      'Step 1 attaches handler to form submit event',
    );

    // Step 2 (logged in with sid cookie) shows Authorize before Deny in DOM order and use_session=1
    const step2Res = await fetch(`${mcpOrigin}${flow.consentPath}`, {
      headers: { Cookie: `${flow.consentCookie}; sid=browser-session` },
    });
    assert.strictEqual(step2Res.status, 200);
    const step2Html = await step2Res.text();
    assert.match(step2Html, /name="use_session" value="1"/);
    assert.ok(
      step2Html.indexOf('value="approve"') < step2Html.indexOf('value="deny"'),
      'Authorize precedes Deny in DOM order',
    );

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
    assert.strictEqual(
      api.state.passwordPostCalls,
      0,
      'legacy password POST /api/session is never called',
    );
    const loc = new URL(must(approveRes.headers.get('location'), 'approve location'));
    assert.strictEqual(loc.searchParams.get('state'), 'xyz123');
    const authCode = must(loc.searchParams.get('code'), 'auth code');

    // Token exchange
    const tokenRes = (await (
      await fetch(asMeta.token_endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          client_id: flow.clientId,
          code: authCode,
          redirect_uri: 'http://127.0.0.1:9999/cb',
          code_verifier: flow.verifier,
        }),
      })
    ).json()) as { access_token: string; scope: string };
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
      assert.ok(
        !tools.includes('upsert_directory_entry'),
        'doorking:read scope must not expose Tier 1 writes',
      );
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
    assert.strictEqual(
      afterRevoke.status,
      401,
      'revocation takes effect immediately without cache lag',
    );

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
      assert.ok(
        tools.includes('upsert_directory_entry'),
        'staging-scoped editor key enables Tier 1 working-copy writes',
      );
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
    const asMeta = (await (
      await fetch(`${mcpOrigin}/.well-known/oauth-authorization-server`)
    ).json()) as {
      authorization_endpoint: string;
      token_endpoint: string;
      registration_endpoint: string;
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
      body: new URLSearchParams({
        consent_id: flow.consentId,
        use_session: '1',
        decision: 'approve',
      }),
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
      body: new URLSearchParams({
        consent_id: flow.consentId,
        use_session: '1',
        decision: 'approve',
      }),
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
      body: new URLSearchParams({
        consent_id: flow.consentId,
        user: 'alice',
        password: 'secret',
        decision: 'approve',
      }),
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
    const denyLoc = new URL(must(denyRes.headers.get('location'), 'deny location'));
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
      body: new URLSearchParams({
        consent_id: flow2.consentId,
        use_session: '1',
        decision: 'approve',
      }),
    });
    const code2 = must(
      new URL(must(approve2.headers.get('location'), 'approve2 location')).searchParams.get('code'),
      'code2',
    );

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
    const mismatchBody = (await mismatchTokenRes.json()) as { error: string };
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
    const badCodeBody = (await badCodeRes.json()) as { error: string };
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
    const refreshBody = (await refreshRes.json()) as { error: string };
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
        {
          hostname: '127.0.0.1',
          port: mcpPort,
          path: '/mcp/health',
          method: 'GET',
          headers: { Host: 'evil.example.com' },
        },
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
    const asMeta = (await (
      await fetch(`${mcpOrigin}/.well-known/oauth-authorization-server`)
    ).json()) as {
      authorization_endpoint: string;
      token_endpoint: string;
      registration_endpoint: string;
      scopes_supported: string[];
    };
    assert.ok(asMeta.scopes_supported.includes('doorking:physical'));
    assert.ok(!asMeta.scopes_supported.includes('doorking:stage'));

    const flow = await startConsentFlow(asMeta, 'doorking:read doorking:physical');

    // Rate limit allows 2 GET /oauth/consent/:id calls, blocks 3rd with 429
    const r1 = await fetch(`${mcpOrigin}${flow.consentPath}`, {
      headers: { Cookie: `${flow.consentCookie}; sid=browser-session` },
    });
    assert.strictEqual(r1.status, 200);
    const html = await r1.text();
    assert.match(html, /name="allow_physical"/);
    assert.ok(!html.includes('name="allow_stage"'));

    const r2 = await fetch(`${mcpOrigin}${flow.consentPath}`, {
      headers: { Cookie: `${flow.consentCookie}; sid=browser-session` },
    });
    assert.strictEqual(r2.status, 200);
    const r3 = await fetch(`${mcpOrigin}${flow.consentPath}`, {
      headers: { Cookie: `${flow.consentCookie}; sid=browser-session` },
    });
    assert.strictEqual(r3.status, 429);
    assert.ok(r3.headers.get('retry-after'), '429 response includes Retry-After header');
    assert.deepStrictEqual(await r3.json(), {
      error: 'Too many requests, please try again later.',
    });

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
    const authCode = must(
      new URL(must(approveRes.headers.get('location'), 'approve location')).searchParams.get(
        'code',
      ),
      'auth code',
    );

    const tokenRes = (await (
      await fetch(asMeta.token_endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          client_id: flow.clientId,
          code: authCode,
          redirect_uri: 'http://127.0.0.1:9999/cb',
          code_verifier: flow.verifier,
        }),
      })
    ).json()) as { access_token: string; scope: string };
    assert.strictEqual(tokenRes.scope, 'doorking:read doorking:physical');

    const transport = new StreamableHTTPClientTransport(new URL(`${mcpOrigin}/mcp`), {
      requestInit: { headers: { Authorization: `Bearer ${tokenRes.access_token}` } },
    });
    const client = new Client({ name: 'physical-only-client', version: '1.0.0' });
    await client.connect(transport);
    try {
      const serverInfo = client.getServerVersion() as
        | {
            name?: string;
            title?: string;
            websiteUrl?: string;
            icons?: Array<{ src: string }>;
          }
        | undefined;
      assert.strictEqual(serverInfo?.title, 'DoorKing Gate Manager');
      assert.strictEqual(serverInfo?.websiteUrl, mcpOrigin);
      assert.ok(serverInfo?.icons?.some((i) => i.src === `${mcpOrigin}/pwa-512x512.png`));
      assert.ok(serverInfo?.icons?.some((i) => i.src === `${mcpOrigin}/icon.svg`));
      const tools = (await client.listTools()).tools.map((t) => t.name);
      assert.ok(tools.includes('send_to_gate'));
      assert.ok(tools.includes('pulse_gate_relay'));
      assert.ok(
        !tools.includes('upsert_directory_entry'),
        'Tier 1 staging tools remain disabled in physical-only mode',
      );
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
    await store1.flush();
    assert.ok(fs.existsSync(file));
    const files = fs.readdirSync(dir);
    assert.deepStrictEqual(
      files,
      ['oauth-clients.json'],
      'no temp files left behind after atomic write',
    );

    // Simulate process restart: new store instance loads persisted client_id.
    const store2 = new InMemoryClientsStore(file);
    const reloaded = store2.getClient(reg.client_id);
    assert.ok(reloaded);
    assert.strictEqual(reloaded.client_name, 'Gemini Client');
    assert.deepStrictEqual(reloaded.redirect_uris, [
      'https://oauth-redirect.googleusercontent.com/r/test',
    ]);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('InMemoryClientsStore protects authorized clients during a 205-client unauthenticated flood and reloads cleanly', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dkmcp-clients-flood-'));
  const file = path.join(dir, 'oauth-clients.json');
  try {
    // Entries without explicit `authorized: true` are NOT protected from unauthenticated floods.
    fs.writeFileSync(
      file,
      JSON.stringify([
        {
          client_id: 'dkmcp_legacy_client',
          client_id_issued_at: 1,
          client_name: 'Legacy Unflagged Client',
          redirect_uris: ['https://example.com/legacy'],
          grant_types: ['authorization_code'],
          response_types: ['code'],
          token_endpoint_auth_method: 'none',
        },
      ]),
    );

    const store = new InMemoryClientsStore(file);
    const authorized = store.registerClient({
      client_name: 'Active Authorized Client',
      redirect_uris: ['https://example.com/auth'],
      grant_types: ['authorization_code'],
      response_types: ['code'],
      token_endpoint_auth_method: 'none',
    });
    store.markAuthorized(authorized.client_id);

    const unauthIds: string[] = [];
    for (let i = 0; i < 205; i++) {
      const reg = store.registerClient({
        client_name: `Unauthenticated ${i}`,
        redirect_uris: ['https://example.com/unauth'],
        grant_types: ['authorization_code'],
        response_types: ['code'],
        token_endpoint_auth_method: 'none',
      });
      unauthIds.push(reg.client_id);
    }

    await store.flush();
    assert.deepStrictEqual(
      fs.readdirSync(dir),
      ['oauth-clients.json'],
      'atomic rename leaves no temp files',
    );

    const oldestUnauth = unauthIds[0];
    const newestUnauth = unauthIds[204];
    assert.ok(oldestUnauth && newestUnauth, 'expected 205 unauthenticated registrations');

    assert.strictEqual(
      store.getClient('dkmcp_legacy_client'),
      undefined,
      'unflagged client without authorized: true is evicted under flood',
    );
    assert.ok(store.getClient(authorized.client_id), 'explicitly authorized client survives flood');
    assert.strictEqual(
      store.getClient(oldestUnauth),
      undefined,
      'oldest unauthenticated client is evicted',
    );

    const reloaded = new InMemoryClientsStore(file);
    assert.strictEqual(
      reloaded.getClient('dkmcp_legacy_client'),
      undefined,
      'evicted unflagged client stays absent',
    );
    assert.ok(reloaded.getClient(authorized.client_id), 'authorized client reloads after flood');
    assert.strictEqual(
      reloaded.getClient(oldestUnauth),
      undefined,
      'evicted unauthenticated client stays absent',
    );
    assert.ok(reloaded.getClient(newestUnauth), 'most recent unauthenticated client reloads');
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
  assert.strictEqual(
    store.getClient(second.client_id),
    undefined,
    'least-recently-used client is evicted',
  );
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
    const asMeta = (await (
      await fetch(`${mcpOrigin}/.well-known/oauth-authorization-server`)
    ).json()) as {
      registration_endpoint: string;
      revocation_endpoint: string;
    };
    const reg = (await (
      await fetch(asMeta.registration_endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          client_name: 'Revoke Test Client',
          redirect_uris: ['http://127.0.0.1:9999/cb'],
          grant_types: ['authorization_code'],
          response_types: ['code'],
          token_endpoint_auth_method: 'none',
        }),
      })
    ).json()) as { client_id: string };

    const callRevoke = () =>
      fetch(asMeta.revocation_endpoint, {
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
    const b403 = (await r403.json()) as { error: string };
    assert.strictEqual(b403.error, 'server_error');

    api.state.revokeStatus = 500;
    const r500 = await callRevoke();
    assert.strictEqual(r500.status, 500);
    const b500 = (await r500.json()) as { error: string };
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
    const asMeta = (await (
      await fetch(`${mcpOrigin}/.well-known/oauth-authorization-server`)
    ).json()) as {
      authorization_endpoint: string;
      token_endpoint: string;
      registration_endpoint: string;
    };
    const flow = await startConsentFlow(asMeta);

    // ?switch=1 renders Step 1 (even with sid cookie) and guards auto-probe against switch=1
    const switchRes = await fetch(`${mcpOrigin}${flow.consentPath}?switch=1`, {
      headers: { Cookie: `${flow.consentCookie}; sid=browser-session` },
    });
    assert.strictEqual(switchRes.status, 200);
    const switchHtml = await switchRes.text();
    assert.match(switchHtml, /id="pkBtn"/, 'switch=1 shows Step 1 sign-in');
    assert.match(
      switchHtml,
      /!window\.location\.search\.includes\('switch=1'\)/,
      'auto-probe checks switch=1',
    );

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
    assert.match(
      stepUpHtml,
      /if \(false && !window\.location\.search\.includes\('s=1'\)/,
      'auto-probe disabled when error is shown',
    );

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
    const asMeta = (await (
      await fetch(`${mcpOrigin}/.well-known/oauth-authorization-server`)
    ).json()) as {
      authorization_endpoint: string;
      token_endpoint: string;
      registration_endpoint: string;
    };

    // 1. Upstream 503 on GET /api/session (dks_) returns 500 server_error, NOT 401 invalid_token
    api.state.sessionGetStatus = 503;
    const dks503 = await fetch(`${mcpOrigin}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${api.state.validToken}`,
      },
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
      assert.ok(
        tools.includes('pulse_gate_relay'),
        'relays:trigger API key unlocks pulse_gate_relay',
      );
      assert.ok(tools.includes('send_to_gate'), 'relays:trigger API key unlocks doorking:physical');
    } finally {
      await relayClient.close();
    }

    // 4. Single-URI OAuth 2.1 redirect_uri omission succeeds on POST /token
    const singleFlow = await startConsentFlow(asMeta, 'doorking:read', [
      'http://127.0.0.1:9999/only-cb',
    ]);
    const singleApprove = await fetch(`${mcpOrigin}/oauth/approve`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Origin: mcpOrigin,
        Cookie: `${singleFlow.consentCookie}; sid=browser-session`,
      },
      body: new URLSearchParams({
        consent_id: singleFlow.consentId,
        use_session: '1',
        decision: 'approve',
      }),
    });
    const singleCode = must(
      new URL(
        must(singleApprove.headers.get('location'), 'singleApprove location'),
      ).searchParams.get('code'),
      'singleCode',
    );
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
    const singleTokenBody = (await singleTokenRes.json()) as { access_token: string };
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
      body: new URLSearchParams({
        consent_id: multiFlow.consentId,
        use_session: '1',
        decision: 'approve',
      }),
    });
    const multiCode = must(
      new URL(must(multiApprove.headers.get('location'), 'multiApprove location')).searchParams.get(
        'code',
      ),
      'multiCode',
    );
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
    assert.ok(
      api.state.revokeCalls.length > revokeCountBefore,
      'rejected authorization code triggers orphan session cleanup',
    );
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
    staticSocialIds?: string[];
    locationSearch?: string;
    locationHash?: string;
    locationProtocol?: string;
    locationPathname?: string;
    fetchImpl: (
      url: string,
      init?: {
        method?: string;
        credentials?: string;
        headers?: Record<string, string>;
        body?: string;
      },
    ) => Promise<{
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
    pwNextBtn: makeFakeElement('button', {
      type: 'submit',
      className: 'ok',
      style: { display: '' },
    }),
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
  const staticSocialBtns = (opts.staticSocialIds ?? []).map((id) =>
    makeFakeElement('button', { type: 'button', className: 'social-btn', dataset: { social: id } }),
  );

  let nextTimerId = 1;
  const timers = new Map<number, { fn: () => unknown; ms: number }>();
  const replaceStateCalls: string[] = [];
  const windowObj = {
    location: {
      search: opts.locationSearch ?? '?switch=1',
      hash: opts.locationHash ?? '',
      protocol: opts.locationProtocol ?? 'https:',
      pathname: opts.locationPathname ?? '/oauth/consent/test',
      href: '',
      replace: () => {},
    },
    history: {
      replaceState: (_s: unknown, _t: string, url: string) => {
        replaceStateCalls.push(url);
      },
    },
    PublicKeyCredential: undefined,
  };
  const documentObj = {
    cookie: '',
    getElementById: (id: string) => elements[id] ?? null,
    querySelectorAll: (sel: string) => {
      if (sel === '[data-sso]')
        return [...staticSsoBtns, ...must(elements.dynSso, 'dynSso').children];
      if (sel === '[data-social]') return [...staticSocialBtns];
      return [];
    },
    createElement: (tag: string) => makeFakeElement(tag),
  };

  vm.runInNewContext(scriptSrc, {
    window: windowObj,
    document: documentObj,
    fetch: opts.fetchImpl,
    encodeURIComponent,
    decodeURIComponent,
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

  return {
    elements,
    staticSsoBtns,
    staticSocialBtns,
    replaceStateCalls,
    timers,
    windowObj,
    documentObj,
    flushTimers,
  };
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
    const asMeta = (await (
      await fetch(`${mcpOrigin}/.well-known/oauth-authorization-server`)
    ).json()) as {
      authorization_endpoint: string;
      token_endpoint: string;
      registration_endpoint: string;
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
    assert.match(
      step1Html,
      /<div id="dynSso" class="stack"><\/div>/,
      'includes dynamic SSO container',
    );
    assert.match(
      step1Html,
      /<div id="pwWrap"><label for="p">Password<\/label><input id="p"/,
      'wraps password field in #pwWrap',
    );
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
    const lookupResolvers = new Map<
      string,
      (val: { ok: boolean; json: () => Promise<unknown> }) => void
    >();
    const ctx = runConsentScript(step1Html, {
      staticSsoIds: ['google'],
      fetchImpl: (url, init) => {
        const body = init?.body ? (JSON.parse(init.body) as Record<string, unknown>) : {};
        calls.push({ url, body });
        if (url === '/api/sso/start') {
          const provider = typeof body.provider === 'string' ? body.provider : '';
          return Promise.resolve({
            ok: true,
            json: () => Promise.resolve({ url: `https://idp.example/start?p=${provider}` }),
          });
        }
        const id = typeof body.identifier === 'string' ? body.identifier : '';
        if (id.startsWith('deferred-')) {
          return new Promise((resolve) => {
            lookupResolvers.set(id, resolve);
          });
        }
        if (id === 'optional@hoa.example') {
          return Promise.resolve({
            ok: true,
            json: () =>
              Promise.resolve({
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
            json: () =>
              Promise.resolve({
                providers: [{ id: 'g_entra', name: 'Microsoft Entra' }],
                ssoRequired: true,
              }),
          });
        }
        return Promise.resolve({
          ok: true,
          json: () => Promise.resolve({ providers: [], ssoRequired: false }),
        });
      },
    });

    const elU = must(ctx.elements.u, 'elements.u');
    const elDynSso = must(ctx.elements.dynSso, 'elements.dynSso');
    const elPwWrap = must(ctx.elements.pwWrap, 'elements.pwWrap');
    const elPwNextBtn = must(ctx.elements.pwNextBtn, 'elements.pwNextBtn');
    const elP = must(ctx.elements.p, 'elements.p');
    const elSsoReqNote = must(ctx.elements.ssoReqNote, 'elements.ssoReqNote');

    // 1. Debounced input (300ms) -> deduplicates static 'google' and renders dynamic button safely via textContent
    elU.value = 'optional@hoa.example';
    await elU.trigger('input');
    assert.strictEqual(ctx.timers.size, 1);
    assert.strictEqual([...ctx.timers.values()][0]?.ms, 300);
    await ctx.flushTimers();

    assert.strictEqual(elDynSso.children.length, 1, 'static google provider is deduplicated');
    const dynBtn = must(elDynSso.children[0], 'dynBtn');
    assert.strictEqual(dynBtn.dataset.sso, 'g_okta');
    assert.strictEqual(dynBtn.className, 'alt');
    assert.strictEqual(dynBtn.textContent, 'Sign in with Okta <img src=x onerror=alert(1)>');
    assert.strictEqual(elPwWrap.style.display, '');
    assert.strictEqual(elPwNextBtn.style.display, '');
    assert.strictEqual(elP.required, true);
    assert.strictEqual(elSsoReqNote.style.display, 'none');

    // Clicking dynamically revealed button uses shared bindSsoButton handler -> POST /api/sso/start
    await dynBtn.trigger('click');
    assert.strictEqual(ctx.windowObj.location.href, 'https://idp.example/start?p=g_okta');
    assert.ok(calls.some((c) => c.url === '/api/sso/start' && c.body.provider === 'g_okta'));

    // 2. ssoRequired: true hides password + Continue, sets required=false, shows note, styles button 'ok'
    elU.value = 'required@hoa.example';
    await elU.trigger('blur');
    await new Promise((r) => setImmediate(r));

    assert.strictEqual(elDynSso.children.length, 1);
    const entraBtn = must(elDynSso.children[0], 'entraBtn');
    assert.strictEqual(entraBtn.dataset.sso, 'g_entra');
    assert.strictEqual(entraBtn.className, 'ok');
    assert.strictEqual(elPwWrap.style.display, 'none');
    assert.strictEqual(elPwNextBtn.style.display, 'none');
    assert.strictEqual(elP.required, false);
    assert.strictEqual(elSsoReqNote.style.display, 'block');

    // 3. Stale out-of-order response is ignored
    elU.value = 'deferred-stale@hoa.example';
    await elU.trigger('blur');
    elU.value = 'deferred-fresh@hoa.example';
    await elU.trigger('blur');

    must(
      lookupResolvers.get('deferred-fresh@hoa.example'),
      'fresh resolver',
    )({
      ok: true,
      json: () =>
        Promise.resolve({ providers: [{ id: 'g_fresh', name: 'Fresh IdP' }], ssoRequired: false }),
    });
    await new Promise((r) => setImmediate(r));
    must(
      lookupResolvers.get('deferred-stale@hoa.example'),
      'stale resolver',
    )({
      ok: true,
      json: () =>
        Promise.resolve({ providers: [{ id: 'g_stale', name: 'Stale IdP' }], ssoRequired: true }),
    });
    await new Promise((r) => setImmediate(r));

    assert.strictEqual(elDynSso.children.length, 1);
    assert.strictEqual(must(elDynSso.children[0], 'fresh btn').dataset.sso, 'g_fresh');
    assert.strictEqual(elPwWrap.style.display, '', 'stale ssoRequired response is ignored');

    // 4. Clearing #u restores password UI and removes dynamic SSO buttons
    elU.value = '   ';
    await elU.trigger('input');
    assert.strictEqual(elDynSso.children.length, 0);
    assert.strictEqual(elPwWrap.style.display, '');
    assert.strictEqual(elPwNextBtn.style.display, '');
    assert.strictEqual(elP.required, true);
    assert.strictEqual(elSsoReqNote.style.display, 'none');

    // 5. ssoRequired: true with zero static or dynamic SSO buttons never hides password login
    const noStaticCtx = runConsentScript(step1Html, {
      staticSsoIds: [],
      fetchImpl: () =>
        Promise.resolve({
          ok: true,
          json: () => Promise.resolve({ providers: [], ssoRequired: true }),
        }),
    });
    const noStaticU = must(noStaticCtx.elements.u, 'noStatic u');
    noStaticU.value = 'nobody@hoa.example';
    await noStaticU.trigger('blur');
    await new Promise((r) => setImmediate(r));
    assert.strictEqual(must(noStaticCtx.elements.pwWrap, 'noStatic pwWrap').style.display, '');
    assert.strictEqual(
      must(noStaticCtx.elements.pwNextBtn, 'noStatic pwNextBtn').style.display,
      '',
    );
    assert.strictEqual(must(noStaticCtx.elements.p, 'noStatic p').required, true);
    assert.strictEqual(
      must(noStaticCtx.elements.ssoReqNote, 'noStatic ssoReqNote').style.display,
      'none',
    );
  } finally {
    stop();
    await new Promise<void>((resolve) => mcpServer.close(() => resolve()));
    await api.close();
  }
});

interface RawHttpResult {
  status: number;
  headers: http.IncomingHttpHeaders;
  text: string;
  json: <T = unknown>() => T;
}

function rawHttpRequest(
  port: number,
  opts: {
    method?: string;
    path: string;
    headers?: Record<string, string>;
    body?: string;
  },
): Promise<RawHttpResult> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: '127.0.0.1',
        port,
        path: opts.path,
        method: opts.method ?? 'GET',
        headers: opts.headers ?? {},
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            text,
            json: <T = unknown>() => JSON.parse(text) as T,
          });
        });
      },
    );
    req.on('error', reject);
    if (opts.body !== undefined) req.write(opts.body);
    req.end();
  });
}

function firstSetCookie(headers: http.IncomingHttpHeaders): string | null {
  const raw = headers['set-cookie'];
  if (!raw) return null;
  return Array.isArray(raw) ? raw.join(', ') : raw;
}

test('normalizeHostHeader parses domains, ports, and IPv6 while rejecting malformed hosts', () => {
  assert.deepStrictEqual(normalizeHostHeader('Gate.Community.Example.'), {
    host: 'gate.community.example',
    hostname: 'gate.community.example',
    port: '',
  });
  assert.deepStrictEqual(normalizeHostHeader('127.0.0.1:8081'), {
    host: '127.0.0.1:8081',
    hostname: '127.0.0.1',
    port: '8081',
  });
  assert.deepStrictEqual(normalizeHostHeader('[::1]:8081'), {
    host: '[::1]:8081',
    hostname: '[::1]',
    port: '8081',
  });
  assert.strictEqual(normalizeHostHeader('evil.example\x00'), null);
  assert.deepStrictEqual(normalizeHostHeader('[::1]'), {
    host: '[::1]',
    hostname: '[::1]',
    port: '',
  });
  assert.strictEqual(normalizeHostHeader(undefined), null);
  assert.strictEqual(normalizeHostHeader(''), null);
  assert.strictEqual(normalizeHostHeader('::1'), null);
  assert.strictEqual(normalizeHostHeader('evil.example/path'), null);
  assert.strictEqual(normalizeHostHeader('user@evil.example'), null);
  assert.strictEqual(normalizeHostHeader('evil.example:99999'), null);
  assert.strictEqual(normalizeHostHeader('evil.example:abc'), null);
  assert.strictEqual(normalizeHostHeader('a.example, b.example'), null);
});

test('Dynamic custom domain: per-origin OAuth metadata, ?domain= branding/SSO, full flow, and RFC 9207 mix-up protection', async () => {
  const customHost = 'gate.community.example';
  const customOrigin = `https://${customHost}`;
  const api = await createMockApi({
    ssoProviders: [{ id: 'google', name: 'Google' }],
    allowedHosts: [customHost],
    gateDomains: [{ phone: '5550100', domain: customHost, slug: 'oak-ridge' }],
    domainBranding: {
      [customHost]: {
        siteName: 'Oak Ridge HOA',
        sso: [{ id: 'g_oak', name: 'Oak Ridge SSO' }],
      },
    },
  });

  const mcpServer = http.createServer();
  await new Promise<void>((resolve) => mcpServer.listen(0, '127.0.0.1', resolve));
  const mcpPort = (mcpServer.address() as AddressInfo).port;
  const hubOrigin = `http://127.0.0.1:${mcpPort}`;

  const { app, hostRegistry, stop } = createDoorkingHttpApp({
    apiBaseUrl: `http://127.0.0.1:${api.port}`,
    publicIssuerUrl: hubOrigin,
    host: '127.0.0.1',
    policy: { allowWorkingCopyWrites: true, allowPhysical: false },
    dynamicHostsPollMs: 60_000,
    dynamicHostsMissCooldownMs: 5_000,
  });
  mcpServer.on('request', app);

  try {
    await hostRegistry.refresh();

    // 1. Per-origin health, AS metadata, PRM metadata, and 401 WWW-Authenticate on custom domain
    const healthRes = await rawHttpRequest(mcpPort, {
      path: '/mcp/health',
      headers: { Host: customHost },
    });
    assert.strictEqual(healthRes.status, 200);
    assert.strictEqual(healthRes.json<{ oauthIssuer: string }>().oauthIssuer, customOrigin);

    const asRes = await rawHttpRequest(mcpPort, {
      path: '/.well-known/oauth-authorization-server',
      headers: { Host: customHost },
    });
    assert.strictEqual(asRes.status, 200);
    const asMeta = asRes.json<{
      issuer: string;
      authorization_endpoint: string;
      token_endpoint: string;
      registration_endpoint: string;
    }>();
    assert.strictEqual(new URL(asMeta.issuer).origin, customOrigin);
    assert.strictEqual(asMeta.authorization_endpoint, `${customOrigin}/authorize`);
    assert.strictEqual(asMeta.token_endpoint, `${customOrigin}/token`);
    assert.strictEqual(asMeta.registration_endpoint, `${customOrigin}/register`);

    const prmRes = await rawHttpRequest(mcpPort, {
      path: '/.well-known/oauth-protected-resource/mcp',
      headers: { Host: customHost },
    });
    assert.strictEqual(prmRes.status, 200);
    const prm = prmRes.json<{ resource: string; authorization_servers: string[] }>();
    assert.strictEqual(prm.resource, `${customOrigin}/mcp`);
    assert.strictEqual(
      new URL(must(prm.authorization_servers[0], 'authorization_server')).origin,
      customOrigin,
    );

    const unauthCustom = await rawHttpRequest(mcpPort, {
      method: 'POST',
      path: '/mcp',
      headers: { Host: customHost, 'Content-Type': 'application/json' },
      body: '{}',
    });
    assert.strictEqual(unauthCustom.status, 401);
    assert.match(
      String(unauthCustom.headers['www-authenticate'] || ''),
      /resource_metadata="https:\/\/gate\.community\.example\/\.well-known\/oauth-protected-resource\/mcp"/,
    );

    // 2. Register client and run full OAuth consent + approve + token exchange on custom domain
    const regRes = await rawHttpRequest(mcpPort, {
      method: 'POST',
      path: '/register',
      headers: { Host: customHost, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client_name: 'Custom Domain MCP Client',
        redirect_uris: ['http://127.0.0.1:9999/cb'],
        grant_types: ['authorization_code'],
        response_types: ['code'],
        token_endpoint_auth_method: 'none',
      }),
    });
    assert.strictEqual(regRes.status, 201);
    const { client_id: clientId } = regRes.json<{ client_id: string }>();

    const startOnHost = async (targetHost: string) => {
      const verifier = crypto.randomBytes(32).toString('base64url');
      const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
      const qs = new URLSearchParams({
        response_type: 'code',
        client_id: clientId,
        redirect_uri: 'http://127.0.0.1:9999/cb',
        code_challenge: challenge,
        code_challenge_method: 'S256',
        state: 'cd-state',
        scope: 'doorking:read',
      });
      const authRes = await rawHttpRequest(mcpPort, {
        path: `/authorize?${qs.toString()}`,
        headers: { Host: targetHost },
      });
      assert.strictEqual(authRes.status, 302);
      const consentPath = String(authRes.headers.location || '');
      const setCookie = firstSetCookie(authRes.headers);
      const consentCookie = extractCookiePair(setCookie, 'dk_mcp_consent');
      assert.ok(consentCookie);
      const consentId = must(consentPath.split('/').pop(), 'consentId');
      return { verifier, consentPath, consentId, consentCookie, setCookie };
    };

    const customFlow = await startOnHost(customHost);
    assert.match(
      customFlow.setCookie || '',
      /;\s*Secure/i,
      'custom https domain sets Secure on consent cookie',
    );

    // Step 1 on custom domain calls GET /api/session?domain=gate.community.example and renders gate branding & SSO
    const step1Res = await rawHttpRequest(mcpPort, {
      path: customFlow.consentPath,
      headers: { Host: customHost, Cookie: customFlow.consentCookie },
    });
    assert.strictEqual(step1Res.status, 200);
    assert.ok(
      api.state.sessionUrls.includes(`/api/session?domain=${encodeURIComponent(customHost)}`),
      'passes ?domain=<customHost> to GET /api/session',
    );
    assert.match(step1Res.text, /Oak Ridge HOA/, 'renders gate branding siteName');
    assert.match(step1Res.text, /Sign in with Oak Ridge SSO/, 'renders gate-scoped SSO providers');
    assert.doesNotMatch(step1Res.text, /Sign in with Google/, 'does not leak unrelated hub SSO');

    // Cross-origin rejection: GET /oauth/consent/:id for custom-domain consent via hub Host -> 403
    const crossHostConsent = await rawHttpRequest(mcpPort, {
      path: customFlow.consentPath,
      headers: { Host: `127.0.0.1:${mcpPort}`, Cookie: customFlow.consentCookie },
    });
    assert.strictEqual(crossHostConsent.status, 403);

    // Cross-origin rejection: POST /oauth/approve with hub Origin on custom Host -> 403
    const crossOriginApprove1 = await rawHttpRequest(mcpPort, {
      method: 'POST',
      path: '/oauth/approve',
      headers: {
        Host: customHost,
        Origin: hubOrigin,
        'Content-Type': 'application/x-www-form-urlencoded',
        Cookie: `${customFlow.consentCookie}; sid=browser-session`,
      },
      body: new URLSearchParams({
        consent_id: customFlow.consentId,
        use_session: '1',
        decision: 'approve',
      }).toString(),
    });
    assert.strictEqual(crossOriginApprove1.status, 403);

    // Cross-origin rejection: POST /oauth/approve with hub Host + hub Origin for custom consent -> 403
    const crossOriginApprove2 = await rawHttpRequest(mcpPort, {
      method: 'POST',
      path: '/oauth/approve',
      headers: {
        Host: `127.0.0.1:${mcpPort}`,
        Origin: hubOrigin,
        'Content-Type': 'application/x-www-form-urlencoded',
        Cookie: `${customFlow.consentCookie}; sid=browser-session`,
      },
      body: new URLSearchParams({
        consent_id: customFlow.consentId,
        use_session: '1',
        decision: 'approve',
      }).toString(),
    });
    assert.strictEqual(crossOriginApprove2.status, 403);

    // Legitimate approve on custom domain succeeds
    const approveRes = await rawHttpRequest(mcpPort, {
      method: 'POST',
      path: '/oauth/approve',
      headers: {
        Host: customHost,
        Origin: customOrigin,
        'Content-Type': 'application/x-www-form-urlencoded',
        Cookie: `${customFlow.consentCookie}; sid=browser-session`,
      },
      body: new URLSearchParams({
        consent_id: customFlow.consentId,
        use_session: '1',
        decision: 'approve',
      }).toString(),
    });
    assert.strictEqual(approveRes.status, 302);
    const customCode = must(
      new URL(String(approveRes.headers.location)).searchParams.get('code'),
      'customCode',
    );

    // Legitimate token exchange on custom domain succeeds
    const tokenRes = await rawHttpRequest(mcpPort, {
      method: 'POST',
      path: '/token',
      headers: {
        Host: customHost,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: clientId,
        code: customCode,
        redirect_uri: 'http://127.0.0.1:9999/cb',
        code_verifier: customFlow.verifier,
      }).toString(),
    });
    assert.strictEqual(tokenRes.status, 200);
    const tokens = tokenRes.json<{ access_token: string; scope: string }>();
    assert.strictEqual(tokens.access_token, api.state.validToken);
    assert.strictEqual(tokens.scope, 'doorking:read');

    // Authenticated MCP initialize on custom domain returns websiteUrl === customOrigin
    const initRes = await rawHttpRequest(mcpPort, {
      method: 'POST',
      path: '/mcp',
      headers: {
        Host: customHost,
        Authorization: `Bearer ${tokens.access_token}`,
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2025-03-26',
          capabilities: {},
          clientInfo: { name: 'custom-domain-test', version: '1.0.0' },
        },
      }),
    });
    assert.strictEqual(initRes.status, 200);
    const sseDataLine = initRes.text.split('\n').find((l) => l.startsWith('data: '));
    const initPayload = JSON.parse(sseDataLine ? sseDataLine.slice(6) : initRes.text) as {
      result?: { serverInfo?: { websiteUrl?: string } };
    };
    assert.strictEqual(initPayload.result?.serverInfo?.websiteUrl, customOrigin);

    // 3. RFC 9207 mix-up protection: custom-domain auth code exchanged at hub /token -> 400 invalid_grant
    const mixupFlow1 = await startOnHost(customHost);
    const mixupApprove1 = await rawHttpRequest(mcpPort, {
      method: 'POST',
      path: '/oauth/approve',
      headers: {
        Host: customHost,
        Origin: customOrigin,
        'Content-Type': 'application/x-www-form-urlencoded',
        Cookie: `${mixupFlow1.consentCookie}; sid=browser-session`,
      },
      body: new URLSearchParams({
        consent_id: mixupFlow1.consentId,
        use_session: '1',
        decision: 'approve',
      }).toString(),
    });
    assert.strictEqual(mixupApprove1.status, 302);
    const mixupCode1 = must(
      new URL(String(mixupApprove1.headers.location)).searchParams.get('code'),
      'mixupCode1',
    );
    const revokeBefore = api.state.revokeCalls.length;

    const mixupToken1 = await rawHttpRequest(mcpPort, {
      method: 'POST',
      path: '/token',
      headers: {
        Host: `127.0.0.1:${mcpPort}`,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: clientId,
        code: mixupCode1,
        redirect_uri: 'http://127.0.0.1:9999/cb',
        code_verifier: mixupFlow1.verifier,
      }).toString(),
    });
    assert.strictEqual(mixupToken1.status, 400);
    const mixupBody1 = mixupToken1.json<{ error: string; error_description?: string }>();
    assert.strictEqual(mixupBody1.error, 'invalid_grant');
    assert.match(mixupBody1.error_description || '', /different host/i);
    await new Promise((r) => setTimeout(r, 30));
    assert.ok(
      api.state.revokeCalls.length > revokeBefore,
      'mix-up rejection revokes orphaned upstream session',
    );

    // Reset mock revoked flag and test reverse direction: hub code exchanged at custom domain /token -> 400 invalid_grant
    api.state.sessionRevoked = false;
    const mixupFlow2 = await startOnHost(`127.0.0.1:${mcpPort}`);
    assert.doesNotMatch(
      mixupFlow2.setCookie || '',
      /;\s*Secure/i,
      'http hub origin omits Secure on consent cookie',
    );
    const mixupApprove2 = await rawHttpRequest(mcpPort, {
      method: 'POST',
      path: '/oauth/approve',
      headers: {
        Host: `127.0.0.1:${mcpPort}`,
        Origin: hubOrigin,
        'Content-Type': 'application/x-www-form-urlencoded',
        Cookie: `${mixupFlow2.consentCookie}; sid=browser-session`,
      },
      body: new URLSearchParams({
        consent_id: mixupFlow2.consentId,
        use_session: '1',
        decision: 'approve',
      }).toString(),
    });
    assert.strictEqual(mixupApprove2.status, 302);
    const mixupCode2 = must(
      new URL(String(mixupApprove2.headers.location)).searchParams.get('code'),
      'mixupCode2',
    );

    const mixupToken2 = await rawHttpRequest(mcpPort, {
      method: 'POST',
      path: '/token',
      headers: {
        Host: customHost,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: clientId,
        code: mixupCode2,
        redirect_uri: 'http://127.0.0.1:9999/cb',
        code_verifier: mixupFlow2.verifier,
      }).toString(),
    });
    assert.strictEqual(mixupToken2.status, 400);
    assert.strictEqual(mixupToken2.json<{ error: string }>().error, 'invalid_grant');
    await new Promise((r) => setTimeout(r, 30));
  } finally {
    stop();
    await new Promise<void>((resolve) => mcpServer.close(() => resolve()));
    await api.close();
  }
});

test('Dynamic host registry: single-flight on-miss refresh, cooldown rate-limit, X-Forwarded-Host hardening, keep-last-good on 503, and disableDynamicHostsPoll', async () => {
  const api = await createMockApi({
    allowedHosts: ['gate1.community.example'],
    gateDomains: [{ phone: '5550100', domain: 'gate1.community.example', slug: 'gate1' }],
  });

  const mcpServer = http.createServer();
  await new Promise<void>((resolve) => mcpServer.listen(0, '127.0.0.1', resolve));
  const mcpPort = (mcpServer.address() as AddressInfo).port;
  const hubOrigin = `http://127.0.0.1:${mcpPort}`;

  const { app, hostRegistry, stop } = createDoorkingHttpApp({
    apiBaseUrl: `http://127.0.0.1:${api.port}`,
    publicIssuerUrl: hubOrigin,
    host: '127.0.0.1',
    trustProxy: true,
    policy: { allowWorkingCopyWrites: false, allowPhysical: false },
    dynamicHostsPollMs: 60_000,
    dynamicHostsMissCooldownMs: 5_000,
  });
  mcpServer.on('request', app);

  try {
    await hostRegistry.refresh();

    // 1. Known dynamic host works
    assert.strictEqual(hostRegistry.isGateDomain('gate1.community.example'), true);
    const ok1 = await rawHttpRequest(mcpPort, {
      path: '/mcp/health',
      headers: { Host: 'gate1.community.example' },
    });
    assert.strictEqual(ok1.status, 200);
    assert.strictEqual(
      ok1.json<{ oauthIssuer: string }>().oauthIssuer,
      'https://gate1.community.example',
    );

    // 2. Newly verified domain activates immediately via single-flight on-miss refresh
    api.state.allowedHosts = ['gate1.community.example', 'gate2.community.example'];
    api.state.gateDomains.push({
      phone: '5550200',
      domain: 'gate2.community.example',
      slug: 'gate2',
    });
    const callsBeforeMiss = api.state.allowedHostsCalls;
    const [ok2a, ok2b] = await Promise.all([
      rawHttpRequest(mcpPort, {
        path: '/mcp/health',
        headers: { Host: 'gate2.community.example' },
      }),
      rawHttpRequest(mcpPort, {
        path: '/mcp/health',
        headers: { Host: 'gate2.community.example' },
      }),
    ]);
    assert.strictEqual(ok2a.status, 200);
    assert.strictEqual(ok2b.status, 200);
    assert.strictEqual(
      ok2a.json<{ oauthIssuer: string }>().oauthIssuer,
      'https://gate2.community.example',
    );
    assert.strictEqual(hostRegistry.isGateDomain('gate2.community.example'), true);
    assert.strictEqual(
      api.state.allowedHostsCalls,
      callsBeforeMiss + 1,
      'concurrent misses deduplicate to one refresh',
    );

    // 3. Repeated unknown Hosts within on-miss cooldown return 403 and do NOT amplify calls to /internal/allowed-hosts
    const callsAfterMiss = api.state.allowedHostsCalls;
    for (let i = 0; i < 5; i++) {
      const r = await rawHttpRequest(mcpPort, {
        path: '/mcp/health',
        headers: { Host: `bogus-${i}.attacker.example` },
      });
      assert.strictEqual(r.status, 403);
    }
    assert.strictEqual(
      api.state.allowedHostsCalls,
      callsAfterMiss,
      'cooldown suppresses repeated on-miss refreshes',
    );

    // 4. X-Forwarded-Host cannot bypass Host validation or spoof origin when trustProxy=true
    const spoofedBypass = await rawHttpRequest(mcpPort, {
      path: '/mcp/health',
      headers: { Host: 'evil.attacker.example', 'X-Forwarded-Host': 'gate1.community.example' },
    });
    assert.strictEqual(spoofedBypass.status, 403);

    const spoofedOrigin = await rawHttpRequest(mcpPort, {
      path: '/mcp/health',
      headers: { Host: `127.0.0.1:${mcpPort}`, 'X-Forwarded-Host': 'gate1.community.example' },
    });
    assert.strictEqual(spoofedOrigin.status, 200);
    assert.strictEqual(spoofedOrigin.json<{ oauthIssuer: string }>().oauthIssuer, hubOrigin);

    // 5. Transient /internal/allowed-hosts 503 retains last-good dynamic hosts (never clears!)
    api.state.allowedHostsStatus = 503;
    const refreshFailed = await hostRegistry.refresh();
    assert.strictEqual(refreshFailed, false);
    const stillOk1 = await rawHttpRequest(mcpPort, {
      path: '/mcp/health',
      headers: { Host: 'gate1.community.example' },
    });
    const stillOk2 = await rawHttpRequest(mcpPort, {
      path: '/mcp/health',
      headers: { Host: 'gate2.community.example' },
    });
    assert.strictEqual(
      stillOk1.status,
      200,
      'last-good dynamic host gate1 survives transient API outage',
    );
    assert.strictEqual(
      stillOk2.status,
      200,
      'last-good dynamic host gate2 survives transient API outage',
    );

    // 6. Defense-in-depth: gateDomains entries are normalized and allowed even if omitted from hosts[]
    api.state.allowedHostsStatus = 200;
    api.state.gateDomains.push({
      phone: '5550300',
      domain: 'Gate3.Community.Example.',
      slug: null,
    });
    assert.strictEqual(await hostRegistry.refresh(), true);
    assert.strictEqual(hostRegistry.isGateDomain('gate3.community.example'), true);
    const ok3 = await rawHttpRequest(mcpPort, {
      path: '/mcp/health',
      headers: { Host: 'gate3.community.example' },
    });
    assert.strictEqual(ok3.status, 200);
    assert.strictEqual(
      ok3.json<{ oauthIssuer: string }>().oauthIssuer,
      'https://gate3.community.example',
    );

    // 7. disableDynamicHostsPoll prevents any startup or on-miss polling
    const callsBeforeDisabled = api.state.allowedHostsCalls;
    const disabledApp = createDoorkingHttpApp({
      apiBaseUrl: `http://127.0.0.1:${api.port}`,
      publicIssuerUrl: hubOrigin,
      host: '127.0.0.1',
      policy: { allowWorkingCopyWrites: false, allowPhysical: false },
      disableDynamicHostsPoll: true,
    });
    const disabledServer = http.createServer(disabledApp.app);
    await new Promise<void>((resolve) => disabledServer.listen(0, '127.0.0.1', resolve));
    const disabledPort = (disabledServer.address() as AddressInfo).port;
    try {
      const denied = await rawHttpRequest(disabledPort, {
        path: '/mcp/health',
        headers: { Host: 'gate1.community.example' },
      });
      assert.strictEqual(denied.status, 403);
      assert.strictEqual(
        api.state.allowedHostsCalls,
        callsBeforeDisabled,
        'disableDynamicHostsPoll performs zero polls',
      );
    } finally {
      disabledApp.stop();
      await new Promise<void>((resolve) => disabledServer.close(() => resolve()));
    }
  } finally {
    stop();
    await new Promise<void>((resolve) => mcpServer.close(() => resolve()));
    await api.close();
  }
});

test('OAuth bearer tokens are origin-bound on /mcp and fail closed when mcpGrant.origin is absent', async () => {
  const gateHost = 'gate.example.com';
  const gateOrigin = `https://${gateHost}`;
  const hubHost = 'hub.example.com';
  const otherHost = 'other.example.com';
  const api = await createMockApi({
    allowedHosts: [gateHost, otherHost],
    gateDomains: [
      { phone: '5550100', domain: gateHost, slug: 'gate-one' },
      { phone: '5550200', domain: otherHost, slug: 'gate-two' },
    ],
  });

  const mcpServer = http.createServer();
  await new Promise<void>((resolve) => mcpServer.listen(0, '127.0.0.1', resolve));
  const mcpPort = (mcpServer.address() as AddressInfo).port;

  const { app, hostRegistry, stop } = createDoorkingHttpApp({
    apiBaseUrl: `http://127.0.0.1:${api.port}`,
    publicIssuerUrl: `https://${hubHost}`,
    host: '127.0.0.1',
    policy: { allowWorkingCopyWrites: false, allowPhysical: false },
    dynamicHostsPollMs: 60_000,
    dynamicHostsMissCooldownMs: 5_000,
  });
  mcpServer.on('request', app);

  try {
    await hostRegistry.refresh();

    // Register client and mint an access token via OAuth flow on https://gate.example.com
    const regRes = await rawHttpRequest(mcpPort, {
      method: 'POST',
      path: '/register',
      headers: { Host: gateHost, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client_name: 'Origin Binding Test Client',
        redirect_uris: ['http://127.0.0.1:9999/cb'],
        grant_types: ['authorization_code'],
        response_types: ['code'],
        token_endpoint_auth_method: 'none',
      }),
    });
    assert.strictEqual(regRes.status, 201);
    const { client_id: clientId } = regRes.json<{ client_id: string }>();

    const verifier = crypto.randomBytes(32).toString('base64url');
    const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
    const qs = new URLSearchParams({
      response_type: 'code',
      client_id: clientId,
      redirect_uri: 'http://127.0.0.1:9999/cb',
      code_challenge: challenge,
      code_challenge_method: 'S256',
      state: 'ob-state',
      scope: 'doorking:read',
    });
    const authRes = await rawHttpRequest(mcpPort, {
      path: `/authorize?${qs.toString()}`,
      headers: { Host: gateHost },
    });
    assert.strictEqual(authRes.status, 302);
    const consentPath = String(authRes.headers.location || '');
    const consentId = must(consentPath.split('/').pop(), 'consentId');
    const consentCookie = extractCookiePair(firstSetCookie(authRes.headers), 'dk_mcp_consent');
    assert.ok(consentCookie);

    const approveRes = await rawHttpRequest(mcpPort, {
      method: 'POST',
      path: '/oauth/approve',
      headers: {
        Host: gateHost,
        Origin: gateOrigin,
        'Content-Type': 'application/x-www-form-urlencoded',
        Cookie: `${consentCookie}; sid=browser-session`,
      },
      body: new URLSearchParams({
        consent_id: consentId,
        use_session: '1',
        decision: 'approve',
      }).toString(),
    });
    assert.strictEqual(approveRes.status, 302);
    assert.strictEqual(
      api.state.lastMintBody?.origin,
      gateOrigin,
      'mint-bearer sends normalized consent origin',
    );
    const code = must(
      new URL(String(approveRes.headers.location)).searchParams.get('code'),
      'code',
    );

    const tokenRes = await rawHttpRequest(mcpPort, {
      method: 'POST',
      path: '/token',
      headers: {
        Host: gateHost,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: clientId,
        code,
        redirect_uri: 'http://127.0.0.1:9999/cb',
        code_verifier: verifier,
      }).toString(),
    });
    assert.strictEqual(tokenRes.status, 200);
    const { access_token: accessToken } = tokenRes.json<{ access_token: string }>();
    assert.strictEqual(accessToken, api.state.validToken);

    const callMcpInitialize = (targetHost: string) =>
      rawHttpRequest(mcpPort, {
        method: 'POST',
        path: '/mcp',
        headers: {
          Host: targetHost,
          Authorization: `Bearer ${accessToken}`,
          'Content-Type': 'application/json',
          Accept: 'application/json, text/event-stream',
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'initialize',
          params: {
            protocolVersion: '2025-03-26',
            capabilities: {},
            clientInfo: { name: 'origin-binding-client', version: '1.0.0' },
          },
        }),
      });

    // 1. Token works on the origin it was minted on (https://gate.example.com)
    const okRes = await callMcpInitialize(gateHost);
    assert.strictEqual(okRes.status, 200);

    // 2. Same token is rejected (401) when calling /mcp with Host: hub.example.com
    const hubReject = await callMcpInitialize(hubHost);
    assert.strictEqual(hubReject.status, 401);
    assert.match(hubReject.text, /different host/i);

    // 3. Same token is rejected (401) when calling /mcp with Host: other.example.com
    const otherReject = await callMcpInitialize(otherHost);
    assert.strictEqual(otherReject.status, 401);
    assert.match(otherReject.text, /different host/i);

    // 4. Fail-closed: grant without origin field is rejected (401) on any host when request origin is set
    api.state.grantedByToken.set(accessToken, {
      clientName: 'Originless MCP Client',
      scopes: ['doorking:read'],
      relays: {},
      allowActivity: false,
    });
    const missingOriginGate = await callMcpInitialize(gateHost);
    assert.strictEqual(missingOriginGate.status, 401);
    assert.match(missingOriginGate.text, /different host/i);
    const missingOriginHub = await callMcpInitialize(hubHost);
    assert.strictEqual(missingOriginHub.status, 401);
    assert.match(missingOriginHub.text, /different host/i);
  } finally {
    stop();
    await new Promise<void>((resolve) => mcpServer.close(() => resolve()));
    await api.close();
  }
});

test('OAuth consent Step 1 renders Resident Social Sign-In providers (with custom-domain scoping), wires dk_return_to + /api/social/start, and surfaces #social-error=', async () => {
  const socialOnHost = 'social-on.example';
  const socialOffHost = 'social-off.example';
  const api = await createMockApi({
    ssoProviders: [{ id: 'okta_staff', name: 'Staff Okta' }],
    socialProviders: [
      { id: 'google', kind: 'google', name: 'Google' },
      { id: 'apple', kind: 'apple', name: 'Apple' },
    ],
    allowedHosts: [socialOnHost, socialOffHost],
    gateDomains: [
      { phone: '5550100', domain: socialOnHost, slug: 'social-on' },
      { phone: '5550200', domain: socialOffHost, slug: 'social-off' },
    ],
    domainBranding: {
      [socialOnHost]: {
        siteName: 'Sunset Villas',
        sso: [],
        social: [{ id: 'google', kind: 'google', name: 'Google' }],
      },
      [socialOffHost]: {
        siteName: 'Strict Manor',
        sso: [],
        social: [],
      },
    },
  });

  const mcpServer = http.createServer();
  await new Promise<void>((resolve) => mcpServer.listen(0, '127.0.0.1', resolve));
  const mcpPort = (mcpServer.address() as AddressInfo).port;
  const hubOrigin = `http://127.0.0.1:${mcpPort}`;

  const { app, hostRegistry, stop } = createDoorkingHttpApp({
    apiBaseUrl: `http://127.0.0.1:${api.port}`,
    publicIssuerUrl: hubOrigin,
    host: '127.0.0.1',
    policy: { allowWorkingCopyWrites: true, allowPhysical: false },
    dynamicHostsPollMs: 60_000,
    dynamicHostsMissCooldownMs: 5_000,
  });
  mcpServer.on('request', app);

  try {
    await hostRegistry.refresh();

    const startConsentOnHost = async (targetHost: string) => {
      const regRes = await rawHttpRequest(mcpPort, {
        method: 'POST',
        path: '/register',
        headers: { Host: targetHost, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          client_name: 'Social Consent Test Client',
          redirect_uris: ['http://127.0.0.1:9999/cb'],
          grant_types: ['authorization_code'],
          response_types: ['code'],
          token_endpoint_auth_method: 'none',
        }),
      });
      assert.strictEqual(regRes.status, 201);
      const { client_id: clientId } = regRes.json<{ client_id: string }>();
      const verifier = crypto.randomBytes(32).toString('base64url');
      const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
      const qs = new URLSearchParams({
        response_type: 'code',
        client_id: clientId,
        redirect_uri: 'http://127.0.0.1:9999/cb',
        code_challenge: challenge,
        code_challenge_method: 'S256',
        state: 'soc-1',
        scope: 'doorking:portal',
      });
      const authRes = await rawHttpRequest(mcpPort, {
        path: `/authorize?${qs.toString()}`,
        headers: { Host: targetHost },
      });
      assert.strictEqual(authRes.status, 302);
      const consentPath = String(authRes.headers.location || '');
      const consentCookie = must(
        extractCookiePair(firstSetCookie(authRes.headers), 'dk_mcp_consent'),
        'dk_mcp_consent cookie',
      );
      return {
        consentPath,
        consentId: must(consentPath.split('/').pop(), 'consentId'),
        consentCookie,
      };
    };

    // 1. Hub renders both enabled social providers separately from Staff SSO
    const hubFlow = await startConsentOnHost(`127.0.0.1:${mcpPort}`);
    const hubHtmlRes = await rawHttpRequest(mcpPort, {
      path: hubFlow.consentPath,
      headers: { Host: `127.0.0.1:${mcpPort}`, Cookie: hubFlow.consentCookie },
    });
    assert.strictEqual(hubHtmlRes.status, 200);
    assert.match(hubHtmlRes.text, /Sign in with Staff Okta/, 'renders Staff SSO button');
    assert.match(
      hubHtmlRes.text,
      /Resident Portal sign-in/,
      'renders Resident Social section heading',
    );
    assert.match(hubHtmlRes.text, /data-social="google"/, 'renders Google social button');
    assert.match(hubHtmlRes.text, /data-social="apple"/, 'renders Apple social button');

    // 2. Custom domain with social enabled forwards ?domain= and renders only that gate's social list
    const onFlow = await startConsentOnHost(socialOnHost);
    const onHtmlRes = await rawHttpRequest(mcpPort, {
      path: onFlow.consentPath,
      headers: { Host: socialOnHost, Cookie: onFlow.consentCookie },
    });
    assert.strictEqual(onHtmlRes.status, 200);
    assert.ok(
      api.state.sessionUrls.includes(`/api/session?domain=${encodeURIComponent(socialOnHost)}`),
    );
    assert.match(onHtmlRes.text, /Sunset Villas/);
    assert.match(onHtmlRes.text, /data-social="google"/);
    assert.doesNotMatch(onHtmlRes.text, /data-social="apple"/);

    // 3. Custom domain with social disabled omits Resident Social section completely
    const offFlow = await startConsentOnHost(socialOffHost);
    const offHtmlRes = await rawHttpRequest(mcpPort, {
      path: offFlow.consentPath,
      headers: { Host: socialOffHost, Cookie: offFlow.consentCookie },
    });
    assert.strictEqual(offHtmlRes.status, 200);
    assert.match(offHtmlRes.text, /Strict Manor/);
    assert.doesNotMatch(offHtmlRes.text, /data-social=/);
    assert.doesNotMatch(offHtmlRes.text, /Resident Portal sign-in/);

    // 4. Inline click handler sets dk_return_to=/oauth/consent/<id>, calls same-origin POST /api/social/start,
    //    stores dk_social_init Set-Cookie on the same origin, and redirects to returned hub URL.
    const socialCalls: Array<{
      url: string;
      init?: {
        method?: string;
        credentials?: string;
        headers?: Record<string, string>;
        body?: string;
      };
    }> = [];
    let observedInitCookie = '';
    const harness = runConsentScript(hubHtmlRes.text, {
      staticSocialIds: ['google', 'apple'],
      locationSearch: '',
      locationProtocol: 'https:',
      locationPathname: hubFlow.consentPath,
      fetchImpl: async (url, init) => {
        socialCalls.push({ url, init });
        if (url === '/api/social/start') {
          const upstream = await fetch(`http://127.0.0.1:${api.port}/api/social/start`, {
            method: init?.method,
            headers: init?.headers,
            body: init?.body,
          });
          observedInitCookie = upstream.headers.get('set-cookie') || '';
          const payload = await upstream.json();
          return { ok: upstream.ok, json: () => Promise.resolve(payload) };
        }
        return { ok: true, json: () => Promise.resolve({ loggedIn: false }) };
      },
    });
    await must(harness.staticSocialBtns[0], 'staticSocialBtn').trigger('click');
    const startCall = socialCalls.find((c) => c.url === '/api/social/start');
    assert.ok(startCall, 'clicking social button calls POST /api/social/start');
    assert.strictEqual(startCall.init?.method, 'POST');
    assert.strictEqual(startCall.init?.credentials, 'same-origin');
    assert.deepStrictEqual(JSON.parse(startCall.init?.body || '{}'), { provider: 'google' });
    assert.strictEqual(
      harness.documentObj.cookie,
      `dk_return_to=${encodeURIComponent(hubFlow.consentPath)}; Path=/; Max-Age=600; SameSite=Lax; Secure`,
      'sets dk_return_to cookie pointing back to consent page',
    );
    assert.match(
      observedInitCookie,
      /dk_social_init=mock-init-binding/,
      'same-origin /api/social/start delivers dk_social_init Set-Cookie',
    );
    assert.strictEqual(
      harness.windowObj.location.href,
      'https://hub.example.com/api/social/begin?t=mock-google',
    );

    // 5. #social-error= fragment displays decoded error message, cleans hash, and skips /api/session auto-probe
    const errFetches: string[] = [];
    const errHarness = runConsentScript(hubHtmlRes.text, {
      staticSocialIds: ['google'],
      locationSearch: '',
      locationHash: '#social-error=Social%20sign-in%20is%20disabled%20for%20this%20gate.',
      locationPathname: hubFlow.consentPath,
      fetchImpl: (url) => {
        errFetches.push(url);
        return Promise.resolve({ ok: true, json: () => Promise.resolve({ loggedIn: false }) });
      },
    });
    await new Promise((r) => setImmediate(r));
    const errBox = must(errHarness.elements.errBox, 'errBox');
    assert.strictEqual(errBox.style.display, 'block');
    assert.strictEqual(errBox.textContent, 'Social sign-in is disabled for this gate.');
    assert.deepStrictEqual(errHarness.replaceStateCalls, [hubFlow.consentPath]);
    assert.strictEqual(
      errFetches.includes('/api/session'),
      false,
      'auto-probe skipped when #social-error= is present',
    );
  } finally {
    stop();
    await new Promise<void>((resolve) => mcpServer.close(() => resolve()));
    await api.close();
  }
});

test('Authenticated social_resident session caps consent & mint-bearer to doorking:portal on resident-only gates, shows hasHiddenStaffGates banner, and keeps mcpGrant.origin fail-closed', async () => {
  const gateHost = 'resident-gate.example';
  const gateOrigin = `https://${gateHost}`;
  const otherHost = 'other-gate.example';
  const api = await createMockApi({
    browserAuthClass: 'social_resident',
    browserHasHiddenStaffGates: true,
    browserIsResidentOnly: true,
    strictSocialMint: true,
    browserPortalRelays: [
      {
        phone: '5550100',
        siteName: 'Oak Resident Gate',
        relays: [{ relay: 0, name: 'Main Entry', hidden: false }],
      },
      {
        phone: '5550999',
        siteName: 'Hidden Staff Gate',
        relays: [{ relay: 1, name: 'Admin Gate', hidden: false }],
      },
    ],
    browserGates: [
      {
        phoneNumber: '5550100',
        siteName: 'Oak Resident Gate',
        addedAt: '2026-11-01T00:00:00Z',
        role: 'resident',
      },
      {
        phoneNumber: '5550999',
        siteName: 'Hidden Staff Gate',
        addedAt: '2026-11-01T00:00:00Z',
        role: 'admin',
      },
    ],
    allowedHosts: [gateHost, otherHost],
    gateDomains: [
      { phone: '5550100', domain: gateHost, slug: 'oak-res' },
      { phone: '5550999', domain: otherHost, slug: 'other-res' },
    ],
  });

  const mcpServer = http.createServer();
  await new Promise<void>((resolve) => mcpServer.listen(0, '127.0.0.1', resolve));
  const mcpPort = (mcpServer.address() as AddressInfo).port;

  const { app, hostRegistry, stop } = createDoorkingHttpApp({
    apiBaseUrl: `http://127.0.0.1:${api.port}`,
    publicIssuerUrl: `https://hub.example.com`,
    host: '127.0.0.1',
    policy: { allowWorkingCopyWrites: true, allowPhysical: true },
    dynamicHostsPollMs: 60_000,
    dynamicHostsMissCooldownMs: 5_000,
  });
  mcpServer.on('request', app);

  try {
    await hostRegistry.refresh();

    // Register client and request ALL scopes including staff scopes (doorking:read, doorking:stage, doorking:physical)
    const regRes = await rawHttpRequest(mcpPort, {
      method: 'POST',
      path: '/register',
      headers: { Host: gateHost, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client_name: 'Social Resident Client',
        redirect_uris: ['http://127.0.0.1:9999/cb'],
        grant_types: ['authorization_code'],
        response_types: ['code'],
        token_endpoint_auth_method: 'none',
      }),
    });
    assert.strictEqual(regRes.status, 201);
    const { client_id: clientId } = regRes.json<{ client_id: string }>();

    const verifier = crypto.randomBytes(32).toString('base64url');
    const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
    const qs = new URLSearchParams({
      response_type: 'code',
      client_id: clientId,
      redirect_uri: 'http://127.0.0.1:9999/cb',
      code_challenge: challenge,
      code_challenge_method: 'S256',
      state: 'sr-state',
      scope: 'doorking:read doorking:stage doorking:physical',
    });
    const authRes = await rawHttpRequest(mcpPort, {
      path: `/authorize?${qs.toString()}`,
      headers: { Host: gateHost },
    });
    assert.strictEqual(authRes.status, 302);
    const consentPath = String(authRes.headers.location || '');
    const consentId = must(consentPath.split('/').pop(), 'consentId');
    const consentCookie = must(
      extractCookiePair(firstSetCookie(authRes.headers), 'dk_mcp_consent'),
      'dk_mcp_consent cookie',
    );

    // 1. Step 2 consent page hides staff scopes & non-resident gates and shows hasHiddenStaffGates notice
    const step2Res = await rawHttpRequest(mcpPort, {
      path: consentPath,
      headers: { Host: gateHost, Cookie: `${consentCookie}; sid=browser-session` },
    });
    assert.strictEqual(step2Res.status, 200);
    assert.match(step2Res.text, /Resident &middot; Social/, 'shows Resident Social badge');
    assert.match(
      step2Res.text,
      /Staff or admin gates on your account are hidden/,
      'shows hasHiddenStaffGates banner',
    );
    assert.ok(
      step2Res.text.includes(`/oauth/consent/${consentId}?switch=1`),
      'banner links to Switch account',
    );
    assert.doesNotMatch(step2Res.text, /name="allow_stage"/, 'never offers allow_stage checkbox');
    assert.doesNotMatch(
      step2Res.text,
      /name="allow_physical"/,
      'never offers allow_physical checkbox',
    );
    assert.match(step2Res.text, /value="5550100:0"/, 'shows eligible resident gate relay');
    assert.doesNotMatch(
      step2Res.text,
      /value="5550999:1"/,
      'filters out non-resident staff gate relay',
    );

    // 2. Tampered POST /oauth/approve attempting staff scopes + staff gate relay is strictly capped to doorking:portal + resident gate
    const approveBody = new URLSearchParams();
    approveBody.append('consent_id', consentId);
    approveBody.append('use_session', '1');
    approveBody.append('decision', 'approve');
    approveBody.append('allow_stage', '1');
    approveBody.append('allow_physical', '1');
    approveBody.append('allow_activity', '1');
    approveBody.append('relay', '5550100:0');
    approveBody.append('relay', '5550999:1');

    const approveRes = await rawHttpRequest(mcpPort, {
      method: 'POST',
      path: '/oauth/approve',
      headers: {
        Host: gateHost,
        Origin: gateOrigin,
        'Content-Type': 'application/x-www-form-urlencoded',
        Cookie: `${consentCookie}; sid=browser-session`,
      },
      body: approveBody.toString(),
    });
    assert.strictEqual(approveRes.status, 302);
    assert.deepStrictEqual(
      api.state.lastMintBody?.scopes,
      ['doorking:portal'],
      'mint-bearer strictly requests only doorking:portal',
    );
    assert.deepStrictEqual(
      api.state.lastMintBody?.relays,
      { '5550100': [0] },
      'mint-bearer strips non-resident gate relays',
    );
    assert.strictEqual(api.state.lastMintBody?.allowActivity, true);
    assert.strictEqual(api.state.lastMintBody?.origin, gateOrigin);

    const code = must(
      new URL(String(approveRes.headers.location)).searchParams.get('code'),
      'code',
    );
    const tokenRes = await rawHttpRequest(mcpPort, {
      method: 'POST',
      path: '/token',
      headers: { Host: gateHost, 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: clientId,
        code,
        redirect_uri: 'http://127.0.0.1:9999/cb',
        code_verifier: verifier,
      }).toString(),
    });
    assert.strictEqual(tokenRes.status, 200);
    const tokenData = tokenRes.json<{ access_token: string; scope?: string }>();
    assert.strictEqual(tokenData.access_token, api.state.validToken);
    assert.strictEqual(tokenData.scope, 'doorking:portal');

    // 3. /mcp exposes ONLY resident portal tools (zero staff tools) on the matching origin
    const listRes = await rawHttpRequest(mcpPort, {
      method: 'POST',
      path: '/mcp',
      headers: {
        Host: gateHost,
        Authorization: `Bearer ${tokenData.access_token}`,
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }),
    });
    assert.strictEqual(listRes.status, 200);
    const dataLine = listRes.text.split('\n').find((l) => l.startsWith('data: '));
    const listPayload = JSON.parse(dataLine ? dataLine.slice(6) : listRes.text) as {
      result: { tools: Array<{ name: string }> };
    };
    const toolNames = listPayload.result.tools.map((t) => t.name).sort();
    assert.deepStrictEqual(toolNames, [
      'get_my_recent_activity',
      'list_my_gate_entrances',
      'open_my_gate',
    ]);

    // 4. mcpGrant.origin remains fail-closed for social_resident tokens
    const wrongHost = await rawHttpRequest(mcpPort, {
      method: 'POST',
      path: '/mcp',
      headers: {
        Host: otherHost,
        Authorization: `Bearer ${tokenData.access_token}`,
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 3,
        method: 'initialize',
        params: {
          protocolVersion: '2025-03-26',
          capabilities: {},
          clientInfo: { name: 'social-res-client', version: '1.0.0' },
        },
      }),
    });
    assert.strictEqual(wrongHost.status, 401);
    assert.match(wrongHost.text, /different host/i);

    // 5. Missing mcpGrant.origin fails closed on matching host
    api.state.grantedByToken.set(tokenData.access_token, {
      clientName: 'Originless Social Client',
      scopes: ['doorking:portal'],
      relays: { '5550100': [0] },
      allowActivity: false,
    });
    const noOrigin = await rawHttpRequest(mcpPort, {
      method: 'POST',
      path: '/mcp',
      headers: {
        Host: gateHost,
        Authorization: `Bearer ${tokenData.access_token}`,
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 4,
        method: 'initialize',
        params: {
          protocolVersion: '2025-03-26',
          capabilities: {},
          clientInfo: { name: 'social-res-client', version: '1.0.0' },
        },
      }),
    });
    assert.strictEqual(noOrigin.status, 401);
    assert.match(noOrigin.text, /different host/i);

    // 6. Tampered social_resident token carrying only staff scope fails closed on verifyAccessToken
    api.state.grantedByToken.set(tokenData.access_token, {
      clientName: 'Tampered Social Client',
      scopes: ['doorking:read', 'doorking:stage'],
      relays: {},
      allowActivity: false,
      origin: gateOrigin,
    });
    const staffScopeOnly = await rawHttpRequest(mcpPort, {
      method: 'POST',
      path: '/mcp',
      headers: {
        Host: gateHost,
        Authorization: `Bearer ${tokenData.access_token}`,
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 5,
        method: 'initialize',
        params: {
          protocolVersion: '2025-03-26',
          capabilities: {},
          clientInfo: { name: 'social-res-client', version: '1.0.0' },
        },
      }),
    });
    assert.strictEqual(staffScopeOnly.status, 401);
    assert.match(staffScopeOnly.text, /allowed MCP scope/i);
  } finally {
    stop();
    await new Promise<void>((resolve) => mcpServer.close(() => resolve()));
    await api.close();
  }
});

test('Consent page shows IM Server Modem gates as unsupported for relays and drops their relay grants on approve', async () => {
  const api = await createMockApi({
    browserPortalRelays: [
      {
        phone: '5550100',
        siteName: 'Main Gate',
        relays: [{ relay: 0, name: 'Entry', hidden: false }],
      },
      {
        phone: '5550200',
        siteName: 'Modem Gate',
        relays: [{ relay: 0, name: 'Modem Entry', hidden: false }],
      },
    ],
    browserGates: [
      {
        phoneNumber: '5550100',
        siteName: 'Main Gate',
        addedAt: '2026-11-01T00:00:00Z',
        role: 'admin',
      },
      {
        phoneNumber: '5550200',
        siteName: 'Modem Gate',
        addedAt: '2026-11-01T00:00:00Z',
        role: 'admin',
        capabilities: { liveRelays: false },
      },
    ],
  });
  const mcpServer = http.createServer();
  await new Promise<void>((resolve) => mcpServer.listen(0, '127.0.0.1', resolve));
  const mcpOrigin = `http://127.0.0.1:${(mcpServer.address() as AddressInfo).port}`;
  const { app, stop } = createDoorkingHttpApp({
    apiBaseUrl: `http://127.0.0.1:${api.port}`,
    publicIssuerUrl: mcpOrigin,
    host: '127.0.0.1',
    policy: { allowWorkingCopyWrites: false, allowPhysical: false },
  });
  mcpServer.on('request', app);
  try {
    const asMeta = (await (
      await fetch(`${mcpOrigin}/.well-known/oauth-authorization-server`)
    ).json()) as {
      authorization_endpoint: string;
      registration_endpoint: string;
    };
    const flow = await startConsentFlow(asMeta);
    const cookie = `${flow.consentCookie}; sid=browser-session`;
    const step2Html = await (
      await fetch(`${mcpOrigin}${flow.consentPath}`, { headers: { Cookie: cookie } })
    ).text();
    assert.match(step2Html, /value="5550100:0"/, 'live-relay gate keeps its checkbox');
    assert.doesNotMatch(
      step2Html,
      /value="5550200:0"/,
      'IM Server Modem gate has no relay checkbox',
    );
    assert.match(step2Html, /Not supported on IM Server Modem/);

    const approveRes = await fetch(`${mcpOrigin}/oauth/approve`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Origin: mcpOrigin,
        Cookie: cookie,
      },
      body: new URLSearchParams([
        ['consent_id', flow.consentId],
        ['use_session', '1'],
        ['decision', 'approve'],
        ['relay', '5550100:0'],
        ['relay', '5550200:0'],
      ]),
    });
    assert.strictEqual(approveRes.status, 302);
    assert.deepStrictEqual(
      api.state.lastMintBody?.relays,
      { '5550100': [0] },
      'tampered modem relay grant is dropped',
    );
  } finally {
    stop();
    await new Promise<void>((resolve) => mcpServer.close(() => resolve()));
    await api.close();
  }
});

test('Consent page shows 1812 badge with 8-relay picker and clamps submitted relays per gate', async () => {
  const relays1812 = Array.from({ length: 10 }, (_, relay) => ({
    relay,
    name: `R${relay}`,
    hidden: false,
  }));
  const api = await createMockApi({
    browserPortalRelays: [
      {
        phone: '5550100',
        siteName: 'Series-30 Gate',
        relays: [
          { relay: 0, name: 'Main', hidden: false },
          { relay: 18, name: 'Relay 18', hidden: false },
        ],
      },
      { phone: '5551812', siteName: '1812 Entry', relays: relays1812 },
    ],
    browserGates: [
      {
        phoneNumber: '5550100',
        siteName: 'Series-30 Gate',
        addedAt: '2026-11-01T00:00:00Z',
        role: 'admin',
        systemFamily: 'series30',
        capabilities: { liveRelays: true, maxRelays: 19 },
      },
      {
        phoneNumber: '5551812',
        siteName: '1812 Entry',
        addedAt: '2026-11-01T00:00:00Z',
        role: 'admin',
        systemFamily: 'series1812',
        capabilities: { liveRelays: true, maxRelays: 8 },
      },
    ],
  });
  const mcpServer = http.createServer();
  await new Promise<void>((resolve) => mcpServer.listen(0, '127.0.0.1', resolve));
  const mcpOrigin = `http://127.0.0.1:${(mcpServer.address() as AddressInfo).port}`;
  const { app, stop } = createDoorkingHttpApp({
    apiBaseUrl: `http://127.0.0.1:${api.port}`,
    publicIssuerUrl: mcpOrigin,
    host: '127.0.0.1',
    policy: { allowWorkingCopyWrites: false, allowPhysical: false },
  });
  mcpServer.on('request', app);
  try {
    const asMeta = (await (
      await fetch(`${mcpOrigin}/.well-known/oauth-authorization-server`)
    ).json()) as {
      authorization_endpoint: string;
      registration_endpoint: string;
    };
    const flow = await startConsentFlow(asMeta);
    const cookie = `${flow.consentCookie}; sid=browser-session`;
    const step2Html = await (
      await fetch(`${mcpOrigin}${flow.consentPath}`, { headers: { Cookie: cookie } })
    ).text();

    assert.match(step2Html, /<span class="badge">1812<\/span>/, 'renders 1812 badge');
    assert.match(step2Html, /\(8 relays\)/, 'renders 1812 relay count');
    for (let r = 0; r < 8; r++) {
      assert.ok(step2Html.includes(`value="5551812:${r}"`), `shows 1812 relay ${r}`);
    }
    assert.doesNotMatch(step2Html, /value="5551812:8"/, 'hides 1812 relay 8');
    assert.doesNotMatch(step2Html, /value="5551812:9"/, 'hides 1812 relay 9');
    assert.match(step2Html, /value="5550100:18"/, 'Series-30 still shows relay 18');

    const approveRes = await fetch(`${mcpOrigin}/oauth/approve`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Origin: mcpOrigin,
        Cookie: cookie,
      },
      body: new URLSearchParams([
        ['consent_id', flow.consentId],
        ['use_session', '1'],
        ['decision', 'approve'],
        ['relay', '5551812:0'],
        ['relay', '5551812:7'],
        ['relay', '5551812:8'],
        ['relay', '5551812:9'],
        ['relay', '5550100:18'],
        ['relay', '5550100:19'],
      ]),
    });
    assert.strictEqual(approveRes.status, 302);
    assert.deepStrictEqual(
      api.state.lastMintBody?.relays,
      { '5550100': [18], '5551812': [0, 7] },
      'clamps 1812 relay grants to 0..7 while preserving Series-30 up to 18',
    );
  } finally {
    stop();
    await new Promise<void>((resolve) => mcpServer.close(() => resolve()));
    await api.close();
  }
});

test('Single 1812 gate consent page still renders 1812 badge and allows live relay grant', async () => {
  const api = await createMockApi({
    browserPortalRelays: [
      {
        phone: '5551813',
        siteName: 'Solo 1812',
        relays: [
          { relay: 0, name: 'Gate', hidden: false },
          { relay: 7, name: 'Aux 7', hidden: false },
          { relay: 8, name: 'Invalid 8', hidden: false },
        ],
      },
    ],
    browserGates: [
      {
        phoneNumber: '5551813',
        siteName: 'Solo 1812',
        addedAt: '2026-11-01T00:00:00Z',
        role: 'admin',
        systemFamily: 'series1812',
        capabilities: { liveRelays: true, maxRelays: 8 },
      },
    ],
  });
  const mcpServer = http.createServer();
  await new Promise<void>((resolve) => mcpServer.listen(0, '127.0.0.1', resolve));
  const mcpOrigin = `http://127.0.0.1:${(mcpServer.address() as AddressInfo).port}`;
  const { app, stop } = createDoorkingHttpApp({
    apiBaseUrl: `http://127.0.0.1:${api.port}`,
    publicIssuerUrl: mcpOrigin,
    host: '127.0.0.1',
    policy: { allowWorkingCopyWrites: false, allowPhysical: false },
  });
  mcpServer.on('request', app);
  try {
    const asMeta = (await (
      await fetch(`${mcpOrigin}/.well-known/oauth-authorization-server`)
    ).json()) as {
      authorization_endpoint: string;
      registration_endpoint: string;
    };
    const flow = await startConsentFlow(asMeta);
    const cookie = `${flow.consentCookie}; sid=browser-session`;
    const step2Html = await (
      await fetch(`${mcpOrigin}${flow.consentPath}`, { headers: { Cookie: cookie } })
    ).text();

    assert.match(
      step2Html,
      /Solo 1812 <span class="badge">1812<\/span>/,
      'renders header with 1812 badge even for a single gate',
    );
    assert.match(step2Html, /\(8 relays\)/, 'renders relay count for single 1812 gate');
    assert.match(step2Html, /value="5551813:7"/, 'shows relay 7');
    assert.doesNotMatch(step2Html, /value="5551813:8"/, 'hides relay 8');

    const approveRes = await fetch(`${mcpOrigin}/oauth/approve`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Origin: mcpOrigin,
        Cookie: cookie,
      },
      body: new URLSearchParams([
        ['consent_id', flow.consentId],
        ['use_session', '1'],
        ['decision', 'approve'],
        ['relay', '5551813:7'],
        ['relay', '5551813:8'],
      ]),
    });
    assert.strictEqual(approveRes.status, 302);
    assert.deepStrictEqual(api.state.lastMintBody?.relays, { '5551813': [7] });
  } finally {
    stop();
    await new Promise<void>((resolve) => mcpServer.close(() => resolve()));
    await api.close();
  }
});

test('Consent page renders accurate unavailable-relay reason per connType and reads capabilities.systemFamily', async () => {
  const api = await createMockApi({
    browserPortalRelays: [
      {
        phone: '5550201',
        siteName: 'Modem Gate',
        relays: [{ relay: 0, name: 'R0', hidden: false }],
      },
      {
        phone: '5550202',
        siteName: 'Serial Gate',
        relays: [{ relay: 0, name: 'R0', hidden: false }],
      },
      {
        phone: '5550203',
        siteName: '1812 Direct',
        relays: [{ relay: 0, name: 'R0', hidden: false }],
      },
    ],
    browserGates: [
      {
        phoneNumber: '5550201',
        siteName: 'Modem Gate',
        addedAt: '2026-11-01T00:00:00Z',
        role: 'admin',
        connType: 'im_server_modem',
        capabilities: { liveRelays: false },
      },
      {
        phoneNumber: '5550202',
        siteName: 'Serial Gate',
        addedAt: '2026-11-01T00:00:00Z',
        role: 'admin',
        connType: 'local_serial',
        capabilities: { liveRelays: false },
      },
      {
        phoneNumber: '5550203',
        siteName: '1812 Direct',
        addedAt: '2026-11-01T00:00:00Z',
        role: 'admin',
        systemFamily: 'series1812',
        connType: 'rs232',
        capabilities: { systemFamily: 'series1812', liveRelays: false, maxRelays: 8 },
      },
    ],
  });
  const mcpServer = http.createServer();
  await new Promise<void>((resolve) => mcpServer.listen(0, '127.0.0.1', resolve));
  const mcpOrigin = `http://127.0.0.1:${(mcpServer.address() as AddressInfo).port}`;
  const { app, stop } = createDoorkingHttpApp({
    apiBaseUrl: `http://127.0.0.1:${api.port}`,
    publicIssuerUrl: mcpOrigin,
    host: '127.0.0.1',
    policy: { allowWorkingCopyWrites: false, allowPhysical: false },
  });
  mcpServer.on('request', app);
  try {
    const asMeta = (await (
      await fetch(`${mcpOrigin}/.well-known/oauth-authorization-server`)
    ).json()) as {
      authorization_endpoint: string;
      registration_endpoint: string;
    };
    const flow = await startConsentFlow(asMeta);
    const cookie = `${flow.consentCookie}; sid=browser-session`;
    const step2Html = await (
      await fetch(`${mcpOrigin}${flow.consentPath}`, { headers: { Cookie: cookie } })
    ).text();

    assert.match(step2Html, /Not supported on IM Server Modem/);
    assert.match(step2Html, /Not supported on Local RS-232 \(Web Serial\)/);
    assert.match(step2Html, /1812 Direct <span class="badge">1812<\/span>/);
    assert.match(step2Html, /Not supported on RS-232 Direct \(1812\)/);
  } finally {
    stop();
    await new Promise<void>((resolve) => mcpServer.close(() => resolve()));
    await api.close();
  }
});

test('Single Series 4E gate consent page renders 4E badge, header, and fallback label', async () => {
  const api = await createMockApi({
    browserPortalRelays: [
      { phone: '5550401', siteName: 'Solo 4E', relays: [{ relay: 0, name: 'R0', hidden: false }] },
    ],
    browserGates: [
      {
        phoneNumber: '5550401',
        siteName: 'Solo 4E',
        addedAt: '2026-11-01T00:00:00Z',
        role: 'admin',
        systemFamily: 'series4e',
        connType: 'im_server_modem',
        capabilities: { systemFamily: 'series4e', liveRelays: false, liveRelaysReason: 'family' },
      },
    ],
  });
  const mcpServer = http.createServer();
  await new Promise<void>((resolve) => mcpServer.listen(0, '127.0.0.1', resolve));
  const mcpOrigin = `http://127.0.0.1:${(mcpServer.address() as AddressInfo).port}`;
  const { app, stop } = createDoorkingHttpApp({
    apiBaseUrl: `http://127.0.0.1:${api.port}`,
    publicIssuerUrl: mcpOrigin,
    host: '127.0.0.1',
    policy: { allowWorkingCopyWrites: false, allowPhysical: false },
  });
  mcpServer.on('request', app);
  try {
    const asMeta = (await (
      await fetch(`${mcpOrigin}/.well-known/oauth-authorization-server`)
    ).json()) as {
      authorization_endpoint: string;
      registration_endpoint: string;
    };
    const flow = await startConsentFlow(asMeta);
    const cookie = `${flow.consentCookie}; sid=browser-session`;
    const step2Html = await (
      await fetch(`${mcpOrigin}${flow.consentPath}`, { headers: { Cookie: cookie } })
    ).text();

    assert.match(
      step2Html,
      /Solo 4E <span class="badge">4E<\/span>/,
      'renders header with 4E badge for a single Series 4E gate',
    );
    assert.match(
      step2Html,
      /Not supported on Series 4E/,
      'falls back to local Series 4E unavailable label',
    );
  } finally {
    stop();
    await new Promise<void>((resolve) => mcpServer.close(() => resolve()));
    await api.close();
  }
});

test('Consent page forwards server liveRelaysMessage for series4e, series1812, and boardRevision refusals', async () => {
  const api = await createMockApi({
    browserPortalRelays: [
      { phone: '5550501', siteName: 'S4E Gate', relays: [{ relay: 0, name: 'R0', hidden: false }] },
      {
        phone: '5550502',
        siteName: 'S1812 Gate',
        relays: [{ relay: 0, name: 'R0', hidden: false }],
      },
      { phone: '5550503', siteName: 'Rev Gate', relays: [{ relay: 0, name: 'R0', hidden: false }] },
    ],
    browserGates: [
      {
        phoneNumber: '5550501',
        siteName: 'S4E Gate',
        addedAt: '2026-11-01T00:00:00Z',
        role: 'admin',
        systemFamily: 'series4e',
        connType: 'im_server_modem',
        capabilities: {
          systemFamily: 'series4e',
          liveRelays: false,
          liveRelaysReason: 'family',
          liveRelaysMessage: 'Server says Series 4E has no live relays.',
        },
      },
      {
        phoneNumber: '5550502',
        siteName: 'S1812 Gate',
        addedAt: '2026-11-01T00:00:00Z',
        role: 'admin',
        systemFamily: 'series1812',
        connType: 'rs232',
        capabilities: {
          systemFamily: 'series1812',
          liveRelays: false,
          liveRelaysReason: 'connection',
          liveRelaysMessage: 'Server says 1812 RS-232 cannot pulse live relays.',
          maxRelays: 8,
        },
      },
      {
        phoneNumber: '5550503',
        siteName: 'Rev Gate',
        addedAt: '2026-11-01T00:00:00Z',
        role: 'admin',
        systemFamily: 'series30',
        connType: 'dks_cellular',
        capabilities: {
          systemFamily: 'series30',
          liveRelays: false,
          liveRelaysReason: 'boardRevision',
          liveRelaysMessage: 'Server says board revision blocks live relays.',
        },
      },
    ],
  });
  const mcpServer = http.createServer();
  await new Promise<void>((resolve) => mcpServer.listen(0, '127.0.0.1', resolve));
  const mcpOrigin = `http://127.0.0.1:${(mcpServer.address() as AddressInfo).port}`;
  const { app, stop } = createDoorkingHttpApp({
    apiBaseUrl: `http://127.0.0.1:${api.port}`,
    publicIssuerUrl: mcpOrigin,
    host: '127.0.0.1',
    policy: { allowWorkingCopyWrites: false, allowPhysical: false },
  });
  mcpServer.on('request', app);
  try {
    const asMeta = (await (
      await fetch(`${mcpOrigin}/.well-known/oauth-authorization-server`)
    ).json()) as {
      authorization_endpoint: string;
      registration_endpoint: string;
    };
    const flow = await startConsentFlow(asMeta);
    const cookie = `${flow.consentCookie}; sid=browser-session`;
    const step2Html = await (
      await fetch(`${mcpOrigin}${flow.consentPath}`, { headers: { Cookie: cookie } })
    ).text();

    assert.match(step2Html, /S4E Gate <span class="badge">4E<\/span>/);
    assert.match(step2Html, /Server says Series 4E has no live relays\./);
    assert.doesNotMatch(step2Html, /Not supported on Series 4E/);

    assert.match(step2Html, /S1812 Gate <span class="badge">1812<\/span>/);
    assert.match(step2Html, /Server says 1812 RS-232 cannot pulse live relays\./);
    assert.doesNotMatch(step2Html, /Not supported on RS-232 Direct \(1812\)/);

    assert.match(step2Html, /Server says board revision blocks live relays\./);
    assert.doesNotMatch(step2Html, /Not supported on this board revision/);
  } finally {
    stop();
    await new Promise<void>((resolve) => mcpServer.close(() => resolve()));
    await api.close();
  }
});

test('Consent page hides staff liveRelaysMessage on resident gates and escapes it on staff gates', async () => {
  const cases = [
    {
      name: 'resident-only session',
      browserAuthClass: 'full' as const,
      browserIsResidentOnly: true,
      portalRelays: [
        {
          phone: '5550601',
          siteName: 'Res Gate',
          relays: [{ relay: 0, name: 'R0', hidden: false }],
        },
      ],
      gates: [
        {
          phoneNumber: '5550601',
          siteName: 'Res Gate',
          addedAt: '2026-11-01T00:00:00Z',
          role: 'resident' as const,
          systemFamily: 'series30' as const,
          connType: 'network_tcp' as const,
          capabilities: {
            systemFamily: 'series30' as const,
            liveRelays: false,
            liveRelaysReason: 'boardRevision' as const,
            liveRelaysMessage: 'Board revision B requires Gate login to update.',
          },
        },
      ],
      expectEscapedStaff: false,
    },
    {
      name: 'social_resident session',
      browserAuthClass: 'social_resident' as const,
      browserIsResidentOnly: true,
      portalRelays: [
        {
          phone: '5550602',
          siteName: 'Social Res Gate',
          relays: [{ relay: 0, name: 'R0', hidden: false }],
        },
      ],
      gates: [
        {
          phoneNumber: '5550602',
          siteName: 'Social Res Gate',
          addedAt: '2026-11-01T00:00:00Z',
          role: 'resident' as const,
          systemFamily: 'series30' as const,
          connType: 'network_tcp' as const,
          capabilities: {
            systemFamily: 'series30' as const,
            liveRelays: false,
            liveRelaysReason: 'boardRevision' as const,
            liveRelaysMessage: 'Board revision B requires Gate login to update.',
          },
        },
      ],
      expectEscapedStaff: false,
    },
    {
      name: 'mixed-role account',
      browserAuthClass: 'full' as const,
      browserIsResidentOnly: false,
      portalRelays: [
        {
          phone: '5550603',
          siteName: 'Staff Gate',
          relays: [{ relay: 0, name: 'R0', hidden: false }],
        },
        {
          phone: '5550604',
          siteName: 'Resident Gate',
          relays: [{ relay: 0, name: 'R0', hidden: false }],
        },
      ],
      gates: [
        {
          phoneNumber: '5550603',
          siteName: 'Staff Gate',
          addedAt: '2026-11-01T00:00:00Z',
          role: 'admin' as const,
          systemFamily: 'series30' as const,
          connType: 'network_tcp' as const,
          capabilities: {
            systemFamily: 'series30' as const,
            liveRelays: false,
            liveRelaysReason: 'boardRevision' as const,
            liveRelaysMessage: 'Staff rev C & <script>alert(1)</script> via Gate login.',
          },
        },
        {
          phoneNumber: '5550604',
          siteName: 'Resident Gate',
          addedAt: '2026-11-01T00:00:00Z',
          role: 'resident' as const,
          systemFamily: 'series30' as const,
          connType: 'network_tcp' as const,
          capabilities: {
            systemFamily: 'series30' as const,
            liveRelays: false,
            liveRelaysReason: 'boardRevision' as const,
            liveRelaysMessage: 'Board revision B requires Gate login to update.',
          },
        },
      ],
      expectEscapedStaff: true,
    },
  ];

  for (const tc of cases) {
    const api = await createMockApi({
      browserAuthClass: tc.browserAuthClass,
      browserIsResidentOnly: tc.browserIsResidentOnly,
      browserPortalRelays: tc.portalRelays,
      browserGates: tc.gates,
    });
    const mcpServer = http.createServer();
    const listenDone = Promise.withResolvers<void>();
    mcpServer.listen(0, '127.0.0.1', () => listenDone.resolve());
    await listenDone.promise;
    const mcpOrigin = `http://127.0.0.1:${(mcpServer.address() as AddressInfo).port}`;
    const { app, stop } = createDoorkingHttpApp({
      apiBaseUrl: `http://127.0.0.1:${api.port}`,
      publicIssuerUrl: mcpOrigin,
      host: '127.0.0.1',
      policy: { allowWorkingCopyWrites: false, allowPhysical: false },
    });
    mcpServer.on('request', app);
    try {
      const asMeta = (await (
        await fetch(`${mcpOrigin}/.well-known/oauth-authorization-server`)
      ).json()) as {
        authorization_endpoint: string;
        registration_endpoint: string;
      };
      const flow = await startConsentFlow(asMeta);
      const cookie = `${flow.consentCookie}; sid=browser-session`;
      const step2Html = await (
        await fetch(`${mcpOrigin}${flow.consentPath}`, { headers: { Cookie: cookie } })
      ).text();

      assert.doesNotMatch(step2Html, /Board revision B/, tc.name);
      assert.match(step2Html, /Not supported on this board revision/, tc.name);
      if (tc.expectEscapedStaff) {
        assert.match(
          step2Html,
          /Staff rev C &amp; &lt;script&gt;alert\(1\)&lt;\/script&gt; via Gate login\./,
          tc.name,
        );
        assert.doesNotMatch(step2Html, /<script>alert\(1\)<\/script>/, tc.name);
      } else {
        assert.doesNotMatch(step2Html, /Gate login/, tc.name);
      }
    } finally {
      stop();
      const closeDone = Promise.withResolvers<void>();
      mcpServer.close(() => closeDone.resolve());
      await closeDone.promise;
      await api.close();
    }
  }
});

test('createDoorkingHttpServer().stop() flushes pending oauth-clients.json writes before resolving', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dkmcp-stop-flush-'));
  const file = path.join(dir, 'oauth-clients.json');
  const api = await createMockApi();
  const handle = createDoorkingHttpServer({
    port: 0,
    host: '127.0.0.1',
    apiBaseUrl: `http://127.0.0.1:${api.port}`,
    publicIssuerUrl: 'http://127.0.0.1:1',
    clientsFile: file,
    policy: { allowWorkingCopyWrites: false, allowPhysical: false },
  });
  try {
    const port = await handle.start();
    const res = await fetch(`http://127.0.0.1:${port}/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client_name: 'Flush On Stop Client',
        redirect_uris: ['http://127.0.0.1:9999/cb'],
        grant_types: ['authorization_code'],
        response_types: ['code'],
        token_endpoint_auth_method: 'none',
      }),
    });
    assert.strictEqual(res.status, 201);
    const body = (await res.json()) as Record<string, unknown>;
    assert.strictEqual(
      'authorized' in body,
      false,
      'POST /register response must not expose internal authorized flag',
    );
    assert.ok(typeof body.client_id === 'string');

    await handle.stop();

    assert.ok(
      fs.existsSync(file),
      'stop() must flush pending oauth-clients.json write before resolving',
    );
    assert.deepStrictEqual(
      fs.readdirSync(dir),
      ['oauth-clients.json'],
      'no temp files left behind after stop()',
    );
    const persisted = JSON.parse(fs.readFileSync(file, 'utf8')) as Array<Record<string, unknown>>;
    assert.strictEqual(persisted.length, 1);
    assert.strictEqual(persisted[0]?.client_id, body.client_id);
    assert.strictEqual(
      persisted[0]?.authorized,
      false,
      'persisted entry records authorized: false on disk',
    );

    const reloaded = new InMemoryClientsStore(file);
    const reloadedClient = reloaded.getClient(body.client_id);
    assert.ok(reloadedClient);
    assert.strictEqual(
      'authorized' in reloadedClient,
      false,
      'getClient() must not expose internal authorized flag',
    );
  } finally {
    await handle.stop();
    await api.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('Wave 2: HostRegistry, DoorkingOAuthProvider, and createDoorkingHttpApp do not start timers before start()', async () => {
  const origSetInterval = globalThis.setInterval;
  const origClearInterval = globalThis.clearInterval;
  const createdTimers = new Set<ReturnType<typeof setInterval>>();
  const clearedTimers = new Set<ReturnType<typeof setInterval>>();

  globalThis.setInterval = (...args: Parameters<typeof setInterval>) => {
    const handle = origSetInterval(...args);
    createdTimers.add(handle);
    return handle;
  };
  globalThis.clearInterval = (handle?: Parameters<typeof clearInterval>[0]) => {
    if (handle && typeof handle === 'object') clearedTimers.add(handle);
    origClearInterval(handle);
  };

  const api = await createMockApi();
  const registry = new HostRegistry({
    apiBaseUrl: `http://127.0.0.1:${api.port}`,
    issuerUrl: new URL('http://127.0.0.1:1'),
    staticAllowedHosts: ['127.0.0.1'],
    pollIntervalMs: 60_000,
  });
  const provider = new DoorkingOAuthProvider({
    apiBaseUrl: `http://127.0.0.1:${api.port}`,
    issuerUrl: new URL('http://127.0.0.1:1'),
    allowWorkingCopyWrites: false,
    allowPhysical: false,
  });
  const httpApp = createDoorkingHttpApp({
    apiBaseUrl: `http://127.0.0.1:${api.port}`,
    publicIssuerUrl: 'http://127.0.0.1:1',
    allowedHosts: ['127.0.0.1'],
    dynamicHostsPollMs: 60_000,
    policy: { allowWorkingCopyWrites: false, allowPhysical: false },
  });
  try {
    assert.strictEqual(
      createdTimers.size,
      0,
      'constructors and createDoorkingHttpApp must not schedule intervals before start()',
    );
    assert.strictEqual(
      api.state.allowedHostsCalls,
      0,
      'HostRegistry constructor must not poll before start()',
    );

    registry.start();
    provider.start();
    assert.strictEqual(
      createdTimers.size,
      2,
      'start() must schedule HostRegistry and DoorkingOAuthProvider intervals',
    );

    httpApp.start();
    assert.strictEqual(
      createdTimers.size,
      6,
      'httpApp.start() must schedule hostRegistry, provider, consentLimiter, and approveLimiter intervals',
    );

    registry.stop();
    provider.stop();
    httpApp.stop();
    assert.strictEqual(clearedTimers.size, 6, 'stop() must clear all scheduled intervals');
  } finally {
    registry.stop();
    provider.stop();
    httpApp.stop();
    globalThis.setInterval = origSetInterval;
    globalThis.clearInterval = origClearInterval;
    await api.close();
  }
});

test('Wave 2.5: OAuth uses real expiresAt from /api/session and /api/key-info, and HostRegistry accepts array-only gateDomains', async () => {
  const futureIso = new Date(Date.now() + 900_000).toISOString();
  const futureSec = Math.floor(Date.parse(futureIso) / 1000);
  const api = await createMockApi({ sessionExpiresAt: futureIso, keyInfoExpiresAt: null });
  const mcpServer = http.createServer();
  const listening = Promise.withResolvers<void>();
  mcpServer.listen(0, '127.0.0.1', () => listening.resolve());
  await listening.promise;
  const mcpPort = (mcpServer.address() as AddressInfo).port;
  const mcpOrigin = `http://127.0.0.1:${mcpPort}`;
  const { app, provider, stop } = createDoorkingHttpApp({
    apiBaseUrl: `http://127.0.0.1:${api.port}`,
    publicIssuerUrl: mcpOrigin,
    host: '127.0.0.1',
    policy: { allowWorkingCopyWrites: false, allowPhysical: false },
  });
  mcpServer.on('request', app);
  try {
    const asMeta = (await (
      await fetch(`${mcpOrigin}/.well-known/oauth-authorization-server`)
    ).json()) as {
      authorization_endpoint: string;
      token_endpoint: string;
      registration_endpoint: string;
    };
    const flow = await startConsentFlow(asMeta);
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
    const code = must(
      new URL(must(approveRes.headers.get('location'), 'approve location')).searchParams.get(
        'code',
      ),
      'code',
    );
    const tokens = (await (
      await fetch(asMeta.token_endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          client_id: flow.clientId,
          code,
          redirect_uri: 'http://127.0.0.1:9999/cb',
          code_verifier: flow.verifier,
        }),
      })
    ).json()) as { access_token: string; expires_in?: number };
    assert.ok(
      typeof tokens.expires_in === 'number' && tokens.expires_in > 800 && tokens.expires_in <= 900,
    );

    const sessionAuth = await provider.runWithRequestOrigin(mcpOrigin, () =>
      provider.verifyAccessToken(tokens.access_token),
    );
    assert.strictEqual(sessionAuth.expiresAt, futureSec);

    const keyAuth = await provider.verifyAccessToken('dkg_editor_key_123');
    assert.ok(
      typeof keyAuth.expiresAt === 'number' && keyAuth.expiresAt > Math.floor(Date.now() / 1000),
    );
  } finally {
    stop();
    const closed = Promise.withResolvers<void>();
    mcpServer.close(() => closed.resolve());
    await closed.promise;
    await api.close();
  }

  const pastApi = await createMockApi({
    sessionExpiresAt: new Date(Date.now() - 60_000).toISOString(),
  });
  try {
    const expiredProvider = new DoorkingOAuthProvider({
      apiBaseUrl: `http://127.0.0.1:${pastApi.port}`,
      issuerUrl: new URL('http://127.0.0.1:1'),
      allowWorkingCopyWrites: false,
      allowPhysical: false,
    });
    pastApi.state.grantedByToken.set(pastApi.state.validToken, {
      clientName: 'Expired',
      scopes: ['doorking:read'],
      relays: {},
      allowActivity: false,
      origin: 'http://127.0.0.1:1',
    });
    await assert.rejects(
      () =>
        expiredProvider.runWithRequestOrigin('http://127.0.0.1:1', () =>
          expiredProvider.verifyAccessToken(pastApi.state.validToken),
        ),
      /invalid or expired/i,
    );
  } finally {
    await pastApi.close();
  }

  const missingExpiryApi = await createMockApi({ sessionExpiresAt: null });
  try {
    const missingExpiryProvider = new DoorkingOAuthProvider({
      apiBaseUrl: `http://127.0.0.1:${missingExpiryApi.port}`,
      issuerUrl: new URL('http://127.0.0.1:1'),
      allowWorkingCopyWrites: false,
      allowPhysical: false,
    });
    missingExpiryApi.state.grantedByToken.set(missingExpiryApi.state.validToken, {
      clientName: 'MissingExpiry',
      scopes: ['doorking:read'],
      relays: {},
      allowActivity: false,
      origin: 'http://127.0.0.1:1',
    });
    await assert.rejects(
      () =>
        missingExpiryProvider.runWithRequestOrigin('http://127.0.0.1:1', () =>
          missingExpiryProvider.verifyAccessToken(missingExpiryApi.state.validToken),
        ),
      /invalid or expired/i,
    );
  } finally {
    await missingExpiryApi.close();
  }

  const legacyHostApi = http.createServer((_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(
      JSON.stringify({
        hosts: [],
        gateDomains: { 'legacy.example.com': { phone: '5550100', slug: 'legacy' } },
      }),
    );
  });
  const legacyListen = Promise.withResolvers<void>();
  legacyHostApi.listen(0, '127.0.0.1', () => legacyListen.resolve());
  await legacyListen.promise;
  const legacyPort = (legacyHostApi.address() as AddressInfo).port;
  const registry = new HostRegistry({
    apiBaseUrl: `http://127.0.0.1:${legacyPort}`,
    issuerUrl: new URL('http://127.0.0.1:1'),
    staticAllowedHosts: ['127.0.0.1'],
    disablePoll: true,
  });
  try {
    assert.strictEqual(await registry.refresh(), true);
    assert.strictEqual(registry.isGateDomain('legacy.example.com'), false);
    assert.strictEqual(registry.isHostnameAllowed('legacy.example.com'), false);
  } finally {
    registry.stop();
    const legacyClose = Promise.withResolvers<void>();
    legacyHostApi.close(() => legacyClose.resolve());
    await legacyClose.promise;
  }
});

test('Wave 2: mcpAuthRouter MemoryStore instances are shut down on LRU eviction and stop()', async () => {
  const api = await createMockApi();
  const allowedHosts = Array.from({ length: 205 }, (_, i) => `gate-${i}.example.test`);
  const proto = MemoryStore.prototype;
  const origShutdown = Object.getOwnPropertyDescriptor(proto, 'shutdown')?.value as (
    this: MemoryStore,
  ) => void;
  let shutdownCount = 0;
  proto.shutdown = function patchedShutdown(this: MemoryStore) {
    shutdownCount += 1;
    return origShutdown.call(this);
  };

  const { app, stop } = createDoorkingHttpApp({
    apiBaseUrl: `http://127.0.0.1:${api.port}`,
    publicIssuerUrl: 'https://gate-0.example.test',
    allowedHosts,
    disableDynamicHostsPoll: true,
    policy: { allowWorkingCopyWrites: false, allowPhysical: false },
  });
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = (server.address() as AddressInfo).port;

  try {
    // 205 distinct origins exceed MAX_ORIGIN_ROUTERS (200) -> 5 evictions * 4 stores = 20 shutdowns.
    for (let i = 0; i < 205; i += 1) {
      const res = await rawHttpRequest(port, {
        path: '/.well-known/oauth-authorization-server',
        headers: { Host: `gate-${i}.example.test`, 'X-Forwarded-Proto': 'https' },
      });
      assert.strictEqual(res.status, 200);
    }
    assert.strictEqual(
      shutdownCount,
      20,
      'expected 4 MemoryStore shutdowns per evicted LRU origin (5 * 4 = 20)',
    );

    stop();
    assert.strictEqual(
      shutdownCount,
      820,
      'expected stop() to shut down all 200 remaining origins (200 * 4 + 20 = 820)',
    );
  } finally {
    proto.shutdown = origShutdown;
    stop();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await api.close();
  }
});
