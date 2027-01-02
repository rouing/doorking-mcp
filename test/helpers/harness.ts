/**
 * @module test/helpers/harness
 *
 * Shared deterministic HTTP and MCP v2 test harnesses with `closeAllConnections()` teardown.
 */
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { createMcpHandler, type McpServer } from '@modelcontextprotocol/server';
import { createDoorkingHttpServer, type HttpMcpServerHandle } from '../../src/http.ts';
import type { HttpOperatorPolicy } from '../../src/server.ts';

export async function parseJsonRpcResponse(res: Response): Promise<Record<string, unknown>> {
  const ct = res.headers.get('content-type') || '';
  const text = await res.text();
  if (ct.includes('text/event-stream')) {
    const dataLine = text
      .split(/\r?\n/)
      .find((line) => line.startsWith('data:'))
      ?.slice(5)
      .trim();
    if (!dataLine)
      throw new Error(`Missing SSE data frame in response (HTTP ${res.status}): ${text}`);
    return JSON.parse(dataLine) as Record<string, unknown>;
  }
  return JSON.parse(text) as Record<string, unknown>;
}

export interface RpcToolInfo {
  name: string;
  description?: string;
  inputSchema?: { properties?: Record<string, unknown>; required?: string[] };
}

export interface RpcToolResult {
  isError?: boolean;
  content?: Array<{ type: string; text?: string }>;
}

export interface RpcResourceResult {
  contents: Array<{ uri: string; mimeType?: string; text?: string }>;
}

export interface RpcPromptResult {
  messages: Array<{ role: string; content: { type: string; text: string } }>;
}

export interface McpTestClient {
  listTools: () => Promise<{ tools: RpcToolInfo[] }>;
  callTool: (params: {
    name: string;
    arguments?: Record<string, unknown>;
  }) => Promise<RpcToolResult>;
  listResources: () => Promise<{ resources: Array<{ uri: string; name: string }> }>;
  listResourceTemplates: () => Promise<{
    resourceTemplates: Array<{ uriTemplate: string; name: string }>;
  }>;
  readResource: (params: { uri: string }) => Promise<RpcResourceResult>;
  listPrompts: () => Promise<{ prompts: Array<{ name: string }> }>;
  getPrompt: (params: {
    name: string;
    arguments?: Record<string, string>;
  }) => Promise<RpcPromptResult>;
  close: () => Promise<void>;
}

export function createMcpTestClient(factory: () => McpServer): McpTestClient {
  const handler = createMcpHandler(factory);
  let nextId = 1;

  const rpc = async <T>(method: string, params?: Record<string, unknown>): Promise<T> => {
    const id = nextId++;
    const res = await handler.fetch(
      new Request('http://127.0.0.1/mcp', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json, text/event-stream',
        },
        body: JSON.stringify({ jsonrpc: '2.0', id, method, ...(params ? { params } : {}) }),
      }),
    );
    const envelope = await parseJsonRpcResponse(res);
    if (envelope.error && typeof envelope.error === 'object') {
      const err = envelope.error as { message?: string; code?: number };
      throw new Error(err.message || `JSON-RPC error ${err.code ?? res.status}`);
    }
    return envelope.result as T;
  };

  return {
    listTools: () => rpc<{ tools: RpcToolInfo[] }>('tools/list'),
    callTool: (params) => rpc<RpcToolResult>('tools/call', params),
    listResources: () => rpc<{ resources: Array<{ uri: string; name: string }> }>('resources/list'),
    listResourceTemplates: () =>
      rpc<{ resourceTemplates: Array<{ uriTemplate: string; name: string }> }>(
        'resources/templates/list',
      ),
    readResource: (params) => rpc<RpcResourceResult>('resources/read', params),
    listPrompts: () => rpc<{ prompts: Array<{ name: string }> }>('prompts/list'),
    getPrompt: (params) => rpc<RpcPromptResult>('prompts/get', params),
    close: () => handler.close(),
  };
}

export interface MockApiHandle {
  url: string;
  server: http.Server;
}

export async function listenHttpServer(server: http.Server, host = '127.0.0.1'): Promise<string> {
  const listening = Promise.withResolvers<void>();
  server.once('error', listening.reject);
  server.listen(0, host, () => {
    server.off('error', listening.reject);
    listening.resolve();
  });
  await listening.promise;
  const addr = server.address() as AddressInfo | null;
  if (!addr) throw new Error('Expected bound server address');
  const displayHost = addr.family === 'IPv6' ? `[${addr.address}]` : addr.address;
  return `http://${displayHost}:${addr.port}`;
}

export async function closeHttpServer(server: http.Server): Promise<void> {
  if (!server.listening) return;
  const closed = Promise.withResolvers<void>();
  server.close(() => closed.resolve());
  server.closeAllConnections();
  await closed.promise;
}

export async function withMockApiServer<T>(
  handler: http.RequestListener,
  fn: (api: MockApiHandle) => Promise<T>,
): Promise<T> {
  const server = http.createServer(handler);
  try {
    const url = await listenHttpServer(server, '127.0.0.1');
    return await fn({ url, server });
  } finally {
    await closeHttpServer(server);
  }
}

export interface HttpHarnessContext {
  mcpUrl: string;
  apiUrl: string;
  handle: HttpMcpServerHandle;
  port: number;
}

export interface HttpHarnessOptions {
  host?: string;
  publicIssuerUrl?: string;
  allowedHosts?: readonly string[];
  policy?: HttpOperatorPolicy;
  defaultGate?: string;
  disableDynamicHostsPoll?: boolean;
  dynamicHostsPollMs?: number;
  dynamicHostsMissCooldownMs?: number;
  apiHandler?: http.RequestListener;
}

export async function withHttpTestHarness<T>(
  opts: HttpHarnessOptions,
  fn: (ctx: HttpHarnessContext) => Promise<T>,
): Promise<T> {
  const apiHandler: http.RequestListener =
    opts.apiHandler ??
    ((_req, res) => {
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Not found' }));
    });
  return withMockApiServer(apiHandler, async ({ url: apiUrl }) => {
    const bindHost = opts.host ?? '127.0.0.1';
    const urlHost = bindHost === '::1' ? '[::1]' : bindHost;
    const handle = createDoorkingHttpServer({
      port: 0,
      host: bindHost,
      apiBaseUrl: apiUrl,
      publicIssuerUrl: opts.publicIssuerUrl ?? `http://${urlHost}:8081`,
      defaultGate: opts.defaultGate,
      allowedHosts: opts.allowedHosts,
      disableDynamicHostsPoll: opts.disableDynamicHostsPoll ?? true,
      dynamicHostsPollMs: opts.dynamicHostsPollMs,
      dynamicHostsMissCooldownMs: opts.dynamicHostsMissCooldownMs,
      policy: opts.policy ?? { allowWorkingCopyWrites: false, allowPhysical: false },
    });
    try {
      const port = await handle.start();
      const mcpUrl = `http://${urlHost}:${port}`;
      return await fn({ mcpUrl, apiUrl, handle, port });
    } finally {
      await handle.stop();
    }
  });
}
