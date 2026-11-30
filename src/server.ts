/**
 * @module server
 *
 * DoorKing MCP Server: registers resident portal tools, Tier 0 (read-only), optional Tier 1 (working-copy staging),
 * optional Tier 2 (guarded physical gate) tools, read-only resources, and guided prompts — all backed by the REST API.
 */
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import type { DoorkingApiClient } from './client.ts';
import { PACKAGE_VERSION } from './config.ts';
import type { McpPolicy } from './tools/common.ts';
import { hasGrantedRelays, registerResidentTools } from './tools/resident.ts';
import { registerResourcesAndPrompts } from './tools/resources.ts';
import { registerStaffTools } from './tools/staff.ts';

export type { McpPolicy } from './tools/common.ts';

export function createDoorkingMcpServer(client: DoorkingApiClient, policy: McpPolicy): McpServer {
  const server = new McpServer({
    name: 'doorking-mcp',
    version: PACKAGE_VERSION,
  });

  if (policy.residentOnly || hasGrantedRelays(policy) || policy.allowResidentActivity) {
    registerResidentTools(server, client, policy);
  }

  if (policy.residentOnly) {
    return server;
  }

  registerStaffTools(server, client, policy);
  registerResourcesAndPrompts(server, client);

  return server;
}
