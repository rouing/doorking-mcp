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

export interface McpServerMetadata {
  websiteUrl?: string;
  iconUrl?: string;
}

const EMBEDDED_GATE_ICON_SVG =
  '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512">' +
  '<rect width="512" height="512" fill="#0090ff"/>' +
  '<g fill="none" stroke="#fff" stroke-width="28" stroke-linecap="round" stroke-linejoin="round">' +
  '<path d="M120 400V150M392 400V150"/>' +
  '<path d="M120 210q136-70 272 0M120 400h272"/>' +
  '<path d="M166 230v170M211 214v186M256 208v192M301 214v186M346 230v170"/>' +
  '</g></svg>';

const EMBEDDED_GATE_ICON_DATA_URI =
  `data:image/svg+xml;base64,${Buffer.from(EMBEDDED_GATE_ICON_SVG, 'utf8').toString('base64')}`;

interface McpIcon {
  src: string;
  mimeType?: string;
  sizes?: string[];
}

function buildServerIcons(metadata?: McpServerMetadata): McpIcon[] {
  const icons: McpIcon[] = [];
  const customIcon = metadata?.iconUrl?.trim();
  if (customIcon) {
    icons.push({ src: customIcon });
  }
  const website = metadata?.websiteUrl?.trim();
  if (website) {
    try {
      const origin = new URL(website).origin;
      icons.push(
        { src: `${origin}/pwa-512x512.png`, mimeType: 'image/png', sizes: ['512x512'] },
        { src: `${origin}/pwa-192x192.png`, mimeType: 'image/png', sizes: ['192x192'] },
        { src: `${origin}/pwa-64x64.png`, mimeType: 'image/png', sizes: ['64x64'] },
        { src: `${origin}/icon.svg`, mimeType: 'image/svg+xml', sizes: ['any'] },
      );
    } catch {
      // Ignore invalid websiteUrl; fall through to embedded data URI icon.
    }
  }
  if (icons.length === 0) {
    icons.push({ src: EMBEDDED_GATE_ICON_DATA_URI, mimeType: 'image/svg+xml', sizes: ['any'] });
  }
  return icons;
}

export function createDoorkingMcpServer(
  client: DoorkingApiClient,
  policy: McpPolicy,
  metadata?: McpServerMetadata,
): McpServer {
  const websiteUrl = metadata?.websiteUrl?.trim() || undefined;
  const server = new McpServer({
    name: 'doorking-mcp',
    title: 'DoorKing Gate Manager',
    version: PACKAGE_VERSION,
    description: 'Manage DoorKing gates, directory entries, access logs, and authorized entrances.',
    ...(websiteUrl ? { websiteUrl } : {}),
    icons: buildServerIcons(metadata),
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
