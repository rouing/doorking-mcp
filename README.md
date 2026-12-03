# DoorKing Gate Manager — MCP Server (`@rouing/doorking-mcp`)

Model Context Protocol (MCP) server for [DoorKing Gate Manager](https://github.com/rouing/doorking-api). Exposes structured, guarded AI-agent access to DoorKing gates strictly through the REST API — supporting both **local stdio** and **remote Streamable HTTP (OAuth 2.1 + PKCE)** transports.

## Safety, Consent & Guardrails

- **2-Step OAuth 2.1 Consent Flow (`/oauth/consent/:id` → `/oauth/approve`):**
  - **Step 1 (Authentication):** Supports WebAuthn Passkey sign-in, OIDC Single Sign-On (per-gate staff SSO with NinjaRMM-style email-first discovery via `POST /api/auth/lookup` as the user enters their username or work email, hiding the password box when SSO is required), Username/Password, or automatic reuse of an existing same-origin DoorKing browser session.
  - **Step 2 (Granular Permissions):** Users choose exact per-relay Buzz Me In permissions across their accessible gates, optional access to their own recent gate activity, and (for Admins and Editors only when server-enabled) working-copy staging edits (`doorking:stage`) and Tier 2 physical gate control (`doorking:physical`).
  - **Multi-Origin & Per-Gate Custom Domain Support:** Polls `doorking-api` (`GET /internal/allowed-hosts`) every 30 seconds (plus on-miss refresh with a 2-second cooldown) so any verified per-gate custom domain (`community.example.org`) is automatically accepted by `Host` validation, served dynamic per-origin OAuth 2.1 metadata (`/.well-known/oauth-authorization-server` and `/.well-known/oauth-protected-resource` with bounded LRU caching), rendered with that gate's custom branding on `/oauth/consent/:id` (`GET /api/session?domain=<host>`), and recorded as `mcpGrant.origin` on `POST /api/session/mint-bearer`.
  - **Consent Hardening:** Displays the client's `redirect_uri` host, binds the consent session with an `HttpOnly; SameSite=Lax` CSRF token (`dk_mcp_consent`), enforces `Origin` validation on `POST /oauth/approve` against the active request origin, sets `X-Frame-Options: DENY` and a strict `Content-Security-Policy` (`frame-ancestors 'none'`), and rate-limits `/oauth/consent/:id` (60/15m) and `/oauth/approve` (30/15m).
- **Persistent Grants & Instant Revocation:** Per-relay and scope grants are stored in PostgreSQL (`sessions.mcp_grant`), survive server restarts, and are verified live against `GET /api/session` on every MCP request (zero verify cache) so revoking a client in **User Settings → Connected AI Clients** (`GET/DELETE /api/me/ai-clients`) or `/revoke` takes effect immediately.
- **Role-Isolated Toolsets:** Resident-only accounts only ever receive their authorized entrance tools (`list_my_gate_entrances`, `open_my_gate`, and optional `get_my_recent_activity`) — never staff tools or keypad entry codes.
- **Read-only by default:** Working-copy mutations (`doorking:stage`) and physical gate operations (`doorking:physical`) are disabled unless explicitly opted in via environment variables, granted during OAuth consent, and enforced server-side on both the MCP server and `doorking-api`.
- **Working-copy staging:** Directory and board-setting edits modify the server's local working copy only and never contact physical gate hardware.
- **Explicit diff verification before send:** `send_to_gate` requires the exact `diffHash` returned by `preview_pending_changes` and explicit confirmation.
- **Masked PII by default:** Entry codes and phone numbers are masked in directory search results unless explicitly requested on a single entry.

## Available Tools

### Resident & Authorized Entrance Tools (`doorking:portal`)
Available to resident accounts and any user who grants specific gate relays during OAuth consent (never exposes keypad entry codes):
- `list_my_gate_entrances` — lists the gate entrances (relays) authorized for this AI client with live availability and cooldown status
- `open_my_gate` — momentarily pulses an authorized gate entrance relay (Buzz Me In) by `relayName`, `relay` index, or `gateName` with fail-safe auto-release and 30-second cooldown
- `get_my_recent_activity` — lists recent gate activity strictly for the user's own linked unit *(registered only when the user opts in to activity access during OAuth consent)*

### Staff Read-Only (`doorking:read`)
- `list_gates`, `get_job_status`
- `search_directory`, `get_resident_details`, `generate_safe_entry_code`
- `query_transactions` *(supports cursor `before` plus in-batch `offset` and `limit` pagination)*, `get_access_insights`, `get_transaction_media_info`
- `preview_pending_changes`, `get_board_settings`
- `list_schedules`, `get_change_history`, `list_past_pulls`, `get_relay_status`
- `list_portal_requests` *(requires user session token, not API key)*

### Staff Working-Copy Writes (`DOORKING_ALLOW_WRITES=true` + `doorking:stage`)
- `upsert_directory_entry`, `delete_directory_entry`
- `update_board_setting_draft`, `discard_working_copy_changes`
- `start_gate_pull` *(read-only DKS Cloud pull of residents or transactions)*
- `review_portal_request` *(requires user session token)*

### Staff Physical Hardware Actions (`DOORKING_ALLOW_PHYSICAL=true` + `doorking:physical`)
- `send_to_gate` *(requires matching `diffHash` from `preview_pending_changes`)*
- `pulse_gate_relay`

## Requirements

- **Node.js:** `>= 24` (runs TypeScript natively with `--experimental-strip-types` / Node 24 built-in TS)
- **Backend:** Running [`doorking-api`](https://github.com/rouing/doorking-api) instance and either a scoped per-gate API key (`dkg_...`) or OAuth sign-in

## Installation

### From GitHub Packages

Configure npm for the `@rouing` scope (`.npmrc`):

```ini
@rouing:registry=https://npm.pkg.github.com
```

Then install globally or run with `npx`:

```bash
npm install -g @rouing/doorking-mcp
```

### From Source

```bash
git clone https://github.com/rouing/doorking-mcp.git
cd doorking-mcp
npm install
```

## Usage

### 1. Local stdio (Claude Desktop, Auggie, Cursor, etc.)

```json
{
  "mcpServers": {
    "doorking": {
      "command": "doorking-mcp",
      "env": {
        "DOORKING_API_URL": "https://gate.example.com",
        "DOORKING_API_KEY": "<scoped-gate-api-key>",
        "DOORKING_DEFAULT_GATE": "5550100100",
        "DOORKING_ALLOW_WRITES": "true",
        "DOORKING_ALLOW_PHYSICAL": "false"
      }
    }
  }
}
```

### 2. Remote Streamable HTTP (OAuth 2.1 + PKCE)

Start the HTTP server (serves `/mcp`, `/mcp/health`, `/.well-known/oauth-authorization-server`, `/.well-known/oauth-protected-resource`, `/register`, `/authorize`, `/oauth/consent/:id`, `/oauth/approve`, `/token`, and `/revoke`):

```bash
DOORKING_API_URL=http://127.0.0.1:8080 \
MCP_PUBLIC_URL=https://gate.example.com \
MCP_ALLOWED_HOSTS=gate.example.com,app.example.com,127.0.0.1,localhost \
MCP_HOST=127.0.0.1 \
MCP_PORT=8081 \
DOORKING_ALLOW_WRITES=true \
npm run start:http
```

Reverse-proxy `/mcp`, `/authorize`, `/oauth/*`, `/token`, `/register`, `/revoke`, and `/.well-known/oauth-*` on the same domain as `doorking-api`. Remote MCP clients authenticate interactively via the 2-step OAuth 2.1 + PKCE consent flow (never storing raw admin API keys on client devices), and issued grants persist in PostgreSQL until revoked from **User Settings → Connected AI Clients**.

### Docker

```bash
docker build -t doorking-mcp .
docker run -p 8081:8081 \
  -e DOORKING_API_URL=http://api:8080 \
  -e MCP_PUBLIC_URL=https://gate.example.com \
  -e MCP_HOST=0.0.0.0 \
  doorking-mcp
```

## Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `DOORKING_API_URL` | `http://127.0.0.1:8080` | Base URL of `doorking-api` |
| `DOORKING_API_KEY` | *(empty)* | Scoped gate API key (`dkg_...`) for stdio mode (alias: `DOORKING_BEARER_TOKEN`) |
| `DOORKING_DEFAULT_GATE` | *(empty)* | Default gate phone digits when callers omit `phone` |
| `DOORKING_ALLOW_WRITES` | `false` | Enable working-copy write & pull tools |
| `DOORKING_ALLOW_PHYSICAL` | `false` | Enable physical gate tools (`send_to_gate`, `pulse_gate_relay`) |
| `MCP_HOST` | `127.0.0.1` | Bind host for Streamable HTTP mode |
| `MCP_PORT` | `8081` | Bind port for Streamable HTTP mode |
| `MCP_PUBLIC_URL` | `http://127.0.0.1:<port>` | Primary external HTTPS issuer URL for OAuth 2.1 metadata |
| `MCP_ALLOWED_HOSTS` | `[<MCP_PUBLIC_URL host>, 127.0.0.1, localhost]` | Comma-separated static allowed `Host` headers (for example `hub.example.com,app.example.com,127.0.0.1,localhost`), merged automatically at runtime with verified per-gate custom domains polled from `GET /internal/allowed-hosts` on `doorking-api` |
| `MCP_TRUST_PROXY` | `true` on loopback (`127.0.0.1`/`::1`), `false` on `0.0.0.0` | Trust 1 reverse-proxy hop (`X-Forwarded-For`) for rate limiting and request logging |
| `MCP_CLIENTS_FILE` | `./data/oauth-clients.json` | JSON file path for persisting dynamic OAuth 2.1 client registrations across restarts |
| `MCP_ICON_URL` | *(derived from `MCP_PUBLIC_URL`)* | Optional custom icon URL advertised in MCP server metadata |

## Development & Tests

```bash
npm run typecheck
node --test
```

## Related Repositories

- [`rouing/doorking-api`](https://github.com/rouing/doorking-api) — Headless Fastify REST API, DKS Cloud worker & PostgreSQL backend
- [`rouing/doorking-webui`](https://github.com/rouing/doorking-webui) — Standalone React + MUI Progressive Web App
- [`rouing/doorking-android`](https://github.com/rouing/doorking-android) — Native Android app

## Disclaimer

DoorKing Gate Manager is an independent open-source project and is not affiliated with or endorsed by DoorKing, Inc.

## License

MIT
