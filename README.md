<div align="center">
  <img src="docs/icon.png" alt="DoorKing Gate Manager" width="96" />
  <h1>DoorKing Gate Manager — MCP Server</h1>
  <p><em>Stateless Model Context Protocol (MCP) Resource Server (<code>@rouing/doorking-mcp</code>) built on <code>@modelcontextprotocol/server</code> v2 and <code>@modelcontextprotocol/node</code>, exposing guarded AI-agent access to DoorKing gates over stdio and Streamable HTTP.</em></p>
  <p>
    <a href="https://github.com/rouing/doorking-mcp/actions/workflows/docker.yml"><img src="https://img.shields.io/github/actions/workflow/status/rouing/doorking-mcp/docker.yml?branch=main&style=flat-square&logo=githubactions&logoColor=white&label=GHCR%20build" alt="GHCR Build" /></a>
    <a href="https://github.com/rouing/doorking-mcp/actions/workflows/publish.yml"><img src="https://img.shields.io/github/actions/workflow/status/rouing/doorking-mcp/publish.yml?style=flat-square&logo=npm&logoColor=white&label=npm%20publish" alt="npm Publish" /></a>
    <a href="https://github.com/rouing/doorking-mcp/tags"><img src="https://img.shields.io/github/v/tag/rouing/doorking-mcp?style=flat-square&label=version&color=0078D4" alt="Version" /></a>
    <a href="https://github.com/rouing/doorking-mcp"><img src="https://img.shields.io/github/languages/top/rouing/doorking-mcp?style=flat-square&logo=typescript&logoColor=white&color=3178C6" alt="Top Language" /></a>
    <a href="https://github.com/rouing/doorking-mcp/commits/main"><img src="https://img.shields.io/github/last-commit/rouing/doorking-mcp?style=flat-square&color=2EA44F" alt="Last Commit" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/github/license/rouing/doorking-mcp?style=flat-square&color=blue" alt="License: MIT" /></a>
  </p>
  <p>
    <a href="https://nodejs.org/"><img src="https://img.shields.io/badge/Node.js-%3E%3D26-339933?style=flat-square&logo=nodedotjs&logoColor=white" alt="Node.js >= 26" /></a>
    <a href="#2-remote-streamable-http-oauth-21--pkce"><img src="https://img.shields.io/badge/Auth-OAuth%202.1%20%2B%20PKCE-0078D4?style=flat-square" alt="Auth: OAuth 2.1 + PKCE" /></a>
    <a href="#usage"><img src="https://img.shields.io/badge/Transports-stdio%20%C2%B7%20Streamable%20HTTP-5A0FC8?style=flat-square&logo=modelcontextprotocol&logoColor=white" alt="Transports: stdio · Streamable HTTP" /></a>
    <img src="https://img.shields.io/badge/Arch-ARM64%20%C2%B7%20x64-0078D4?style=flat-square" alt="Arch ARM64 · x64" />
  </p>
</div>

---

## About

`@rouing/doorking-mcp` is a stateless, thin Model Context Protocol (MCP) Resource Server for [DoorKing Gate Manager](https://github.com/rouing/doorking-api), built on `@modelcontextprotocol/server@2.6.0` and `@modelcontextprotocol/node@2.1.3`. It connects AI assistants (Claude Desktop, Cursor, Auggie, and remote MCP clients) to DoorKing telephone-entry gates strictly through the `doorking-api` REST interface, supporting both **local `stdio`** with scoped API keys and **remote Streamable HTTP** backed by OAuth 2.1 + PKCE bearer tokens. The OAuth 2.1 Authorization Server, PostgreSQL-backed Dynamic Client Registration (DCR), consent UI, refresh tokens, and rate limiting all live in `doorking-api`. There is no local client file (`MCP_CLIENTS_FILE`) or `/data` volume in this server.

## Safety, Consent & Guardrails

- **2-Step OAuth 2.1 Consent Flow (hosted by `doorking-api` at `/oauth/consent/:id` → `/oauth/approve`):**
  - **Step 1 (Authentication):** Supports WebAuthn Passkey sign-in, per-gate OIDC Single Sign-On (with email-first discovery via `POST /api/auth/lookup` as the user enters their username or work email, hiding the password box when SSO is required), Resident Social Login (Google, Microsoft, Apple, Facebook, LinkedIn via `/api/social/start` when enabled on the server and gate), Username/Password, or automatic reuse of an existing same-origin DoorKing browser session.
  - **Step 2 (Granular Permissions):** Users choose exact per-relay Buzz Me In permissions across their accessible gates, optional access to their own recent gate activity, and (for Admins and Editors in a full `authClass === 'full'` session when server-enabled) working-copy staging edits (`doorking:stage`) and Tier 2 physical gate control (`doorking:physical`). Sessions authenticated via Resident Social Login (`authClass === 'social_resident'`) are strictly scoped to `doorking:portal` on eligible resident gates and never expose staff/admin scopes or hidden staff gates.
  - **Multi-Origin & Per-Gate Custom Domain Support:** `doorking-mcp` polls `doorking-api` (`GET /internal/allowed-hosts`) every 30 seconds, plus a single-flight on-miss refresh with a 5-second (`5_000` ms) cooldown, so verified per-gate custom domains (`community.example.org`) pass `Host` validation without a restart. For each allowed origin it dynamically builds RFC 9728 Protected Resource Metadata at both `/.well-known/oauth-protected-resource` and `/.well-known/oauth-protected-resource/mcp`. `doorking-api` serves `/.well-known/oauth-authorization-server`, renders custom branding on `/oauth/consent/:id`, and records the grant origin in PostgreSQL (`oauth_grants.grant_data`).
  - **Fail-Closed Origin Binding:** Authorization code exchange (`/token` in `doorking-api`, RFC 9207 mix-up protection) and every `/mcp` bearer request (verified via `POST /internal/mcp/verify-token` with `X-Doorking-Mcp-Origin` forwarded on internal-host requests) verify that the grant origin matches the active request origin—failing closed whenever the origin is missing or does not match.
  - **Consent Hardening:** Enforced by `doorking-api`: displays the client's `redirect_uri` host, binds the consent session with an `HttpOnly; SameSite=Lax` CSRF cookie (`dk_mcp_consent`), enforces `Origin` validation on `POST /oauth/approve` against the active request origin, sets `X-Frame-Options: DENY` and a strict `Content-Security-Policy` (`frame-ancestors 'none'`), and applies rate limiting to `/oauth/consent/:id`, `/oauth/approve`, and `/token`.
- **Stateless Resource Server, Persistent Grants & Instant Revocation:** `doorking-mcp` stores no local files or database state. Per-relay and scope grants live in PostgreSQL (`oauth_grants.grant_data`) with `dkm_` access tokens and `dkr_` refresh tokens, survive server restarts, and are verified live against `POST /internal/mcp/verify-token` on every MCP request (zero verify cache) so revoking a client in **User Settings → Connected AI & Voice Clients** (`GET/DELETE /api/me/ai-clients`, covering both MCP AI assistants and optional [Amazon Alexa](https://github.com/rouing/doorking-alexa) voice links) or `/revoke` takes effect immediately.
- **Role-Isolated Toolsets:** Resident-only accounts only ever receive their authorized entrance tools (`list_my_gate_entrances`, `open_my_gate`, and optional `get_my_recent_activity`)—never staff tools or keypad entry codes.
- **Read-Only by Default:** Working-copy mutations (`doorking:stage`) and physical gate operations (`doorking:physical`) are disabled unless explicitly opted in via environment variables, granted during OAuth consent, and enforced server-side on both the MCP server and `doorking-api`.
- **Working-Copy Staging:** Directory and board-setting edits modify the server's local working copy only and never contact physical gate hardware directly.
- **Connection Capability Guardrails (`serial_bridge`, `local_serial` & `im_server_modem`):** Recognizes all 8 connection types: the 7 server-initiated types (`dks_cellular`, `dks_data_ip`, `dks_voip`, `im_server_modem`, `network_tcp`, `rs232`, and `serial_bridge` [`Serial Bridge`, with `capabilities.serverInitiated: true`, `liveRelays: true`, `fullImageSync: true`, `incrementalTransactions: false`]) plus `local_serial` (`Local RS-232 (Web Serial)`, with `capabilities.serverInitiated: false`, `liveRelays: false`, `fullImageSync: true`, `incrementalTransactions: false`), while stripping admin-only link target fields (`netHost`, `netPort`, `serialDevice`, `serialBaud`, `dksPhone`, `bridgeDevice`) from `list_gates` payloads. On `serial_bridge` gates, staff can inspect live bridge health via `get_bridge_status`, whereas local provisioning, radio updates, network settings, restart, and firmware/remote administration are done in the web or native apps. On `local_serial` gates, all database-backed tools (directory search/details/edits, working-copy preview/discard, board settings drafts, transactions/insights/media, schedules/history/past pulls, and Resident Portal entry codes/activity) work normally, while server-initiated sync (`start_gate_pull`, `send_to_gate`) and live relay tools (`get_relay_status`, `pulse_gate_relay`, `open_my_gate`) fail fast with a clear message directing admins to connect on-site from a desktop Chromium browser via Web Serial. Browser-bridged `/api/gates/:phone/local-sync/*` endpoints are strictly `webOnly` and are never exposed to MCP sessions.
- **Supported Gate Families & Board Profiles** _(updated 2026-12-20)_: the same tools work across three board families (`systemFamily`):
  - **Series 30** (`1833`, `1834`, `1835`, `1837`, `1838`): all 8 connection types.
  - **Series 4E** (`1803PC`, `1815`, `1817`, `1818`): allows `im_server_modem`, `rs232`, and `local_serial` only. Live relay control is disabled (`capabilities.liveRelays: false`, `liveRelaysReason: "family"`).
  - **Series 1812**: allows `dks_cellular`, `im_server_modem`, `network_tcp`, `rs232`, and `local_serial` only.
  - **Discovery & capabilities:** `list_gates` returns `systemFamily`, `systemFamilyLabel`, `boardModel`, `boardRevision`, `memPlus`, `boardInfo` (`boardId`, `fwRev`, `compatSuffix` on 1812), `openableRelays`, and server-published `capabilities` including `liveRelaysReason` (`"connection"`, `"family"`, or `"boardRevision"`), `maxRelays`, `maxDirectorySlots`, `writesEnabled`, `entryCodeDigits`, `allowedConnTypes`, and `supports*` flags.
  - **Relay availability & privacy:** Staff relay tools report the reason live relays are unavailable, including the board revision and System Settings hint when `liveRelaysReason` is `"boardRevision"`. `pulse_gate_relay` still forwards `state: "release"` to the server on `"boardRevision"` profiles so an already-open relay can be closed. Resident tools (`list_my_gate_entrances`, `open_my_gate`) omit board revision letters and System Settings admin instructions, returning a plain message instead (`"Live relay control is not available on this gate."`).
  - **Out-of-band send blocks, DK Cloud status & relay hold records:** `preview_pending_changes` and `send_to_gate` surface `sendBlockers` (plus `portalReconcilePending`, `nonBinaryPending`, and `clockWarning` when DK Cloud applies). `get_job_status` passes through `errorCode` (such as `BOARD_CHANGED_OUT_OF_BAND`, `CLOUD_STATE_CONFLICT`, `CLOUD_PARTIAL_APPLY`, or `CLOUD_TRANSMIT_UNKNOWN`), `recovery` (`overwrite`, `retry`, `repair_in_portal`, or `check_pull`), `recoveryGuidance`, and sanitized `conflicts` with tokens redacted from `error` and `log`. MCP intentionally does not offer `forceOverwrite` (**Overwrite**) or clearing recorded relay holds (**Remove record**). Both actions are available only to a gate admin signed in to the web or native app; API keys and MCP sessions are refused. Over MCP, run `start_gate_pull` with `what: "residents"` first after an out-of-band change.
  - **DK Cloud Web status:** `list_gates` reports `dkCloudEnabled`, `supportsDkCloud`, and `supportsLocalSerialSend` while stripping `dkCloudEntrySystemId`. DK Cloud is an opt-in edit-send path for Series 30 SOAP gates; pulls and live relays stay on SOAP. Some portal labels still wait for a live check (`CLOUD_APB_LABELS_UNVERIFIED`), so the server refuses real cloud sends until verified.
  - **Revision-checked board settings:** `get_board_settings` and `doorking://gates/{phone}/settings` return an opaque `revision`. `update_board_setting_draft` requires `expectedRevision` and fails with 409 (`SETTINGS_CHANGED`) when another admin changed settings first.
- **DoorKing 1812 Support** _(added 2026-12-19)_:
  - **Directory:** `upsert_directory_entry` and `get_resident_details` accept device-only keys `dev-51`–`dev-100` alongside `01`–`50`, phone numbers up to 20 characters, entry codes of 5–8 digits, and the device fields `devType` (`card`, `transmitter`, `access_code`, `other`), `deviceNumber`, `timeZones` (`T0`–`T6`, passed as `0`–`6`), and `relayMode` (`momentary` / `hold`). `generate_safe_entry_code` uses the gate's code length (5 digits on 1812) and avoids existing entry codes, directory codes, and access-code device numbers.
  - **Masking:** an `access_code` device number is masked like an entry code. In `get_resident_details` it is shown only with `includeSensitive: true`, and the same applies to the access-code values in that entry's `recentChanges` diffs. `get_change_history` always masks entry codes, access codes, access-code device numbers, and phone numbers in its diffs.
  - **Relays:** `pulse_gate_relay` and `open_my_gate` accept indexes `0`–`7` on 1812 (`0`–`18` on Series 30) and reject anything at or above `capabilities.maxRelays`; relays are Hold Open or Release only. `get_relay_status` is read only when you call it, and an expansion relay that does not answer reports `Unknown` (code `"2"`). Live relays are not available on 1812 gates using `rs232` or `local_serial`, nor `im_server_modem`.
  - **Board settings:** `get_board_settings` returns `boardInfo` plus plain-English `firmwareHints` (for example, firmware 5 or older limits the SMTP port to 25). Relay names on 1812 are the `relay0Name`–`relay7Name` settings.
  - **Writes:** the server flag `DKS_ENABLE_1812_WRITES` is off by default. While it is off, staging tools still work but report `writesEnabled: false` with a note, and `send_to_gate` is refused with a clear message.
  - **OAuth consent:** the relay picker shows a `1812` badge and an "8 relays" label, and lists only relays `0`–`7` for those gates.
- **Explicit Diff Verification Before Send:** `send_to_gate` requires the exact `diffHash` returned by `preview_pending_changes` and explicit confirmation.
- **Masked PII by Default:** Entry codes and phone numbers are masked in directory search results unless explicitly requested on a single entry.

## Available Tools

### Resident & Authorized Entrance Tools (`doorking:portal`)

Available to resident accounts and any user who grants specific gate relays during OAuth consent (never exposes keypad entry codes):

| Tool                     | Description                                                                                                                                                                                                                                                                                                                            |
| ------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `list_my_gate_entrances` | Lists authorized gate entrances (relays) with live availability, status (`Ready`, `Busy`, `Wait <N>s`, `Offline`, or a plain unsupported label), cooldown status, `connType` / `connTypeLabel`, `liveRelaysSupported`, and `liveRelaysReason` when unavailable. Never discloses board revision letters or System Settings instructions |
| `open_my_gate`           | Momentarily pulses an authorized gate entrance relay (Buzz Me In) by `relayName`, `relay` index, or `gateName` with fail-safe auto-release and 30-second cooldown _(requires `capabilities.liveRelays: true`; unavailability errors never expose board revision letters or admin instructions)_                                        |
| `get_my_recent_activity` | Lists recent gate activity strictly for the user's own linked unit _(registered only when the user opts in to activity access during OAuth consent)_                                                                                                                                                                                   |

### Staff Read-Only (`doorking:read`)

| Tool                         | Description                                                                                                                                                                                                                                                                                                                                                                                                       |
| ---------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `list_gates`                 | Lists accessible DoorKing gates with `systemFamily` (`series30`, `series4e`, `series1812`), `boardModel`, `boardRevision`, `memPlus`, `boardInfo`, `openableRelays`, connection type (`connType` / `connTypeLabel` across all 8 types), and server-published `capabilities` (including `liveRelays`, `liveRelaysReason`, `fullImageSync`, `incrementalTransactions`, `serverInitiated`)                           |
| `get_job_status`             | Returns active or most recent gate sync job status, progress, `errorCode` (e.g. `BOARD_CHANGED_OUT_OF_BAND` when programmed from another PC), `linkOffline: true` if a `serial_bridge` link drops mid-job, and log tail                                                                                                                                                                                           |
| `search_directory`           | Searches resident/vendor directory entries (PII masked by default)                                                                                                                                                                                                                                                                                                                                                |
| `get_resident_details`       | Fetches full details for a single directory entry                                                                                                                                                                                                                                                                                                                                                                 |
| `generate_safe_entry_code`   | Generates a non-colliding keypad entry code that passes complexity rules                                                                                                                                                                                                                                                                                                                                          |
| `query_transactions`         | Queries gate access logs with cursor `before` plus in-batch `offset` and `limit` pagination                                                                                                                                                                                                                                                                                                                       |
| `get_access_insights`        | Computes traffic summaries, dormant credentials, unknown cards, and anomalies                                                                                                                                                                                                                                                                                                                                     |
| `get_transaction_media_info` | Returns camera snapshot/clip metadata associated with a transaction                                                                                                                                                                                                                                                                                                                                               |
| `preview_pending_changes`    | Computes a field-by-field diff, `diffHash`, `sendBlockers`, `portalReconcilePending`, `nonBinaryPending`, and `clockWarning` between the working copy and last gate pull (masked unless `includeSensitive=true`)                                                                                                                                                                                                  |
| `get_board_settings`         | Reads controller board settings, facility codes, holidays, relay configuration, and the opaque `revision` required by `update_board_setting_draft`                                                                                                                                                                                                                                                                |
| `list_schedules`             | Lists scheduled gate pulls/transfers                                                                                                                                                                                                                                                                                                                                                                              |
| `get_change_history`         | Returns audit events for working-copy and gate changes                                                                                                                                                                                                                                                                                                                                                            |
| `list_past_pulls`            | Lists archived pull snapshots available for comparison or restore                                                                                                                                                                                                                                                                                                                                                 |
| `get_relay_status`           | Reads live relay state and active timed hold-open status _(not available when `capabilities.liveRelays` is `false`, whether due to connection, family, or board revision)_                                                                                                                                                                                                                                        |
| `get_bridge_status`          | Reads the gate's `Serial Bridge` (`serial_bridge`) device status (`deviceId`, `name`, `online`, `serialReady`, `boardVariant`, `chipRev`, `keySource`, `radio`, `firmware`, `serialBaud`, `serialBaudWarning`, `features`, and capability-aware `wifiRssi` included only when `"wifi"` is present in `features`). Local provisioning, radio updates, and remote administration are done in the web or native apps |
| `list_portal_requests`       | Lists pending resident portal change requests _(requires user session token, not API key)_                                                                                                                                                                                                                                                                                                                        |

### Staff Working-Copy Writes (`DOORKING_ALLOW_WRITES=true` + `doorking:stage`)

| Tool                           | Description                                                                                                                                                                                                                                             |
| ------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `upsert_directory_entry`       | Creates or updates a resident or vendor entry in the local working copy (Series 30/4E card numbers `00000`–`65405`, zero-padded to 5 digits)                                                                                                            |
| `delete_directory_entry`       | Removes a directory entry from the local working copy                                                                                                                                                                                                   |
| `update_board_setting_draft`   | Updates controller board settings in the local working copy _(requires `expectedRevision` from `get_board_settings` or `gate-settings`; refuses stale saves with 409 `SETTINGS_CHANGED`)_                                                               |
| `discard_working_copy_changes` | Resets unsent working-copy edits back to the latest pull snapshot                                                                                                                                                                                       |
| `start_gate_pull`              | Starts a read-only pull of residents or transactions over the gate's configured server connection _(requires `capabilities.serverInitiated: true`; on `local_serial` gates, returns instructions to sync via Web Serial in a desktop Chromium browser)_ |
| `review_portal_request`        | Approves or rejects a resident portal request _(requires user session token)_                                                                                                                                                                           |

### Staff Physical Hardware Actions (`DOORKING_ALLOW_PHYSICAL=true` + `doorking:physical`)

| Tool               | Description                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| ------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `send_to_gate`     | Sends staged working-copy changes to the physical gate _(requires a pending change, matching `expectedDiffHash` from `preview_pending_changes`, and `capabilities.serverInitiated: true`)_. Returns 409 while `sendBlockers` is non-empty or if the preview changed (`SEND_PREVIEW_CHANGED`). Never accepts `forceOverwrite`: if a job fails with `errorCode: "BOARD_CHANGED_OUT_OF_BAND"`, run `start_gate_pull` with `what: "residents"` first (admin overwrite is available only to a gate admin signed in to the web or native app; API keys and MCP sessions are refused) |
| `pulse_gate_relay` | Holds open (1–15 min auto-release) or releases a physical gate relay _(requires `capabilities.liveRelays: true` and reports reason-based unavailability messages; when `liveRelaysReason` is `"boardRevision"`, `state: "release"` is still forwarded to the server)_                                                                                                                                                                                                                                                                                                          |

## Resources & Prompts

When `doorking:read` is enabled, the server exposes **5 read-only resources** and **4 guided prompts** from `src/tools/resources.ts`:

- **Resources (5):**
  - `doorking://gates` — accessible DoorKing gates and roles
  - `doorking://gates/{phone}/summary` — resident/vendor counts, unsent edits, conflicts, duplicates, and job state
  - `doorking://gates/{phone}/pending-diff` — unsent working-copy changes and `diffHash`
  - `doorking://gates/{phone}/transactions/recent` — latest 50 gate access transactions (entry codes masked)
  - `doorking://gates/{phone}/settings` — controller board settings (secret values masked)
- **Prompts (4):**
  - `onboard-resident` — collect resident info, generate a safe entry code, stage, and preview the diff
  - `audit-dormant-access` — summarize dormant credentials, unknown cards, and flagged entry codes
  - `investigate-event` — correlate transactions, directory entries, and camera snapshot metadata
  - `review-before-send` — inspect unsent edits and produce a pre-send Go/No-Go checklist

## Requirements

- **Node.js:** `>= 26` (runs TypeScript natively with Node 26's built-in type stripping)
- **Backend:** Running [`doorking-api`](https://github.com/rouing/doorking-api) instance and either a scoped per-gate API key (`dkg_...`) or OAuth 2.1 sign-in

## Installation

### From GitHub Packages

Configure npm for the `@rouing` scope in `.npmrc` with a GitHub token that has `read:packages`:

```ini
@rouing:registry=https://npm.pkg.github.com
//npm.pkg.github.com/:_authToken=<GITHUB_TOKEN_WITH_READ_PACKAGES>
```

Then install globally (exposes both `doorking-mcp` for stdio and `doorking-mcp-http` for Streamable HTTP), or run directly with `npx`:

```bash
npm install -g @rouing/doorking-mcp
# or run without installing globally:
npx @rouing/doorking-mcp
```

### From GitHub Container Registry (Docker)

Multi-arch (`linux/amd64` and `linux/arm64`) container images are published on every push to `main` and version tag:

```bash
docker pull ghcr.io/rouing/doorking-mcp:latest
```

### From Source

Before running `npm install`, add a GitHub personal access token (classic) with `read:packages` to `~/.npmrc` so npm can download the dev dependency `@rouing/doorking-protocol`:

```ini
//npm.pkg.github.com/:_authToken=<TOKEN>
```

Run `chmod 600 ~/.npmrc`. The repo-local `.npmrc` already sets `@rouing:registry=https://npm.pkg.github.com` and contains no token.

```bash
git clone https://github.com/rouing/doorking-mcp.git
cd doorking-mcp
npm install
npm run build
```

## Usage

### 1. Local stdio (Claude Desktop, Auggie, Cursor)

Add `@rouing/doorking-mcp` to your MCP client configuration:

```json
{
  "mcpServers": {
    "doorking": {
      "command": "doorking-mcp",
      "env": {
        "DOORKING_API_URL": "https://gate.example.com",
        "DOORKING_API_KEY": "dkg_your_scoped_api_key",
        "DOORKING_DEFAULT_GATE": "5550100100",
        "DOORKING_ALLOW_WRITES": "true",
        "DOORKING_ALLOW_PHYSICAL": "false"
      }
    }
  }
}
```

### 2. Remote Streamable HTTP (OAuth 2.1 + PKCE)

Start the stateless HTTP Resource Server via `doorking-mcp-http` (or `npm run start:http` from source). It serves `POST /mcp`, `GET /mcp/health`, and RFC 9728 metadata at both `/.well-known/oauth-protected-resource` and `/.well-known/oauth-protected-resource/mcp`:

```bash
DOORKING_API_URL=http://127.0.0.1:8080 \
MCP_PUBLIC_URL=https://gate.example.com \
MCP_ALLOWED_HOSTS=gate.example.com,app.example.com,127.0.0.1,localhost \
MCP_HOST=127.0.0.1 \
MCP_PORT=8081 \
MCP_TRUST_PROXY=true \
DOORKING_ALLOW_WRITES=true \
doorking-mcp-http
```

> **Upgrading from v1 to v2:** Remote MCP clients authorized against v1 (which stored client registrations in `MCP_CLIENTS_FILE` / `/data`) need to re-authorize once after upgrading. OAuth 2.1 clients, grants, and tokens now live in `doorking-api`'s PostgreSQL database, and `MCP_CLIENTS_FILE` and the `/data` volume are no longer used.

On every `/mcp` bearer request, `doorking-mcp` calls `POST /internal/mcp/verify-token` on `DOORKING_API_URL` and forwards the verified public origin via `X-Doorking-Mcp-Origin` on internal-host requests (both Docker/Kubernetes service URLs such as `http://api:8080` and loopback `http://127.0.0.1:8080` deployments) so `dkm_` origin binding works behind a reverse proxy.

Configure your reverse proxy with this same-origin split:

| Path Match                                                                                            | Upstream    | Notes                                                  |
| ----------------------------------------------------------------------------------------------------- | ----------- | ------------------------------------------------------ |
| `/internal`, `/internal/*`                                                                            | _(blocked)_ | Return `404` at the edge; never expose publicly        |
| `/.well-known/oauth-authorization-server`, `/authorize`, `/token`, `/register`, `/revoke`, `/oauth/*` | `api:8080`  | OAuth 2.1 AS, DCR, consent UI, and refresh tokens      |
| `/mcp`, `/mcp/*`, `/.well-known/oauth-protected-resource`, `/.well-known/oauth-protected-resource/*`  | `mcp:8081`  | Streamable HTTP SSE (`flush_interval -1`) and RFC 9728 |

Remote MCP clients authenticate interactively via the 2-step OAuth 2.1 + PKCE consent flow without storing raw admin API keys on client devices. Issued grants (`oauth_grants.grant_data`) and tokens (`dkm_` / `dkr_`) persist in PostgreSQL until revoked from **User Settings → Connected AI & Voice Clients** or `/revoke`.

### 3. Running with Docker

```bash
docker run -d --name doorking-mcp \
  -p 8081:8081 \
  -e DOORKING_API_URL=http://api:8080 \
  -e MCP_PUBLIC_URL=https://gate.example.com \
  -e MCP_ALLOWED_HOSTS=gate.example.com,127.0.0.1,localhost \
  -e MCP_HOST=0.0.0.0 \
  ghcr.io/rouing/doorking-mcp:latest
```

Or build the image locally from source. The MCP Dockerfile runs `npm ci --omit=dev`, so it skips `@rouing/doorking-protocol` and doesn't need a BuildKit secret mount:

```bash
docker build -t doorking-mcp .
```

## Environment Variables

Verified against [`src/config.ts`](src/config.ts):

| Variable                  | Default                                                      | Description                                                                                                                                                                                                                                          |
| ------------------------- | ------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `DOORKING_API_URL`        | `http://127.0.0.1:8080`                                      | Base URL of `doorking-api`                                                                                                                                                                                                                           |
| `DOORKING_API_KEY`        | _(empty)_                                                    | Scoped gate API key (`dkg_...` or `dkm_...`) for `stdio` mode                                                                                                                                                                                        |
| `DOORKING_DEFAULT_GATE`   | _(empty)_                                                    | Default gate phone digits when callers omit `phone`                                                                                                                                                                                                  |
| `DOORKING_ALLOW_WRITES`   | `false`                                                      | Enable working-copy write & pull tools (`doorking:stage`)                                                                                                                                                                                            |
| `DOORKING_ALLOW_PHYSICAL` | `false`                                                      | Enable physical gate hardware tools (`send_to_gate`, `pulse_gate_relay`)                                                                                                                                                                             |
| `MCP_HOST`                | `127.0.0.1`                                                  | Bind host for Streamable HTTP mode                                                                                                                                                                                                                   |
| `MCP_PORT`                | `8081`                                                       | Bind port (`1`–`65535`) for Streamable HTTP mode                                                                                                                                                                                                     |
| `MCP_PUBLIC_URL`          | `http://127.0.0.1:<port>`                                    | Primary external HTTPS issuer URL for OAuth 2.1 metadata                                                                                                                                                                                             |
| `MCP_ALLOWED_HOSTS`       | `[<MCP_PUBLIC_URL host>, 127.0.0.1, localhost]`              | Comma-separated static allowed `Host` headers (for example `hub.example.com,app.example.com,127.0.0.1,localhost`), merged automatically at runtime with verified per-gate custom domains polled from `GET /internal/allowed-hosts` on `doorking-api` |
| `MCP_TRUST_PROXY`         | `true` on loopback (`127.0.0.1`/`::1`), `false` on `0.0.0.0` | Trust 1 reverse-proxy hop (`X-Forwarded-For`) for rate limiting and request logging                                                                                                                                                                  |
| `MCP_ICON_URL`            | _(derived from `MCP_PUBLIC_URL`)_                            | Optional custom icon URL advertised in MCP server metadata                                                                                                                                                                                           |

## Development & Tests

Run formatting, linting, TypeScript typechecking, and the Node test suite:

```bash
npm run format:check
npm run lint
npm run typecheck
npm test
```

Run `npm run format` to apply Prettier formatting. To skip the initial formatting commit in `git blame`:

```bash
git config blame.ignoreRevsFile .git-blame-ignore-revs
```

## Contributing

Issues and pull requests are welcome. Before opening a pull request, verify that formatting (`npm run format:check`), linting (`npm run lint`), typechecking (`npm run typecheck`), and all tests (`npm test`) pass and that no site-specific hostnames, phone numbers, or credentials are included.

## Related Repositories

| Repository                                                                      | Description                                                                                                                                       |
| ------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- |
| [`rouing/doorking-api`](https://github.com/rouing/doorking-api)                 | Headless Fastify REST API, PostgreSQL 18 store, DKS Cloud SOAP & direct transports, Series 30 / 4E / 1812 binary codecs, and OpenAPI docs         |
| [`rouing/doorking-webui`](https://github.com/rouing/doorking-webui)             | React 19 + Material 3 (`floor/material`) + Vite 8 PWA with Web Serial (`local_serial`) and live bridge provisioning                               |
| **[`rouing/doorking-mcp`](https://github.com/rouing/doorking-mcp)**             | REST-backed MCP server (`@rouing/doorking-mcp`) with stdio & Streamable HTTP, OAuth 2.1, and per-relay scopes                                     |
| [`rouing/doorking-protocol`](https://github.com/rouing/doorking-protocol)       | Shared browser-safe TypeScript package (`@rouing/doorking-protocol`) for Series 30/4E & 1812 byte streams, bridge-host helpers, and API contracts |
| [`rouing/doorking-android`](https://github.com/rouing/doorking-android)         | Native Kotlin + Jetpack Compose Material 3 app for Android, Wear OS widgets, Android Auto, and AppFunctions                                       |
| [`rouing/doorking-win`](https://github.com/rouing/doorking-win)                 | Native Windows 11 WinUI 3 + Windows App SDK + .NET 10 desktop client (ARM64 & x64)                                                                |
| [`rouing/doorking-lora-bridge`](https://github.com/rouing/doorking-lora-bridge) | ESP32-P4 Rev 3.x RS-232/LoRa USB-to-WSS bridge firmware (ESP-IDF v6.1.1; `p4-eth`, `p4-wifi6`, `p4-nano`)                                         |
| [`rouing/doorking-docker`](https://github.com/rouing/doorking-docker)           | Public Docker Compose + Caddy On-Demand TLS deployment consuming multi-arch GHCR images                                                           |

## Disclaimer

DoorKing Gate Manager is an independent open-source project and is not affiliated with, endorsed by, or sponsored by DoorKing, Inc. (DKS).

## License

Licensed under the [MIT License](LICENSE).

_Last reviewed: 2026-12-29_
