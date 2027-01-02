<div align="center">
  <img src="docs/icon.png" alt="DoorKing Gate Manager" width="96" />
  <h1>DoorKing Gate Manager — MCP Server</h1>
  <p><em>Stateless Model Context Protocol (MCP) server (<code>@rouing/doorking-mcp</code>) exposing guarded AI-agent access to DoorKing gates over stdio and Streamable HTTP.</em></p>
  <p>
    <a href="https://github.com/rouing/doorking-mcp/actions/workflows/docker.yml"><img src="https://img.shields.io/github/actions/workflow/status/rouing/doorking-mcp/docker.yml?branch=main&amp;style=flat-square&amp;logo=githubactions&amp;logoColor=white&amp;label=GHCR%20build" alt="CI status" /></a>
    <a href="https://github.com/rouing/doorking-mcp/tags"><img src="https://img.shields.io/github/v/tag/rouing/doorking-mcp?style=flat-square&amp;label=version&amp;color=0078D4" alt="Version" /></a>
    <img src="https://img.shields.io/badge/TypeScript-7.0-3178C6?style=flat-square&amp;logo=typescript&amp;logoColor=white" alt="TypeScript 7" />
    <a href="https://doorking-mcp.docs7.io"><img src="https://img.shields.io/badge/docs-Docs7-00639b?style=flat-square" alt="Documentation" /></a>
    <img src="https://img.shields.io/github/last-commit/rouing/doorking-mcp?style=flat-square&amp;color=2EA44F" alt="Last commit" />
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue?style=flat-square" alt="MIT License" /></a>
  </p>
  <p>
    <img src="https://img.shields.io/badge/Node.js-%3E%3D26-339933?style=flat-square&amp;logo=nodedotjs&amp;logoColor=white" alt="Node.js >= 26" />
    <img src="https://img.shields.io/badge/MCP_SDK-v2-5A0FC8?style=flat-square&amp;logo=modelcontextprotocol&amp;logoColor=white" alt="MCP SDK v2" />
    <img src="https://img.shields.io/badge/Transports-stdio%20%C2%B7%20Streamable%20HTTP-5A0FC8?style=flat-square" alt="stdio and Streamable HTTP" />
    <img src="https://img.shields.io/badge/Arch-ARM64%20%C2%B7%20x64-0078D4?style=flat-square" alt="ARM64 and x64" />
  </p>
</div>

---

## Overview

`@rouing/doorking-mcp` **v2.0.0** is a stateless Model Context Protocol Resource Server built on `@modelcontextprotocol/server` v2 and `@modelcontextprotocol/node`. It connects AI clients such as Claude Desktop, Cursor, and Auggie to a running [`doorking-api`](https://github.com/rouing/doorking-api) instance over **stdio** or **Streamable HTTP** with zero local database state.

All OAuth 2.1 authorization, consent screens, and gate permissions live in `doorking-api`. Every tool call honors server-published `GateCapabilities`, per-relay `mcpGrant` scopes, and revision checks across **Series 30**, **Series 4E**, and **DoorKing 1812** gates.

> **Safety warning:** MCP tools can trigger physical relays and send staged changes to a gate when explicitly granted. Grant only the relays and write scopes an agent actually needs, and review pending diffs before calling `send_to_gate`.

## Documentation

The full tool catalog, resource URIs, prompt definitions, OAuth 2.1 flow, environment variables, and client recipes live on Docs7:

- **Hosted docs:** [doorking-mcp.docs7.io](https://doorking-mcp.docs7.io) ([AI index: `llms.txt`](https://doorking-mcp.docs7.io/llms.txt))
- **Ecosystem portal:** [doorking-docs.docs7.io](https://doorking-docs.docs7.io)

## Features

- **v2.0.0 on MCP SDK v2:** Ships `doorking-mcp` (stdio + OAuth CLI) and `doorking-mcp-http` (Streamable HTTP).
- **Zero-secret stdio sign-in:** `doorking-mcp login` runs loopback PKCE S256 with automatic RFC 8628 Device Flow fallback and stores tokens in a `0600` per-origin store.
- **Cross-process safe rotation:** Auto-rotates `dkm_`/`dkr_` tokens under an OS-released SQLite lock (`<store>.lock.sqlite`) and resolves live policy fail-closed via `GET /api/session`.
- **Stateless Resource Server:** OAuth 2.1 and two-step consent run in `doorking-api` (`/oauth/consent/:id`).
- **Scoped permissions:** Per-relay `mcpGrant`, optional activity access, and working-copy staging per gate.
- **1812 & Series 30/4E parity:** Supports `dev-51`–`dev-100`, 5–8 digit codes, and directory/transaction tools.
- **Revision & send guards:** `expectedRevision` (409 `SETTINGS_CHANGED`) and `sendBlockers` on send previews.
- **Dynamic `HostRegistry` & MCP CORS:** Polls verified custom domains alongside `MCP_ALLOWED_HOSTS` and enforces MCP 2026-07-28 `Origin` validation on `/mcp`.
- **Resources & prompts:** `doorking://gates/{phone}/settings`, `doorking://gates/{phone}/prefs`, and 4 guided operational prompts.

## Requirements

- **Node.js:** `>= 26`
- **Backend:** Running [`doorking-api`](https://github.com/rouing/doorking-api) instance
- **Auth:** `doorking-mcp login` (OAuth 2.1 PKCE or `--device`, recommended for `stdio` and Streamable HTTP), or optional static `DOORKING_API_KEY` (`dkg_...`)
- **GitHub Packages token:** PAT with `read:packages` scope to install `@rouing/doorking-mcp`

## Quick Start

Configure GitHub Packages in `~/.npmrc`:

```ini
@rouing:registry=https://npm.pkg.github.com
//npm.pkg.github.com/:_authToken=<GITHUB_TOKEN_WITH_READ_PACKAGES>
```

Install globally or run with `npx`:

```sh
npm install -g @rouing/doorking-mcp
```

**Local stdio** (Claude Desktop, Cursor, VS Code, Auggie — no static secrets required):

```sh
doorking-mcp login --url https://gate.example.com   # add --device on headless/SSH hosts
doorking-mcp status --verify
DOORKING_API_URL=https://gate.example.com doorking-mcp
```

Credentials are stored in `${XDG_CONFIG_HOME:-~/.config}/doorking-mcp/credentials.json` (`%APPDATA%\doorking-mcp\credentials.json` on Windows, or `DOORKING_MCP_CREDENTIALS_FILE`). Setting `DOORKING_API_KEY` (`dkg_...`) remains an optional fallback that takes precedence when present.

**Streamable HTTP** (OAuth 2.1 remote server):

```sh
DOORKING_API_URL=http://127.0.0.1:8080 \
MCP_PUBLIC_URL=https://gate.example.com \
MCP_ALLOWED_HOSTS=gate.example.com,127.0.0.1,localhost \
doorking-mcp-http
```

See [doorking-mcp.docs7.io](https://doorking-mcp.docs7.io) for the complete environment variable table, reverse-proxy rules, and client JSON configs.

## Development & Tests

```sh
npm ci
npm run format:check   # Prettier check (npm run format to write)
npm run lint           # eslint . --max-warnings=0
npm run typecheck      # tsc -p tsconfig.json
npm run build          # tsc -p tsconfig.build.json -> dist/*.js
npm test               # node --test
```

Run `node scripts/validate-docs7.mjs` after editing `docs7/`.

## Contributing

Open a pull request with tests covering new tool behavior or authorization checks. Keep format, lint, typecheck, build, and tests passing, update `docs7/` for any tool/resource/env change, and never commit real credentials, hostnames, or phone numbers.

## Related Repositories

| Repository                                                                      | Docs                                                                | Description                                          |
| ------------------------------------------------------------------------------- | ------------------------------------------------------------------- | ---------------------------------------------------- |
| [`rouing/doorking-api`](https://github.com/rouing/doorking-api)                 | [Docs](https://doorking-api.docs7.io)                               | Fastify REST API, PostgreSQL 18, codecs, OpenAPI 3.1 |
| [`rouing/doorking-webui`](https://github.com/rouing/doorking-webui)             | [Docs](https://doorking-docs.docs7.io/web-ui/overview)              | React 19 + Material 3 PWA with Web Serial            |
| **[`rouing/doorking-mcp`](https://github.com/rouing/doorking-mcp)**             | [Docs](https://doorking-mcp.docs7.io)                               | MCP server (stdio & Streamable HTTP, OAuth 2.1)      |
| [`rouing/doorking-protocol`](https://github.com/rouing/doorking-protocol)       | [Docs](https://doorking-protocol.docs7.io)                          | Browser-safe Series 30/4E & 1812 streams & types     |
| [`rouing/doorking-android`](https://github.com/rouing/doorking-android)         | [Docs](https://doorking-docs.docs7.io/android/overview)             | Kotlin + Compose app (Android, Wear OS, Auto)        |
| [`rouing/doorking-win`](https://github.com/rouing/doorking-win)                 | [Docs](https://doorking-docs.docs7.io/windows/overview)             | Windows 11 WinUI 3 + .NET 10 client                  |
| [`rouing/doorking-lora-bridge`](https://github.com/rouing/doorking-lora-bridge) | [Docs](https://doorking-docs.docs7.io/bridge/overview-and-variants) | ESP32-P4 RS-232/LoRa USB-to-WSS firmware             |
| [`rouing/doorking-docker`](https://github.com/rouing/doorking-docker)           | [Docs](https://doorking-docs.docs7.io/deploy/compose-and-caddy)     | Docker Compose + Caddy GHCR deployment               |
| [`rouing/doorking-alexa`](https://github.com/rouing/doorking-alexa)             | [Docs](https://doorking-docs.docs7.io/alexa/overview)               | AWS Lambda Alexa Smart Home v3 adapter               |
| [`rouing/doorking-docs`](https://github.com/rouing/doorking-docs)               | [Docs](https://doorking-docs.docs7.io)                              | Unified Docs7 documentation portal                   |

## Disclaimer

This is an independent open-source project and is not affiliated with, endorsed by, or sponsored by DoorKing, Inc. (DKS).

## License

Licensed under the [MIT License](LICENSE).

_Last reviewed: 2027-01-02_
