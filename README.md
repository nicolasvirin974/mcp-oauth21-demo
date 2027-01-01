**English** · [Français](./README.fr.md)

# MCP + OAuth 2.1 — demo (Node, zero dependency)

[![CI](https://github.com/nicolasvirin974/mcp-oauth21-demo/actions/workflows/ci.yml/badge.svg)](https://github.com/nicolasvirin974/mcp-oauth21-demo/actions/workflows/ci.yml)

> Production-style **private MCP server** with **OAuth 2.1** (DCR, PKCE S256, admin consent, rotating refresh, revocation) and a governed **Action Gateway**: human approval, idempotency, audit.
> Author: [Nicolas Virin](https://nicolasvirin.com/en/a-propos) · Notes: [nicolasvirin.com/engineering](https://nicolasvirin.com/en/engineering)

Working reference implementation in Node.js ≥ 20, with **zero runtime dependency**. The patterns map 1:1 to Laravel/PHP or TypeScript on Workers.

## What this repo demonstrates

- **OAuth discovery**: `/.well-known/oauth-protected-resource` + `/.well-known/oauth-authorization-server`; `WWW-Authenticate` with `resource_metadata` on 401.
- **Dynamic client registration (DCR)** for public clients + **PKCE S256** (no client secret).
- **Admin consent**: scopes are workspace abilities; without `approved: true`, no code is issued.
- **Short-lived tokens** (1 h), **rotating refresh** (30 d, old refresh invalidated), **immediate revocation**.
- **MCP JSON-RPC 2.0**: `initialize`, `tools/list`, `tools/call` (batch supported), tools filtered by scope, `-32001` error on insufficient scope.
- **Action Gateway**: `create_task` (low risk, auto) · `request_review` (engaging action → `pending`, human approval required); **idempotency by key**; **audit** of every event.

## Quick start

```bash
npm test        # 3 tests, 0 dependency (node --test)
npm start       # http://127.0.0.1:8787
```

### Routes

| Method | Route | Purpose |
|---|---|---|
| GET | `/.well-known/oauth-protected-resource` | resource metadata + authorization server |
| GET | `/.well-known/oauth-authorization-server` | OAuth server metadata |
| POST | `/oauth/register` | DCR public client |
| POST | `/oauth/authorize` | admin consent (scopes + PKCE S256) |
| POST | `/oauth/token` | code exchange (PKCE) + rotating refresh |
| POST | `/oauth/revoke` | token revocation |
| POST | `/api/v1/mcp` | JSON-RPC 2.0 (Bearer + scopes) |
| POST | `/action-requests/:id/approve` | human approval (`x-admin: true` in demo) |
| POST | `/action-requests/:id/reject` | human rejection with reason |

### Minimal flow

```bash
# 1) register a public client
curl -s -X POST http://127.0.0.1:8787/oauth/register \
  -H 'content-type: application/json' \
  -d '{"client_name":"local-client","redirect_uris":["http://localhost/cb"]}'

# 2) authorize with PKCE (S256) -> code, then exchange -> access_token + refresh_token
# 3) call MCP
curl -s -X POST http://127.0.0.1:8787/api/v1/mcp \
  -H "authorization: Bearer $ACCESS_TOKEN" -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

## Architecture

```
MCP client (Claude / Cursor / local app)
        │  1. GET /.well-known/oauth-protected-resource
        │  2. POST /oauth/register (public DCR)
        │  3. POST /oauth/authorize (admin consent + PKCE S256)
        │  4. POST /oauth/token (code_verifier -> access 1h + refresh 30d)
        │  5. POST /api/v1/mcp (Bearer, JSON-RPC 2.0)
        ▼
[ src/app.mjs — thin HTTP server ]
        ├── src/oauth.mjs      metadata, DCR, PKCE, tokens, refresh, revocation
        ├── src/mcp.mjs        initialize, tools/list, tools/call, scopes
        ├── src/actions.mjs    ActionRegistry + approval + idempotency + audit
        └── src/store.mjs      in-memory state (clients, codes, tokens, audit)
```

## Tests (`node --test`)

- `metadata + health endpoints`: OAuth discovery + health.
- `OAuth 2.1 flow`: DCR → missing consent (403) → wrong `code_verifier` (400) → replayed code (400) → rotating refresh → old refresh rejected → revocation → 401 with `WWW-Authenticate`.
- `MCP auth, scope filtering, governed actions and idempotency`: 401 without token, `initialize`, `tools/list`, idempotency (`replayed: true`, single effect), `request_review` as `pending`, admin approval, `tasks:read` token limited to `list_tasks`, forbidden call with `-32001`.

## Limits (assumed)

- **In-memory** state: demo only. In production: Postgres, token hashing, idempotency keys in database, append-only audit.
- Admin approval uses `x-admin: true` in the demo: in production, signed admin session + CSRF + RBAC.
- No real email/SMS provider: `request_review` simulates the action to prove the `pending → approved` flow.
- This repository is a **patterns demo** of generic building blocks: it contains **no Zotbond product code or customer data**.

## Links

- Note: *MCP in production: 28 tools, OAuth 2.1 and human approvals* → https://nicolasvirin.com/en/blog/mcp-en-production-27-outils-oauth-2-1
- Engineering notes: https://nicolasvirin.com/en/engineering
- Licence: [MIT](./LICENSE)
