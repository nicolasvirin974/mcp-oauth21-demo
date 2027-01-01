[English](./README.md) · **Français**

# MCP + OAuth 2.1 — démo (Node, zéro dépendance)

[![CI](https://github.com/nicolasvirin974/mcp-oauth21-demo/actions/workflows/ci.yml/badge.svg)](https://github.com/nicolasvirin974/mcp-oauth21-demo/actions/workflows/ci.yml)

> Serveur **MCP privé** avec **OAuth 2.1** (DCR, PKCE S256, consentement admin, refresh rotatif, révocation) et un **Action Gateway** gouverné : approbation humaine, idempotence, audit.
> Auteur : [Nicolas Virin](https://nicolasvirin.com/a-propos) · Notes : [nicolasvirin.com/engineering](https://nicolasvirin.com/engineering)

Implémentation de référence **exécutable** en Node.js ≥ 20, **sans aucune dépendance runtime**. Les patterns se transposent 1:1 en Laravel/PHP ou TypeScript sur Workers.

## Ce que ce dépôt démontre

- **Découverte OAuth** : `/.well-known/oauth-protected-resource` + `/.well-known/oauth-authorization-server` ; `WWW-Authenticate` avec `resource_metadata` sur 401.
- **Enregistrement dynamique de client (DCR)** public + **PKCE S256** (pas de secret client).
- **Consentement admin** : scopes = abilities du workspace ; sans `approved: true`, pas de code.
- **Tokens courts** (1 h), **refresh rotatif** (30 j, l'ancien est invalidé), **révocation** immédiate.
- **MCP JSON-RPC 2.0** : `initialize`, `tools/list`, `tools/call` (batch supporté), filtrage des outils par scope, erreur `-32001` si scope insuffisant.
- **Action Gateway** : `create_task` (risque faible, auto) · `request_review` (action engageante → `pending`, approbation humaine requise) ; **idempotence par clé** ; **audit** de chaque événement.

## Démarrage rapide

```bash
npm test        # 3 tests, 0 dépendance (node --test)
npm start       # http://127.0.0.1:8787
```

### Routes

| Méthode | Route | Rôle |
|---|---|---|
| GET | `/.well-known/oauth-protected-resource` | métadonnées ressource + authorization server |
| GET | `/.well-known/oauth-authorization-server` | métadonnées serveur OAuth |
| POST | `/oauth/register` | DCR public client |
| POST | `/oauth/authorize` | consentement admin (scopes + PKCE S256) |
| POST | `/oauth/token` | échange code (PKCE) + refresh rotatif |
| POST | `/oauth/revoke` | révocation token |
| POST | `/api/v1/mcp` | JSON-RPC 2.0 (Bearer + scopes) |
| POST | `/action-requests/:id/approve` | approbation humaine (`x-admin: true` en demo) |
| POST | `/action-requests/:id/reject` | rejet humain avec raison |

### Parcours minimal

```bash
# 1) enregistrer un client public
curl -s -X POST http://127.0.0.1:8787/oauth/register \
  -H 'content-type: application/json' \
  -d '{"client_name":"local-client","redirect_uris":["http://localhost/cb"]}'

# 2) autoriser avec PKCE (S256) -> code, puis échanger -> access_token + refresh_token
# 3) appeler MCP
curl -s -X POST http://127.0.0.1:8787/api/v1/mcp \
  -H "authorization: Bearer $ACCESS_TOKEN" -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

## Architecture

```
Client MCP (Claude / Cursor / app locale)
        │  1. GET /.well-known/oauth-protected-resource
        │  2. POST /oauth/register (DCR public)
        │  3. POST /oauth/authorize (consentement admin + PKCE S256)
        │  4. POST /oauth/token (code_verifier -> access 1h + refresh 30j)
        │  5. POST /api/v1/mcp (Bearer, JSON-RPC 2.0)
        ▼
[ src/app.mjs — serveur HTTP mince ]
        ├── src/oauth.mjs      métadonnées, DCR, PKCE, tokens, refresh, révocation
        ├── src/mcp.mjs        initialize, tools/list, tools/call, scopes
        ├── src/actions.mjs    ActionRegistry + approbation + idempotence + audit
        └── src/store.mjs      état en mémoire (clients, codes, tokens, audit)
```

## Tests (`node --test`)

- `metadata + health endpoints` : découverte OAuth + health.
- `OAuth 2.1 flow` : DCR → consentement manquant (403) → mauvais `code_verifier` (400) → code rejoué (400) → refresh rotatif → ancien refresh refusé → révocation → 401 avec `WWW-Authenticate`.
- `MCP auth, scope filtering, governed actions and idempotency` : 401 sans token, `initialize`, `tools/list`, idempotence (`replayed: true`, un seul effet), `request_review` en `pending`, approbation admin, token `tasks:read` limité à `list_tasks`, appel interdit en `-32001`.

## Limites (assumées)

- État **en mémoire** : démonstration, pas de persistance. En production : Postgres, hachage des tokens, clés d'idempotence en base, audit append-only.
- L'approbation admin utilise `x-admin: true` en demo : en production, session admin signée + CSRF + RBAC.
- Pas de fournisseur email/SMS réel : `request_review` simule l'action pour prouver le flux `pending → approved`.
- Ce dépôt est une **démo de patterns** génériques : il ne contient **aucun code produit ni donnée client** Zotbond.

## Liens

- Note : *MCP en production : 28 outils, OAuth 2.1 et approbations humaines* → https://nicolasvirin.com/blog/mcp-en-production-27-outils-oauth-2-1
- Notes d'ingénierie : https://nicolasvirin.com/engineering
- Licence : [MIT](./LICENSE)
