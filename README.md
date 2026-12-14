# takosumi-dev-server

Product-neutral loopback development server for Takosumi public wire contracts. Develop and integration-test Capsules, web applications, mobile clients, and Streamable-HTTP MCP (`2025-11-25`) servers completely offline without running a production control plane.

## What this server provides

- **OIDC & OAuth 2.0**: Discovery (`/.well-known/openid-configuration` and RFC 8414 `/.well-known/oauth-authorization-server`), Authorization Code + mandatory PKCE (`S256`), ES256 JWKS (`/oauth/jwks`), rotating refresh tokens, pairwise subjects (`tsub_*`), `/oauth/userinfo`, `/oauth/revoke`, and `/oauth/introspect`
- **Local v2.6 owner-subject helper**: Deterministic development pairwise subject lookup (`GET /_dev/subjects`) for consistent local `OIDC_OWNER_SUB` (`takosumi.com/v2.6` `ownerSubject` delivery) wiring — reproduces local subject consistency rather than production-equivalent Accounts hashes
- **Workspace, Source, Capsule & App fixtures**: Bounded in-memory or JSON-persisted fixture ledger with no-infrastructure plan/apply simulation and explicit vs. legacy app ownership projection
- **Canonical Interfaces & Interface OAuth (`taksrv_dev_*`)**: `Interface` and `InterfaceBinding` fixtures (`/v1/interfaces...` and `/api/v1/interfaces...`) with literal `spec.inputs` resolution, ETag / `If-Match` conditional updates and idempotent retirement, short-lived opaque `taksrv_dev_*` invocation tokens verified live through `GET /oauth/userinfo` and `POST /oauth/introspect`, plus fail-closed revocation, expiry, and revision-drift invalidation
- **Local MCP (`2025-11-25`) + RFC 9728 smoke checker**: Built-in `mcp-smoke` CLI verifying Protected Resource Metadata (path-inserted and origin-root), Interface OAuth verification, full Streamable-HTTP JSON/SSE lifecycle (`initialize` -> `notifications/initialized` -> `tools/list`, forwarding `MCP-Session-Id`), and post-revocation HTTP `401` rejection

## What this server does NOT provide

- OpenTofu execution, provider credentials, or production Resource lifecycle authority
- Audit logs, billing/usage ledgers, or backup/recovery evidence
- A replacement for Takosumi OSS or Takosumi Hosted

Discovery honestly advertises `stacks: false`, `opentofu_runner: false`, and `interfaces: true`. Simulation routes never provision real infrastructure.

## Quick start

```bash
bun install
bun run dev
```

By default, the server binds strictly to loopback at `http://127.0.0.1:8792`:

```text
OIDC issuer:     http://127.0.0.1:8792
API base:        http://127.0.0.1:8792/api/v1
Bootstrap token: takosumi-dev-token
Seeded user:     developer@local.test (sub: tsub_local)
Default Space:   ws_local
```

### Connecting a local Takosumi v2.6 app (OIDC PKCE)

`/oauth/authorize` auto-approves the seeded principal for loopback redirect URIs (`localhost`, `*.localhost`, `127.0.0.1`, `::1`). PKCE `S256` is mandatory; public clients require no client secret.

Resolve the deterministic local development subject (`OIDC_OWNER_SUB`) for your `OIDC_CLIENT_ID` (this helper computes the exact `sub` this dev server emits for that `client_id`, not production Accounts hashes):

```bash
curl -sS -H 'Authorization: Bearer takosumi-dev-token' \
  'http://127.0.0.1:8792/_dev/subjects?clientId=sample-app-local'
```

Point your local app at the dev server:

```bash
OIDC_ISSUER_URL=http://127.0.0.1:8792 \
OIDC_CLIENT_ID=sample-app-local \
OIDC_OWNER_SUB=tsub_... \
OIDC_REDIRECT_URI=http://127.0.0.1:8787/api/auth/callback \
APP_WORKSPACE_ID=ws_local \
APP_CAPSULE_ID=cap_sample_01 \
bun run dev
```

### Testing a local `mcp.server` (`2025-11-25`) with Interface OAuth (`taksrv_dev_*`)

1. Register a `mcp.server` Interface fixture using canonical literal `spec.inputs` (or pre-seed both Interface and Binding in `TAKOSUMI_DEV_STATE_FILE` — see [docs/fixtures.md](docs/fixtures.md)). You may also pass a top-level `resourceUri` field as a development fixture convenience when overriding unresolved output inputs:

```bash
OWNER_SUB=$(curl -sS -H 'Authorization: Bearer takosumi-dev-token' \
  'http://127.0.0.1:8792/_dev/subjects?clientId=sample-app-local' | jq -r '.pairwiseSubject')

IFACE_ID=$(curl -sS -X POST http://127.0.0.1:8792/api/v1/interfaces \
  -H 'Authorization: Bearer takosumi-dev-token' \
  -H 'Content-Type: application/json' \
  -d '{
    "workspaceId": "ws_local",
    "name": "sample-app.mcp",
    "key": "mcp",
    "ownerRef": { "kind": "Capsule", "id": "cap_sample_01" },
    "spec": {
      "type": "mcp.server",
      "version": "2025-11-25",
      "document": { "transport": "streamable-http" },
      "inputs": {
        "endpoint": { "source": "literal", "value": "http://127.0.0.1:8787/mcp" }
      },
      "access": { "visibility": "workspace", "resourceUriInput": "endpoint" }
    }
  }' | jq -r '.metadata.id')

curl -sS -X POST "http://127.0.0.1:8792/api/v1/interfaces/${IFACE_ID}/bindings" \
  -H 'Authorization: Bearer takosumi-dev-token' \
  -H 'Content-Type: application/json' \
  -d "{
    \"subjectRef\": { \"kind\": \"Principal\", \"id\": \"${OWNER_SUB}\" },
    \"permissions\": [\"mcp.invoke\"],
    \"delivery\": { \"type\": \"oauth2\" }
  }"
```

2. Run the built-in MCP (`2025-11-25`) + RFC 9728 smoke check:

```bash
bun run mcp:smoke -- \
  --mcp-url http://127.0.0.1:8787/mcp \
  --workspace-id ws_local \
  --capsule-id cap_sample_01 \
  --interface-key mcp \
  --client-id sample-app-local
```

Or mint, inspect, invoke (full Streamable-HTTP lifecycle), and revoke a `taksrv_dev_*` token manually with `curl`:

```bash
# Mint a short-lived Interface OAuth token bound to the registered fixture
TOKEN=$(curl -sS -X POST http://127.0.0.1:8792/_dev/interface-tokens \
  -H 'Authorization: Bearer takosumi-dev-token' \
  -H 'Content-Type: application/json' \
  -d '{
    "workspaceId": "ws_local",
    "capsuleId": "cap_sample_01",
    "interfaceKey": "mcp",
    "aud": "http://127.0.0.1:8787/mcp",
    "scope": "mcp.invoke",
    "clientId": "sample-app-local"
  }' | jq -r '.access_token')

# Inspect the exact claims your MCP resource server receives from /oauth/userinfo
curl -sS -H "Authorization: Bearer ${TOKEN}" \
  http://127.0.0.1:8792/oauth/userinfo

# Initialize MCP 2025-11-25 (include Accept for both JSON and SSE; capture MCP-Session-Id if stateful)
curl -sS -D - -X POST http://127.0.0.1:8787/mcp \
  -H "Authorization: Bearer ${TOKEN}" \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -H 'MCP-Protocol-Version: 2025-11-25' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"curl","version":"1.0.0"}}}'

# Send notifications/initialized (pass -H "MCP-Session-Id: <id>" if initialize returned one)
curl -sS -X POST http://127.0.0.1:8787/mcp \
  -H "Authorization: Bearer ${TOKEN}" \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -H 'MCP-Protocol-Version: 2025-11-25' \
  -d '{"jsonrpc":"2.0","method":"notifications/initialized"}'

# List tools
curl -sS -X POST http://127.0.0.1:8787/mcp \
  -H "Authorization: Bearer ${TOKEN}" \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -H 'MCP-Protocol-Version: 2025-11-25' \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/list"}'

# Revoke and verify fail-closed 401 + WWW-Authenticate: Bearer error="invalid_token"
curl -sS -X POST http://127.0.0.1:8792/_dev/interface-tokens/revoke \
  -H 'Authorization: Bearer takosumi-dev-token' \
  -H 'Content-Type: application/json' \
  -d "{\"token\":\"${TOKEN}\"}"

curl -i -sS -H "Authorization: Bearer ${TOKEN}" \
  http://127.0.0.1:8792/oauth/userinfo
```

Canonical runtime callers can also mint `taksrv_dev_*` tokens through `POST /v1/interfaces/:id/token` (or `POST /api/v1/interfaces/:id/token`) using an interactive OIDC access token; those tokens expire in 60 seconds, issue no refresh token, and verify against `/oauth/userinfo` and `/oauth/introspect`.

### `/oauth/userinfo` claim shape for `taksrv_dev_*`

Valid Interface OAuth tokens return HTTP `200` (`Cache-Control: no-store`, `Pragma: no-cache`):

```json
{
  "sub": "tsub_...",
  "aud": "http://127.0.0.1:8787/mcp",
  "scope": "mcp.invoke",
  "token_use": "interface_oauth",
  "takosumi": {
    "workspace_id": "ws_local",
    "capsule_id": "cap_sample_01",
    "interface_id": "ifc_...",
    "interface_binding_id": "ifb_...",
    "interface_resolved_revision": 1
  }
}
```

- `capsule_id` is included only for Capsule-owned Interfaces (matching canonical Takosumi Accounts).
- **Optional dev-adapter extension**: when an Interface fixture explicitly declares `metadata.key` (or label `takosumi.dev/interface-key`), the dev server also includes `takosumi.interface_key` for fixture traceability. Production Takosumi Accounts does not emit `interface_key`; omit `key` when you need a byte-exact production UserInfo fixture.
- Unknown, expired, revoked, binding-revoked, retired, or revision-drifted tokens fail closed with HTTP `401 Unauthorized` and `WWW-Authenticate: Bearer error="invalid_token"`.
- `taksrv_dev_*` tokens are audience-bound invocation credentials and are rejected (`401`) on all `/api/v1/*`, `/v1/*`, and `/_dev/*` control routes.

## Fixture persistence

State is ephemeral in memory by default. Set `TAKOSUMI_DEV_STATE_FILE` to load and persist JSON fixtures across restarts (raw bearer tokens are never written to disk):

```bash
TAKOSUMI_DEV_STATE_FILE=.takosumi-dev-server/state.json bun run dev
```

See [docs/fixtures.md](docs/fixtures.md) for the complete fixture schema. Product-specific behavior belongs in fixtures, never in product-name branches inside the server.

## Loopback security boundary

By default, the server enforces:

- Loopback-only bind host (`127.0.0.1`, `localhost`, `::1`) and server origin
- Loopback-only OAuth `redirect_uri` and CORS origins
- Loopback-only plaintext `http://` Interface OAuth audiences (`https://` is accepted for virtual/in-process tests)
- Loopback-only `mcp-smoke` targets

To expose the server on a private LAN or container network, explicitly set `TAKOSUMI_DEV_ALLOW_NON_LOOPBACK=1`, a `TAKOSUMI_DEV_TOKEN` of at least 32 characters, and exact `TAKOSUMI_DEV_ALLOWED_REDIRECTS` / `TAKOSUMI_DEV_ALLOWED_ORIGINS` allowlists. Never expose this development issuer to the public internet or treat it as a production identity authority.

## Verification

Run the complete local quality gate (format check, TypeScript type-check, test suite, and bundle build):

```bash
bun run check
```

## Contract ownership

Takosumi public wire contracts are owned by [`takos-inc/takosumi`](https://github.com/takos-inc/takosumi). This repository is a product-neutral development adapter, not a contract owner. Implemented surfaces and intentional omissions are documented in [docs/contract-boundary.md](docs/contract-boundary.md).
