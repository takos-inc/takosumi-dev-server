# Contract boundary

`takosumi-dev-server` is a product-neutral development adapter for Takosumi public wire contracts. It does not own Takosumi specifications or production lifecycle authority; canonical contracts live in [`takos-inc/takosumi`](https://github.com/takos-inc/takosumi).

## Implemented surfaces

| Surface | Routes | Semantics |
| --- | --- | --- |
| Health & Discovery | `GET /healthz`, `GET /.well-known/takosumi`, `GET /v1/capabilities` | Advertises truthful capability flags (`oidc: true`, `interfaces: true`, `stacks: false`, `opentofu_runner: false`) and extensions (`takosumi.interfaces.v1`, `takosumi.dev.fixtures.v1alpha1`). `formAvailability` returns an inline empty descriptor; `/v1/form-availability` is intentionally unimplemented (`501`). |
| OIDC / OAuth 2.0 | `/.well-known/openid-configuration`, `/.well-known/oauth-authorization-server`, `/oauth/jwks`, `/oauth/authorize`, `/oauth/token`, `/oauth/userinfo`, `/oauth/revoke`, `/oauth/introspect` | Seeded principal, automatic loopback approval, mandatory PKCE `S256`, `ES256` ID tokens, deterministic local pairwise `tsub_*` subjects, rotating refresh tokens, and fail-closed `401` + `WWW-Authenticate: Bearer error="invalid_token"` on invalid UserInfo bearers. |
| Workspaces & Apps | `/api/v1/workspaces...`, `/api/v1/apps`, `/api/v1/capsules/:id/members`, `/api/v1/connections`, `/api/v1/usage` | Bounded local fixture ledger, explicit vs. legacy Workspace app ownership projection, and empty connection/usage responses with no inferred credentials or payers. |
| Sources & Capsules | `/api/v1/sources...`, `/api/v1/workspaces/:id/capsules`, `/api/v1/capsules/:id`, `/api/v1/capsules/:id/plan`, `/api/v1/runs/:id...` | Local ledger and side-effect-free `source_sync` / `plan` / `apply` / `approve` simulation. |
| Interfaces & Interface OAuth | `GET/POST /(api/)?v1/interfaces`, `GET/PATCH/DELETE /(api/)?v1/interfaces/:id`, `GET/POST /(api/)?v1/interfaces/:id/bindings`, `GET/DELETE /(api/)?v1/interfaces/:id/bindings/:bindingId`, `POST /(api/)?v1/interfaces/:id/token`, `GET /api/v1/workspaces/:id/ui-surfaces` | `takosumi.dev/v1alpha1` `Interface` and `InterfaceBinding` fixtures. Resolves literal `spec.inputs` into `status.resolvedInputs` and `status.resourceUri` (unresolved `capsule_output` / `resource_output` inputs stay `Pending` unless a dev-extension top-level `resourceUri` is supplied). `PATCH` enforces canonical `UpdateInterfaceRequest` (`name`, `labels`, `spec`) + `ETag` / `If-Match` (`412` on mismatch). `DELETE` performs idempotent retirement (advancing revision once, clearing resolved state, and revoking Ready bindings). Default list omits `Retired` Interfaces unless `includeRetired=true` or `phase=Retired` and supports `workspaceId`, `type`, `phase`, `ownerKind`, `ownerId`, `capsuleId`, `key`, and `permission` filters. `POST .../token` mints 60-second `taksrv_dev_*` invocation tokens verified live on `/oauth/userinfo` and `/oauth/introspect` and isolated from control-plane auth. Launcher `ui-surfaces` supports `capsuleId` filtering for both `interface.ui.surface` (`ui.open`) and legacy `ui.surface` (`open`). |
| Dev fixture helpers | `GET /_dev/subjects`, `POST /_dev/interface-tokens`, `POST /_dev/interface-tokens/revoke`, `PATCH /_dev/interfaces/:id` | Bootstrap-token-only local helpers for resolving local pairwise `ownerSubject` values, minting/revoking fixture-bound `taksrv_dev_*` tokens, and mutating Interface fixture status (`resourceUri`, `resolvedRevision`, `phase`) directly for local testing. |

## Known adapter differences from production Takosumi

- **Error envelope**: Control routes return a flat `{ error, message }` JSON envelope (with RFC 9110 `WWW-Authenticate` on `401`), rather than Takosumi Core's nested `{ error: { code, message, requestId } }` envelope.
- **Dev-only Interface extensions**: Top-level `resourceUri` / `key` / `resolvedRevision` fields on `POST /(api/)?v1/interfaces` and `takosumi.interface_key` in `/oauth/userinfo` (emitted only when `metadata.key` or label `takosumi.dev/interface-key` is present) are local fixture extensions not emitted by production Takosumi Accounts.
- **Bounded query subset**: Interface listing requires `workspaceId` and omits cursor pagination and cross-workspace `/api/v1/ui-surfaces` pagination; `/oauth/introspect` does not require confidential client authentication because the dev server exposes public-client PKCE only.

## Intentionally absent

Stacks, Resource Shapes, OpenTofu execution, provider credentials, real Terraform/OpenTofu state, Outputs, install-plan preflight persistence, audit logs, billing, and backup/recovery are intentionally omitted. Unknown `/api/v1/*` and `/v1/*` routes fail explicitly with `501 not_implemented` rather than pretending to succeed.

Tests that require full production control-plane fidelity must run against Takosumi itself. This server exists solely to decouple product protocol integration from production lifecycle authority.
