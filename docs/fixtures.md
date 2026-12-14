# Fixtures

When `TAKOSUMI_DEV_STATE_FILE` is set, `takosumi-dev-server` reads and writes a JSON document. An empty object `{}` is a valid minimal fixture and uses the seeded local developer principal (`tsub_local`) and default Workspace (`ws_local`):

```json
{}
```

All supported top-level collections:

- `principals`: array of `DevPrincipal` (omitted falls back to the seeded local developer principal; explicitly passing `[]` is rejected on load)
- `workspaces`: array of `DevWorkspace` (omitted falls back to `ws_local`)
- `memberships`: map of `workspaceId` -> array of subject IDs (omitted falls back to `{ "ws_local": ["tsub_local"] }`)
- `workspaceMembers`: optional array of `DevWorkspaceMember` (defaults to `[]`)
- `sources`, `capsules`, `capsuleMembers`, `runs`, `interfaces`, `bindings`: optional arrays (default to `[]`)

`Interface` and `InterfaceBinding` records follow the canonical `takosumi.dev/v1alpha1` shape. Raw bearer tokens (`taksrv_dev_*`, OIDC access/refresh tokens) are ephemeral in memory and are never persisted to the fixture file.

Product differences must be expressed in fixture data; never add product-name branches to the server.

## App and Workspace ownership

- `memberships` maps `workspaceId` to subject IDs for legacy Workspace visibility only; membership alone does not grant app management access.
- A Workspace's `ownerUserId` is projected as the `owner` of legacy Workspace-scoped apps.
- To represent an active legacy Workspace administrator as an app `member`, declare an explicit `workspaceMembers` record alongside `memberships`:

```json
{
  "workspaceMembers": [
    {
      "workspaceId": "ws_local",
      "accountId": "tsub_admin",
      "roles": ["admin"],
      "status": "active"
    }
  ]
}
```

`workspaceMembers[].roles` accepts `owner`, `admin`, `member`, and `viewer`; `status` accepts `active` and `invited`. Only `active` `owner` or `admin` records become legacy app members. `member`, `viewer`, `invited`, and role-less memberships receive no app management access and are excluded from app member listings.

For workspace-less or explicitly owned Capsules, set `ownerAccountId` on the Capsule and declare `capsuleMembers` entries (`{ "capsuleId": "cap_example", "accountId": "tsub_member", "status": "active" }`). When `ownerAccountId` is present on a Capsule, explicit app membership is authoritative and legacy Workspace roles do not override it.

## App lifecycle projection (`GET /api/v1/apps`)

`GET /api/v1/apps` projects Capsule fixture status into public app state and primary action without guessing unmodeled screens or in-flight operations:

| Capsule fixture condition | `state` | `primaryAction` |
| --- | --- | --- |
| `status: "disabled"` | `stopped` | `none` |
| `status: "error"` | `needs_attention` | `retry` |
| `currentStateGeneration: 0` | `installing` | `none` |
| Applied (`currentStateGeneration > 0`) | `installed` | `view_resources` |
| `status: "destroyed"` | Excluded from list | — |

`GET /api/v1/connections` always returns `{ "connections": [] }` and `GET /api/v1/usage` always returns `{ "usageEvents": [] }`.

## Takosumi v2.6 `mcp.server` (`2025-11-25`) Interface fixture example

A complete product-neutral fixture for testing a local Capsule's Streamable-HTTP MCP endpoint with Interface OAuth (`taksrv_dev_*` + `/oauth/userinfo`):

```json
{
  "principals": [
    {
      "sub": "tsub_local",
      "email": "developer@local.test",
      "name": "Local Developer"
    }
  ],
  "workspaces": [
    {
      "id": "ws_local",
      "handle": "local",
      "displayName": "Local Workspace",
      "type": "personal",
      "ownerUserId": "tsub_local",
      "createdAt": "2026-01-01T00:00:00.000Z",
      "updatedAt": "2026-01-01T00:00:00.000Z"
    }
  ],
  "memberships": {
    "ws_local": ["tsub_local"]
  },
  "capsules": [
    {
      "id": "cap_sample_01",
      "workspaceId": "ws_local",
      "projectId": "prj_default_ws_local",
      "name": "Sample App",
      "slug": "sample-app",
      "sourceId": "src_sample",
      "installConfigId": "default",
      "environment": "dev",
      "currentStateGeneration": 1,
      "status": "active",
      "createdAt": "2026-01-01T00:00:00.000Z",
      "updatedAt": "2026-01-01T00:00:00.000Z"
    }
  ],
  "interfaces": [
    {
      "apiVersion": "takosumi.dev/v1alpha1",
      "kind": "Interface",
      "metadata": {
        "id": "ifc_sample_mcp",
        "workspaceId": "ws_local",
        "name": "sample-app.mcp",
        "key": "mcp",
        "ownerRef": {
          "kind": "Capsule",
          "id": "cap_sample_01"
        },
        "generation": 1,
        "createdAt": "2026-01-01T00:00:00.000Z",
        "updatedAt": "2026-01-01T00:00:00.000Z"
      },
      "spec": {
        "type": "mcp.server",
        "version": "2025-11-25",
        "document": {
          "transport": "streamable-http"
        },
        "inputs": {
          "endpoint": {
            "source": "literal",
            "value": "http://127.0.0.1:8787/mcp"
          }
        },
        "access": {
          "visibility": "workspace",
          "resourceUriInput": "endpoint"
        }
      },
      "status": {
        "phase": "Resolved",
        "observedGeneration": 1,
        "resolvedRevision": 1,
        "resolvedInputs": {
          "endpoint": "http://127.0.0.1:8787/mcp"
        },
        "resourceUri": "http://127.0.0.1:8787/mcp"
      }
    }
  ],
  "bindings": [
    {
      "apiVersion": "takosumi.dev/v1alpha1",
      "kind": "InterfaceBinding",
      "metadata": {
        "id": "ifb_sample_mcp",
        "workspaceId": "ws_local",
        "generation": 1,
        "createdAt": "2026-01-01T00:00:00.000Z",
        "updatedAt": "2026-01-01T00:00:00.000Z"
      },
      "spec": {
        "interfaceId": "ifc_sample_mcp",
        "subjectRef": {
          "kind": "Principal",
          "id": "tsub_pairwise_subject_from_dev_subjects"
        },
        "permissions": ["mcp.invoke"],
        "delivery": {
          "type": "oauth2"
        }
      },
      "status": {
        "phase": "Ready",
        "observedInterfaceRevision": 1
      }
    }
  ]
}
```

Replace `tsub_pairwise_subject_from_dev_subjects` with the `pairwiseSubject` returned by `GET /_dev/subjects?clientId=<your-oidc-client-id>` so interactive OIDC `OIDC_OWNER_SUB` checks and Interface OAuth `/oauth/userinfo` `sub` checks match identically.
