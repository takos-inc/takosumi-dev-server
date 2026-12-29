import { describe, expect, test } from "bun:test";
import { rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { MCP_PROTOCOL_VERSION, parseMcpSmokeArgs, runMcpSmokeCheck } from "../src/mcp-smoke.ts";
import { INTERFACE_OAUTH_TOKEN_PREFIX } from "../src/oidc.ts";
import { createDevServer, type TakosumiDevServer } from "../src/server.ts";
import type { DevInterface, DevInterfaceBinding } from "../src/types.ts";

const origin = "http://127.0.0.1:8792";
const mcpOrigin = "http://127.0.0.1:8787";
const mcpUrl = `${mcpOrigin}/mcp`;
const bootstrapHeaders = { authorization: "Bearer takosumi-dev-token", "content-type": "application/json" };

describe("Takosumi v2.6 OAuth metadata & subject helpers", () => {
  test("serves RFC 8414 oauth-authorization-server metadata matching OIDC discovery", async () => {
    const server = await createDevServer();
    const oidcDoc = await readJson<Record<string, unknown>>(await request(server, "/.well-known/openid-configuration"), 200);
    const oauthDoc = await readJson<Record<string, unknown>>(await request(server, "/.well-known/oauth-authorization-server"), 200);
    expect(oauthDoc).toEqual(oidcDoc);
    expect(oauthDoc.issuer).toBe(origin);
    expect(oauthDoc.userinfo_endpoint).toBe(`${origin}/oauth/userinfo`);
    expect(oauthDoc.code_challenge_methods_supported).toEqual(["S256"]);
  });

  test("resolves deterministic local pairwise subject matching interactive OIDC PKCE login", async () => {
    const server = await createDevServer();
    const clientId = "sample-v26-app";
    const subjectRes = await request(server, `/_dev/subjects?clientId=${encodeURIComponent(clientId)}`, {
      headers: { authorization: bootstrapHeaders.authorization },
    });
    expect(subjectRes.headers.get("cache-control")).toBe("no-store");
    const resolved = await readJson<{ principalSub: string; pairwiseSubject: string }>(subjectRes, 200);
    expect(resolved.principalSub).toBe("tsub_local");
    expect(resolved.pairwiseSubject).toMatch(/^tsub_/u);

    const session = await oauthSession(server, clientId);
    expect(session.subject).toBe(resolved.pairwiseSubject);

    // Non-bootstrap OIDC tokens cannot call /_dev helpers
    const forbidden = await request(server, `/_dev/subjects?clientId=${encodeURIComponent(clientId)}`, {
      headers: { authorization: `Bearer ${session.accessToken}` },
    });
    expect(forbidden.status).toBe(403);
  });

  test("rejects fixtures that explicitly provide an empty principals array", async () => {
    const stateFile = join(process.env.TMPDIR ?? tmpdir(), `tk-dev-empty-principals-${crypto.randomUUID()}.json`);
    await Bun.write(stateFile, JSON.stringify({ principals: [] }));
    try {
      await expect(createDevServer({ stateFile })).rejects.toThrow("at least one principal");
    } finally {
      await rm(stateFile, { force: true });
    }
  });
});

describe("Canonical Interface declarations, updates, retirement & backwards compatibility", () => {
  test("preserves canonical spec.inputs, resolves literal resourceUriInput, and keeps unresolved outputs Pending", async () => {
    const server = await createDevServer();

    const literalRes = await request(server, "/api/v1/interfaces", {
      method: "POST",
      headers: bootstrapHeaders,
      body: JSON.stringify({
        workspaceId: "ws_local",
        name: "literal.mcp",
        ownerRef: { kind: "Capsule", id: "cap_literal" },
        spec: {
          type: "mcp.server",
          version: MCP_PROTOCOL_VERSION,
          document: { transport: "streamable-http" },
          inputs: {
            endpoint: { source: "literal", value: mcpUrl },
          },
          access: { visibility: "workspace", resourceUriInput: "endpoint" },
        },
      }),
    });
    expect(literalRes.headers.get("etag")).toBe('"if-1-1"');
    const literalIface = await readJson<DevInterface>(literalRes, 201);
    expect(literalIface.spec.inputs).toEqual({ endpoint: { source: "literal", value: mcpUrl } });
    expect(literalIface.status).toEqual({
      phase: "Resolved",
      observedGeneration: 1,
      resolvedRevision: 1,
      resolvedInputs: { endpoint: mcpUrl },
      resourceUri: mcpUrl,
    });

    // Unresolved capsule_output stays Pending rather than falsely claiming Resolved
    const outputRes = await request(server, "/api/v1/interfaces", {
      method: "POST",
      headers: bootstrapHeaders,
      body: JSON.stringify({
        workspaceId: "ws_local",
        name: "output-backed.mcp",
        ownerRef: { kind: "Capsule", id: "cap_output" },
        spec: {
          type: "mcp.server",
          version: MCP_PROTOCOL_VERSION,
          document: { transport: "streamable-http" },
          inputs: {
            endpoint: { source: "capsule_output", capsuleId: "cap_output", outputName: "mcp_url" },
          },
          access: { visibility: "workspace", resourceUriInput: "endpoint" },
        },
      }),
    });
    const outputIface = await readJson<DevInterface>(outputRes, 201);
    expect(outputIface.status.phase).toBe("Pending");
    expect(outputIface.status.resourceUri).toBeUndefined();
    expect(outputIface.spec.inputs).toEqual({
      endpoint: { source: "capsule_output", capsuleId: "cap_output", outputName: "mcp_url" },
    });
  });

  test("preserves 100% backwards compatibility for legacy ui.surface query/fragment URLs while enforcing RFC 8707 on OAuth tokens", async () => {
    const server = await createDevServer();
    const session = await oauthSession(server, "legacy-ui-client");

    for (const legacyUri of [
      "https://app.example/view?lang=en",
      "https://app.example/#/home",
      "https://app.example/view",
    ]) {
      const created = await request(server, "/v1/interfaces", {
        method: "POST",
        headers: bootstrapHeaders,
        body: JSON.stringify({
          workspaceId: "ws_local",
          name: "legacy.ui",
          ownerRef: { kind: "Workspace", id: "ws_local" },
          spec: { type: "ui.surface", version: "1", document: {}, access: { visibility: "workspace" } },
          resourceUri: legacyUri,
        }),
      });
      expect({ legacyUri, status: created.status }).toEqual({ legacyUri, status: 201 });
    }

    // Query, fragment, or non-loopback plaintext HTTP URIs are rejected when issuing Interface OAuth tokens
    for (const invalidOAuthUri of [
      "http://external.example/mcp",
      "http://127.0.0.1:8787/mcp?token=1",
      "http://127.0.0.1:8787/mcp#frag",
    ]) {
      const iface = await readJson<DevInterface>(await request(server, "/api/v1/interfaces", {
        method: "POST",
        headers: bootstrapHeaders,
        body: JSON.stringify({
          workspaceId: "ws_local",
          name: "non-oauth-uri.api",
          ownerRef: { kind: "Workspace", id: "ws_local" },
          spec: { type: "http.api", version: "v1", document: {}, access: { visibility: "workspace" } },
          resourceUri: invalidOAuthUri,
        }),
      }), 201);
      await readJson<DevInterfaceBinding>(await request(server, `/api/v1/interfaces/${iface.metadata.id}/bindings`, {
        method: "POST",
        headers: bootstrapHeaders,
        body: JSON.stringify({ subjectRef: { kind: "Principal", id: session.subject }, permissions: ["mcp.invoke"], delivery: { type: "oauth2" } }),
      }), 201);

      const runtimeMint = await request(server, `/api/v1/interfaces/${iface.metadata.id}/token`, {
        method: "POST",
        headers: { authorization: `Bearer ${session.accessToken}`, "content-type": "application/json" },
        body: JSON.stringify({ permission: "mcp.invoke" }),
      });
      expect({ invalidOAuthUri, status: runtimeMint.status }).toEqual({ invalidOAuthUri, status: 400 });

      const devMint = await request(server, "/_dev/interface-tokens", {
        method: "POST",
        headers: bootstrapHeaders,
        body: JSON.stringify({ interfaceId: iface.metadata.id, scope: "mcp.invoke" }),
      });
      expect({ invalidOAuthUri, status: devMint.status }).toEqual({ invalidOAuthUri, status: 400 });
    }
  });

  test("enforces canonical PATCH (name/labels/spec) with ETag/If-Match, GET single binding, and idempotent DELETE retirement", async () => {
    const server = await createDevServer();
    const session = await oauthSession(server, "canonical-crud-client");

    const createRes = await request(server, "/api/v1/interfaces", {
      method: "POST",
      headers: bootstrapHeaders,
      body: JSON.stringify({
        workspaceId: "ws_local",
        name: "calendar.mcp",
        ownerRef: { kind: "Capsule", id: "cap_calendar" },
        spec: {
          type: "mcp.server",
          version: MCP_PROTOCOL_VERSION,
          document: { transport: "streamable-http" },
          inputs: { endpoint: { source: "literal", value: mcpUrl } },
          access: { visibility: "workspace", resourceUriInput: "endpoint" },
        },
      }),
    });
    const etag1 = createRes.headers.get("etag")!;
    const iface = await readJson<DevInterface>(createRes, 201);
    expect(etag1).toBe('"if-1-1"');

    const binding = await readJson<DevInterfaceBinding>(await request(server, `/api/v1/interfaces/${iface.metadata.id}/bindings`, {
      method: "POST",
      headers: bootstrapHeaders,
      body: JSON.stringify({ subjectRef: { kind: "Principal", id: session.subject }, permissions: ["mcp.invoke"], delivery: { type: "oauth2" } }),
    }), 201);

    // Individual Binding GET works on both /v1 and /api/v1
    const gotBinding = await readJson<DevInterfaceBinding>(await request(server, `/v1/interfaces/${iface.metadata.id}/bindings/${binding.metadata.id}?permission=mcp.invoke`, {
      headers: { authorization: `Bearer ${session.accessToken}` },
    }), 200);
    expect(gotBinding.metadata.id).toBe(binding.metadata.id);

    // Missing or stale If-Match returns 412 failed_precondition
    const noMatch = await request(server, `/api/v1/interfaces/${iface.metadata.id}`, {
      method: "PATCH",
      headers: bootstrapHeaders,
      body: JSON.stringify({ name: "calendar-v2.mcp" }),
    });
    expect(noMatch.status).toBe(412);

    // Unknown PATCH fields are rejected with 400
    const badPatch = await request(server, `/api/v1/interfaces/${iface.metadata.id}`, {
      method: "PATCH",
      headers: { ...bootstrapHeaders, "if-match": etag1 },
      body: JSON.stringify({ resolvedRevision: 9 }),
    });
    expect(badPatch.status).toBe(400);

    // Canonical PATCH updates name & labels and advances generation/ETag
    const renameRes = await request(server, `/api/v1/interfaces/${iface.metadata.id}`, {
      method: "PATCH",
      headers: { ...bootstrapHeaders, "if-match": etag1 },
      body: JSON.stringify({ name: "calendar-renamed.mcp", labels: { tier: "local" } }),
    });
    const etag2 = renameRes.headers.get("etag")!;
    const renamed = await readJson<DevInterface>(renameRes, 200);
    expect(renamed.metadata.name).toBe("calendar-renamed.mcp");
    expect(renamed.metadata.labels).toEqual({ tier: "local" });
    expect(renamed.metadata.generation).toBe(2);
    expect(etag2).toBe('"if-2-1"');

    // Reading through /v1 alias reflects the canonical rename
    const fetched = await readJson<DevInterface>(await request(server, `/v1/interfaces/${iface.metadata.id}`, {
      headers: { authorization: bootstrapHeaders.authorization },
    }), 200);
    expect(fetched.metadata.name).toBe("calendar-renamed.mcp");

    // Canonical DELETE requires If-Match, advances revision once, clears resolved fields, revokes bindings, and is idempotent
    expect((await request(server, `/api/v1/interfaces/${iface.metadata.id}`, { method: "DELETE", headers: bootstrapHeaders })).status).toBe(412);

    const retireRes1 = await request(server, `/api/v1/interfaces/${iface.metadata.id}`, {
      method: "DELETE",
      headers: { ...bootstrapHeaders, "if-match": etag2 },
    });
    const retiredEtag = retireRes1.headers.get("etag")!;
    const retired1 = await readJson<DevInterface>(retireRes1, 200);
    expect(retired1.status).toEqual({ phase: "Retired", observedGeneration: 3, resolvedRevision: 2 });
    expect(retired1.status.resourceUri).toBeUndefined();
    expect(retired1.status.resolvedInputs).toBeUndefined();
    expect(retiredEtag).toBe('"if-3-2"');

    // Repeated DELETE is idempotent without advancing generation or revision
    const retireRes2 = await request(server, `/api/v1/interfaces/${iface.metadata.id}`, {
      method: "DELETE",
      headers: { ...bootstrapHeaders, "if-match": retiredEtag },
    });
    const retired2 = await readJson<DevInterface>(retireRes2, 200);
    expect(retired2.metadata.generation).toBe(3);
    expect(retired2.status.resolvedRevision).toBe(2);

    // Binding was reconciled to Revoked upon Interface retirement
    const revokedBinding = await readJson<DevInterfaceBinding>(await request(server, `/api/v1/interfaces/${iface.metadata.id}/bindings/${binding.metadata.id}`, {
      headers: { authorization: bootstrapHeaders.authorization },
    }), 200);
    expect(revokedBinding.status.phase).toBe("Revoked");

    // Retired Interfaces are excluded from ordinary discovery unless includeRetired=true
    const defaultList = await readJson<{ interfaces: DevInterface[] }>(await request(server, "/api/v1/interfaces?workspaceId=ws_local", {
      headers: { authorization: bootstrapHeaders.authorization },
    }), 200);
    expect(defaultList.interfaces).toEqual([]);

    const withRetired = await readJson<{ interfaces: DevInterface[] }>(await request(server, "/api/v1/interfaces?workspaceId=ws_local&includeRetired=true", {
      headers: { authorization: bootstrapHeaders.authorization },
    }), 200);
    expect(withRetired.interfaces.map((entry) => entry.metadata.id)).toEqual([iface.metadata.id]);
  });

  test("enforces atomic ETag CAS across concurrent PATCH/DELETE, reconciles bindings on spec update and dev retirement, and exposes ETag via CORS", async () => {
    const server = await createDevServer();
    const session = await oauthSession(server, "cas-client");

    const createRes = await request(server, "/api/v1/interfaces", {
      method: "POST",
      headers: { ...bootstrapHeaders, origin: "http://localhost:3000" },
      body: JSON.stringify({
        workspaceId: "ws_local",
        name: "atomic.mcp",
        ownerRef: { kind: "Capsule", id: "cap_atomic" },
        spec: {
          type: "mcp.server",
          version: MCP_PROTOCOL_VERSION,
          document: { transport: "streamable-http" },
          inputs: { endpoint: { source: "literal", value: mcpUrl } },
          access: { visibility: "workspace", resourceUriInput: "endpoint" },
        },
      }),
    });
    expect(createRes.headers.get("access-control-expose-headers")).toContain("etag");
    const etag1 = createRes.headers.get("etag")!;
    const iface = await readJson<DevInterface>(createRes, 201);
    const binding = await readJson<DevInterfaceBinding>(await request(server, `/api/v1/interfaces/${iface.metadata.id}/bindings`, {
      method: "POST",
      headers: bootstrapHeaders,
      body: JSON.stringify({ subjectRef: { kind: "Principal", id: session.subject }, permissions: ["mcp.invoke"], delivery: { type: "oauth2" } }),
    }), 201);

    // Concurrent PATCH requests with identical If-Match: exactly one wins (200) and the other fails closed (412)
    const [patchA, patchB] = await Promise.all([
      request(server, `/api/v1/interfaces/${iface.metadata.id}`, {
        method: "PATCH",
        headers: { ...bootstrapHeaders, "if-match": etag1 },
        body: JSON.stringify({
          spec: {
            type: "mcp.server",
            version: MCP_PROTOCOL_VERSION,
            document: { v: "A" },
            inputs: { endpoint: { source: "literal", value: mcpUrl } },
            access: { visibility: "workspace", resourceUriInput: "endpoint" },
          },
        }),
      }),
      request(server, `/api/v1/interfaces/${iface.metadata.id}`, {
        method: "PATCH",
        headers: { ...bootstrapHeaders, "if-match": etag1 },
        body: JSON.stringify({
          spec: {
            type: "mcp.server",
            version: MCP_PROTOCOL_VERSION,
            document: { v: "B" },
            inputs: { endpoint: { source: "literal", value: mcpUrl } },
            access: { visibility: "workspace", resourceUriInput: "endpoint" },
          },
        }),
      }),
    ]);
    expect([patchA.status, patchB.status].sort((a, b) => a - b)).toEqual([200, 412]);
    const winnerRes = patchA.status === 200 ? patchA : patchB;
    const etag2 = winnerRes.headers.get("etag")!;
    const winner = await readJson<DevInterface>(winnerRes, 200);
    expect(winner.status.resolvedRevision).toBe(2);

    // Binding observedInterfaceRevision was reconciled to revision 2
    const reconciledBinding = await readJson<DevInterfaceBinding>(await request(server, `/api/v1/interfaces/${iface.metadata.id}/bindings/${binding.metadata.id}`, {
      headers: { authorization: bootstrapHeaders.authorization },
    }), 200);
    expect(reconciledBinding.status).toEqual({ phase: "Ready", observedInterfaceRevision: 2 });

    // Concurrent PATCH vs DELETE: cannot resurrect a retired Interface
    const [racePatch, raceDelete] = await Promise.all([
      request(server, `/api/v1/interfaces/${iface.metadata.id}`, {
        method: "PATCH",
        headers: { ...bootstrapHeaders, "if-match": etag2 },
        body: JSON.stringify({ name: "should-not-resurrect.mcp" }),
      }),
      request(server, `/api/v1/interfaces/${iface.metadata.id}`, {
        method: "DELETE",
        headers: { ...bootstrapHeaders, "if-match": etag2 },
      }),
    ]);
    expect([racePatch.status, raceDelete.status].sort((a, b) => a - b)).toEqual([200, 412]);
    const afterRace = await readJson<DevInterface>(await request(server, `/api/v1/interfaces/${iface.metadata.id}`, {
      headers: { authorization: bootstrapHeaders.authorization },
    }), 200);
    if (raceDelete.status === 200) {
      expect(afterRace.status.phase).toBe("Retired");
      expect(afterRace.metadata.name).toBe("atomic.mcp");
    }

    // Dev retirement via PATCH /_dev/interfaces/:id also reconciles Ready bindings to Revoked
    const iface2 = await readJson<DevInterface>(await request(server, "/api/v1/interfaces", {
      method: "POST",
      headers: bootstrapHeaders,
      body: JSON.stringify({
        workspaceId: "ws_local",
        name: "dev-retire.mcp",
        ownerRef: { kind: "Workspace", id: "ws_local" },
        spec: { type: "mcp.server", version: MCP_PROTOCOL_VERSION, document: {}, access: { visibility: "workspace" } },
        resourceUri: mcpUrl,
      }),
    }), 201);
    const binding2 = await readJson<DevInterfaceBinding>(await request(server, `/api/v1/interfaces/${iface2.metadata.id}/bindings`, {
      method: "POST",
      headers: bootstrapHeaders,
      body: JSON.stringify({ subjectRef: { kind: "Principal", id: session.subject }, permissions: ["mcp.invoke"], delivery: { type: "oauth2" } }),
    }), 201);
    await readJson<DevInterface>(await request(server, `/_dev/interfaces/${iface2.metadata.id}`, {
      method: "PATCH",
      headers: bootstrapHeaders,
      body: JSON.stringify({ phase: "Retired" }),
    }), 200);
    const devRetiredBinding = await readJson<DevInterfaceBinding>(await request(server, `/api/v1/interfaces/${iface2.metadata.id}/bindings/${binding2.metadata.id}`, {
      headers: { authorization: bootstrapHeaders.authorization },
    }), 200);
    expect(devRetiredBinding.status.phase).toBe("Revoked");

    // Stale dev PATCH cannot restore a retired Interface and honors If-Match when supplied
    expect((await request(server, `/_dev/interfaces/${iface2.metadata.id}`, {
      method: "PATCH",
      headers: bootstrapHeaders,
      body: JSON.stringify({ phase: "Resolved" }),
    })).status).toBe(409);
    expect((await request(server, `/_dev/interfaces/${iface2.metadata.id}`, {
      method: "PATCH",
      headers: { ...bootstrapHeaders, "if-match": '"if-1-1"' },
      body: JSON.stringify({ resolvedRevision: 5 }),
    })).status).toBe(412);

    // Concurrent binding creation vs retirement never leaves a Ready binding on a retired Interface
    const iface3Res = await request(server, "/api/v1/interfaces", {
      method: "POST",
      headers: bootstrapHeaders,
      body: JSON.stringify({
        workspaceId: "ws_local",
        name: "race-bind.mcp",
        ownerRef: { kind: "Workspace", id: "ws_local" },
        spec: { type: "mcp.server", version: MCP_PROTOCOL_VERSION, document: {}, access: { visibility: "workspace" } },
        resourceUri: mcpUrl,
      }),
    });
    const etag3 = iface3Res.headers.get("etag")!;
    const iface3 = await readJson<DevInterface>(iface3Res, 201);
    await Promise.all([
      request(server, `/api/v1/interfaces/${iface3.metadata.id}/bindings`, {
        method: "POST",
        headers: bootstrapHeaders,
        body: JSON.stringify({ subjectRef: { kind: "Principal", id: session.subject }, permissions: ["mcp.invoke"], delivery: { type: "oauth2" } }),
      }),
      request(server, `/api/v1/interfaces/${iface3.metadata.id}`, {
        method: "DELETE",
        headers: { ...bootstrapHeaders, "if-match": etag3 },
      }),
    ]);
    const listAfterRace = await readJson<{ bindings: DevInterfaceBinding[] }>(await request(server, `/api/v1/interfaces/${iface3.metadata.id}/bindings`, {
      headers: { authorization: bootstrapHeaders.authorization },
    }), 200);
    expect(listAfterRace.bindings).toEqual([]);
  });

  test("enforces permission and Ready Principal binding on runtime OIDC Interface list and get reads", async () => {
    const server = await createDevServer();
    const session = await oauthSession(server, "runtime-iface-reader");

    const createIface = async (name: string, visibility: "private" | "workspace" | "public"): Promise<DevInterface> =>
      await readJson<DevInterface>(await request(server, "/api/v1/interfaces", {
        method: "POST",
        headers: bootstrapHeaders,
        body: JSON.stringify({
          workspaceId: "ws_local",
          name,
          ownerRef: { kind: "Workspace", id: "ws_local" },
          spec: { type: "http.api", version: "v1", document: { name }, access: { visibility } },
          resourceUri: "https://api.local.test",
        }),
      }), 201);

    const boundPrivate = await createIface("bound-private.api", "private");
    const unboundPrivate = await createIface("unbound-private.api", "private");
    const unboundWorkspace = await createIface("unbound-workspace.api", "workspace");
    const unboundPublic = await createIface("unbound-public.api", "public");
    const serviceAccountBound = await createIface("sa-bound.api", "private");
    const retiredBound = await createIface("retired-bound.api", "private");

    await readJson<DevInterfaceBinding>(await request(server, `/api/v1/interfaces/${boundPrivate.metadata.id}/bindings`, {
      method: "POST",
      headers: bootstrapHeaders,
      body: JSON.stringify({ subjectRef: { kind: "Principal", id: session.subject }, permissions: ["invoke"], delivery: { type: "oauth2" } }),
    }), 201);
    const serviceAccountBinding = await readJson<DevInterfaceBinding>(await request(server, `/api/v1/interfaces/${serviceAccountBound.metadata.id}/bindings`, {
      method: "POST",
      headers: bootstrapHeaders,
      body: JSON.stringify({ subjectRef: { kind: "ServiceAccount", id: session.subject }, permissions: ["invoke"], delivery: { type: "oauth2" } }),
    }), 201);
    const otherPrincipalBinding = await readJson<DevInterfaceBinding>(await request(server, `/api/v1/interfaces/${boundPrivate.metadata.id}/bindings`, {
      method: "POST",
      headers: bootstrapHeaders,
      body: JSON.stringify({ subjectRef: { kind: "Principal", id: "tsub_other" }, permissions: ["invoke"], delivery: { type: "oauth2" } }),
    }), 201);
    await readJson<DevInterfaceBinding>(await request(server, `/api/v1/interfaces/${retiredBound.metadata.id}/bindings`, {
      method: "POST",
      headers: bootstrapHeaders,
      body: JSON.stringify({ subjectRef: { kind: "Principal", id: session.subject }, permissions: ["invoke"], delivery: { type: "oauth2" } }),
    }), 201);
    const retiredGet = await request(server, `/api/v1/interfaces/${retiredBound.metadata.id}`, {
      headers: { authorization: bootstrapHeaders.authorization },
    });
    await readJson<DevInterface>(await request(server, `/api/v1/interfaces/${retiredBound.metadata.id}`, {
      method: "DELETE",
      headers: { ...bootstrapHeaders, "if-match": retiredGet.headers.get("etag")! },
    }), 200);

    const runtimeHeaders = { authorization: `Bearer ${session.accessToken}` };
    const foreignWorkspace = await server.store.createWorkspace("tsub_other", { handle: "foreign", displayName: "Foreign Workspace" });
    const foreignInterface: DevInterface = {
      ...boundPrivate,
      metadata: { ...boundPrivate.metadata, id: "ifc_foreign", workspaceId: foreignWorkspace.id },
    };
    await server.store.createInterface(foreignInterface);
    await server.store.createBinding({
      ...server.store.listBindings(boundPrivate.metadata.id)[0]!,
      metadata: { ...server.store.listBindings(boundPrivate.metadata.id)[0]!.metadata, id: "ifb_foreign", workspaceId: foreignWorkspace.id },
      spec: { ...server.store.listBindings(boundPrivate.metadata.id)[0]!.spec, interfaceId: foreignInterface.metadata.id },
    });

    // Runtime OIDC list and get require a valid permission query parameter
    for (const path of [
      "/api/v1/interfaces?workspaceId=ws_local",
      "/v1/interfaces?workspaceId=ws_local&permission=bad%20perm",
      "/v1/interfaces?workspaceId=ws_local&permission=invoke&permission=other",
      `/api/v1/interfaces/${boundPrivate.metadata.id}`,
      `/v1/interfaces/${unboundPrivate.metadata.id}`,
      `/api/v1/interfaces/${boundPrivate.metadata.id}?permission=bad%20perm`,
      `/api/v1/interfaces/${boundPrivate.metadata.id}?permission=invoke&permission=other`,
    ]) {
      const res = await request(server, path, { headers: runtimeHeaders });
      expect({ path, status: res.status }).toEqual({ path, status: 400 });
    }

    // Runtime list returns ONLY Interfaces with a Ready Principal binding granting the requested permission
    const listed = await readJson<{ interfaces: DevInterface[] }>(
      await request(server, "/api/v1/interfaces?workspaceId=ws_local&permission=invoke&includeRetired=true", { headers: runtimeHeaders }),
      200,
    );
    expect(listed.interfaces.map((entry) => entry.metadata.id)).toEqual([boundPrivate.metadata.id]);

    // Runtime GET returns 404 (not an ID oracle) for unbound private/workspace/public, wrong permission, non-Principal binding, retired, and missing IDs
    for (const path of [
      `/api/v1/interfaces/${unboundPrivate.metadata.id}?permission=invoke`,
      `/v1/interfaces/${unboundWorkspace.metadata.id}?permission=invoke`,
      `/api/v1/interfaces/${unboundPublic.metadata.id}?permission=invoke`,
      `/api/v1/interfaces/${serviceAccountBound.metadata.id}?permission=invoke`,
      `/api/v1/interfaces/${retiredBound.metadata.id}?permission=invoke`,
      `/api/v1/interfaces/${boundPrivate.metadata.id}?permission=other`,
      "/api/v1/interfaces/ifc_does_not_exist?permission=invoke",
    ]) {
      const res = await request(server, path, { headers: runtimeHeaders });
      expect({ path, status: res.status }).toEqual({ path, status: 404 });
      expect(await res.json()).toEqual(expect.objectContaining({ error: "not_found" }));
    }

    // Positive control: bound runtime OIDC caller can read bound private Interface on both /api/v1 and /v1
    for (const prefix of ["/api/v1", "/v1"]) {
      const gotRes = await request(server, `${prefix}/interfaces/${boundPrivate.metadata.id}?permission=invoke`, { headers: runtimeHeaders });
      expect(gotRes.headers.get("etag")).toBe('"if-1-1"');
      const got = await readJson<DevInterface>(gotRes, 200);
      expect(got.metadata.id).toBe(boundPrivate.metadata.id);

      const bindings = await readJson<{ bindings: DevInterfaceBinding[] }>(await request(server, `${prefix}/interfaces/${boundPrivate.metadata.id}/bindings?permission=invoke`, { headers: runtimeHeaders }), 200);
      expect(bindings.bindings.map((binding) => binding.metadata.id)).toEqual([server.store.listBindings(boundPrivate.metadata.id)[0]!.metadata.id]);
      const item = await readJson<DevInterfaceBinding>(await request(server, `${prefix}/interfaces/${boundPrivate.metadata.id}/bindings/${bindings.bindings[0]!.metadata.id}?permission=invoke`, { headers: runtimeHeaders }), 200);
      expect(item.spec.subjectRef).toEqual({ kind: "Principal", id: session.subject });

      // Child routes use the parent's permission gate and the same non-disclosing 404 for hidden, stale, or missing records.
      for (const path of [
        `${prefix}/interfaces/${boundPrivate.metadata.id}/bindings?permission=other`,
        `${prefix}/interfaces/${boundPrivate.metadata.id}/bindings/${otherPrincipalBinding.metadata.id}?permission=invoke`,
        `${prefix}/interfaces/${serviceAccountBound.metadata.id}/bindings/${serviceAccountBinding.metadata.id}?permission=invoke`,
        `${prefix}/interfaces/${boundPrivate.metadata.id}/bindings/${bindings.bindings[0]!.metadata.id}?permission=other`,
        `${prefix}/interfaces/${boundPrivate.metadata.id}/bindings/ifb_missing?permission=invoke`,
        `${prefix}/interfaces/${retiredBound.metadata.id}/bindings?permission=invoke`,
        `${prefix}/interfaces/${foreignInterface.metadata.id}/bindings?permission=invoke`,
        `${prefix}/interfaces/${foreignInterface.metadata.id}/bindings/ifb_foreign?permission=invoke`,
        `${prefix}/interfaces/ifc_does_not_exist/bindings?permission=invoke`,
        `${prefix}/interfaces/ifc_does_not_exist/bindings/ifb_missing?permission=invoke`,
      ]) {
        const denied = await request(server, path, { headers: runtimeHeaders });
        expect({ path, status: denied.status }).toEqual({ path, status: 404 });
        expect(await denied.json()).toEqual(expect.objectContaining({ error: "not_found" }));
      }
      for (const path of [
        `${prefix}/interfaces/${boundPrivate.metadata.id}/bindings`,
        `${prefix}/interfaces/ifc_does_not_exist/bindings`,
      ]) {
        expect((await request(server, path, { headers: runtimeHeaders })).status).toBe(400);
      }
      for (const [method, path] of [
        ["POST", `${prefix}/interfaces/${boundPrivate.metadata.id}/bindings`],
        ["POST", `${prefix}/interfaces/ifc_does_not_exist/bindings`],
        ["DELETE", `${prefix}/interfaces/${boundPrivate.metadata.id}/bindings/${bindings.bindings[0]!.metadata.id}`],
        ["DELETE", `${prefix}/interfaces/ifc_does_not_exist/bindings/ifb_missing`],
      ] as const) {
        const denied = await request(server, path, { method, headers: runtimeHeaders });
        expect({ method, path, status: denied.status }).toEqual({ method, path, status: 403 });
      }
    }

    // Positive control: bootstrap control-plane caller can list and read all Interfaces including private without permission
    const bootstrapList = await readJson<{ interfaces: DevInterface[] }>(
      await request(server, "/api/v1/interfaces?workspaceId=ws_local", { headers: { authorization: bootstrapHeaders.authorization } }),
      200,
    );
    expect(bootstrapList.interfaces.map((entry) => entry.metadata.id)).toContain(unboundPrivate.metadata.id);
    const bootstrapPrivate = await readJson<DevInterface>(
      await request(server, `/api/v1/interfaces/${unboundPrivate.metadata.id}`, { headers: { authorization: bootstrapHeaders.authorization } }),
      200,
    );
    expect(bootstrapPrivate.metadata.id).toBe(unboundPrivate.metadata.id);
  });
});

describe("Takosumi v2.6 Interface OAuth (taksrv_dev_* + /oauth/userinfo + /oauth/introspect)", () => {
  test("canonical /api/v1/interfaces token minting serves exact /oauth/userinfo and /oauth/introspect claims and isolates control authority", async () => {
    const server = await createDevServer();
    const session = await oauthSession(server, "sample-mcp-client");

    const iface = await readJson<DevInterface>(await request(server, "/api/v1/interfaces", {
      method: "POST",
      headers: bootstrapHeaders,
      body: JSON.stringify({
        workspaceId: "ws_local",
        name: "sample-app.mcp",
        ownerRef: { kind: "Capsule", id: "cap_sample_01" },
        spec: {
          type: "mcp.server",
          version: MCP_PROTOCOL_VERSION,
          document: { transport: "streamable-http" },
          inputs: { endpoint: { source: "literal", value: mcpUrl } },
          access: { visibility: "workspace", resourceUriInput: "endpoint" },
        },
      }),
    }), 201);

    const binding = await readJson<DevInterfaceBinding>(await request(server, `/api/v1/interfaces/${iface.metadata.id}/bindings`, {
      method: "POST",
      headers: bootstrapHeaders,
      body: JSON.stringify({
        subjectRef: { kind: "Principal", id: session.subject },
        permissions: ["mcp.invoke"],
        delivery: { type: "oauth2" },
      }),
    }), 201);

    const tokenRes = await request(server, `/api/v1/interfaces/${iface.metadata.id}/token`, {
      method: "POST",
      headers: { authorization: `Bearer ${session.accessToken}`, "content-type": "application/json" },
      body: JSON.stringify({ permission: "mcp.invoke" }),
    });
    expect(tokenRes.headers.get("cache-control")).toBe("no-store");
    expect(tokenRes.headers.get("pragma")).toBe("no-cache");
    const issued = await readJson<{ access_token: string; token_type: string; expires_in: number; scope: string; resource: string }>(tokenRes, 200);
    expect(issued.access_token.startsWith(INTERFACE_OAUTH_TOKEN_PREFIX)).toBe(true);
    expect(issued).toEqual(expect.objectContaining({
      token_type: "Bearer",
      expires_in: 60,
      scope: "mcp.invoke",
      resource: mcpUrl,
    }));
    expect("refresh_token" in issued).toBe(false);

    // Byte-exact canonical Takosumi Accounts /oauth/userinfo shape (no interface_key when key is omitted)
    const userinfoRes = await request(server, "/oauth/userinfo", {
      headers: { authorization: `Bearer ${issued.access_token}` },
    });
    expect(userinfoRes.headers.get("cache-control")).toBe("no-store");
    expect(userinfoRes.headers.get("pragma")).toBe("no-cache");
    expect(await readJson<Record<string, unknown>>(userinfoRes, 200)).toEqual({
      sub: session.subject,
      aud: mcpUrl,
      scope: "mcp.invoke",
      token_use: "interface_oauth",
      takosumi: {
        workspace_id: "ws_local",
        capsule_id: "cap_sample_01",
        interface_id: iface.metadata.id,
        interface_binding_id: binding.metadata.id,
        interface_resolved_revision: 1,
      },
    });

    // Security invariant: Interface OAuth tokens can NEVER authenticate control-plane or /_dev routes (with WWW-Authenticate on 401)
    for (const path of ["/api/v1/workspaces", "/api/v1/interfaces?workspaceId=ws_local", "/_dev/subjects?clientId=x"]) {
      const denied = await request(server, path, { headers: { authorization: `Bearer ${issued.access_token}` } });
      expect({ path, status: denied.status, challenge: denied.headers.get("www-authenticate") }).toEqual({
        path,
        status: 401,
        challenge: 'Bearer error="invalid_token"',
      });
    }
  });

  test("independently verifies /oauth/introspect first across active, wrong-resource, expired, revoked, binding-revoked, drifted, and retired lifecycles", async () => {
    let clock = 1_770_000_000_000;
    const server = await createDevServer({ now: () => clock });
    const session = await oauthSession(server, "introspect-first-client");

    const ifaceRes = await request(server, "/api/v1/interfaces", {
      method: "POST",
      headers: bootstrapHeaders,
      body: JSON.stringify({
        workspaceId: "ws_local",
        name: "introspect.mcp",
        ownerRef: { kind: "Capsule", id: "cap_introspect" },
        spec: {
          type: "mcp.server",
          version: MCP_PROTOCOL_VERSION,
          document: { transport: "streamable-http" },
          inputs: { endpoint: { source: "literal", value: mcpUrl } },
          access: { visibility: "workspace", resourceUriInput: "endpoint" },
        },
      }),
    });
    const iface = await readJson<DevInterface>(ifaceRes, 201);
    const binding = await readJson<DevInterfaceBinding>(await request(server, `/api/v1/interfaces/${iface.metadata.id}/bindings`, {
      method: "POST",
      headers: bootstrapHeaders,
      body: JSON.stringify({ subjectRef: { kind: "Principal", id: session.subject }, permissions: ["mcp.invoke"], delivery: { type: "oauth2" } }),
    }), 201);

    const mint = async (ttlSeconds = 60): Promise<string> => {
      const res = await request(server, "/_dev/interface-tokens", {
        method: "POST",
        headers: bootstrapHeaders,
        body: JSON.stringify({ interfaceId: iface.metadata.id, scope: "mcp.invoke", ttlSeconds }),
      });
      return (await readJson<{ access_token: string }>(res, 201)).access_token;
    };

    const introspect = async (token: string, resource?: string): Promise<Record<string, unknown>> => {
      const res = await request(server, "/oauth/introspect", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ token, ...(resource ? { resource } : {}) }),
      });
      expect(res.headers.get("cache-control")).toBe("no-store");
      expect(res.headers.get("pragma")).toBe("no-cache");
      return await readJson<Record<string, unknown>>(res, 200);
    };

    // Active introspection (called BEFORE any UserInfo call)
    const activeTok = await mint(45);
    expect(await introspect(activeTok, mcpUrl)).toEqual({
      active: true,
      token_use: "interface_oauth",
      client_id: mcpUrl,
      sub: session.subject,
      aud: mcpUrl,
      scope: "mcp.invoke",
      takosumi: {
        workspace_id: "ws_local",
        capsule_id: "cap_introspect",
        interface_id: iface.metadata.id,
        interface_binding_id: binding.metadata.id,
        interface_resolved_revision: 1,
      },
      exp: Math.floor((clock + 45_000) / 1_000),
    });
    expect(await introspect(activeTok, "http://127.0.0.1:9999/mcp")).toEqual({ active: false });

    // Expiry verified on introspect FIRST (without touching /oauth/userinfo beforehand)
    clock += 45_000;
    expect(await introspect(activeTok, mcpUrl)).toEqual({ active: false });

    // Explicit revocation via /oauth/revoke verified on introspect FIRST
    const revTok = await mint(60);
    expect((await request(server, "/oauth/revoke", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ token: revTok }),
    })).status).toBe(200);
    expect(await introspect(revTok, mcpUrl)).toEqual({ active: false });

    // Revision drift via PATCH /_dev/interfaces/:id verified on introspect FIRST
    const driftTok = await mint(60);
    await readJson<DevInterface>(await request(server, `/_dev/interfaces/${iface.metadata.id}`, {
      method: "PATCH",
      headers: bootstrapHeaders,
      body: JSON.stringify({ resolvedRevision: 2 }),
    }), 200);
    expect(await introspect(driftTok, mcpUrl)).toEqual({ active: false });

    // Binding revocation verified on introspect FIRST
    const bindTok = await mint(60);
    await readJson<DevInterfaceBinding>(await request(server, `/api/v1/interfaces/${iface.metadata.id}/bindings/${binding.metadata.id}`, {
      method: "DELETE",
      headers: bootstrapHeaders,
    }), 200);
    expect(await introspect(bindTok, mcpUrl)).toEqual({ active: false });

    // Re-bind, mint, then retire Interface and verify introspect FIRST
    await readJson<DevInterfaceBinding>(await request(server, `/api/v1/interfaces/${iface.metadata.id}/bindings`, {
      method: "POST",
      headers: bootstrapHeaders,
      body: JSON.stringify({ subjectRef: { kind: "Principal", id: session.subject }, permissions: ["mcp.invoke"], delivery: { type: "oauth2" } }),
    }), 201);
    const retireTok = await mint(60);
    const currentGet = await request(server, `/api/v1/interfaces/${iface.metadata.id}`, {
      headers: { authorization: bootstrapHeaders.authorization },
    });
    const currentEtag = currentGet.headers.get("etag")!;
    expect((await request(server, `/api/v1/interfaces/${iface.metadata.id}`, {
      method: "DELETE",
      headers: { ...bootstrapHeaders, "if-match": currentEtag },
    })).status).toBe(200);
    expect(await introspect(retireTok, mcpUrl)).toEqual({ active: false });
  });

  test("rejects interactive OAuth access tokens and refresh tokens on resource-scoped /oauth/introspect", async () => {
    const server = await createDevServer();

    // Even when an interactive OIDC client picks client_id === mcpUrl and scope === "mcp.invoke"
    const verifier = "r".repeat(64);
    const challenge = Buffer.from(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)))).toString("base64url");
    const redirectUri = "http://localhost:3000/callback";
    const authorize = new URL("/oauth/authorize", origin);
    authorize.search = new URLSearchParams({
      response_type: "code",
      client_id: mcpUrl,
      redirect_uri: redirectUri,
      scope: "mcp.invoke",
      state: "state-res",
      code_challenge: challenge,
      code_challenge_method: "S256",
    }).toString();
    const approval = await server.fetch(new Request(authorize, { redirect: "manual" }));
    expect(approval.status).toBe(302);
    const code = new URL(approval.headers.get("location")!).searchParams.get("code")!;
    const tokens = await readJson<{ access_token: string; refresh_token: string }>(
      await request(server, "/oauth/token", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          code,
          client_id: mcpUrl,
          redirect_uri: redirectUri,
          code_verifier: verifier,
        }),
      }),
      200,
    );

    // Unscoped introspection still works for interactive OAuth tokens
    const unscopedAccess = await readJson<Record<string, unknown>>(await request(server, "/oauth/introspect", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ token: tokens.access_token }),
    }), 200);
    expect(unscopedAccess).toEqual(expect.objectContaining({ active: true, token_use: "oauth_access", client_id: mcpUrl }));

    // Resource-scoped introspection MUST return { active: false } for interactive access and refresh tokens
    for (const [token, resource] of [
      [tokens.access_token, mcpUrl],
      [tokens.access_token, ""],
      [tokens.refresh_token, mcpUrl],
      [tokens.refresh_token, ""],
    ] as const) {
      const res = await request(server, "/oauth/introspect", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ token, resource }),
      });
      expect(await readJson<Record<string, unknown>>(res, 200)).toEqual({ active: false });
    }

    // Duplicate resource parameters on an otherwise valid Interface OAuth token fail closed
    const iface = await readJson<DevInterface>(await request(server, "/api/v1/interfaces", {
      method: "POST",
      headers: bootstrapHeaders,
      body: JSON.stringify({
        workspaceId: "ws_local",
        name: "dup-resource.mcp",
        ownerRef: { kind: "Workspace", id: "ws_local" },
        spec: { type: "mcp.server", version: MCP_PROTOCOL_VERSION, document: {}, access: { visibility: "workspace" } },
        resourceUri: mcpUrl,
      }),
    }), 201);
    await readJson<DevInterfaceBinding>(await request(server, `/api/v1/interfaces/${iface.metadata.id}/bindings`, {
      method: "POST",
      headers: bootstrapHeaders,
      body: JSON.stringify({ subjectRef: { kind: "Principal", id: "tsub_dup" }, permissions: ["mcp.invoke"], delivery: { type: "oauth2" } }),
    }), 201);
    const interfaceTok = (await readJson<{ access_token: string }>(await request(server, "/_dev/interface-tokens", {
      method: "POST",
      headers: bootstrapHeaders,
      body: JSON.stringify({ interfaceId: iface.metadata.id, scope: "mcp.invoke" }),
    }), 201)).access_token;

    const dupParams = new URLSearchParams();
    dupParams.append("token", interfaceTok);
    dupParams.append("resource", mcpUrl);
    dupParams.append("resource", "http://127.0.0.1:9999/mcp");
    const dupRes = await request(server, "/oauth/introspect", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: dupParams,
    });
    expect(await readJson<Record<string, unknown>>(dupRes, 200)).toEqual({ active: false });
  });

  test("dev fixture endpoint mints taksrv_dev_* tokens from persisted fixtures, enforces cross-checks, and never persists raw tokens", async () => {
    const stateFile = join(process.env.TMPDIR ?? tmpdir(), `tk-dev-iface-${crypto.randomUUID()}.json`);
    const fixture = {
      principals: [{ sub: "tsub_local", email: "developer@local.test", name: "Local Developer" }],
      workspaces: [{ id: "ws_local", handle: "local", displayName: "Local Workspace", type: "personal", ownerUserId: "tsub_local", createdAt: "2026-01-01T00:00:00.000Z", updatedAt: "2026-01-01T00:00:00.000Z" }],
      memberships: { ws_local: ["tsub_local"] },
      interfaces: [
        {
          apiVersion: "takosumi.dev/v1alpha1",
          kind: "Interface",
          metadata: {
            id: "ifc_mcp_fixture",
            workspaceId: "ws_local",
            name: "sample-app.mcp",
            key: "mcp",
            ownerRef: { kind: "Capsule", id: "cap_fixture_mcp" },
            generation: 1,
            createdAt: "2026-01-01T00:00:00.000Z",
            updatedAt: "2026-01-01T00:00:00.000Z",
          },
          spec: {
            type: "mcp.server",
            version: MCP_PROTOCOL_VERSION,
            document: { transport: "streamable-http" },
            inputs: { endpoint: { source: "literal", value: mcpUrl } },
            access: { visibility: "workspace", resourceUriInput: "endpoint" },
          },
          status: {
            phase: "Resolved",
            observedGeneration: 1,
            resolvedRevision: 3,
            resolvedInputs: { endpoint: mcpUrl },
            resourceUri: mcpUrl,
          },
        },
      ],
      bindings: [
        {
          apiVersion: "takosumi.dev/v1alpha1",
          kind: "InterfaceBinding",
          metadata: { id: "ifb_mcp_fixture", workspaceId: "ws_local", generation: 1, createdAt: "2026-01-01T00:00:00.000Z", updatedAt: "2026-01-01T00:00:00.000Z" },
          spec: {
            interfaceId: "ifc_mcp_fixture",
            subjectRef: { kind: "Principal", id: "tsub_owner_pairwise" },
            permissions: ["mcp.invoke"],
            delivery: { type: "oauth2" },
          },
          status: { phase: "Ready", observedInterfaceRevision: 3 },
        },
      ],
    };
    await Bun.write(stateFile, JSON.stringify(fixture));
    try {
      const server = await createDevServer({ stateFile });

      const mintRes = await request(server, "/_dev/interface-tokens", {
        method: "POST",
        headers: bootstrapHeaders,
        body: JSON.stringify({
          workspace_id: "ws_local",
          capsule_id: "cap_fixture_mcp",
          interface_key: "mcp",
          aud: mcpUrl,
          scope: "mcp.invoke",
          interface_resolved_revision: 3,
          ttl_seconds: 120,
        }),
      });
      expect(mintRes.headers.get("cache-control")).toBe("no-store");
      const minted = await readJson<{ access_token: string; expires_in: number; claims: Record<string, unknown> }>(mintRes, 201);
      expect(minted.access_token.startsWith(INTERFACE_OAUTH_TOKEN_PREFIX)).toBe(true);
      expect(minted.expires_in).toBe(120);

      const userinfo = await readJson<Record<string, unknown>>(await request(server, "/oauth/userinfo", {
        headers: { authorization: `Bearer ${minted.access_token}` },
      }), 200);
      expect(userinfo).toEqual(minted.claims);

      // Raw tokens are never written to disk
      expect(await Bun.file(stateFile).text()).not.toContain(minted.access_token);

      // Fail-closed cross-check rejections
      expect((await request(server, "/_dev/interface-tokens", { method: "POST", headers: bootstrapHeaders, body: JSON.stringify({ interfaceId: "ifc_mcp_fixture", scope: "mcp.invoke", interfaceResolvedRevision: 99 }) })).status).toBe(409);
      expect((await request(server, "/_dev/interface-tokens", { method: "POST", headers: bootstrapHeaders, body: JSON.stringify({ interfaceId: "ifc_mcp_fixture", scope: "mcp.invoke", aud: "http://127.0.0.1:9999/mcp" }) })).status).toBe(409);
      expect((await request(server, "/_dev/interface-tokens", { method: "POST", headers: bootstrapHeaders, body: JSON.stringify({ interfaceId: "ifc_mcp_fixture", capsuleId: "cap_other", scope: "mcp.invoke" }) })).status).toBe(409);
      expect((await request(server, "/_dev/interface-tokens", { method: "POST", headers: bootstrapHeaders, body: JSON.stringify({ interfaceId: "ifc_mcp_fixture", scope: "admin.write" }) })).status).toBe(403);
      expect((await request(server, "/_dev/interface-tokens", { method: "POST", headers: bootstrapHeaders, body: JSON.stringify({ interfaceId: "ifc_mcp_fixture", scope: "mcp.invoke", ttlSeconds: 3_601 }) })).status).toBe(400);
      expect((await request(server, "/_dev/interface-tokens", { method: "POST", headers: bootstrapHeaders, body: JSON.stringify({ interfaceId: "ifc_mcp_fixture", scope: "mcp.invoke", permission: "other.invoke" }) })).status).toBe(400);
    } finally {
      await rm(stateFile, { force: true });
    }
  });

  test("fails closed with HTTP 401 + WWW-Authenticate invalid_token on unknown, expired, revoked, drifted, or retired /oauth/userinfo checks", async () => {
    let clock = 1_770_000_000_000;
    const server = await createDevServer({ now: () => clock });
    const session = await oauthSession(server, "userinfo-lifecycle-client");

    const iface = await readJson<DevInterface>(await request(server, "/api/v1/interfaces", {
      method: "POST",
      headers: bootstrapHeaders,
      body: JSON.stringify({
        workspaceId: "ws_local",
        name: "lifecycle.mcp",
        key: "mcp",
        ownerRef: { kind: "Capsule", id: "cap_lifecycle" },
        spec: { type: "mcp.server", version: MCP_PROTOCOL_VERSION, document: { transport: "streamable-http" }, access: { visibility: "workspace" } },
        resourceUri: mcpUrl,
      }),
    }), 201);
    const binding = await readJson<DevInterfaceBinding>(await request(server, `/api/v1/interfaces/${iface.metadata.id}/bindings`, {
      method: "POST",
      headers: bootstrapHeaders,
      body: JSON.stringify({ subjectRef: { kind: "Principal", id: session.subject }, permissions: ["mcp.invoke"], delivery: { type: "oauth2" } }),
    }), 201);

    for (const headers of [
      {},
      { authorization: "Bearer taksrv_dev_unknown_token_value" },
      { authorization: bootstrapHeaders.authorization },
    ] as const) {
      const res = await request(server, "/oauth/userinfo", { headers });
      expect(res.status).toBe(401);
      expect(res.headers.get("www-authenticate")).toBe('Bearer error="invalid_token"');
      expect(res.headers.get("cache-control")).toBe("no-store");
    }

    const expiringToken = (await readJson<{ access_token: string }>(await request(server, "/_dev/interface-tokens", {
      method: "POST",
      headers: bootstrapHeaders,
      body: JSON.stringify({ interfaceId: iface.metadata.id, scope: "mcp.invoke", ttlSeconds: 30 }),
    }), 201)).access_token;
    clock += 29_999;
    expect((await request(server, "/oauth/userinfo", { headers: { authorization: `Bearer ${expiringToken}` } })).status).toBe(200);
    clock += 1;
    const expiredRes = await request(server, "/oauth/userinfo", { headers: { authorization: `Bearer ${expiringToken}` } });
    expect(expiredRes.status).toBe(401);
    expect(expiredRes.headers.get("www-authenticate")).toBe('Bearer error="invalid_token"');

    // Revocation via /_dev/interface-tokens/revoke
    const tok1 = (await readJson<{ access_token: string }>(await request(server, "/_dev/interface-tokens", {
      method: "POST",
      headers: bootstrapHeaders,
      body: JSON.stringify({ interfaceId: iface.metadata.id, scope: "mcp.invoke" }),
    }), 201)).access_token;
    expect(await readJson<{ revoked: boolean }>(await request(server, "/_dev/interface-tokens/revoke", {
      method: "POST",
      headers: bootstrapHeaders,
      body: JSON.stringify({ token: tok1 }),
    }), 200)).toEqual({ revoked: true });
    const rev1 = await request(server, "/oauth/userinfo", { headers: { authorization: `Bearer ${tok1}` } });
    expect(rev1.status).toBe(401);
    expect(rev1.headers.get("www-authenticate")).toBe('Bearer error="invalid_token"');

    // Canonical spec update bumps revision and invalidates prior token
    const tok2 = (await readJson<{ access_token: string }>(await request(server, "/_dev/interface-tokens", {
      method: "POST",
      headers: bootstrapHeaders,
      body: JSON.stringify({ interfaceId: iface.metadata.id, scope: "mcp.invoke" }),
    }), 201)).access_token;
    const getRes = await request(server, `/api/v1/interfaces/${iface.metadata.id}`, {
      headers: { authorization: bootstrapHeaders.authorization },
    });
    const patchRes = await request(server, `/api/v1/interfaces/${iface.metadata.id}`, {
      method: "PATCH",
      headers: { ...bootstrapHeaders, "if-match": getRes.headers.get("etag")! },
      body: JSON.stringify({
        spec: {
          type: "mcp.server",
          version: MCP_PROTOCOL_VERSION,
          document: { transport: "streamable-http", revision: 2 },
          inputs: { endpoint: { source: "literal", value: mcpUrl } },
          access: { visibility: "workspace", resourceUriInput: "endpoint" },
        },
      }),
    });
    const patched = await readJson<DevInterface>(patchRes, 200);
    expect(patched.status.resolvedRevision).toBe(2);
    const drifted = await request(server, "/oauth/userinfo", { headers: { authorization: `Bearer ${tok2}` } });
    expect(drifted.status).toBe(401);
    expect(drifted.headers.get("www-authenticate")).toBe('Bearer error="invalid_token"');

    // Newly minted token carries revision 2, then fails closed when binding is revoked
    const tok3 = (await readJson<{ access_token: string }>(await request(server, "/_dev/interface-tokens", {
      method: "POST",
      headers: bootstrapHeaders,
      body: JSON.stringify({ interfaceId: iface.metadata.id, scope: "mcp.invoke" }),
    }), 201)).access_token;
    const ui3 = await readJson<{ takosumi: { interface_resolved_revision: number } }>(await request(server, "/oauth/userinfo", {
      headers: { authorization: `Bearer ${tok3}` },
    }), 200);
    expect(ui3.takosumi.interface_resolved_revision).toBe(2);

    await readJson<DevInterfaceBinding>(await request(server, `/api/v1/interfaces/${iface.metadata.id}/bindings/${binding.metadata.id}`, {
      method: "DELETE",
      headers: bootstrapHeaders,
    }), 200);
    const afterBinding = await request(server, "/oauth/userinfo", { headers: { authorization: `Bearer ${tok3}` } });
    expect(afterBinding.status).toBe(401);
    expect(afterBinding.headers.get("www-authenticate")).toBe('Bearer error="invalid_token"');
  });

  test("projects BOTH v2.6 interface.ui.surface (ui.open) and legacy ui.surface (open) with capsuleId filtering", async () => {
    const server = await createDevServer();
    const session = await oauthSession(server, "launcher-both-client");

    const v26Iface = await readJson<DevInterface>(await request(server, "/api/v1/interfaces", {
      method: "POST",
      headers: bootstrapHeaders,
      body: JSON.stringify({
        workspaceId: "ws_local",
        name: "v26.launcher",
        ownerRef: { kind: "Capsule", id: "cap_v26" },
        spec: { type: "interface.ui.surface", version: "1", document: { launcher: true }, access: { visibility: "workspace" } },
        resourceUri: "http://127.0.0.1:8787/",
      }),
    }), 201);
    await readJson<DevInterfaceBinding>(await request(server, `/api/v1/interfaces/${v26Iface.metadata.id}/bindings`, {
      method: "POST",
      headers: bootstrapHeaders,
      body: JSON.stringify({ subjectRef: { kind: "Principal", id: session.subject }, permissions: ["ui.open"], delivery: { type: "none" } }),
    }), 201);

    const legacyIface = await readJson<DevInterface>(await request(server, "/v1/interfaces", {
      method: "POST",
      headers: bootstrapHeaders,
      body: JSON.stringify({
        workspaceId: "ws_local",
        name: "legacy.launcher",
        ownerRef: { kind: "Capsule", id: "cap_legacy" },
        spec: { type: "ui.surface", version: "1", document: {}, access: { visibility: "workspace" } },
        resourceUri: "https://legacy.example/app?tab=home",
      }),
    }), 201);
    await readJson<DevInterfaceBinding>(await request(server, `/v1/interfaces/${legacyIface.metadata.id}/bindings`, {
      method: "POST",
      headers: bootstrapHeaders,
      body: JSON.stringify({ subjectRef: { kind: "Principal", id: session.subject }, permissions: ["open"], delivery: { type: "none" } }),
    }), 201);

    const allSurfaces = await readJson<{ interfaces: DevInterface[] }>(await request(server, "/api/v1/workspaces/ws_local/ui-surfaces", {
      headers: { authorization: `Bearer ${session.accessToken}` },
    }), 200);
    expect(allSurfaces.interfaces.map((entry) => entry.metadata.id)).toEqual([v26Iface.metadata.id, legacyIface.metadata.id]);

    const filtered = await readJson<{ interfaces: DevInterface[] }>(await request(server, "/api/v1/workspaces/ws_local/ui-surfaces?capsuleId=cap_v26", {
      headers: { authorization: `Bearer ${session.accessToken}` },
    }), 200);
    expect(filtered.interfaces.map((entry) => entry.metadata.id)).toEqual([v26Iface.metadata.id]);
  });
});

describe("Local MCP (2025-11-25) + RFC 9728 smoke helper", () => {
  test("verifies a session-aware SSE mcp.server with path-inserted RFC 9728 metadata and notifications/initialized", async () => {
    const server = await createDevServer();
    const clientId = "sample-sse-mcp-app";
    const ownerSub = (await readJson<{ pairwiseSubject: string }>(await request(server, `/_dev/subjects?clientId=${encodeURIComponent(clientId)}`, {
      headers: { authorization: bootstrapHeaders.authorization },
    }), 200)).pairwiseSubject;

    const iface = await readJson<DevInterface>(await request(server, "/api/v1/interfaces", {
      method: "POST",
      headers: bootstrapHeaders,
      body: JSON.stringify({
        workspaceId: "ws_local",
        name: "sample-sse.mcp",
        key: "mcp",
        ownerRef: { kind: "Capsule", id: "cap_sse_mcp" },
        spec: {
          type: "mcp.server",
          version: MCP_PROTOCOL_VERSION,
          document: { transport: "streamable-http" },
          inputs: { endpoint: { source: "literal", value: mcpUrl } },
          access: { visibility: "workspace", resourceUriInput: "endpoint" },
        },
      }),
    }), 201);
    await readJson<DevInterfaceBinding>(await request(server, `/api/v1/interfaces/${iface.metadata.id}/bindings`, {
      method: "POST",
      headers: bootstrapHeaders,
      body: JSON.stringify({ subjectRef: { kind: "Principal", id: ownerSub }, permissions: ["mcp.invoke"], delivery: { type: "oauth2" } }),
    }), 201);

    let sawInitializedNotification = false;
    const expectedSessionId = "sess_dev_mcp_1";

    const mockSseMcpFetch = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
      const req = input instanceof Request ? input : new Request(input, init);
      const url = new URL(req.url);
      if (url.origin === origin) return await server.fetch(req);
      if (url.origin !== mcpOrigin) return new Response("Not Found", { status: 404 });

      // Path-inserted RFC 9728 metadata (no resource_metadata param in WWW-Authenticate)
      if (req.method === "GET" && url.pathname === "/.well-known/oauth-protected-resource/mcp") {
        return Response.json({
          resource: mcpUrl,
          authorization_servers: [origin],
          scopes_supported: ["mcp.invoke"],
          bearer_methods_supported: ["header"],
        });
      }

      if (req.method === "POST" && url.pathname === "/mcp") {
        // Enforce MCP 2025-11-25 Streamable-HTTP Accept header requirement
        const accept = req.headers.get("accept") ?? "";
        if (!accept.includes("application/json") || !accept.includes("text/event-stream")) {
          return Response.json({ error: "not_acceptable" }, { status: 406 });
        }

        const auth = req.headers.get("authorization") ?? "";
        const bearer = /^Bearer\s+(taksrv_\S+)$/u.exec(auth)?.[1];
        if (!bearer) {
          return Response.json({ error: "unauthorized" }, { status: 401, headers: { "www-authenticate": "Bearer" } });
        }
        const uiRes = await server.fetch(new Request(`${origin}/oauth/userinfo`, {
          headers: { authorization: `Bearer ${bearer}`, accept: "application/json" },
        }));
        if (uiRes.status !== 200) {
          return Response.json({ error: "invalid_token" }, { status: 401, headers: { "www-authenticate": 'Bearer error="invalid_token"' } });
        }

        const rpc = await req.json() as { id?: number; method?: string };
        if (rpc.method === "initialize") {
          const payload = JSON.stringify({
            jsonrpc: "2.0",
            id: rpc.id,
            result: {
              protocolVersion: MCP_PROTOCOL_VERSION,
              capabilities: { tools: {} },
              serverInfo: { name: "sample-sse-mcp", version: "1.2.3" },
            },
          });
          // Intentionally keep the SSE stream open (no controller.close()) to prove incremental parsing does not stall on EOF
          const openStream = new ReadableStream<Uint8Array>({
            start(controller) {
              controller.enqueue(new TextEncoder().encode(`event: message\ndata: ${payload}\n\n`));
            },
          });
          return new Response(openStream, {
            status: 200,
            headers: {
              "content-type": "text/event-stream",
              "mcp-session-id": expectedSessionId,
              "mcp-protocol-version": MCP_PROTOCOL_VERSION,
            },
          });
        }

        // Subsequent session-aware calls require MCP-Session-Id
        if (req.headers.get("mcp-session-id") !== expectedSessionId) {
          return Response.json({ error: "missing_session" }, { status: 400 });
        }

        if (rpc.method === "notifications/initialized") {
          sawInitializedNotification = true;
          return new Response(null, { status: 202 });
        }

        if (rpc.method === "tools/list") {
          if (!sawInitializedNotification) return Response.json({ error: "not_initialized" }, { status: 400 });
          return Response.json({
            jsonrpc: "2.0",
            id: rpc.id,
            result: {
              tools: [
                { name: "list_items", inputSchema: { type: "object", properties: {} } },
                { name: "read_item", inputSchema: { type: "object", properties: { id: { type: "string" } }, required: ["id"] } },
              ],
            },
          }, { headers: { "mcp-protocol-version": MCP_PROTOCOL_VERSION } });
        }
      }
      return new Response("Not Found", { status: 404 });
    };

    const result = await runMcpSmokeCheck({
      mcpUrl,
      devServerOrigin: origin,
      workspaceId: "ws_local",
      capsuleId: "cap_sse_mcp",
      interfaceKey: "mcp",
      clientId,
      fetchImpl: mockSseMcpFetch,
    });

    expect(sawInitializedNotification).toBe(true);
    expect(result).toEqual({
      ok: true,
      devServerOrigin: origin,
      mcpUrl,
      protocolVersion: MCP_PROTOCOL_VERSION,
      scope: "mcp.invoke",
      protectedResourceMetadataChecked: true,
      protectedResourceMetadataUrl: `${mcpOrigin}/.well-known/oauth-protected-resource/mcp`,
      sessionId: expectedSessionId,
      subject: ownerSub,
      workspaceId: "ws_local",
      capsuleId: "cap_sse_mcp",
      interfaceId: iface.metadata.id,
      interfaceBindingId: expect.any(String),
      interfaceResolvedRevision: 1,
      serverInfo: { name: "sample-sse-mcp", version: "1.2.3" },
      tools: ["list_items", "read_item"],
      revokedVerified: true,
    });
  });

  test("reports actual negotiated protocolVersion and rejects wrong JSON-RPC IDs, malformed tools, and unknown CLI flags", async () => {
    const server = await createDevServer();
    const iface = await readJson<DevInterface>(await request(server, "/api/v1/interfaces", {
      method: "POST",
      headers: bootstrapHeaders,
      body: JSON.stringify({
        workspaceId: "ws_local",
        name: "strict-check.mcp",
        ownerRef: { kind: "Workspace", id: "ws_local" },
        spec: {
          type: "mcp.server",
          version: MCP_PROTOCOL_VERSION,
          document: {},
          inputs: { endpoint: { source: "literal", value: mcpUrl } },
          access: { visibility: "workspace", resourceUriInput: "endpoint" },
        },
      }),
    }), 201);
    await readJson<DevInterfaceBinding>(await request(server, `/api/v1/interfaces/${iface.metadata.id}/bindings`, {
      method: "POST",
      headers: bootstrapHeaders,
      body: JSON.stringify({ subjectRef: { kind: "Principal", id: "tsub_strict" }, permissions: ["mcp.invoke"], delivery: { type: "oauth2" } }),
    }), 201);

    const makeMock = (mode: "downgraded" | "wrong-id" | "bad-tool" | "missing-tools-cap" | "bad-version" | "notify-200-open-stream" | "cr-only-open-sse") =>
      async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
        const req = input instanceof Request ? input : new Request(input, init);
        const url = new URL(req.url);
        if (url.origin === origin) return await server.fetch(req);
        if (req.method === "GET" && url.pathname === "/.well-known/oauth-protected-resource") {
          return Response.json({ resource: mcpUrl, authorization_servers: [origin] });
        }
        if (req.method === "POST" && url.pathname === "/mcp") {
          const auth = req.headers.get("authorization") ?? "";
          const bearer = /^Bearer\s+(taksrv_\S+)$/u.exec(auth)?.[1];
          if (!bearer) return Response.json({ error: "unauth" }, { status: 401 });
          const ui = await server.fetch(new Request(`${origin}/oauth/userinfo`, { headers: { authorization: `Bearer ${bearer}` } }));
          if (ui.status !== 200) return Response.json({ error: "invalid" }, { status: 401 });
          const rpc = await req.json() as { id?: number; method?: string };
          if (rpc.method === "initialize") {
            const initBody = {
              jsonrpc: "2.0",
              id: rpc.id,
              result: {
                protocolVersion: mode === "downgraded" ? "2025-06-18" : mode === "bad-version" ? "9999-01-01" : MCP_PROTOCOL_VERSION,
                capabilities: mode === "missing-tools-cap" ? {} : { tools: {} },
                serverInfo: { name: "strict-app", version: "1.0.0" },
              },
            };
            if (mode === "cr-only-open-sse") {
              const bytes = new TextEncoder().encode(`data: ${JSON.stringify(initBody)}\r\r`);
              const stream = new ReadableStream<Uint8Array>({
                start(controller) {
                  for (const byte of bytes) controller.enqueue(Uint8Array.of(byte));
                },
              });
              return new Response(stream, { status: 200, headers: { "content-type": "text/event-stream" } });
            }
            return Response.json(initBody);
          }
          if (rpc.method === "notifications/initialized") {
            if (mode === "notify-200-open-stream") {
              const openStream = new ReadableStream<Uint8Array>({
                start(controller) {
                  controller.enqueue(new TextEncoder().encode("data: {}\n\n"));
                },
              });
              return new Response(openStream, { status: 200, headers: { "content-type": "text/event-stream" } });
            }
            return new Response(null, { status: 202 });
          }
          if (rpc.method === "tools/list") {
            if (mode === "wrong-id") {
              return Response.json({ jsonrpc: "2.0", id: 999, result: { tools: [] } });
            }
            if (mode === "bad-tool") {
              return Response.json({ jsonrpc: "2.0", id: rpc.id, result: { tools: [{ name: "broken_tool" }] } });
            }
            return Response.json({ jsonrpc: "2.0", id: rpc.id, result: { tools: [{ name: "ping", inputSchema: { type: "object" } }] } });
          }
        }
        return new Response("Not Found", { status: 404 });
      };

    // Reports actual negotiated version (2025-06-18) and parses CR-only open SSE streams byte-by-byte without stalling on EOF
    const downgraded = await runMcpSmokeCheck({ mcpUrl, devServerOrigin: origin, interfaceId: iface.metadata.id, fetchImpl: makeMock("downgraded") });
    expect(downgraded.protocolVersion).toBe("2025-06-18");
    const crOnly = await runMcpSmokeCheck({ mcpUrl, devServerOrigin: origin, interfaceId: iface.metadata.id, fetchImpl: makeMock("cr-only-open-sse") });
    expect(crOnly.tools).toEqual(["ping"]);

    // Rejects mismatched JSON-RPC response id, malformed tool, undeclared tools capability, invalid version, and HTTP 200 open-stream notification immediately
    await expect(runMcpSmokeCheck({ mcpUrl, devServerOrigin: origin, interfaceId: iface.metadata.id, fetchImpl: makeMock("wrong-id") })).rejects.toThrow("response id mismatch");
    await expect(runMcpSmokeCheck({ mcpUrl, devServerOrigin: origin, interfaceId: iface.metadata.id, fetchImpl: makeMock("bad-tool") })).rejects.toThrow("inputSchema");
    await expect(runMcpSmokeCheck({ mcpUrl, devServerOrigin: origin, interfaceId: iface.metadata.id, fetchImpl: makeMock("missing-tools-cap") })).rejects.toThrow("capabilities.tools");
    await expect(runMcpSmokeCheck({ mcpUrl, devServerOrigin: origin, interfaceId: iface.metadata.id, fetchImpl: makeMock("bad-version") })).rejects.toThrow("unsupported protocolVersion");
    await expect(runMcpSmokeCheck({ mcpUrl, devServerOrigin: origin, interfaceId: iface.metadata.id, fetchImpl: makeMock("notify-200-open-stream") })).rejects.toThrow("expected 202 or 204");

    // Rejects non-loopback targets by default
    await expect(runMcpSmokeCheck({ mcpUrl: "https://remote.example/mcp", interfaceId: iface.metadata.id })).rejects.toThrow("loopback");
    await expect(runMcpSmokeCheck({ mcpUrl, devServerOrigin: "https://remote.example", interfaceId: iface.metadata.id })).rejects.toThrow("loopback");

    // Rejects unknown/misspelled CLI flags and incomplete selectors
    expect(() => parseMcpSmokeArgs(["--mcp-url", mcpUrl, "--workspace-id", "ws_local", "--interfce-key", "mcp"])).toThrow("unknown option: --interfce-key");
    expect(() => parseMcpSmokeArgs(["--mcp-url", mcpUrl])).toThrow("specify --interface-id or both --workspace-id and --interface-key");

    const parsed = parseMcpSmokeArgs(["--mcp-url", mcpUrl, "--workspace-id=ws_local", "--interface-key", "mcp", "--json"]);
    expect(parsed).toEqual(expect.objectContaining({
      help: false,
      json: true,
      mcpUrl,
      workspaceId: "ws_local",
      interfaceKey: "mcp",
    }));
  });
});

async function readJson<T>(response: Response, expectedStatus: number): Promise<T> {
  expect(response.status).toBe(expectedStatus);
  return await response.json() as T;
}

async function oauthSession(server: TakosumiDevServer, clientId: string): Promise<{ accessToken: string; subject: string }> {
  const verifier = "v".repeat(64);
  const challenge = Buffer.from(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)))).toString("base64url");
  const redirectUri = "http://localhost:3000/callback";
  const authorize = new URL("/oauth/authorize", origin);
  authorize.search = new URLSearchParams({ response_type: "code", client_id: clientId, redirect_uri: redirectUri, scope: "openid profile", state: "state", code_challenge: challenge, code_challenge_method: "S256" }).toString();
  const approval = await server.fetch(new Request(authorize, { redirect: "manual" }));
  expect(approval.status).toBe(302);
  const location = approval.headers.get("location");
  expect(location).toBeTruthy();
  const code = new URL(location!).searchParams.get("code");
  expect(code).toBeTruthy();
  const tokenResponse = await request(server, "/oauth/token", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: "authorization_code", code: code!, client_id: clientId, redirect_uri: redirectUri, code_verifier: verifier }),
  });
  const tokens = await readJson<{ access_token: string }>(tokenResponse, 200);
  const userinfo = await readJson<{ sub: string }>(await request(server, "/oauth/userinfo", {
    headers: { authorization: `Bearer ${tokens.access_token}` },
  }), 200);
  return { accessToken: tokens.access_token, subject: userinfo.sub };
}

function request(server: TakosumiDevServer, path: string, init?: RequestInit): Promise<Response> {
  return server.fetch(new Request(new URL(path, origin), init));
}
