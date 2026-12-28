import { describe, expect, test } from "bun:test";
import { rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createDevServer, type TakosumiDevServer } from "../src/server.ts";

const origin = "http://127.0.0.1:8792";
const bootstrapHeaders = { authorization: "Bearer takosumi-dev-token", "content-type": "application/json" };
describe("discovery truth", () => {
  test("advertises OIDC and Interfaces without claiming Stack or OpenTofu authority", async () => {
    const server = await createDevServer();
    const discovery = await json(server, "/.well-known/takosumi");
    expect(discovery.product).toBe("takosumi");
    expect(discovery.features).toEqual(expect.objectContaining({ oidc: true, interfaces: true, stacks: false, opentofu_runner: false }));
    const capabilities = await json(server, "/v1/capabilities");
    expect(capabilities.adapters).toEqual({ opentofu: false });
    expect((capabilities.extensions as string[])).toContain("takosumi.dev.fixtures.v1alpha1");
  });

  test("fails unknown control routes explicitly", async () => {
    const server = await createDevServer();
    const response = await request(server, "/api/v1/backups", { headers: bootstrapHeaders });
    expect(response.status).toBe(501);
    expect(await response.json()).toEqual(expect.objectContaining({ error: "not_implemented" }));
  });
});

describe("OIDC and OAuth", () => {
  test("completes authorization code + PKCE and rotates refresh tokens", async () => {
    const server = await createDevServer();
    const verifier = "a".repeat(64);
    const challenge = base64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))));
    const redirectUri = "http://127.0.0.1:8787/auth/oidc/callback";
    const authorize = new URL("/oauth/authorize", origin);
    authorize.search = new URLSearchParams({ response_type: "code", client_id: "product-local", redirect_uri: redirectUri, scope: "openid profile email offline_access capsules:read", state: "state-1", nonce: "nonce-1", code_challenge: challenge, code_challenge_method: "S256" }).toString();
    const approval = await server.fetch(new Request(authorize, { redirect: "manual" }));
    expect(approval.status).toBe(302);
    const callback = new URL(approval.headers.get("location")!);
    expect(callback.searchParams.get("state")).toBe("state-1");

    const tokensResponse = await request(server, "/oauth/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ grant_type: "authorization_code", code: callback.searchParams.get("code")!, client_id: "product-local", redirect_uri: redirectUri, code_verifier: verifier }),
    });
    expect(tokensResponse.status).toBe(200);
    const tokens = await tokensResponse.json() as Record<string, string>;
    expect(tokens.access_token).toBeTruthy();
    expect(tokens.refresh_token).toBeTruthy();
    const jwks = await json(server, "/oauth/jwks") as { keys: JsonWebKey[] };
    expect(await verifyJwt(tokens.id_token!, jwks.keys[0]!)).toBe(true);
    const claims = JSON.parse(Buffer.from(tokens.id_token!.split(".")[1]!, "base64url").toString()) as Record<string, unknown>;
    expect(claims).toEqual(expect.objectContaining({ iss: origin, aud: "product-local", nonce: "nonce-1", email: "developer@local.test" }));

    const userinfoResponse = await request(server, "/oauth/userinfo", { headers: { authorization: `Bearer ${tokens.access_token}` } });
    expect(userinfoResponse.status).toBe(200);
    const userinfo = await userinfoResponse.json() as Record<string, string>;
    expect(userinfo.sub).toMatch(/^tsub_/u);

    const refreshedResponse = await request(server, "/oauth/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ grant_type: "refresh_token", refresh_token: tokens.refresh_token!, client_id: "product-local" }),
    });
    expect(refreshedResponse.status).toBe(200);
    const refreshed = await refreshedResponse.json() as Record<string, string>;
    expect(refreshed.refresh_token).not.toBe(tokens.refresh_token);
    const replay = await request(server, "/oauth/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ grant_type: "refresh_token", refresh_token: tokens.refresh_token!, client_id: "product-local" }),
    });
    expect(replay.status).toBe(400);

    const introspection = await request(server, "/oauth/introspect", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ token: refreshed.access_token! }) });
    expect(await introspection.json()).toEqual(expect.objectContaining({ active: true, client_id: "product-local" }));
    expect((await request(server, "/oauth/revoke", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ token: refreshed.access_token! }) })).status).toBe(200);
    expect((await request(server, "/oauth/userinfo", { headers: { authorization: `Bearer ${refreshed.access_token}` } })).status).toBe(401);
  });

  test("rejects non-loopback redirects unless exactly allowed", async () => {
    const server = await createDevServer();
    const url = new URL("/oauth/authorize", origin);
    url.search = new URLSearchParams({ response_type: "code", client_id: "client", redirect_uri: "https://attacker.example/callback", state: "state", code_challenge: "c".repeat(43), code_challenge_method: "S256" }).toString();
    expect((await server.fetch(new Request(url))).status).toBe(400);
  });

  test("accepts RFC 6761 localhost subdomains used by product shells", async () => {
    const server = await createDevServer();
    const url = new URL("/oauth/authorize", origin);
    url.search = new URLSearchParams({ response_type: "code", client_id: "takos-local", redirect_uri: "http://admin.localhost:8787/auth/oidc/callback", state: "state", code_challenge: "c".repeat(43), code_challenge_method: "S256" }).toString();
    expect((await server.fetch(new Request(url, { redirect: "manual" }))).status).toBe(302);
  });
});

describe("product-neutral fixture control", () => {
  test("projects legacy Workspace fixtures into owner-owned apps and retains legacy routes", async () => {
    const fixture = ownershipFixture("owner");
    const { server, close } = await serverWithFixture(fixture);
    try {
      const apps = await json(server, "/api/v1/apps", { headers: bootstrapHeaders });
      expect(apps.apps).toEqual([expect.objectContaining({
        capsuleId: "cap_fixture",
        name: "sample-app",
        displayName: "Sample App",
        role: "owner",
        ownerDisplayName: "Local Developer",
        state: "installed",
        primaryAction: "view_resources",
      })]);
      const members = await json(server, "/api/v1/capsules/cap_fixture/members", { headers: bootstrapHeaders });
      expect(members).toEqual({
        owner: { accountId: "tsub_local", displayName: "Local Developer", email: "developer@local.test" },
        members: [{ accountId: "tsub_member", displayName: "Fixture Member", email: "member@local.test", status: "active" }],
      });

      const legacyWorkspace = await json(server, "/api/v1/workspaces/ws_local", { headers: bootstrapHeaders });
      expect(legacyWorkspace.workspace).toEqual(expect.objectContaining({ id: "ws_local" }));
      const legacyCapsules = await json(server, "/api/v1/workspaces/ws_local/capsules", { headers: bootstrapHeaders });
      expect(legacyCapsules.capsules).toHaveLength(1);
    } finally {
      await close();
    }
  });

  test("projects an active legacy Workspace admin without exposing owner or other member emails", async () => {
    const fixture = ownershipFixture("admin");
    const { server, close } = await serverWithFixture(fixture);
    try {
      const apps = await json(server, "/api/v1/apps", { headers: bootstrapHeaders });
      expect(apps.apps).toEqual([expect.objectContaining({ capsuleId: "cap_fixture", role: "member" })]);
      const members = await json(server, "/api/v1/capsules/cap_fixture/members", { headers: bootstrapHeaders });
      expect(members).toEqual({
        owner: { accountId: "tsub_owner", displayName: "Fixture Owner" },
        members: [{ accountId: "tsub_local", displayName: "Local Developer", status: "active" }],
      });
      expect(await json(server, "/api/v1/connections", { headers: bootstrapHeaders })).toEqual({ connections: [] });
      expect(await json(server, "/api/v1/usage", { headers: bootstrapHeaders })).toEqual({ usageEvents: [] });
      const plan = await request(server, "/api/v1/capsules/cap_fixture/plan", { method: "POST", headers: bootstrapHeaders, body: "{}" });
      expect(plan.status).toBe(201);
      const run = (await plan.json() as { run: { id: string } }).run;
      expect((await request(server, `/api/v1/runs/${run.id}`, { headers: bootstrapHeaders })).status).toBe(200);
      expect((await request(server, `/api/v1/runs/${run.id}/apply`, { method: "POST", headers: bootstrapHeaders, body: "{}" })).status).toBe(200);

      // Active legacy Workspace admin can manage Workspace Sources
      const createdSource = await request(server, "/api/v1/sources", {
        method: "POST",
        headers: bootstrapHeaders,
        body: JSON.stringify({ workspaceId: "ws_local", name: "admin-source", url: "https://example.test/admin.git" }),
      });
      expect(createdSource.status).toBe(201);
      const sourceId = ((await createdSource.json()) as { source: { id: string } }).source.id;
      const patchedSource = await request(server, `/api/v1/sources/${sourceId}`, {
        method: "PATCH",
        headers: bootstrapHeaders,
        body: JSON.stringify({ defaultRef: "release", defaultPath: "app" }),
      });
      expect(patchedSource.status).toBe(200);
      expect((await patchedSource.json() as { source: { defaultRef: string; defaultPath: string } }).source).toEqual(
        expect.objectContaining({ defaultRef: "release", defaultPath: "app" }),
      );
      const synced = await request(server, `/api/v1/sources/${sourceId}/sync`, { method: "POST", headers: bootstrapHeaders, body: "{}" });
      expect(synced.status).toBe(201);
      const syncRun = (await synced.json() as { run: { id: string } }).run;
      expect((await request(server, `/api/v1/runs/${syncRun.id}`, { headers: bootstrapHeaders })).status).toBe(200);
    } finally {
      await close();
    }
  });

  test("projects Capsule fixture lifecycle facts into public app states and actions", async () => {
    const fixture = ownershipFixture("owner");
    const capsule = (fixture.capsules as Array<Record<string, unknown>>)[0]!;
    const cases = [
      { id: "active", status: "active", generation: 1, state: "installed", primaryAction: "view_resources" },
      { id: "disabled", status: "disabled", generation: 1, state: "stopped", primaryAction: "none" },
      { id: "error", status: "error", generation: 1, state: "needs_attention", primaryAction: "retry" },
      { id: "pending", status: "pending", generation: 0, state: "installing", primaryAction: "none" },
      { id: "stale", status: "stale", generation: 1, state: "installed", primaryAction: "view_resources" },
      { id: "unapplied", status: "active", generation: 0, state: "installing", primaryAction: "none" },
    ];
    fixture.capsules = [
      ...cases.map((entry) => ({ ...capsule, id: entry.id, status: entry.status, currentStateGeneration: entry.generation })),
      { ...capsule, id: "destroyed", status: "destroyed" },
    ];
    const { server, close } = await serverWithFixture(fixture);
    try {
      const apps = (await json(server, "/api/v1/apps", { headers: bootstrapHeaders })).apps as Array<Record<string, unknown>>;
      expect(apps.map(({ capsuleId, state, primaryAction }) => ({ capsuleId, state, primaryAction }))).toEqual(
        cases.map(({ id, state, primaryAction }) => ({ capsuleId: id, state, primaryAction })),
      );
    } finally {
      await close();
    }
  });

  for (const role of ["member", "viewer", "unqualified", "invited_admin"] as const) {
    test(`does not widen legacy Workspace ${role} access into app management`, async () => {
      const fixture = ownershipFixture(role === "viewer" ? "viewer" : role === "invited_admin" ? "admin" : "member");
      if (role === "unqualified") delete fixture.workspaceMembers;
      if (role === "invited_admin") {
        fixture.workspaceMembers = [{ workspaceId: "ws_local", accountId: "tsub_local", roles: ["admin"], status: "invited" }];
      }
      fixture.sources = [{ id: "src_fixture", workspaceId: "ws_local", name: "Fixture source", url: "https://example.test/app.git", defaultRef: "main", defaultPath: ".", createdAt: "2026-01-01T00:00:00.000Z", updatedAt: "2026-01-01T00:00:00.000Z" }];
      fixture.runs = [
        { id: "run_fixture", workspaceId: "ws_local", capsuleId: "cap_fixture", type: "plan", status: "succeeded", requiresApproval: false, summary: "Fixture plan", createdBy: "tsub_owner", createdAt: "2026-01-01T00:00:00.000Z" },
        { id: "run_orphan", workspaceId: "ws_local", capsuleId: "cap_missing", type: "plan", status: "succeeded", requiresApproval: false, summary: "Orphan plan", createdBy: "tsub_owner", createdAt: "2026-01-01T00:00:00.000Z" },
        { id: "run_sync", workspaceId: "ws_local", type: "source_sync", status: "succeeded", requiresApproval: false, summary: "Source sync", createdBy: "tsub_owner", createdAt: "2026-01-01T00:00:00.000Z" },
      ];
      (fixture.capsules as Array<Record<string, unknown>>)[0]!.status = "pending";
      const { server, close } = await serverWithFixture(fixture);
      try {
        expect((await json(server, "/api/v1/workspaces/ws_local", { headers: bootstrapHeaders })).workspace).toBeDefined();
        expect((await json(server, "/api/v1/sources?workspaceId=ws_local", { headers: bootstrapHeaders })).sources).toHaveLength(1);
        expect((await json(server, "/api/v1/sources/src_fixture", { headers: bootstrapHeaders })).source).toEqual(expect.objectContaining({ id: "src_fixture" }));
        expect((await json(server, "/api/v1/runs/run_sync", { headers: bootstrapHeaders })).run).toEqual(expect.objectContaining({ id: "run_sync", type: "source_sync" }));
        expect((await json(server, "/api/v1/apps", { headers: bootstrapHeaders })).apps).toEqual([]);
        expect((await json(server, "/api/v1/workspaces/ws_local/capsules", { headers: bootstrapHeaders })).capsules).toEqual([]);
        for (const [path, method, body] of [
          ["/api/v1/capsules/cap_fixture", "GET", undefined],
          ["/api/v1/capsules/cap_fixture/members", "GET", undefined],
          ["/api/v1/capsules/cap_fixture/plan", "POST", "{}"],
          ["/api/v1/workspaces/ws_local/capsules", "POST", JSON.stringify({ name: "forbidden", sourceId: "src_fixture" })],
          ["/api/v1/runs/run_fixture", "GET", undefined],
          ["/api/v1/runs/run_orphan", "GET", undefined],
          ["/api/v1/runs/run_fixture/apply", "POST", "{}"],
          ["/api/v1/runs/run_fixture/approve", "POST", "{}"],
          ["/api/v1/runs/run_sync/apply", "POST", "{}"],
          ["/api/v1/sources", "POST", JSON.stringify({ workspaceId: "ws_local", name: "forbidden-src", url: "https://example.test/evil.git" })],
          ["/api/v1/sources/src_fixture", "PATCH", JSON.stringify({ defaultRef: "pwned", defaultPath: "evil" })],
          ["/api/v1/sources/src_fixture/sync", "POST", "{}"],
        ] as const) {
          const response = await request(server, path, { method, headers: bootstrapHeaders, ...(body ? { body } : {}) });
          expect({ path, method, status: response.status }).toEqual({ path, method, status: 403 });
          expect(await response.json()).toEqual(expect.objectContaining({ error: "app_access_denied" }));
        }
        expect(server.store.capsules()).toHaveLength(1);
        expect(server.store.capsule("cap_fixture")?.status).toBe("pending");
        expect(server.store.listSources("ws_local")).toHaveLength(1);
        expect(server.store.source("src_fixture")).toEqual(expect.objectContaining({ defaultRef: "main", defaultPath: "." }));
      } finally {
        await close();
      }
    });
  }

  test("excludes legacy viewers from the app owner's management member list", async () => {
    const fixture = ownershipFixture("owner");
    fixture.workspaceMembers = [{ workspaceId: "ws_local", accountId: "tsub_member", roles: ["viewer"], status: "active" }];
    const { server, close } = await serverWithFixture(fixture);
    try {
      const members = await json(server, "/api/v1/capsules/cap_fixture/members", { headers: bootstrapHeaders });
      expect(members.members).toEqual([]);
    } finally {
      await close();
    }
  });

  test("projects a workspace-less app fixture using explicit owner and member records", async () => {
    const fixture = ownershipFixture("member", true);
    const { server, close } = await serverWithFixture(fixture);
    try {
      const apps = await json(server, "/api/v1/apps", { headers: bootstrapHeaders });
      expect(apps.apps).toEqual([expect.objectContaining({ capsuleId: "cap_fixture", role: "member", ownerDisplayName: "Fixture Owner" })]);
      const members = await json(server, "/api/v1/capsules/cap_fixture/members", { headers: bootstrapHeaders });
      expect(members).toEqual({
        owner: { accountId: "tsub_owner", displayName: "Fixture Owner" },
        members: [{ accountId: "tsub_local", displayName: "Local Developer", status: "active" }],
      });
      expect((await request(server, "/api/v1/install-plans", { method: "POST", headers: bootstrapHeaders, body: "{}" })).status).toBe(404);
    } finally {
      await close();
    }
  });

  test("keeps explicit app membership authoritative for a legacy Workspace viewer", async () => {
    const fixture = ownershipFixture("viewer");
    (fixture.capsules as Array<Record<string, unknown>>)[0]!.ownerAccountId = "tsub_owner";
    fixture.capsuleMembers = [{ capsuleId: "cap_fixture", accountId: "tsub_local", status: "active" }];
    const { server, close } = await serverWithFixture(fixture);
    try {
      expect((await json(server, "/api/v1/apps", { headers: bootstrapHeaders })).apps).toEqual([
        expect.objectContaining({ capsuleId: "cap_fixture", role: "member" }),
      ]);
      const plan = await request(server, "/api/v1/capsules/cap_fixture/plan", { method: "POST", headers: bootstrapHeaders, body: "{}" });
      expect(plan.status).toBe(201);
    } finally {
      await close();
    }
  });

  test("does not let legacy Workspace membership grant access past explicit app membership", async () => {
    for (const actorRole of ["member", "admin"] as const) {
      const fixture = ownershipFixture(actorRole);
      const capsules = fixture.capsules as Array<Record<string, unknown>>;
      capsules[0]!.ownerAccountId = "tsub_owner";
      fixture.capsuleMembers = [];
      fixture.runs = [
        { id: "run_fixture", workspaceId: "ws_local", capsuleId: "cap_fixture", type: "plan", status: "succeeded", requiresApproval: false, summary: "Fixture plan", createdBy: "tsub_owner", createdAt: "2026-01-01T00:00:00.000Z" },
      ];
      const { server, close } = await serverWithFixture(fixture);
      try {
        expect((await json(server, "/api/v1/apps", { headers: bootstrapHeaders })).apps).toEqual([]);
        const capsule = await request(server, "/api/v1/capsules/cap_fixture", { headers: bootstrapHeaders });
        expect(capsule.status).toBe(403);
        expect(await capsule.json()).toEqual(expect.objectContaining({ error: "app_access_denied" }));
        const run = await request(server, "/api/v1/runs/run_fixture", { headers: bootstrapHeaders });
        expect(run.status).toBe(403);
        expect(await run.json()).toEqual(expect.objectContaining({ error: "app_access_denied" }));
        const legacyCapsules = await json(server, "/api/v1/workspaces/ws_local/capsules", { headers: bootstrapHeaders });
        expect(legacyCapsules.capsules).toEqual([]);
      } finally {
        await close();
      }
    }
  });

  test("creates a Workspace, Source and Capsule and simulates plan/apply", async () => {
    const server = await createDevServer();
    const workspaceResponse = await request(server, "/api/v1/workspaces", { method: "POST", headers: bootstrapHeaders, body: JSON.stringify({ handle: "sample-product", displayName: "Sample Product" }) });
    expect(workspaceResponse.status).toBe(201);
    const workspaceId = ((await workspaceResponse.json()) as { workspace: { id: string } }).workspace.id;
    const sourceResponse = await request(server, "/api/v1/sources", { method: "POST", headers: bootstrapHeaders, body: JSON.stringify({ workspaceId, name: "sample-source", url: "https://example.test/sample.git", defaultRef: "main", defaultPath: "." }) });
    const sourceId = ((await sourceResponse.json()) as { source: { id: string } }).source.id;
    const capsuleResponse = await request(server, `/api/v1/workspaces/${workspaceId}/capsules`, { method: "POST", headers: bootstrapHeaders, body: JSON.stringify({ name: "sample", sourceId, environment: "dev", installConfigId: "default" }) });
    expect(capsuleResponse.status).toBe(201);
    const capsule = ((await capsuleResponse.json()) as { capsule: { id: string; status: string } }).capsule;
    expect(capsule.status).toBe("pending");
    const planResponse = await request(server, `/api/v1/capsules/${capsule.id}/plan`, { method: "POST", headers: bootstrapHeaders, body: "{}" });
    const runId = ((await planResponse.json()) as { run: { id: string } }).run.id;
    expect((await request(server, `/api/v1/runs/${runId}/apply`, { method: "POST", headers: bootstrapHeaders, body: "{}" })).status).toBe(200);
    const active = await json(server, `/api/v1/capsules/${capsule.id}`, { headers: bootstrapHeaders });
    expect((active.capsule as { status: string }).status).toBe("active");
  });

  test("creates and authorizes a canonical Interface for an OAuth principal", async () => {
    const server = await createDevServer();
    const session = await oauthSession(server, "interface-product");
    const interfaceResponse = await request(server, "/v1/interfaces", { method: "POST", headers: bootstrapHeaders, body: JSON.stringify({ workspaceId: "ws_local", name: "sample.api", ownerRef: { kind: "Workspace", id: "ws_local" }, spec: { type: "http.api", version: "v1", document: { baseUrl: "https://api.local.test" }, access: { visibility: "workspace" } }, resourceUri: "https://api.local.test" }) });
    expect(interfaceResponse.status).toBe(201);
    const iface = await interfaceResponse.json() as { metadata: { id: string } };
    const bindingResponse = await request(server, `/v1/interfaces/${iface.metadata.id}/bindings`, { method: "POST", headers: bootstrapHeaders, body: JSON.stringify({ subjectRef: { kind: "Principal", id: session.subject }, permissions: ["invoke"], delivery: { type: "oauth2" } }) });
    expect(bindingResponse.status).toBe(201);
    const listResponse = await request(server, `/v1/interfaces?workspaceId=ws_local&type=http.api&phase=Resolved&permission=invoke`, { headers: { authorization: `Bearer ${session.accessToken}` } });
    expect(((await listResponse.json()) as { interfaces: unknown[] }).interfaces).toHaveLength(1);
    const tokenResponse = await request(server, `/v1/interfaces/${iface.metadata.id}/token`, { method: "POST", headers: { authorization: `Bearer ${session.accessToken}`, "content-type": "application/json" }, body: JSON.stringify({ permission: "invoke" }) });
    expect(tokenResponse.status).toBe(200);
    expect(await tokenResponse.json()).toEqual(expect.objectContaining({ token_type: "Bearer", expires_in: 60, scope: "invoke", resource: "https://api.local.test" }));
  });

  test("rejects a non-loopback server origin by default", async () => {
    await expect(createDevServer({ origin: "http://0.0.0.0:8792" })).rejects.toThrow("allowNonLoopback");
  });

  test("requires a strong explicit bootstrap token for non-loopback exposure", async () => {
    await expect(createDevServer({ origin: "http://0.0.0.0:8792", allowNonLoopback: true })).rejects.toThrow("at least 32");
    await expect(createDevServer({ origin: "http://localhost:8792", allowNonLoopback: true })).rejects.toThrow("at least 32");
    await expect(createDevServer({ origin: "http://127.0.0.1:8792", allowNonLoopback: true, bootstrapToken: "short-token" })).rejects.toThrow("at least 32");
    await expect(createDevServer({ origin: "http://localhost:8792", allowNonLoopback: true, bootstrapToken: "   " })).rejects.toThrow("at least 32");
    expect((await createDevServer({ origin: "http://0.0.0.0:8792", allowNonLoopback: true, bootstrapToken: "x".repeat(32) })).origin).toBe("http://0.0.0.0:8792");
    const containerForwarded = await createDevServer({ origin: "http://localhost:8792", allowNonLoopback: true, bootstrapToken: "x".repeat(32) });
    expect(containerForwarded.origin).toBe("http://localhost:8792");
    expect((await containerForwarded.fetch(new Request("http://localhost:8792/healthz"))).status).toBe(200);
  });

  test("CLI fails closed when binding non-loopback without explicit 32+ char token even with loopback origin", async () => {
    const runCli = async (env: Record<string, string | undefined>): Promise<{ exitCode: number; stderr: string }> => {
      const mergedEnv: Record<string, string> = {};
      for (const [key, value] of Object.entries(process.env)) {
        if (value !== undefined && !key.startsWith("TAKOSUMI_DEV_")) mergedEnv[key] = value;
      }
      for (const [key, value] of Object.entries(env)) {
        if (value !== undefined) mergedEnv[key] = value;
      }
      const proc = Bun.spawn([process.execPath, "src/index.ts"], {
        cwd: join(import.meta.dir, ".."),
        env: mergedEnv,
        stdout: "pipe",
        stderr: "pipe",
      });
      const exitCode = await proc.exited;
      const stderr = await new Response(proc.stderr).text();
      return { exitCode, stderr };
    };

    const missingToken = await runCli({
      TAKOSUMI_DEV_HOST: "0.0.0.0",
      TAKOSUMI_DEV_ALLOW_NON_LOOPBACK: "1",
      TAKOSUMI_DEV_ORIGIN: "http://localhost:8792",
    });
    expect(missingToken.exitCode).not.toBe(0);
    expect(missingToken.stderr).toContain("at least 32");

    const defaultToken = await runCli({
      TAKOSUMI_DEV_HOST: "0.0.0.0",
      TAKOSUMI_DEV_ALLOW_NON_LOOPBACK: "1",
      TAKOSUMI_DEV_ORIGIN: "http://localhost:8792",
      TAKOSUMI_DEV_TOKEN: "takosumi-dev-token",
    });
    expect(defaultToken.exitCode).not.toBe(0);
    expect(defaultToken.stderr).toContain("at least 32");

    const disallowedBind = await runCli({
      TAKOSUMI_DEV_HOST: "0.0.0.0",
      TAKOSUMI_DEV_TOKEN: "x".repeat(32),
    });
    expect(disallowedBind.exitCode).not.toBe(0);
    expect(disallowedBind.stderr).toContain("TAKOSUMI_DEV_ALLOW_NON_LOOPBACK=1");
  });

  test("rejects mismatched, non-loopback, and malformed Host headers to prevent DNS rebinding", async () => {
    const server = await createDevServer();

    for (const allowedUrl of [
      "http://127.0.0.1:8792/healthz",
      "http://localhost:8792/healthz",
      "http://admin.localhost:8792/healthz",
      "http://[::1]:8792/healthz",
    ]) {
      const parsed = new URL(allowedUrl);
      const res = await server.fetch(new Request(allowedUrl, { headers: { host: parsed.host } }));
      expect({ allowedUrl, status: res.status }).toEqual({ allowedUrl, status: 200 });
    }

    // DNS rebinding attempts against GET, POST, and OPTIONS are rejected with 403, security headers, and no CORS headers
    const rebindGet = await server.fetch(new Request("http://rebind.attacker.example:8792/api/v1/workspaces", {
      headers: { ...bootstrapHeaders, host: "rebind.attacker.example:8792", origin: "http://localhost:3000" },
    }));
    expect(rebindGet.status).toBe(403);
    expect(await rebindGet.json()).toEqual(expect.objectContaining({ error: "invalid_host" }));
    expect(rebindGet.headers.get("x-content-type-options")).toBe("nosniff");
    expect(rebindGet.headers.get("access-control-allow-origin")).toBeNull();

    const rebindPost = await server.fetch(new Request("http://rebind.attacker.example:8792/_dev/interface-tokens", {
      method: "POST",
      headers: { ...bootstrapHeaders, host: "rebind.attacker.example:8792" },
      body: JSON.stringify({ interfaceId: "ifc_any", scope: "mcp.invoke" }),
    }));
    expect(rebindPost.status).toBe(403);
    expect(rebindPost.headers.get("access-control-allow-origin")).toBeNull();

    const rebindOptions = await server.fetch(new Request("http://rebind.attacker.example:8792/api/v1/workspaces", {
      method: "OPTIONS",
      headers: { host: "rebind.attacker.example:8792", origin: "http://localhost:3000" },
    }));
    expect(rebindOptions.status).toBe(403);
    expect(rebindOptions.headers.get("x-content-type-options")).toBe("nosniff");
    expect(rebindOptions.headers.get("access-control-allow-origin")).toBeNull();

    // Spoofed or malformed Host headers on loopback request URLs are rejected
    for (const badHost of [
      "rebind.attacker.example:8792",
      "localhost:8792",
      "",
      "127.0.0.1:8792, rebind.attacker.example:8792",
      "127.0.0.1:8792 evil.example",
      "user@127.0.0.1:8792",
      "127.0.0.1:",
      "127.0.0.1:99999",
    ]) {
      const res = await server.fetch(new Request("http://127.0.0.1:8792/healthz", { headers: { host: badHost } }));
      expect({ badHost, status: res.status }).toEqual({ badHost, status: 403 });
    }

    // Non-loopback origin restricts accepted Host to the exact configured origin hostname
    const lanServer = await createDevServer({
      origin: "http://dev.internal.test:8792",
      allowNonLoopback: true,
      bootstrapToken: "x".repeat(32),
    });
    expect((await lanServer.fetch(new Request("http://dev.internal.test:8792/healthz", { headers: { host: "dev.internal.test:8792" } }))).status).toBe(200);
    expect((await lanServer.fetch(new Request("http://rebind.attacker.example:8792/healthz"))).status).toBe(403);
    expect((await lanServer.fetch(new Request("http://127.0.0.1:8792/healthz"))).status).toBe(403);
  });
});

async function oauthSession(server: TakosumiDevServer, clientId: string): Promise<{ accessToken: string; subject: string }> {
  const verifier = "b".repeat(64);
  const challenge = base64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))));
  const redirectUri = "http://localhost:3000/callback";
  const authorize = new URL("/oauth/authorize", origin);
  authorize.search = new URLSearchParams({ response_type: "code", client_id: clientId, redirect_uri: redirectUri, scope: "openid profile", state: "state", code_challenge: challenge, code_challenge_method: "S256" }).toString();
  const approval = await server.fetch(new Request(authorize, { redirect: "manual" }));
  const code = new URL(approval.headers.get("location")!).searchParams.get("code")!;
  const tokenResponse = await request(server, "/oauth/token", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ grant_type: "authorization_code", code, client_id: clientId, redirect_uri: redirectUri, code_verifier: verifier }) });
  const tokens = await tokenResponse.json() as Record<string, string>;
  const userinfo = await json(server, "/oauth/userinfo", { headers: { authorization: `Bearer ${tokens.access_token}` } });
  return { accessToken: tokens.access_token!, subject: userinfo.sub as string };
}

function ownershipFixture(actorRole: "owner" | "admin" | "member" | "viewer", workspaceLess = false): Record<string, unknown> {
  const owner = { sub: actorRole === "owner" ? "tsub_local" : "tsub_owner", email: actorRole === "owner" ? "developer@local.test" : "owner@local.test", name: actorRole === "owner" ? "Local Developer" : "Fixture Owner" };
  const member = { sub: actorRole === "owner" ? "tsub_member" : "tsub_local", email: actorRole === "owner" ? "member@local.test" : "developer@local.test", name: actorRole === "owner" ? "Fixture Member" : "Local Developer" };
  return {
    principals: actorRole === "owner" ? [owner, member] : [member, owner],
    workspaces: workspaceLess ? [] : [{ id: "ws_local", handle: "local", displayName: "Local Workspace", type: "personal", ownerUserId: owner.sub, createdAt: "2026-01-01T00:00:00.000Z", updatedAt: "2026-01-01T00:00:00.000Z" }],
    memberships: workspaceLess ? {} : { ws_local: [owner.sub, member.sub] },
    workspaceMembers: workspaceLess ? [] : [{ workspaceId: "ws_local", accountId: member.sub, roles: [actorRole === "owner" ? "admin" : actorRole], status: "active" }],
    sources: [],
    capsules: [{ id: "cap_fixture", ...(workspaceLess ? { ownerAccountId: owner.sub } : { workspaceId: "ws_local" }), projectId: "prj_fixture", name: "Sample App", slug: "sample-app", sourceId: "src_fixture", installConfigId: "default", environment: "dev", currentStateGeneration: 1, status: "active", createdAt: "2026-01-01T00:00:00.000Z", updatedAt: "2026-01-01T00:00:00.000Z" }],
    capsuleMembers: workspaceLess ? [{ capsuleId: "cap_fixture", accountId: member.sub, status: "active" }] : [],
    runs: [],
    interfaces: [],
    bindings: [],
  };
}

async function serverWithFixture(fixture: Record<string, unknown>): Promise<{ server: TakosumiDevServer; close: () => Promise<void> }> {
  const path = join(process.env.TMPDIR ?? tmpdir(), `tk0118-dev-server-${crypto.randomUUID()}.json`);
  await Bun.write(path, JSON.stringify(fixture));
  return { server: await createDevServer({ stateFile: path }), close: () => rm(path, { force: true }) };
}

function request(server: TakosumiDevServer, path: string, init?: RequestInit): Promise<Response> {
  return server.fetch(new Request(new URL(path, origin), init));
}

async function json(server: TakosumiDevServer, path: string, init?: RequestInit): Promise<Record<string, unknown>> {
  const response = await request(server, path, init);
  expect(response.status).toBe(200);
  return await response.json() as Record<string, unknown>;
}

function base64Url(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64url");
}

async function verifyJwt(token: string, jwk: JsonWebKey): Promise<boolean> {
  const [header, payload, signature] = token.split(".");
  if (!header || !payload || !signature) return false;
  const key = await crypto.subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  return await crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    key,
    Buffer.from(signature, "base64url"),
    new TextEncoder().encode(`${header}.${payload}`),
  );
}
