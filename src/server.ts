import {
  DevOidcProvider,
  INTERFACE_OAUTH_DEFAULT_TTL_SECONDS,
  INTERFACE_OAUTH_MAX_DEV_TTL_SECONDS,
  derivePairwiseSubject,
  safeEqual,
  type InterfaceOAuthGrant,
} from "./oidc.ts";
import { DevStore, id, interfaceKeyOf } from "./store.ts";
import { TAKOSUMI_API_VERSION, type DevCapsule, type DevInterface, type DevInterfaceBinding } from "./types.ts";

const DEFAULT_BOOTSTRAP_TOKEN = "takosumi-dev-token";
const MAX_BODY_BYTES = 1024 * 1024;
const HANDLE_PATTERN = /^[a-z0-9][a-z0-9-]{1,38}$/u;
const NAME_PATTERN = /^[A-Za-z][A-Za-z0-9_.-]{0,127}$/u;
const PERMISSION_PATTERN = /^[\x21\x23-\x5b\x5d-\x7e]{1,256}$/u;
const INTERFACE_PHASES = new Set<DevInterface["status"]["phase"]>([
  "Pending",
  "Resolved",
  "NotReady",
  "Unknown",
  "Terminating",
  "Retired",
]);
const NO_STORE_HEADERS = {
  "cache-control": "no-store",
  pragma: "no-cache",
} as const;

export interface DevServerOptions {
  readonly origin?: string;
  readonly stateFile?: string;
  readonly bootstrapToken?: string;
  readonly allowedRedirectUris?: readonly string[];
  readonly allowedOrigins?: readonly string[];
  readonly allowNonLoopback?: boolean;
  readonly now?: () => number;
}

export interface TakosumiDevServer {
  readonly origin: string;
  readonly bootstrapToken: string;
  readonly store: DevStore;
  fetch(request: Request): Promise<Response>;
}

export async function createDevServer(options: DevServerOptions = {}): Promise<TakosumiDevServer> {
  const allowNonLoopback = options.allowNonLoopback ?? false;
  const origin = normalizeOrigin(options.origin ?? "http://127.0.0.1:8792", allowNonLoopback);
  const originHostname = normalizeHostname(new URL(origin).hostname);
  const explicitBootstrapToken = options.bootstrapToken?.trim() ?? "";
  const bootstrapToken = explicitBootstrapToken || DEFAULT_BOOTSTRAP_TOKEN;
  if (/\s/u.test(bootstrapToken) || bootstrapToken.length > 4_096) throw new TypeError("bootstrapToken must be a bounded token without whitespace");
  if ((allowNonLoopback || !isLoopbackHostname(originHostname)) && (!explicitBootstrapToken || bootstrapToken.length < 32)) {
    throw new TypeError("non-loopback exposure requires an explicit bootstrapToken of at least 32 characters");
  }
  const store = await DevStore.open(options.stateFile);
  const interfaceTokenValidator = (grant: InterfaceOAuthGrant): boolean => {
    const iface = store.interface(grant.interfaceId);
    if (!iface || iface.status.phase !== "Resolved") return false;
    if (iface.metadata.workspaceId !== grant.workspaceId) return false;
    if (grant.capsuleId !== undefined) {
      if (iface.metadata.ownerRef.kind !== "Capsule" || iface.metadata.ownerRef.id !== grant.capsuleId) return false;
    } else if (iface.metadata.ownerRef.kind === "Capsule") {
      return false;
    }
    if (!Number.isSafeInteger(iface.status.resolvedRevision) || iface.status.resolvedRevision < 1) return false;
    if (iface.status.resolvedRevision !== grant.interfaceResolvedRevision) return false;
    if (!iface.status.resourceUri || iface.status.resourceUri !== grant.audience) return false;
    if (!isValidInterfaceOAuthResourceUri(iface.status.resourceUri, allowNonLoopback)) return false;
    if (grant.interfaceKey !== interfaceKeyOf(iface)) return false;
    const binding = store.binding(grant.interfaceId, grant.interfaceBindingId);
    if (!binding || binding.status.phase !== "Ready") return false;
    if (binding.spec.subjectRef.id !== grant.subject) return false;
    return binding.spec.permissions.includes(grant.scope);
  };
  const oidc = await DevOidcProvider.create({
    origin,
    principal: store.principal,
    ...(options.allowedRedirectUris ? { allowedRedirectUris: options.allowedRedirectUris } : {}),
    ...(options.now ? { now: options.now } : {}),
    interfaceTokenValidator,
  });
  const allowedOrigins = new Set(options.allowedOrigins ?? []);

  return {
    origin,
    bootstrapToken,
    store,
    async fetch(request: Request): Promise<Response> {
      let requestUrl: URL;
      try {
        requestUrl = new URL(request.url);
      } catch {
        return secure(apiError("invalid_request", "request URL is invalid", 400));
      }
      if (!isAllowedRequestHost(request, requestUrl, originHostname)) {
        return secure(apiError("invalid_host", "Host header is not allowed", 403));
      }
      if (request.method === "OPTIONS") return cors(request, new Response(null, { status: 204 }), allowedOrigins);
      let response: Response;
      try {
        response = await route(request, requestUrl, { origin, bootstrapToken, allowNonLoopback, store, oidc });
      } catch (error) {
        response = error instanceof HttpError
          ? apiError(error.code, error.message, error.status)
          : apiError("internal_error", error instanceof Error ? error.message : "internal error", 500);
      }
      return cors(request, secure(response), allowedOrigins);
    },
  };
}

interface RouteContext {
  readonly origin: string;
  readonly bootstrapToken: string;
  readonly allowNonLoopback: boolean;
  readonly store: DevStore;
  readonly oidc: DevOidcProvider;
}

async function route(request: Request, url: URL, context: RouteContext): Promise<Response> {
  if (request.method === "GET" && url.pathname === "/healthz") {
    return json({ ok: true, product: "takosumi-dev-server", authority: "development-only" });
  }
  if (request.method === "GET" && url.pathname === "/.well-known/takosumi") {
    return json(wellKnown(context.origin));
  }
  if (request.method === "GET" && url.pathname === "/v1/capabilities") {
    return json(capabilities());
  }
  if (request.method === "GET" && (url.pathname === "/.well-known/openid-configuration" || url.pathname === "/.well-known/oauth-authorization-server")) {
    return json(context.oidc.discovery());
  }
  if (request.method === "GET" && url.pathname === "/oauth/jwks") return json(context.oidc.jwks());
  if (request.method === "GET" && url.pathname === "/oauth/authorize") return await context.oidc.authorize(url);
  if (request.method === "POST" && url.pathname === "/oauth/token") return await context.oidc.token(request);
  if (request.method === "GET" && url.pathname === "/oauth/userinfo") return await context.oidc.userinfo(request);
  if (request.method === "POST" && url.pathname === "/oauth/revoke") return await context.oidc.revoke(request);
  if (request.method === "POST" && url.pathname === "/oauth/introspect") return await context.oidc.introspect(request);

  const actor = authenticate(request, context);
  if (!actor) {
    const challenge = request.headers.has("authorization") ? 'Bearer error="invalid_token"' : "Bearer";
    return json({ error: "unauthenticated", message: "Bearer authentication is required" }, 401, { "www-authenticate": challenge, ...NO_STORE_HEADERS });
  }

  if (url.pathname === "/_dev/subjects" && request.method === "GET") {
    return await devResolveSubject(url, actor, context);
  }
  if (url.pathname === "/_dev/interface-tokens" && request.method === "POST") {
    return await devIssueInterfaceToken(request, actor, context);
  }
  if (url.pathname === "/_dev/interface-tokens/revoke" && request.method === "POST") {
    return await devRevokeInterfaceToken(request, actor, context);
  }
  const devInterfaceMatch = /^\/_dev\/interfaces\/([^/]+)$/u.exec(url.pathname);
  if (devInterfaceMatch && request.method === "PATCH") {
    return await devPatchInterfaceStatus(request, decode(devInterfaceMatch[1]!), actor, context);
  }

  if (url.pathname === "/api/v1/apps" && request.method === "GET") {
    return listApps(url, actor, context);
  }

  const appMembersMatch = /^\/api\/v1\/capsules\/([^/]+)\/members$/u.exec(url.pathname);
  if (appMembersMatch && request.method === "GET") {
    return listAppMembers(decode(appMembersMatch[1]!), actor, context);
  }

  if (url.pathname === "/api/v1/connections" && request.method === "GET") {
    // Development fixtures deliberately contain no provider credentials or connection authority.
    return json({ connections: [] });
  }

  if (url.pathname === "/api/v1/usage" && request.method === "GET") {
    // The fixture has no billing or usage records; never infer a payer from a legacy Workspace.
    return json({ usageEvents: [] });
  }

  if (url.pathname === "/api/v1/workspaces" && request.method === "GET") {
    return json({ workspaces: context.store.listWorkspaces(actor.subject) });
  }
  if (url.pathname === "/api/v1/workspaces" && request.method === "POST") {
    const body = await readObject(request);
    const handle = requiredString(body.handle, "handle", 39);
    const displayName = requiredString(body.displayName, "displayName", 128);
    if (!HANDLE_PATTERN.test(handle)) return apiError("invalid_request", "handle is invalid", 400);
    if (context.store.listWorkspaces(actor.subject).some((entry) => entry.handle === handle)) return apiError("conflict", "Workspace handle already exists", 409);
    const type = body.type === "personal" ? "personal" : "organization";
    return json({ workspace: await context.store.createWorkspace(actor.subject, { handle, displayName, type }) }, 201);
  }

  const workspaceMatch = /^\/api\/v1\/workspaces\/([^/]+)$/u.exec(url.pathname);
  if (workspaceMatch && request.method === "GET") {
    const workspaceId = decode(workspaceMatch[1]!);
    const denied = workspaceAccess(context.store, actor.subject, workspaceId);
    if (denied) return denied;
    return json({ workspace: context.store.workspace(workspaceId) });
  }

  const capsulesMatch = /^\/api\/v1\/workspaces\/([^/]+)\/capsules$/u.exec(url.pathname);
  if (capsulesMatch) {
    const workspaceId = decode(capsulesMatch[1]!);
    const denied = workspaceAccess(context.store, actor.subject, workspaceId);
    if (denied) return denied;
    if (request.method === "GET") return json({ capsules: context.store.listCapsules(workspaceId).filter((entry) => appAccessRole(entry, actor.subject, context) && (url.searchParams.get("includeDestroyed") === "true" || entry.status !== "destroyed")) });
    if (request.method === "POST") {
      if (!legacyWorkspaceAppRole(workspaceId, actor.subject, context)) return apiError("app_access_denied", "App management access denied", 403);
      const body = await readObject(request);
      const name = requiredString(body.name, "name", 128);
      const sourceId = requiredString(body.sourceId, "sourceId", 256);
      const source = context.store.source(sourceId);
      if (!source || source.workspaceId !== workspaceId) return apiError("invalid_request", "sourceId does not belong to Workspace", 400);
      const capsule = await context.store.createCapsule(workspaceId, {
        name,
        sourceId,
        ...(optionalString(body.environment, 64) ? { environment: optionalString(body.environment, 64)! } : {}),
        ...(optionalString(body.installConfigId, 256) ? { installConfigId: optionalString(body.installConfigId, 256)! } : {}),
      });
      return json({ capsule }, 201);
    }
  }

  const capsuleMatch = /^\/api\/v1\/capsules\/([^/]+)$/u.exec(url.pathname);
  if (capsuleMatch && request.method === "GET") {
    const capsule = context.store.capsule(decode(capsuleMatch[1]!));
    if (!capsule) return apiError("not_found", "Capsule not found", 404);
    if (!appAccessRole(capsule, actor.subject, context)) return apiError("app_access_denied", "App access denied", 403);
    return json({ capsule });
  }

  if (url.pathname === "/api/v1/sources") {
    const workspaceId = url.searchParams.get("workspaceId") ?? "";
    if (request.method === "GET") {
      const denied = workspaceAccess(context.store, actor.subject, workspaceId);
      return denied ?? json({ sources: context.store.listSources(workspaceId) });
    }
    if (request.method === "POST") {
      const body = await readObject(request);
      const bodyWorkspaceId = requiredString(body.workspaceId, "workspaceId", 256);
      const denied = workspaceAccess(context.store, actor.subject, bodyWorkspaceId);
      if (denied) return denied;
      if (!legacyWorkspaceAppRole(bodyWorkspaceId, actor.subject, context)) {
        return apiError("app_access_denied", "App management access denied", 403);
      }
      const source = await context.store.createSource(bodyWorkspaceId, {
        name: requiredString(body.name, "name", 128),
        url: absoluteHttpUrl(body.url, "url"),
        defaultRef: optionalString(body.defaultRef, 256) ?? "main",
        defaultPath: optionalString(body.defaultPath, 1_024) ?? ".",
      });
      return json({ source }, 201);
    }
  }

  const sourceMatch = /^\/api\/v1\/sources\/([^/]+)$/u.exec(url.pathname);
  if (sourceMatch) {
    const source = context.store.source(decode(sourceMatch[1]!));
    if (!source) return apiError("not_found", "Source not found", 404);
    const denied = workspaceAccess(context.store, actor.subject, source.workspaceId);
    if (denied) return denied;
    if (request.method === "GET") return json({ source });
    if (request.method === "PATCH") {
      if (!legacyWorkspaceAppRole(source.workspaceId, actor.subject, context)) {
        return apiError("app_access_denied", "App management access denied", 403);
      }
      const body = await readObject(request);
      const updated = await context.store.updateSource(source.id, {
        ...(optionalString(body.defaultRef, 256) ? { defaultRef: optionalString(body.defaultRef, 256)! } : {}),
        ...(optionalString(body.defaultPath, 1_024) ? { defaultPath: optionalString(body.defaultPath, 1_024)! } : {}),
      });
      return json({ source: updated });
    }
  }

  const syncMatch = /^\/api\/v1\/sources\/([^/]+)\/sync$/u.exec(url.pathname);
  if (syncMatch && request.method === "POST") {
    const source = context.store.source(decode(syncMatch[1]!));
    if (!source) return apiError("not_found", "Source not found", 404);
    const denied = workspaceAccess(context.store, actor.subject, source.workspaceId);
    if (denied) return denied;
    if (!legacyWorkspaceAppRole(source.workspaceId, actor.subject, context)) {
      return apiError("app_access_denied", "App management access denied", 403);
    }
    const run = await context.store.createRun({ workspaceId: source.workspaceId, type: "source_sync", status: "succeeded", requiresApproval: false, summary: "Development fixture source synchronized", createdBy: actor.subject });
    return json({ run }, 201);
  }

  const planMatch = /^\/api\/v1\/capsules\/([^/]+)\/plan$/u.exec(url.pathname);
  if (planMatch && request.method === "POST") {
    const capsule = context.store.capsule(decode(planMatch[1]!));
    if (!capsule) return apiError("not_found", "Capsule not found", 404);
    if (!appAccessRole(capsule, actor.subject, context)) return apiError("app_access_denied", "App access denied", 403);
    if (!capsule.workspaceId) return apiError("not_implemented", "Workspace-less plan fixtures are not implemented", 501);
    const run = await context.store.createRun({ workspaceId: capsule.workspaceId, capsuleId: capsule.id, type: "plan", status: "succeeded", requiresApproval: false, summary: "Development fixture plan; no infrastructure was changed", createdBy: actor.subject });
    return json({ run }, 201);
  }

  const runMatch = /^\/api\/v1\/runs\/([^/]+)$/u.exec(url.pathname);
  if (runMatch && request.method === "GET") {
    const run = context.store.run(decode(runMatch[1]!));
    if (!run) return apiError("not_found", "Run not found", 404);
    const denied = workspaceAccess(context.store, actor.subject, run.workspaceId);
    if (denied) return denied;
    if (run.capsuleId !== undefined) {
      const capsule = context.store.capsule(run.capsuleId);
      if (!capsule || !appAccessRole(capsule, actor.subject, context)) {
        return apiError("app_access_denied", "App access denied", 403);
      }
    }
    return json({ run });
  }

  const runActionMatch = /^\/api\/v1\/runs\/([^/]+)\/(apply|approve)$/u.exec(url.pathname);
  if (runActionMatch && request.method === "POST") {
    const run = context.store.run(decode(runActionMatch[1]!));
    if (!run) return apiError("not_found", "Run not found", 404);
    const denied = workspaceAccess(context.store, actor.subject, run.workspaceId);
    if (denied) return denied;
    if (run.capsuleId !== undefined) {
      const capsule = context.store.capsule(run.capsuleId);
      if (!capsule || !appAccessRole(capsule, actor.subject, context)) return apiError("app_access_denied", "App access denied", 403);
    } else if (!legacyWorkspaceAppRole(run.workspaceId, actor.subject, context)) {
      return apiError("app_access_denied", "App management access denied", 403);
    }
    if (runActionMatch[2] === "apply" && run.capsuleId) await context.store.activateCapsule(run.capsuleId);
    return json({ run: { ...run, status: "succeeded", requiresApproval: false } });
  }

  if (url.pathname === "/v1/interfaces" || url.pathname === "/api/v1/interfaces") {
    if (request.method === "GET") return listInterfaces(url, actor, context);
    if (request.method === "POST") return await createInterface(request, actor, context);
  }

  const interfaceMatch = /^\/(?:api\/)?v1\/interfaces\/([^/]+)$/u.exec(url.pathname);
  if (interfaceMatch) {
    if (request.method === "GET" && !actor.bootstrap) {
      const permission = singlePermissionParam(url);
      if (!permission) {
        return apiError("invalid_request", "permission query parameter is required", 400);
      }
      const iface = runtimeAccessibleInterface(context.store, decode(interfaceMatch[1]!), actor.subject, actor.publicSubject, permission);
      if (!iface) return apiError("not_found", "Interface not found", 404);
      return withEtag(iface, 200);
    }
    const iface = context.store.interface(decode(interfaceMatch[1]!));
    if (!iface) return apiError("not_found", "Interface not found", 404);
    const denied = workspaceAccess(context.store, actor.subject, iface.metadata.workspaceId);
    if (denied) return denied;
    if (request.method === "GET") return withEtag(iface, 200);
    if (request.method === "PATCH") return await updateInterface(request, iface, actor, context);
    if (request.method === "DELETE") return await retireInterface(request, iface, actor, context);
  }

  const bindingsMatch = /^\/(?:api\/)?v1\/interfaces\/([^/]+)\/bindings$/u.exec(url.pathname);
  if (bindingsMatch) {
    if (request.method === "POST" && !actor.bootstrap) {
      return apiError("forbidden", "bootstrap token is required to create bindings", 403);
    }
    if (request.method !== "GET" && request.method !== "POST") return apiError("not_found", "Route not found", 404);
    const iface = context.store.interface(decode(bindingsMatch[1]!));
    if (request.method === "GET") {
      if (!actor.bootstrap) {
        const permission = singlePermissionParam(url);
        if (!permission) return apiError("invalid_request", "permission query parameter is required", 400);
        const accessible = runtimeAccessibleInterface(context.store, decode(bindingsMatch[1]!), actor.subject, actor.publicSubject, permission);
        if (!accessible) return apiError("not_found", "Interface not found", 404);
        return json({ bindings: context.store.listBindings(accessible.metadata.id).filter((binding) =>
          binding.status.phase === "Ready" &&
          binding.spec.subjectRef.kind === "Principal" &&
          binding.spec.subjectRef.id === actor.publicSubject &&
          binding.spec.permissions.includes(permission),
        ) });
      }
      if (!iface) return apiError("not_found", "Interface not found", 404);
      const denied = workspaceAccess(context.store, actor.subject, iface.metadata.workspaceId);
      if (denied) return denied;
      const permission = url.searchParams.get("permission");
      return json({ bindings: context.store.listBindings(iface.metadata.id).filter((binding) => binding.status.phase === "Ready" && (!permission || binding.spec.permissions.includes(permission))) });
    }
    if (request.method === "POST") {
      if (!iface) return apiError("not_found", "Interface not found", 404);
      const denied = workspaceAccess(context.store, actor.subject, iface.metadata.workspaceId);
      if (denied) return denied;
      if (iface.status.phase === "Retired") return apiError("not_ready", "Interface is Retired", 409);
      const body = await readObject(request);
      const subjectRef = record(body.subjectRef, "subjectRef");
      const permissions = stringArray(body.permissions, "permissions", 64);
      if (!permissions.every((permission) => PERMISSION_PATTERN.test(permission))) return apiError("invalid_request", "permission token is invalid", 400);
      const parsedSubjectRef = {
        kind: subjectKind(subjectRef.kind),
        id: requiredString(subjectRef.id, "subjectRef.id", 256),
      };
      const deliveryType = optionalString(record(body.delivery, "delivery").type, 128) ?? "none";
      const created = await context.store.createBindingForInterface(iface.metadata.id, (current) => {
        if (current.status.phase === "Retired") {
          throw new HttpError("not_ready", "Interface is Retired", 409);
        }
        const now = new Date().toISOString();
        return {
          apiVersion: TAKOSUMI_API_VERSION,
          kind: "InterfaceBinding",
          metadata: { id: id("ifb"), workspaceId: current.metadata.workspaceId, generation: 1, createdAt: now, updatedAt: now },
          spec: {
            interfaceId: current.metadata.id,
            subjectRef: parsedSubjectRef,
            permissions,
            delivery: { type: deliveryType },
          },
          status: { phase: "Ready", observedInterfaceRevision: current.status.resolvedRevision },
        };
      });
      if (!created) return apiError("not_found", "Interface not found", 404);
      return json(created, 201);
    }
  }

  const bindingItemMatch = /^\/(?:api\/)?v1\/interfaces\/([^/]+)\/bindings\/([^/]+)$/u.exec(url.pathname);
  if (bindingItemMatch) {
    if (request.method === "DELETE" && !actor.bootstrap) {
      return apiError("forbidden", "bootstrap token is required to revoke bindings", 403);
    }
    if (request.method !== "GET" && request.method !== "DELETE") return apiError("not_found", "Route not found", 404);
    const iface = context.store.interface(decode(bindingItemMatch[1]!));
    const bindingId = decode(bindingItemMatch[2]!);
    if (request.method === "GET") {
      if (!actor.bootstrap) {
        const permission = singlePermissionParam(url);
        if (!permission) return apiError("invalid_request", "permission query parameter is required", 400);
        const accessible = runtimeAccessibleInterface(context.store, decode(bindingItemMatch[1]!), actor.subject, actor.publicSubject, permission);
        const binding = accessible && context.store.binding(accessible.metadata.id, bindingId);
        if (!binding || binding.status.phase !== "Ready" || binding.spec.subjectRef.kind !== "Principal" || binding.spec.subjectRef.id !== actor.publicSubject || !binding.spec.permissions.includes(permission)) {
          return apiError("not_found", "InterfaceBinding not found", 404);
        }
        return json(binding);
      }
      if (!iface) return apiError("not_found", "Interface not found", 404);
      const denied = workspaceAccess(context.store, actor.subject, iface.metadata.workspaceId);
      if (denied) return denied;
      const binding = context.store.binding(iface.metadata.id, bindingId);
      if (!binding) return apiError("not_found", "InterfaceBinding not found", 404);
      return json(binding);
    }
    if (request.method === "DELETE") {
      if (!iface) return apiError("not_found", "Interface not found", 404);
      const denied = workspaceAccess(context.store, actor.subject, iface.metadata.workspaceId);
      if (denied) return denied;
      const revoked = await context.store.revokeBinding(iface.metadata.id, bindingId);
      if (!revoked) return apiError("not_found", "InterfaceBinding not found", 404);
      context.oidc.revokeInterfaceTokensWhere((grant) => grant.interfaceId === iface.metadata.id && grant.interfaceBindingId === bindingId);
      return json(revoked);
    }
  }

  const tokenMatch = /^\/(?:api\/)?v1\/interfaces\/([^/]+)\/token$/u.exec(url.pathname);
  if (tokenMatch && request.method === "POST") {
    if (actor.bootstrap) return apiError("forbidden", "runtime OIDC token is required", 403);
    const iface = context.store.interface(decode(tokenMatch[1]!));
    if (!iface) return apiError("not_found", "Interface not found", 404);
    const denied = workspaceAccess(context.store, actor.subject, iface.metadata.workspaceId);
    if (denied) return denied;
    if (iface.status.phase !== "Resolved") return apiError("not_ready", "Interface is not Resolved", 409);
    const body = await readObject(request);
    const permission = requiredString(body.permission, "permission", 256);
    if (!PERMISSION_PATTERN.test(permission)) return apiError("invalid_request", "permission token is invalid", 400);
    const binding = context.store.listBindings(iface.metadata.id).find((entry) => entry.status.phase === "Ready" && entry.spec.subjectRef.kind === "Principal" && entry.spec.subjectRef.id === actor.publicSubject && entry.spec.permissions.includes(permission));
    if (!binding) return apiError("forbidden", "no Ready InterfaceBinding grants this permission", 403);
    const resource = iface.status.resourceUri;
    if (!resource) return apiError("not_ready", "Interface has no resolved resource URI", 409);
    interfaceOAuthResourceUri(resource, "resourceUri", context.allowNonLoopback);
    if (!Number.isSafeInteger(iface.status.resolvedRevision) || iface.status.resolvedRevision < 1) {
      return apiError("not_ready", "Interface has no valid resolvedRevision", 409);
    }
    const key = interfaceKeyOf(iface);
    const issued = context.oidc.issueInterfaceToken({
      subject: actor.publicSubject,
      audience: resource,
      scope: permission,
      workspaceId: iface.metadata.workspaceId,
      ...(iface.metadata.ownerRef.kind === "Capsule" ? { capsuleId: iface.metadata.ownerRef.id } : {}),
      interfaceId: iface.metadata.id,
      interfaceBindingId: binding.metadata.id,
      interfaceResolvedRevision: iface.status.resolvedRevision,
      ...(key !== undefined ? { interfaceKey: key } : {}),
      ttlSeconds: INTERFACE_OAUTH_DEFAULT_TTL_SECONDS,
      maxTtlSeconds: INTERFACE_OAUTH_DEFAULT_TTL_SECONDS,
    });
    return json({
      access_token: issued.accessToken,
      token_type: issued.tokenType,
      expires_in: issued.expiresIn,
      expires_at: new Date(issued.expiresAt).toISOString(),
      scope: issued.scope,
      resource: issued.resource,
    }, 200, NO_STORE_HEADERS);
  }

  const uiSurfacesMatch = /^\/api\/v1\/workspaces\/([^/]+)\/ui-surfaces$/u.exec(url.pathname);
  if (uiSurfacesMatch && request.method === "GET") {
    const workspaceId = decode(uiSurfacesMatch[1]!);
    const denied = workspaceAccess(context.store, actor.subject, workspaceId);
    if (denied) return denied;
    const capsuleIdFilter = url.searchParams.get("capsuleId");
    const interfaces = context.store.listInterfaces(workspaceId).filter((iface) => {
      if (iface.status.phase !== "Resolved") return false;
      if (capsuleIdFilter && (iface.metadata.ownerRef.kind !== "Capsule" || iface.metadata.ownerRef.id !== capsuleIdFilter)) {
        return false;
      }
      const requiredPermission = iface.spec.type === "interface.ui.surface" ? "ui.open" : iface.spec.type === "ui.surface" ? "open" : null;
      if (!requiredPermission) return false;
      return context.store.listBindings(iface.metadata.id).some((binding) => binding.status.phase === "Ready" && (actor.bootstrap || (binding.spec.subjectRef.kind === "Principal" && binding.spec.subjectRef.id === actor.publicSubject)) && binding.spec.permissions.includes(requiredPermission));
    });
    return json({ interfaces });
  }

  // This fixture server has no install-plan persistence/preflight model yet.
  if (url.pathname === "/api/v1/install-plans") return apiError("not_found", "Route not found", 404);

  if (url.pathname.startsWith("/api/v1/") || url.pathname.startsWith("/v1/")) {
    return apiError("not_implemented", "This development server does not implement that Takosumi capability", 501);
  }
  return apiError("not_found", "Route not found", 404);
}

interface Actor {
  readonly subject: string;
  readonly publicSubject: string;
  readonly bootstrap: boolean;
}

function authenticate(request: Request, context: RouteContext): Actor | null {
  const raw = request.headers.get("authorization")?.trim() ?? "";
  const token = /^Bearer\s+(\S+)$/iu.exec(raw)?.[1];
  if (token && safeEqual(token, context.bootstrapToken)) {
    return { subject: context.store.principal.sub, publicSubject: context.store.principal.sub, bootstrap: true };
  }
  const grant = context.oidc.authenticate(request);
  return grant ? { subject: grant.principal.sub, publicSubject: grant.publicSubject, bootstrap: false } : null;
}

async function devResolveSubject(url: URL, actor: Actor, context: RouteContext): Promise<Response> {
  if (!actor.bootstrap) return apiError("forbidden", "bootstrap token is required for dev fixture helpers", 403);
  const clientId = requiredString(url.searchParams.get("clientId") ?? url.searchParams.get("client_id"), "clientId", 256);
  const requestedSub = optionalString(url.searchParams.get("sub"), 256);
  const principal = requestedSub ? context.store.principalBySubject(requestedSub) : context.store.principal;
  if (!principal) return apiError("not_found", "Principal not found", 404);
  const pairwiseSubject = await derivePairwiseSubject(clientId, principal.sub);
  return json({
    principalSub: principal.sub,
    email: principal.email,
    name: principal.name,
    clientId,
    pairwiseSubject,
  }, 200, NO_STORE_HEADERS);
}

async function devPatchInterfaceStatus(
  request: Request,
  interfaceId: string,
  actor: Actor,
  context: RouteContext,
): Promise<Response> {
  if (!actor.bootstrap) return apiError("forbidden", "bootstrap token is required for dev fixture helpers", 403);
  if (!context.store.interface(interfaceId)) return apiError("not_found", "Interface not found", 404);
  const body = await readObject(request);
  const allowedKeys = new Set(["resourceUri", "resolvedRevision", "phase"]);
  const keys = Object.keys(body);
  if (keys.length === 0 || keys.some((key) => !allowedKeys.has(key))) {
    return apiError("invalid_request", "body must specify one or more of resourceUri, resolvedRevision, phase", 400);
  }
  const resourceUri = body.resourceUri === undefined ? undefined : absoluteHttpUrlRaw(body.resourceUri, "resourceUri");
  const requestedRevision = optionalPositiveInt(body.resolvedRevision, "resolvedRevision");
  let phase: DevInterface["status"]["phase"] | undefined;
  if (body.phase !== undefined) {
    if (typeof body.phase !== "string" || !INTERFACE_PHASES.has(body.phase as DevInterface["status"]["phase"])) {
      return apiError("invalid_request", "phase is invalid", 400);
    }
    phase = body.phase as DevInterface["status"]["phase"];
  }
  const updated = await context.store.updateInterfaceAtomic(interfaceId, (current) => {
    if (request.headers.has("if-match")) requireEtag(request, current);
    const nextPhase = phase ?? current.status.phase;
    if (current.status.phase === "Retired" && nextPhase !== "Retired") {
      throw new HttpError("conflict", "Retired Interface cannot be restored", 409);
    }
    if (requestedRevision !== null && requestedRevision < current.status.resolvedRevision) {
      throw new HttpError("invalid_request", "resolvedRevision cannot move backwards", 400);
    }
    const now = new Date().toISOString();
    const nextGeneration = current.metadata.generation + 1;
    const nextRevision = requestedRevision ?? (resourceUri !== undefined ? current.status.resolvedRevision + 1 : current.status.resolvedRevision);
    const nextResourceUri = nextPhase === "Retired" ? undefined : (resourceUri ?? current.status.resourceUri);
    return {
      ...current,
      metadata: {
        ...current.metadata,
        generation: nextGeneration,
        updatedAt: now,
      },
      status: {
        phase: nextPhase,
        observedGeneration: nextGeneration,
        resolvedRevision: nextRevision,
        ...(nextPhase !== "Retired" && current.status.resolvedInputs !== undefined ? { resolvedInputs: current.status.resolvedInputs } : {}),
        ...(nextResourceUri !== undefined ? { resourceUri: nextResourceUri } : {}),
      },
    };
  });
  if (!updated) return apiError("not_found", "Interface not found", 404);
  context.oidc.revokeInterfaceTokensWhere((grant) =>
    grant.interfaceId === updated.metadata.id &&
    (updated.status.phase !== "Resolved" ||
      grant.interfaceResolvedRevision !== updated.status.resolvedRevision ||
      grant.audience !== updated.status.resourceUri),
  );
  return withEtag(updated, 200);
}

async function devIssueInterfaceToken(request: Request, actor: Actor, context: RouteContext): Promise<Response> {
  if (!actor.bootstrap) return apiError("forbidden", "bootstrap token is required to mint dev Interface tokens", 403);
  const body = await readObject(request);
  const interfaceId = optionalAliasString(body, "interfaceId", "interface_id", 256);
  const workspaceId = optionalAliasString(body, "workspaceId", "workspace_id", 256);
  const capsuleId = optionalAliasString(body, "capsuleId", "capsule_id", 256);
  const interfaceKey = optionalAliasString(body, "interfaceKey", "interface_key", 128);
  const bindingId = optionalAliasString(body, "bindingId", "binding_id", 256);
  const clientId = optionalAliasString(body, "clientId", "client_id", 256);
  const principalSub = optionalAliasString(body, "principalSub", "principal_sub", 256);
  const explicitSubject = body.subject === undefined ? null : requiredString(body.subject, "subject", 256);
  const expectedAud = optionalAliasString(body, "aud", "resource", 2_048);
  const scope = requiredAliasString(body, "scope", "permission", 256);
  if (!PERMISSION_PATTERN.test(scope)) return apiError("invalid_request", "scope must be one RFC 6749 Interface permission token", 400);

  const expectedRevision = optionalAliasPositiveInt(body, "interfaceResolvedRevision", "interface_resolved_revision");
  const ttlSeconds = optionalAliasPositiveInt(body, "ttlSeconds", "ttl_seconds") ?? INTERFACE_OAUTH_DEFAULT_TTL_SECONDS;
  if (ttlSeconds > INTERFACE_OAUTH_MAX_DEV_TTL_SECONDS) {
    return apiError("invalid_request", `ttlSeconds must be between 1 and ${INTERFACE_OAUTH_MAX_DEV_TTL_SECONDS}`, 400);
  }
  if (expectedAud !== null) interfaceOAuthResourceUri(expectedAud, "aud", context.allowNonLoopback);

  let iface: DevInterface;
  if (interfaceId !== null) {
    const found = context.store.interface(interfaceId);
    if (!found) return apiError("not_found", "Interface fixture not found", 404);
    if (workspaceId !== null && found.metadata.workspaceId !== workspaceId) {
      return apiError("conflict", "workspaceId does not match registered Interface fixture", 409);
    }
    if (interfaceKey !== null && interfaceKeyOf(found) !== interfaceKey && found.metadata.name !== interfaceKey) {
      return apiError("conflict", "interfaceKey does not match registered Interface fixture", 409);
    }
    iface = found;
  } else if (workspaceId !== null && interfaceKey !== null) {
    if (!context.store.workspace(workspaceId)) return apiError("not_found", "Workspace not found", 404);
    const activeMatches = context.store.findInterfacesByKeyOrName(workspaceId, interfaceKey, capsuleId ?? undefined, false);
    if (activeMatches.length === 0) {
      const retiredMatches = context.store.findInterfacesByKeyOrName(workspaceId, interfaceKey, capsuleId ?? undefined, true);
      if (retiredMatches.length > 0) return apiError("not_ready", "Interface fixture is Retired", 409);
      return apiError("not_found", "Interface fixture not found", 404);
    }
    if (activeMatches.length > 1) {
      return apiError("invalid_request", "multiple Interface fixtures match interfaceKey; specify interfaceId or capsuleId", 400);
    }
    iface = activeMatches[0]!;
  } else {
    return apiError("invalid_request", "specify interfaceId or both workspaceId and interfaceKey", 400);
  }

  if (!context.store.workspace(iface.metadata.workspaceId)) return apiError("not_found", "Workspace not found", 404);
  if (iface.status.phase !== "Resolved") return apiError("not_ready", "Interface fixture is not Resolved", 409);
  if (capsuleId !== null && (iface.metadata.ownerRef.kind !== "Capsule" || iface.metadata.ownerRef.id !== capsuleId)) {
    return apiError("conflict", "capsuleId does not match registered Interface fixture ownerRef", 409);
  }
  const resourceUri = iface.status.resourceUri;
  if (!resourceUri) return apiError("not_ready", "Interface fixture has no resolved resourceUri", 409);
  interfaceOAuthResourceUri(resourceUri, "resourceUri", context.allowNonLoopback);
  if (expectedAud !== null && expectedAud !== resourceUri) {
    return apiError("conflict", "aud does not match registered Interface resourceUri", 409);
  }
  if (!Number.isSafeInteger(iface.status.resolvedRevision) || iface.status.resolvedRevision < 1) {
    return apiError("not_ready", "Interface fixture has no valid resolvedRevision", 409);
  }
  if (expectedRevision !== null && expectedRevision !== iface.status.resolvedRevision) {
    return apiError("conflict", "interfaceResolvedRevision does not match registered Interface fixture", 409);
  }

  let expectedSubject: string | null = explicitSubject;
  if (clientId !== null) {
    const principal = principalSub ? context.store.principalBySubject(principalSub) : context.store.principal;
    if (!principal) return apiError("not_found", "Principal not found", 404);
    const derived = await derivePairwiseSubject(clientId, principal.sub);
    if (explicitSubject !== null && explicitSubject !== derived) {
      return apiError("invalid_request", "subject does not match derived pairwise subject for clientId", 400);
    }
    expectedSubject = derived;
  } else if (principalSub !== null) {
    return apiError("invalid_request", "principalSub requires clientId", 400);
  }

  const readyBindings = context.store.listBindings(iface.metadata.id)
    .filter((entry) => entry.status.phase === "Ready" && entry.spec.permissions.includes(scope));

  let binding: DevInterfaceBinding;
  if (bindingId !== null) {
    const found = readyBindings.find((entry) => entry.metadata.id === bindingId);
    if (!found) return apiError("forbidden", "no Ready InterfaceBinding matches bindingId and scope", 403);
    if (expectedSubject !== null && found.spec.subjectRef.id !== expectedSubject) {
      return apiError("forbidden", "InterfaceBinding subject does not match requested subject", 403);
    }
    binding = found;
  } else if (expectedSubject !== null) {
    const matches = readyBindings.filter((entry) => entry.spec.subjectRef.id === expectedSubject);
    if (matches.length === 0) return apiError("forbidden", "no Ready InterfaceBinding grants this scope for the requested subject", 403);
    if (matches.length > 1) return apiError("invalid_request", "multiple Ready InterfaceBindings match; specify bindingId", 400);
    binding = matches[0]!;
  } else {
    if (readyBindings.length === 0) return apiError("forbidden", "no Ready InterfaceBinding grants this scope", 403);
    if (readyBindings.length > 1) return apiError("invalid_request", "multiple Ready InterfaceBindings match; specify bindingId, subject, or clientId", 400);
    binding = readyBindings[0]!;
  }

  const key = interfaceKeyOf(iface);
  const issued = context.oidc.issueInterfaceToken({
    subject: binding.spec.subjectRef.id,
    audience: resourceUri,
    scope,
    workspaceId: iface.metadata.workspaceId,
    ...(iface.metadata.ownerRef.kind === "Capsule" ? { capsuleId: iface.metadata.ownerRef.id } : {}),
    interfaceId: iface.metadata.id,
    interfaceBindingId: binding.metadata.id,
    interfaceResolvedRevision: iface.status.resolvedRevision,
    ...(key !== undefined ? { interfaceKey: key } : {}),
    ttlSeconds,
    maxTtlSeconds: INTERFACE_OAUTH_MAX_DEV_TTL_SECONDS,
  });

  return json({
    access_token: issued.accessToken,
    token_type: issued.tokenType,
    expires_in: issued.expiresIn,
    expires_at: new Date(issued.expiresAt).toISOString(),
    scope: issued.scope,
    resource: issued.resource,
    claims: issued.claims,
  }, 201, NO_STORE_HEADERS);
}

async function devRevokeInterfaceToken(request: Request, actor: Actor, context: RouteContext): Promise<Response> {
  if (!actor.bootstrap) return apiError("forbidden", "bootstrap token is required to revoke dev Interface tokens", 403);
  const body = await readObject(request);
  const token = requiredString(body.token, "token", 8_192);
  const revoked = context.oidc.revokeInterfaceToken(token);
  return json({ revoked }, 200, NO_STORE_HEADERS);
}

function singlePermissionParam(url: URL): string | null {
  const values = url.searchParams.getAll("permission");
  if (values.length !== 1) return null;
  const permission = values[0]!;
  return PERMISSION_PATTERN.test(permission) ? permission : null;
}

function runtimeAccessibleInterface(store: DevStore, interfaceId: string, subject: string, publicSubject: string, permission: string): DevInterface | null {
  const iface = store.interface(interfaceId);
  if (
    !iface ||
    !store.workspace(iface.metadata.workspaceId) ||
    !store.canAccessWorkspace(subject, iface.metadata.workspaceId) ||
    iface.status.phase === "Retired" ||
    !store.listBindings(iface.metadata.id).some((binding) =>
      binding.status.phase === "Ready" &&
      binding.spec.subjectRef.kind === "Principal" &&
      binding.spec.subjectRef.id === publicSubject &&
      binding.spec.permissions.includes(permission),
    )
  ) return null;
  return iface;
}

function hasReadyPrincipalBinding(store: DevStore, interfaceId: string, subject: string, permission: string): boolean {
  return store.listBindings(interfaceId).some((binding) =>
    binding.status.phase === "Ready" &&
    binding.spec.subjectRef.kind === "Principal" &&
    binding.spec.subjectRef.id === subject &&
    binding.spec.permissions.includes(permission),
  );
}

function listInterfaces(url: URL, actor: Actor, context: RouteContext): Response {
  const workspaceId = url.searchParams.get("workspaceId") ?? "";
  const denied = workspaceAccess(context.store, actor.subject, workspaceId);
  if (denied) return denied;
  const permission = actor.bootstrap ? url.searchParams.get("permission") : singlePermissionParam(url);
  if (!actor.bootstrap && !permission) {
    return apiError("invalid_request", "permission query parameter is required", 400);
  }
  const keyFilter = url.searchParams.get("key");
  const capsuleIdFilter = url.searchParams.get("capsuleId");
  const phaseFilter = url.searchParams.get("phase");
  const includeRetired = actor.bootstrap && (url.searchParams.get("includeRetired") === "true" || phaseFilter === "Retired");
  const interfaces = context.store.listInterfaces(workspaceId).filter((iface) =>
    (includeRetired || iface.status.phase !== "Retired") &&
    (!url.searchParams.get("type") || iface.spec.type === url.searchParams.get("type")) &&
    (!phaseFilter || iface.status.phase === phaseFilter) &&
    (!url.searchParams.get("ownerKind") || iface.metadata.ownerRef.kind === url.searchParams.get("ownerKind")) &&
    (!url.searchParams.get("ownerId") || iface.metadata.ownerRef.id === url.searchParams.get("ownerId")) &&
    (!capsuleIdFilter || (iface.metadata.ownerRef.kind === "Capsule" && iface.metadata.ownerRef.id === capsuleIdFilter)) &&
    (!keyFilter || interfaceKeyOf(iface) === keyFilter) &&
    (actor.bootstrap || hasReadyPrincipalBinding(context.store, iface.metadata.id, actor.publicSubject, permission!))
  );
  return json({ interfaces });
}

function listApps(url: URL, actor: Actor, context: RouteContext): Response {
  const rawLimit = url.searchParams.get("limit");
  const limit = rawLimit === null ? 50 : Number(rawLimit);
  if (!Number.isInteger(limit) || limit < 1 || limit > 100) return apiError("invalid_request", "limit must be an integer from 1 to 100", 400);

  // Explicit app records are authoritative. Legacy fixtures migrate only the Workspace
  // owner and active administrators; a subject-only membership is not role evidence.
  const apps = context.store.capsules()
    .filter((capsule) => capsule.status !== "destroyed")
    .flatMap((capsule) => {
      const role = appAccessRole(capsule, actor.subject, context);
      if (!role) return [];
      const ownerAccountId = capsule.ownerAccountId ?? (capsule.workspaceId ? context.store.workspace(capsule.workspaceId)?.ownerUserId : undefined);
      const owner = ownerAccountId ? context.store.principalBySubject(ownerAccountId) : undefined;
      return {
        capsuleId: capsule.id,
        name: capsule.slug,
        displayName: capsule.name,
        role,
        ownerDisplayName: owner?.name ?? ownerAccountId ?? "Unknown owner",
        ...fixtureAppStatus(capsule),
      };
    })
    .sort((left, right) => left.capsuleId.localeCompare(right.capsuleId));

  const cursor = url.searchParams.get("cursor");
  let start = 0;
  if (cursor !== null) {
    const cursorIndex = apps.findIndex((app) => app.capsuleId === cursor);
    if (cursorIndex < 0) return apiError("invalid_request", "cursor does not identify an accessible app", 400);
    start = cursorIndex + 1;
  }
  const page = apps.slice(start, start + limit);
  return json({ apps: page, ...(start + page.length < apps.length ? { nextCursor: page.at(-1)!.capsuleId } : {}) });
}

function fixtureAppStatus(capsule: DevCapsule) {
  // Fixtures have no screen or in-flight lifecycle ledger to claim Open or Updating.
  if (capsule.status === "disabled") return { state: "stopped", primaryAction: "none" } as const;
  if (capsule.status === "error") return { state: "needs_attention", primaryAction: "retry" } as const;
  if (capsule.currentStateGeneration === 0) return { state: "installing", primaryAction: "none" } as const;
  return { state: "installed", primaryAction: "view_resources" } as const;
}

function listAppMembers(capsuleId: string, actor: Actor, context: RouteContext): Response {
  const capsule = context.store.capsule(capsuleId);
  if (!capsule) return apiError("not_found", "Capsule not found", 404);
  const role = appAccessRole(capsule, actor.subject, context);
  if (!role) return apiError("app_access_denied", "App access denied", 403);
  const ownerAccountId = capsule.ownerAccountId ?? (capsule.workspaceId ? context.store.workspace(capsule.workspaceId)?.ownerUserId : undefined);
  if (!ownerAccountId) return apiError("not_found", "Capsule owner not found", 404);
  const owner = context.store.principalBySubject(ownerAccountId);
  const fixtureMembers = capsule.ownerAccountId
    ? context.store.capsuleMembers(capsule.id).map((member) => ({ subject: member.accountId, status: member.status }))
    : context.store.legacyWorkspaceAppMemberSubjects(capsule.workspaceId!)
      .filter((subject) => subject !== ownerAccountId)
      .map((subject) => ({ subject, status: "active" as const }));
  const members = fixtureMembers
    .filter((member) => member.subject !== ownerAccountId)
    .map((subject) => {
      const principal = context.store.principalBySubject(subject.subject);
      return {
        accountId: subject.subject,
        displayName: principal?.name ?? subject.subject,
        ...(role === "owner" && principal ? { email: principal.email } : {}),
        status: subject.status,
      };
    });

  return json({
    owner: {
      accountId: ownerAccountId,
      displayName: owner?.name ?? ownerAccountId,
      ...(role === "owner" && owner ? { email: owner.email } : {}),
    },
    members,
  });
}

function appAccessRole(capsule: DevCapsule, subject: string, context: RouteContext): "owner" | "member" | null {
  if (capsule.ownerAccountId) {
    if (capsule.ownerAccountId === subject) return "owner";
    return context.store.capsuleMembers(capsule.id).some((member) => member.accountId === subject && member.status === "active") ? "member" : null;
  }
  return capsule.workspaceId ? legacyWorkspaceAppRole(capsule.workspaceId, subject, context) : null;
}

function legacyWorkspaceAppRole(workspaceId: string, subject: string, context: RouteContext): "owner" | "member" | null {
  const workspace = context.store.workspace(workspaceId);
  if (!workspace) return null;
  if (workspace.ownerUserId === subject) return "owner";
  return context.store.legacyWorkspaceAppMemberSubjects(workspaceId).includes(subject) ? "member" : null;
}

interface ParsedInterfaceSpec {
  readonly spec: DevInterface["spec"];
  readonly phase: "Pending" | "Resolved";
  readonly resolvedInputs?: Readonly<Record<string, unknown>>;
  readonly resourceUri?: string;
}

function parseInterfaceSpec(rawSpec: unknown, explicitResourceUri?: string): ParsedInterfaceSpec {
  const specObj = record(rawSpec, "spec");
  const access = record(specObj.access, "spec.access");
  const resourceUriInput = optionalString(access.resourceUriInput, 128) ?? undefined;
  let inputs: Record<string, unknown> | undefined;
  const resolvedInputs: Record<string, unknown> = {};
  let hasResolvedInputs = false;
  let hasUnresolvedOutput = false;

  if (specObj.inputs !== undefined) {
    const rawInputs = record(specObj.inputs, "spec.inputs");
    const entries = Object.entries(rawInputs);
    if (entries.length > 64) throw new HttpError("invalid_request", "spec.inputs may contain at most 64 entries", 400);
    inputs = {};
    for (const [inputKey, rawInput] of entries) {
      const normalizedKey = requiredString(inputKey, "spec.inputs key", 128);
      const inputDef = record(rawInput, `spec.inputs.${normalizedKey}`);
      const source = requiredString(inputDef.source, `spec.inputs.${normalizedKey}.source`, 64);
      inputs[normalizedKey] = inputDef;
      if (source === "literal") {
        if (!("value" in inputDef) || inputDef.value === undefined) {
          throw new HttpError("invalid_request", `spec.inputs.${normalizedKey}.value is required for literal input`, 400);
        }
        resolvedInputs[normalizedKey] = inputDef.value;
        hasResolvedInputs = true;
      } else if (source === "capsule_output" || source === "resource_output" || source === "output") {
        hasUnresolvedOutput = true;
      } else {
        throw new HttpError("invalid_request", `spec.inputs.${normalizedKey}.source is invalid`, 400);
      }
    }
  }

  let derivedResourceUri: string | undefined;
  if (resourceUriInput !== undefined && hasResolvedInputs && resourceUriInput in resolvedInputs) {
    derivedResourceUri = absoluteHttpUrlRaw(resolvedInputs[resourceUriInput], `spec.inputs.${resourceUriInput}`);
  }

  let finalResourceUri = derivedResourceUri;
  if (explicitResourceUri !== undefined) {
    const validatedExplicit = absoluteHttpUrlRaw(explicitResourceUri, "resourceUri");
    if (derivedResourceUri !== undefined && derivedResourceUri !== validatedExplicit) {
      throw new HttpError("invalid_request", "resourceUri conflicts with literal resourceUriInput", 400);
    }
    finalResourceUri = validatedExplicit;
  }

  const phase: "Pending" | "Resolved" = hasUnresolvedOutput && explicitResourceUri === undefined ? "Pending" : "Resolved";
  return {
    spec: {
      type: requiredString(specObj.type, "spec.type", 256),
      version: requiredString(specObj.version, "spec.version", 64),
      document: specObj.document ?? {},
      ...(inputs !== undefined ? { inputs } : {}),
      access: {
        visibility: visibility(access.visibility),
        ...(resourceUriInput !== undefined ? { resourceUriInput } : {}),
      },
    },
    phase,
    ...(hasResolvedInputs ? { resolvedInputs } : {}),
    ...(finalResourceUri !== undefined ? { resourceUri: finalResourceUri } : {}),
  };
}

async function createInterface(request: Request, actor: Actor, context: RouteContext): Promise<Response> {
  if (!actor.bootstrap) return apiError("forbidden", "bootstrap token is required to create Interfaces", 403);
  const body = await readObject(request);
  const workspaceId = requiredString(body.workspaceId, "workspaceId", 256);
  const denied = workspaceAccess(context.store, actor.subject, workspaceId);
  if (denied) return denied;
  const name = requiredString(body.name, "name", 128);
  if (!NAME_PATTERN.test(name)) return apiError("invalid_request", "Interface name is invalid", 400);
  const key = optionalAliasString(body, "key", "interfaceKey", 128);
  if (key !== null && !NAME_PATTERN.test(key)) return apiError("invalid_request", "Interface key is invalid", 400);
  const labels = optionalLabels(body.labels);
  const ownerRef = record(body.ownerRef, "ownerRef");
  const explicitResourceUri = body.resourceUri === undefined ? undefined : absoluteHttpUrlRaw(body.resourceUri, "resourceUri");
  const parsed = parseInterfaceSpec(body.spec, explicitResourceUri);
  const resolvedRevision = optionalPositiveInt(body.resolvedRevision, "resolvedRevision") ?? 1;
  const now = new Date().toISOString();
  const iface: DevInterface = {
    apiVersion: TAKOSUMI_API_VERSION,
    kind: "Interface",
    metadata: {
      id: id("ifc"), workspaceId, name,
      ...(key !== null ? { key } : {}),
      ownerRef: { kind: ownerKind(ownerRef.kind), id: requiredString(ownerRef.id, "ownerRef.id", 256) },
      generation: 1,
      ...(labels ? { labels } : {}),
      createdAt: now, updatedAt: now,
    },
    spec: parsed.spec,
    status: {
      phase: parsed.phase,
      observedGeneration: 1,
      resolvedRevision,
      ...(parsed.resolvedInputs !== undefined ? { resolvedInputs: parsed.resolvedInputs } : {}),
      ...(parsed.resourceUri !== undefined ? { resourceUri: parsed.resourceUri } : {}),
    },
  };
  return withEtag(await context.store.createInterface(iface), 201);
}

async function updateInterface(request: Request, iface: DevInterface, actor: Actor, context: RouteContext): Promise<Response> {
  if (!actor.bootstrap) return apiError("forbidden", "bootstrap token is required to update Interfaces", 403);
  requireEtag(request, iface);
  const body = await readObject(request);
  const allowedKeys = new Set(["name", "labels", "spec"]);
  const keys = Object.keys(body);
  if (keys.length === 0 || keys.some((key) => !allowedKeys.has(key))) {
    return apiError("invalid_request", "PATCH accepts only canonical UpdateInterfaceRequest fields (name, labels, spec)", 400);
  }
  const requestedName = body.name === undefined ? undefined : requiredString(body.name, "name", 128);
  if (requestedName !== undefined && !NAME_PATTERN.test(requestedName)) {
    return apiError("invalid_request", "Interface name is invalid", 400);
  }
  const requestedLabels = body.labels === undefined ? undefined : optionalLabels(body.labels);
  const parsedSpec = body.spec === undefined ? undefined : parseInterfaceSpec(body.spec);

  const updated = await context.store.updateInterfaceAtomic(iface.metadata.id, (current) => {
    requireEtag(request, current);
    if (current.status.phase === "Retired") {
      throw new HttpError("conflict", "Retired Interface cannot be updated", 409);
    }
    const now = new Date().toISOString();
    const nextGeneration = current.metadata.generation + 1;
    const nextLabels = requestedLabels === undefined ? current.metadata.labels : requestedLabels;
    const nextSpec = parsedSpec === undefined ? current.spec : parsedSpec.spec;
    const nextStatus: DevInterface["status"] = parsedSpec === undefined
      ? {
          ...current.status,
          observedGeneration: nextGeneration,
        }
      : {
          phase: parsedSpec.phase,
          observedGeneration: nextGeneration,
          resolvedRevision: current.status.resolvedRevision + 1,
          ...(parsedSpec.resolvedInputs !== undefined ? { resolvedInputs: parsedSpec.resolvedInputs } : {}),
          ...(parsedSpec.resourceUri !== undefined ? { resourceUri: parsedSpec.resourceUri } : {}),
        };
    return {
      ...current,
      metadata: {
        ...current.metadata,
        name: requestedName ?? current.metadata.name,
        generation: nextGeneration,
        ...(nextLabels !== undefined ? { labels: nextLabels } : {}),
        updatedAt: now,
      },
      spec: nextSpec,
      status: nextStatus,
    };
  });
  if (!updated) return apiError("not_found", "Interface not found", 404);
  context.oidc.revokeInterfaceTokensWhere((grant) =>
    grant.interfaceId === updated.metadata.id &&
    (updated.status.phase !== "Resolved" ||
      grant.interfaceResolvedRevision !== updated.status.resolvedRevision ||
      grant.audience !== updated.status.resourceUri ||
      grant.interfaceKey !== interfaceKeyOf(updated)),
  );
  return withEtag(updated, 200);
}

async function retireInterface(request: Request, iface: DevInterface, actor: Actor, context: RouteContext): Promise<Response> {
  if (!actor.bootstrap) return apiError("forbidden", "bootstrap token is required to retire Interfaces", 403);
  const retired = await context.store.retireInterface(iface.metadata.id, (current) => requireEtag(request, current));
  if (!retired) return apiError("not_found", "Interface not found", 404);
  context.oidc.revokeInterfaceTokensWhere((grant) => grant.interfaceId === retired.metadata.id);
  return withEtag(retired, 200);
}

function etag(iface: DevInterface): string {
  return `"if-${iface.metadata.generation}-${iface.status.resolvedRevision}"`;
}

function requireEtag(request: Request, iface: DevInterface): void {
  if (request.headers.get("if-match") !== etag(iface)) {
    throw new HttpError("failed_precondition", "If-Match must equal the current Interface ETag", 412);
  }
}

function withEtag(iface: DevInterface, statusCode: 200 | 201): Response {
  return json(iface, statusCode, { etag: etag(iface) });
}

function wellKnown(origin: string): Record<string, unknown> {
  return {
    product: "takosumi", name: "Takosumi development server", auth: { oidc: true, password: false }, apiBaseUrl: `${origin}/api/v1`, api_versions: [TAKOSUMI_API_VERSION],
    features: { stacks: false, resource_shapes: false, opentofu_runner: false, oidc: true, workload_identity: false, compat_framework: false, compatibility_profiles: [], interfaces: true },
    endpoints: { api: `${origin}/api`, capabilities: `${origin}/v1/capabilities`, oidc_issuer: origin },
  };
}

function capabilities(): Record<string, unknown> {
  return {
    apiVersion: TAKOSUMI_API_VERSION,
    resources: { Stack: false, EdgeWorker: false, ObjectBucket: false, KVStore: false, Queue: false, SQLDatabase: false, ContainerService: false, VectorIndex: false, DurableWorkflow: false, StatefulActorNamespace: false, Schedule: false },
    adapters: { opentofu: false }, compat: { framework: false }, compatibilityProfiles: {},
    identity: { oidc_issuer: true, external_oidc_login: false, workload_identity: false },
    operator: { multi_tenant_workspaces: false, workspace_members: false, runner_pools: false, operator_connections: false, target_catalog: false, db_backed_configuration: false, cli_api_operations: false, usage_showback: false, audit_evidence: false },
    formAvailability: { structured: true, endpoint: "/v1/form-availability", principalScoped: true, readScopesAnyOf: ["forms:read", "resources:read"], commercialFields: false, forms: [] },
    extensions: ["takosumi.interfaces.v1", "takosumi.dev.fixtures.v1alpha1"],
  };
}

function workspaceAccess(store: DevStore, subject: string, workspaceId: string): Response | null {
  if (!workspaceId || !store.workspace(workspaceId)) return apiError("not_found", "Workspace not found", 404);
  return store.canAccessWorkspace(subject, workspaceId) ? null : apiError("forbidden", "Workspace access denied", 403);
}

async function readObject(request: Request): Promise<Record<string, unknown>> {
  const declared = Number(request.headers.get("content-length"));
  if (Number.isFinite(declared) && declared > MAX_BODY_BYTES) throw new HttpError("request_too_large", "request body is too large", 413);
  const body = await request.arrayBuffer();
  if (body.byteLength > MAX_BODY_BYTES) throw new HttpError("request_too_large", "request body is too large", 413);
  let value: unknown;
  try { value = JSON.parse(new TextDecoder().decode(body)); } catch { throw new HttpError("invalid_request", "request body must be JSON", 400); }
  return record(value, "request body");
}

class HttpError extends Error {
  constructor(readonly code: string, message: string, readonly status: number) { super(message); }
}

function record(value: unknown, name: string): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new HttpError("invalid_request", `${name} must be an object`, 400);
  return value as Record<string, unknown>;
}

function requiredString(value: unknown, name: string, max: number): string {
  const result = optionalString(value, max);
  if (!result) throw new HttpError("invalid_request", `${name} is required`, 400);
  return result;
}

function optionalString(value: unknown, max: number): string | null {
  if (typeof value !== "string") return null;
  const result = value.trim();
  return result && result.length <= max && !/[\u0000-\u001f\u007f]/u.test(result) ? result : null;
}

function optionalAliasString(body: Record<string, unknown>, primary: string, alias: string, max: number): string | null {
  const primaryDefined = body[primary] !== undefined;
  const aliasDefined = body[alias] !== undefined;
  if (!primaryDefined && !aliasDefined) return null;
  const primaryValue = primaryDefined ? requiredString(body[primary], primary, max) : null;
  const aliasValue = aliasDefined ? requiredString(body[alias], alias, max) : null;
  if (primaryValue !== null && aliasValue !== null && primaryValue !== aliasValue) {
    throw new HttpError("invalid_request", `${primary} and ${alias} conflict`, 400);
  }
  return primaryValue ?? aliasValue;
}

function requiredAliasString(body: Record<string, unknown>, primary: string, alias: string, max: number): string {
  const value = optionalAliasString(body, primary, alias, max);
  if (value === null) throw new HttpError("invalid_request", `${primary} is required`, 400);
  return value;
}

function optionalPositiveInt(value: unknown, name: string): number | null {
  if (value === undefined) return null;
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 1) {
    throw new HttpError("invalid_request", `${name} must be a positive safe integer`, 400);
  }
  return value;
}

function optionalAliasPositiveInt(body: Record<string, unknown>, primary: string, alias: string): number | null {
  const primaryValue = optionalPositiveInt(body[primary], primary);
  const aliasValue = optionalPositiveInt(body[alias], alias);
  if (primaryValue !== null && aliasValue !== null && primaryValue !== aliasValue) {
    throw new HttpError("invalid_request", `${primary} and ${alias} conflict`, 400);
  }
  return primaryValue ?? aliasValue;
}

function optionalLabels(value: unknown): Record<string, string> | undefined {
  if (value === undefined) return undefined;
  const raw = record(value, "labels");
  const entries = Object.entries(raw);
  if (entries.length > 32) throw new HttpError("invalid_request", "labels may contain at most 32 entries", 400);
  const labels: Record<string, string> = {};
  for (const [k, v] of entries) {
    const key = requiredString(k, "labels key", 128);
    labels[key] = requiredString(v, `labels.${key}`, 256);
  }
  return labels;
}

function stringArray(value: unknown, name: string, max: number): string[] {
  if (!Array.isArray(value) || value.length === 0 || value.length > max || !value.every((entry) => typeof entry === "string")) throw new HttpError("invalid_request", `${name} must be a bounded string array`, 400);
  return [...new Set(value as string[])];
}

function absoluteHttpUrl(value: unknown, name: string): string {
  const raw = requiredString(value, name, 4_096);
  let url: URL;
  try { url = new URL(raw); } catch { throw new HttpError("invalid_request", `${name} must be an absolute URL`, 400); }
  if ((url.protocol !== "http:" && url.protocol !== "https:") || url.username || url.password) throw new HttpError("invalid_request", `${name} must be a credential-free HTTP(S) URL`, 400);
  return url.toString();
}

function absoluteHttpUrlRaw(value: unknown, name: string): string {
  const raw = requiredString(value, name, 2_048);
  let url: URL;
  try { url = new URL(raw); } catch { throw new HttpError("invalid_request", `${name} must be an absolute URL`, 400); }
  if ((url.protocol !== "http:" && url.protocol !== "https:") || url.username || url.password) {
    throw new HttpError("invalid_request", `${name} must be a credential-free HTTP(S) URL`, 400);
  }
  return raw;
}

function isValidInterfaceOAuthResourceUri(raw: string, allowNonLoopback: boolean): boolean {
  let url: URL;
  try { url = new URL(raw); } catch { return false; }
  if ((url.protocol !== "http:" && url.protocol !== "https:") || url.username || url.password || url.search || url.hash) {
    return false;
  }
  if (url.protocol === "http:" && !allowNonLoopback && !isLoopbackHostname(url.hostname)) {
    return false;
  }
  return true;
}

function interfaceOAuthResourceUri(value: unknown, name: string, allowNonLoopback: boolean): string {
  const raw = requiredString(value, name, 2_048);
  let url: URL;
  try { url = new URL(raw); } catch { throw new HttpError("invalid_request", `${name} must be an absolute resource URI`, 400); }
  if ((url.protocol !== "http:" && url.protocol !== "https:") || url.username || url.password || url.search || url.hash) {
    throw new HttpError("invalid_request", `${name} must be a credential-free HTTP(S) resource URI without query or fragment`, 400);
  }
  if (url.protocol === "http:" && !allowNonLoopback && !isLoopbackHostname(url.hostname)) {
    throw new HttpError("invalid_request", `${name} may use http:// only for loopback hosts unless allowNonLoopback is enabled`, 400);
  }
  return raw;
}

function decode(value: string): string {
  try { return decodeURIComponent(value); } catch { throw new HttpError("invalid_request", "path segment is invalid", 400); }
}

function normalizeOrigin(raw: string, allowNonLoopback: boolean): string {
  const url = new URL(raw);
  if (url.protocol !== "http:" && url.protocol !== "https:") throw new TypeError("origin must use HTTP(S)");
  if (url.username || url.password || url.search || url.hash || (url.pathname !== "/" && url.pathname !== "")) throw new TypeError("origin must not include credentials, path, query, or fragment");
  const host = url.hostname.replace(/^\[|\]$/gu, "").toLowerCase();
  if (!allowNonLoopback && !isLoopbackHostname(host)) throw new TypeError("non-loopback origin requires allowNonLoopback=true");
  return url.origin;
}

function normalizeHostname(hostname: string): string {
  return hostname.replace(/^\[|\]$/gu, "").toLowerCase();
}

function isLoopbackHostname(hostname: string): boolean {
  const host = normalizeHostname(hostname);
  return host === "localhost" || host.endsWith(".localhost") || host === "127.0.0.1" || host === "::1";
}

function isAllowedRequestHost(request: Request, requestUrl: URL, originHostname: string): boolean {
  const urlHost = normalizeHostname(requestUrl.hostname);
  const allowed = urlHost === originHostname || (isLoopbackHostname(originHostname) && isLoopbackHostname(urlHost));
  if (!allowed) return false;
  const rawHost = request.headers.get("host");
  if (rawHost === null) return true;
  if (rawHost.length === 0 || /[\s,/@?#\\]/u.test(rawHost) || !/^(?:[^:[\]]+|\[[0-9a-fA-F:]+\])(?::[0-9]{1,5})?$/u.test(rawHost)) {
    return false;
  }
  try {
    const parsed = new URL(`http://${rawHost}`);
    if (parsed.username || parsed.password || parsed.pathname !== "/" || parsed.search || parsed.hash) {
      return false;
    }
    return normalizeHostname(parsed.hostname) === urlHost;
  } catch {
    return false;
  }
}

function ownerKind(value: unknown): "Workspace" | "Capsule" | "Resource" {
  if (value === "Workspace" || value === "Capsule" || value === "Resource") return value;
  throw new HttpError("invalid_request", "ownerRef.kind is invalid", 400);
}

function subjectKind(value: unknown): "Principal" | "ServiceAccount" | "Capsule" | "Resource" {
  if (value === "Principal" || value === "ServiceAccount" || value === "Capsule" || value === "Resource") return value;
  throw new HttpError("invalid_request", "subjectRef.kind is invalid", 400);
}

function visibility(value: unknown): "private" | "workspace" | "public" {
  if (value === "private" || value === "workspace" || value === "public") return value;
  throw new HttpError("invalid_request", "spec.access.visibility is invalid", 400);
}

function apiError(code: string, message: string, status: number): Response {
  return json({ error: code, message }, status);
}

function json(value: unknown, status = 200, headers: HeadersInit = {}): Response {
  return Response.json(value, { status, headers: { "content-type": "application/json; charset=utf-8", ...Object.fromEntries(new Headers(headers)) } });
}

function secure(response: Response): Response {
  const headers = new Headers(response.headers);
  headers.set("x-content-type-options", "nosniff");
  headers.set("referrer-policy", "no-referrer");
  headers.set("content-security-policy", "default-src 'none'; frame-ancestors 'none'");
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}

function cors(request: Request, response: Response, allowedOrigins: ReadonlySet<string>): Response {
  const origin = request.headers.get("origin");
  if (!origin) return response;
  let allowed = allowedOrigins.has(origin);
  try {
    const parsed = new URL(origin);
    const host = parsed.hostname.replace(/^\[|\]$/gu, "").toLowerCase();
    allowed ||= parsed.protocol === "http:" && (host === "localhost" || host.endsWith(".localhost") || host === "127.0.0.1" || host === "::1");
  } catch { allowed = false; }
  if (!allowed) return response;
  const headers = new Headers(response.headers);
  headers.set("access-control-allow-origin", origin);
  headers.set("access-control-allow-methods", "GET, POST, PATCH, DELETE, OPTIONS");
  headers.set("access-control-allow-headers", "authorization, content-type, if-match");
  headers.set("access-control-expose-headers", "etag, www-authenticate");
  headers.set("vary", "Origin");
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}
