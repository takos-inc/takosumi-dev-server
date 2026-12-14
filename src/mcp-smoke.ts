import { INTERFACE_OAUTH_TOKEN_PREFIX } from "./oidc.ts";

export const MCP_PROTOCOL_VERSION = "2025-11-25" as const;

const SUPPORTED_MCP_PROTOCOL_VERSIONS = new Set([
  "2025-11-25",
  "2025-06-18",
  "2025-03-26",
  "2024-11-05",
]);
const MAX_RESPONSE_BYTES = 256 * 1024;
const DEFAULT_DEV_SERVER = "http://127.0.0.1:8792";
const DEFAULT_BOOTSTRAP_TOKEN = "takosumi-dev-token";
const DEFAULT_SCOPE = "mcp.invoke";
const MCP_ACCEPT_HEADER = "application/json, text/event-stream";
const VALUE_FLAGS = new Set([
  "mcp-url",
  "dev-server",
  "token",
  "interface-id",
  "workspace-id",
  "capsule-id",
  "interface-key",
  "binding-id",
  "client-id",
  "subject",
  "scope",
]);

export interface McpSmokeOptions {
  readonly mcpUrl: string;
  readonly devServerOrigin?: string;
  readonly bootstrapToken?: string;
  readonly interfaceId?: string;
  readonly workspaceId?: string;
  readonly capsuleId?: string;
  readonly interfaceKey?: string;
  readonly bindingId?: string;
  readonly clientId?: string;
  readonly subject?: string;
  readonly scope?: string;
  readonly allowNonLoopback?: boolean;
  readonly skipProtectedResourceCheck?: boolean;
  readonly fetchImpl?: (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;
}

export interface McpSmokeResult {
  readonly ok: true;
  readonly devServerOrigin: string;
  readonly mcpUrl: string;
  readonly protocolVersion: string;
  readonly scope: string;
  readonly protectedResourceMetadataChecked: boolean;
  readonly protectedResourceMetadataUrl?: string;
  readonly sessionId?: string;
  readonly subject: string;
  readonly workspaceId: string;
  readonly capsuleId?: string;
  readonly interfaceId: string;
  readonly interfaceBindingId: string;
  readonly interfaceResolvedRevision: number;
  readonly serverInfo: { readonly name: string; readonly version: string };
  readonly tools: readonly string[];
  readonly revokedVerified: true;
}

export async function runMcpSmokeCheck(options: McpSmokeOptions): Promise<McpSmokeResult> {
  const allowNonLoopback = options.allowNonLoopback ?? false;
  const devServerOrigin = normalizeOrigin(options.devServerOrigin ?? DEFAULT_DEV_SERVER, allowNonLoopback, "devServerOrigin");
  const mcpUrl = normalizeResourceUrl(options.mcpUrl, allowNonLoopback, "mcpUrl");
  const parsedMcpUrl = new URL(mcpUrl);
  const bootstrapToken = options.bootstrapToken?.trim() || DEFAULT_BOOTSTRAP_TOKEN;
  const scope = options.scope?.trim() || DEFAULT_SCOPE;
  const fetchFn = options.fetchImpl ?? fetch;

  // 1. Verify RFC 8414 Authorization Server Metadata on takosumi-dev-server
  const asMetaResponse = await fetchFn(`${devServerOrigin}/.well-known/oauth-authorization-server`, {
    method: "GET",
    headers: { accept: "application/json" },
    redirect: "manual",
  });
  if (asMetaResponse.status !== 200) {
    throw new Error(`authorization server discovery failed with HTTP ${asMetaResponse.status}`);
  }
  const asMeta = await readBoundedJsonObject(asMetaResponse, "authorization server metadata");
  if (asMeta.issuer !== devServerOrigin || asMeta.userinfo_endpoint !== `${devServerOrigin}/oauth/userinfo`) {
    throw new Error("authorization server discovery issuer or userinfo_endpoint mismatch");
  }

  // 2. Verify unauthenticated MCP rejection and RFC 9728 Protected Resource Metadata
  let protectedResourceMetadataChecked = false;
  let protectedResourceMetadataUrl: string | undefined;
  if (!options.skipProtectedResourceCheck) {
    const unauth = await fetchFn(mcpUrl, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: MCP_ACCEPT_HEADER,
        "mcp-protocol-version": MCP_PROTOCOL_VERSION,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
      redirect: "manual",
    });
    if (unauth.status !== 401) {
      throw new Error(`expected HTTP 401 for unauthenticated MCP request, received HTTP ${unauth.status}`);
    }
    const wwwAuth = unauth.headers.get("www-authenticate") ?? "";
    const advertisedMetadataUrl = extractResourceMetadataUrl(wwwAuth);
    const prmDiscovery = await fetchProtectedResourceMetadata(fetchFn, parsedMcpUrl, advertisedMetadataUrl);
    if (prmDiscovery.metadata.resource !== mcpUrl) {
      throw new Error(`RFC 9728 resource mismatch: expected ${mcpUrl}, got ${String(prmDiscovery.metadata.resource)}`);
    }
    const authServers = Array.isArray(prmDiscovery.metadata.authorization_servers) ? prmDiscovery.metadata.authorization_servers : [];
    if (!authServers.includes(devServerOrigin)) {
      throw new Error(`RFC 9728 authorization_servers does not include ${devServerOrigin}`);
    }
    protectedResourceMetadataChecked = true;
    protectedResourceMetadataUrl = prmDiscovery.url;
  }

  // 3. Mint a short-lived Interface OAuth token via the dev fixture harness
  const mintBody: Record<string, unknown> = {
    scope,
    aud: mcpUrl,
    ...(options.interfaceId ? { interfaceId: options.interfaceId } : {}),
    ...(options.workspaceId ? { workspaceId: options.workspaceId } : {}),
    ...(options.capsuleId ? { capsuleId: options.capsuleId } : {}),
    ...(options.interfaceKey ? { interfaceKey: options.interfaceKey } : {}),
    ...(options.bindingId ? { bindingId: options.bindingId } : {}),
    ...(options.clientId ? { clientId: options.clientId } : {}),
    ...(options.subject ? { subject: options.subject } : {}),
  };
  const mintResponse = await fetchFn(`${devServerOrigin}/_dev/interface-tokens`, {
    method: "POST",
    headers: {
      authorization: `Bearer ${bootstrapToken}`,
      "content-type": "application/json",
      accept: "application/json",
    },
    body: JSON.stringify(mintBody),
    redirect: "manual",
  });
  if (mintResponse.status !== 201) {
    const errBody = await safeReadText(mintResponse);
    throw new Error(`failed to mint dev Interface token (HTTP ${mintResponse.status}): ${errBody}`);
  }
  const minted = await readBoundedJsonObject(mintResponse, "minted token response");
  const accessToken = typeof minted.access_token === "string" ? minted.access_token : "";
  if (!accessToken.startsWith(INTERFACE_OAUTH_TOKEN_PREFIX)) {
    throw new Error("minted Interface token did not carry the taksrv_dev_ prefix");
  }

  try {
    // 4. Verify /oauth/userinfo claims directly
    const userinfoResponse = await fetchFn(`${devServerOrigin}/oauth/userinfo`, {
      method: "GET",
      headers: {
        authorization: `Bearer ${accessToken}`,
        accept: "application/json",
      },
      redirect: "manual",
    });
    if (userinfoResponse.status !== 200) {
      throw new Error(`/oauth/userinfo failed with HTTP ${userinfoResponse.status}`);
    }
    const claims = await readBoundedJsonObject(userinfoResponse, "userinfo claims");
    const evidence = isRecord(claims.takosumi) ? claims.takosumi : null;
    if (
      claims.token_use !== "interface_oauth" ||
      typeof claims.sub !== "string" ||
      claims.aud !== mcpUrl ||
      claims.scope !== scope ||
      !evidence ||
      typeof evidence.workspace_id !== "string" ||
      typeof evidence.interface_id !== "string" ||
      typeof evidence.interface_binding_id !== "string" ||
      typeof evidence.interface_resolved_revision !== "number" ||
      !Number.isSafeInteger(evidence.interface_resolved_revision) ||
      evidence.interface_resolved_revision < 1
    ) {
      throw new Error("/oauth/userinfo did not return valid Interface OAuth evidence");
    }

    // 5. Invoke full Streamable-HTTP MCP lifecycle: initialize -> notifications/initialized -> tools/list
    const initCall = await invokeMcpRpc(fetchFn, {
      mcpUrl,
      accessToken,
      protocolVersion: MCP_PROTOCOL_VERSION,
      expectedId: 1,
      payload: {
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: MCP_PROTOCOL_VERSION,
          capabilities: {},
          clientInfo: { name: "takosumi-dev-server-smoke", version: "0.1.0" },
        },
      },
    });
    const initResult = isRecord(initCall.result) ? initCall.result : null;
    if (!initResult) throw new Error("MCP initialize returned no result object");
    const negotiatedProtocolVersion = nonEmptyString(initResult.protocolVersion);
    if (!negotiatedProtocolVersion || !SUPPORTED_MCP_PROTOCOL_VERSIONS.has(negotiatedProtocolVersion)) {
      throw new Error(`MCP initialize returned unsupported protocolVersion: ${String(initResult.protocolVersion)}`);
    }
    if (!isRecord(initResult.capabilities)) {
      throw new Error("MCP initialize result missing capabilities object");
    }
    if (!isRecord(initResult.capabilities.tools)) {
      throw new Error("MCP initialize result does not declare capabilities.tools");
    }
    const rawServerInfo = isRecord(initResult.serverInfo) ? initResult.serverInfo : null;
    const serverName = rawServerInfo ? nonEmptyString(rawServerInfo.name) : null;
    const serverVersion = rawServerInfo ? nonEmptyString(rawServerInfo.version) : null;
    if (!serverName || !serverVersion) {
      throw new Error("MCP initialize result missing valid serverInfo.name or serverInfo.version");
    }
    const sessionId = initCall.sessionId;

    await sendMcpNotification(fetchFn, {
      mcpUrl,
      accessToken,
      protocolVersion: negotiatedProtocolVersion,
      ...(sessionId ? { sessionId } : {}),
      payload: {
        jsonrpc: "2.0",
        method: "notifications/initialized",
      },
    });

    const listCall = await invokeMcpRpc(fetchFn, {
      mcpUrl,
      accessToken,
      protocolVersion: negotiatedProtocolVersion,
      ...(sessionId ? { sessionId } : {}),
      expectedId: 2,
      payload: {
        jsonrpc: "2.0",
        id: 2,
        method: "tools/list",
      },
    });
    const listResult = isRecord(listCall.result) ? listCall.result : null;
    if (!listResult || !Array.isArray(listResult.tools)) {
      throw new Error("MCP tools/list returned no tools array");
    }
    const tools: string[] = [];
    for (let index = 0; index < listResult.tools.length; index += 1) {
      const entry = listResult.tools[index];
      if (!isRecord(entry)) throw new Error(`MCP tools/list entry ${index} must be an object`);
      const toolName = nonEmptyString(entry.name);
      if (!toolName) throw new Error(`MCP tools/list entry ${index} missing non-empty name`);
      if (!isRecord(entry.inputSchema) || entry.inputSchema.type !== "object") {
        throw new Error(`MCP tool "${toolName}" missing valid inputSchema object`);
      }
      tools.push(toolName);
    }

    // 6. Revoke token and verify fail-closed 401 on both /oauth/userinfo and /mcp
    const revokeResponse = await fetchFn(`${devServerOrigin}/_dev/interface-tokens/revoke`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${bootstrapToken}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({ token: accessToken }),
      redirect: "manual",
    });
    if (revokeResponse.status !== 200) {
      throw new Error(`token revocation failed with HTTP ${revokeResponse.status}`);
    }

    const revokedUserInfo = await fetchFn(`${devServerOrigin}/oauth/userinfo`, {
      method: "GET",
      headers: { authorization: `Bearer ${accessToken}`, accept: "application/json" },
      redirect: "manual",
    });
    if (revokedUserInfo.status !== 401) {
      throw new Error(`expected HTTP 401 from /oauth/userinfo after revocation, got HTTP ${revokedUserInfo.status}`);
    }
    const revokedChallenge = revokedUserInfo.headers.get("www-authenticate") ?? "";
    if (!revokedChallenge.includes('error="invalid_token"')) {
      throw new Error("revoked /oauth/userinfo response missing WWW-Authenticate invalid_token challenge");
    }

    const revokedMcp = await fetchFn(mcpUrl, {
      method: "POST",
      headers: {
        authorization: `Bearer ${accessToken}`,
        "content-type": "application/json",
        accept: MCP_ACCEPT_HEADER,
        "mcp-protocol-version": negotiatedProtocolVersion,
        ...(sessionId ? { "mcp-session-id": sessionId } : {}),
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/list" }),
      redirect: "manual",
    });
    if (revokedMcp.status !== 401) {
      throw new Error(`expected HTTP 401 from MCP server after revocation, got HTTP ${revokedMcp.status}`);
    }

    return {
      ok: true,
      devServerOrigin,
      mcpUrl,
      protocolVersion: negotiatedProtocolVersion,
      scope,
      protectedResourceMetadataChecked,
      ...(protectedResourceMetadataUrl ? { protectedResourceMetadataUrl } : {}),
      ...(sessionId ? { sessionId } : {}),
      subject: claims.sub,
      workspaceId: evidence.workspace_id,
      ...(typeof evidence.capsule_id === "string" ? { capsuleId: evidence.capsule_id } : {}),
      interfaceId: evidence.interface_id,
      interfaceBindingId: evidence.interface_binding_id,
      interfaceResolvedRevision: evidence.interface_resolved_revision,
      serverInfo: { name: serverName, version: serverVersion },
      tools,
      revokedVerified: true,
    };
  } catch (error) {
    // Best-effort cleanup of the minted dev token if a later step fails.
    await fetchFn(`${devServerOrigin}/_dev/interface-tokens/revoke`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${bootstrapToken}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({ token: accessToken }),
      redirect: "manual",
    }).catch(() => undefined);
    throw error;
  }
}

export function parseMcpSmokeArgs(argv: readonly string[]): McpSmokeOptions & { readonly json: boolean; readonly help: boolean } {
  let help = false;
  let json = false;
  let allowNonLoopback = false;
  let skipProtectedResourceCheck = false;
  const values = new Map<string, string>();

  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index]!;
    if (arg === "--help" || arg === "-h") {
      help = true;
      continue;
    }
    if (arg === "--json") {
      json = true;
      continue;
    }
    if (arg === "--allow-non-loopback") {
      allowNonLoopback = true;
      continue;
    }
    if (arg === "--skip-protected-resource-check") {
      skipProtectedResourceCheck = true;
      continue;
    }
    if (!arg.startsWith("--")) {
      throw new Error(`unexpected positional argument: ${arg}`);
    }
    const eqIndex = arg.indexOf("=");
    if (eqIndex > 2) {
      const key = arg.slice(2, eqIndex);
      if (!VALUE_FLAGS.has(key)) throw new Error(`unknown option: --${key}`);
      values.set(key, arg.slice(eqIndex + 1));
    } else {
      const key = arg.slice(2);
      if (!VALUE_FLAGS.has(key)) throw new Error(`unknown option: --${key}`);
      const next = argv[index + 1];
      if (next === undefined || next.startsWith("--")) {
        throw new Error(`missing value for --${key}`);
      }
      values.set(key, next);
      index += 1;
    }
  }

  const mcpUrl = values.get("mcp-url") ?? "";
  const interfaceId = values.get("interface-id");
  const workspaceId = values.get("workspace-id");
  const interfaceKey = values.get("interface-key");

  if (!help) {
    if (!mcpUrl) throw new Error("--mcp-url is required");
    if (!interfaceId && !(workspaceId && interfaceKey)) {
      throw new Error("specify --interface-id or both --workspace-id and --interface-key");
    }
  }

  const devServerOrigin = values.get("dev-server") ?? process.env.TAKOSUMI_DEV_ORIGIN;
  const bootstrapToken = values.get("token") ?? process.env.TAKOSUMI_DEV_TOKEN;
  const capsuleId = values.get("capsule-id");
  const bindingId = values.get("binding-id");
  const clientId = values.get("client-id");
  const subject = values.get("subject");
  const scope = values.get("scope");

  return {
    help,
    json,
    mcpUrl,
    allowNonLoopback,
    skipProtectedResourceCheck,
    ...(devServerOrigin ? { devServerOrigin } : {}),
    ...(bootstrapToken ? { bootstrapToken } : {}),
    ...(interfaceId ? { interfaceId } : {}),
    ...(workspaceId ? { workspaceId } : {}),
    ...(capsuleId ? { capsuleId } : {}),
    ...(interfaceKey ? { interfaceKey } : {}),
    ...(bindingId ? { bindingId } : {}),
    ...(clientId ? { clientId } : {}),
    ...(subject ? { subject } : {}),
    ...(scope ? { scope } : {}),
  };
}

export function mcpSmokeUsage(): string {
  return `takosumi-dev-server mcp-smoke

Verify a local mcp.server (${MCP_PROTOCOL_VERSION}) endpoint against takosumi-dev-server
using Takosumi Interface OAuth (taksrv_dev_* + /oauth/userinfo + RFC 9728).

Options:
  --mcp-url <url>                    Target MCP Streamable-HTTP URL (required)
  --dev-server <origin>              Dev server origin (default: ${DEFAULT_DEV_SERVER})
  --token <token>                    Bootstrap token (default: TAKOSUMI_DEV_TOKEN or ${DEFAULT_BOOTSTRAP_TOKEN})
  --interface-id <id>                Registered Interface fixture ID
  --workspace-id <id>                Workspace ID (paired with --interface-key)
  --capsule-id <id>                  Optional Capsule ID filter/assertion
  --interface-key <key>              Registered Interface key or name
  --binding-id <id>                  Optional InterfaceBinding ID
  --client-id <id>                   Optional OIDC client_id for pairwise subject lookup
  --subject <sub_id>                 Optional explicit binding subject
  --scope <permission>               Interface permission scope (default: ${DEFAULT_SCOPE})
  --skip-protected-resource-check    Skip unauthenticated 401 and RFC 9728 metadata check
  --allow-non-loopback               Allow non-loopback dev-server or MCP URLs
  --json                             Print machine-readable JSON result
  -h, --help                         Show this help message
`;
}

async function fetchProtectedResourceMetadata(
  fetchFn: (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>,
  mcpUrl: URL,
  advertisedUrl: string | null,
): Promise<{ readonly url: string; readonly metadata: Record<string, unknown> }> {
  const candidates: string[] = [];
  if (advertisedUrl) {
    const parsed = new URL(advertisedUrl);
    if (parsed.origin !== mcpUrl.origin) {
      throw new Error("RFC 9728 resource_metadata URL must share the MCP server origin");
    }
    candidates.push(parsed.toString());
  } else {
    // RFC 9728 §3.1: try path-inserted metadata location first, then origin root.
    if (mcpUrl.pathname && mcpUrl.pathname !== "/") {
      candidates.push(`${mcpUrl.origin}/.well-known/oauth-protected-resource${mcpUrl.pathname}`);
    }
    candidates.push(`${mcpUrl.origin}/.well-known/oauth-protected-resource`);
  }

  let lastStatus = 0;
  for (let index = 0; index < candidates.length; index += 1) {
    const candidate = candidates[index]!;
    const response = await fetchFn(candidate, {
      method: "GET",
      headers: { accept: "application/json" },
      redirect: "manual",
    });
    lastStatus = response.status;
    if (response.status === 200) {
      return { url: candidate, metadata: await readBoundedJsonObject(response, "RFC 9728 metadata") };
    }
    if (response.status !== 404 || index === candidates.length - 1) {
      throw new Error(`RFC 9728 metadata request (${candidate}) failed with HTTP ${response.status}`);
    }
  }
  throw new Error(`RFC 9728 metadata request failed with HTTP ${lastStatus}`);
}

async function invokeMcpRpc(
  fetchFn: (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>,
  input: {
    readonly mcpUrl: string;
    readonly accessToken: string;
    readonly protocolVersion: string;
    readonly sessionId?: string;
    readonly expectedId: number;
    readonly payload: Record<string, unknown>;
  },
): Promise<{ readonly result: unknown; readonly sessionId?: string }> {
  const method = String(input.payload.method);
  const response = await fetchFn(input.mcpUrl, {
    method: "POST",
    headers: {
      authorization: `Bearer ${input.accessToken}`,
      "content-type": "application/json",
      accept: MCP_ACCEPT_HEADER,
      "mcp-protocol-version": input.protocolVersion,
      ...(input.sessionId ? { "mcp-session-id": input.sessionId } : {}),
    },
    body: JSON.stringify(input.payload),
    redirect: "manual",
  });
  if (response.status !== 200) {
    const errBody = await safeReadText(response);
    throw new Error(`MCP ${method} failed with HTTP ${response.status}: ${errBody}`);
  }
  const body = await readMcpJsonRpcResponse(response, method, input.expectedId);
  if (body.jsonrpc !== "2.0") {
    throw new Error(`MCP ${method} response missing jsonrpc "2.0"`);
  }
  if (body.id !== input.expectedId) {
    throw new Error(`MCP ${method} response id mismatch: expected ${input.expectedId}, got ${String(body.id)}`);
  }
  const hasResult = "result" in body && body.result !== undefined;
  const hasError = "error" in body && body.error !== undefined;
  if (hasError && hasResult) {
    throw new Error(`MCP ${method} response must not include both result and error`);
  }
  if (hasError) {
    throw new Error(`MCP ${method} returned JSON-RPC error: ${JSON.stringify(body.error)}`);
  }
  if (!hasResult) {
    throw new Error(`MCP ${method} response missing result`);
  }
  const nextSessionId = response.headers.get("mcp-session-id")?.trim() || undefined;
  return { result: body.result, ...(nextSessionId ? { sessionId: nextSessionId } : {}) };
}

async function sendMcpNotification(
  fetchFn: (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>,
  input: {
    readonly mcpUrl: string;
    readonly accessToken: string;
    readonly protocolVersion: string;
    readonly sessionId?: string;
    readonly payload: Record<string, unknown>;
  },
): Promise<void> {
  const method = String(input.payload.method);
  const response = await fetchFn(input.mcpUrl, {
    method: "POST",
    headers: {
      authorization: `Bearer ${input.accessToken}`,
      "content-type": "application/json",
      accept: MCP_ACCEPT_HEADER,
      "mcp-protocol-version": input.protocolVersion,
      ...(input.sessionId ? { "mcp-session-id": input.sessionId } : {}),
    },
    body: JSON.stringify(input.payload),
    redirect: "manual",
  });
  if (response.status !== 202 && response.status !== 204) {
    await response.body?.cancel().catch(() => undefined);
    throw new Error(`MCP notification ${method} failed with HTTP ${response.status} (expected 202 or 204)`);
  }
  await response.body?.cancel().catch(() => undefined);
}

async function readMcpJsonRpcResponse(
  response: Response,
  method: string,
  expectedId: number,
): Promise<Record<string, unknown>> {
  const contentType = (response.headers.get("content-type") ?? "").toLowerCase();
  if (contentType.includes("text/event-stream")) {
    return await readSseJsonRpcResponse(response, method, expectedId);
  }
  return await readBoundedJsonObject(response, `MCP ${method} response`);
}

async function readSseJsonRpcResponse(
  response: Response,
  method: string,
  expectedId: number,
): Promise<Record<string, unknown>> {
  const reader = response.body?.getReader();
  if (!reader) throw new Error(`MCP ${method} SSE response had no readable body`);
  const decoder = new TextDecoder();
  let totalBytes = 0;
  let buffer = "";
  let pendingCr = false;
  let fallbackObject: Record<string, unknown> | null = null;

  const normalizeChunk = (chunk: string): string => {
    if (chunk.length === 0) return "";
    let text = chunk;
    if (pendingCr) {
      pendingCr = false;
      if (text.startsWith("\n")) text = text.slice(1);
    }
    if (text.endsWith("\r")) pendingCr = true;
    return text.replaceAll("\r\n", "\n").replaceAll("\r", "\n");
  };

  const parseBlock = (block: string): Record<string, unknown> | null => {
    const dataLines = block
      .split("\n")
      .filter((line) => line.startsWith("data:"))
      .map((line) => line.slice(5).replace(/^ /u, ""));
    if (dataLines.length === 0) return null;
    const joined = dataLines.join("\n").trim();
    if (!joined) return null;
    let parsed: unknown;
    try {
      parsed = JSON.parse(joined);
    } catch {
      throw new Error(`MCP ${method} SSE event is not valid JSON`);
    }
    if (!isRecord(parsed) || "method" in parsed) return null;
    if (parsed.id === expectedId) return parsed;
    if ("id" in parsed && ("result" in parsed || "error" in parsed) && fallbackObject === null) {
      fallbackObject = parsed;
    }
    return null;
  };

  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (value) {
        totalBytes += value.byteLength;
        if (totalBytes > MAX_RESPONSE_BYTES) {
          throw new Error(`MCP ${method} SSE stream exceeds ${MAX_RESPONSE_BYTES} bytes`);
        }
        buffer += normalizeChunk(decoder.decode(value, { stream: !done }));
      } else if (done) {
        buffer += normalizeChunk(decoder.decode());
      }

      for (;;) {
        const sepIndex = buffer.indexOf("\n\n");
        if (sepIndex < 0) break;
        const block = buffer.slice(0, sepIndex);
        buffer = buffer.slice(sepIndex + 2);
        const found = parseBlock(block);
        if (found) {
          await reader.cancel().catch(() => undefined);
          return found;
        }
        if (fallbackObject) {
          await reader.cancel().catch(() => undefined);
          return fallbackObject;
        }
      }

      if (done) {
        if (buffer.trim().length > 0) {
          const found = parseBlock(buffer);
          if (found) return found;
        }
        if (fallbackObject) return fallbackObject;
        throw new Error(`MCP ${method} SSE stream contained no JSON-RPC response`);
      }
    }
  } catch (error) {
    await reader.cancel().catch(() => undefined);
    throw error;
  }
}

function extractResourceMetadataUrl(wwwAuthenticate: string): string | null {
  const match = /resource_metadata="([^"]+)"/iu.exec(wwwAuthenticate);
  return match?.[1] ?? null;
}

async function readBoundedText(response: Response, label: string): Promise<string> {
  const declared = Number(response.headers.get("content-length"));
  if (Number.isFinite(declared) && declared > MAX_RESPONSE_BYTES) {
    throw new Error(`${label} exceeds ${MAX_RESPONSE_BYTES} bytes`);
  }
  const buffer = await response.arrayBuffer();
  if (buffer.byteLength > MAX_RESPONSE_BYTES) {
    throw new Error(`${label} exceeds ${MAX_RESPONSE_BYTES} bytes`);
  }
  return new TextDecoder().decode(buffer);
}

async function readBoundedJsonObject(response: Response, label: string): Promise<Record<string, unknown>> {
  const text = await readBoundedText(response, label);
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new Error(`${label} is not valid JSON`);
  }
  if (!isRecord(parsed)) throw new Error(`${label} must be a JSON object`);
  return parsed;
}

async function safeReadText(response: Response): Promise<string> {
  if ((response.headers.get("content-type") ?? "").toLowerCase().includes("text/event-stream")) {
    await response.body?.cancel().catch(() => undefined);
    return "";
  }
  const reader = response.body?.getReader();
  if (!reader) return "";
  try {
    const chunks: Uint8Array[] = [];
    let total = 0;
    while (total < 1_024) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      const slice = value.subarray(0, Math.min(value.byteLength, 1_024 - total));
      chunks.push(slice);
      total += slice.byteLength;
    }
    await reader.cancel().catch(() => undefined);
    const merged = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      merged.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return new TextDecoder().decode(merged);
  } catch {
    await reader.cancel().catch(() => undefined);
    return "";
  }
}

function normalizeOrigin(raw: string, allowNonLoopback: boolean, label: string): string {
  const url = new URL(raw);
  if ((url.protocol !== "http:" && url.protocol !== "https:") || url.username || url.password || url.search || url.hash || (url.pathname !== "/" && url.pathname !== "")) {
    throw new TypeError(`${label} must be a credential-free HTTP(S) origin`);
  }
  if (!allowNonLoopback && !isLoopbackHostname(url.hostname)) {
    throw new TypeError(`${label} must target a loopback host unless --allow-non-loopback is set`);
  }
  return url.origin;
}

function normalizeResourceUrl(raw: string, allowNonLoopback: boolean, label: string): string {
  const url = new URL(raw);
  if ((url.protocol !== "http:" && url.protocol !== "https:") || url.username || url.password || url.search || url.hash) {
    throw new TypeError(`${label} must be a credential-free HTTP(S) URL without query or fragment`);
  }
  if (!allowNonLoopback && !isLoopbackHostname(url.hostname)) {
    throw new TypeError(`${label} must target a loopback host unless --allow-non-loopback is set`);
  }
  return raw;
}

function isLoopbackHostname(hostname: string): boolean {
  const host = hostname.replace(/^\[|\]$/gu, "").toLowerCase();
  return host === "localhost" || host.endsWith(".localhost") || host === "127.0.0.1" || host === "::1";
}

function nonEmptyString(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
