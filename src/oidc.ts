import type { DevPrincipal } from "./types.ts";

export const INTERFACE_OAUTH_TOKEN_PREFIX = "taksrv_dev_" as const;
export const INTERFACE_OAUTH_DEFAULT_TTL_SECONDS = 60;
export const INTERFACE_OAUTH_MAX_DEV_TTL_SECONDS = 3_600;

const MAX_FORM_BODY_BYTES = 64 * 1024;
const MAX_BEARER_TOKEN_LENGTH = 8_192;
const PRUNE_THRESHOLD = 1_000;
const NO_STORE_HEADERS = {
  "cache-control": "no-store",
  pragma: "no-cache",
} as const;

interface AuthorizationCode {
  readonly clientId: string;
  readonly redirectUri: string;
  readonly codeChallenge: string;
  readonly nonce?: string;
  readonly scope: string;
  readonly principal: DevPrincipal;
  readonly expiresAt: number;
}

export interface AuthenticatedGrant {
  readonly clientId: string;
  readonly principal: DevPrincipal;
  readonly publicSubject: string;
  readonly scope: string;
  readonly expiresAt: number;
}

export interface InterfaceOAuthGrant {
  readonly subject: string;
  readonly audience: string;
  readonly scope: string;
  readonly workspaceId: string;
  readonly capsuleId?: string;
  readonly interfaceId: string;
  readonly interfaceBindingId: string;
  readonly interfaceResolvedRevision: number;
  readonly interfaceKey?: string;
  readonly expiresAt: number;
}

export interface IssueInterfaceOAuthTokenInput {
  readonly subject: string;
  readonly audience: string;
  readonly scope: string;
  readonly workspaceId: string;
  readonly capsuleId?: string;
  readonly interfaceId: string;
  readonly interfaceBindingId: string;
  readonly interfaceResolvedRevision: number;
  readonly interfaceKey?: string;
  readonly ttlSeconds?: number;
  readonly maxTtlSeconds?: number;
}

export interface IssuedInterfaceOAuthToken {
  readonly accessToken: string;
  readonly tokenType: "Bearer";
  readonly expiresIn: number;
  readonly expiresAt: number;
  readonly scope: string;
  readonly resource: string;
  readonly claims: Record<string, unknown>;
}

export interface OidcProviderOptions {
  readonly origin: string;
  readonly principal: DevPrincipal;
  readonly allowedRedirectUris?: readonly string[];
  readonly now?: () => number;
  readonly interfaceTokenValidator?: (grant: InterfaceOAuthGrant) => boolean;
}

export class DevOidcProvider {
  readonly #origin: string;
  readonly #principal: DevPrincipal;
  readonly #allowedRedirectUris: ReadonlySet<string>;
  readonly #now: () => number;
  readonly #interfaceTokenValidator: (grant: InterfaceOAuthGrant) => boolean;
  readonly #codes = new Map<string, AuthorizationCode>();
  readonly #accessTokens = new Map<string, AuthenticatedGrant>();
  readonly #refreshTokens = new Map<string, AuthenticatedGrant>();
  readonly #interfaceTokens = new Map<string, InterfaceOAuthGrant>();
  readonly #keyPair: CryptoKeyPair;
  readonly #jwk: JsonWebKey;
  readonly #kid: string;

  private constructor(options: OidcProviderOptions, keyPair: CryptoKeyPair, jwk: JsonWebKey, kid: string) {
    this.#origin = options.origin.replace(/\/+$/u, "");
    this.#principal = options.principal;
    this.#allowedRedirectUris = new Set(options.allowedRedirectUris ?? []);
    this.#now = options.now ?? (() => Date.now());
    this.#interfaceTokenValidator = options.interfaceTokenValidator ?? (() => true);
    this.#keyPair = keyPair;
    this.#jwk = jwk;
    this.#kid = kid;
  }

  static async create(options: OidcProviderOptions): Promise<DevOidcProvider> {
    const keyPair = await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"],
    );
    const jwk = await crypto.subtle.exportKey("jwk", keyPair.publicKey);
    const kid = base64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(JSON.stringify(jwk))))).slice(0, 16);
    return new DevOidcProvider(options, keyPair, jwk, kid);
  }

  discovery(): Record<string, unknown> {
    return {
      issuer: this.#origin,
      authorization_endpoint: `${this.#origin}/oauth/authorize`,
      token_endpoint: `${this.#origin}/oauth/token`,
      jwks_uri: `${this.#origin}/oauth/jwks`,
      userinfo_endpoint: `${this.#origin}/oauth/userinfo`,
      revocation_endpoint: `${this.#origin}/oauth/revoke`,
      introspection_endpoint: `${this.#origin}/oauth/introspect`,
      response_types_supported: ["code"],
      response_modes_supported: ["query"],
      grant_types_supported: ["authorization_code", "refresh_token"],
      subject_types_supported: ["pairwise"],
      id_token_signing_alg_values_supported: ["ES256"],
      token_endpoint_auth_methods_supported: ["none"],
      code_challenge_methods_supported: ["S256"],
      request_parameter_supported: false,
      request_uri_parameter_supported: false,
      claims_parameter_supported: false,
      scopes_supported: ["openid", "profile", "email", "offline_access", "capsules:read", "capsules:write"],
      claims_supported: ["sub", "iss", "aud", "exp", "iat", "email", "email_verified", "name", "nonce"],
    };
  }

  jwks(): Record<string, unknown> {
    return { keys: [{ ...this.#jwk, kid: this.#kid, use: "sig", alg: "ES256" }] };
  }

  async authorize(url: URL): Promise<Response> {
    const responseType = url.searchParams.get("response_type");
    const clientId = bounded(url.searchParams.get("client_id"), 256);
    const redirectUri = url.searchParams.get("redirect_uri");
    const state = bounded(url.searchParams.get("state"), 2_048);
    const nonce = bounded(url.searchParams.get("nonce"), 2_048, true);
    const scope = bounded(url.searchParams.get("scope"), 2_048) ?? "";
    const codeChallenge = bounded(url.searchParams.get("code_challenge"), 128);
    if (responseType !== "code" || !clientId || !redirectUri || !state || !codeChallenge || !/^[A-Za-z0-9_-]{43}$/u.test(codeChallenge) || url.searchParams.get("code_challenge_method") !== "S256") {
      return oauthError("invalid_request", "authorization code + PKCE S256 is required", 400);
    }
    if (!this.#redirectAllowed(redirectUri)) {
      return oauthError("invalid_request", "redirect_uri must be an allowed loopback URI", 400);
    }
    this.#pruneExpired(this.#codes);
    const code = randomToken();
    this.#codes.set(code, {
      clientId,
      redirectUri: new URL(redirectUri).toString(),
      codeChallenge,
      ...(nonce ? { nonce } : {}),
      scope,
      principal: this.#principal,
      expiresAt: this.#now() + 5 * 60_000,
    });
    const destination = new URL(redirectUri);
    destination.searchParams.set("code", code);
    destination.searchParams.set("state", state);
    return Response.redirect(destination, 302);
  }

  async token(request: Request): Promise<Response> {
    const form = await readForm(request);
    if (form instanceof Response) return form;
    const grantType = form.get("grant_type");
    if (grantType === "authorization_code") return await this.#authorizationCodeGrant(form);
    if (grantType === "refresh_token") return await this.#refreshTokenGrant(form);
    return oauthError("unsupported_grant_type", "grant_type is not supported", 400);
  }

  async userinfo(request: Request): Promise<Response> {
    const token = bearer(request);
    if (!token) return invalidTokenChallenge();

    const interfaceGrant = this.#interfaceTokens.get(token);
    if (interfaceGrant) {
      if (interfaceGrant.expiresAt <= this.#now() || !this.#interfaceTokenValidator(interfaceGrant)) {
        this.#interfaceTokens.delete(token);
        return invalidTokenChallenge();
      }
      return json(interfaceOAuthClaims(interfaceGrant), 200, NO_STORE_HEADERS);
    }

    const grant = this.#accessTokens.get(token);
    if (!grant || grant.expiresAt <= this.#now()) {
      this.#accessTokens.delete(token);
      return invalidTokenChallenge();
    }
    return json({
      sub: grant.publicSubject,
      aud: grant.clientId,
      scope: grant.scope,
      email: grant.principal.email,
      email_verified: true,
      name: grant.principal.name,
    }, 200, NO_STORE_HEADERS);
  }

  /**
   * Authenticates interactive OIDC access tokens for control-plane routes.
   * Interface OAuth invocation tokens (`taksrv_dev_*`) are deliberately excluded
   * so audience-bound invocation credentials can never escalate into control authority.
   */
  authenticate(request: Request): AuthenticatedGrant | null {
    const token = bearer(request);
    if (!token) return null;
    const grant = this.#accessTokens.get(token);
    if (!grant || grant.expiresAt <= this.#now()) {
      this.#accessTokens.delete(token);
      return null;
    }
    return grant;
  }

  issueInterfaceToken(input: IssueInterfaceOAuthTokenInput): IssuedInterfaceOAuthToken {
    const maxTtl = input.maxTtlSeconds ?? INTERFACE_OAUTH_DEFAULT_TTL_SECONDS;
    const ttlSeconds = input.ttlSeconds ?? INTERFACE_OAUTH_DEFAULT_TTL_SECONDS;
    if (!Number.isSafeInteger(ttlSeconds) || ttlSeconds < 1 || ttlSeconds > maxTtl) {
      throw new RangeError(`ttlSeconds must be an integer between 1 and ${maxTtl}`);
    }
    if (!Number.isSafeInteger(input.interfaceResolvedRevision) || input.interfaceResolvedRevision < 1) {
      throw new RangeError("interfaceResolvedRevision must be a positive safe integer");
    }
    this.#pruneExpired(this.#interfaceTokens);
    const expiresAt = this.#now() + ttlSeconds * 1_000;
    const accessToken = `${INTERFACE_OAUTH_TOKEN_PREFIX}${randomToken()}`;
    const grant: InterfaceOAuthGrant = {
      subject: input.subject,
      audience: input.audience,
      scope: input.scope,
      workspaceId: input.workspaceId,
      ...(input.capsuleId !== undefined ? { capsuleId: input.capsuleId } : {}),
      interfaceId: input.interfaceId,
      interfaceBindingId: input.interfaceBindingId,
      interfaceResolvedRevision: input.interfaceResolvedRevision,
      ...(input.interfaceKey !== undefined ? { interfaceKey: input.interfaceKey } : {}),
      expiresAt,
    };
    this.#interfaceTokens.set(accessToken, grant);
    return {
      accessToken,
      tokenType: "Bearer",
      expiresIn: ttlSeconds,
      expiresAt,
      scope: grant.scope,
      resource: grant.audience,
      claims: interfaceOAuthClaims(grant),
    };
  }

  revokeInterfaceToken(token: string): boolean {
    return this.#interfaceTokens.delete(token);
  }

  revokeInterfaceTokensWhere(predicate: (grant: InterfaceOAuthGrant) => boolean): number {
    let removed = 0;
    for (const [token, grant] of this.#interfaceTokens) {
      if (predicate(grant)) {
        this.#interfaceTokens.delete(token);
        removed += 1;
      }
    }
    return removed;
  }

  async revoke(request: Request): Promise<Response> {
    const form = await readForm(request);
    if (form instanceof Response) return form;
    const token = form.get("token");
    if (token) {
      this.#accessTokens.delete(token);
      this.#refreshTokens.delete(token);
      this.#interfaceTokens.delete(token);
    }
    return new Response(null, { status: 200, headers: NO_STORE_HEADERS });
  }

  async introspect(request: Request): Promise<Response> {
    const form = await readForm(request);
    if (form instanceof Response) return form;
    const token = form.get("token") ?? "";
    const resources = form.getAll("resource");
    if (resources.length > 1) {
      return json({ active: false }, 200, NO_STORE_HEADERS);
    }
    const resource = resources[0];
    const now = this.#now();

    const interfaceGrant = this.#interfaceTokens.get(token);
    if (interfaceGrant) {
      if (interfaceGrant.expiresAt <= now || !this.#interfaceTokenValidator(interfaceGrant)) {
        this.#interfaceTokens.delete(token);
        return json({ active: false }, 200, NO_STORE_HEADERS);
      }
      if (resource !== undefined && resource !== interfaceGrant.audience) {
        return json({ active: false }, 200, NO_STORE_HEADERS);
      }
      return json({
        active: true,
        ...interfaceOAuthClaims(interfaceGrant),
        client_id: interfaceGrant.audience,
        exp: Math.floor(interfaceGrant.expiresAt / 1_000),
      }, 200, NO_STORE_HEADERS);
    }

    const accessGrant = this.#accessTokens.get(token);
    if (accessGrant) {
      if (accessGrant.expiresAt <= now) {
        this.#accessTokens.delete(token);
        return json({ active: false }, 200, NO_STORE_HEADERS);
      }
      if (resource !== undefined) {
        return json({ active: false }, 200, NO_STORE_HEADERS);
      }
      return json({
        active: true,
        token_use: "oauth_access",
        client_id: accessGrant.clientId,
        sub: accessGrant.publicSubject,
        aud: accessGrant.clientId,
        scope: accessGrant.scope,
        exp: Math.floor(accessGrant.expiresAt / 1_000),
      }, 200, NO_STORE_HEADERS);
    }

    const refreshGrant = this.#refreshTokens.get(token);
    if (refreshGrant) {
      if (refreshGrant.expiresAt <= now) {
        this.#refreshTokens.delete(token);
        return json({ active: false }, 200, NO_STORE_HEADERS);
      }
      if (resource !== undefined) {
        return json({ active: false }, 200, NO_STORE_HEADERS);
      }
      return json({
        active: true,
        token_use: "refresh_token",
        client_id: refreshGrant.clientId,
        sub: refreshGrant.publicSubject,
        aud: refreshGrant.clientId,
        scope: refreshGrant.scope,
        exp: Math.floor(refreshGrant.expiresAt / 1_000),
      }, 200, NO_STORE_HEADERS);
    }

    return json({ active: false }, 200, NO_STORE_HEADERS);
  }

  async #authorizationCodeGrant(form: URLSearchParams): Promise<Response> {
    const code = form.get("code") ?? "";
    const grant = this.#codes.get(code);
    this.#codes.delete(code);
    const verifier = form.get("code_verifier") ?? "";
    const clientId = form.get("client_id") ?? "";
    const redirectUri = form.get("redirect_uri") ?? "";
    if (!grant || grant.expiresAt <= this.#now() || clientId !== grant.clientId || redirectUri !== grant.redirectUri || !/^[A-Za-z0-9._~-]{43,128}$/u.test(verifier)) {
      return oauthError("invalid_grant", "authorization code is invalid", 400);
    }
    const actualChallenge = base64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))));
    if (!safeEqual(actualChallenge, grant.codeChallenge)) return oauthError("invalid_grant", "PKCE verification failed", 400);
    return await this.#issueTokens(grant.clientId, grant.principal, grant.scope, grant.nonce);
  }

  async #refreshTokenGrant(form: URLSearchParams): Promise<Response> {
    const token = form.get("refresh_token") ?? "";
    const grant = this.#refreshTokens.get(token);
    this.#refreshTokens.delete(token);
    if (!grant || grant.expiresAt <= this.#now() || form.get("client_id") !== grant.clientId) {
      return oauthError("invalid_grant", "refresh token is invalid", 400);
    }
    return await this.#issueTokens(grant.clientId, grant.principal, grant.scope);
  }

  async #issueTokens(clientId: string, principal: DevPrincipal, scope: string, nonce?: string): Promise<Response> {
    this.#pruneExpired(this.#accessTokens);
    this.#pruneExpired(this.#refreshTokens);
    const nowMs = this.#now();
    const accessToken = randomToken();
    const refreshToken = randomToken();
    const publicSubject = await derivePairwiseSubject(clientId, principal.sub);
    const accessGrant: AuthenticatedGrant = { clientId, principal, publicSubject, scope, expiresAt: nowMs + 3_600_000 };
    const refreshGrant: AuthenticatedGrant = { ...accessGrant, expiresAt: nowMs + 7 * 24 * 3_600_000 };
    this.#accessTokens.set(accessToken, accessGrant);
    this.#refreshTokens.set(refreshToken, refreshGrant);
    const now = Math.floor(nowMs / 1_000);
    const idToken = await this.#signJwt({
      iss: this.#origin,
      sub: publicSubject,
      aud: clientId,
      iat: now,
      exp: now + 3_600,
      email: principal.email,
      email_verified: true,
      name: principal.name,
      ...(nonce ? { nonce } : {}),
    });
    return json({ access_token: accessToken, token_type: "Bearer", expires_in: 3_600, refresh_token: refreshToken, id_token: idToken, scope }, 200, NO_STORE_HEADERS);
  }

  async #signJwt(claims: Record<string, unknown>): Promise<string> {
    const header = base64Url(new TextEncoder().encode(JSON.stringify({ alg: "ES256", typ: "JWT", kid: this.#kid })));
    const payload = base64Url(new TextEncoder().encode(JSON.stringify(claims)));
    const signingInput = `${header}.${payload}`;
    const signature = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, this.#keyPair.privateKey, new TextEncoder().encode(signingInput)));
    return `${signingInput}.${base64Url(ecdsaJoseSignature(signature))}`;
  }

  #redirectAllowed(raw: string): boolean {
    let url: URL;
    try {
      url = new URL(raw);
    } catch {
      return false;
    }
    if (url.username || url.password || url.hash) return false;
    if (this.#allowedRedirectUris.has(url.toString())) return true;
    return url.protocol === "http:" && isLoopbackHost(url.hostname);
  }

  #pruneExpired<T extends { readonly expiresAt: number }>(store: Map<string, T>): void {
    if (store.size < PRUNE_THRESHOLD) return;
    const now = this.#now();
    for (const [key, entry] of store) {
      if (entry.expiresAt <= now) store.delete(key);
    }
  }
}

export function interfaceOAuthClaims(grant: InterfaceOAuthGrant): Record<string, unknown> {
  return {
    sub: grant.subject,
    aud: grant.audience,
    scope: grant.scope,
    token_use: "interface_oauth",
    takosumi: {
      workspace_id: grant.workspaceId,
      ...(grant.capsuleId !== undefined ? { capsule_id: grant.capsuleId } : {}),
      interface_id: grant.interfaceId,
      interface_binding_id: grant.interfaceBindingId,
      interface_resolved_revision: grant.interfaceResolvedRevision,
      ...(grant.interfaceKey !== undefined ? { interface_key: grant.interfaceKey } : {}),
    },
  };
}

export async function derivePairwiseSubject(clientId: string, subject: string): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(`${clientId}\0${subject}`)));
  return `tsub_${base64Url(digest).slice(0, 32)}`;
}

export function safeEqual(left: string, right: string): boolean {
  const leftBytes = new TextEncoder().encode(left);
  const rightBytes = new TextEncoder().encode(right);
  const maxLength = Math.max(leftBytes.length, rightBytes.length);
  let diff = leftBytes.length ^ rightBytes.length;
  for (let index = 0; index < maxLength; index += 1) {
    diff |= (leftBytes[index] ?? 0) ^ (rightBytes[index] ?? 0);
  }
  return diff === 0;
}

async function readForm(request: Request): Promise<URLSearchParams | Response> {
  const declared = Number(request.headers.get("content-length"));
  if (Number.isFinite(declared) && declared > MAX_FORM_BODY_BYTES) {
    return oauthError("invalid_request", "request body is too large", 413);
  }
  const buffer = await request.arrayBuffer();
  if (buffer.byteLength > MAX_FORM_BODY_BYTES) {
    return oauthError("invalid_request", "request body is too large", 413);
  }
  return new URLSearchParams(new TextDecoder().decode(buffer));
}

function bearer(request: Request): string | null {
  const raw = request.headers.get("authorization")?.trim() ?? "";
  if (raw.length === 0 || raw.length > MAX_BEARER_TOKEN_LENGTH + 16) return null;
  const match = /^Bearer\s+([A-Za-z0-9._~-]+)$/iu.exec(raw);
  const token = match?.[1];
  return token && token.length <= MAX_BEARER_TOKEN_LENGTH ? token : null;
}

function randomToken(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return base64Url(bytes);
}

function base64Url(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64url");
}

function ecdsaJoseSignature(signature: Uint8Array): Uint8Array {
  if (signature.length === 64) return signature;
  if (signature[0] !== 0x30) throw new Error("unexpected ECDSA signature encoding");
  let offset = 2;
  if ((signature[1] ?? 0) > 0x80) offset += (signature[1] ?? 0) & 0x7f;
  if (signature[offset] !== 0x02) throw new Error("invalid ECDSA signature");
  const rLength = signature[offset + 1] ?? 0;
  const r = signature.slice(offset + 2, offset + 2 + rLength);
  offset += 2 + rLength;
  if (signature[offset] !== 0x02) throw new Error("invalid ECDSA signature");
  const sLength = signature[offset + 1] ?? 0;
  const s = signature.slice(offset + 2, offset + 2 + sLength);
  const output = new Uint8Array(64);
  output.set(r.slice(Math.max(0, r.length - 32)), 32 - Math.min(32, r.length));
  output.set(s.slice(Math.max(0, s.length - 32)), 64 - Math.min(32, s.length));
  return output;
}

function bounded(value: string | null, max: number, optional = false): string | null {
  if (value === null) return optional ? null : null;
  return value.length > 0 && value.length <= max && !/[\u0000-\u001f\u007f]/u.test(value) ? value : null;
}

function isLoopbackHost(hostname: string): boolean {
  const normalized = hostname.replace(/^\[|\]$/gu, "").toLowerCase();
  return normalized === "localhost" || normalized.endsWith(".localhost") || normalized === "127.0.0.1" || normalized === "::1";
}

function invalidTokenChallenge(): Response {
  return json(
    { error: "invalid_token", error_description: "access token is invalid or expired" },
    401,
    { "www-authenticate": 'Bearer error="invalid_token"', ...NO_STORE_HEADERS },
  );
}

function oauthError(error: string, description: string, status: number): Response {
  return json({ error, error_description: description }, status, NO_STORE_HEADERS);
}

function json(value: unknown, status = 200, headers: HeadersInit = {}): Response {
  return Response.json(value, { status, headers: { "content-type": "application/json; charset=utf-8", ...Object.fromEntries(new Headers(headers)) } });
}
