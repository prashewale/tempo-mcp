import {
  createHash,
  createPrivateKey,
  createPublicKey,
  hkdfSync,
  randomBytes,
  sign as signBytes,
  verify as verifyBytes,
  type JsonWebKey,
} from "node:crypto";
import type { TempoConfig } from "./config.js";

export interface IdpSetupRequest {
  typ: "idp_provider_setup_request";
  iss: string;
  aud: string;
  sub: string;
  resourceId: string;
  scope: string;
  requestId: string;
  baseUrl: string;
  jti: string;
  iat: number;
  nbf: number;
  exp: number;
}

export interface IdpProviderAssertionInput {
  request: IdpSetupRequest;
  userId: string;
  sessionId: string;
  sessionLifetime?: "persistent";
  sessionExpiresAt: Date | null;
  now?: Date;
  linkId?: string;
}

export interface IdpClaims {
  iss: string;
  aud: string;
  sub: string;
  sid: string;
  clientId: string;
  scope: string;
  resource: string;
  jti: string;
  iat: number;
  nbf: number;
  exp: number;
}

export interface IdpProviderSessionRequest {
  sub: string;
  sid: string;
  action: "status" | "deactivate" | "delete";
  renew?: boolean;
}

/** Only the trusted IdP may issue short-lived, resource/owner-bound management commands. */
export async function verifyProviderSessionRequest(
  token: string,
  config: TempoConfig,
  now = new Date(),
): Promise<IdpProviderSessionRequest | undefined> {
  const payload = await verifyIdpJwt(token, config, now);
  if (!payload || payload.typ !== "idp_provider_session_request" ||
    payload.aud !== `${mcpBaseUrl(config)}/idp/session` ||
    typeof payload.resourceId !== "string" || !payload.resourceId || payload.resourceId.length > 128 ||
    (config.IDP_RESOURCE_ID && payload.resourceId !== config.IDP_RESOURCE_ID) ||
    typeof payload.sub !== "string" || !payload.sub || payload.sub.length > 256 ||
    typeof payload.sid !== "string" || !payload.sid || payload.sid.length > 256 ||
    typeof payload.jti !== "string" || payload.jti.length < 8 || payload.jti.length > 128 ||
    !["status", "deactivate", "delete"].includes(String(payload.action)) ||
    typeof payload.exp !== "number" || payload.exp * 1000 > now.getTime() + 5 * 60_000 ||
    (payload.renew !== undefined && typeof payload.renew !== "boolean")) return undefined;
  return payload as unknown as IdpProviderSessionRequest;
}

/** RFC 7662-style introspection metadata returned by the central IdP. */
export interface IdpIntrospectionResult {
  jti?: string;
  client_id?: string;
  scope?: string;
  sub?: string;
  sid?: string;
  aud?: string | string[];
  iss?: string;
  exp?: number;
  active?: boolean;
  token_type?: string;
}

interface JwksCache {
  url: string;
  keys: JsonWebKey[];
  fetchedAt: number;
}

interface McpSigningKey {
  privateJwk: JsonWebKey;
  publicJwk: JsonWebKey;
}

const P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
const A = (P - 3n) % P;
const N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const GX = 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296n;
const GY = 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5n;
const JWT_ALGORITHM = "ES256";

let jwksCache: JwksCache | undefined;
const keyCache = new Map<string, McpSigningKey>();

export function idpEnabled(config: TempoConfig): boolean {
  return Boolean(config.IDP_BASE_URL && config.IDP_RESOURCE && config.MCP_SESSION_SECRET);
}

export function mcpBaseUrl(config: TempoConfig): string {
  if (config.MCP_BASE_URL) return config.MCP_BASE_URL.replace(/\/+$/, "");
  return new URL(config.IDP_RESOURCE!).origin;
}

function mcpSetupUrl(config: TempoConfig): string {
  return `${mcpBaseUrl(config)}/idp/setup`;
}

function inverse(value: bigint): bigint {
  let exponent = P - 2n;
  let result = 1n;
  let base = value;
  while (exponent > 0n) {
    if (exponent & 1n) result = (result * base) % P;
    base = (base * base) % P;
    exponent >>= 1n;
  }
  return result;
}

function pointAdd(left: { x: bigint; y: bigint } | undefined, right: { x: bigint; y: bigint } | undefined) {
  if (!left) return right;
  if (!right) return left;
  if (left.x === right.x && (left.y + right.y) % P === 0n) return undefined;
  let lambda: bigint;
  if (left.x === right.x && left.y === right.y) {
    lambda = ((3n * left.x * left.x + A) * inverse(2n * left.y)) % P;
  } else {
    lambda = ((right.y - left.y) * inverse(right.x - left.x)) % P;
  }
  const x = (lambda * lambda - left.x - right.x) % P;
  const y = (lambda * (left.x - x) - left.y) % P;
  return { x: (x + P) % P, y: (y + P) % P };
}

function pointMultiply(scalar: bigint) {
  let result: { x: bigint; y: bigint } | undefined;
  let addend: { x: bigint; y: bigint } | undefined = { x: GX, y: GY };
  let remaining = scalar;
  while (remaining > 0n) {
    if (remaining & 1n) result = pointAdd(result, addend);
    addend = pointAdd(addend, addend);
    remaining >>= 1n;
  }
  return result;
}

function fixed32(value: bigint): string {
  return value.toString(16).padStart(64, "0");
}

/** Deterministic per-MCP ES256 key derived from MCP_SESSION_SECRET; no key is shared with the IdP. */
export function mcpSigningKey(config: TempoConfig): McpSigningKey {
  const secret = config.MCP_SESSION_SECRET;
  if (!secret || secret.length < 32) throw new Error("MCP_SESSION_SECRET is not configured.");
  const cacheKey = `${config.IDP_BASE_URL ?? ""}|${config.IDP_RESOURCE ?? ""}|${createHash("sha256").update(secret).digest("hex")}`;
  const cached = keyCache.get(cacheKey);
  if (cached) return cached;

  let scalar = BigInt(
    `0x${Buffer.from(hkdfSync("sha256", secret, "tempo-mcp/idp-assertion", "ec-p256", 32)).toString("hex")}`,
  ) % N;
  if (scalar === 0n) scalar = 1n;
  const point = pointMultiply(scalar);
  if (!point) throw new Error("Unable to derive the MCP assertion key.");

  const privateJwk: JsonWebKey = {
    kty: "EC",
    crv: "P-256",
    d: Buffer.from(fixed32(scalar), "hex").toString("base64url"),
    x: Buffer.from(fixed32(point.x), "hex").toString("base64url"),
    y: Buffer.from(fixed32(point.y), "hex").toString("base64url"),
  };
  const publicJwk = createPublicKey(createPrivateKey({ key: privateJwk, format: "jwk" })).export({
    format: "jwk",
  }) as JsonWebKey;
  const kid = createHash("sha256")
    .update(`${publicJwk.x}.${publicJwk.y}`)
    .digest("hex")
    .slice(0, 24);
  privateJwk.kid = kid;
  privateJwk.alg = JWT_ALGORITHM;
  privateJwk.use = "sig";
  publicJwk.kid = kid;
  publicJwk.alg = JWT_ALGORITHM;
  publicJwk.use = "sig";
  const key = { privateJwk, publicJwk };
  keyCache.set(cacheKey, key);
  return key;
}

export function mcpPublicJwk(config: TempoConfig): JsonWebKey {
  return { ...mcpSigningKey(config).publicJwk, d: undefined };
}

function signJwt(payload: Record<string, unknown>, key: JsonWebKey): string {
  const header = { alg: JWT_ALGORITHM, kid: key.kid, typ: "JWT" };
  const data = `${Buffer.from(JSON.stringify(header)).toString("base64url")}.${Buffer.from(JSON.stringify(payload)).toString("base64url")}`;
  const privateKey = createPrivateKey({ key, format: "jwk" });
  const signature = signBytes("sha256", Buffer.from(data), { key: privateKey, dsaEncoding: "ieee-p1363" });
  return `${data}.${signature.toString("base64url")}`;
}

function parseJwt(token: string): { header: { alg?: string; kid?: string; typ?: string }; payload: Record<string, unknown> } | undefined {
  const parts = token.split(".");
  if (parts.length !== 3) return undefined;
  try {
    return {
      header: JSON.parse(Buffer.from(parts[0]!, "base64url").toString("utf8")),
      payload: JSON.parse(Buffer.from(parts[1]!, "base64url").toString("utf8")),
    };
  } catch {
    return undefined;
  }
}

async function loadJwks(config: TempoConfig, kid: string, force = false): Promise<JsonWebKey[]> {
  const url = `${config.IDP_BASE_URL}/.well-known/jwks.json`;
  const fresh =
    !force &&
    jwksCache?.url === url &&
    Date.now() - jwksCache.fetchedAt < config.IDP_JWKS_CACHE_MS &&
    jwksCache.keys.some((key) => key.kid === kid);
  if (fresh && jwksCache) return jwksCache.keys;

  const response = await fetch(url, {
    headers: { Accept: "application/json" },
    signal: AbortSignal.timeout(5_000),
    cache: "no-store",
  });
  if (!response.ok) throw new Error("IdP JWKS is unavailable.");
  const body = (await response.json()) as { keys?: unknown };
  if (!Array.isArray(body.keys)) throw new Error("IdP JWKS is invalid.");
  const keys = body.keys
    .filter((value): value is JsonWebKey => Boolean(value) && typeof value === "object")
    .filter((key) => {
      const candidate = key as JsonWebKey;
      return (
        candidate.kty === "EC" &&
        candidate.crv === "P-256" &&
        candidate.alg === JWT_ALGORITHM &&
        candidate.use === "sig" &&
        typeof candidate.x === "string" &&
        typeof candidate.y === "string" &&
        typeof candidate.kid === "string"
      );
    })
    .map((key) => ({ ...key, d: undefined }));
  jwksCache = { url, keys, fetchedAt: Date.now() };
  return keys;
}

async function verifyIdpJwt(
  token: string,
  config: TempoConfig,
  now: Date,
): Promise<Record<string, unknown> | undefined> {
  if (!idpEnabled(config) || !token || token.length > 16_384) return undefined;
  const parsed = parseJwt(token);
  if (!parsed || parsed.header.alg !== JWT_ALGORITHM || typeof parsed.header.kid !== "string") return undefined;
  const kid = parsed.header.kid;
  if (kid.length > 128) return undefined;

  let keys: JsonWebKey[];
  try {
    keys = await loadJwks(config, kid);
    if (!keys.some((key) => key.kid === kid)) keys = await loadJwks(config, kid, true);
  } catch {
    console.warn("[idp] jwks lookup failed");
    return undefined;
  }
  const jwk = keys.find((key) => key.kid === kid);
  if (!jwk) return undefined;

  const payload = parsed.payload;
  if (
    payload.iss !== config.IDP_BASE_URL ||
    typeof payload.iat !== "number" || !Number.isFinite(payload.iat) || payload.iat * 1000 > now.getTime() ||
    typeof payload.nbf !== "number" || !Number.isFinite(payload.nbf) ||
    typeof payload.exp !== "number" || !Number.isFinite(payload.exp) ||
    payload.exp * 1000 <= now.getTime() ||
    payload.nbf * 1000 > now.getTime() ||
    payload.exp <= payload.iat
  ) {
    return undefined;
  }

  const parts = token.split(".");
  let signature: Buffer;
  try {
    signature = Buffer.from(parts[2]!, "base64url");
  } catch {
    return undefined;
  }
  let key: ReturnType<typeof createPublicKey>;
  try {
    key = createPublicKey({ key: jwk, format: "jwk" });
  } catch {
    return undefined;
  }
  const valid = verifyBytes(
    "sha256",
    Buffer.from(`${parts[0]}.${parts[1]}`),
    { key, dsaEncoding: "ieee-p1363" },
    signature,
  );
  return valid ? payload : undefined;
}

function validRequestShape(payload: Record<string, unknown>, config: TempoConfig, now: Date): boolean {
  return (
    typeof payload.requestId === "string" &&
    (payload.requestId === "" || (payload.requestId.length >= 8 && payload.requestId.length <= 128)) &&
    typeof payload.resourceId === "string" &&
    payload.resourceId.length >= 1 &&
    payload.resourceId.length <= 128 &&
    (!config.IDP_RESOURCE_ID || payload.resourceId === config.IDP_RESOURCE_ID) &&
    typeof payload.scope === "string" &&
    payload.scope.length >= 1 &&
    payload.scope.length <= 512 &&
    typeof payload.exp === "number" &&
    payload.exp * 1000 > now.getTime() &&
    payload.exp * 1000 <= now.getTime() + 24 * 3_600_000
  );
}

/** Validates the IdP-signed provider setup request before showing this MCP's credential form. */
export async function verifyIdpSetupRequest(
  value: string,
  config: TempoConfig,
  now = new Date(),
): Promise<IdpSetupRequest | undefined> {
  const payload = await verifyIdpJwt(value, config, now);
  if (
    !payload ||
    payload.typ !== "idp_provider_setup_request" ||
    payload.aud !== mcpSetupUrl(config) ||
    typeof payload.sub !== "string" ||
    payload.sub.length < 1 ||
    payload.sub.length > 256 ||
    !validRequestShape(payload, config, now)
  ) {
    return undefined;
  }
  return payload as unknown as IdpSetupRequest;
}

/** Creates an opaque, MCP-signed assertion returned to the IdP after provider login. */
export function signIdpProviderAssertion(input: IdpProviderAssertionInput, config: TempoConfig): string {
  const now = input.now ?? new Date();
  const issued = Math.floor(now.getTime() / 1000);
  const expires = Math.floor(Math.min(input.sessionExpiresAt?.getTime() ?? Infinity, now.getTime() + 10 * 60_000) / 1000);
  return signJwt(
    {
      typ: "idp_provider_assertion",
      iss: config.IDP_RESOURCE,
      aud: config.IDP_BASE_URL,
      requestId: input.request.requestId,
      resourceId: input.request.resourceId,
      sub: input.userId,
      sid: input.sessionId,
      linkId: input.linkId ?? randomBytes(16).toString("hex"),
      sessionLifetime: input.sessionLifetime ?? (input.sessionExpiresAt === null ? "persistent" : "expiring"),
      sessionExpiresAt: input.sessionExpiresAt?.getTime() ?? null,
      scope: input.request.scope,
      jti: randomBytes(16).toString("hex"),
      iat: issued,
      nbf: issued,
      exp: expires,
    },
    mcpSigningKey(config).privateJwk,
  );
}

/**
 * Asks the central IdP whether an access token is still active. Any failure
 * (network, timeout, non-2xx, malformed JSON, or inactive token) fails closed.
 * The token is only ever sent in the form body, never in logs or error text.
 */
export async function introspectIdpAccessToken(
  token: string,
  config: TempoConfig,
  now = new Date(),
): Promise<IdpIntrospectionResult | undefined> {
  if (!token || !config.IDP_BASE_URL || Number.isNaN(now.getTime())) return undefined;
  try {
    const response = await fetch(`${config.IDP_BASE_URL}/introspect`, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Accept: "application/json",
      },
      body: `token=${token}`,
      signal: AbortSignal.timeout(3000),
    });
    if (!response.ok) return undefined;
    const body = (await response.json()) as IdpIntrospectionResult | null;
    if (!body || typeof body !== "object" || body.active !== true) return undefined;
    return body;
  } catch {
    return undefined;
  }
}

function introspectionAudienceMatches(value: string | string[] | undefined, expected: unknown): boolean {
  if (typeof expected !== "string") return false;
  return Array.isArray(value) ? value.includes(expected) : value === expected;
}

/** Validates an IdP access token for this exact protected resource. */
export async function verifyIdpAccessToken(
  token: string,
  config: TempoConfig,
  now = new Date(),
): Promise<IdpClaims | undefined> {
  const payload = await verifyIdpJwt(token, config, now);
  if (
    !payload ||
    payload.aud !== config.IDP_RESOURCE ||
    payload.resource !== config.IDP_RESOURCE ||
    typeof payload.sub !== "string" ||
    payload.sub.length < 1 ||
    payload.sub.length > 256 ||
    typeof payload.sid !== "string" ||
    payload.sid.length < 1 ||
    payload.sid.length > 256 ||
    typeof payload.client_id !== "string" ||
    payload.client_id.length < 1 ||
    payload.client_id.length > 256 ||
    typeof payload.scope !== "string" ||
    !payload.scope.split(/\s+/).includes("mcp:tools") ||
    typeof payload.jti !== "string" ||
    payload.jti.length < 8
  ) {
    return undefined;
  }

  const introspection = await introspectIdpAccessToken(token, config, now);
  if (
    !introspection ||
    introspection.active !== true ||
    introspection.jti !== payload.jti ||
    introspection.client_id !== payload.client_id ||
    !introspectionAudienceMatches(introspection.aud, payload.aud) ||
    introspection.exp !== payload.exp
  ) {
    return undefined;
  }

  return {
    iss: payload.iss as string,
    aud: payload.aud as string,
    sub: payload.sub,
    sid: payload.sid,
    clientId: payload.client_id as string,
    scope: payload.scope,
    resource: payload.resource as string,
    jti: payload.jti,
    iat: payload.iat as number,
    nbf: payload.nbf as number,
    exp: payload.exp as number,
  };
}
