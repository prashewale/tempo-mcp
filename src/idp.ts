import {
  createHash,
  createHmac,
  createPublicKey,
  randomBytes,
  timingSafeEqual,
  verify as verifyBytes,
  type JsonWebKey,
} from "node:crypto";
import type { TempoConfig } from "./config.js";

export interface IdpLoginRequest {
  typ: "idp_login_request";
  requestId: string;
  resourceId: string;
  scope: string;
  baseUrl: string;
  exp: number;
}

export interface IdpLoginAssertionInput {
  request: IdpLoginRequest;
  userId: string;
  sessionId: string;
  sessionExpiresAt: Date;
  now?: Date;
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

interface JwksCache {
  url: string;
  keys: JsonWebKey[];
  fetchedAt: number;
}

let jwksCache: JwksCache | undefined;

export function idpEnabled(config: TempoConfig): boolean {
  return Boolean(config.IDP_BASE_URL && config.IDP_RESOURCE && config.IDP_LOGIN_SECRET);
}

function loginKey(config: TempoConfig): Buffer {
  const secret = config.IDP_LOGIN_SECRET;
  if (!secret || secret.length < 32) throw new Error("IDP_LOGIN_SECRET is not configured.");
  return createHash("sha256").update("tempo-mcp/idp-login\0").update(secret).digest();
}

function signJson(value: unknown, key: Buffer): string {
  const payload = Buffer.from(JSON.stringify(value), "utf8").toString("base64url");
  const signature = createHmac("sha256", key).update(payload).digest("base64url");
  return `${payload}.${signature}`;
}

function verifyJson<T>(value: string, key: Buffer): T | undefined {
  const separator = value.indexOf(".");
  if (separator < 0) return undefined;
  const payload = value.slice(0, separator);
  const signature = value.slice(separator + 1);
  const expected = createHmac("sha256", key).update(payload).digest();
  let supplied: Buffer;
  try {
    supplied = Buffer.from(signature, "base64url");
  } catch {
    return undefined;
  }
  if (supplied.length !== expected.length || !timingSafeEqual(supplied, expected)) return undefined;
  try {
    return JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as T;
  } catch {
    return undefined;
  }
}

/** Validates the signed request the IdP sends to this MCP's provider login page. */
export function verifyIdpLoginRequest(value: string, config: TempoConfig, now = new Date()): IdpLoginRequest | undefined {
  if (!idpEnabled(config) || !value || value.length > 4096) return undefined;
  const parsed = verifyJson<IdpLoginRequest>(value, loginKey(config));
  if (
    !parsed ||
    parsed.typ !== "idp_login_request" ||
    parsed.baseUrl !== config.IDP_BASE_URL ||
    typeof parsed.requestId !== "string" ||
    parsed.requestId.length < 8 ||
    parsed.requestId.length > 128 ||
    typeof parsed.resourceId !== "string" ||
    parsed.resourceId.length < 1 ||
    parsed.resourceId.length > 128 ||
    typeof parsed.scope !== "string" ||
    parsed.scope.length < 1 ||
    parsed.scope.length > 512 ||
    typeof parsed.exp !== "number" ||
    parsed.exp * 1000 <= now.getTime() ||
    parsed.exp * 1000 > now.getTime() + 24 * 3_600_000 ||
    (config.IDP_RESOURCE_ID && parsed.resourceId !== config.IDP_RESOURCE_ID)
  ) {
    return undefined;
  }
  return parsed;
}

/**
 * Creates the opaque login assertion returned to the IdP after provider login.
 * It carries only opaque session identifiers and scope: never a provider token.
 */
export function signIdpLoginAssertion(input: IdpLoginAssertionInput, config: TempoConfig): string {
  const now = input.now ?? new Date();
  return signJson(
    {
      typ: "idp_login_assertion",
      aud: config.IDP_BASE_URL,
      requestId: input.request.requestId,
      resourceId: input.request.resourceId,
      sub: input.userId,
      sid: input.sessionId,
      sessionExpiresAt: input.sessionExpiresAt.getTime(),
      scope: input.request.scope,
      jti: randomBytes(16).toString("hex"),
      exp: Math.floor(Math.min(input.sessionExpiresAt.getTime(), now.getTime() + 10 * 60_000) / 1000),
    },
    loginKey(config),
  );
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
  const keys = body.keys.filter((key): key is JsonWebKey => {
    if (!key || typeof key !== "object") return false;
    const candidate = key as JsonWebKey;
    return (
      candidate.kty === "EC" &&
      candidate.crv === "P-256" &&
      typeof candidate.x === "string" &&
      typeof candidate.y === "string" &&
      typeof candidate.kid === "string"
    );
  });
  jwksCache = { url, keys, fetchedAt: Date.now() };
  return keys;
}

/** Validates an IdP access token for this exact protected resource. */
export async function verifyIdpAccessToken(
  token: string,
  config: TempoConfig,
  now = new Date(),
): Promise<IdpClaims | undefined> {
  if (!idpEnabled(config) || !token || token.length > 16_384) return undefined;
  const parts = token.split(".");
  if (parts.length !== 3) return undefined;

  let header: { alg?: unknown; kid?: unknown; typ?: unknown };
  let payload: Record<string, unknown>;
  try {
    header = JSON.parse(Buffer.from(parts[0]!, "base64url").toString("utf8"));
    payload = JSON.parse(Buffer.from(parts[1]!, "base64url").toString("utf8"));
  } catch {
    return undefined;
  }
  if (header.alg !== "ES256" || typeof header.kid !== "string" || header.kid.length > 128) return undefined;

  let keys: JsonWebKey[];
  try {
    keys = await loadJwks(config, header.kid);
    if (!keys.some((key) => key.kid === header.kid)) keys = await loadJwks(config, header.kid, true);
  } catch {
    console.warn("[idp] jwks lookup failed");
    return undefined;
  }
  const jwk = keys.find((key) => key.kid === header.kid);
  if (!jwk) return undefined;

  if (
    payload.iss !== config.IDP_BASE_URL ||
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
    payload.jti.length < 8 ||
    typeof payload.exp !== "number" ||
    typeof payload.iat !== "number" ||
    typeof payload.nbf !== "number" ||
    payload.exp * 1000 <= now.getTime() ||
    payload.nbf * 1000 > now.getTime() ||
    payload.exp <= payload.iat
  ) {
    return undefined;
  }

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
  if (!valid) return undefined;

  return {
    iss: payload.iss as string,
    aud: payload.aud as string,
    sub: payload.sub,
    sid: payload.sid,
    clientId: payload.client_id,
    scope: payload.scope,
    resource: payload.resource as string,
    jti: payload.jti,
    iat: payload.iat,
    nbf: payload.nbf,
    exp: payload.exp,
  };
}
