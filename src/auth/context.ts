import type { AuthInfo } from "@modelcontextprotocol/server";
import type { TempoConfig, TempoScope } from "../config.js";
import { idpEnabled, verifyIdpAccessToken } from "../idp.js";
import type { TempoCredentialSnapshot } from "../session.js";
import { hashToken } from "./crypto.js";
import type { AuthStore } from "./store.js";

export interface AuthenticatedUser {
  token: string;
  tokenId: string;
  userId: string;
  sessionId: string;
  scopes: Set<TempoScope>;
  oauthClientId?: string;
  sessionExpiresAt: Date;
  tokenExpiresAt: Date;
  snapshot: TempoCredentialSnapshot;
}

export function hasScope(user: AuthenticatedUser, scope: TempoScope): boolean {
  return user.scopes.has(scope);
}

/** Reads a bearer token without echoing or logging its value. */
function bearerToken(request: Request): string | undefined {
  const header = request.headers.get("authorization");
  if (!header) return undefined;
  const match = /^Bearer\s+(.+)$/i.exec(header.trim());
  return match?.[1]?.trim() || undefined;
}

/**
 * Validates a central IdP access token. The opaque `sid` claim must still map
 * to a verified local session; provider credentials never leave this MCP.
 */
export async function authenticateIdpBearer(
  request: Request,
  config: TempoConfig,
  store: AuthStore,
  now = new Date(),
): Promise<AuthenticatedUser | undefined> {
  if (!idpEnabled(config)) return undefined;
  const token = bearerToken(request);
  if (!token) return undefined;
  const claims = await verifyIdpAccessToken(token, config, now);
  if (!claims) return undefined;

  const session = await store.getSession(claims.sid);
  if (
    !session ||
    session.userId !== claims.sub ||
    session.status !== "verified" ||
    session.expiresAt.getTime() <= now.getTime()
  ) {
    return undefined;
  }

  const scopes = new Set<TempoScope>();
  for (const value of claims.scope.split(/\s+/).filter(Boolean)) {
    scopes.add(value as TempoScope);
  }
  scopes.add("mcp:tools");

  return {
    token,
    tokenId: claims.jti,
    userId: claims.sub,
    sessionId: claims.sid,
    scopes,
    oauthClientId: claims.clientId,
    sessionExpiresAt: session.expiresAt,
    tokenExpiresAt: new Date(claims.exp * 1000),
    snapshot: session.snapshot,
  };
}

export async function authenticateBearer(
  request: Request,
  store: AuthStore,
  now = new Date(),
): Promise<AuthenticatedUser | undefined> {
  const token = bearerToken(request);
  if (!token) return undefined;

  const tokenRecord = await store.getTokenByHash(hashToken(token));
  if (!tokenRecord || tokenRecord.revokedAt || tokenRecord.expiresAt.getTime() <= now.getTime()) {
    return undefined;
  }

  const session = await store.getSession(tokenRecord.sessionId);
  if (
    !session ||
    session.userId !== tokenRecord.userId ||
    session.status !== "verified" ||
    session.expiresAt.getTime() <= now.getTime()
  ) {
    return undefined;
  }

  const scopes = new Set<TempoScope>();
  for (const value of tokenRecord.scope.split(/\s+/).filter(Boolean)) {
    scopes.add(value as TempoScope);
  }

  return {
    token,
    tokenId: tokenRecord.tokenId,
    userId: tokenRecord.userId,
    sessionId: session.sessionId,
    scopes,
    oauthClientId: tokenRecord.clientId,
    sessionExpiresAt: session.expiresAt,
    tokenExpiresAt: tokenRecord.expiresAt,
    snapshot: session.snapshot,
  };
}

export function toAuthInfo(user: AuthenticatedUser): AuthInfo {
  return {
    token: user.token,
    clientId: user.oauthClientId ?? user.userId,
    scopes: [...user.scopes],
    expiresAt: Math.floor(user.tokenExpiresAt.getTime() / 1000),
    extra: {
      userId: user.userId,
      sessionId: user.sessionId,
      oauthClientId: user.oauthClientId,
      snapshot: user.snapshot,
    },
  };
}
