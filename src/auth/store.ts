import type { TempoCredentialSnapshot } from "../session.js";

export interface StoredSession {
  sessionId: string;
  userId: string;
  status: "verified" | "revoked";
  /** MCP OAuth client this Tempo connection was connected for. */
  clientId?: string;
  snapshot: TempoCredentialSnapshot;
  createdAt: Date;
  verifiedAt: Date;
  updatedAt: Date;
  lifetime?: "persistent";
  /** Legacy storage field only; provider authorization no longer uses this expiry. */
  expiresAt?: Date;
}

export interface StoredToken {
  tokenId: string;
  tokenHash: string;
  userId: string;
  sessionId: string;
  scope: string;
  clientId?: string;
  createdAt: Date;
  expiresAt: Date;
  revokedAt?: Date;
  lastUsedAt?: Date;
}

export interface StoredRefreshToken {
  refreshTokenId: string;
  refreshTokenHash: string;
  /** Access token this refresh token was issued with; revoked when that token is revoked. */
  tokenId: string;
  userId: string;
  sessionId: string;
  scope: string;
  clientId?: string;
  createdAt: Date;
  expiresAt: Date;
  consumedAt?: Date;
  revokedAt?: Date;
}

export interface TokenSummary {
  tokenId: string;
  scope: string;
  createdAt: Date;
  expiresAt: Date;
  revokedAt?: Date;
  lastUsedAt?: Date;
}

export interface OAuthClientRecord {
  clientId: string;
  redirectUris: string[];
  clientName?: string;
  createdAt: Date;
}

/** Short-lived handoff between /authorize and a successful browser connection. */
export interface OAuthRequestState {
  stateId: string;
  clientId: string;
  redirectUri: string;
  state?: string;
  codeChallenge: string;
  codeChallengeMethod: "S256";
  scope?: string;
  createdAt: Date;
  expiresAt: Date;
}

/** Authorization codes are stored by hash and consumed exactly once. */
export interface OAuthCodeRecord {
  codeId: string;
  codeHash: string;
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  codeChallengeMethod: "S256";
  scope?: string;
  userId: string;
  sessionId: string;
  createdAt: Date;
  expiresAt: Date;
  consumedAt?: Date;
}

/**
 * Persistence boundary for verified Tempo sessions, OAuth clients/codes, and
 * hashed MCP bearer tokens. Provider credentials are encrypted at rest and
 * only decrypted in memory; raw codes, tokens, and credentials are never persisted.
 */
export interface AuthStore {
  init(): Promise<void>;

  saveSession(session: StoredSession): Promise<void>;
  getSession(sessionId: string): Promise<StoredSession | undefined>;
  revokeSession(sessionId: string): Promise<void>;
  deleteSession(sessionId: string): Promise<void>;

  createToken(token: StoredToken): Promise<void>;
  getTokenByHash(tokenHash: string): Promise<StoredToken | undefined>;
  listTokensForSession(sessionId: string): Promise<TokenSummary[]>;
  revokeToken(tokenId: string, sessionId: string): Promise<boolean>;
  revokeTokensForSession(sessionId: string): Promise<void>;

  createRefreshToken(token: StoredRefreshToken): Promise<void>;
  getRefreshTokenByHash(refreshTokenHash: string): Promise<StoredRefreshToken | undefined>;
  /** Atomically marks an unexpired, unconsumed refresh token as used. */
  consumeRefreshToken(refreshTokenHash: string): Promise<StoredRefreshToken | undefined>;
  revokeRefreshTokenForAccessToken(tokenId: string, sessionId: string): Promise<void>;
  revokeRefreshTokensForSession(sessionId: string): Promise<void>;

  createOAuthClient(client: OAuthClientRecord): Promise<void>;
  getOAuthClient(clientId: string): Promise<OAuthClientRecord | undefined>;

  createOAuthState(state: OAuthRequestState): Promise<void>;
  getOAuthState(stateId: string): Promise<OAuthRequestState | undefined>;
  consumeOAuthState(stateId: string): Promise<OAuthRequestState | undefined>;

  createOAuthCode(code: OAuthCodeRecord): Promise<void>;
  getOAuthCode(codeHash: string): Promise<OAuthCodeRecord | undefined>;
  consumeOAuthCode(codeHash: string): Promise<OAuthCodeRecord | undefined>;

  /** Atomically claims an operation idempotency key for a user. False means already used. */
  claimIdempotency(userId: string, key: string, expiresAt: Date): Promise<boolean>;
}
