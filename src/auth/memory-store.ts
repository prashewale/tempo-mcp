import { createHash } from "node:crypto";
import type {
  AuthStore,
  OAuthClientRecord,
  OAuthCodeRecord,
  OAuthRequestState,
  StoredRefreshToken,
  StoredSession,
  StoredToken,
  TokenSummary,
} from "./store.js";

/** In-memory AuthStore used by tests; not for shared production deployments. */
export class MemoryAuthStore implements AuthStore {
  readonly sessions = new Map<string, StoredSession>();
  readonly tokens = new Map<string, StoredToken>();
  readonly refreshTokens = new Map<string, StoredRefreshToken>();
  readonly oauthClients = new Map<string, OAuthClientRecord>();
  readonly oauthStates = new Map<string, OAuthRequestState>();
  readonly oauthCodes = new Map<string, OAuthCodeRecord>();
  readonly idempotency = new Set<string>();

  constructor(private readonly now: () => Date = () => new Date()) {}

  async init(): Promise<void> {}

  async saveSession(session: StoredSession): Promise<void> {
    const { expiresAt: _legacyExpiry, ...persistent } = session;
    this.sessions.set(session.sessionId, structuredClone({ ...persistent, lifetime: "persistent" }));
  }

  async getSession(sessionId: string): Promise<StoredSession | undefined> {
    const session = this.sessions.get(sessionId);
    return session ? structuredClone(session) : undefined;
  }

  async revokeSession(sessionId: string): Promise<void> {
    const session = this.sessions.get(sessionId);
    if (!session) return;
    const now = this.now();
    session.status = "revoked";
    session.updatedAt = now;
    await this.revokeTokensForSession(sessionId);
  }

  async deleteSession(sessionId: string): Promise<void> {
    this.sessions.delete(sessionId);
    await this.revokeTokensForSession(sessionId);
  }

  async createToken(token: StoredToken): Promise<void> {
    this.tokens.set(token.tokenId, structuredClone(token));
  }

  async getTokenByHash(tokenHash: string): Promise<StoredToken | undefined> {
    for (const token of this.tokens.values()) {
      if (token.tokenHash === tokenHash) return structuredClone(token);
    }
    return undefined;
  }

  async listTokensForSession(sessionId: string): Promise<TokenSummary[]> {
    return [...this.tokens.values()]
      .filter((token) => token.sessionId === sessionId)
      .sort((a, b) => b.createdAt.getTime() - a.createdAt.getTime())
      .map((token) => ({
        tokenId: token.tokenId,
        scope: token.scope,
        createdAt: token.createdAt,
        expiresAt: token.expiresAt,
        revokedAt: token.revokedAt,
        lastUsedAt: token.lastUsedAt,
      }));
  }

  async revokeToken(tokenId: string, sessionId: string): Promise<boolean> {
    const token = this.tokens.get(tokenId);
    if (!token || token.sessionId !== sessionId || token.revokedAt) return false;
    token.revokedAt = this.now();
    await this.revokeRefreshTokenForAccessToken(tokenId, sessionId);
    return true;
  }

  async revokeTokensForSession(sessionId: string): Promise<void> {
    for (const token of this.tokens.values()) {
      if (token.sessionId === sessionId && !token.revokedAt) token.revokedAt = this.now();
    }
    await this.revokeRefreshTokensForSession(sessionId);
  }

  async createRefreshToken(token: StoredRefreshToken): Promise<void> {
    this.refreshTokens.set(token.refreshTokenId, structuredClone(token));
  }

  async getRefreshTokenByHash(refreshTokenHash: string): Promise<StoredRefreshToken | undefined> {
    for (const token of this.refreshTokens.values()) {
      if (token.refreshTokenHash !== refreshTokenHash) continue;
      if (token.consumedAt || token.revokedAt || token.expiresAt.getTime() <= this.now().getTime()) return undefined;
      return structuredClone(token);
    }
    return undefined;
  }

  async consumeRefreshToken(refreshTokenHash: string): Promise<StoredRefreshToken | undefined> {
    // No await between lookup and consume: mirror Mongo's atomic findOneAndUpdate.
    for (const token of this.refreshTokens.values()) {
      if (token.refreshTokenHash !== refreshTokenHash) continue;
      if (token.consumedAt || token.revokedAt || token.expiresAt.getTime() <= this.now().getTime()) return undefined;
      token.consumedAt = this.now();
      return structuredClone(token);
    }
    return undefined;
  }

  async revokeRefreshTokenForAccessToken(tokenId: string, sessionId: string): Promise<void> {
    for (const token of this.refreshTokens.values()) {
      if (token.tokenId === tokenId && token.sessionId === sessionId && !token.revokedAt) {
        token.revokedAt = this.now();
      }
    }
  }

  async revokeRefreshTokensForSession(sessionId: string): Promise<void> {
    const now = this.now();
    for (const token of this.refreshTokens.values()) {
      if (token.sessionId === sessionId && !token.revokedAt) token.revokedAt = now;
    }
  }

  async createOAuthClient(client: OAuthClientRecord): Promise<void> {
    this.oauthClients.set(client.clientId, structuredClone(client));
  }

  async getOAuthClient(clientId: string): Promise<OAuthClientRecord | undefined> {
    const client = this.oauthClients.get(clientId);
    return client ? structuredClone(client) : undefined;
  }

  async createOAuthState(state: OAuthRequestState): Promise<void> {
    this.oauthStates.set(state.stateId, structuredClone(state));
  }

  async getOAuthState(stateId: string): Promise<OAuthRequestState | undefined> {
    const state = this.oauthStates.get(stateId);
    if (!state || state.expiresAt.getTime() <= this.now().getTime()) return undefined;
    return structuredClone(state);
  }

  async consumeOAuthState(stateId: string): Promise<OAuthRequestState | undefined> {
    const state = await this.getOAuthState(stateId);
    if (!state) return undefined;
    this.oauthStates.delete(stateId);
    return state;
  }

  async createOAuthCode(code: OAuthCodeRecord): Promise<void> {
    this.oauthCodes.set(code.codeHash, structuredClone(code));
  }

  async getOAuthCode(codeHash: string): Promise<OAuthCodeRecord | undefined> {
    const record = this.oauthCodes.get(codeHash);
    if (!record || record.consumedAt || record.expiresAt.getTime() <= this.now().getTime()) return undefined;
    return structuredClone(record);
  }

  async consumeOAuthCode(codeHash: string): Promise<OAuthCodeRecord | undefined> {
    const record = await this.getOAuthCode(codeHash);
    if (!record) return undefined;
    const consumedAt = this.now();
    this.oauthCodes.get(codeHash)!.consumedAt = consumedAt;
    return { ...record, consumedAt };
  }

  async claimIdempotency(userId: string, key: string, _expiresAt: Date): Promise<boolean> {
    const idempotencyId = createHash("sha256").update(`${userId}\0${key}`).digest("hex");
    if (this.idempotency.has(idempotencyId)) return false;
    this.idempotency.add(idempotencyId);
    return true;
  }
}
