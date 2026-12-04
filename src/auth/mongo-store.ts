import { createHash } from "node:crypto";
import { MongoClient, type Collection, type Document } from "mongodb";
import type { TempoConfig } from "../config.js";
import type { TempoCredentialSnapshot } from "../session.js";
import { openJson, sealJson, type AuthKeys } from "./crypto.js";
import { assertNoProviderSessionTtl } from "./persistent-provider-sessions.js";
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

interface SessionDoc extends Document {
  _id: string;
  userId: string;
  status: "verified" | "revoked";
  clientId?: string;
  encryptedSnapshot: string;
  createdAt: Date;
  verifiedAt: Date;
  updatedAt: Date;
  lifetime?: "persistent";
  expiresAt?: Date;
}

interface TokenDoc extends Document {
  _id: string;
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

interface RefreshTokenDoc extends Document {
  _id: string;
  refreshTokenHash: string;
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

interface OAuthClientDoc extends Document {
  _id: string;
  redirectUris: string[];
  clientName?: string;
  createdAt: Date;
}

interface OAuthStateDoc extends Document {
  _id: string;
  clientId: string;
  redirectUri: string;
  state?: string;
  codeChallenge: string;
  codeChallengeMethod: "S256";
  scope?: string;
  createdAt: Date;
  expiresAt: Date;
}

interface OAuthCodeDoc extends Document {
  _id: string;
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

interface IdempotencyDoc extends Document {
  _id: string;
  userId: string;
  createdAt: Date;
  expiresAt: Date;
}

const CLIENT_CACHE_KEY = "__tempoMongoClients";
type ClientCache = Map<string, Promise<MongoClient>>;

function clientCache(): ClientCache {
  const holder = globalThis as typeof globalThis & { [CLIENT_CACHE_KEY]?: ClientCache };
  holder[CLIENT_CACHE_KEY] ??= new Map();
  return holder[CLIENT_CACHE_KEY]!;
}

async function connect(uri: string): Promise<MongoClient> {
  const cache = clientCache();
  let pending = cache.get(uri);
  if (!pending) {
    pending = new MongoClient(uri, { appName: "tempo-mcp" }).connect();
    cache.set(uri, pending);
    pending.catch(() => cache.delete(uri));
  }
  return pending;
}

function mapOAuthCode(doc: OAuthCodeDoc): OAuthCodeRecord {
  return {
    codeId: doc._id,
    codeHash: doc.codeHash,
    clientId: doc.clientId,
    redirectUri: doc.redirectUri,
    codeChallenge: doc.codeChallenge,
    codeChallengeMethod: doc.codeChallengeMethod,
    scope: doc.scope,
    userId: doc.userId,
    sessionId: doc.sessionId,
    createdAt: doc.createdAt,
    expiresAt: doc.expiresAt,
    consumedAt: doc.consumedAt,
  };
}

function mapOAuthState(doc: OAuthStateDoc): OAuthRequestState {
  return {
    stateId: doc._id,
    clientId: doc.clientId,
    redirectUri: doc.redirectUri,
    state: doc.state,
    codeChallenge: doc.codeChallenge,
    codeChallengeMethod: doc.codeChallengeMethod,
    scope: doc.scope,
    createdAt: doc.createdAt,
    expiresAt: doc.expiresAt,
  };
}

function mapRefreshToken(doc: RefreshTokenDoc): StoredRefreshToken {
  return {
    refreshTokenId: doc._id,
    refreshTokenHash: doc.refreshTokenHash,
    tokenId: doc.tokenId,
    userId: doc.userId,
    sessionId: doc.sessionId,
    scope: doc.scope,
    clientId: doc.clientId,
    createdAt: doc.createdAt,
    expiresAt: doc.expiresAt,
    consumedAt: doc.consumedAt,
    revokedAt: doc.revokedAt,
  };
}

/** MongoDB implementation of per-user Tempo sessions and OAuth state. */
export class MongoAuthStore implements AuthStore {
  private readonly uri: string;
  private readonly databaseName: string;
  private readonly keys: AuthKeys;
  private ready?: Promise<void>;

  private sessions?: Collection<SessionDoc>;
  private tokens?: Collection<TokenDoc>;
  private refreshTokens?: Collection<RefreshTokenDoc>;
  private oauthClients?: Collection<OAuthClientDoc>;
  private oauthStates?: Collection<OAuthStateDoc>;
  private oauthCodes?: Collection<OAuthCodeDoc>;
  private idempotency?: Collection<IdempotencyDoc>;

  constructor(config: TempoConfig, keys: AuthKeys) {
    if (!config.MONGODB_URI) throw new Error("MONGODB_URI is required for MongoAuthStore.");
    this.uri = config.MONGODB_URI;
    this.databaseName = config.MONGODB_DB;
    this.keys = keys;
  }

  init(): Promise<void> {
    this.ready ??= this.initialize();
    return this.ready;
  }

  private async initialize(): Promise<void> {
    const client = await connect(this.uri);
    const db = client.db(this.databaseName);
    this.sessions = db.collection<SessionDoc>("tempo_mcp_sessions");
    this.tokens = db.collection<TokenDoc>("tempo_mcp_tokens");
    this.refreshTokens = db.collection<RefreshTokenDoc>("tempo_mcp_oauth_refresh_tokens");
    this.oauthClients = db.collection<OAuthClientDoc>("tempo_mcp_oauth_clients");
    this.oauthStates = db.collection<OAuthStateDoc>("tempo_mcp_oauth_states");
    this.oauthCodes = db.collection<OAuthCodeDoc>("tempo_mcp_oauth_codes");
    this.idempotency = db.collection<IdempotencyDoc>("tempo_mcp_operation_idempotency");

    // A live schema migration must be explicitly approved, never silently run on startup.
    await assertNoProviderSessionTtl(this.sessions);
    await Promise.all([
      this.sessions.createIndex({ userId: 1, updatedAt: -1 }, { name: "user_sessions" }),
      this.sessions.createIndex({ clientId: 1, updatedAt: -1 }, { name: "client_sessions" }),
      this.tokens.createIndex({ expiresAt: 1 }, { expireAfterSeconds: 0, name: "token_ttl" }),
      this.tokens.createIndex({ tokenHash: 1 }, { unique: true, name: "token_hash_unique" }),
      this.tokens.createIndex({ sessionId: 1, createdAt: -1 }, { name: "session_tokens" }),
      this.tokens.createIndex({ clientId: 1, createdAt: -1 }, { name: "oauth_client_tokens" }),
      this.refreshTokens.createIndex({ expiresAt: 1 }, { expireAfterSeconds: 0, name: "oauth_refresh_ttl" }),
      this.refreshTokens.createIndex(
        { refreshTokenHash: 1 },
        { unique: true, name: "oauth_refresh_hash_unique" },
      ),
      this.refreshTokens.createIndex({ tokenId: 1, sessionId: 1 }, { name: "oauth_refresh_token_link" }),
      this.refreshTokens.createIndex({ clientId: 1, createdAt: -1 }, { name: "oauth_client_refresh_tokens" }),
      this.oauthStates.createIndex({ expiresAt: 1 }, { expireAfterSeconds: 0, name: "oauth_state_ttl" }),
      this.oauthCodes.createIndex({ expiresAt: 1 }, { expireAfterSeconds: 0, name: "oauth_code_ttl" }),
      this.oauthCodes.createIndex({ codeHash: 1 }, { unique: true, name: "oauth_code_hash_unique" }),
      this.idempotency.createIndex({ expiresAt: 1 }, { expireAfterSeconds: 0, name: "idempotency_ttl" }),
    ]);
  }

  private async collections(): Promise<{
    sessions: Collection<SessionDoc>;
    tokens: Collection<TokenDoc>;
    refreshTokens: Collection<RefreshTokenDoc>;
    oauthClients: Collection<OAuthClientDoc>;
    oauthStates: Collection<OAuthStateDoc>;
    oauthCodes: Collection<OAuthCodeDoc>;
    idempotency: Collection<IdempotencyDoc>;
  }> {
    await this.init();
    if (
      !this.sessions ||
      !this.tokens ||
      !this.refreshTokens ||
      !this.oauthClients ||
      !this.oauthStates ||
      !this.oauthCodes ||
      !this.idempotency
    ) {
      throw new Error("MongoDB auth store is not initialized.");
    }
    return {
      sessions: this.sessions,
      tokens: this.tokens,
      refreshTokens: this.refreshTokens,
      oauthClients: this.oauthClients,
      oauthStates: this.oauthStates,
      oauthCodes: this.oauthCodes,
      idempotency: this.idempotency,
    };
  }

  async saveSession(session: StoredSession): Promise<void> {
    const { sessions } = await this.collections();
    const doc: SessionDoc = {
      _id: session.sessionId,
      userId: session.userId,
      status: session.status,
      ...(session.clientId ? { clientId: session.clientId } : {}),
      encryptedSnapshot: sealJson(session.snapshot, this.keys.encryptionKey),
      createdAt: session.createdAt,
      verifiedAt: session.verifiedAt,
      updatedAt: session.updatedAt,
      lifetime: "persistent",
    };
    await sessions.replaceOne({ _id: session.sessionId }, doc, { upsert: true });
  }

  async getSession(sessionId: string): Promise<StoredSession | undefined> {
    const { sessions } = await this.collections();
    const doc = await sessions.findOne({ _id: sessionId });
    if (!doc) return undefined;
    const snapshot = openJson<TempoCredentialSnapshot>(doc.encryptedSnapshot, this.keys.encryptionKey);
    if (!snapshot) throw new Error("Stored Tempo session could not be decrypted.");
    return {
      sessionId: doc._id,
      userId: doc.userId,
      status: doc.status,
      clientId: doc.clientId,
      snapshot,
      createdAt: doc.createdAt,
      verifiedAt: doc.verifiedAt,
      updatedAt: doc.updatedAt,
      lifetime: "persistent",
    };
  }

  async revokeSession(sessionId: string): Promise<void> {
    const { sessions } = await this.collections();
    const now = new Date();
    await sessions.updateOne({ _id: sessionId }, { $set: { status: "revoked", updatedAt: now } });
    await this.revokeTokensForSession(sessionId);
  }

  async deleteSession(sessionId: string): Promise<void> {
    const { sessions } = await this.collections();
    await sessions.deleteOne({ _id: sessionId });
    await this.revokeTokensForSession(sessionId);
  }

  async createToken(token: StoredToken): Promise<void> {
    const { tokens } = await this.collections();
    await tokens.insertOne({ ...token, _id: token.tokenId });
  }

  async getTokenByHash(tokenHash: string): Promise<StoredToken | undefined> {
    const { tokens } = await this.collections();
    const doc = await tokens.findOne({ tokenHash });
    return doc
      ? {
          tokenId: doc._id,
          tokenHash: doc.tokenHash,
          userId: doc.userId,
          sessionId: doc.sessionId,
          scope: doc.scope,
          clientId: doc.clientId,
          createdAt: doc.createdAt,
          expiresAt: doc.expiresAt,
          revokedAt: doc.revokedAt,
          lastUsedAt: doc.lastUsedAt,
        }
      : undefined;
  }

  async listTokensForSession(sessionId: string): Promise<TokenSummary[]> {
    const { tokens } = await this.collections();
    const docs = await tokens.find({ sessionId }).sort({ createdAt: -1 }).toArray();
    return docs.map((doc) => ({
      tokenId: doc._id,
      scope: doc.scope,
      createdAt: doc.createdAt,
      expiresAt: doc.expiresAt,
      revokedAt: doc.revokedAt,
      lastUsedAt: doc.lastUsedAt,
    }));
  }

  async revokeToken(tokenId: string, sessionId: string): Promise<boolean> {
    const { tokens } = await this.collections();
    const result = await tokens.updateOne(
      { _id: tokenId, sessionId, revokedAt: { $exists: false } },
      { $set: { revokedAt: new Date() } },
    );
    if (result.matchedCount > 0) await this.revokeRefreshTokenForAccessToken(tokenId, sessionId);
    return result.matchedCount > 0;
  }

  async revokeTokensForSession(sessionId: string): Promise<void> {
    const { tokens } = await this.collections();
    await tokens.updateMany({ sessionId, revokedAt: { $exists: false } }, { $set: { revokedAt: new Date() } });
    await this.revokeRefreshTokensForSession(sessionId);
  }

  async createRefreshToken(token: StoredRefreshToken): Promise<void> {
    const { refreshTokens } = await this.collections();
    const doc: RefreshTokenDoc = {
      _id: token.refreshTokenId,
      refreshTokenHash: token.refreshTokenHash,
      tokenId: token.tokenId,
      userId: token.userId,
      sessionId: token.sessionId,
      scope: token.scope,
      clientId: token.clientId,
      createdAt: token.createdAt,
      expiresAt: token.expiresAt,
      ...(token.consumedAt ? { consumedAt: token.consumedAt } : {}),
      ...(token.revokedAt ? { revokedAt: token.revokedAt } : {}),
    };
    await refreshTokens.insertOne(doc);
  }

  async getRefreshTokenByHash(refreshTokenHash: string): Promise<StoredRefreshToken | undefined> {
    const { refreshTokens } = await this.collections();
    const doc = await refreshTokens.findOne({
      refreshTokenHash,
      consumedAt: { $exists: false },
      revokedAt: { $exists: false },
      expiresAt: { $gt: new Date() },
    });
    return doc ? mapRefreshToken(doc) : undefined;
  }

  async consumeRefreshToken(refreshTokenHash: string): Promise<StoredRefreshToken | undefined> {
    const { refreshTokens } = await this.collections();
    const doc = await refreshTokens.findOneAndUpdate(
      {
        refreshTokenHash,
        consumedAt: { $exists: false },
        revokedAt: { $exists: false },
        expiresAt: { $gt: new Date() },
      },
      { $set: { consumedAt: new Date() } },
      { returnDocument: "before" },
    );
    return doc ? mapRefreshToken(doc) : undefined;
  }

  async revokeRefreshTokenForAccessToken(tokenId: string, sessionId: string): Promise<void> {
    const { refreshTokens } = await this.collections();
    await refreshTokens.updateMany(
      { tokenId, sessionId, revokedAt: { $exists: false } },
      { $set: { revokedAt: new Date() } },
    );
  }

  async revokeRefreshTokensForSession(sessionId: string): Promise<void> {
    const { refreshTokens } = await this.collections();
    await refreshTokens.updateMany(
      { sessionId, revokedAt: { $exists: false } },
      { $set: { revokedAt: new Date() } },
    );
  }

  async createOAuthClient(client: OAuthClientRecord): Promise<void> {
    const { oauthClients } = await this.collections();
    await oauthClients.insertOne({ ...client, _id: client.clientId });
  }

  async getOAuthClient(clientId: string): Promise<OAuthClientRecord | undefined> {
    const { oauthClients } = await this.collections();
    const doc = await oauthClients.findOne({ _id: clientId });
    return doc
      ? { clientId: doc._id, redirectUris: doc.redirectUris, clientName: doc.clientName, createdAt: doc.createdAt }
      : undefined;
  }

  async createOAuthState(state: OAuthRequestState): Promise<void> {
    const { oauthStates } = await this.collections();
    await oauthStates.replaceOne({ _id: state.stateId }, { ...state, _id: state.stateId }, { upsert: true });
  }

  async getOAuthState(stateId: string): Promise<OAuthRequestState | undefined> {
    const { oauthStates } = await this.collections();
    const doc = await oauthStates.findOne({ _id: stateId, expiresAt: { $gt: new Date() } });
    return doc ? mapOAuthState(doc) : undefined;
  }

  async consumeOAuthState(stateId: string): Promise<OAuthRequestState | undefined> {
    const { oauthStates } = await this.collections();
    const doc = await oauthStates.findOneAndDelete({ _id: stateId, expiresAt: { $gt: new Date() } });
    return doc ? mapOAuthState(doc) : undefined;
  }

  async createOAuthCode(code: OAuthCodeRecord): Promise<void> {
    const { oauthCodes } = await this.collections();
    await oauthCodes.insertOne({
      ...code,
      _id: code.codeId,
      ...(code.consumedAt ? { consumedAt: code.consumedAt } : {}),
    });
  }

  async getOAuthCode(codeHash: string): Promise<OAuthCodeRecord | undefined> {
    const { oauthCodes } = await this.collections();
    const doc = await oauthCodes.findOne({
      codeHash,
      consumedAt: { $exists: false },
      expiresAt: { $gt: new Date() },
    });
    return doc ? mapOAuthCode(doc) : undefined;
  }

  async consumeOAuthCode(codeHash: string): Promise<OAuthCodeRecord | undefined> {
    const { oauthCodes } = await this.collections();
    const doc = await oauthCodes.findOneAndUpdate(
      { codeHash, consumedAt: { $exists: false }, expiresAt: { $gt: new Date() } },
      { $set: { consumedAt: new Date() } },
      { returnDocument: "before" },
    );
    return doc ? mapOAuthCode(doc) : undefined;
  }

  async claimIdempotency(userId: string, key: string, expiresAt: Date): Promise<boolean> {
    const { idempotency } = await this.collections();
    const idempotencyId = createHash("sha256").update(`${userId}\0${key}`).digest("hex");
    try {
      await idempotency.insertOne({
        _id: idempotencyId,
        userId,
        createdAt: new Date(),
        expiresAt,
      });
      return true;
    } catch (error) {
      if (error && typeof error === "object" && "code" in error && error.code === 11000) return false;
      throw error;
    }
  }
}
