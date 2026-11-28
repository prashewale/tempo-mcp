import type { TempoConfig } from "../config.js";
import { normalizeRequestedScopes, supportedScopes } from "../config.js";
import { htmlResponse, jsonResponse, publicBaseUrl, redirectResponse } from "../http/security.js";
import {
  idpEnabled,
  mcpPublicJwk,
  signIdpProviderAssertion,
  verifyIdpSetupRequest,
  type IdpSetupRequest,
} from "../idp.js";
import type { TempoCredentialSnapshot } from "../session.js";
import { normalizeTempoBaseUrl, verifyTempoCredentials } from "../tempo-client.js";
import {
  hashIdentifier,
  hashToken,
  openJson,
  randomId,
  randomToken,
  sealJson,
  sign,
  verify,
  type AuthKeys,
} from "./crypto.js";
import { buildAuthorizationRedirect, isAllowedRegistration, redirectUriMatches, verifyPkce } from "./oauth.js";
import type {
  AuthStore,
  OAuthClientRecord,
  OAuthRequestState,
  StoredSession,
  TokenSummary,
} from "./store.js";

const AUTH_COOKIE = "tempo_mcp_auth";
const OAUTH_COOKIE = "tempo_mcp_oauth_state";
const IDP_SETUP_COOKIE = "tempo_mcp_idp_setup";
const REVEAL_COOKIE = "tempo_mcp_token_reveal";
const OAUTH_STATE_TTL_MINUTES = 10;
const OAUTH_CODE_TTL_MINUTES = 5;
const OAUTH_GRANT_TYPES = ["authorization_code", "refresh_token"] as const;
const DEFAULT_TOKEN_SCOPE = "mcp:tools tempo:read";

interface AuthCookieValue {
  userId: string;
  sessionId: string;
  expiresAt: number;
}

interface RevealCookieValue {
  token: string;
  expiresAt: number;
}

interface BrowserAuth {
  value: AuthCookieValue;
  session: StoredSession;
}

interface IssuedToken {
  token: string;
  tokenId: string;
  expiresAt: Date;
  /** Returned only in the OAuth/token response; stored server-side as a hash. */
  refreshToken?: string;
}

export interface AuthHandlerOptions {
  config: TempoConfig;
  keys: AuthKeys;
  store: AuthStore;
  now?: () => Date;
  verifyCredentialsFn?: (snapshot: TempoCredentialSnapshot, config: TempoConfig) => Promise<void>;
}

export class AuthHandlers {
  private readonly config: TempoConfig;
  private readonly keys: AuthKeys;
  private readonly store: AuthStore;
  private readonly now: () => Date;
  private readonly verifyCredentialsFn: (snapshot: TempoCredentialSnapshot, config: TempoConfig) => Promise<void>;

  constructor(options: AuthHandlerOptions) {
    this.config = options.config;
    this.keys = options.keys;
    this.store = options.store;
    this.now = options.now ?? (() => new Date());
    this.verifyCredentialsFn =
      options.verifyCredentialsFn ??
      ((snapshot, config) => verifyTempoCredentials(snapshot.apiToken, snapshot.baseUrl, config));
  }

  async login(request: Request): Promise<Response> {
    const browser = await this.readBrowserAuth(request);
    const oauthState = await this.readOAuthState(request);
    const idpSetup = await this.readIdpSetup(request);
    // A client-initiated flow must finish at the client's redirect URI. The
    // generic IdP login button would abandon it, so only show it for browser sign-in.
    const idpBaseUrl = idpSetup || oauthState ? undefined : this.config.IDP_BASE_URL;
    const oauthStateToken = oauthState ? sign(oauthState.stateId, this.keys.signingKey) : undefined;

    // A provider setup handoff always shows the credential form, even if this
    // browser already has a different local session.
    if (idpSetup) {
      return htmlResponse(
        connectPage({
          error: queryError(request),
          oauth: false,
          idp: true,
          baseUrl: this.config.TEMPO_BASE_URL,
        }),
      );
    }

    if (oauthState) {
      if (browser) {
        const consumed = await this.store.consumeOAuthState(oauthState.stateId);
        if (consumed) {
          return this.oauthCodeResponse(consumed, browser.value.userId, browser.value.sessionId, request);
        }
      }
      return htmlResponse(
        connectPage({
          error: queryError(request),
          oauth: true,
          idp: false,
          idpBaseUrl,
          oauthStateToken,
          baseUrl: this.config.TEMPO_BASE_URL,
        }),
      );
    }

    if (browser) return redirectResponse("/connected");
    return htmlResponse(
      connectPage({
        error: queryError(request),
        oauth: false,
        idp: false,
        idpBaseUrl,
        baseUrl: this.config.TEMPO_BASE_URL,
      }),
    );
  }

  /** Legacy entry point: browser-direct sign-in is owned by the central IdP. */
  async idpLogin(request: Request): Promise<Response> {
    if (!idpEnabled(this.config)) {
      return htmlResponse(page("Sign-in unavailable", "<h2>Central sign-in is not configured.</h2>"), 503);
    }
    return redirectResponse(`${this.config.IDP_BASE_URL}/login`);
  }

  /** Verifies an IdP-signed setup request and stores it only in this MCP's browser cookie. */
  async idpSetup(request: Request): Promise<Response> {
    if (!idpEnabled(this.config)) {
      return htmlResponse(page("Sign-in unavailable", "<h2>Central sign-in is not configured.</h2>"), 503);
    }
    const rawRequest = new URL(request.url).searchParams.get("request") ?? "";
    const setup = await verifyIdpSetupRequest(rawRequest, this.config, this.now());
    if (!setup) {
      return htmlResponse(page("Sign-in error", "<h2>The provider setup request is invalid or expired.</h2>"), 400);
    }
    const response = redirectResponse("/login");
    const maxAge = Math.max(60, Math.min(900, Math.floor(setup.exp - this.now().getTime() / 1000)));
    response.headers.append(
      "Set-Cookie",
      this.cookie(
        IDP_SETUP_COOKIE,
        sealJson({ request: rawRequest, exp: setup.exp }, this.keys.encryptionKey),
        maxAge,
        request,
      ),
    );
    return response;
  }

  /** Publishes only the public half of this MCP's assertion-signing key. */
  idpJwks(): Response {
    if (!idpEnabled(this.config)) return jsonResponse({ keys: [] });
    return jsonResponse({ keys: [mcpPublicJwk(this.config)] });
  }

  /** Verifies a Tempo API token, stores it encrypted, and creates a local session. */
  async connect(request: Request): Promise<Response> {
    const form = await readForm(request);
    if (!form) return redirectResponse("/login?error=invalid_form");

    let snapshot: TempoCredentialSnapshot;
    try {
      snapshot = parseConnectForm(form, this.config);
      await this.verifyCredentialsFn(snapshot, this.config);
    } catch {
      // Reason codes only: never log or echo provider values or error details.
      console.warn("[connect] verification failed", { reason: "connect_failed" });
      return redirectResponse("/login?error=connect_failed");
    }

    const now = this.now();
    const verifiedAt = now.toISOString();
    const verified: TempoCredentialSnapshot = { ...snapshot, verifiedAt };
    const idpSetup = await this.readIdpSetup(request);
    const oauthState = await this.readOAuthState(request, form);
    // The IdP's opaque subject becomes this MCP's user id so its access token
    // resolves to the verified Tempo session without carrying any credential.
    const userId = idpSetup?.sub ?? deriveUserId(verified);
    const sessionId = randomId(24);
    const expiresAt = new Date(now.getTime() + this.config.MCP_SESSION_TTL_HOURS * 3_600_000);

    await this.store.saveSession({
      sessionId,
      userId,
      status: "verified",
      clientId: idpSetup ? undefined : oauthState?.clientId,
      snapshot: verified,
      createdAt: now,
      verifiedAt: now,
      updatedAt: now,
      expiresAt,
    });

    const browserCookie = this.cookie(
      AUTH_COOKIE,
      sealJson({ userId, sessionId, expiresAt: expiresAt.getTime() }, this.keys.encryptionKey),
      this.config.MCP_SESSION_TTL_HOURS * 3600,
      request,
    );

    if (idpSetup) {
      return this.idpProviderCallbackResponse(idpSetup, userId, sessionId, expiresAt, request, [browserCookie]);
    }

    if (oauthState) {
      const consumed = await this.store.consumeOAuthState(oauthState.stateId);
      if (consumed) {
        return this.oauthCodeResponse(consumed, userId, sessionId, request, [
          browserCookie,
          this.clearCookie(OAUTH_COOKIE, request),
        ]);
      }
    }

    const { token } = await this.issueToken(userId, sessionId, expiresAt, now);
    const response = redirectResponse("/connected");
    response.headers.append("Set-Cookie", browserCookie);
    response.headers.append("Set-Cookie", this.clearCookie(OAUTH_COOKIE, request));
    response.headers.append("Set-Cookie", this.tokenRevealCookie(token, request));
    return response;
  }

  async connected(request: Request): Promise<Response> {
    const browser = await this.readBrowserAuth(request);
    if (!browser) return this.expiredBrowserResponse(request);

    const reveal = readCookie(request, REVEAL_COOKIE);
    const revealed = reveal ? openJson<RevealCookieValue>(reveal, this.keys.encryptionKey) : undefined;
    const showToken = revealed && revealed.expiresAt > this.now().getTime() ? revealed.token : undefined;
    const tokens = await this.store.listTokensForSession(browser.value.sessionId);
    const response = htmlResponse(
      connectedPage({
        tokens,
        token: showToken,
        now: this.now(),
      }),
    );
    if (reveal) response.headers.append("Set-Cookie", this.clearCookie(REVEAL_COOKIE, request));
    return response;
  }

  async logout(request: Request): Promise<Response> {
    const browser = await this.readBrowserAuth(request);
    if (browser) {
      await this.store.revokeTokensForSession(browser.value.sessionId);
      await this.store.revokeSession(browser.value.sessionId);
    }
    const response = redirectResponse("/login");
    for (const name of [AUTH_COOKIE, OAUTH_COOKIE, REVEAL_COOKIE, IDP_SETUP_COOKIE]) {
      response.headers.append("Set-Cookie", this.clearCookie(name, request));
    }
    return response;
  }

  async createToken(request: Request): Promise<Response> {
    const browser = await this.readBrowserAuth(request);
    if (!browser) return this.expiredBrowserResponse(request);
    const { token } = await this.issueToken(
      browser.value.userId,
      browser.value.sessionId,
      browser.session.expiresAt,
    );
    const response = redirectResponse("/connected");
    response.headers.append("Set-Cookie", this.tokenRevealCookie(token, request));
    return response;
  }

  async revokeToken(request: Request): Promise<Response> {
    const browser = await this.readBrowserAuth(request);
    if (!browser) return this.expiredBrowserResponse(request);
    const form = await readForm(request);
    const tokenId = String(form?.get("tokenId") ?? "").trim();
    if (tokenId) await this.store.revokeToken(tokenId, browser.value.sessionId);
    return redirectResponse("/connected");
  }

  async oauthProtectedResourceMetadata(request: Request): Promise<Response> {
    const baseUrl = publicBaseUrl(request, this.config);
    const authorizationServer = idpEnabled(this.config) ? this.config.IDP_BASE_URL! : baseUrl;
    return jsonResponse({
      resource: this.config.IDP_RESOURCE ?? `${baseUrl}/mcp`,
      authorization_servers: [authorizationServer],
      scopes_supported: supportedScopes(this.config),
      bearer_methods_supported: ["header"],
    });
  }

  async oauthMetadata(request: Request): Promise<Response> {
    const localBaseUrl = publicBaseUrl(request, this.config);
    const baseUrl = idpEnabled(this.config) ? this.config.IDP_BASE_URL! : localBaseUrl;
    return jsonResponse({
      issuer: baseUrl,
      authorization_endpoint: `${baseUrl}/authorize`,
      token_endpoint: `${baseUrl}/token`,
      registration_endpoint: `${baseUrl}/register`,
      ...(idpEnabled(this.config) ? { jwks_uri: `${baseUrl}/.well-known/jwks.json` } : {}),
      ...(idpEnabled(this.config) ? { revocation_endpoint: `${baseUrl}/revoke` } : {}),
      ...(idpEnabled(this.config) ? { introspection_endpoint: `${baseUrl}/introspect` } : {}),
      refresh_endpoint: `${baseUrl}/refresh`,
      response_types_supported: ["code"],
      grant_types_supported: [...OAUTH_GRANT_TYPES],
      code_challenge_methods_supported: ["S256"],
      token_endpoint_auth_methods_supported: ["none"],
      scopes_supported: supportedScopes(this.config),
    });
  }

  /** OAuth 2.1 dynamic client registration (public clients only). */
  async registerOAuthClient(request: Request): Promise<Response> {
    const body: unknown = await request.json().catch(() => undefined);
    const root = isRecord(body) ? body : {};
    const redirectUris = Array.isArray(root.redirect_uris)
      ? [
          ...new Set(
            root.redirect_uris
              .filter((uri): uri is string => typeof uri === "string" && uri.trim().length > 0)
              .map((uri) => uri.trim()),
          ),
        ]
      : [];
    if (redirectUris.length === 0) return oauthError("invalid_client_metadata", "redirect_uris is required.");
    if (redirectUris.some((uri) => !isAllowedRegistration(uri))) {
      return oauthError("invalid_redirect_uri", "redirect_uris must be HTTPS or HTTP loopback URIs.");
    }

    const clientName =
      typeof root.client_name === "string" ? root.client_name.trim().slice(0, 200) || undefined : undefined;
    const client: OAuthClientRecord = {
      clientId: randomId(16),
      redirectUris,
      ...(clientName ? { clientName } : {}),
      createdAt: this.now(),
    };
    await this.store.createOAuthClient(client);
    return jsonResponse(
      {
        client_id: client.clientId,
        ...(client.clientName ? { client_name: client.clientName } : {}),
        redirect_uris: client.redirectUris,
        grant_types: [...OAUTH_GRANT_TYPES],
        response_types: ["code"],
        token_endpoint_auth_method: "none",
      },
      201,
    );
  }

  /** Starts a PKCE flow by handing off to the browser Tempo connect form. */
  async authorize(request: Request): Promise<Response> {
    let query: URLSearchParams;
    try {
      query = new URL(request.url).searchParams;
    } catch {
      return oauthError("invalid_request");
    }
    if ((query.get("response_type") ?? "") !== "code") return oauthError("unsupported_response_type");

    const clientId = (query.get("client_id") ?? "").trim();
    const client = clientId ? await this.store.getOAuthClient(clientId) : undefined;
    if (!client) return oauthError("invalid_client");

    const redirectUri = (query.get("redirect_uri") ?? "").trim();
    if (!redirectUriMatches(client.redirectUris, redirectUri)) return oauthError("invalid_redirect_uri");

    const codeChallenge = (query.get("code_challenge") ?? "").trim();
    if (!codeChallenge || (query.get("code_challenge_method") ?? "").trim() !== "S256") {
      return oauthError("invalid_request", "PKCE S256 is required.");
    }

    const scope = normalizeRequestedScopes(this.config, query.get("scope") ?? undefined).join(" ");
    const stateId = randomId(32);
    const now = this.now();
    await this.store.createOAuthState({
      stateId,
      clientId,
      redirectUri,
      state: query.get("state") || undefined,
      codeChallenge,
      codeChallengeMethod: "S256",
      scope,
      createdAt: now,
      expiresAt: new Date(now.getTime() + OAUTH_STATE_TTL_MINUTES * 60_000),
    });

    const response = redirectResponse("/login?oauth=1");
    response.headers.append(
      "Set-Cookie",
      this.cookie(OAUTH_COOKIE, sign(stateId, this.keys.signingKey), OAUTH_STATE_TTL_MINUTES * 60, request),
    );
    return response;
  }

  /** Exchanges an authorization code or refresh token for a session-bound MCP bearer token. */
  async token(request: Request): Promise<Response> {
    const form = await readForm(request);
    const grantType = String(form?.get("grant_type") ?? "").trim();
    if (grantType === "authorization_code") return this.exchangeAuthorizationCode(form, request);
    if (grantType === "refresh_token") return this.exchangeRefreshToken(form, request);
    return oauthError("unsupported_grant_type");
  }

  /** Convenience alias for MCP clients that call /refresh without a grant_type. */
  async refresh(request: Request): Promise<Response> {
    const form = await readForm(request);
    const grantType = String(form?.get("grant_type") ?? "").trim();
    if (grantType && grantType !== "refresh_token") return oauthError("unsupported_grant_type");
    return this.exchangeRefreshToken(form, request);
  }

  private async exchangeAuthorizationCode(form: FormData | undefined, request: Request): Promise<Response> {
    const code = String(form?.get("code") ?? "").trim();
    const identity = oauthClientIdentity(form, request);
    if (identity.mismatch) return this.invalidGrant("client_mismatch");
    const clientId = identity.clientId ?? "";
    const redirectUri = String(form?.get("redirect_uri") ?? "").trim();
    const codeVerifier = String(form?.get("code_verifier") ?? "").trim();
    if (!code || !clientId || !redirectUri || !codeVerifier) return this.invalidGrant("missing_parameters");

    // Validate everything before consuming the code so a malformed retry cannot burn it.
    const record = await this.store.getOAuthCode(hashToken(code));
    if (!record) return this.invalidGrant("code_not_found");
    if (record.clientId !== clientId) return this.invalidGrant("client_mismatch");
    if (!redirectUriMatches([record.redirectUri], redirectUri)) return this.invalidGrant("redirect_mismatch");
    if (record.codeChallengeMethod !== "S256" || !verifyPkce(codeVerifier, record.codeChallenge)) {
      return this.invalidGrant("pkce_failed");
    }

    const now = this.now();
    const session = await this.store.getSession(record.sessionId);
    if (
      !session ||
      session.userId !== record.userId ||
      session.status !== "verified" ||
      session.expiresAt.getTime() <= now.getTime()
    ) {
      return this.invalidGrant("session_invalid");
    }
    if (!(await this.store.consumeOAuthCode(record.codeHash))) return this.invalidGrant("code_not_found");

    const scope = record.scope ?? DEFAULT_TOKEN_SCOPE;
    const issued = await this.issueToken(
      record.userId,
      record.sessionId,
      session.expiresAt,
      now,
      scope,
      record.clientId,
      true,
    );
    return this.tokenResponse(issued, scope, now);
  }

  /** Rotates a refresh token into a new bearer/refresh-token pair. */
  private async exchangeRefreshToken(form: FormData | undefined, request: Request): Promise<Response> {
    const refreshToken = String(form?.get("refresh_token") ?? "").trim();
    const identity = oauthClientIdentity(form, request);
    if (identity.mismatch) return this.invalidGrant("client_mismatch");
    const clientId = identity.clientId ?? "";
    if (!refreshToken || !clientId) return this.invalidGrant("missing_parameters");

    const record = await this.store.getRefreshTokenByHash(hashToken(refreshToken));
    if (!record) return this.invalidGrant("refresh_not_found");
    if (record.clientId !== clientId) return this.invalidGrant("client_mismatch");

    const requestedScope = String(form?.get("scope") ?? "").trim();
    if (requestedScope && requestedScope !== record.scope) return oauthError("invalid_scope");

    const now = this.now();
    const session = await this.store.getSession(record.sessionId);
    if (
      !session ||
      session.userId !== record.userId ||
      session.status !== "verified" ||
      session.expiresAt.getTime() <= now.getTime()
    ) {
      return this.invalidGrant("session_invalid");
    }

    // Atomic consume makes the refresh token one-time even across concurrent requests.
    if (!(await this.store.consumeRefreshToken(record.refreshTokenHash))) {
      return this.invalidGrant("refresh_not_found");
    }

    const scope = record.scope;
    const issued = await this.issueToken(
      record.userId,
      record.sessionId,
      session.expiresAt,
      now,
      scope,
      record.clientId,
      true,
    );
    return this.tokenResponse(issued, scope, now);
  }

  /** Redacted failure signal: never log codes, verifiers, tokens, or provider values. */
  private invalidGrant(reason: string): Response {
    console.warn("[auth] oauth token exchange failed", { reason });
    return oauthError("invalid_grant");
  }

  private tokenResponse(issued: IssuedToken, scope: string, now: Date): Response {
    const body: Record<string, unknown> = {
      access_token: issued.token,
      token_type: "Bearer",
      expires_in: Math.max(1, Math.floor((issued.expiresAt.getTime() - now.getTime()) / 1000)),
      scope,
    };
    if (issued.refreshToken) body.refresh_token = issued.refreshToken;
    const response = jsonResponse(body);
    response.headers.set("Cache-Control", "no-store");
    return response;
  }

  private async issueToken(
    userId: string,
    sessionId: string,
    sessionExpiresAt: Date,
    now = this.now(),
    scope = DEFAULT_TOKEN_SCOPE,
    clientId?: string,
    issueRefreshToken = false,
  ): Promise<IssuedToken> {
    const token = randomToken();
    const tokenId = randomId(16);
    const expiresAt = new Date(
      Math.min(sessionExpiresAt.getTime(), now.getTime() + this.config.MCP_TOKEN_TTL_HOURS * 3_600_000),
    );
    await this.store.createToken({
      tokenId,
      tokenHash: hashToken(token),
      userId,
      sessionId,
      scope,
      clientId,
      createdAt: now,
      expiresAt,
    });

    if (!issueRefreshToken) return { token, tokenId, expiresAt };

    const refreshToken = randomToken();
    await this.store.createRefreshToken({
      refreshTokenId: randomId(24),
      refreshTokenHash: hashToken(refreshToken),
      tokenId,
      userId,
      sessionId,
      scope,
      clientId,
      createdAt: now,
      // A refresh token never extends access beyond the verified session.
      expiresAt: new Date(sessionExpiresAt.getTime()),
    });
    return { token, tokenId, expiresAt, refreshToken };
  }

  private async readBrowserAuth(request: Request): Promise<BrowserAuth | undefined> {
    const raw = readCookie(request, AUTH_COOKIE);
    if (!raw) return undefined;
    const value = openJson<AuthCookieValue>(raw, this.keys.encryptionKey);
    if (!value || value.expiresAt <= this.now().getTime()) return undefined;
    const session = await this.store.getSession(value.sessionId);
    if (
      !session ||
      session.userId !== value.userId ||
      session.status !== "verified" ||
      session.expiresAt.getTime() <= this.now().getTime()
    ) {
      return undefined;
    }
    return { value, session };
  }

  private async readIdpSetup(request: Request): Promise<(IdpSetupRequest & { rawRequest: string }) | undefined> {
    const raw = readCookie(request, IDP_SETUP_COOKIE);
    if (!raw) return undefined;
    const stored = openJson<{ request?: unknown; exp?: unknown }>(raw, this.keys.encryptionKey);
    if (
      !stored ||
      typeof stored.request !== "string" ||
      typeof stored.exp !== "number" ||
      stored.exp * 1000 <= this.now().getTime()
    ) {
      return undefined;
    }
    const parsed = await verifyIdpSetupRequest(stored.request, this.config, this.now());
    return parsed ? { ...parsed, rawRequest: stored.request } : undefined;
  }

  /** Returns to the IdP with an opaque ES256 assertion; no provider values are included. */
  private idpProviderCallbackResponse(
    setup: IdpSetupRequest & { rawRequest: string },
    userId: string,
    sessionId: string,
    sessionExpiresAt: Date,
    request: Request,
    extraCookies: string[] = [],
  ): Response {
    const assertion = signIdpProviderAssertion(
      {
        request: setup,
        userId,
        sessionId,
        sessionExpiresAt,
        linkId: sessionId,
        now: this.now(),
      },
      this.config,
    );
    const target = new URL("/provider-callback", setup.iss);
    target.searchParams.set("state", setup.rawRequest);
    target.searchParams.set("assertion", assertion);
    const response = redirectResponse(target.toString());
    response.headers.append("Set-Cookie", this.clearCookie(IDP_SETUP_COOKIE, request));
    response.headers.append("Set-Cookie", this.clearCookie(OAUTH_COOKIE, request));
    for (const value of extraCookies) response.headers.append("Set-Cookie", value);
    return response;
  }

  private async readOAuthState(request: Request, form?: FormData | undefined): Promise<OAuthRequestState | undefined> {
    const candidates = [readCookie(request, OAUTH_COOKIE), String(form?.get("oauth_state") ?? "").trim()].filter(
      (value): value is string => Boolean(value),
    );
    for (const raw of candidates) {
      const stateId = verify(raw, this.keys.signingKey);
      if (!stateId) continue;
      const state = await this.store.getOAuthState(stateId);
      if (state && state.expiresAt.getTime() > this.now().getTime()) return state;
    }
    return undefined;
  }

  private async oauthCodeResponse(
    state: OAuthRequestState,
    userId: string,
    sessionId: string,
    request: Request,
    extraCookies: string[] = [],
  ): Promise<Response> {
    const code = randomToken();
    const now = this.now();
    await this.store.createOAuthCode({
      codeId: randomId(16),
      codeHash: hashToken(code),
      clientId: state.clientId,
      redirectUri: state.redirectUri,
      codeChallenge: state.codeChallenge,
      codeChallengeMethod: state.codeChallengeMethod,
      scope: state.scope,
      userId,
      sessionId,
      createdAt: now,
      expiresAt: new Date(now.getTime() + OAUTH_CODE_TTL_MINUTES * 60_000),
    });

    const response = redirectResponse(buildAuthorizationRedirect(state.redirectUri, code, state.state));
    response.headers.append("Set-Cookie", this.clearCookie(OAUTH_COOKIE, request));
    for (const value of extraCookies) response.headers.append("Set-Cookie", value);
    return response;
  }

  private expiredBrowserResponse(request: Request): Response {
    const response = redirectResponse("/login?error=session_expired");
    for (const name of [AUTH_COOKIE, REVEAL_COOKIE]) {
      response.headers.append("Set-Cookie", this.clearCookie(name, request));
    }
    return response;
  }

  private tokenRevealCookie(token: string, request: Request): string {
    const value: RevealCookieValue = { token, expiresAt: this.now().getTime() + 5 * 60_000 };
    return this.cookie(REVEAL_COOKIE, sealJson(value, this.keys.encryptionKey), 300, request);
  }

  private cookie(name: string, value: string, maxAgeSeconds: number, request: Request): string {
    return `${name}=${encodeURIComponent(value)}; Path=/; Max-Age=${Math.floor(maxAgeSeconds)}; HttpOnly; SameSite=Lax${isHttps(request) ? "; Secure" : ""}`;
  }

  private clearCookie(name: string, request: Request): string {
    return `${name}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax${isHttps(request) ? "; Secure" : ""}`;
  }
}

function parseConnectForm(form: FormData, config: TempoConfig): TempoCredentialSnapshot {
  const apiToken = String(form.get("apiToken") ?? "").trim();
  if (!apiToken) throw new Error("invalid_credentials");
  const baseUrl = normalizeTempoBaseUrl(String(form.get("baseUrl") ?? "").trim() || config.TEMPO_BASE_URL, config);
  return { apiToken, baseUrl, verifiedAt: "" };
}

function deriveUserId(snapshot: TempoCredentialSnapshot): string {
  return `tempo:${hashIdentifier(snapshot.apiToken)}`;
}

async function readForm(request: Request): Promise<FormData | undefined> {
  try {
    return await request.formData();
  } catch {
    return undefined;
  }
}

/** Reads a public client's id from the form body or Basic auth; a mismatch is rejected before token use. */
function oauthClientIdentity(
  form: FormData | undefined,
  request: Request,
): { clientId?: string; mismatch: boolean } {
  const bodyClientId = String(form?.get("client_id") ?? "").trim();
  const basicClientId = basicAuthClientId(request);
  return {
    clientId: bodyClientId || basicClientId || undefined,
    mismatch: Boolean(bodyClientId && basicClientId && bodyClientId !== basicClientId),
  };
}

function basicAuthClientId(request: Request): string | undefined {
  const header = request.headers.get("authorization");
  if (!header?.startsWith("Basic ")) return undefined;
  try {
    const decoded = Buffer.from(header.slice(6), "base64").toString("utf8");
    const separator = decoded.indexOf(":");
    if (separator < 0) return undefined;
    const clientId = decoded.slice(0, separator).trim();
    const password = decoded.slice(separator + 1);
    return !password && clientId ? clientId : undefined;
  } catch {
    return undefined;
  }
}

function oauthError(error: string, errorDescription?: string): Response {
  return jsonResponse(errorDescription ? { error, error_description: errorDescription } : { error }, 400);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function queryError(request: Request): string | undefined {
  try {
    return new URL(request.url).searchParams.get("error") ?? undefined;
  } catch {
    return undefined;
  }
}

function readCookie(request: Request, name: string): string | undefined {
  const header = request.headers.get("cookie");
  if (!header) return undefined;
  for (const part of header.split(";")) {
    const separator = part.indexOf("=");
    if (separator < 0) continue;
    if (part.slice(0, separator).trim() !== name) continue;
    try {
      return decodeURIComponent(part.slice(separator + 1).trim());
    } catch {
      return undefined;
    }
  }
  return undefined;
}

function isHttps(request: Request): boolean {
  try {
    return new URL(request.url).protocol === "https:";
  } catch {
    return false;
  }
}

function escapeHtml(value: unknown): string {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function connectErrorText(code: string | undefined): string {
  switch (code) {
    case "invalid_form":
      return "Complete the form and submit it again.";
    case "connect_failed":
      return "The Tempo API token could not be verified. Check it and try again.";
    case "session_expired":
      return "Your connection session expired. Please connect again.";
    default:
      return "";
  }
}

function page(title: string, body: string): string {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>${escapeHtml(title)}</title>
<style>
body{font-family:Segoe UI,Arial,sans-serif;background:#f5f7fb;margin:0;color:#14213d}
.card{max-width:620px;margin:6vh auto;background:#fff;padding:24px;border-radius:12px;box-shadow:0 8px 24px rgba(0,0,0,.08)}
label{display:block;margin:12px 0 6px;font-weight:600}
input{width:100%;box-sizing:border-box;padding:10px 12px;border:1px solid #ccd4e0;border-radius:8px}
button,.button{margin-top:18px;padding:10px 14px;border:0;border-radius:8px;background:#0b5fff;color:#fff;font-weight:600;cursor:pointer;text-decoration:none;display:inline-block}
button.secondary,.button.secondary{background:#334155}
.error{color:#b00020;margin-bottom:12px}
.ok{color:#0a7a32;font-weight:600}
.muted{color:#5a6575;font-size:14px}
code{display:block;word-break:break-all;background:#f0f3f8;padding:12px;border-radius:8px}
.actions{display:flex;gap:12px;flex-wrap:wrap;align-items:center;margin-top:16px}
ul{list-style:none;padding:0}li{padding:10px 0;border-bottom:1px solid #eef2f7;display:flex;justify-content:space-between;gap:12px}
form{display:inline}
</style>
</head>
<body><div class="card">${body}</div></body>
</html>`;
}

function connectPage(args: {
  error?: string;
  oauth: boolean;
  idp?: boolean;
  idpBaseUrl?: string;
  oauthStateToken?: string;
  baseUrl: string;
}): string {
  const message = connectErrorText(args.error);
  return page(
    "Connect Tempo - Tempo MCP",
    `<h2>Connect Tempo</h2>
${
  args.idpBaseUrl
    ? `<p><a class="button secondary" href="${escapeHtml(`${args.idpBaseUrl.replace(/\/+$/, "")}/login`)}">Sign in with central IdP</a></p>`
    : ""
}
${message ? `<div class="error">${escapeHtml(message)}</div>` : ""}
<p class="muted">${
      args.idp
        ? "Connect the Tempo account you want this MCP client to access. After verification you will return to the central sign-in page for consent."
        : args.oauth
          ? "Approve the MCP client by connecting the Tempo account you want it to access."
          : "Connect Tempo with an API token. The token is encrypted at rest and never displayed again."
    }</p>
<form method="post" action="/connect">
${args.oauthStateToken ? `<input type="hidden" name="oauth_state" value="${escapeHtml(args.oauthStateToken)}" />` : ""}
<label for="apiToken">Tempo API token</label>
<input id="apiToken" name="apiToken" type="password" autocomplete="off" required />
<label for="baseUrl">Tempo API base URL <span class="muted">(optional)</span></label>
<input id="baseUrl" name="baseUrl" type="url" value="${escapeHtml(args.baseUrl)}" />
<button type="submit">Verify &amp; Connect</button>
</form>
<p class="muted">This form accepts only a Tempo API token. Write and destructive tools are disabled by default.</p>`,
  );
}

function connectedPage(args: {
  tokens: TokenSummary[];
  token?: string;
  now: Date;
}): string {
  const tokenBlock = args.token
    ? `<h3>Your MCP bearer token</h3><p class="muted">Copy this token now. It is shown only once.</p><code>${escapeHtml(args.token)}</code>`
    : `<p class="muted">No new token to display. Create one below when you need a token for an MCP client.</p>`;
  const list = args.tokens.length
    ? `<ul>${args.tokens
        .map((token) => {
          const active = !token.revokedAt && token.expiresAt.getTime() > args.now.getTime();
          const button = active
            ? `<form method="post" action="/tokens/revoke"><input type="hidden" name="tokenId" value="${escapeHtml(token.tokenId)}" /><button class="secondary" type="submit">Revoke</button></form>`
            : `<span class="muted">${token.revokedAt ? "Revoked" : "Expired"}</span>`;
          return `<li><span>${escapeHtml(token.scope)} · created ${escapeHtml(token.createdAt.toISOString())}</span>${button}</li>`;
        })
        .join("")}</ul>`
    : `<p class="muted">No tokens have been issued.</p>`;

  return page(
    "Tempo Connected - Tempo MCP",
    `<h2>Tempo MCP</h2>
<p class="ok">Tempo connection verified.</p>
<p class="muted">Provider credentials and settings are not displayed. Session details are kept server-side.</p>
${tokenBlock}
<h3>MCP endpoint</h3>
<p class="muted">Use <code style="display:inline">/mcp</code> with <code style="display:inline">Authorization: Bearer &lt;token&gt;</code>.</p>
<h3>Tokens</h3>
${list}
<div class="actions">
<form method="post" action="/tokens"><button class="secondary" type="submit">Create new token</button></form>
<form method="post" action="/logout"><button type="submit">Disconnect</button></form>
</div>`,
  );
}
