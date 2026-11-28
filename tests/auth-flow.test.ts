import assert from "node:assert/strict";
import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import test from "node:test";
import { authenticateBearer, authenticateIdpBearer } from "../src/auth/context.js";
import { hashToken, openJson } from "../src/auth/crypto.js";
import { MemoryAuthStore } from "../src/auth/memory-store.js";
import { createAuthRuntime, type AuthRuntime } from "../src/auth/runtime.js";
import { config, connectForm, cookieValue, FAKE_API_TOKEN, IDP_ENV, NOW } from "./helpers.js";

const REDIRECT_URI = "http://127.0.0.1:4321/cb";

function runtime(overrides: NodeJS.ProcessEnv = {}) {
  const cfg = config(overrides);
  const store = new MemoryAuthStore(() => NOW);
  return {
    cfg,
    store,
    app: createAuthRuntime(cfg, {
      store,
      now: () => NOW,
      verifyCredentialsFn: async () => undefined,
    }),
  };
}

function verifySignedJson<T>(value: string, key: Buffer): T | undefined {
  const separator = value.indexOf(".");
  if (separator < 0) return undefined;
  const payload = value.slice(0, separator);
  const supplied = Buffer.from(value.slice(separator + 1), "base64url");
  const expected = createHmac("sha256", key).update(payload).digest();
  if (supplied.length !== expected.length || !timingSafeEqual(supplied, expected)) return undefined;
  return JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as T;
}

function loginKey(secret: string): Buffer {
  return createHash("sha256").update("tempo-mcp/idp-login\0").update(secret).digest();
}

test("browser connect verifies a fake token and hides provider values", async () => {
  const { cfg, store, app } = runtime();
  await app.ready;

  const login = await app.handlers.login(new Request("https://mcp.example.test/login"));
  const html = await login.text();
  assert.match(html, /name="apiToken"/);
  assert.match(html, /name="baseUrl"/);
  assert.ok(!html.includes(FAKE_API_TOKEN));
  assert.ok(!/name="authorization"/i.test(html));

  const connect = await app.handlers.connect(
    new Request("https://mcp.example.test/connect", { method: "POST", body: connectForm() }),
  );
  assert.equal(connect.status, 303);
  assert.equal(connect.headers.get("location"), "/connected");

  const revealCookie = cookieValue(connect, "tempo_mcp_token_reveal");
  assert.ok(revealCookie);
  const revealed = openJson<{ token: string }>(
    decodeURIComponent(revealCookie!),
    app.keys.encryptionKey,
  );
  assert.ok(revealed?.token);

  const bearer = await authenticateBearer(
    new Request("https://mcp.example.test/mcp", {
      headers: { Authorization: `Bearer ${revealed!.token}` },
    }),
    store,
    NOW,
  );
  assert.ok(bearer);
  assert.deepEqual([...bearer.scopes], ["mcp:tools", "tempo:read"]);
  assert.equal(bearer.snapshot.apiToken, FAKE_API_TOKEN);
  assert.notEqual([...store.tokens.values()][0]?.tokenHash, revealed!.token);
  assert.equal(hashToken(revealed!.token).length, 64);
  assert.equal(cfg.MCP_AUTH_ENABLED, true);
});

test("connect failure returns a reason code without echoing credentials", async () => {
  const { app } = runtime();
  const failing = createAuthRuntime(app.config, {
    store: new MemoryAuthStore(() => NOW),
    now: () => NOW,
    verifyCredentialsFn: async () => {
      throw new Error(`failed for ${FAKE_API_TOKEN}`);
    },
  });
  await failing.ready;

  const connect = await failing.handlers.connect(
    new Request("https://mcp.example.test/connect", { method: "POST", body: connectForm() }),
  );
  assert.equal(connect.status, 303);
  assert.equal(connect.headers.get("location"), "/login?error=connect_failed");
  assert.ok(!(await connect.text()).includes(FAKE_API_TOKEN));
});

test("IdP handoff returns an opaque assertion carrying only session identifiers", async () => {
  const { store, app } = runtime(IDP_ENV);
  await app.ready;
  const cfg = app.config;

  const secret = cfg.IDP_LOGIN_SECRET!;
  const request = {
    typ: "idp_login_request",
    requestId: "request-123456",
    resourceId: cfg.IDP_RESOURCE_ID!,
    scope: "mcp:tools tempo:read",
    baseUrl: cfg.IDP_BASE_URL!,
    exp: Math.floor(NOW.getTime() / 1000) + 600,
  };
  const payload = Buffer.from(JSON.stringify(request)).toString("base64url");
  const signature = createHmac("sha256", loginKey(secret)).update(payload).digest("base64url");
  const state = `${payload}.${signature}`;

  const idpLogin = await app.handlers.idpLogin(
    new Request(`https://mcp.example.test/idp/login?state=${encodeURIComponent(state)}`),
  );
  assert.equal(idpLogin.status, 303);
  assert.equal(idpLogin.headers.get("location"), "/login");
  const idpCookie = cookieValue(idpLogin, "tempo_mcp_idp_state");
  assert.ok(idpCookie);

  const login = await app.handlers.login(
    new Request("https://mcp.example.test/login", {
      headers: { Cookie: `tempo_mcp_idp_state=${idpCookie}` },
    }),
  );
  const loginHtml = await login.text();
  assert.match(loginHtml, /central sign-in page/);
  assert.ok(!loginHtml.includes(FAKE_API_TOKEN));

  const connect = await app.handlers.connect(
    new Request("https://mcp.example.test/connect", {
      method: "POST",
      headers: { Cookie: `tempo_mcp_idp_state=${idpCookie}` },
      body: connectForm(),
    }),
  );
  assert.equal(connect.status, 303);
  const target = new URL(connect.headers.get("location")!);
  assert.equal(target.origin + target.pathname, `${cfg.IDP_BASE_URL}/login/callback`);
  assert.equal(target.searchParams.get("state"), state);

  const assertion = target.searchParams.get("assertion")!;
  assert.ok(assertion);
  assert.ok(!assertion.includes(FAKE_API_TOKEN));
  const decoded = verifySignedJson<Record<string, unknown>>(assertion, loginKey(secret));
  assert.ok(decoded);
  assert.equal(decoded.typ, "idp_login_assertion");
  assert.equal(decoded.requestId, request.requestId);
  assert.equal(decoded.resourceId, request.resourceId);
  assert.equal(decoded.scope, request.scope);
  assert.equal(typeof decoded.sessionExpiresAt, "number");
  assert.equal(decoded.sub, [...store.sessions.values()][0]?.userId);
  assert.equal(decoded.sid, [...store.sessions.values()][0]?.sessionId);
  assert.equal(JSON.stringify(decoded).includes(FAKE_API_TOKEN), false);
});

test("local OAuth PKCE issues a scoped token and rotates the refresh token once", async () => {
  const { store, app } = runtime({
    TEMPO_ENABLE_WRITE_TOOLS: "true",
  });
  await app.ready;

  const register = await app.handlers.registerOAuthClient(
    new Request("https://mcp.example.test/register", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ redirect_uris: [REDIRECT_URI], client_name: "Fake Test Client" }),
    }),
  );
  assert.equal(register.status, 201);
  const { client_id: clientId } = (await register.json()) as { client_id: string };

  const verifier = "v".repeat(43);
  const challenge = createHash("sha256").update(verifier, "ascii").digest("base64url");
  const authorize = await app.handlers.authorize(
    new Request(
      `https://mcp.example.test/authorize?response_type=code&client_id=${clientId}` +
        `&redirect_uri=${encodeURIComponent(REDIRECT_URI)}&code_challenge=${challenge}` +
        `&code_challenge_method=S256&scope=tempo%3Awrite&state=client-state`,
    ),
  );
  assert.equal(authorize.status, 303);
  const oauthCookie = cookieValue(authorize, "tempo_mcp_oauth_state");
  assert.ok(oauthCookie);

  const connect = await app.handlers.connect(
    new Request("https://mcp.example.test/connect", {
      method: "POST",
      headers: { Cookie: `tempo_mcp_oauth_state=${oauthCookie}` },
      body: connectForm(),
    }),
  );
  const redirect = new URL(connect.headers.get("location")!);
  assert.equal(redirect.origin + redirect.pathname, REDIRECT_URI);
  assert.equal(redirect.searchParams.get("state"), "client-state");
  const code = redirect.searchParams.get("code");
  assert.ok(code);

  const tokenRequest = (codeVerifier: string) =>
    new Request("https://mcp.example.test/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code: code!,
        client_id: clientId,
        redirect_uri: REDIRECT_URI,
        code_verifier: codeVerifier,
      }),
    });

  const badPkce = await app.handlers.token(tokenRequest("x".repeat(43)));
  assert.equal(badPkce.status, 400);
  assert.equal((await badPkce.json()).error, "invalid_grant");

  const token = await app.handlers.token(tokenRequest(verifier));
  assert.equal(token.status, 200);
  const issued = (await token.json()) as {
    access_token: string;
    refresh_token: string;
    scope: string;
  };
  assert.ok(issued.access_token);
  assert.ok(issued.refresh_token);
  assert.match(issued.scope, /tempo:write/);

  const user = await authenticateBearer(
    new Request("https://mcp.example.test/mcp", {
      headers: { Authorization: `Bearer ${issued.access_token}` },
    }),
    store,
    NOW,
  );
  assert.ok(user);
  assert.equal(user.oauthClientId, clientId);
  assert.equal(user.scopes.has("tempo:write"), true);

  const refreshRequest = (refreshToken: string) =>
    new Request("https://mcp.example.test/refresh", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        client_id: clientId,
        refresh_token: refreshToken,
      }),
    });

  const replayed = await app.handlers.refresh(refreshRequest(issued.refresh_token));
  assert.equal(replayed.status, 200);
  const rotated = (await replayed.json()) as { access_token: string; refresh_token: string };
  assert.notEqual(rotated.access_token, issued.access_token);
  assert.notEqual(rotated.refresh_token, issued.refresh_token);

  const oldRefresh = await app.handlers.refresh(refreshRequest(issued.refresh_token));
  assert.equal(oldRefresh.status, 400);
  assert.equal((await oldRefresh.json()).error, "invalid_grant");

  const rotatedUser = await authenticateBearer(
    new Request("https://mcp.example.test/mcp", {
      headers: { Authorization: `Bearer ${rotated.access_token}` },
    }),
    store,
    NOW,
  );
  assert.ok(rotatedUser);
  assert.equal(rotatedUser.oauthClientId, clientId);

  const codeReplay = await app.handlers.token(tokenRequest(verifier));
  assert.equal(codeReplay.status, 400);
  assert.equal((await codeReplay.json()).error, "invalid_grant");
});

test("IdP bearer tokens map to the verified local session and scopes", async () => {
  const { generateKeyPairSync, sign } = await import("node:crypto");
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const exportedJwk = publicKey.export({ format: "jwk" });
  const kid = "fake-idp-key";
  const jwk = { ...exportedJwk, kid } as JsonWebKey;

  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (input) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    assert.equal(url, "https://idp.example.test/.well-known/jwks.json");
    return new Response(JSON.stringify({ keys: [jwk] }), {
      status: 200,
      headers: { "content-type": "application/json" },
    });
  };

  try {
    const { store, app } = runtime(IDP_ENV);
    await app.ready;
    const cfg = app.config;
    const sessionId = "idp-session-0001";
    const userId = "tempo:idp-user-0001";
    await store.saveSession({
      sessionId,
      userId,
      status: "verified",
      snapshot: {
        apiToken: FAKE_API_TOKEN,
        baseUrl: "https://api.tempo.io/4",
        verifiedAt: NOW.toISOString(),
      },
      createdAt: NOW,
      verifiedAt: NOW,
      updatedAt: NOW,
      expiresAt: new Date(NOW.getTime() + 8 * 3_600_000),
    });

    const header = Buffer.from(
      JSON.stringify({ alg: "ES256", kid, typ: "JWT" }),
    ).toString("base64url");
    const iat = Math.floor(NOW.getTime() / 1000);
    const payload = Buffer.from(
      JSON.stringify({
        iss: cfg.IDP_BASE_URL,
        aud: cfg.IDP_RESOURCE,
        resource: cfg.IDP_RESOURCE,
        sub: userId,
        sid: sessionId,
        client_id: "idp-client-0001",
        scope: "mcp:tools tempo:read",
        jti: "idp-jti-0001",
        iat,
        nbf: iat - 30,
        exp: iat + 3600,
      }),
    ).toString("base64url");
    const signature = sign("sha256", Buffer.from(`${header}.${payload}`), {
      key: privateKey,
      dsaEncoding: "ieee-p1363",
    }).toString("base64url");
    const accessToken = `${header}.${payload}.${signature}`;

    const user = await authenticateIdpBearer(
      new Request("https://mcp.example.test/mcp", {
        headers: { Authorization: `Bearer ${accessToken}` },
      }),
      cfg,
      store,
      NOW,
    );
    assert.ok(user);
    assert.equal(user.sessionId, sessionId);
    assert.equal(user.userId, userId);
    assert.equal(user.oauthClientId, "idp-client-0001");
    assert.equal(user.scopes.has("tempo:read"), true);
    assert.equal(user.snapshot.apiToken, FAKE_API_TOKEN);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("auth runtime stays lazy with a memory store", async () => {
  const { app } = runtime();
  await app.ready;
  assert.equal(app.keys.encryptionKey.length, 32);
  assert.equal(typeof app.handlers.login, "function");
});
