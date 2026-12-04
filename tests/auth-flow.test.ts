import assert from "node:assert/strict";
import {
  createHash,
  createPublicKey,
  generateKeyPairSync,
  sign as signBytes,
  verify as verifyBytes,
  type KeyObject,
} from "node:crypto";
import test from "node:test";
import { authenticateBearer, authenticateIdpBearer } from "../src/auth/context.js";
import { hashToken, openJson } from "../src/auth/crypto.js";
import { mcpPublicJwk } from "../src/idp.js";
import { MemoryAuthStore } from "../src/auth/memory-store.js";
import { createAuthRuntime } from "../src/auth/runtime.js";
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

function signEs256Jwt(payload: Record<string, unknown>, privateKey: KeyObject, kid: string): string {
  const header = { alg: "ES256", kid, typ: "JWT" };
  const data = `${Buffer.from(JSON.stringify(header)).toString("base64url")}.${Buffer.from(JSON.stringify(payload)).toString("base64url")}`;
  const signature = signBytes("sha256", Buffer.from(data), { key: privateKey, dsaEncoding: "ieee-p1363" });
  return `${data}.${signature.toString("base64url")}`;
}

function parseJwt(value: string): { header: Record<string, unknown>; payload: Record<string, unknown>; signature: Buffer } {
  const parts = value.split(".");
  assert.equal(parts.length, 3);
  return {
    header: JSON.parse(Buffer.from(parts[0]!, "base64url").toString("utf8")) as Record<string, unknown>,
    payload: JSON.parse(Buffer.from(parts[1]!, "base64url").toString("utf8")) as Record<string, unknown>,
    signature: Buffer.from(parts[2]!, "base64url"),
  };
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

test("IdP setup verifies a signed request and returns an opaque provider assertion", async () => {
  const { store, app } = runtime(IDP_ENV);
  await app.ready;
  const cfg = app.config;
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const kid = "setup-idp-key";
  const jwk = { ...publicKey.export({ format: "jwk" }), kid, alg: "ES256", use: "sig" } as JsonWebKey;
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (input) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    assert.equal(url, `${cfg.IDP_BASE_URL}/.well-known/jwks.json`);
    return new Response(JSON.stringify({ keys: [jwk] }), {
      status: 200,
      headers: { "content-type": "application/json" },
    });
  };

  try {
    const issued = Math.floor(NOW.getTime() / 1000);
    const setupRequest = {
      typ: "idp_provider_setup_request",
      iss: cfg.IDP_BASE_URL,
      aud: "https://mcp.example.test/idp/setup",
      sub: "idp-user-0001",
      resourceId: cfg.IDP_RESOURCE_ID!,
      scope: "mcp:tools tempo:read",
      requestId: "request-123456",
      baseUrl: cfg.IDP_BASE_URL,
      jti: "setup-jti-0001",
      iat: issued,
      nbf: issued,
      exp: issued + 600,
    };
    const state = signEs256Jwt(setupRequest, privateKey, kid);

    const setup = await app.handlers.idpSetup(
      new Request(`https://mcp.example.test/idp/setup?request=${encodeURIComponent(state)}`),
    );
    assert.equal(setup.status, 303);
    assert.equal(setup.headers.get("location"), "/login");
    const setupCookie = cookieValue(setup, "tempo_mcp_idp_setup");
    assert.ok(setupCookie);

    const login = await app.handlers.login(
      new Request("https://mcp.example.test/login", {
        headers: { Cookie: `tempo_mcp_idp_setup=${setupCookie}` },
      }),
    );
    const loginHtml = await login.text();
    assert.match(loginHtml, /Connect the Tempo account/);
    assert.ok(!loginHtml.includes(FAKE_API_TOKEN));

    const connect = await app.handlers.connect(
      new Request("https://mcp.example.test/connect", {
        method: "POST",
        headers: { Cookie: `tempo_mcp_idp_setup=${setupCookie}` },
        body: connectForm(),
      }),
    );
    assert.equal(connect.status, 303);
    const target = new URL(connect.headers.get("location")!);
    assert.equal(target.origin + target.pathname, `${cfg.IDP_BASE_URL}/provider-callback`);
    assert.equal(target.searchParams.get("state"), state);

    const assertion = target.searchParams.get("assertion")!;
    assert.ok(assertion);
    assert.ok(!assertion.includes(FAKE_API_TOKEN));
    const parsed = parseJwt(assertion);
    const assertionKey = createPublicKey({ key: mcpPublicJwk(cfg), format: "jwk" });
    assert.equal(
      verifyBytes(
        "sha256",
        Buffer.from(`${assertion.split(".")[0]}.${assertion.split(".")[1]}`),
        { key: assertionKey, dsaEncoding: "ieee-p1363" },
        parsed.signature,
      ),
      true,
    );
    assert.equal(parsed.header.alg, "ES256");
    assert.equal(parsed.payload.typ, "idp_provider_assertion");
    assert.equal(parsed.payload.iss, cfg.IDP_RESOURCE);
    assert.equal(parsed.payload.aud, cfg.IDP_BASE_URL);
    assert.equal(parsed.payload.requestId, setupRequest.requestId);
    assert.equal(parsed.payload.resourceId, setupRequest.resourceId);
    assert.equal(parsed.payload.sub, setupRequest.sub);
    assert.equal(parsed.payload.scope, setupRequest.scope);
    assert.equal(typeof parsed.payload.sid, "string");
    assert.equal(typeof parsed.payload.linkId, "string");
    assert.equal(parsed.payload.sessionLifetime, "persistent");
    assert.equal(parsed.payload.sessionExpiresAt, null);
    assert.equal(parsed.payload.exp, issued + 600);
    assert.equal([...store.sessions.values()][0]?.userId, setupRequest.sub);
    assert.equal(JSON.stringify(parsed.payload).includes(FAKE_API_TOKEN), false);
  } finally {
    globalThis.fetch = originalFetch;
  }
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

test("OAuth client login returns to the client callback without the IdP handoff button", async () => {
  const { app } = runtime();
  await app.ready;

  const register = await app.handlers.registerOAuthClient(
    new Request("https://mcp.example.test/register", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ redirect_uris: [REDIRECT_URI], client_name: "OpenCode Test" }),
    }),
  );
  const { client_id: clientId } = (await register.json()) as { client_id: string };
  const verifier = "v".repeat(43);
  const challenge = createHash("sha256").update(verifier, "ascii").digest("base64url");
  const authorize = await app.handlers.authorize(
    new Request(
      `https://mcp.example.test/authorize?response_type=code&client_id=${clientId}` +
        `&redirect_uri=${encodeURIComponent(REDIRECT_URI)}&code_challenge=${challenge}` +
        `&code_challenge_method=S256&scope=tempo%3Aread&state=opencode-state`,
    ),
  );
  const oauthCookie = cookieValue(authorize, "tempo_mcp_oauth_state");
  assert.ok(oauthCookie);

  const login = await app.handlers.login(
    new Request("https://mcp.example.test/login?oauth=1", {
      headers: { Cookie: `tempo_mcp_oauth_state=${oauthCookie}` },
    }),
  );
  const html = await login.text();
  assert.ok(!html.includes("Sign in with central IdP"));
  const stateToken = html.match(/name="oauth_state" value="([^"]+)"/)?.[1];
  assert.ok(stateToken);

  // Even if the state cookie is lost, the hidden signed state must keep the
  // client-initiated flow on the path back to its redirect URI.
  const connect = await app.handlers.connect(
    new Request("https://mcp.example.test/connect", {
      method: "POST",
      body: connectForm({ oauth_state: stateToken! }),
    }),
  );
  const redirect = new URL(connect.headers.get("location")!);
  assert.equal(redirect.origin + redirect.pathname, REDIRECT_URI);
  assert.equal(redirect.searchParams.get("state"), "opencode-state");
  assert.ok(redirect.searchParams.get("code"));
});

test("IdP bearer tokens map to the verified local session and scopes", async () => {
  const { generateKeyPairSync, sign } = await import("node:crypto");
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const exportedJwk = publicKey.export({ format: "jwk" });
  const kid = "fake-idp-key";
  const jwk = { ...exportedJwk, kid, alg: "ES256", use: "sig" } as JsonWebKey;
  const cfg = config(IDP_ENV);
  const sessionId = "idp-session-0001";
  const userId = "tempo:idp-user-0001";
  const clientId = "idp-client-0001";
  const jti = "idp-jti-0001";
  const iat = Math.floor(NOW.getTime() / 1000);
  const exp = iat + 3600;
  const scope = "mcp:tools tempo:read";

  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (input) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    if (url === `${cfg.IDP_BASE_URL}/.well-known/jwks.json`) {
      return new Response(JSON.stringify({ keys: [jwk] }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }
    if (url === `${cfg.IDP_BASE_URL}/introspect`) {
      return new Response(
        JSON.stringify({
          active: true,
          jti,
          client_id: clientId,
          aud: cfg.IDP_RESOURCE,
          iss: cfg.IDP_BASE_URL,
          sub: userId,
          sid: sessionId,
          scope,
          exp,
          token_type: "Bearer",
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    assert.fail(`unexpected fetch: ${url}`);
  };

  try {
    const { store, app } = runtime(IDP_ENV);
    await app.ready;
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
    const payload = Buffer.from(
      JSON.stringify({
        iss: cfg.IDP_BASE_URL,
        aud: cfg.IDP_RESOURCE,
        resource: cfg.IDP_RESOURCE,
        sub: userId,
        sid: sessionId,
        client_id: clientId,
        scope,
        jti,
        iat,
        nbf: iat - 30,
        exp,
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
