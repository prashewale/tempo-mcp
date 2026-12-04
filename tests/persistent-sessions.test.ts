import assert from "node:assert/strict";
import { generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { readFileSync } from "node:fs";
import test from "node:test";
import { authenticateBearer, authenticateIdpBearer } from "../src/auth/context.js";
import { hashToken } from "../src/auth/crypto.js";
import { MemoryAuthStore } from "../src/auth/memory-store.js";
import { assertNoProviderSessionTtl, migrateProviderSessions } from "../src/auth/persistent-provider-sessions.js";
import { createAuthRuntime } from "../src/auth/runtime.js";
import { TempoApiError } from "../src/errors.js";
import { config, connectForm, cookieValue, FAKE_API_TOKEN, IDP_ENV, NOW, snapshot } from "./helpers.js";

function jwt(claims: Record<string, unknown>, privateKey: KeyObject, kid: string): string {
  const data = `${Buffer.from(JSON.stringify({ alg: "ES256", kid, typ: "JWT" })).toString("base64url")}.${Buffer.from(JSON.stringify(claims)).toString("base64url")}`;
  return `${data}.${sign("sha256", Buffer.from(data), { key: privateKey, dsaEncoding: "ieee-p1363" }).toString("base64url")}`;
}

async function persistentSession(store: MemoryAuthStore, userId = "owner") {
  await store.saveSession({ sessionId: "persistent", userId, status: "verified", snapshot: snapshot(),
    createdAt: NOW, verifiedAt: NOW, updatedAt: NOW, lifetime: "persistent" });
}

async function seedRefresh(store: MemoryAuthStore, now = NOW) {
  await store.createRefreshToken({ refreshTokenId: "refresh-id", refreshTokenHash: hashToken("synthetic-refresh"),
    tokenId: "access-id", userId: "owner", sessionId: "persistent", clientId: "synthetic-client", scope: "mcp:tools tempo:read",
    createdAt: now, expiresAt: new Date(now.getTime() + 1440 * 3_600_000) });
}

function refreshRequest(token = "synthetic-refresh") {
  return new Request("https://mcp.example.test/token", { method: "POST", body: new URLSearchParams({
    grant_type: "refresh_token", client_id: "synthetic-client", refresh_token: token,
  }) });
}

test("browser expiry does not expire provider credentials or local OAuth refresh", async () => {
  let now = NOW;
  const store = new MemoryAuthStore(() => now);
  const app = createAuthRuntime(config(), { store, now: () => now, verifyCredentialsFn: async () => undefined });
  await app.ready;
  const connected = await app.handlers.connect(new Request("https://mcp.example.test/connect", { method: "POST", body: connectForm() }));
  const cookie = cookieValue(connected, "tempo_mcp_auth");
  const session = [...store.sessions.values()][0]!;
  assert.equal(session.lifetime, "persistent");
  assert.equal(session.expiresAt, undefined);
  await store.createRefreshToken({ refreshTokenId: "refresh-id", refreshTokenHash: hashToken("synthetic-refresh"),
    tokenId: "access-id", userId: session.userId, sessionId: session.sessionId, clientId: "synthetic-client",
    scope: "mcp:tools tempo:read", createdAt: now, expiresAt: new Date(now.getTime() + 1440 * 3_600_000) });
  now = new Date(NOW.getTime() + 48 * 3_600_000);
  const page = await app.handlers.connected(new Request("https://mcp.example.test/connected", {
    headers: { cookie: `tempo_mcp_auth=${cookie}` },
  }));
  assert.equal(page.status, 303);
  const renewed = await app.handlers.token(refreshRequest());
  assert.equal(renewed.status, 200);
  const body = await renewed.json();
  const request = new Request("https://mcp.example.test/mcp", { headers: { authorization: `Bearer ${body.access_token}` } });
  assert.equal((await authenticateBearer(request, store, now))?.sessionExpiresAt, null);
  assert.equal(await authenticateBearer(request, store, new Date(now.getTime() + 8 * 3_600_000)), undefined);
  assert.equal((await store.getSession(session.sessionId))?.snapshot.apiToken, FAKE_API_TOKEN);
  const refresh = [...store.refreshTokens.values()].find((record) => record.refreshTokenHash === hashToken(body.refresh_token))!;
  assert.equal(refresh.expiresAt.getTime(), now.getTime() + 1440 * 3_600_000);
  now = new Date(refresh.expiresAt);
  assert.equal((await app.handlers.token(refreshRequest(body.refresh_token))).status, 400);
  assert.equal((await store.getSession(session.sessionId))?.status, "verified");
});

test("legacy expiry is ignored after years of inactivity, but deactivation and deletion block bearer and repeated refresh", async (t) => {
  for (const action of ["deactivate", "delete"] as const) {
    await t.test(action, async () => {
      const store = new MemoryAuthStore(() => NOW);
      const old = new Date("2020-01-01T00:00:00Z");
      store.sessions.set("persistent", { sessionId: "persistent", userId: "owner", status: "verified", snapshot: snapshot(),
        createdAt: old, verifiedAt: old, updatedAt: old, expiresAt: old });
      await seedRefresh(store);
      await store.createToken({ tokenId: "access-id", tokenHash: hashToken("synthetic-access"), userId: "owner", sessionId: "persistent",
        scope: "mcp:tools tempo:read", createdAt: NOW, expiresAt: new Date(NOW.getTime() + 60_000) });
      const app = createAuthRuntime(config(), { store, now: () => NOW, verifyCredentialsFn: async () => undefined });
      const request = new Request("https://mcp.example.test/mcp", { headers: { authorization: "Bearer synthetic-access" } });
      assert.ok(await authenticateBearer(request, store, NOW));
      if (action === "delete") await store.deleteSession("persistent");
      else await store.revokeSession("persistent");
      assert.equal(await authenticateBearer(request, store, NOW), undefined);
      for (let attempt = 0; attempt < 2; attempt++) assert.equal((await app.handlers.token(refreshRequest())).status, 400);
      assert.equal((await store.getSession("persistent"))?.snapshot.apiToken, action === "delete" ? undefined : FAKE_API_TOKEN);
    });
  }
});

test("failed upstream credential checks preserve refresh grants and expose only actionable sanitized errors", async (t) => {
  for (const status of [401, 403, 503]) {
    await t.test(String(status), async () => {
      const store = new MemoryAuthStore(() => NOW);
      await persistentSession(store);
      await seedRefresh(store);
      let fail = true;
      const app = createAuthRuntime(config(), { store, now: () => NOW, verifyCredentialsFn: async () => {
        if (fail) throw new TempoApiError({ status, code: "synthetic-failure", message: FAKE_API_TOKEN });
      } });
      const rejected = await app.handlers.token(refreshRequest());
      assert.equal(rejected.status, status === 503 ? 503 : 400);
      const body = await rejected.text();
      assert.ok(!body.includes(FAKE_API_TOKEN));
      assert.match(body, status === 503 ? /temporarily_unavailable/ : /invalid_grant/);
      assert.equal(store.refreshTokens.get("refresh-id")?.consumedAt, undefined);
      assert.equal((await store.getSession("persistent"))?.status, "verified");
      fail = false;
      assert.equal((await app.handlers.token(refreshRequest())).status, 200);
    });
  }
});

test("concurrent refresh rotation consumes the grant at most once", async () => {
  const store = new MemoryAuthStore(() => NOW);
  await persistentSession(store);
  await seedRefresh(store);
  const app = createAuthRuntime(config(), { store, now: () => NOW, verifyCredentialsFn: async () => undefined });
  const results = await Promise.all([app.handlers.token(refreshRequest()), app.handlers.token(refreshRequest())]);
  assert.deepEqual(results.map((response) => response.status).sort(), [200, 400]);
});

test("signed provider-session protocol binds issuer, signature, audience, resource, owner, action and expiry", async () => {
  const cfg = config(IDP_ENV);
  const store = new MemoryAuthStore(() => NOW);
  await persistentSession(store);
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const kid = "synthetic-provider-session-key";
  const key = { ...publicKey.export({ format: "jwk" }), kid, alg: "ES256", use: "sig" };
  const issued = Math.floor(NOW.getTime() / 1000);
  const claims = { typ: "idp_provider_session_request", iss: cfg.IDP_BASE_URL, aud: "https://mcp.example.test/idp/session",
    resourceId: cfg.IDP_RESOURCE_ID, sub: "owner", sid: "persistent", action: "status", renew: false,
    jti: "synthetic-command-jti", iat: issued, nbf: issued, exp: issued + 120 };
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (input) => {
    assert.equal(String(input), `${cfg.IDP_BASE_URL}/.well-known/jwks.json`);
    return Response.json({ keys: [key] });
  };
  let probes = 0;
  let probeFailure: Error | undefined;
  const app = createAuthRuntime(cfg, { store, now: () => NOW, verifyCredentialsFn: async () => {
    probes++;
    if (probeFailure) throw probeFailure;
  } });
  const command = (overrides: Record<string, unknown> = {}, signingKey = privateKey) => app.handlers.providerSession(
    new Request(claims.aud, { method: "POST", body: JSON.stringify({ assertion: jwt({ ...claims, ...overrides }, signingKey, kid) }) }),
  );
  try {
    const status = await command();
    assert.deepEqual(await status.json(), { active: true, sessionLifetime: "persistent" });
    assert.equal(probes, 0, "status/introspection must not call the IdP again or probe upstream");
    for (const override of [
      { iss: "https://untrusted.example.test" }, { aud: "https://mcp.example.test/idp/setup" },
      { resourceId: "different-resource" }, { resourceId: undefined }, { sub: "different-owner" },
      { action: "reactivate" }, { renew: "true" }, { exp: issued - 1 }, { exp: issued + 601 },
      { iat: issued + 60 }, { nbf: issued + 60 }, { jti: "tiny" }, { sid: "" },
    ]) assert.equal((await command(override)).status, 403);
    const attacker = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    assert.equal((await command({}, attacker.privateKey)).status, 403);
    const unsigned = await app.handlers.providerSession(new Request(claims.aud, { method: "POST",
      headers: { authorization: "Bearer synthetic-user-access" }, body: "{}" }));
    assert.equal(unsigned.status, 403);
    assert.equal((await command({ renew: true })).status, 200);
    assert.equal(probes, 1);
    for (const upstreamStatus of [401, 503]) {
      probeFailure = new TempoApiError({ status: upstreamStatus, code: "synthetic", message: FAKE_API_TOKEN });
      const failure = await command({ renew: true });
      assert.equal(failure.status, upstreamStatus === 401 ? 403 : 503);
      const text = await failure.text();
      assert.ok(!text.includes(FAKE_API_TOKEN));
      assert.match(text, upstreamStatus === 401 ? /provider_reauthentication_required/ : /provider_unavailable/);
    }
    probeFailure = undefined;
    assert.deepEqual(await (await command({ action: "deactivate" })).json(), { active: false, sessionLifetime: "persistent" });
    assert.equal((await store.getSession("persistent"))?.status, "revoked");
    assert.equal((await (await command({ renew: true })).json()).active, false);
    assert.equal((await command({ action: "delete" })).status, 200);
    assert.equal(await store.getSession("persistent"), undefined);
    assert.equal((await command({ action: "delete" })).status, 200, "delete is idempotent");
  } finally { globalThis.fetch = originalFetch; }
});

test("IdP access authentication still requires a live owned provider record, even with active introspection", async () => {
  const cfg = config(IDP_ENV);
  const store = new MemoryAuthStore(() => NOW);
  await persistentSession(store);
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const kid = "synthetic-access-key";
  const issued = Math.floor(NOW.getTime() / 1000);
  const claims = { iss: cfg.IDP_BASE_URL, aud: cfg.IDP_RESOURCE, resource: cfg.IDP_RESOURCE, sub: "owner", sid: "persistent",
    client_id: "client", scope: "mcp:tools tempo:read", jti: "synthetic-access-jti", iat: issued, nbf: issued, exp: issued + 120 };
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (input) => String(input).endsWith("/introspect")
    ? Response.json({ ...claims, active: true })
    : Response.json({ keys: [{ ...publicKey.export({ format: "jwk" }), kid, alg: "ES256", use: "sig" }] });
  const request = new Request("https://mcp.example.test/mcp", { headers: { authorization: `Bearer ${jwt(claims, privateKey, kid)}` } });
  try {
    assert.equal((await authenticateIdpBearer(request, cfg, store, NOW))?.sessionExpiresAt, null);
    assert.equal(await authenticateIdpBearer(request, cfg, store, new Date(NOW.getTime() + 121_000)), undefined);
    await store.revokeSession("persistent");
    assert.equal(await authenticateIdpBearer(request, cfg, store, NOW), undefined);
    await store.deleteSession("persistent");
    assert.equal(await authenticateIdpBearer(request, cfg, store, NOW), undefined);
  } finally { globalThis.fetch = originalFetch; }
});

test("deactivation during a refresh preflight cannot restore access or consume the refresh token", async () => {
  const store = new MemoryAuthStore(() => NOW);
  await persistentSession(store);
  await seedRefresh(store);
  let release!: () => void;
  let started!: () => void;
  const running = new Promise<void>((resolve) => { started = resolve; });
  const blocked = new Promise<void>((resolve) => { release = resolve; });
  const app = createAuthRuntime(config(), { store, now: () => NOW, verifyCredentialsFn: async () => { started(); await blocked; } });
  const refresh = app.handlers.token(refreshRequest());
  await running;
  await store.revokeSession("persistent");
  release();
  assert.equal((await refresh).status, 400);
  assert.equal(store.refreshTokens.get("refresh-id")?.consumedAt, undefined);
  assert.equal(store.tokens.size, 0);
});

test("Tempo provider-session route is wired for both Vercel and the rewrite-driven local server", () => {
  const root = new URL("../../", import.meta.url);
  const vercel = JSON.parse(readFileSync(new URL("vercel.json", root), "utf8"));
  assert.ok(vercel.rewrites.some((rewrite: { source: string; destination: string }) =>
    rewrite.source === "/idp/session" && rewrite.destination === "/api/connect?route=idp/session"));
  assert.match(readFileSync(new URL("api/connect.ts", root), "utf8"), /"idp\/session": "idp\/session"/);
});

test("provider migration is dry-run by default, idempotent, scoped and preserves revocation and encrypted snapshots", async () => {
  const documents: Array<Record<string, unknown>> = [
    { status: "verified", expiresAt: NOW, encryptedSnapshot: "opaque-ciphertext" },
    { status: "revoked", expiresAt: NOW, encryptedSnapshot: "opaque-revoked-ciphertext" },
  ];
  let indexes = [{ name: "session_ttl", key: { expiresAt: 1 }, expireAfterSeconds: 0 }, { name: "user_sessions", key: { userId: 1 } }];
  const legacy = () => documents.filter((doc) => "expiresAt" in doc || doc.lifetime !== "persistent");
  const collection = {
    listIndexes: () => ({ toArray: async () => structuredClone(indexes) }),
    countDocuments: async () => legacy().length,
    dropIndex: async (name: string) => { assert.equal(name, "session_ttl"); indexes = indexes.filter((index) => index.name !== name); },
    updateMany: async (_filter: unknown, update: unknown) => {
      assert.deepEqual(update, { $set: { lifetime: "persistent" }, $unset: { expiresAt: "" } });
      const rows = legacy();
      for (const row of rows) { delete row.expiresAt; row.lifetime = "persistent"; }
      return { modifiedCount: rows.length };
    },
  } as unknown as Parameters<typeof migrateProviderSessions>[0];
  await assert.rejects(assertNoProviderSessionTtl(collection), /migration required/);
  assert.equal((await migrateProviderSessions(collection)).legacyRecords, 2);
  assert.equal(indexes.length, 2);
  assert.equal((await migrateProviderSessions(collection, true)).recordsUpdated, 2);
  assert.equal((await migrateProviderSessions(collection, true)).recordsUpdated, 0);
  await assertNoProviderSessionTtl(collection);
  assert.deepEqual(documents.map((doc) => doc.status), ["verified", "revoked"]);
  assert.equal(documents[1]!.encryptedSnapshot, "opaque-revoked-ciphertext");
  assert.deepEqual(indexes.map((index) => index.name), ["user_sessions"]);
});

test("unexpected TTL indexes or inspection failures require manual review", async () => {
  const collection = { listIndexes: () => ({ toArray: async () => [{ name: "unrecognized", key: { updatedAt: 1 }, expireAfterSeconds: 5 }] }) };
  await assert.rejects(migrateProviderSessions(collection as unknown as Parameters<typeof migrateProviderSessions>[0], true), /manual review/);
  await assertNoProviderSessionTtl({ listIndexes: () => ({ toArray: async () => { throw { code: 26 }; } }) } as never);
  await assert.rejects(assertNoProviderSessionTtl({ listIndexes: () => ({ toArray: async () => { throw new Error("synthetic-private-error"); } }) } as never),
    { message: "Provider-session indexes could not be inspected." });
});
