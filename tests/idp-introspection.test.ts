import assert from "node:assert/strict";
import { generateKeyPairSync, sign as signBytes } from "node:crypto";
import test from "node:test";
import type { TempoConfig } from "../src/config.js";
import { introspectIdpAccessToken, verifyIdpAccessToken } from "../src/idp.js";
import { config, NOW } from "./helpers.js";

const IDP_BASE_URL = "https://idp-introspection.example.test";
const IDP_RESOURCE = "https://mcp.example.test/mcp";
const JWKS_URL = `${IDP_BASE_URL}/.well-known/jwks.json`;
const INTROSPECT_URL = `${IDP_BASE_URL}/introspect`;
const CONFIG: TempoConfig = config({
  IDP_BASE_URL,
  IDP_RESOURCE,
  IDP_RESOURCE_ID: "tempo-resource",
});

const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
const KID = "idp-introspection-key";
const JWK = { ...publicKey.export({ format: "jwk" }), kid: KID, alg: "ES256", use: "sig" } as JsonWebKey;

const IAT = Math.floor(NOW.getTime() / 1000);
const TOKEN_CLAIMS = {
  iss: IDP_BASE_URL,
  aud: IDP_RESOURCE,
  resource: IDP_RESOURCE,
  sub: "tempo:idp-user-0001",
  sid: "idp-session-0001",
  client_id: "idp-client-0001",
  scope: "mcp:tools tempo:read",
  jti: "idp-jti-0001",
  iat: IAT,
  nbf: IAT - 30,
  exp: IAT + 3600,
} as const;

function accessToken(overrides: Record<string, unknown> = {}): string {
  const header = Buffer.from(JSON.stringify({ alg: "ES256", kid: KID, typ: "JWT" })).toString("base64url");
  const payload = Buffer.from(JSON.stringify({ ...TOKEN_CLAIMS, ...overrides })).toString("base64url");
  const signature = signBytes("sha256", Buffer.from(`${header}.${payload}`), {
    key: privateKey,
    dsaEncoding: "ieee-p1363",
  }).toString("base64url");
  return `${header}.${payload}.${signature}`;
}

function introspectionBody(overrides: Record<string, unknown> = {}) {
  return {
    active: true,
    jti: TOKEN_CLAIMS.jti,
    client_id: TOKEN_CLAIMS.client_id,
    aud: TOKEN_CLAIMS.aud,
    iss: TOKEN_CLAIMS.iss,
    sub: TOKEN_CLAIMS.sub,
    sid: TOKEN_CLAIMS.sid,
    scope: TOKEN_CLAIMS.scope,
    exp: TOKEN_CLAIMS.exp,
    token_type: "Bearer",
    ...overrides,
  };
}

interface FetchOptions {
  status?: number;
  body?: unknown;
  invalidJson?: boolean;
  error?: Error;
}

interface FetchCall {
  url: string;
  init?: RequestInit;
}

function mockIdpFetch(options: FetchOptions = {}) {
  const calls: FetchCall[] = [];
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (input, init) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    calls.push({ url, init });
    if (url === JWKS_URL) {
      return new Response(JSON.stringify({ keys: [JWK] }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }
    if (url === INTROSPECT_URL) {
      if (options.error) throw options.error;
      if (options.invalidJson) {
        return new Response("{not-json", { status: 200, headers: { "content-type": "application/json" } });
      }
      return new Response(JSON.stringify(options.body ?? introspectionBody()), {
        status: options.status ?? 200,
        headers: { "content-type": "application/json" },
      });
    }
    throw new Error(`unexpected fetch url: ${url}`);
  };
  return {
    calls,
    introspectionCalls: () => calls.filter((call) => call.url === INTROSPECT_URL),
    restore: () => {
      globalThis.fetch = originalFetch;
    },
  };
}

function assertIntrospectionRequest(call: FetchCall, token: string): void {
  const headers = call.init?.headers as Record<string, string> | undefined;
  assert.equal(call.init?.method, "POST");
  assert.equal(headers?.["Content-Type"], "application/x-www-form-urlencoded");
  assert.equal(headers?.Accept, "application/json");
  assert.equal(call.init?.body, `token=${token}`);
  assert.ok(call.init?.signal instanceof AbortSignal);
  assert.equal(call.init?.signal.aborted, false);
}

test("introspectIdpAccessToken posts the token and returns active metadata", async () => {
  const token = accessToken();
  const mock = mockIdpFetch();
  try {
    const result = await introspectIdpAccessToken(token, CONFIG, NOW);
    assert.deepEqual(result, introspectionBody());
    assert.equal(mock.calls.length, 1);
    assert.equal(mock.calls[0]?.url, INTROSPECT_URL);
    assertIntrospectionRequest(mock.calls[0]!, token);
  } finally {
    mock.restore();
  }
});

test("introspectIdpAccessToken fails closed for inactive and unusable responses", async () => {
  const cases: Array<[string, FetchOptions]> = [
    ["active:false", { body: { active: false } }],
    ["missing active", { body: { jti: TOKEN_CLAIMS.jti } }],
    ["non-2xx", { status: 503, body: introspectionBody() }],
    ["invalid JSON", { invalidJson: true }],
    ["network error", { error: new Error("introspection transport failed") }],
  ];
  for (const [name, options] of cases) {
    await test(name, async () => {
      const mock = mockIdpFetch(options);
      try {
        assert.equal(await introspectIdpAccessToken(accessToken(), CONFIG, NOW), undefined);
      } finally {
        mock.restore();
      }
    });
  }
});

test("verifyIdpAccessToken accepts a locally verified token with matching active introspection", async () => {
  const token = accessToken();
  const mock = mockIdpFetch();
  try {
    const claims = await verifyIdpAccessToken(token, CONFIG, NOW);
    assert.ok(claims);
    assert.equal(claims.jti, TOKEN_CLAIMS.jti);
    assert.equal(claims.clientId, TOKEN_CLAIMS.client_id);
    assert.equal(claims.aud, TOKEN_CLAIMS.aud);
    assert.equal(claims.exp, TOKEN_CLAIMS.exp);
    assert.equal(claims.sub, TOKEN_CLAIMS.sub);
    assert.equal(claims.sid, TOKEN_CLAIMS.sid);
    assert.equal(mock.introspectionCalls().length, 1);
    assert.ok(mock.calls.every((call) => call.url === JWKS_URL || call.url === INTROSPECT_URL));
    assertIntrospectionRequest(mock.introspectionCalls()[0]!, token);
  } finally {
    mock.restore();
  }
});

test("verifyIdpAccessToken rejects an inactive token", async () => {
  const mock = mockIdpFetch({ body: introspectionBody({ active: false }) });
  try {
    assert.equal(await verifyIdpAccessToken(accessToken(), CONFIG, NOW), undefined);
    assert.equal(mock.introspectionCalls().length, 1);
  } finally {
    mock.restore();
  }
});

test("verifyIdpAccessToken rejects introspection claim mismatches", async () => {
  const cases: Array<[string, Record<string, unknown>]> = [
    ["jti", { jti: "different-jti-0001" }],
    ["client_id", { client_id: "different-client" }],
    ["aud", { aud: "https://other.example.test/mcp" }],
    ["exp", { exp: TOKEN_CLAIMS.exp + 1 }],
    ["missing jti", { jti: undefined }],
    ["missing exp", { exp: undefined }],
  ];
  for (const [name, overrides] of cases) {
    await test(name, async () => {
      const mock = mockIdpFetch({ body: introspectionBody(overrides) });
      try {
        assert.equal(await verifyIdpAccessToken(accessToken(), CONFIG, NOW), undefined);
      } finally {
        mock.restore();
      }
    });
  }
});

test("verifyIdpAccessToken fails closed when introspection is unavailable", async () => {
  const cases: Array<[string, FetchOptions]> = [
    ["network error", { error: new Error("introspection network error") }],
    ["non-2xx", { status: 502, body: introspectionBody() }],
    ["invalid JSON", { invalidJson: true }],
  ];
  for (const [name, options] of cases) {
    await test(name, async () => {
      const mock = mockIdpFetch(options);
      try {
        assert.equal(await verifyIdpAccessToken(accessToken(), CONFIG, NOW), undefined);
      } finally {
        mock.restore();
      }
    });
  }
});

test("introspection never logs or echoes the access token", async () => {
  const token = accessToken({ jti: "sensitive-jti-0001" });
  const logs: string[] = [];
  const originalLog = console.log;
  const originalWarn = console.warn;
  const originalError = console.error;
  const capture = (...args: unknown[]) => {
    logs.push(args.map((arg) => String(arg)).join(" "));
  };
  console.log = capture;
  console.warn = capture;
  console.error = capture;
  const mock = mockIdpFetch({ error: new Error(`upstream failure for ${token}`) });
  try {
    assert.equal(await introspectIdpAccessToken(token, CONFIG, NOW), undefined);
    assert.equal(await verifyIdpAccessToken(token, CONFIG, NOW), undefined);
    assert.ok(!logs.join("\n").includes(token));
  } finally {
    mock.restore();
    console.log = originalLog;
    console.warn = originalWarn;
    console.error = originalError;
  }
});
