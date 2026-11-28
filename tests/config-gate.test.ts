import assert from "node:assert/strict";
import test from "node:test";
import { loadConfig, normalizeRequestedScopes, supportedScopes } from "../src/config.js";
import { config } from "./helpers.js";

test("all mutating gates default to disabled", () => {
  const cfg = config();
  assert.equal(cfg.TEMPO_ENABLE_WRITE_TOOLS, false);
  assert.equal(cfg.TEMPO_ENABLE_DESTRUCTIVE_OPERATIONS, false);
  assert.equal(cfg.TEMPO_ENABLE_SUBMIT, false);
  assert.deepEqual(supportedScopes(cfg), ["mcp:tools", "tempo:read"]);
});

test("scope advertisement and normalization follow gates", () => {
  const base = config();
  assert.deepEqual(normalizeRequestedScopes(base, "tempo:write tempo:destructive"), [
    "mcp:tools",
    "tempo:read",
  ]);

  const enabled = config({
    TEMPO_ENABLE_WRITE_TOOLS: "true",
    TEMPO_ENABLE_DESTRUCTIVE_OPERATIONS: "true",
    TEMPO_ENABLE_SUBMIT: "true",
  });
  assert.deepEqual(supportedScopes(enabled), [
    "mcp:tools",
    "tempo:read",
    "tempo:write",
    "tempo:destructive",
  ]);
  assert.deepEqual(normalizeRequestedScopes(enabled, "tempo:write tempo:destructive"), [
    "mcp:tools",
    "tempo:read",
    "tempo:write",
    "tempo:destructive",
  ]);
});

test("authenticated mode fails closed without Mongo and a signing secret", () => {
  assert.throws(() => loadConfig({ MCP_SESSION_SECRET: "x".repeat(32) }), /MONGODB_URI/);
  assert.throws(
    () =>
      loadConfig({
        MCP_AUTH_ENABLED: "true",
        MONGODB_URI: "mongodb://127.0.0.1:27017",
        MCP_SESSION_SECRET: "short",
      }),
    /MCP_SESSION_SECRET/,
  );
});

test("local mode requires a token, and auth mode does not rely on a process token", () => {
  assert.throws(
    () => loadConfig({ MCP_AUTH_ENABLED: "false", TEMPO_BASE_URL: "https://api.tempo.io/4" }),
    /TEMPO_API_TOKEN/,
  );
  const local = loadConfig({
    MCP_AUTH_ENABLED: "false",
    TEMPO_API_TOKEN: "fake-local-token",
  });
  assert.equal(local.MCP_AUTH_ENABLED, false);
  assert.ok(local.TEMPO_API_TOKEN);

  const authenticated = config({ TEMPO_API_TOKEN: "fake-process-token" });
  assert.equal(authenticated.MCP_AUTH_ENABLED, true);
});
