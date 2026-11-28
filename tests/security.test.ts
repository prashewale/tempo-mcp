import assert from "node:assert/strict";
import test from "node:test";
import { toAuthInfo, type AuthenticatedUser } from "../src/auth/context.js";
import { unauthorizedResponse } from "../src/http/security.js";
import { enabledTempoToolNames } from "../src/tools/worklogs.js";
import { config, FAKE_API_TOKEN, NOW, snapshot } from "./helpers.js";

const ALL_SCOPES = ["mcp:tools", "tempo:read", "tempo:write", "tempo:destructive"] as const;

test("401 challenges advertise only protected-resource metadata", () => {
  const response = unauthorizedResponse(new Request("https://mcp.example.test/mcp"), config());
  assert.equal(response.status, 401);
  const challenge = response.headers.get("www-authenticate")!;
  assert.match(
    challenge,
    /resource_metadata="https:\/\/mcp\.example\.test\/\.well-known\/oauth-protected-resource\/mcp"/,
  );
  assert.ok(!challenge.includes("login_url"));
  assert.ok(!challenge.includes("/login"));
});

test("MCP auth context does not expose provider credentials", () => {
  const user: AuthenticatedUser = {
    token: "opaque-mcp-token",
    tokenId: "token-0001",
    userId: "tempo-user-0001",
    sessionId: "session-0001",
    scopes: new Set(["mcp:tools"]) as AuthenticatedUser["scopes"],
    sessionExpiresAt: new Date(NOW.getTime() + 3_600_000),
    tokenExpiresAt: new Date(NOW.getTime() + 3_600_000),
    snapshot: snapshot(),
  };
  const info = toAuthInfo(user);
  assert.ok(!JSON.stringify(info.extra).includes(FAKE_API_TOKEN));
  assert.ok(!("snapshot" in (info.extra as Record<string, unknown>)));
});

test("read tools stay available while mutating tools require gates and scopes", () => {
  const readOnly = enabledTempoToolNames(config(), ALL_SCOPES);
  assert.deepEqual(readOnly, [
    "tempo_list_worklogs",
    "tempo_get_worklog",
    "tempo_get_timesheet_approval",
  ]);

  const writeEnabled = config({ TEMPO_ENABLE_WRITE_TOOLS: "true" });
  assert.deepEqual(enabledTempoToolNames(writeEnabled, ["mcp:tools", "tempo:read"]), readOnly);
  assert.deepEqual(enabledTempoToolNames(writeEnabled, ALL_SCOPES), [
    ...readOnly,
    "tempo_create_worklog",
    "tempo_update_worklog",
  ]);
});

test("destructive and submit tools have independent gates", () => {
  const destructiveOnly = config({ TEMPO_ENABLE_DESTRUCTIVE_OPERATIONS: "true" });
  const withDestructive = enabledTempoToolNames(destructiveOnly, ALL_SCOPES);
  assert.ok(withDestructive.includes("tempo_delete_worklog"));
  assert.ok(!withDestructive.includes("tempo_submit_timesheet_for_review"));

  const submitOnly = config({ TEMPO_ENABLE_SUBMIT: "true" });
  const withSubmit = enabledTempoToolNames(submitOnly, ALL_SCOPES);
  assert.ok(!withSubmit.includes("tempo_delete_worklog"));
  assert.ok(withSubmit.includes("tempo_submit_timesheet_for_review"));

  const allGates = config({
    TEMPO_ENABLE_WRITE_TOOLS: "true",
    TEMPO_ENABLE_DESTRUCTIVE_OPERATIONS: "true",
    TEMPO_ENABLE_SUBMIT: "true",
  });
  assert.equal(enabledTempoToolNames(allGates, ALL_SCOPES).length, 7);
  assert.equal(
    enabledTempoToolNames(allGates, ["mcp:tools", "tempo:read", "tempo:write"]).length,
    5,
  );
});
