import assert from "node:assert/strict";
import test from "node:test";
import { unauthorizedResponse } from "../src/http/security.js";
import { enabledTempoToolNames } from "../src/tools/worklogs.js";
import { config } from "./helpers.js";

const ALL_SCOPES = ["mcp:tools", "tempo:read", "tempo:write", "tempo:destructive"] as const;

test("401 challenges advertise only protected-resource metadata", () => {
  const response = unauthorizedResponse(new Request("https://mcp.example.test/mcp"), config());
  assert.equal(response.status, 401);
  const challenge = response.headers.get("www-authenticate")!;
  assert.match(
    challenge,
    /resource_metadata="https:\/\/mcp\.example\.test\/\.well-known\/oauth-protected-resource"/,
  );
  assert.ok(!challenge.includes("login_url"));
  assert.ok(!challenge.includes("/login"));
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
