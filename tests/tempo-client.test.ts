import test from "node:test";
import assert from "node:assert/strict";
import { TempoClient, verifyTempoCredentials } from "../src/tempo-client.js";
import { TempoApiError } from "../src/errors.js";
import { config, FAKE_API_TOKEN } from "./helpers.js";

function jsonResponse(body: unknown, status = 200, headers: Record<string, string> = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", ...headers },
  });
}

test("listWorklogs normalizes user worklogs response", async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () =>
    jsonResponse({
      results: [
        {
          tempoWorklogId: 123,
          issue: { id: 1001, key: "ABC-1" },
          author: { accountId: "acct-1" },
          startDate: "2026-05-01",
          startTime: "09:00:00",
          timeSpentSeconds: 3600,
          description: "Work",
        },
      ],
      metadata: { count: 1, offset: 0, limit: 50 },
    }) as any;
  try {
    const client = new TempoClient({
      TEMPO_API_TOKEN: "token",
      TEMPO_BASE_URL: "https://api.tempo.io/4",
      TEMPO_TIMEOUT_MS: 5000,
      TEMPO_USER_AGENT: "test",
    });
    const result = await client.listWorklogs({ accountId: "acct-1", from: "2026-05-01", to: "2026-05-01" });
    assert.equal(result.results.length, 1);
    assert.equal(result.results[0].id, "123");
    assert.equal(result.results[0].issueKey, "ABC-1");
    assert.equal(result.results[0].timeSpentSeconds, 3600);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("createWorklog sends required payload and normalizes response", async () => {
  const originalFetch = globalThis.fetch;
  let seen: { url: string; init?: RequestInit } | undefined;
  globalThis.fetch = async (url, init) => {
    seen = { url: String(url), init };
    return jsonResponse({ tempoWorklogId: 999, issue: { id: 1001 }, timeSpentSeconds: 1800, startDate: "2026-05-01" });
  };
  try {
    const client = new TempoClient({
      TEMPO_API_TOKEN: "token",
      TEMPO_BASE_URL: "https://api.tempo.io/4",
      TEMPO_TIMEOUT_MS: 5000,
      TEMPO_USER_AGENT: "test",
    });
    const result = await client.createWorklog({
      issueId: "1001",
      timeSpentSeconds: 1800,
      startDate: "2026-05-01",
      description: "Test",
    });
    assert.equal(result.id, "999");
    assert.ok(seen);
    assert.equal(seen?.init?.method, "POST");
    const body = JSON.parse(String(seen?.init?.body));
    assert.equal(body.issueId, 1001);
    assert.equal(body.timeSpentSeconds, 1800);
    assert.equal(body.startDate, "2026-05-01");
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("deleteWorklog returns deleted confirmation", async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () => new Response(null, { status: 204 }) as any;
  try {
    const client = new TempoClient({
      TEMPO_API_TOKEN: "token",
      TEMPO_BASE_URL: "https://api.tempo.io/4",
      TEMPO_TIMEOUT_MS: 5000,
      TEMPO_USER_AGENT: "test",
    });
    const result = await client.deleteWorklog(321);
    assert.deepEqual(result, { deleted: true, worklogId: "321" });
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("submitTimesheetForReview posts to the public Tempo approval endpoint", async () => {
  const originalFetch = globalThis.fetch;
  let seen: { url: string; init?: RequestInit } | undefined;
  globalThis.fetch = async (url, init) => {
    seen = { url: String(url), init };
    return jsonResponse({ ok: true });
  };
  try {
    const client = new TempoClient({
      TEMPO_API_TOKEN: "token",
      TEMPO_BASE_URL: "https://api.tempo.io/4",
      TEMPO_TIMEOUT_MS: 5000,
      TEMPO_USER_AGENT: "test",
    });
    await client.submitTimesheetForReview({
      accountId: "author-1",
      dateFrom: "2026-11-16",
      reviewerAccountId: "reviewer-1",
    });
    assert.equal(
      seen?.url,
      "https://api.tempo.io/4/timesheet-approvals/user/author-1/submit?from=2026-11-16&to=2026-11-22",
    );
    assert.equal(seen?.init?.method, "POST");
    assert.deepEqual(JSON.parse(String(seen?.init?.body)), {
      comment: "",
      reviewerAccountId: "reviewer-1",
    });
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("credential preflight distinguishes upstream rejection from outages without exposing provider errors", async (t) => {
  const originalFetch = globalThis.fetch;
  try {
    for (const status of [401, 403, 503]) {
      await t.test(String(status), async () => {
        globalThis.fetch = async (_input, init) => {
          assert.equal(init?.method, "GET");
          return jsonResponse({ error: FAKE_API_TOKEN }, status, { "retry-after": "0" });
        };
        await assert.rejects(verifyTempoCredentials(FAKE_API_TOKEN, "https://api.tempo.io/4", config()), (error: unknown) => {
          assert.ok(error instanceof TempoApiError);
          assert.equal(error.status, status);
          assert.ok(!error.message.includes(FAKE_API_TOKEN));
          return true;
        });
      });
    }
    globalThis.fetch = async () => { throw new Error(FAKE_API_TOKEN); };
    await assert.rejects(verifyTempoCredentials(FAKE_API_TOKEN, "https://api.tempo.io/4", config()), (error: unknown) => {
      assert.ok(error instanceof TempoApiError);
      assert.equal(error.status, 503);
      assert.ok(!error.message.includes(FAKE_API_TOKEN));
      return true;
    });
  } finally { globalThis.fetch = originalFetch; }
});
