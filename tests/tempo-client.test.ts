import test from "node:test";
import assert from "node:assert/strict";
import { TempoClient } from "../src/tempo-client.js";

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
      TEMPO_APP_BASE_URL: "https://app.tempo.io/rest/tempo-timesheets/6",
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
      TEMPO_APP_BASE_URL: "https://app.tempo.io/rest/tempo-timesheets/6",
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
      TEMPO_APP_BASE_URL: "https://app.tempo.io/rest/tempo-timesheets/6",
      TEMPO_TIMEOUT_MS: 5000,
      TEMPO_USER_AGENT: "test",
    });
    const result = await client.deleteWorklog(321);
    assert.deepEqual(result, { deleted: true, worklogId: "321" });
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("submitTimesheetForReview posts to the Tempo approval endpoint", async () => {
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
      TEMPO_APP_BASE_URL: "https://app.tempo.io/rest/tempo-timesheets/6",
      TEMPO_TIMEOUT_MS: 5000,
      TEMPO_USER_AGENT: "test",
    });
    await client.submitTimesheetForReview({
      accountId: "author-1",
      dateFrom: "2026-11-09",
      reviewerId: "reviewer-1",
    });
    assert.equal(seen?.url, "https://app.tempo.io/rest/tempo-timesheets/6/timesheet-approval");
    assert.equal(seen?.init?.method, "POST");
    assert.deepEqual(JSON.parse(String(seen?.init?.body)), {
      accountId: "author-1",
      period: { dateFrom: "2026-11-09" },
      action: { name: "submit", comment: "", reviewerId: "reviewer-1" },
      selectedApprovers: [],
    });
  } finally {
    globalThis.fetch = originalFetch;
  }
});
