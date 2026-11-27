import assert from "node:assert/strict";
import test from "node:test";
import { renderLoggedTimePdf } from "../src/logged-time-pdf.js";

test("renderLoggedTimePdf builds a single-page grid with grouped issues", async () => {
  const result = await renderLoggedTimePdf({
    from: "2026-11-01",
    to: "2026-11-03",
    generatedBy: "Test User",
    user: "Test User",
    rows: [
      { date: "2026-11-02", issueId: "1", key: "ABC-1", summary: "First issue", seconds: 28800 },
      { date: "2026-11-03", issueId: "1", key: "ABC-1", summary: "First issue", seconds: 14400 },
      { date: "2026-11-03", issueId: "2", key: "ABC-2", summary: "Second issue", seconds: 14400 },
    ],
  });

  assert.equal(result.buffer.subarray(0, 5).toString(), "%PDF-");
  assert.equal(result.dayCount, 3);
  assert.equal(result.issueCount, 2);
  assert.equal(result.totalSeconds, 57600);
  assert.equal(result.fileName, "Test_User_Timesheet_Nov_2026.pdf");
});

test("renderLoggedTimePdf rejects an invalid range", async () => {
  await assert.rejects(
    renderLoggedTimePdf({
      from: "2026-11-30",
      to: "2026-11-01",
      rows: [],
    }),
    /from must be on or before to/,
  );
});
