# Monthly Logged Time PDF export

Use `tempo_export_logged_time_pdf` instead of a local CLI. The deployed MCP server cannot write to the user's disk, so the tool returns the PDF as base64 plus metadata. The agent saves it locally.

## Build the rows

1. Call `tempo_list_worklogs` for the owner and month range.
2. Resolve numeric Tempo issue IDs to Jira `key` and `summary` with JQL such as `id in (1001, 1002)` and fields `key, summary, issuetype`.
3. Build one row per worklog:

```json
{
  "date": "2026-11-02",
  "issueId": "335344",
  "key": "MJ-604",
  "summary": "Repair Tracker Changes",
  "seconds": 28800,
  "type": "Task",
  "description": "optional Tempo description"
}
```

If Jira metadata is unavailable, use the Tempo worklog's issue key and description as fallbacks.

## Call the tool

```json
{
  "from": "2026-11-01",
  "to": "2026-11-30",
  "user": "Pravin Shewale",
  "generatedBy": "Pravin Shewale",
  "generatedAt": "2026-11-27T18:00:00Z",
  "rows": []
}
```

The tool returns JSON containing:

- `fileName`, for example `Pravin_Shewale_Timesheet_Nov_2026.pdf`
- `mimeType`: `application/pdf`
- `base64`: the raw PDF bytes
- `bytes`
- `dayCount`
- `issueCount`
- `totalSeconds`
- `totalHours`

## Save locally

In the agent session, write the decoded bytes to the suggested filename. For example in PowerShell:

```powershell
[IO.File]::WriteAllBytes(
  "C:\Users\OrCon\Downloads\Pravin_Shewale_Timesheet_Nov_2026.pdf",
  [Convert]::FromBase64String($result.base64)
)
```

Do not print the full base64 string to the user. Report the saved path, day count, issue count, and total hours instead.

## PDF contract

The generated PDF reproduces Tempo's **Logged Time** grid:

- Title: `Logged Time`
- Generated-by line and range/user line
- Columns: `Work Item | Key | Logged | <day number + weekday>`
- One grouped row per issue with per-day hours
- Bold `Total` row
- Colors `#172b4d` and `#dfe1e6`
- Arial/Helvetica-compatible standard fonts

The renderer normalizes non-ASCII punctuation so standard PDF fonts encode reliably.
