# tempo-mcp

MCP server for **Tempo Timesheets** (Tempo REST API v4). It exposes read and write worklog tools over stdio for use with OpenCode or any MCP-compatible client.

## Tools

| Tool | Kind | Description |
|---|---|---|
| `tempo_list_worklogs` | read | List worklogs by `accountId`, `issueId`, `from`, `to`, `limit`, `offset` |
| `tempo_get_worklog` | read | Get a worklog by `worklogId` |
| `tempo_create_worklog` | write | Create a worklog (`issueId`, `timeSpentSeconds`, `startDate`, ...) |
| `tempo_update_worklog` | write | Update a worklog by `worklogId`; requires `confirm=true` |
| `tempo_delete_worklog` | destructive | Delete a worklog by `worklogId`; requires `confirm=true` |
| `tempo_get_timesheet_approval` | read | Get timesheet approval status for a user and period (`accountId`, `from`, `to`) |
| `tempo_submit_timesheet_for_review` | write | Submit a timesheet period (`accountId`, `dateFrom`, `dateTo`, `reviewerAccountId`); requires `confirm=true` |

> Write tools are mutating. `tempo_update_worklog`, `tempo_delete_worklog`, and `tempo_submit_timesheet_for_review` require `confirm: true` as an explicit safety guard.

## Requirements

- Node.js 20+
- A Tempo API token with worklog read/write permissions as needed

## Setup

```powershell
cd tempo-mcp
npm install
Copy-Item .env.example .env
# Edit .env and set TEMPO_API_TOKEN
npm run build
```

## Configuration

| Variable | Required | Default | Description |
|---|---:|---|---|
| `TEMPO_API_TOKEN` | yes | - | Tempo API Bearer token |
| `TEMPO_BASE_URL` | no | `https://api.tempo.io/4` | Tempo REST API base URL |
| `TEMPO_TIMEOUT_MS` | no | `15000` | Request timeout (ms) |
| `TEMPO_USER_AGENT` | no | `tempo-mcp/0.1.0` | HTTP User-Agent |

Secrets must be provided through environment variables or secret indirection; do not commit tokens.

## Run

```powershell
$env:TEMPO_API_TOKEN="..."
npm start
```

The server uses stdio transport and is intended to be launched by an MCP client.

## OpenCode configuration

Add a local MCP server entry (adjust path/config location as needed):

```jsonc
{
  "mcp": {
    "servers": {
      "tempo": {
        "type": "local",
        "command": ["node", "C:/Users/OrCon/source/repos/static/tempo-mcp/dist/src/index.js"],
        "environment": {
          "TEMPO_API_TOKEN": "{env:TEMPO_API_TOKEN}"
        }
      }
    }
  }
}
```

Confirm the exact local MCP config shape against your current OpenCode V2 docs before applying.

## Monthly "Logged Time" PDF export

The repo includes a local generator that reproduces the Tempo **Logged Time** grid: a work-item row per issue, a column per calendar day, per-day hours, and a bold total row.

```powershell
npm run build
npm run export-pdf -- input.json output.pdf
```

`input.json`:

```json
{
  "from": "2026-11-01",
  "to": "2026-11-30",
  "user": "Pravin Shewale",
  "generatedBy": "Pravin Shewale",
  "generatedAt": "2026-11-27T18:00:00Z",
  "rows": [
    {
      "date": "2026-11-02",
      "issueId": "335344",
      "key": "MJ-604",
      "summary": "Repair Tracker Changes",
      "seconds": 28800
    }
  ]
}
```

`rows` are Tempo worklogs enriched with Jira `key` and `summary`. Build them in the agent session by combining `tempo_list_worklogs` with a Jira lookup (`id in (...)` JQL), then run the CLI and save the PDF locally. The generator is local-only: no Jira credentials are added to the deployed MCP server.

## Development

```powershell
npm run typecheck
npm run build
npm test
```

## Notes

- This server targets Tempo Timesheets REST API v4. Confirm endpoint/field semantics against official Tempo docs for your Tempo deployment.
- `tempo_list_worklogs` uses `/worklogs/user/{accountId}` when `accountId` is provided; otherwise it queries `/worklogs`.
- Timesheet approvals use the public Tempo Cloud endpoints under `/4/timesheet-approvals` (not the browser-only `/rest/tempo-timesheets/6` endpoint).
- `tempo_submit_timesheet_for_review` posts to `/4/timesheet-approvals/user/{accountId}/submit?from=...&to=...`; `dateTo` defaults to `dateFrom + 6 days`.
- API errors are redacted to avoid leaking tokens.
