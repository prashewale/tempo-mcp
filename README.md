# tempo-mcp

MCP server for **Tempo Timesheets** (Tempo REST API v4). It exposes read/write worklog tools, a Logged Time PDF tool, and MCP-served skills over stdio or HTTP.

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
| `tempo_export_logged_time_pdf` | read | Render a Logged Time PDF from worklog rows and return base64 + metadata |

> Write tools are mutating. `tempo_update_worklog`, `tempo_delete_worklog`, and `tempo_submit_timesheet_for_review` require `confirm: true` as an explicit safety guard.

## Requirements

- Node.js 20+
- MongoDB for authenticated HTTP mode (the default)
- A Tempo API token supplied by each user through `/login`, or a local token only for single-operator stdio mode

## Setup

```powershell
cd tempo-mcp
npm install
Copy-Item .env.example .env
# Edit .env and set MONGODB_URI and MCP_SESSION_SECRET
npm run build
```

## Configuration

| Variable | Required | Default | Description |
|---|---:|---|---|
| `MCP_AUTH_ENABLED` | no | `true` | Per-user browser/OAuth sessions; when `false`, local single-operator mode requires `TEMPO_API_TOKEN` |
| `MONGODB_URI` | auth mode | - | Mongo connection string for encrypted sessions and tokens |
| `MONGODB_DB` | no | `tempo_mcp` | Mongo database name |
| `MCP_SESSION_SECRET` | auth mode | - | At least 32 characters; signs cookies and derives the encryption key |
| `MCP_ENCRYPTION_KEY` | no | derived | Optional 32-byte base64url AES-GCM key override |
| `MCP_BASE_URL` | no | request origin | Public MCP base URL used in OAuth metadata |
| `MCP_SESSION_TTL_HOURS` | no | `8` | Browser cookie lifetime only; provider credentials do not expire automatically |
| `MCP_TOKEN_TTL_HOURS` | no | `8` | Local MCP bearer token lifetime |
| `MCP_REFRESH_TOKEN_TTL_HOURS` | no | `1440` | Local OAuth refresh-token lifetime, independent of browser expiry |
| `MCP_ALLOWED_HOSTS` / `MCP_ALLOWED_ORIGINS` | no | - | Exact allowlists; wildcards are rejected |
| `IDP_BASE_URL` | no | - | Enables central IdP pairing; requires `IDP_RESOURCE`. Assertions use public JWKS, not `IDP_LOGIN_SECRET` |
| `IDP_RESOURCE` | with IdP | - | OAuth resource identifier for this MCP |
| `IDP_RESOURCE_ID` | no | - | Expected IdP resource id in login requests |
| `TEMPO_BASE_URL` | no | `https://api.tempo.io/4` | Tempo REST API base URL |
| `TEMPO_TIMEOUT_MS` | no | `15000` | Request timeout (ms) |
| `TEMPO_USER_AGENT` | no | `tempo-mcp/0.1.0` | HTTP User-Agent |
| `TEMPO_ALLOWED_HOSTS` | no | - | Exact allowlist for user-supplied Tempo base URLs |
| `TEMPO_ENABLE_WRITE_TOOLS` | no | `false` | Exposes write tools only with the `tempo:write` scope |
| `TEMPO_ENABLE_DESTRUCTIVE_OPERATIONS` | no | `false` | Exposes `tempo_delete_worklog` only with `tempo:destructive` |
| `TEMPO_ENABLE_SUBMIT` | no | `false` | Exposes timesheet submission only with `tempo:destructive` |
| `TEMPO_API_TOKEN` | local mode only | - | Process fallback token; ignored in auth mode |

Secrets must be provided through environment variables or secret indirection; do not commit tokens. Provider tokens are encrypted in Mongo, decrypted only inside a request, and never returned by MCP tools.

## Authenticated HTTP mode

Deploy the Vercel handlers with `vercel.json` rewrites. Users connect at `/login`, which accepts only a Tempo API token and optional base URL; `/connected` returns a copy-once MCP bearer token. Additional endpoints: `/connect`, `/logout`, `/tokens`, `/tokens/revoke`, `/idp/login`, and the OAuth metadata, registration, authorization, token, and refresh endpoints.

401 responses advertise only `resource_metadata` via `WWW-Authenticate`; they do not link to a browser login page. When an IdP is configured, its ES256 access tokens must target `IDP_RESOURCE` and map to a verified local session before any provider call is made.

### Persistent provider connections

Verified Tempo API tokens remain AES-GCM encrypted in `tempo_mcp_sessions` until
explicit deactivation or deletion. Provider records have `lifetime: "persistent"`
and no expiry; browser-cookie expiry does not remove or deactivate them. Local
MCP access/refresh tokens, IdP tokens, authorization codes and browser cookies
still expire. Keep encryption/signing secrets stable and protect database access:
encrypted provider credentials are now retained indefinitely.

Tempo accepts a user-supplied API token, not a renewable password grant. If Tempo
itself expires or revokes that token, connect a replacement at `/login`. This
server cannot extend the upstream token's lifetime. OAuth code/refresh preflights
verify credentials with a read-only request; failures do not consume the grant.
Rejected credentials return `invalid_grant` with reconnection guidance; temporary
provider outages return HTTP 503 `temporarily_unavailable`. No new retry behavior
is added to worklog or timesheet mutations.

The compatible central IdP receives short-lived provider assertions with
`sessionLifetime: "persistent"` and `sessionExpiresAt: null`. It checks current
provider status on issuance/introspection. `POST /idp/session` accepts JSON
`{ "assertion": "<IdP-signed ES256 JWT>" }` with:

- `typ: "idp_provider_session_request"`, trusted issuer and exact endpoint audience.
- `resourceId`, owner `sub`, immutable provider `sid`, unique `jti`, `iat`, `nbf`, `exp`.
- `action: "status" | "deactivate" | "delete"`; optional boolean `renew` verifies
  the API token on status preflight, rather than minting a new Tempo token.

Success returns `{ "active": true|false, "sessionLifetime": "persistent" }`;
invalid commands return 403, upstream rejection returns 403 with
`reason: "provider_reauthentication_required"`, and outages return 503. Only the
trusted IdP's signed, resource/owner-bound commands can manage these records;
ordinary end-user bearer tokens cannot. Owners deactivate or delete via the
central IdP's authenticated, CSRF-protected `/account` forms. Deactivation retains
the encrypted record; deletion removes it. Both block access and further refresh.
Reconnect creates a new session and cannot reactivate the old session ID.
Already-running upstream calls cannot be recalled.

### Upgrade and migration (explicit approval required)

Stop all old Tempo instances first: old code recreates the provider TTL index.
Build the upgraded Tempo and central IdP code. Preview the narrowly scoped migration:

```powershell
npm run build
npm run migrate:provider-sessions -- --dry-run
# Only after database-owner approval and reviewing a backup/preview:
npm run migrate:provider-sessions -- --apply --confirm
```

The script reads `.env`, prints counts only, drops only the known provider
`session_ttl` index and removes provider expiry fields. It preserves revocation,
encrypted credentials and all OAuth TTL indexes, and is safe to repeat. Startup
fails closed if a provider TTL index remains; it never silently migrates a live DB.

In `central-idp`, migrate only the exact configured Tempo resource ID:

```powershell
npm run migrate:provider-links -- --resource=tempo-mcp --dry-run
# Only with separate approval after upgrading/migrating Tempo:
npm run migrate:provider-links -- --resource=tempo-mcp --apply --confirm
```

Replace `tempo-mcp` with the real resource ID (including any local resource suffix).
Deploy compatible provider/IdP versions together after approved migrations; do
not roll back to TTL-creating code. Already-deleted sessions require a fresh
provider connection and client authorization; expired OAuth credentials stay expired.

## Local stdio mode

```powershell
$env:MCP_AUTH_ENABLED="false"
$env:TEMPO_API_TOKEN="..."
npm start
```

The server uses stdio transport and is intended to be launched by an MCP client. In this mode the process-wide token is the only credential source; it is never used for authenticated HTTP requests.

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
          "MCP_AUTH_ENABLED": "false",
          "TEMPO_API_TOKEN": "{env:TEMPO_API_TOKEN}"
        }
      }
    }
  }
}
```

Confirm the exact local MCP config shape against your current OpenCode V2 docs before applying.

## Monthly "Logged Time" PDF export

`tempo_export_logged_time_pdf` reproduces the Tempo **Logged Time** grid: a work-item row per issue, a column per calendar day, per-day hours, and a bold total row. It replaces the former local CLI.

Input:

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

`rows` are Tempo worklogs enriched with Jira `key` and `summary`. Build them in the agent session by combining `tempo_list_worklogs` with Jira lookup (`id in (...)` JQL). The deployed server cannot write to the client's disk, so the tool returns:

```json
{
  "fileName": "Pravin_Shewale_Timesheet_Nov_2026.pdf",
  "mimeType": "application/pdf",
  "base64": "...",
  "bytes": 12345,
  "dayCount": 30,
  "issueCount": 19,
  "totalSeconds": 604800,
  "totalHours": 168
}
```

The agent decodes `base64` and saves it locally. No Jira credentials are added to the MCP server.

## Skills over MCP

The server implements the `io.modelcontextprotocol/skills` extension (SEP-2640) using the SDK's `SkillsExtension`:

- `skills/list` returns skill entries with frontmatter and complete file manifests.
- `skills/get` returns one entry by `SKILL.md` URI.
- `resources/read` serves each skill file under `skill://<skill>/<file>`.
- `skill://index.json` is an additional lightweight discovery catalog with `name`, `description`, and `uri`.

Current skills:

| Skill | URI |
|---|---|
| `tempo-timesheet` | `skill://tempo-timesheet/SKILL.md` |

Source files live under `skills/`. `npm run generate:skills` embeds them into `src/generated/skill-files.ts` so the deployed function can serve them without runtime filesystem access. `npm run build` runs generation automatically.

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
