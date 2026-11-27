# Full Tempo timesheet workflow

## Known defaults for this setup

These are convenient defaults, not hard-coded tool requirements.

| Value | ID |
|---|---|
| Timesheet owner accountId | `712020:4b7908a3-6a0f-45b2-b00c-a298c92550ee` |
| Reviewer accountId | `61cb407f326554006ca109cd` |
| Jira cloudId | `8b6a4f97-ad45-44a3-9e50-2455a6b95e19` |
| Jira site | `https://guitarcenter.atlassian.net` |
| Leave issue | `ITTIMETRAC-188`, issueId `370564`, 8h |
| Normal worklog | `startTime=09:00:00`, `timeSpentSeconds=28800` |

## 1. Discover the live range

1. Call `tempo_list_worklogs` with the owner `accountId` and a wide `from`/`to` that includes the current year through today.
2. Let `lastLoggedDate` be the maximum `startDate` in the returned worklogs.
3. Set `from = lastLoggedDate + 1 day` and `to = today` (UTC).
4. If there are no worklogs, ask the user for the starting date. Never assume a future end date.

Enumerate all calendar days in `[from, to]`. A day is missing when:

- it is Monday-Friday, and
- no Tempo worklog exists for the owner on that date.

Project weekends and explicitly logged leave (for example the 8h leave issue) are not missing.

## 2. Choose tickets

For each missing day:

1. Search Jira for issues with changelog or worklog activity on that date.
2. Prefer an issue with a direct activity match on the same date.
3. If several issues match, prefer the most recently active one and explain the choice in the plan.
4. If no relevant issue can be inferred, ask the user for that day's ticket.

Do not guess arbitrary tickets just to fill a day.

## 3. Present the plan and wait

Show a table with:

| Date | Weekday | Issue | Summary | Hours | Reason |
|---|---|---|---|---:|---|

Then ask for `confirm`. Do not call `tempo_create_worklog` before the user confirms.

## 4. Create worklogs

For each confirmed row call `tempo_create_worklog` with:

```json
{
  "issueId": "<jira issue id>",
  "startDate": "YYYY-MM-DD",
  "startTime": "09:00:00",
  "timeSpentSeconds": 28800,
  "authorAccountId": "<owner accountId>",
  "description": "<optional concise description>"
}
```

After creation, re-list worklogs and verify:

- `missing: []`
- every affected weekday has `timeSpentSeconds === 28800`
- `startTime === "09:00:00"`

## 5. Submit completed weeks

For every Mon-Sun week in the range:

1. Skip the week if its Sunday is after today.
2. Compute `requiredSeconds = workingDaysInWeek * 28800`.
3. Sum the owner's `timeSpentSeconds` for the week. Skip if the sum is not exactly `requiredSeconds`.
4. Call `tempo_get_timesheet_approval` for the week. Skip if status is `IN_REVIEW` or `APPROVED`.
5. Show the submission plan and wait for `confirm`.
6. Call `tempo_submit_timesheet_for_review` with `dateFrom`, optional `dateTo`, `reviewerAccountId`, and `confirm: true`.

Verify with `tempo_get_timesheet_approval` that status is `IN_REVIEW` and the reviewer is correct.

## 6. Export the monthly PDF

See [pdf-export.md](pdf-export.md).
