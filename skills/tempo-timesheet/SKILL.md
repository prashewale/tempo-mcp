---
name: tempo-timesheet
description: Fill missing Tempo workdays, submit completed weekly timesheets, and export monthly Logged Time PDFs
---

# Tempo timesheet workflow

Use this skill when the user asks to fill missing workdays, submit a Tempo week, or export a **Logged Time** PDF.

## Tools used

- `tempo_list_worklogs`
- `tempo_create_worklog`
- `tempo_get_timesheet_approval`
- `tempo_submit_timesheet_for_review`
- `tempo_export_logged_time_pdf`
- Jira lookup tools for issue keys, summaries, and activity dates

Supporting details live in:

- [Full workflow](references/workflow.md)
- [PDF export](references/pdf-export.md)

## Non-negotiable rules

1. Determine the range dynamically: start on the day after the most recent Tempo worklog and end on today. Never create worklogs for future dates.
2. A missing day is a weekday with no Tempo worklog. Weekends are not missing.
3. Use `startTime: "09:00:00"` and `timeSpentSeconds: 28800` for each normal 8-hour day.
4. Prefer one relevant ticket per day. Map tickets to days using Jira changelog or worklog activity dates.
5. Always show a plan table first and wait for the user to reply `confirm` before creating worklogs or submitting timesheets.
6. Submit only Mon-Sun weeks whose Sunday is on or before today, whose logged seconds equal the required seconds, and whose status is not `IN_REVIEW` or `APPROVED`.
7. Return PDFs as base64 from the MCP tool, then save them locally in the agent session.

## Short sequence

1. Call `tempo_list_worklogs` for the owner and compute the dynamic range.
2. List missing weekdays and candidate tickets. Show the plan and wait for `confirm`.
3. Create the confirmed worklogs.
4. Re-read worklogs and approval statuses; submit eligible weeks after another `confirm`.
5. Build PDF rows by joining Tempo worklogs with Jira `key` and `summary`, then call `tempo_export_logged_time_pdf` and save the returned base64.

Read [references/workflow.md](references/workflow.md) before executing the full workflow.
