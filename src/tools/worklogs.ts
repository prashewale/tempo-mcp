import type { McpServer } from "@modelcontextprotocol/server";
import * as z from "zod/v4";
import { toToolError } from "../errors.js";
import type { TempoClient } from "../tempo-client.js";

const dateSchema = z.string().regex(/^\d{4}-\d{2}-\d{2}$/, "Expected YYYY-MM-DD");

function asText(data: unknown) {
  return {
    content: [{ type: "text" as const, text: JSON.stringify(data, null, 2) }],
  };
}

function asError(error: unknown) {
  const details = toToolError(error);
  return {
    isError: true,
    content: [{ type: "text" as const, text: JSON.stringify({ error: details }, null, 2) }],
  };
}

export function registerTempoTools(server: McpServer, client: TempoClient): void {
  server.registerTool(
    "tempo_list_worklogs",
    {
      description:
        "List Tempo Timesheets worklogs. Use accountId for user-scoped listing, or issueId/from/to filters. Read-only.",
      inputSchema: z.object({
        accountId: z.string().min(1).optional().describe("Tempo/Jira account ID for user-scoped listing"),
        issueId: z.union([z.string().min(1), z.number().int().positive()]).optional().describe("Jira issue ID"),
        from: dateSchema.optional().describe("Start date (YYYY-MM-DD)"),
        to: dateSchema.optional().describe("End date (YYYY-MM-DD)"),
        limit: z.number().int().min(1).max(5000).optional().describe("Max results per page"),
        offset: z.number().int().min(0).optional().describe("Pagination offset"),
      }),
      annotations: { readOnlyHint: true },
    },
    async (args) => {
      try {
        const result = await client.listWorklogs(args);
        return asText(result);
      } catch (error) {
        return asError(error);
      }
    },
  );

  server.registerTool(
    "tempo_get_worklog",
    {
      description: "Get a single Tempo worklog by worklog ID. Read-only.",
      inputSchema: z.object({
        worklogId: z.union([z.string().min(1), z.number().int().positive()]).describe("Tempo worklog ID"),
      }),
      annotations: { readOnlyHint: true },
    },
    async ({ worklogId }) => {
      try {
        const result = await client.getWorklog(worklogId);
        return asText(result);
      } catch (error) {
        return asError(error);
      }
    },
  );

  server.registerTool(
    "tempo_create_worklog",
    {
      description:
        "Create a Tempo worklog. Requires issueId, timeSpentSeconds, and startDate. Mutating operation.",
      inputSchema: z.object({
        issueId: z.union([z.string().min(1), z.number().int().positive()]).describe("Jira issue ID"),
        timeSpentSeconds: z.number().int().positive().describe("Time spent in seconds"),
        startDate: dateSchema.describe("Work date (YYYY-MM-DD)"),
        startTime: z.string().regex(/^\d{2}:\d{2}:\d{2}$/).optional().describe("Start time (HH:MM:SS)"),
        authorAccountId: z.string().min(1).optional().describe("Author Jira account ID"),
        description: z.string().optional().describe("Worklog description"),
        remainingEstimateSeconds: z.number().int().min(0).optional().describe("Remaining estimate in seconds"),
        billableSeconds: z.number().int().min(0).optional().describe("Billable seconds"),
        attributes: z.unknown().optional().describe("Tempo work attribute values, if used by your instance"),
      }),
      annotations: { readOnlyHint: false, destructiveHint: false },
    },
    async (args) => {
      try {
        const result = await client.createWorklog(args);
        return asText(result);
      } catch (error) {
        return asError(error);
      }
    },
  );

  server.registerTool(
    "tempo_update_worklog",
    {
      description:
        "Update an existing Tempo worklog by ID. Provide only fields to change. Mutating operation.",
      inputSchema: z.object({
        worklogId: z.union([z.string().min(1), z.number().int().positive()]).describe("Tempo worklog ID"),
        issueId: z.union([z.string().min(1), z.number().int().positive()]).optional(),
        timeSpentSeconds: z.number().int().positive().optional(),
        startDate: dateSchema.optional(),
        startTime: z.string().regex(/^\d{2}:\d{2}:\d{2}$/).optional(),
        authorAccountId: z.string().min(1).optional(),
        description: z.string().optional(),
        remainingEstimateSeconds: z.number().int().min(0).optional(),
        billableSeconds: z.number().int().min(0).optional(),
        attributes: z.unknown().optional(),
        confirm: z.literal(true).describe("Required confirmation for mutating update"),
      }),
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false },
    },
    async ({ worklogId, confirm: _confirm, ...input }) => {
      try {
        const result = await client.updateWorklog(worklogId, input);
        return asText(result);
      } catch (error) {
        return asError(error);
      }
    },
  );

  server.registerTool(
    "tempo_delete_worklog",
    {
      description: "Delete a Tempo worklog by ID. Destructive mutating operation; requires confirm=true.",
      inputSchema: z.object({
        worklogId: z.union([z.string().min(1), z.number().int().positive()]).describe("Tempo worklog ID"),
        confirm: z.literal(true).describe("Must be true to delete the worklog"),
      }),
      annotations: { readOnlyHint: false, destructiveHint: true },
    },
    async ({ worklogId }) => {
      try {
        const result = await client.deleteWorklog(worklogId);
        return asText(result);
      } catch (error) {
        return asError(error);
      }
    },
  );

  server.registerTool(
    "tempo_get_timesheet_approval",
    {
      description:
        "Get the current Tempo timesheet approval for a user and period. Uses the public Tempo Cloud API (GET /4/timesheet-approvals/user/{accountId}). Read-only.",
      inputSchema: z.object({
        accountId: z.string().min(1).describe("Jira account ID of the timesheet owner"),
        from: dateSchema.describe("Start date of the period (YYYY-MM-DD)"),
        to: dateSchema.optional().describe("End date of the period (YYYY-MM-DD); defaults to from + 6 days"),
      }),
      annotations: { readOnlyHint: true },
    },
    async ({ accountId, from, to }) => {
      try {
        const result = await client.getTimesheetApproval(accountId, from, to);
        return asText(result);
      } catch (error) {
        return asError(error);
      }
    },
  );

  server.registerTool(
    "tempo_submit_timesheet_for_review",
    {
      description:
        "Submit a Tempo timesheet period for review. Uses the public Tempo Cloud API (POST /4/timesheet-approvals/user/{accountId}/submit) and requires confirm=true.",
      inputSchema: z.object({
        accountId: z.string().min(1).describe("Jira account ID of the timesheet owner"),
        dateFrom: dateSchema.describe("Start date of the period (YYYY-MM-DD)"),
        dateTo: dateSchema.optional().describe("End date of the period; defaults to dateFrom + 6 days"),
        reviewerAccountId: z.string().min(1).describe("Jira account ID of the reviewer"),
        comment: z.string().optional().describe("Optional submission comment"),
        confirm: z.literal(true).describe("Must be true to submit the timesheet"),
      }),
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false },
    },
    async ({ confirm: _confirm, ...input }) => {
      try {
        const result = await client.submitTimesheetForReview(input);
        return asText(result);
      } catch (error) {
        return asError(error);
      }
    },
  );
}
