import type { McpServer } from "@modelcontextprotocol/server";
import * as z from "zod/v4";
import { toToolError } from "../errors.js";
import { renderLoggedTimePdf } from "../logged-time-pdf.js";

const dateSchema = z.string().regex(/^\d{4}-\d{2}-\d{2}$/, "Expected YYYY-MM-DD");

export const exportLoggedTimePdfInputSchema = z.object({
  from: dateSchema.describe("Start date of the report (YYYY-MM-DD)"),
  to: dateSchema.describe("End date of the report (YYYY-MM-DD)"),
  rows: z
    .array(
      z.object({
        date: dateSchema.describe("Work date (YYYY-MM-DD)"),
        issueId: z
          .union([z.string().min(1), z.number().int().positive()])
          .describe("Jira issue ID used to group rows"),
        seconds: z.number().int().min(0).describe("Logged seconds for this date and issue"),
        key: z.string().optional().describe("Jira issue key, for example MJ-604"),
        summary: z.string().optional().describe("Jira issue summary"),
        type: z.string().optional().describe("Jira issue type"),
        description: z.string().optional().describe("Tempo worklog description"),
      }),
    )
    .default([])
    .describe("Tempo worklogs enriched with Jira key and summary"),
  title: z.string().optional().describe("Report title; defaults to Logged Time"),
  user: z.string().optional().describe("Name shown in the range/user line and filename"),
  generatedBy: z.string().optional().describe("Name shown in the generated-by line"),
  generatedAt: z.string().optional().describe("ISO timestamp shown in the generated-by line"),
});

export type ExportLoggedTimePdfArgs = z.infer<typeof exportLoggedTimePdfInputSchema>;

export interface ExportLoggedTimePdfResult {
  fileName: string;
  mimeType: "application/pdf";
  base64: string;
  bytes: number;
  dayCount: number;
  issueCount: number;
  totalSeconds: number;
  totalHours: number;
}

/** Renders the report and returns transport-safe metadata plus base64 PDF bytes. */
export async function exportLoggedTimePdf(args: ExportLoggedTimePdfArgs): Promise<ExportLoggedTimePdfResult> {
  const { rows, ...rest } = args;
  const result = await renderLoggedTimePdf({
    ...rest,
    rows: rows.map((row) => ({ ...row, issueId: String(row.issueId) })),
  });
  return {
    fileName: result.fileName,
    mimeType: "application/pdf",
    base64: result.buffer.toString("base64"),
    bytes: result.buffer.length,
    dayCount: result.dayCount,
    issueCount: result.issueCount,
    totalSeconds: result.totalSeconds,
    totalHours: result.totalSeconds / 3600,
  };
}

function asError(error: unknown) {
  const details = toToolError(error);
  return {
    isError: true as const,
    content: [{ type: "text" as const, text: JSON.stringify({ error: details }, null, 2) }],
  };
}

export function registerPdfTools(server: McpServer): void {
  server.registerTool(
    "tempo_export_logged_time_pdf",
    {
      description:
        "Render a Tempo Logged Time PDF from worklog rows enriched with Jira key and summary. Returns the PDF as base64 because the MCP server cannot write to the client's local disk. Read-only.",
      inputSchema: exportLoggedTimePdfInputSchema,
      annotations: { readOnlyHint: true, idempotentHint: true },
    },
    async (args) => {
      try {
        const result = await exportLoggedTimePdf(args);
        return {
          content: [{ type: "text" as const, text: JSON.stringify(result, null, 2) }],
        };
      } catch (error) {
        return asError(error);
      }
    },
  );
}
