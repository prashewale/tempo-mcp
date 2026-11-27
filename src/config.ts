import * as z from "zod/v4";

const envSchema = z.object({
  TEMPO_API_TOKEN: z.string().min(1, "TEMPO_API_TOKEN is required"),
  TEMPO_BASE_URL: z.string().url().default("https://api.tempo.io/4"),
  TEMPO_APP_BASE_URL: z.string().url().default("https://app.tempo.io/rest/tempo-timesheets/6"),
  TEMPO_TIMEOUT_MS: z.coerce.number().int().positive().default(15000),
  TEMPO_USER_AGENT: z.string().default("tempo-mcp/0.1.0"),
});

export type TempoConfig = z.infer<typeof envSchema>;

export function loadConfig(env: NodeJS.ProcessEnv = process.env): TempoConfig {
  const parsed = envSchema.safeParse(env);
  if (!parsed.success) {
    const issues = parsed.error.issues
      .map((i) => `${i.path.join(".") || "env"}: ${i.message}`)
      .join("; ");
    throw new Error(`Invalid Tempo MCP configuration: ${issues}`);
  }

  // Normalize trailing slash to avoid double-slash joins.
  const base = parsed.data.TEMPO_BASE_URL.replace(/\/+$/, "");
  const appBase = parsed.data.TEMPO_APP_BASE_URL.replace(/\/+$/, "");
  return { ...parsed.data, TEMPO_BASE_URL: base, TEMPO_APP_BASE_URL: appBase };
}
