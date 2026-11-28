import * as z from "zod/v4";
import type { TempoCredentialSnapshot } from "./session.js";

function booleanFlag(defaultValue: boolean) {
  return z
    .union([z.boolean(), z.string()])
    .transform((value) =>
      typeof value === "boolean"
        ? value
        : defaultValue
          ? !["false", "0", "no", "off"].includes(value.trim().toLowerCase())
          : ["true", "1", "yes", "on"].includes(value.trim().toLowerCase()),
    )
    .default(defaultValue);
}

const disabledFlag = booleanFlag(false);

const envSchema = z.object({
  // Provider settings. The API token is only permitted as a fallback for the
  // local, single-operator (MCP_AUTH_ENABLED=false) deployment.
  TEMPO_API_TOKEN: z.string().min(1).optional(),
  TEMPO_BASE_URL: z.string().url().default("https://api.tempo.io/4"),
  TEMPO_TIMEOUT_MS: z.coerce.number().int().positive().default(15000),
  TEMPO_USER_AGENT: z.string().default("tempo-mcp/0.1.0"),

  MCP_AUTH_ENABLED: booleanFlag(true),
  MONGODB_URI: z.string().optional(),
  MONGODB_DB: z.string().min(1).default("tempo_mcp"),
  MCP_SESSION_SECRET: z.string().optional(),
  MCP_ENCRYPTION_KEY: z.string().optional(),
  MCP_BASE_URL: z.string().url().optional(),
  MCP_SESSION_TTL_HOURS: z.coerce.number().int().positive().default(8),
  MCP_TOKEN_TTL_HOURS: z.coerce.number().int().positive().default(8),
  MCP_ALLOWED_HOSTS: z.string().optional(),
  MCP_ALLOWED_ORIGINS: z.string().optional(),

  // Central IdP integration. Protected-resource metadata advertises the IdP
  // and IdP-issued bearer tokens are validated as JWTs for the exact resource.
  IDP_BASE_URL: z.string().url().optional(),
  IDP_RESOURCE: z.string().url().optional(),
  IDP_RESOURCE_ID: z.string().min(1).optional(),
  IDP_LOGIN_SECRET: z.string().optional(),
  IDP_JWKS_CACHE_MS: z.coerce.number().int().positive().max(3_600_000).default(300_000),

  // Safety gates. All write and destructive surfaces are off by default.
  TEMPO_ENABLE_WRITE_TOOLS: disabledFlag,
  TEMPO_ENABLE_DESTRUCTIVE_OPERATIONS: disabledFlag,
  TEMPO_ENABLE_SUBMIT: disabledFlag,
  TEMPO_ALLOWED_HOSTS: z.string().optional(),
});

export type TempoConfig = z.infer<typeof envSchema>;

export type TempoScope = "mcp:tools" | "tempo:read" | "tempo:write" | "tempo:destructive";

export const DEFAULT_SCOPES: TempoScope[] = ["mcp:tools", "tempo:read"];

export function loadConfig(env: NodeJS.ProcessEnv = process.env): TempoConfig {
  const parsed = envSchema.safeParse(env);
  if (!parsed.success) {
    const issues = parsed.error.issues
      .map((issue) => `${issue.path.join(".") || "env"}: ${issue.message}`)
      .join("; ");
    throw new Error(`Invalid Tempo MCP configuration: ${issues}`);
  }

  const config: TempoConfig = {
    ...parsed.data,
    TEMPO_BASE_URL: parsed.data.TEMPO_BASE_URL.replace(/\/+$/, ""),
    MCP_BASE_URL: parsed.data.MCP_BASE_URL?.replace(/\/+$/, ""),
    IDP_BASE_URL: parsed.data.IDP_BASE_URL?.replace(/\/+$/, ""),
    IDP_RESOURCE: parsed.data.IDP_RESOURCE?.replace(/\/+$/, ""),
  };

  if (!config.MCP_AUTH_ENABLED) {
    // stdio/single-operator mode has no browser connection flow.
    if (!config.TEMPO_API_TOKEN) {
      throw new Error(
        "Invalid Tempo MCP configuration: TEMPO_API_TOKEN is required when MCP_AUTH_ENABLED=false.",
      );
    }
    return config;
  }

  if (!config.MONGODB_URI) {
    throw new Error("Invalid Tempo MCP configuration: MONGODB_URI is required when MCP_AUTH_ENABLED=true.");
  }
  if (!config.MCP_SESSION_SECRET || config.MCP_SESSION_SECRET.length < 32) {
    throw new Error(
      "Invalid Tempo MCP configuration: MCP_SESSION_SECRET must be at least 32 characters when MCP_AUTH_ENABLED=true.",
    );
  }
  if (parseList(config.MCP_ALLOWED_HOSTS).includes("*")) {
    throw new Error("Invalid Tempo MCP configuration: MCP_ALLOWED_HOSTS does not permit wildcard entries.");
  }
  if (parseList(config.MCP_ALLOWED_ORIGINS).includes("*")) {
    throw new Error("Invalid Tempo MCP configuration: MCP_ALLOWED_ORIGINS does not permit wildcard entries.");
  }
  if (parseList(config.TEMPO_ALLOWED_HOSTS).includes("*")) {
    throw new Error("Invalid Tempo MCP configuration: TEMPO_ALLOWED_HOSTS does not permit wildcard entries.");
  }
  if (Boolean(config.IDP_BASE_URL) !== Boolean(config.IDP_LOGIN_SECRET)) {
    throw new Error(
      "Invalid Tempo MCP configuration: IDP_BASE_URL and IDP_LOGIN_SECRET must be configured together.",
    );
  }
  if (config.IDP_LOGIN_SECRET && config.IDP_LOGIN_SECRET.length < 32) {
    throw new Error("Invalid Tempo MCP configuration: IDP_LOGIN_SECRET must be at least 32 characters.");
  }
  if (config.IDP_BASE_URL && !config.IDP_RESOURCE) {
    throw new Error("Invalid Tempo MCP configuration: IDP_RESOURCE is required when IDP_BASE_URL is set.");
  }

  return config;
}

/** Scopes advertised to MCP clients. Mutating scopes only appear when their gate is on. */
export function supportedScopes(config: TempoConfig): TempoScope[] {
  const scopes: TempoScope[] = ["mcp:tools", "tempo:read"];
  if (config.TEMPO_ENABLE_WRITE_TOOLS) scopes.push("tempo:write");
  if (config.TEMPO_ENABLE_DESTRUCTIVE_OPERATIONS || config.TEMPO_ENABLE_SUBMIT) {
    scopes.push("tempo:destructive");
  }
  return scopes;
}

/** Never grant a scope whose server-side gate is disabled. */
export function normalizeRequestedScopes(config: TempoConfig, requested: string | undefined): TempoScope[] {
  const supported = new Set<TempoScope>(supportedScopes(config));
  const scopes = new Set<TempoScope>(DEFAULT_SCOPES);
  if (requested) {
    for (const value of requested.split(/\s+/)) {
      if (supported.has(value as TempoScope)) scopes.add(value as TempoScope);
    }
  }
  return [...scopes];
}

/**
 * Builds an isolated config for one authenticated user. The process-wide
 * fallback token is deliberately removed; provider values come only from the
 * decrypted session snapshot held in memory for this request.
 */
export function toPerUserConfig(config: TempoConfig, snapshot: TempoCredentialSnapshot): TempoConfig {
  return {
    ...config,
    TEMPO_API_TOKEN: snapshot.apiToken,
    TEMPO_BASE_URL: snapshot.baseUrl.replace(/\/+$/, ""),
  };
}

export function parseList(value: string | undefined): string[] {
  if (!value) return [];
  return value
    .split(/[;,]/)
    .map((entry) => entry.trim())
    .filter(Boolean);
}
