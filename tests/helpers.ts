import { loadConfig, type TempoConfig } from "../src/config.js";
import type { TempoCredentialSnapshot } from "../src/session.js";

export const NOW = new Date("2026-11-28T00:00:00.000Z");

export const FAKE_API_TOKEN = "fake-tempo-token-0001";

export const BASE_ENV: NodeJS.ProcessEnv = {
  MCP_AUTH_ENABLED: "true",
  MONGODB_URI: "mongodb://127.0.0.1:27017",
  MCP_SESSION_SECRET: "0123456789abcdef0123456789abcdef",
  MCP_BASE_URL: "https://mcp.example.test",
  MCP_ALLOWED_HOSTS: "mcp.example.test",
};

export const IDP_ENV: NodeJS.ProcessEnv = {
  IDP_BASE_URL: "https://idp.example.test",
  IDP_RESOURCE: "https://mcp.example.test/mcp",
  IDP_RESOURCE_ID: "tempo-resource",
  IDP_LOGIN_SECRET: "idp-signing-secret-0123456789abcdef",
};

export function config(overrides: NodeJS.ProcessEnv = {}): TempoConfig {
  return loadConfig({ ...BASE_ENV, ...overrides });
}

export function snapshot(): TempoCredentialSnapshot {
  return {
    apiToken: FAKE_API_TOKEN,
    baseUrl: "https://api.tempo.io/4",
    verifiedAt: NOW.toISOString(),
  };
}

export function connectForm(overrides: Record<string, string> = {}): URLSearchParams {
  return new URLSearchParams({
    apiToken: FAKE_API_TOKEN,
    baseUrl: "https://api.tempo.io/4",
    ...overrides,
  });
}

export function cookieValue(response: Response, name: string): string | undefined {
  const cookie = response.headers.getSetCookie().find((entry) => entry.startsWith(`${name}=`));
  return cookie?.split(";")[0]?.slice(name.length + 1);
}
