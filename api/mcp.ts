import { createMcpHandler } from "@modelcontextprotocol/server";
import { authenticateBearer, authenticateIdpBearer, toAuthInfo } from "../src/auth/context.js";
import { getAuthRuntime } from "../src/auth/runtime.js";
import { loadConfig, toPerUserConfig, type TempoScope } from "../src/config.js";
import {
  hostValidationError,
  jsonResponse,
  preflightResponse,
  publicBaseUrl,
  unauthorizedResponse,
  withSecurityHeaders,
} from "../src/http/security.js";
import { createTempoServer } from "../src/server-factory.js";
import { TempoClient } from "../src/tempo-client.js";

interface AuthExtra {
  userId: string;
  sessionId: string;
}

const handler = createMcpHandler(async (ctx) => {
  const runtime = getAuthRuntime();
  if (!runtime) throw new Error("MCP authentication is not configured.");
  await runtime.ready;

  const request = ctx.requestInfo ?? new Request("http://localhost/");
  const loginUrl = `${publicBaseUrl(request, runtime.config)}/login`;
  const extra = ctx.authInfo?.extra as AuthExtra | undefined;
  if (!extra?.sessionId) throw new Error("A verified Tempo session is required.");

  const session = await runtime.store.getSession(extra.sessionId);
  if (!session || session.status !== "verified" || session.expiresAt.getTime() <= Date.now()) {
    throw new Error("The Tempo session is no longer valid. Reconnect at " + loginUrl + ".");
  }

  const scopes = new Set<TempoScope>();
  for (const value of ctx.authInfo?.scopes ?? []) scopes.add(value as TempoScope);
  scopes.add("mcp:tools");

  // Isolate each request to the caller's decrypted credentials. The
  // process-wide TEMPO_API_TOKEN fallback is never used in authenticated mode.
  const perUserConfig = toPerUserConfig(runtime.config, session.snapshot);
  const client = new TempoClient(perUserConfig);
  return createTempoServer(perUserConfig, client, scopes, {
    serverInstructions:
      "Per-user Tempo Timesheets MCP. Provider credentials are scoped to this session and never returned by tools. " +
      "Write and destructive tools are disabled unless the matching TEMPO_ENABLE_* gates are on and the caller has the matching tempo scope. " +
      "Read-only skill documentation is available as MCP resources under skill://. " +
      `If access fails, open ${loginUrl} in a browser to connect a Tempo API token and copy your bearer token.`,
  });
});

async function serve(request: Request): Promise<Response> {
  const runtime = getAuthRuntime();
  if (!runtime) {
    return withSecurityHeaders(
      jsonResponse(
        { error: "unavailable", error_description: "MCP_AUTH_ENABLED must be true." },
        503,
      ),
      request,
      loadConfig(process.env),
    );
  }

  const config = runtime.config;
  const hostError = hostValidationError(request, config);
  if (hostError) return withSecurityHeaders(hostError, request, config);

  await runtime.ready;
  const user =
    (await authenticateBearer(request, runtime.store)) ??
    (await authenticateIdpBearer(request, config, runtime.store));
  if (!user) return withSecurityHeaders(unauthorizedResponse(request, config), request, config);

  const response = await handler.fetch(request, { authInfo: toAuthInfo(user) });
  return withSecurityHeaders(response, request, config);
}

export async function GET(request: Request): Promise<Response> {
  return serve(request);
}

export async function POST(request: Request): Promise<Response> {
  return serve(request);
}

export async function DELETE(request: Request): Promise<Response> {
  return serve(request);
}

export async function OPTIONS(request: Request): Promise<Response> {
  const runtime = getAuthRuntime();
  if (!runtime) return new Response(null, { status: 204 });
  const hostError = hostValidationError(request, runtime.config);
  if (hostError) return withSecurityHeaders(hostError, request, runtime.config);
  return preflightResponse(request, runtime.config);
}
