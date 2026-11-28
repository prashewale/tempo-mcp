import { parseList, type TempoConfig } from "../config.js";

const SECURITY_HEADERS: Record<string, string> = {
  "Cache-Control": "no-store",
  // Chrome enforces form-action across redirects. OAuth form posts must be
  // able to redirect to the IdP and then to the registered client callback.
  "Content-Security-Policy": "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; style-src 'unsafe-inline'",
  "Referrer-Policy": "no-referrer",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
};

export function publicBaseUrl(request: Request, config: TempoConfig): string {
  if (config.MCP_BASE_URL) return config.MCP_BASE_URL;
  try {
    return new URL(request.url).origin;
  } catch {
    return "/";
  }
}

export function hostValidationError(request: Request, config: TempoConfig): Response | undefined {
  const allowed = parseList(config.MCP_ALLOWED_HOSTS).map((host) => host.toLowerCase());
  if (allowed.length === 0) return undefined;

  let host: string;
  try {
    host = new URL(request.url).host.toLowerCase();
  } catch {
    return jsonResponse({ error: "invalid_request" }, 400);
  }
  if (!allowed.includes(host)) return jsonResponse({ error: "host_not_allowed" }, 403);
  return undefined;
}

/** 401 challenges point only to protected-resource metadata, never to a browser login page. */
export function unauthorizedResponse(request: Request, config: TempoConfig): Response {
  const baseUrl = publicBaseUrl(request, config);
  const response = jsonResponse(
    {
      error: "unauthorized",
      error_description: "A valid MCP bearer token is required. Use the OAuth flow advertised by the protected-resource metadata.",
    },
    401,
  );
  let resourcePath = "";
  try {
    resourcePath = new URL(request.url).pathname.replace(/\/+$/, "");
  } catch {
    resourcePath = "";
  }
  response.headers.set(
    "WWW-Authenticate",
    `Bearer realm="tempo-mcp", error="invalid_token", resource_metadata="${baseUrl}/.well-known/oauth-protected-resource${resourcePath}"`,
  );
  return response;
}

export function notFoundResponse(): Response {
  return jsonResponse({ error: "not_found" }, 404);
}

export function methodNotAllowedResponse(): Response {
  return jsonResponse({ error: "method_not_allowed" }, 405);
}

export function preflightResponse(request: Request, config: TempoConfig): Response {
  const response = new Response(null, { status: 204 });
  response.headers.set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS");
  response.headers.set("Access-Control-Allow-Headers", "authorization, content-type, mcp-protocol-version, mcp-session-id");
  response.headers.set("Access-Control-Max-Age", "600");
  return withSecurityHeaders(response, request, config);
}

export function withSecurityHeaders(response: Response, request: Request, config: TempoConfig): Response {
  const headers = new Headers(response.headers);
  for (const [name, value] of Object.entries(SECURITY_HEADERS)) {
    if (!headers.has(name)) headers.set(name, value);
  }

  const origin = request.headers.get("origin");
  const allowedOrigins = parseList(config.MCP_ALLOWED_ORIGINS);
  if (origin && allowedOrigins.includes(origin)) {
    headers.set("Access-Control-Allow-Origin", origin);
    appendVary(headers, "Origin");
  }

  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

export function jsonResponse(value: unknown, status = 200): Response {
  return new Response(JSON.stringify(value), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8" },
  });
}

export function htmlResponse(html: string, status = 200): Response {
  return new Response(html, {
    status,
    headers: { "Content-Type": "text/html; charset=utf-8" },
  });
}

export function redirectResponse(location: string): Response {
  return new Response(null, { status: 303, headers: { Location: location } });
}

function appendVary(headers: Headers, value: string): void {
  const existing = headers.get("Vary");
  if (!existing) {
    headers.set("Vary", value);
  } else if (!existing.split(",").map((entry) => entry.trim()).includes(value)) {
    headers.set("Vary", `${existing}, ${value}`);
  }
}
