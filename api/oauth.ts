import { handleAuthRoute, type AuthRoute } from "../src/auth/api.js";

/**
 * All OAuth endpoints share one Vercel Serverless Function so the project
 * stays within the Hobby plan's function limit. vercel.json rewrites each
 * public path to `/api/oauth?route=<name>`.
 */
const ROUTES: Record<string, AuthRoute> = {
  metadata: "oauth/metadata",
  "protected-resource": "oauth/protected-resource",
  register: "oauth/register",
  authorize: "oauth/authorize",
  token: "oauth/token",
  refresh: "oauth/refresh",
};

function selectedRoute(request: Request): AuthRoute | undefined {
  try {
    return ROUTES[new URL(request.url).searchParams.get("route") ?? ""];
  } catch {
    return undefined;
  }
}

function notFound(): Response {
  return new Response("Not Found", { status: 404 });
}

export async function GET(request: Request): Promise<Response> {
  const route = selectedRoute(request);
  return route ? handleAuthRoute(route, request) : notFound();
}

export async function POST(request: Request): Promise<Response> {
  const route = selectedRoute(request);
  return route ? handleAuthRoute(route, request) : notFound();
}
