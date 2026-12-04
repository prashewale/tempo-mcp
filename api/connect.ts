import { handleAuthRoute, type AuthRoute } from "../src/auth/api.js";

/** Browser session routes share one function to stay under Vercel's function limit. */
const ROUTES: Record<string, AuthRoute> = {
  login: "login",
  "idp/login": "idp/login",
  "idp/setup": "idp/setup",
  "idp/jwks": "idp/jwks",
  "idp/session": "idp/session",
  connect: "connect",
  connected: "connected",
  logout: "logout",
  tokens: "tokens",
  "tokens/revoke": "tokens/revoke",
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
