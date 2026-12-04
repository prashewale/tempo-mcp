import {
  hostValidationError,
  methodNotAllowedResponse,
  notFoundResponse,
  withSecurityHeaders,
} from "../http/security.js";
import { getAuthRuntime } from "./runtime.js";

export type AuthRoute =
  | "login"
  | "connect"
  | "idp/login"
  | "idp/setup"
  | "idp/jwks"
  | "idp/session"
  | "connected"
  | "logout"
  | "tokens"
  | "tokens/revoke"
  | "oauth/metadata"
  | "oauth/protected-resource"
  | "oauth/register"
  | "oauth/authorize"
  | "oauth/token"
  | "oauth/refresh";

export async function handleAuthRoute(route: AuthRoute, request: Request): Promise<Response> {
  const runtime = getAuthRuntime();
  if (!runtime) return notFoundResponse();

  const hostError = hostValidationError(request, runtime.config);
  if (hostError) return withSecurityHeaders(hostError, request, runtime.config);
  if (!isAllowedMethod(route, request.method)) {
    return withSecurityHeaders(methodNotAllowedResponse(), request, runtime.config);
  }

  await runtime.ready;
  const { handlers } = runtime;
  let response: Response;
  switch (route) {
    case "login":
      response = await handlers.login(request);
      break;
    case "connect":
      response = await handlers.connect(request);
      break;
    case "idp/login":
      response = await handlers.idpLogin(request);
      break;
    case "idp/setup":
      response = await handlers.idpSetup(request);
      break;
    case "idp/jwks":
      response = handlers.idpJwks();
      break;
    case "idp/session":
      response = await handlers.providerSession(request);
      break;
    case "connected":
      response = await handlers.connected(request);
      break;
    case "logout":
      response = await handlers.logout(request);
      break;
    case "tokens":
      response = await handlers.createToken(request);
      break;
    case "tokens/revoke":
      response = await handlers.revokeToken(request);
      break;
    case "oauth/metadata":
      response = await handlers.oauthMetadata(request);
      break;
    case "oauth/protected-resource":
      response = await handlers.oauthProtectedResourceMetadata(request);
      break;
    case "oauth/register":
      response = await handlers.registerOAuthClient(request);
      break;
    case "oauth/authorize":
      response = await handlers.authorize(request);
      break;
    case "oauth/token":
      response = await handlers.token(request);
      break;
    case "oauth/refresh":
      response = await handlers.refresh(request);
      break;
  }
  return withSecurityHeaders(response, request, runtime.config);
}

function isAllowedMethod(route: AuthRoute, method: string): boolean {
  switch (route) {
    case "login":
    case "idp/login":
    case "idp/setup":
    case "idp/jwks":
    case "connected":
    case "oauth/authorize":
    case "oauth/metadata":
    case "oauth/protected-resource":
      return method === "GET";
    case "connect":
    case "idp/session":
    case "logout":
    case "tokens":
    case "tokens/revoke":
    case "oauth/register":
    case "oauth/token":
    case "oauth/refresh":
      return method === "POST";
  }
}
