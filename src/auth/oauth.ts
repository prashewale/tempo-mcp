import { createHash, timingSafeEqual } from "node:crypto";
import { isIP } from "node:net";

/** HTTPS required except for loopback HTTP clients (RFC 8252 section 7.3). */
export function isAllowedRegistration(value: string | null | undefined): boolean {
  if (!value) return false;
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    return false;
  }
  return parsed.protocol === "https:" || isHttpLoopback(parsed) !== undefined;
}

export function redirectUriMatches(
  registeredUris: readonly string[],
  requestedUri: string | null | undefined,
): boolean {
  const requested = parseAbsoluteUrl(requestedUri);
  if (!requested) return false;

  for (const registeredValue of registeredUris) {
    if (!registeredValue) continue;
    if (registeredValue === requestedUri) return true;

    const registered = parseAbsoluteUrl(registeredValue);
    if (!registered || !isHttpLoopback(registered) || !isHttpLoopback(requested)) continue;
    if (registered.pathname === requested.pathname && registered.search === requested.search) return true;
  }
  return false;
}

export function buildAuthorizationRedirect(redirectUri: string, code: string, state?: string): string {
  const separator = redirectUri.includes("?") ? "&" : "?";
  let redirect = `${redirectUri}${separator}code=${encodeURIComponent(code)}`;
  if (state) redirect += `&state=${encodeURIComponent(state)}`;
  return redirect;
}

/** S256 PKCE verification. The verifier is never persisted or logged. */
export function verifyPkce(codeVerifier: string, codeChallenge: string): boolean {
  if (!/^[A-Za-z0-9\-._~]{43,128}$/.test(codeVerifier)) return false;
  const computed = createHash("sha256").update(codeVerifier, "ascii").digest("base64url");
  if (computed.length !== codeChallenge.length) return false;
  return timingSafeEqual(Buffer.from(computed, "utf8"), Buffer.from(codeChallenge, "utf8"));
}

function parseAbsoluteUrl(value: string | null | undefined): URL | undefined {
  if (!value) return undefined;
  try {
    return new URL(value);
  } catch {
    return undefined;
  }
}

function isHttpLoopback(url: URL): URL | undefined {
  if (url.protocol !== "http:" || url.username || url.password || url.hash) return undefined;
  const host = url.hostname.replace(/^\[/, "").replace(/\]$/, "").toLowerCase();
  if (host === "localhost") return url;
  const ipVersion = isIP(host);
  if (ipVersion === 4 && host.startsWith("127.")) return url;
  if (ipVersion === 6 && (host === "::1" || host === "0:0:0:0:0:0:0:1")) return url;
  return undefined;
}
