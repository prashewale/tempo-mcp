import { existsSync, readFileSync } from "node:fs";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { fileURLToPath } from "node:url";

interface Rewrite {
  source: string;
  destination: string;
}

type Handler = (request: Request) => Promise<Response>;

interface ApiModule {
  GET?: Handler;
  POST?: Handler;
  DELETE?: Handler;
  OPTIONS?: Handler;
  PUT?: Handler;
  PATCH?: Handler;
}

const vercelConfig = JSON.parse(
  readFileSync(new URL("../../vercel.json", import.meta.url), "utf8"),
) as { rewrites?: Rewrite[] };
const rewrites = vercelConfig.rewrites ?? [];
const apiRoot = new URL("../api/", import.meta.url);
const moduleCache = new Map<string, Promise<ApiModule>>();

function normalizePath(pathname: string): string {
  return pathname.length > 1 ? pathname.replace(/\/+$/, "") : pathname;
}

function matchRewrite(pathname: string, origin: string): URL | undefined {
  const parts = pathname.split("/").filter(Boolean);
  for (const rewrite of rewrites) {
    const sourceParts = rewrite.source.split("/").filter(Boolean);
    if (sourceParts.length !== parts.length) continue;

    const params: Record<string, string> = {};
    let matched = true;
    for (let index = 0; index < sourceParts.length; index += 1) {
      const source = sourceParts[index]!;
      const value = parts[index]!;
      if (source.startsWith(":")) {
        params[source.slice(1)] = decodeURIComponent(value);
      } else if (source !== value) {
        matched = false;
        break;
      }
    }
    if (!matched) continue;

    const target = new URL(rewrite.destination, origin);
    target.pathname = target.pathname.replace(/:([A-Za-z0-9_]+)/g, (_, key: string) => params[key] ?? "");
    for (const [key, value] of target.searchParams) {
      if (value.startsWith(":")) target.searchParams.set(key, params[value.slice(1)] ?? "");
    }
    return target;
  }
  return undefined;
}

function targetUrl(original: URL): URL {
  const pathname = normalizePath(original.pathname);
  const rewrite = matchRewrite(pathname, original.origin);
  const target = rewrite ?? new URL(pathname, original.origin);
  for (const [key, value] of original.searchParams) {
    if (rewrite && key === "route") continue;
    target.searchParams.append(key, value);
  }
  return target;
}

function apiModuleUrl(pathname: string): URL | undefined {
  if (!/^\/api\/[A-Za-z0-9_/-]+$/.test(pathname)) return undefined;
  const relative = pathname.replace(/^\/api\//, "").replace(/\/+$/, "") + ".js";
  return new URL(relative, apiRoot);
}

async function loadApiModule(pathname: string): Promise<ApiModule | undefined> {
  const file = apiModuleUrl(pathname);
  if (!file || !existsSync(fileURLToPath(file))) return undefined;
  let pending = moduleCache.get(file.href);
  if (!pending) {
    pending = import(file.href) as Promise<ApiModule>;
    moduleCache.set(file.href, pending);
  }
  return pending;
}

function handlerFor(module: ApiModule, method: string): Handler | undefined {
  switch (method) {
    case "GET":
      return module.GET;
    case "POST":
      return module.POST;
    case "DELETE":
      return module.DELETE;
    case "OPTIONS":
      return module.OPTIONS;
    case "PUT":
      return module.PUT;
    case "PATCH":
      return module.PATCH;
    default:
      return undefined;
  }
}

function fetchHeaders(request: IncomingMessage): Headers {
  const headers = new Headers();
  for (const [name, value] of Object.entries(request.headers)) {
    if (value === undefined) continue;
    if (Array.isArray(value)) {
      for (const entry of value) headers.append(name, entry);
    } else {
      headers.set(name, value);
    }
  }
  return headers;
}

function readBody(request: IncomingMessage): Promise<string | undefined> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    request.on("data", (chunk: Buffer) => chunks.push(chunk));
    request.on("end", () => resolve(chunks.length ? Buffer.concat(chunks).toString("utf8") : undefined));
    request.on("error", reject);
  });
}

async function sendResponse(response: ServerResponse, result: Response): Promise<void> {
  for (const [name, value] of result.headers) {
    if (name.toLowerCase() !== "set-cookie") response.setHeader(name, value);
  }
  const cookies = result.headers.getSetCookie?.() ?? [];
  if (cookies.length > 0) response.setHeader("Set-Cookie", cookies);
  response.statusCode = result.status;
  response.end(Buffer.from(await result.arrayBuffer()));
}

function jsonError(response: ServerResponse, status: number, code: string): void {
  response.statusCode = status;
  response.setHeader("Content-Type", "application/json; charset=utf-8");
  response.end(JSON.stringify({ error: code }));
}

function configuredPort(): number {
  if (process.env.PORT) return Number(process.env.PORT);
  if (process.env.MCP_BASE_URL) {
    const url = new URL(process.env.MCP_BASE_URL);
    if (url.port) return Number(url.port);
  }
  return 3001;
}

const port = configuredPort();

const server = createServer(async (request, response) => {
  try {
    const method = request.method ?? "GET";
    const host = request.headers.host ?? `localhost:${port}`;
    const original = new URL(request.url ?? "/", `http://${host}`);
    const target = targetUrl(original);

    const module = await loadApiModule(target.pathname);
    if (!module) {
      jsonError(response, 404, "not_found");
      return;
    }
    const handler = handlerFor(module, method);
    if (!handler) {
      jsonError(response, 405, "method_not_allowed");
      return;
    }

    const headers = fetchHeaders(request);
    const body = method === "GET" || method === "HEAD" ? undefined : await readBody(request);
    if (body !== undefined) headers.set("content-length", String(Buffer.byteLength(body)));

    const result = await handler(
      new Request(target, {
        method,
        headers,
        ...(body !== undefined ? { body } : {}),
      }),
    );
    await sendResponse(response, result);
  } catch (error) {
    console.error("[local-server] request failed", { reason: error instanceof Error ? error.name : "unknown_error" });
    jsonError(response, 500, "internal_error");
  }
});

server.listen(port, () => {
  console.log(`local MCP API listening on http://localhost:${port}`);
});
