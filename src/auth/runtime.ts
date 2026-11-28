import { loadConfig, type TempoConfig } from "../config.js";
import { createAuthKeys, type AuthKeys } from "./crypto.js";
import { AuthHandlers } from "./handlers.js";
import { MongoAuthStore } from "./mongo-store.js";
import type { AuthStore } from "./store.js";
import type { TempoCredentialSnapshot } from "../session.js";

export interface AuthRuntime {
  config: TempoConfig;
  keys: AuthKeys;
  store: AuthStore;
  handlers: AuthHandlers;
  ready: Promise<void>;
}

export interface RuntimeOverrides {
  store?: AuthStore;
  now?: () => Date;
  verifyCredentialsFn?: (snapshot: TempoCredentialSnapshot, config: TempoConfig) => Promise<void>;
}

export function createAuthRuntime(config: TempoConfig, overrides: RuntimeOverrides = {}): AuthRuntime {
  const keys = createAuthKeys(config);
  const store = overrides.store ?? new MongoAuthStore(config, keys);
  return {
    config,
    keys,
    store,
    handlers: new AuthHandlers({
      config,
      keys,
      store,
      ...(overrides.now ? { now: overrides.now } : {}),
      ...(overrides.verifyCredentialsFn ? { verifyCredentialsFn: overrides.verifyCredentialsFn } : {}),
    }),
    ready: store.init(),
  };
}

let cached: AuthRuntime | undefined;
let cachedSignature = "";

/** Builds and caches the shared Mongo-backed runtime for warm Vercel invocations. */
export function getAuthRuntime(): AuthRuntime | undefined {
  const config = loadConfig(process.env);
  if (!config.MCP_AUTH_ENABLED) return undefined;
  const signature = JSON.stringify(config);
  if (cached && cachedSignature === signature) return cached;
  cached = createAuthRuntime(config);
  cachedSignature = signature;
  return cached;
}
