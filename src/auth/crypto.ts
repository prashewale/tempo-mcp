import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createHmac,
  hkdfSync,
  randomBytes,
  timingSafeEqual,
} from "node:crypto";
import type { TempoConfig } from "../config.js";

const AES_GCM_IV_BYTES = 12;
const AES_GCM_TAG_BYTES = 16;

export interface AuthKeys {
  encryptionKey: Buffer;
  signingKey: Buffer;
}

export function createAuthKeys(config: TempoConfig): AuthKeys {
  const secret = config.MCP_SESSION_SECRET;
  if (!secret || secret.length < 32) {
    throw new Error("MCP_SESSION_SECRET must be at least 32 characters when MCP_AUTH_ENABLED=true.");
  }

  const signingKey = createHash("sha256").update("tempo-mcp/cookie-hmac\0").update(secret).digest();
  const encryptionKey = config.MCP_ENCRYPTION_KEY
    ? decodeEncryptionKey(config.MCP_ENCRYPTION_KEY)
    : Buffer.from(hkdfSync("sha256", secret, "tempo-mcp", "aes-256-gcm", 32));

  return { encryptionKey, signingKey };
}

function decodeEncryptionKey(value: string): Buffer {
  const normalized = value.trim().replace(/-/g, "+").replace(/_/g, "/");
  const key = Buffer.from(normalized, "base64");
  if (key.length !== 32) {
    throw new Error("MCP_ENCRYPTION_KEY must decode to exactly 32 bytes (base64 or base64url).");
  }
  return key;
}

export function seal(value: string, key: Buffer): string {
  const iv = randomBytes(AES_GCM_IV_BYTES);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  const ciphertext = Buffer.concat([cipher.update(value, "utf8"), cipher.final()]);
  return [iv, cipher.getAuthTag(), ciphertext].map((part) => part.toString("base64url")).join(".");
}

export function open(token: string, key: Buffer): string | undefined {
  const parts = token.split(".");
  if (parts.length !== 3) return undefined;
  try {
    const iv = Buffer.from(parts[0]!, "base64url");
    const tag = Buffer.from(parts[1]!, "base64url");
    const ciphertext = Buffer.from(parts[2]!, "base64url");
    if (iv.length !== AES_GCM_IV_BYTES || tag.length !== AES_GCM_TAG_BYTES) return undefined;
    const decipher = createDecipheriv("aes-256-gcm", key, iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString("utf8");
  } catch {
    return undefined;
  }
}

export function sealJson(value: unknown, key: Buffer): string {
  return seal(JSON.stringify(value), key);
}

export function openJson<T>(token: string, key: Buffer): T | undefined {
  const raw = open(token, key);
  if (raw === undefined) return undefined;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return undefined;
  }
}

export function sign(value: string, key: Buffer): string {
  const payload = Buffer.from(value, "utf8").toString("base64url");
  const signature = createHmac("sha256", key).update(payload).digest("base64url");
  return `${payload}.${signature}`;
}

export function verify(value: string, key: Buffer): string | undefined {
  const separator = value.indexOf(".");
  if (separator < 0) return undefined;
  const payload = value.slice(0, separator);
  const signature = value.slice(separator + 1);
  const expected = createHmac("sha256", key).update(payload).digest();
  let supplied: Buffer;
  try {
    supplied = Buffer.from(signature, "base64url");
  } catch {
    return undefined;
  }
  if (supplied.length !== expected.length || !timingSafeEqual(supplied, expected)) return undefined;
  try {
    return Buffer.from(payload, "base64url").toString("utf8");
  } catch {
    return undefined;
  }
}

export function randomToken(): string {
  return randomBytes(32).toString("base64url");
}

export function randomId(bytes = 24): string {
  return randomBytes(bytes).toString("hex");
}

export function hashToken(token: string): string {
  return createHash("sha256").update(token, "utf8").digest("hex");
}

export function hashIdentifier(value: string): string {
  return createHash("sha256").update("tempo-mcp-user\0").update(value, "utf8").digest("hex").slice(0, 32);
}
