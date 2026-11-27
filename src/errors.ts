import type { TempoApiErrorDetails } from "./types.js";

export class TempoApiError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(details: TempoApiErrorDetails) {
    super(details.message);
    this.name = "TempoApiError";
    this.status = details.status;
    this.code = details.code;
  }
}

export function redactErrorMessage(message: string): string {
  // Avoid leaking tokens or auth headers in tool output.
  return message
    .replace(/Bearer\s+[A-Za-z0-9\-._~+/]+=*/gi, "Bearer [REDACTED]")
    .replace(/(api[_-]?token|authorization)\s*[:=]\s*[^\s,;]+/gi, "$1=[REDACTED]");
}

export function toToolError(error: unknown): { message: string; code?: string; status?: number } {
  if (error instanceof TempoApiError) {
    return {
      message: redactErrorMessage(error.message),
      code: error.code,
      status: error.status,
    };
  }
  if (error instanceof Error) {
    return { message: redactErrorMessage(error.message) };
  }
  return { message: "Unknown error" };
}
