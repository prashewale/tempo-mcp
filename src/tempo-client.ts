import { isIP } from "node:net";
import { TempoApiError, redactErrorMessage } from "./errors.js";
import { parseList, type TempoConfig } from "./config.js";
import type { TempoWorklog, TempoWorklogListResult } from "./types.js";

type QueryValue = string | number | boolean | undefined | null;

export interface ListWorklogsParams {
  accountId?: string;
  issueId?: string | number;
  from?: string;
  to?: string;
  limit?: number;
  offset?: number;
}

export interface CreateWorklogInput {
  issueId: string | number;
  timeSpentSeconds: number;
  startDate: string;
  startTime?: string;
  authorAccountId?: string;
  description?: string;
  remainingEstimateSeconds?: number;
  billableSeconds?: number;
  attributes?: unknown;
}

export type UpdateWorklogInput = Partial<CreateWorklogInput>;

export interface SubmitTimesheetInput {
  accountId: string;
  dateFrom: string;
  dateTo?: string;
  reviewerAccountId: string;
  comment?: string;
}

export class TempoClient {
  private readonly baseUrl: string;
  private readonly token: string;
  private readonly timeoutMs: number;
  private readonly userAgent: string;

  constructor(
    config: Pick<
      TempoConfig,
      "TEMPO_API_TOKEN" | "TEMPO_BASE_URL" | "TEMPO_TIMEOUT_MS" | "TEMPO_USER_AGENT"
    >,
  ) {
    this.baseUrl = config.TEMPO_BASE_URL;
    this.token = config.TEMPO_API_TOKEN ?? "";
    this.timeoutMs = config.TEMPO_TIMEOUT_MS;
    this.userAgent = config.TEMPO_USER_AGENT;
  }

  async listWorklogs(params: ListWorklogsParams): Promise<TempoWorklogListResult> {
    const query = {
      from: params.from,
      to: params.to,
      limit: params.limit,
      offset: params.offset,
      issue: params.issueId,
    };

    // Tempo v4 commonly exposes user-scoped listing at /worklogs/user/{accountId}.
    // If accountId is provided, prefer that endpoint and keep other filters as query params.
    const path = params.accountId
      ? `worklogs/user/${encodeURIComponent(params.accountId)}`
      : "worklogs";

    const data = await this.requestJson<unknown>("GET", path, { query });
    return normalizeWorklogList(data);
  }

  async getWorklog(worklogId: string | number): Promise<TempoWorklog> {
    const data = await this.requestJson<unknown>(
      "GET",
      `worklogs/${encodeURIComponent(String(worklogId))}`,
    );
    const normalized = normalizeWorklog(data);
    if (!normalized) {
      throw new TempoApiError({
        status: 500,
        code: "invalid_response",
        message: "Tempo returned an unreadable worklog response.",
      });
    }
    return normalized;
  }

  async createWorklog(input: CreateWorklogInput): Promise<TempoWorklog> {
    const payload = buildWorklogPayload(input, { requireCore: true });
    const data = await this.requestJson<unknown>("POST", "worklogs", { body: payload });
    const normalized = normalizeWorklog(data);
    if (!normalized) {
      throw new TempoApiError({
        status: 500,
        code: "missing_worklog",
        message: "Tempo created the worklog but did not return a readable worklog object.",
      });
    }
    return normalized;
  }

  async updateWorklog(worklogId: string | number, input: UpdateWorklogInput): Promise<TempoWorklog> {
    const payload = buildWorklogPayload(input, { requireCore: false });
    if (Object.keys(payload).length === 0) {
      throw new TempoApiError({
        status: 400,
        code: "invalid_input",
        message: "At least one field must be provided to update a worklog.",
      });
    }

    const data = await this.requestJson<unknown>(
      "PUT",
      `worklogs/${encodeURIComponent(String(worklogId))}`,
      { body: payload },
    );
    const normalized = normalizeWorklog(data);
    if (!normalized) {
      // Some Tempo responses may be sparse; fall back to fetching the worklog.
      return this.getWorklog(worklogId);
    }
    return normalized;
  }

  async deleteWorklog(worklogId: string | number): Promise<{ deleted: true; worklogId: string }> {
    await this.requestJson<unknown>(
      "DELETE",
      `worklogs/${encodeURIComponent(String(worklogId))}`,
      { expectEmpty: true },
    );
    return { deleted: true, worklogId: String(worklogId) };
  }

  async getTimesheetApproval(accountId: string, from: string, to?: string): Promise<unknown> {
    return this.requestJson<unknown>(
      "GET",
      `timesheet-approvals/user/${encodeURIComponent(accountId)}`,
      { query: { from, to: to ?? addDays(from, 6) } },
    );
  }

  // Public Tempo Cloud API: POST /4/timesheet-approvals/user/{accountId}/submit
  async submitTimesheetForReview(input: SubmitTimesheetInput): Promise<unknown> {
    return this.requestJson<unknown>(
      "POST",
      `timesheet-approvals/user/${encodeURIComponent(input.accountId)}/submit`,
      {
        query: { from: input.dateFrom, to: input.dateTo ?? addDays(input.dateFrom, 6) },
        body: {
          comment: input.comment ?? "",
          reviewerAccountId: input.reviewerAccountId,
        },
      },
    );
  }

  private async requestJson<T>(
    method: string,
    path: string,
    opts?: {
      query?: Record<string, QueryValue>;
      body?: unknown;
      expectEmpty?: boolean;
    },
  ): Promise<T> {
    if (!this.token) {
      throw new TempoApiError({
        status: 401,
        code: "missing_token",
        message: "Tempo API token is not available for this session.",
      });
    }
    const url = this.buildUrl(path, opts?.query);
    const headers: Record<string, string> = {
      Authorization: `Bearer ${this.token}`,
      Accept: "application/json",
      "User-Agent": this.userAgent,
    };
    let body: string | undefined;
    if (opts?.body !== undefined) {
      headers["Content-Type"] = "application/json";
      body = JSON.stringify(opts.body);
    }

    const maxAttempts = 3;
    for (let attempt = 0; attempt < maxAttempts; attempt++) {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), this.timeoutMs);
      try {
        const response = await fetch(url, {
          method,
          headers,
          body,
          signal: controller.signal,
        });

        if (response.ok) {
          if (opts?.expectEmpty || response.status === 204) {
            return undefined as T;
          }
          const text = await response.text();
          if (!text.trim()) return undefined as T;
          try {
            return JSON.parse(text) as T;
          } catch {
            throw new TempoApiError({
              status: response.status,
              code: "invalid_json",
              message: "Tempo returned an invalid JSON response.",
            });
          }
        }

        if (attempt < maxAttempts - 1 && shouldRetry(response.status)) {
          await delay(getRetryDelayMs(response, attempt));
          continue;
        }

        throw await buildApiError(response);
      } catch (error) {
        if (error instanceof TempoApiError) throw error;
        if (attempt < maxAttempts - 1 && isTransientNetworkError(error)) {
          await delay(250 * (attempt + 1));
          continue;
        }
        if (error instanceof Error && error.name === "AbortError") {
          throw new TempoApiError({
            status: 408,
            code: "timeout",
            message: `Tempo request timed out after ${this.timeoutMs}ms.`,
          });
        }
        throw new TempoApiError({
          status: 500,
          code: "network_error",
          message: redactErrorMessage(error instanceof Error ? error.message : String(error)),
        });
      } finally {
        clearTimeout(timeout);
      }
    }

    throw new TempoApiError({ status: 500, code: "unknown", message: "Tempo request failed." });
  }

  private buildUrl(path: string, query?: Record<string, QueryValue>): string {
    const normalizedPath = path.replace(/^\/+/, "");
    const url = new URL(`${this.baseUrl}/${normalizedPath}`);
    if (query) {
      for (const [key, value] of Object.entries(query)) {
        if (value === undefined || value === null || value === "") continue;
        url.searchParams.set(key, String(value));
      }
    }
    return url.toString();
  }
}

/**
 * Validates a user-supplied provider base URL without ever including its value
 * in an error. HTTPS is required except for explicit loopback HTTP clients.
 */
export function normalizeTempoBaseUrl(value: string, config: TempoConfig): string {
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    throw new TempoApiError({
      status: 400,
      code: "invalid_base_url",
      message: "Tempo API base URL is invalid.",
    });
  }

  const host = parsed.hostname.toLowerCase().replace(/^\[/, "").replace(/\]$/, "");
  const loopback =
    host === "localhost" ||
    (isIP(host) === 4 && host.startsWith("127.")) ||
    (isIP(host) === 6 && (host === "::1" || host === "0:0:0:0:0:0:0:1"));
  const allowedHosts = parseList(config.TEMPO_ALLOWED_HOSTS).map((entry) => entry.toLowerCase());

  if (
    (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && loopback)) ||
    parsed.username ||
    parsed.password ||
    parsed.hash ||
    (allowedHosts.length > 0 && !allowedHosts.includes(host))
  ) {
    throw new TempoApiError({
      status: 400,
      code: "invalid_base_url",
      message: "Tempo API base URL is not permitted.",
    });
  }

  return parsed.toString().replace(/\/+$/, "");
}

/**
 * Read-only credential probe used by the browser connection flow. It returns
 * no provider values and throws only reason-coded errors.
 */
export async function verifyTempoCredentials(
  apiToken: string,
  baseUrl: string,
  config: TempoConfig,
): Promise<void> {
  const normalizedBaseUrl = normalizeTempoBaseUrl(baseUrl, config);
  if (!apiToken || apiToken.length > 8192) {
    throw new TempoApiError({
      status: 401,
      code: "connect_failed",
      message: "Tempo credentials could not be verified.",
    });
  }

  const probeConfig: TempoConfig = {
    ...config,
    TEMPO_API_TOKEN: apiToken,
    TEMPO_BASE_URL: normalizedBaseUrl,
  };
  try {
    await new TempoClient(probeConfig).listWorklogs({ limit: 1 });
  } catch (error) {
    const rejected = error instanceof TempoApiError && [401, 403].includes(error.status);
    throw new TempoApiError({
      status: rejected ? error.status : 503,
      code: rejected ? "connect_failed" : "provider_unavailable",
      message: rejected ? "Tempo credentials could not be verified." : "Tempo is temporarily unavailable. Try again later.",
    });
  }
}

function buildWorklogPayload(
  input: CreateWorklogInput | UpdateWorklogInput,
  opts: { requireCore: boolean },
): Record<string, unknown> {
  const payload: Record<string, unknown> = {};
  if (input.issueId !== undefined) payload.issueId = normalizeIssueId(input.issueId);
  if (input.timeSpentSeconds !== undefined) payload.timeSpentSeconds = input.timeSpentSeconds;
  if (input.startDate !== undefined) payload.startDate = input.startDate;
  if (input.startTime !== undefined) payload.startTime = input.startTime;
  if (input.authorAccountId !== undefined) payload.authorAccountId = input.authorAccountId;
  if (input.description !== undefined) payload.description = input.description;
  if (input.remainingEstimateSeconds !== undefined) {
    payload.remainingEstimateSeconds = input.remainingEstimateSeconds;
  }
  if (input.billableSeconds !== undefined) payload.billableSeconds = input.billableSeconds;
  if (input.attributes !== undefined) payload.attributes = input.attributes;

  if (opts.requireCore) {
    const required: Array<keyof CreateWorklogInput> = ["issueId", "timeSpentSeconds", "startDate"];
    for (const key of required) {
      if (payload[key] === undefined) {
        throw new TempoApiError({
          status: 400,
          code: "invalid_input",
          message: `Missing required field: ${key}`,
        });
      }
    }
  }

  return payload;
}

function normalizeIssueId(issueId: string | number): string | number {
  if (typeof issueId === "number") return issueId;
  const trimmed = issueId.trim();
  return /^\d+$/.test(trimmed) ? Number(trimmed) : trimmed;
}

function addDays(date: string, days: number): string {
  const parsed = new Date(`${date}T00:00:00Z`);
  parsed.setUTCDate(parsed.getUTCDate() + days);
  return parsed.toISOString().slice(0, 10);
}

function shouldRetry(status: number): boolean {
  return status === 429 || status >= 500;
}

function isTransientNetworkError(error: unknown): boolean {
  if (!(error instanceof Error)) return false;
  return ["ECONNRESET", "ECONNREFUSED", "ETIMEDOUT", "EAI_AGAIN"].includes((error as any).code);
}

function getRetryDelayMs(response: Response, attempt: number): number {
  const retryAfter = response.headers.get("retry-after");
  if (retryAfter) {
    const seconds = Number(retryAfter);
    if (!Number.isNaN(seconds) && seconds >= 0) return Math.min(seconds * 1000, 10_000);
    const date = Date.parse(retryAfter);
    if (!Number.isNaN(date)) return Math.max(0, Math.min(date - Date.now(), 10_000));
  }
  return Math.min(500 * 2 ** attempt, 5_000);
}

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function buildApiError(response: Response): Promise<TempoApiError> {
  const fallback = defaultErrorForStatus(response.status);
  let bodyText = "";
  try {
    bodyText = await response.text();
  } catch {
    return new TempoApiError(fallback);
  }
  if (!bodyText.trim()) return new TempoApiError(fallback);

  try {
    const parsed = JSON.parse(bodyText) as any;
    const message =
      firstString(parsed?.message) ||
      firstString(parsed?.error) ||
      firstErrorMessage(parsed?.errors) ||
      fallback.message;
    return new TempoApiError({
      status: response.status,
      code: `tempo_${response.status}`,
      message: redactErrorMessage(message),
    });
  } catch {
    return new TempoApiError(fallback);
  }
}

function defaultErrorForStatus(status: number): { status: number; code: string; message: string } {
  switch (status) {
    case 400:
      return { status, code: "tempo_400", message: "Tempo rejected the request as invalid." };
    case 401:
      return { status, code: "tempo_401", message: "Tempo rejected the API token. Check TEMPO_API_TOKEN." };
    case 403:
      return { status, code: "tempo_403", message: "Tempo denied access. Verify token permissions." };
    case 404:
      return { status, code: "tempo_404", message: "Tempo resource was not found." };
    case 409:
      return { status, code: "tempo_409", message: "Tempo reported a conflict for the request." };
    case 429:
      return { status, code: "tempo_429", message: "Tempo rate limit exceeded. Try again later." };
    default:
      return { status, code: `tempo_${status}`, message: `Tempo request failed with status ${status}.` };
  }
}

function firstString(value: unknown): string | undefined {
  return typeof value === "string" && value.trim() ? value : undefined;
}

function firstErrorMessage(errors: unknown): string | undefined {
  if (!Array.isArray(errors)) return undefined;
  for (const item of errors) {
    const msg = firstString((item as any)?.message) || firstString(item);
    if (msg) return msg;
  }
  return undefined;
}

function normalizeWorklogList(data: unknown): TempoWorklogListResult {
  const obj = asObject(data);
  const resultsRaw = Array.isArray(obj?.results) ? obj.results : Array.isArray(data) ? data : [];
  const results = resultsRaw
    .map(normalizeWorklog)
    .filter((w): w is TempoWorklog => w !== null);
  const metadataObj = asObject(obj?.metadata);
  return {
    results,
    metadata: metadataObj
      ? {
          count: asNumber(metadataObj.count),
          offset: asNumber(metadataObj.offset),
          limit: asNumber(metadataObj.limit),
          next: firstString(metadataObj.next),
        }
      : undefined,
  };
}

function normalizeWorklog(data: unknown): TempoWorklog | null {
  const obj = asObject(data);
  if (!obj) return null;
  const id = readId(obj, "tempoWorklogId") ?? readId(obj, "id");
  if (!id) return null;

  const issue = asObject(obj.issue);
  const author = asObject(obj.author);
  return {
    id,
    issueId: issue ? readId(issue, "id") ?? firstString(issue.id) : readId(obj, "issueId"),
    issueKey: issue ? firstString(issue.key) : firstString(obj.issueKey),
    authorAccountId: author ? readId(author, "accountId") : firstString(obj.authorAccountId),
    startDate: firstString(obj.startDate),
    startTime: firstString(obj.startTime),
    timeSpentSeconds: asNumber(obj.timeSpentSeconds),
    description: firstString(obj.description),
    createdAt: firstString(obj.createdAt),
    updatedAt: firstString(obj.updatedAt),
    raw: data,
  };
}

function asObject(value: unknown): Record<string, unknown> | null {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function asNumber(value: unknown): number | undefined {
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (typeof value === "string" && value.trim() && !Number.isNaN(Number(value))) return Number(value);
  return undefined;
}

function readId(obj: Record<string, unknown>, key: string): string | undefined {
  const value = obj[key];
  if (typeof value === "string" && value.trim()) return value;
  if (typeof value === "number" && Number.isFinite(value)) return String(value);
  return undefined;
}
