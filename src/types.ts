export interface TempoWorklog {
  id: string;
  issueId?: string;
  issueKey?: string;
  authorAccountId?: string;
  startDate?: string;
  startTime?: string;
  timeSpentSeconds?: number;
  description?: string;
  createdAt?: string;
  updatedAt?: string;
  raw?: unknown;
}

export interface TempoWorklogListResult {
  results: TempoWorklog[];
  metadata?: {
    count?: number;
    offset?: number;
    limit?: number;
    next?: string;
  };
}

export interface TempoApiErrorDetails {
  status: number;
  code: string;
  message: string;
}
