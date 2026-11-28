/**
 * Provider connection settings for one verified user. The API token is sealed
 * before persistence and is only decrypted server-side, per request.
 */
export interface TempoCredentialSnapshot {
  apiToken: string;
  baseUrl: string;
  verifiedAt: string;
}

/** Alias used by the shared auth context. Contains no identity or PII fields. */
export type VerifiedSessionSnapshot = TempoCredentialSnapshot;

/** Safe status for diagnostics: no provider value is included. */
export function credentialStatus(snapshot: TempoCredentialSnapshot): Record<string, unknown> {
  return {
    apiTokenConfigured: Boolean(snapshot.apiToken),
    baseUrlConfigured: Boolean(snapshot.baseUrl),
    verifiedAt: snapshot.verifiedAt,
  };
}
