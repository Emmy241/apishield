/**
 * Typed API client. Same-origin only: the session cookie is HttpOnly and sent by the browser,
 * so no session token ever touches JavaScript. The CSRF token is held in memory only (never
 * in localStorage/sessionStorage) and attached to state-changing requests.
 */

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly detail: string,
    readonly requestId: string | null,
    readonly retryAfter: number | null = null,
    /** Parsed error body, e.g. `problems` from a rejected OpenAPI document. */
    readonly data: unknown = null,
  ) {
    super(detail);
    this.name = "ApiError";
  }
}

const DEFAULT_TIMEOUT_MS = 10_000;

let csrfToken: string | null = null;
let onUnauthenticated: (() => void) | null = null;

export function setCsrfToken(token: string | null): void {
  csrfToken = token;
}

/** Called when any request returns 401 (session expired or revoked). */
export function setUnauthenticatedHandler(handler: (() => void) | null): void {
  onUnauthenticated = handler;
}

type Method = "GET" | "POST" | "PATCH" | "DELETE";

function describe(body: unknown, status: number): string {
  if (body && typeof body === "object" && "detail" in body) {
    const detail = (body as { detail: unknown }).detail;
    if (typeof detail === "string") return detail;
    if (Array.isArray(detail)) return "Some fields are invalid. Check the form and try again.";
  }
  return `Request failed (${status})`;
}

async function request<T>(
  method: Method,
  path: `/api/${string}`,
  body?: unknown,
  options: {
    signal?: AbortSignal;
    allowStatus?: number[];
    skipAuthHandler?: boolean;
    /** Send bytes as-is (document upload) instead of JSON. */
    rawBody?: { data: ArrayBuffer; contentType: string };
  } = {},
): Promise<T> {
  const timeout = AbortSignal.timeout(DEFAULT_TIMEOUT_MS);
  const headers: Record<string, string> = { Accept: "application/json" };
  if (options.rawBody) headers["Content-Type"] = options.rawBody.contentType;
  else if (body !== undefined) headers["Content-Type"] = "application/json";
  if (method !== "GET" && csrfToken) headers["X-CSRF-Token"] = csrfToken;

  const resp = await fetch(path, {
    method,
    credentials: "same-origin",
    headers,
    ...(options.rawBody
      ? { body: options.rawBody.data }
      : body !== undefined
        ? { body: JSON.stringify(body) }
        : {}),
    signal: options.signal ? AbortSignal.any([options.signal, timeout]) : timeout,
  });

  if (resp.status === 204) return undefined as T;
  const data: unknown = await resp.json().catch(() => null);
  if (resp.ok || options.allowStatus?.includes(resp.status)) return data as T;

  if (resp.status === 401 && !options.skipAuthHandler) onUnauthenticated?.();
  const retry = resp.headers.get("retry-after");
  throw new ApiError(
    resp.status,
    describe(data, resp.status),
    resp.headers.get("x-request-id"),
    retry ? Number(retry) : null,
    data,
  );
}

export const api = {
  get: <T>(path: `/api/${string}`, signal?: AbortSignal) =>
    request<T>("GET", path, undefined, signal ? { signal } : {}),
  post: <T>(path: `/api/${string}`, body?: unknown) => request<T>("POST", path, body),
  patch: <T>(path: `/api/${string}`, body: unknown) => request<T>("PATCH", path, body),
  delete: (path: `/api/${string}`) => request<undefined>("DELETE", path),
  upload: <T>(path: `/api/${string}`, data: ArrayBuffer, contentType: string) =>
    request<T>("POST", path, undefined, { rawBody: { data, contentType } }),
  raw: request,
};

/** Kept for the readiness probe, which returns a typed body with 503. */
export function apiGet<T>(path: `/api/${string}`, signal?: AbortSignal): Promise<T> {
  return request<T>("GET", path, undefined, {
    allowStatus: [503],
    skipAuthHandler: true,
    ...(signal ? { signal } : {}),
  });
}

// --- API types (mirror app/schemas.py) ---------------------------------------------------

export type ProjectRole = "viewer" | "analyst" | "owner";

export interface Readiness {
  status: "ready" | "unavailable";
  checks: Record<string, "ok" | "fail">;
}

export interface User {
  id: string;
  email: string;
  display_name: string;
}

export interface SessionInfo {
  user: User;
  csrf_token: string;
  expires_at: string;
}

export interface Project {
  id: string;
  name: string;
  description: string;
  is_demo: boolean;
  created_at: string;
  my_role: ProjectRole;
}

export interface Member {
  user_id: string;
  email: string;
  display_name: string;
  role: ProjectRole;
  added_at: string;
}

export interface AuditEvent {
  id: string;
  occurred_at: string;
  actor_user_id: string | null;
  action: string;
  outcome: "success" | "denied" | "failure";
  resource_type: string | null;
  resource_id: string | null;
  request_id: string | null;
  details: Record<string, unknown>;
}

export interface Definition {
  id: string;
  project_id: string;
  title: string;
  version: string;
  openapi_version: string;
  source_format: "json" | "yaml";
  sha256: string;
  size_bytes: number;
  endpoint_count: number;
  uploaded_by: string | null;
  created_at: string;
}

export interface DefinitionDetail extends Definition {
  declared_servers: string[];
  security_schemes: Record<string, string>;
  warnings: string[];
}

export interface DefinitionWithProject extends Definition {
  project_name: string;
}

export type AuthRequirement = "required" | "optional" | "none";

export interface Endpoint {
  id: string;
  method: string;
  path: string;
  operation_id: string | null;
  summary: string | null;
  tags: string[];
  parameters: { name: string; location: string; required: boolean; schema_type: string | null }[];
  request_content_types: string[];
  security: string[][];
  auth: AuthRequirement;
  deprecated: boolean;
}

export type CheckResult = "reachable" | "unreachable" | "blocked";

export interface Environment {
  id: string;
  project_id: string;
  label: string;
  base_url: string;
  host: string;
  is_demo: boolean;
  authorised_by: string | null;
  authorised_at: string;
  authorisation_statement: string;
  last_check_at: string | null;
  last_check_result: CheckResult | null;
  last_check_reason: string | null;
  last_check_http_status: number | null;
  last_check_latency_ms: number | null;
  created_at: string;
}

export interface EnvironmentWithProject extends Environment {
  project_name: string;
}

export interface EnvironmentCheck {
  result: CheckResult;
  reason: string | null;
  http_status: number | null;
  latency_ms: number | null;
  checked_at: string;
}

export interface TestIdentity {
  id: string;
  environment_id: string;
  label: string;
  role_label: string;
  username: string;
  created_at: string;
  has_secret: boolean;
}

export interface EgressSettings {
  target_host_allowlist: string[];
  max_spec_bytes: number;
  egress_connect_timeout_seconds: number;
  egress_read_timeout_seconds: number;
  egress_max_response_bytes: number;
  scan_default_request_budget: number;
  scan_max_request_budget: number;
  scan_max_concurrency: number;
  scan_run_timeout_seconds: number;
}

export type ScanStatus = "queued" | "running" | "completed" | "failed" | "cancelled";
export type Outcome = "finding" | "passed" | "inconclusive" | "skipped" | "error";
export type Severity = "critical" | "high" | "medium" | "low" | "info";

export interface CheckCoverage {
  check_id: string;
  name: string;
  version: string;
  planned: number;
  finding: number;
  passed: number;
  inconclusive: number;
  skipped: number;
  error: number;
}

export interface ScanCoverage {
  endpoints_in_definition?: number;
  identities?: { label: string; role: string }[];
  stopped_reason?: string | null;
  checks?: CheckCoverage[];
  limitations?: string[];
  profile?: ScanProfile;
  profile_description?: string;
  checks_not_in_profile?: { check_id: string; name: string; reason: string }[];
}

export type ScanProfile = "baseline" | "extended";

export interface ScanRun {
  id: string;
  project_id: string;
  environment_id: string;
  definition_id: string;
  profile: string;
  status: ScanStatus;
  target_base_url: string;
  confirmed_host: string;
  request_budget: number;
  requests_used: number;
  concurrency: number;
  cancel_requested: boolean;
  coverage: ScanCoverage;
  failure_reason: string | null;
  created_by: string | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
}

export interface ScanRunWithProject extends ScanRun {
  project_name: string;
}

export interface ScanResult {
  id: string;
  check_id: string;
  method: string;
  path: string;
  outcome: Outcome;
  reason: string | null;
  finding_id: string | null;
}

export interface FindingSummary {
  id: string;
  project_id: string;
  run_id: string;
  check_id: string;
  severity: Severity;
  confidence: "high" | "medium" | "low";
  title: string;
  method: string;
  path: string;
  created_at: string;
}

export interface FindingWithProject extends FindingSummary {
  project_name: string;
}

export interface EvidenceExchange {
  label: string;
  request: { method: string; url: string; authorization: string };
  response?: {
    status: number | null;
    content_type: string | null;
    body_excerpt: string;
    truncated: boolean;
  };
  error?: string;
}

export interface Finding extends FindingSummary {
  check_version: string;
  summary: string;
  observed: string;
  inference: string;
  impact: string;
  remediation: string;
  verification: string;
  reproduction: string[];
  evidence: EvidenceExchange[];
  fingerprint: string;
}

/** Host of a URL as the server will see it, or null if unparseable. */
export function hostOf(url: string): string | null {
  try {
    const u = new URL(url.trim());
    return u.hostname.toLowerCase().replace(/\.$/, "") || null;
  } catch {
    return null;
  }
}

export interface ComparisonItem {
  fingerprint: string;
  check_id: string;
  title: string;
  severity: Severity;
  method: string;
  path: string;
  current_finding_id?: string;
  baseline_finding_id?: string;
  current_outcome?: string;
  current_reason?: string | null;
}

export interface ScanComparison {
  current_run_id: string;
  baseline_run_id: string;
  warnings: string[];
  counts: { new: number; persisting: number; resolved: number; not_retested: number };
  new: ComparisonItem[];
  persisting: ComparisonItem[];
  resolved: ComparisonItem[];
  not_retested: ComparisonItem[];
}

export const FINISHED: ScanStatus[] = ["completed", "cancelled", "failed"];

export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

export function formatTimestamp(iso: string): string {
  // dateStyle/timeStyle cannot be combined with timeZoneName (throws), so list fields.
  return new Date(iso).toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    timeZoneName: "short",
  });
}
