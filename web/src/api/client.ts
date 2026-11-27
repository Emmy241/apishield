/**
 * Typed API client. Same-origin only: the session cookie (from M1) is sent automatically
 * and is HttpOnly, so no token ever touches JavaScript or browser storage.
 */

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly requestId: string | null,
  ) {
    super(`API request failed with status ${status}`);
    this.name = "ApiError";
  }
}

const DEFAULT_TIMEOUT_MS = 10_000;

export async function apiGet<T>(path: `/api/${string}`, signal?: AbortSignal): Promise<T> {
  const timeout = AbortSignal.timeout(DEFAULT_TIMEOUT_MS);
  const resp = await fetch(path, {
    method: "GET",
    credentials: "same-origin",
    headers: { Accept: "application/json" },
    signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
  });
  const body: unknown = await resp.json().catch(() => null);
  // /readyz returns a typed body with 503; let callers read it.
  if (!resp.ok && !(resp.status === 503 && body !== null)) {
    throw new ApiError(resp.status, resp.headers.get("x-request-id"));
  }
  return body as T;
}

export interface Readiness {
  status: "ready" | "unavailable";
  checks: Record<string, "ok" | "fail">;
}
