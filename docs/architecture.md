# APIShield Architecture

`PLAN.md` holds the full design and milestone sequence. This page records what is **built**.

## Runtime (M0)

| Service | Image | Networks | Exposed | Notes |
|---|---|---|---|---|
| `web` | nginx-unprivileged + Vite build | app | `127.0.0.1:8080` | Serves SPA, proxies `/api/` to `api`, sets CSP and security headers |
| `api` | python 3.12-slim + uv venv | app, lab | none | FastAPI app factory `app.main:create_app` |
| `migrate` | same as api | app | none | One-shot, as the DB **owner**: `alembic upgrade head`, then provisions the least-privilege runtime role; `api` waits for it |
| `db` | postgres 17 | app | none | Named volume `db-data` |
| `target-lab` | python 3.12-slim | lab (internal) | none | Skeleton only (`/healthz`); vuln/fixed routes in M3 |

All app containers run non-root with a read-only root filesystem, `cap_drop: ALL` and `no-new-privileges`.

## API internals (M0)

```
request
  └─ RequestContextMiddleware   correlation ID, security headers, access log, safe 500
       └─ FastAPI router
            └─ /api/healthz      liveness, no dependencies
            └─ /api/readyz       SELECT 1 via Database.check(), 503 on failure
```

* `app/config.py`: `Settings` (pydantic-settings, prefix `APISHIELD_`). `load_settings()` raises `ConfigError` without echoing values.
* `app/logging_config.py`: JSON lines to stderr. Every message and `extra=` field is redacted. Exceptions are logged by type only.
* `app/security/redaction.py`: key- and pattern-based redaction shared by logs now, and by evidence and exports later.
* `app/db.py`: SQLAlchemy 2 engine (`hide_parameters=True`, connect timeout) and declarative `Base` with a naming convention for Alembic.
* `migrations/`: Alembic. The URL comes from validated settings and is never stored in `alembic.ini`.

## Accounts, projects and audit (M1)

```
request ─▶ require_allowed_origin   unsafe methods: Origin must be in APISHIELD_ALLOWED_ORIGINS
        ─▶ get_auth_context         cookie → SHA-256 → sessions row; idle/absolute expiry;
                                    unsafe methods: X-CSRF-Token == HMAC(secret, session token)
        ─▶ require_project_role(r)  membership row for (path project_id, user) with role ≥ r;
                                    no row → 404, lower role → 403
        ─▶ router → service → audit.record() in the same transaction
```

| Table | Notes |
|---|---|
| `users` | Unique on `lower(email)`; Argon2id hash; `is_active` |
| `sessions` | `token_hash` (SHA-256), `last_seen_at` (updated at most once a minute), `expires_at` |
| `projects` | `is_demo` flag for seeded data; not client-settable |
| `project_members` | `(project_id, user_id)` unique; role `viewer` < `analyst` < `owner` |
| `audit_events` | No FKs; UPDATE/DELETE/TRUNCATE blocked by triggers (migration 0002) |

| Endpoint | Guard |
|---|---|
| `POST /api/auth/login` | Origin allowlist, rate limit |
| `POST /api/auth/logout`, `GET /api/auth/session` | Session (+CSRF on POST) |
| `GET/POST /api/projects` | Session; list shows memberships only; creator becomes owner |
| `GET /api/projects/{id}`, `GET …/members` | Viewer |
| `PATCH /api/projects/{id}`, `POST/PATCH/DELETE …/members`, `GET …/audit` | Owner |

Accounts come from the operator CLI (`app/cli.py`): `create-user` (password prompted, never taken as an argument) and `seed-demo` (random passwords, printed once).

## OpenAPI import and inventory (M2)

```
POST /api/projects/{id}/definitions   (analyst+, CSRF; raw JSON/YAML body)
  media-type allowlist (415) ─▶ streamed read, stop past max_spec_bytes (413)
  ─▶ sha256 duplicate check (409) ─▶ app/domain/openapi.py (pure, no I/O):
       decode UTF-8 ─▶ JSON depth pre-scan | YAML LimitedSafeLoader (aliases/depth/nodes)
       ─▶ local-$ref policy ─▶ structural validation ─▶ inventory extraction
  ─▶ api_definitions + api_endpoints rows + audit event (success or failure reason)
```

* **Inventory rules:**
  * Path-level parameters are merged with operation parameters; the operation wins on the same `(name, in)`. Path parameters are always required.
  * Operation `security` overrides the global value when the key is present, and `security: []` means no auth.
  * Requirement objects are OR-ed, and the schemes inside one object are AND-ed. An empty object `{}` makes auth `optional`.
* **Stored data:** `declared_servers` is display data only. The UI says so explicitly and never renders those URLs as links.
* **Endpoints:**
  * `GET /api/definitions` lists definitions across the caller's projects.
  * `GET /api/projects/{id}/definitions[/{def}[/endpoints]]` needs viewer access.

## Environments, egress and identities (M3)

```
owner registers env ─▶ normalise URL (http/https, no userinfo/query, host ∈ allowlist)
                     ─▶ strict confirm_authorised: true ─▶ statement (actor, time, host) + audit
analyst "check" ─▶ SafeHttpClient (ADR-003) ─▶ GET base_url ─▶ reachable | unreachable | blocked
owner adds identity ─▶ SecretBox (Fernet, HKDF key from APISHIELD_SECRET_KEY) ─▶ ciphertext only
```

| Endpoint | Guard |
|---|---|
| `POST /api/projects/{id}/environments`, `POST/DELETE …/{env}/identities[/{ident}]` | Owner |
| `POST …/environments/{env}/check` | Analyst |
| `GET …/environments[/{env}[/identities]]` | Viewer (identities without secrets) |
| `GET /api/environments`, `GET /api/settings/egress` | Signed in |

**Target lab:** `/vuln` and `/fixed` expose the same API as the M2 contract fixture. A test asserts the two route sets match. `/vuln` carries one weakness per planned check: BOLA, role boundary, mass assignment, data exposure and no rate limiting. `/fixed` corrects each one. `/lab/stats` and `/lab/reset` support scan-budget tests in M4. The lab receives only `TARGET_LAB_PASSWORD`, never the API's secrets.

## Scanning (M4)

```
POST /api/projects/{id}/scans (analyst+, CSRF)
  env + definition in this project; typed confirm_host == env.host; host still allowlisted;
  budget <= APISHIELD_SCAN_MAX_REQUEST_BUDGET  ─▶ scan_runs row (queued) + audit
ScanWorker thread ─▶ claim (FOR UPDATE SKIP LOCKED) ─▶ runner:
  for each check: plan(endpoints, identities, env) ─▶ execute runnable tests (pool <= concurrency)
    every request: ScanContext.send ─▶ stop? deadline? cancelled? ─▶ Budget.take ─▶ SafeHttpClient
  persist scan_results (every planned test), findings (redacted evidence), coverage, requests_used
```

| Check | Version | Detects | Needs |
|---|---|---|---|
| `APS-AUTH-001` | 1.0 | Protected `GET` operations answering without credentials | Operation declared auth-required, no path/required params |
| `APS-BOLA-001` | 1.0 | User A reading user B's object by ID | 2 same-role identities, login path, `GET` collection |
| `APS-ROLE-001` | 1.0 | Regular role calling administrative `GET` operations (path/tag heuristic) | 1 privileged + 1 regular identity, login path |
| `APS-DATA-001` | 1.0 | Password hashes, secrets, tokens, card numbers and national IDs in JSON responses | An identity for protected operations |
| `APS-MASS-001` *(extended)* | 1.0 | Caller setting its own `role`/`is_admin` via `PATCH`/`PUT` on a self resource; restores afterwards | Regular identity, `GET` on the same path |
| `APS-RATE-001` *(extended)* | 1.0 | No 429/423/Retry-After within 20 failed logins for a non-existent username | Login path |

**Profiles:** `baseline` (default, read-only) runs AUTH, BOLA, ROLE and DATA. `extended` adds MASS and RATE, which run last. Coverage lists the checks a profile excluded (`app/scanner/registry.py`).

Outcomes are `finding`, `passed`, `inconclusive`, `skipped` (with a reason) and `error`. A finding contains: summary, observed fact, inference, impact, remediation, verification, reproduction steps, redacted evidence, and a fingerprint (`sha256(check|method|path)`).

## Reports and comparison (M6)

| Endpoint (viewer+) | Output |
|---|---|
| `GET …/scans/{run}/report.json` | Full report: scope, run metadata, summary counts, coverage, findings with evidence, every result, limitations |
| `GET …/scans/{run}/report.md` | The same report as escaped Markdown (attachment) |
| `GET …/scans/{run}/compare?baseline={run}` | `new` / `persisting` / `resolved` / `not_retested` and warnings |

Reports come only from finished runs (409 otherwise), are counted from stored rows when generated, and are audited (`report.export`).

## Frontend (M0)

App shell: a 240px sidebar that collapses below `lg`, a top bar with breadcrumb and environment badge, and a skip link. Unbuilt nav sections render disabled with their milestone. The Overview page shows live readiness from `/api/readyz` with loading, error and loaded states. `src/api/client.ts` makes same-origin, timeout-bounded `fetch` calls.

M1 adds `AuthProvider`, which resolves the session on load, keeps the CSRF token in memory, and returns to sign-in with an explanation on any 401. It also adds the Login page, the Projects list (create form, demo label, role), and Project detail: members with role changes and removal behind a confirmation dialog, plus an audit trail that only owners can see. Routing uses `react-router`; nginx serves `index.html` for deep links.

## Decisions

* [ADR-001](adr/001-in-process-scan-worker.md): in-process scan worker thread, no Celery/Redis
* [ADR-002](adr/002-cookie-sessions.md): server-side cookie sessions with CSRF, no browser bearer tokens
* [ADR-003](adr/003-pinned-egress-client.md): one outbound HTTP client with DNS pinning
* [ADR-004](adr/004-least-privilege-db-role.md): separate owner and runtime database roles
