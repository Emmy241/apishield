# APIShield — Architecture & Implementation Plan

Status: **M0 complete locally: Compose stack and PostgreSQL integration tests verified on 2026-11-27. CI pipeline not yet run (needs a GitHub repo). Next: M1.**
Scope: MVP only, as defined in `SPEC.md`. Roadmap weeks 1–3.
Rule: build and test one milestone at a time. A milestone is done only when its exit tests pass and its report has been written (files changed, behaviour, tests run, results, known gaps, next task).

---

## 1. Architecture

### 1.1 Containers (Docker Compose)

```
 browser
   │  HTTPS-less localhost, cookie session + CSRF
   ▼
┌────────────┐   /api/*    ┌──────────────────────────────┐        ┌────────────┐
│ web (Vite  │ ──────────▶ │ api (FastAPI modular monolith)│ ─────▶ │ db         │
│ build,     │             │  routers → services → repos   │        │ PostgreSQL │
│ nginx)     │             │  + in-process scan worker     │        └────────────┘
└────────────┘             └──────────────┬───────────────┘
                                          │ SafeHttpClient only
                                          │ (allowlisted host, budget, timeout)
                              network: lab (internal: true)
                                          ▼
                           ┌──────────────────────────────┐
                           │ target-lab (FastAPI fixture)  │
                           │  /vuln/*  intentionally weak  │
                           │  /fixed/* same API, correct   │
                           └──────────────────────────────┘
```

* `api` is the only service on both the `app` network and the `lab` network. `lab` is `internal: true`, so the target lab has no route to the internet and `api` has no route to anything else on that network.
* No Redis/Celery. Scans are small, bounded jobs (default budget: 200 requests). They run in an in-process asyncio worker that claims `scan_runs` rows (`queued → running → completed|failed|cancelled`). Run state lives in Postgres, so a restart marks orphaned `running` rows as `failed` rather than losing them. If scans ever need to outlive the API process, revisit this in an ADR.

### 1.2 Backend layers (`api/app/`)

| Layer | Responsibility |
|---|---|
| `routers/` + `schemas/` | HTTP surface, Pydantic v2 request/response models, no business logic |
| `services/` | Use cases: import spec, register environment, start scan, build report |
| `domain/` | Pure logic: OpenAPI → inventory, check definitions, finding normaliser, diffing |
| `repositories/` | SQLAlchemy 2 queries; **every** query for a project-owned resource takes `project_id` resolved from membership, never from the client |
| `security/` | Sessions, CSRF, password hashing, authz dependency, redaction, SafeHttpClient, secret encryption |
| `audit/` | Append-only audit events for material actions |
| `scanner/` | Runner, budget/concurrency control, check plugins |

### 1.3 Key security decisions

| Threat (SPEC) | Control |
|---|---|
| SSRF via imported `servers` URLs | Spec `servers` are stored as display metadata only and never used to build requests. Requests go only to the `base_url` of a registered Environment. |
| Unauthorised scanning | An Environment's host must match `TARGET_HOST_ALLOWLIST` (env config, default `target-lab`). Registering one needs an explicit authorisation-confirmation checkbox, which is recorded with actor and time. Every scan start also needs a typed confirmation of the target host. |
| DNS rebinding / redirect SSRF | SafeHttpClient resolves the host, checks the resolved IP against the allowlist's resolved set, connects to that IP, disables redirects, and blocks link-local/metadata ranges (169.254.0.0/16, fd00::/8) even if allowlisted. |
| Excessive traffic | Per-run request budget (hard cap in config), per-run concurrency semaphore (default 4), per-request timeout (5 s), total run timeout (5 min). The budget is checked before each request, not after. |
| Malicious OpenAPI input | 2 MB upload cap (enforced while streaming), YAML via `safe_load` with alias-count and depth limits (blocks billion-laughs), JSON depth limit, `openapi-spec-validator`, **local `$ref` only** (remote refs rejected, which is itself an SSRF vector), endpoint count cap. |
| Credential leakage | Test-identity secrets are encrypted at rest (Fernet, key from env) and never returned by the API after creation. A central redactor strips `Authorization`, cookies, `token`/`password`/`secret`/`api_key` fields and JWT-shaped strings from logs, evidence, findings and exports. |
| Cross-project access | `require_project_role(project_id, role)` dependency on every project route. Repositories filter by membership. Return 404, not 403, for resources the user cannot see (no existence oracle). |
| Stored XSS | No `dangerouslySetInnerHTML`. Evidence and reports render as escaped text or code blocks. Markdown export is a download, not rendered HTML. CSP header on `web`. |
| Session attacks | Server-side sessions in Postgres. Cookie `HttpOnly; SameSite=Strict; Secure` (Secure configurable for localhost). Double-submit CSRF token on unsafe methods. Argon2id hashing. Login rate limit (5/min per IP+username). |

### 1.4 Data model (initial)

`users`, `sessions`, `projects`, `project_members(role: owner|analyst|viewer)`, `api_definitions(raw_sha256, title, version, declared_servers_json)`, `endpoints(method, path, params_json, declared_security_json)`, `environments(label, base_url, host, authorised_by, authorised_at)`, `test_identities(label, role_label, encrypted_secret, user_ref)`, `scan_runs(profile, budget, requests_used, status, started/finished, coverage_json, skipped_json)`, `scan_requests(redacted evidence)`, `findings(check_id, severity, confidence, endpoint_id, summary, evidence, reproduction, impact, remediation, regression_test, fingerprint)`, `audit_events(actor, action, resource, project_id, correlation_id, ts)`.

`findings.fingerprint` = hash(check_id, method, path template, identity roles). Historical comparison keys on it: new / resolved / persisting.

### 1.5 Checks (MVP)

| ID | Check | Evidence produced |
|---|---|---|
| `APS-AUTH-001` | Unauthenticated access to endpoints that declare security | Status/body excerpt without credentials vs with |
| `APS-BOLA-001` | Object-level authz: identity A requests B's object IDs (discovered via B's own list/create) | Paired redacted requests, object owner, response match |
| `APS-ROLE-001` | Role boundary: lower role calls operations reserved for a higher role (mapping configured per environment) | Request/response, expected vs observed |
| `APS-MASS-001` | Mass assignment: add read-only/privileged fields (`role`, `is_admin`, `owner_id`) on write, then read back | Before/after state |
| `APS-RATE-001` | Low-budget rate-limit observation (≤ 20 requests, local lab only) | Observation only: says whether a 429 was seen, never "vulnerable" |
| `APS-DATA-001` | Sensitive-data heuristics in responses (password hashes, tokens, PAN/SSN patterns on synthetic data) | Field path plus redacted match, confidence: low/medium |

Every result is one of: `finding`, `passed`, `skipped (reason)` or `error`. Skipped and errored tests appear in coverage and are never shown as passed.

### 1.6 Target lab

One FastAPI app with synthetic users (alice/bob user role, carol admin), orders and profiles. `/vuln` has a missing owner check, an admin route open to users, a writable `role` field, no rate limit and an over-exposed `password_hash`. `/fixed` is the same surface with correct controls. Its own OpenAPI document is the default import fixture. Seed data creates a demo project, environments for both modes and test identities, all labelled **Demo data**.

### 1.7 Frontend (`web/src/`)

App shell (240px sidebar, top bar, environment badge) with feature modules for Projects, API Definitions, Environments, Scan Runs, Findings, Reports and Settings. A typed API client is generated from the backend OpenAPI schema (`openapi-typescript`) and sends credentials: include plus the CSRF header. Tokens never go in localStorage. Tailwind tokens come from `docs/ui-ux-guide.md`. Severity badges always carry a text label. Every list implements the loading / empty / no-results / error / forbidden states.

### 1.8 Testing strategy

* **Unit**: parser limits, inventory extraction, redactor, allowlist/IP checks, check logic against recorded responses, finding fingerprinting.
* **Integration** (pytest + httpx against real Postgres via compose/testcontainers): authz on every route, scan runs against the live target-lab.
* **Negative authz matrix**: parametrised test covering every project-scoped route × {non-member, viewer, other project's owner}, all expecting a 404/403.
* **Security regression**: one named test per threat in §1.3 (e.g. `test_imported_server_url_never_contacted`, `test_redirect_to_metadata_ip_blocked`, `test_remote_ref_rejected`, `test_yaml_alias_bomb_rejected`, `test_token_absent_from_export`).
* **Schemathesis**: property-based fuzzing of APIShield's *own* API schema in CI. It is not used as a scan engine against targets, which keeps target traffic bounded.
* **Playwright**: smoke tests for login → import → register env → scan → view finding → export.

---

## 2. Repository layout (standalone `apishield` repo)

```
apishield/
├─ CLAUDE.md  SPEC.md  CLAUDE_CODE_PROMPT.md  PLAN.md  README.md
├─ docs/  (shared docs copied in) + threat-model.md, architecture.md, adr/, operator-guide.md, limitations.md, case-study.md
├─ docker-compose.yml   .env.example
├─ api/
│  ├─ pyproject.toml  uv.lock  Dockerfile  alembic.ini  migrations/
│  ├─ app/ main.py config.py routers/ schemas/ services/ domain/ repositories/ security/ audit/ scanner/checks/
│  └─ tests/ unit/ integration/ security/ fixtures/openapi/
├─ target-lab/  pyproject.toml Dockerfile app/ (vuln + fixed routers, seed) tests/
├─ web/  package.json pnpm-lock.yaml Dockerfile nginx.conf src/{app,features,components,api} tests/e2e/
└─ .github/workflows/ ci.yml (lint, types, tests, gitleaks, semgrep, osv-scanner, trivy, build)
```

---

## 3. Milestones

Each milestone is a vertical slice: backend, minimal UI where relevant, tests and docs. Open with plan review and close with the milestone report.

### M0 — Foundation *(week 1)*
Compose stack (db, api, web, target-lab skeleton), pydantic-settings config that fails fast on missing or invalid env, `/healthz` and `/readyz` (DB check), Alembic baseline, structured JSON logging with redaction filter and correlation ID middleware, security headers, CI skeleton with all scanners, `threat-model.md`, `architecture.md`, ADR-001 (no Celery), ADR-002 (cookie sessions), and low-fi wireframes of the shell.
**Exit tests:** health/ready pass and fail correctly; config rejects bad values; redactor unit tests; `docker compose up` from a clean clone; CI green.

### M1 — Accounts, projects, isolation *(week 1–2)*
Users (seeded, plus a CLI to create more; no public signup), login/logout, sessions, CSRF, login rate limit, projects, memberships, audit events, app shell and Projects UI.
**Exit tests:** negative authz matrix (starts here and grows every milestone); CSRF missing/invalid → 403; session fixation (ID rotates on login); rate limit triggers; audit rows have no secrets. → *AC: project isolation*

### M2 — OpenAPI import & inventory *(week 2)*
Upload/import JSON or YAML, all parser limits from §1.3, validation, endpoint extraction (method, path, params, declared security with global/operation override), API Definitions and endpoint inventory UI.
**Exit tests:** golden inventory for 3+ fixtures (target-lab spec, petstore-style, a security-override edge case); malformed, oversized, alias-bomb, deep-nesting and remote-`$ref` documents rejected with safe errors; `servers` stored but never fetched. → *AC: import, inventory*

### M3 — Target lab, environments, SafeHttpClient *(week 2)*
Complete target-lab vuln and fixed modes plus seed data, environment registration with allowlist and authorisation confirmation, SafeHttpClient (IP pinning, no redirects, timeouts, blocked ranges), test identities with encrypted secrets, Environments UI with host, label and confirmation.
**Exit tests:** non-allowlisted host rejected; DNS-rebinding and redirect-to-169.254.169.254 tests blocked; local lab is the default seeded environment; identity secrets never come back in API responses or logs. → *AC: default target, SSRF*

### M4 — Scan runner + AUTH-001 + BOLA-001 *(week 3)*
Scan-run model, typed host confirmation, worker, budget/concurrency/timeout enforcement, cancellation, coverage and skipped reporting, the first two checks, findings list and detail UI (summary / evidence / reproduction / impact / remediation / verification).
**Exit tests:** scan refused without environment or confirmation; budget never exceeded (asserted against target-lab request counter); timeouts honoured; **BOLA found on `/vuln`, not found on `/fixed`**; unauthenticated check produces evidence. → *AC: confirmation, BOLA, unauth, budgets*

### M5 — Remaining checks *(week 3)*
ROLE-001, MASS-001, RATE-001 (observation), DATA-001. Confidence values and wording that separate observation from inference.
**Exit tests:** each check finds the issue on `/vuln` and passes on `/fixed`; RATE-001 never exceeds its 20-request sub-budget. → *AC: role boundary*

### M6 — Reports & comparison *(week 3)*
Markdown/JSON export built only from run records (scope, target, time, coverage, skipped tests, limitations), run-to-run comparison (new/resolved/persisting), Reports UI.
**Exit tests:** export contains no tokens/cookies/passwords (seeded canary secret grep); report numbers equal DB counts; comparison correct across a vuln → fixed rerun. → *AC: redaction, reports*

### M7 — Release hardening *(end of week 3)*
Playwright smoke journey, Schemathesis job, all CI scanners green, operator guide, limitations, case study (BOLA: attack → impact → mitigation → verification), screenshots, clean-clone demo script.
**Exit tests:** full acceptance checklist below ticked with evidence links. → *AC: clean clone*

---

## 4. Acceptance criteria → milestone map

| Acceptance criterion | Milestone | Proving test(s) |
|---|---|---|
| Valid JSON/YAML imports; malformed/oversized rejected | M2 | `tests/security/test_openapi_limits.py` |
| Endpoint inventory correct for fixtures | M2 | `tests/unit/test_inventory_golden.py` |
| Local vulnerable API is default target | M3 | `test_seed_default_environment` |
| No scan without registered env + confirmation | M4 | `test_scan_requires_confirmation` |
| Imported server URLs cannot cause outbound requests/SSRF | M2, M3 | `test_imported_server_url_never_contacted`, SafeHttpClient suite |
| BOLA: vuln shows access, fixed shows denial | M4 | `test_bola_vuln_vs_fixed` |
| Unauth + role-boundary evidence-backed | M4, M5 | check integration tests |
| Secrets redacted from logs, findings, exports | M0, M6 | redactor unit tests + canary grep |
| Project data isolated server-side | M1 onward | negative authz matrix |
| Timeouts, concurrency, budgets enforced | M4 | runner tests vs target-lab counter |
| Reports contain actual run data + limitations | M6 | `test_report_matches_records` |
| Clean Docker Compose setup | M0, M7 | CI clean-clone job |

---

## 5. Decisions to confirm before M0

1. **Multi-user local accounts** (needed to demonstrate project isolation) with no self-signup. *Recommended.*
2. **In-process scan worker**, no Celery/Redis (ADR-001).
3. **Package managers:** `uv` (Python) and `pnpm` (web), both with lockfiles.
4. **Target allowlist** fixed by env config. The UI cannot widen it at runtime.
