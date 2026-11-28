# APIShield Threat Model

Version 1.0 (M7). Review it at every milestone. A control only counts as **Implemented** once a test proves it; anything else is marked **Planned** with the milestone that delivers it.

## System and trust boundaries

```
[Analyst browser] --TB1--> [web / nginx] --> [api] --TB2--> [PostgreSQL]
                                               |
                                               +--TB3 (lab network, internal)--> [target-lab]
[Imported OpenAPI document] --TB4 (untrusted content)--> [api parser]
```

| Boundary | Crossing | Why it matters |
|---|---|---|
| TB1 | Browser → web/api | Unauthenticated callers, CSRF, XSS payloads in rendered data |
| TB2 | api → database | Injection, credential exposure, cross-project data access |
| TB3 | api → scan target | The product's purpose is sending attack-like traffic. That traffic must reach only authorised targets. |
| TB4 | Uploaded spec → parser | Attacker-controlled structure and URLs |

## Assets

API credentials of synthetic test identities; imported specs; scan results and evidence; workbench user accounts and sessions; `APISHIELD_SECRET_KEY`; the database credentials.

## Threats and controls

| # | Threat (STRIDE) | Control | Status |
|---|---|---|---|
| T1 | Unauthorised scanning of third-party hosts (Elevation/abuse) | Operator-only hostname allowlist (no IPs/wildcards; re-checked on every request, not just at registration); owner-only registration with strict `confirm_authorised: true`, recorded actor/time/statement; typed host confirmation per scan | Implemented M3 (`test_environments.py`) and M4: every scan requires typing the environment's host (`test_scans.py`) |
| T2 | SSRF through spec `servers`, remote `$ref`, redirects or DNS rebinding (Elevation) | `servers` stored as display metadata only; any `$ref` that is not a local `#/` pointer rejects the whole document (location reported, URL never echoed); parser performs no I/O. SafeHttpClient (IP pinning, no redirects, blocked ranges) for scan traffic. | Implemented M2 (import) and M3 (SafeHttpClient, ADR-003: `test_egress.py` against a live socket server, covering rebinding, redirect to metadata, blocked ranges incl. NAT64/6to4/IPv4-mapped, proxy env, timeouts, size and gzip bombs) |
| T3 | Scan traffic escapes the lab (Elevation) | `lab` network is `internal: true`; only `api` joins it | Implemented M0 (CI network test) |
| T4 | Credential leakage via logs (Information disclosure) | Central redactor on all log messages and extras; access log records path only (no query string); exception type only, no tracebacks | Implemented M0 (`test_redaction.py`, `test_middleware.py`) |
| T5 | Secret leakage via configuration errors | `ConfigError` lists variable names and rules, never values; exception chain suppressed; `SecretStr` repr | Implemented M0 (`test_config.py`) |
| T6 | Information leakage via error responses | Safe 500 body with request ID only; validation errors omit input values; readiness returns ok/fail only | Implemented M0 |
| T7 | Weak or default secrets in deployment | Startup rejects short, low-variety or placeholder secret keys; compose refuses to start without DB credentials | Implemented M0 |
| T8 | Clickjacking, MIME sniffing, script injection in UI (Tampering) | CSP, `X-Frame-Options: DENY`, `nosniff` on api and web; lint rule bans `dangerouslySetInnerHTML` | Implemented M0 (headers + lint); stored-XSS tests Planned M4 |
| T9 | Cross-project data access (Information disclosure) | `require_project_role` resolves role from the membership table only; non-members get 404 identical to a missing ID; request models forbid unknown fields | Implemented M1 (`test_authz_matrix.py`: 7 routes × 6 caller types, existence-oracle test, route-coverage guard; mutation-tested) |
| T10 | Session theft / CSRF (Spoofing) | Opaque 256-bit token in an HttpOnly, SameSite=Strict, Path=/api cookie; only its SHA-256 is stored; CSRF token = HMAC(secret, session) on every unsafe method; Origin allowlist; no browser storage (lint rule + test) | Implemented M1 (`test_auth.py`) |
| T11 | Brute-force login and password spraying (Spoofing) | Sliding-window limits of 5/min per (IP, email) and 30/min per IP, applied before password check; Argon2id; nginx overwrites `X-Forwarded-For` | Implemented M1 (`test_auth.py`; spoofed-XFF check in compose e2e) |
| T18 | User enumeration via login | Identical 401 body for unknown, wrong-password and inactive accounts; dummy Argon2 verify for unknown emails | Implemented M1 |
| T19 | Session fixation / replay after logout | New token on every login, presented token destroyed; logout deletes the server-side row; idle (30 min) and absolute (8 h) expiry | Implemented M1 |
| T20 | Audit trail tampering (Repudiation) | Database triggers reject UPDATE, DELETE and TRUNCATE on `audit_events`; the API connects as a least-privilege role that has only INSERT/SELECT on it and owns nothing, so it cannot disable the triggers either (ADR-004); no FKs, so history outlives deleted users/projects | Implemented M1 + M7 (`test_audit.py`, `test_db_roles.py`, CI live check) |
| T22 | Cross-project access to definitions (BOLA) | Definition and endpoint queries always filter by the path project's ID; a foreign definition ID under your own project returns the same 404 as a missing one | Implemented M2 (matrix extended to 11 routes; mutation-tested) |
| T23 | Stored XSS via document strings (titles, summaries, server URLs) | Rendered as text only; server URLs are never links; lint rule bans `dangerouslySetInnerHTML` | Implemented M2 (web tests) |
| T24 | Test-identity credential theft (Information disclosure) | Fernet encryption at rest with an HKDF-derived purpose key; no response model has a secret field; `has_secret` only; owner-only create/delete; never in logs or audit; lab gets only its own env var | Implemented M3 (`test_environments.py`, compose e2e log scan) |
| T25 | Cross-project access to environments/identities (BOLA) | Every lookup filtered by the path project; foreign IDs under your own project return 404 | Implemented M3 (matrix: 18 routes; mutation-tested) |
| T26 | Credential or secret leakage through scan evidence | Evidence stores redacted request lines (Authorization shown as `Bearer [REDACTED] (identity)`), key- and pattern-redacted bodies capped at 2,000 chars; login requests/responses are never stored; reproduction steps use labels, not tokens | Implemented M4 (`test_scanner_units.py`, DB dump assertions in `test_scans.py`, container log scan) |
| T27 | Misleading assurance (untested shown as passed) | Every planned check x endpoint is recorded; unrun tests are `skipped` with a reason; early stops are explained; UI states that no findings is not proof of security | Implemented M4 |
| T28 | Scanner side effects on the target (Tampering / DoS against the tested system) | Read-only baseline profile by default; writes (MASS-001) and failed-login bursts (RATE-001) only in the opt-in extended profile, run last; MASS-001 restores the changed attribute and verifies, reporting a failed restore prominently; RATE-001 uses a random non-existent username (no real account can be locked) and stops at the first 429/423 or 20 attempts | Implemented M5 (`test_scans_m5.py`: no writes in baseline via lab per-path counters; role restored; login POSTs <= 20 + identity logins) |
| T29 | Sensitive values copied into findings | DATA-001 masks each detected field (`[REDACTED: kind]`) before evidence is created, in addition to the key- and pattern-based redactor | Implemented M5 |
| T30 | Secret leakage through exported reports | Reports built from stored (already redacted) records, then every string pattern-redacted again; tested with a canary identity secret, the lab password, session cookie, CSRF token and hash prefixes | Implemented M6 (`test_reports.py`, compose e2e) |
| T31 | Report injection (Markdown/HTML from imported documents or target responses) | Untrusted inline text HTML-escaped and Markdown-escaped, newlines collapsed; evidence in fences longer than any backtick run; downloads served as attachments with `nosniff` and a `default-src 'none'` CSP | Implemented M6 (`test_report_rendering.py`) |
| T32 | False assurance from run comparison | A finding is 'resolved' only if the current run re-tested the same check and operation and it passed; otherwise 'not re-tested'; warnings for different targets, definitions, profiles and early stops | Implemented M6 (mutation-checked) |
| T33 | Malformed input causing server errors (e.g. NUL characters reaching PostgreSQL) | Every request model rejects NUL anywhere in the payload; the OpenAPI parser rejects NUL in raw bytes, string values and keys; Schemathesis fuzzes every operation in CI | Implemented M7 (`test_input_hardening.py`; found by Schemathesis) |
| T34 | Compromised CI dependency (supply chain) | Actions pinned to commit SHAs, tool images to digests, lockfiles everywhere, `contents: read` permissions, no secrets in CI, Dependabot for updates | Implemented M7 |
| T21 | Ownerless projects / privilege lock-out | Last owner cannot be demoted or removed; owner rows locked during the check to prevent races | Implemented M1 (`test_projects.py`) |
| T12 | Malicious OpenAPI input: size, YAML alias bombs, deep nesting, object construction (DoS / RCE) | nginx 3 MB cap; API streams the body and stops past 2 MB (413); media-type allowlist (415); JSON depth pre-scan before `json.loads`; YAML SafeLoader subclass capping aliases (100), depth (64) and nodes (250k), no Python object tags; caps on paths (2,000) and operations (5,000); `$ref` hop limit | Implemented M2 |
| T13 | Excessive traffic against target (DoS) | Request budget, concurrency cap, timeouts, response-size cap | Implemented M3 (timeouts, size cap) and M4: thread-safe budget taken before every request incl. logins, DB constraint `requests_used <= request_budget`, concurrency cap, run deadline, cancellation; budget proven against the lab's own request counter (`test_scans.py`, compose e2e) |
| T14 | Log injection / request-ID spoofing (Tampering) | Incoming `X-Request-ID` accepted only if `[A-Za-z0-9-]{8,64}`; JSON log encoding | Implemented M0 |
| T15 | Container breakout / lateral movement | Non-root users, read-only root FS, `cap_drop: ALL`, `no-new-privileges`; only web publishes a port, on 127.0.0.1 | Implemented M0 (config); image scan via Trivy in CI |
| T16 | Vulnerable dependencies | Lockfiles; OSV-Scanner and Trivy in CI | Implemented M0 (CI job; not yet run) |
| T17 | Repudiation of sensitive actions | Audit events for login success/failure, logout, user creation, project create/update and member add/role change/remove, each with actor, project, request ID and redacted details | Implemented M1 (`test_audit.py`) |

## Assumptions

* Single-host, local deployment for demonstration. No internet-facing hosting.
* Only synthetic data. The target lab is intentionally insecure and must never be exposed.
* The operator controls `.env` and the target allowlist.
