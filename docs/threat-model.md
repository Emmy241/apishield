# APIShield Threat Model

Version 0.1 (M0). Review it at every milestone. A control only counts as **Implemented** once a test proves it; anything else is marked **Planned** with the milestone that delivers it.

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
| T1 | Unauthorised scanning of third-party hosts (Elevation/abuse) | Config-only target allowlist; explicit authorisation confirmation; typed host confirmation per scan | Planned M3/M4 |
| T2 | SSRF through spec `servers`, remote `$ref`, redirects or DNS rebinding (Elevation) | `servers` never used for requests; local `$ref` only; SafeHttpClient pins resolved IP, no redirects, blocks link-local/metadata ranges | Planned M2/M3 |
| T3 | Scan traffic escapes the lab (Elevation) | `lab` network is `internal: true`; only `api` joins it | Implemented M0 (CI network test) |
| T4 | Credential leakage via logs (Information disclosure) | Central redactor on all log messages and extras; access log records path only (no query string); exception type only, no tracebacks | Implemented M0 (`test_redaction.py`, `test_middleware.py`) |
| T5 | Secret leakage via configuration errors | `ConfigError` lists variable names and rules, never values; exception chain suppressed; `SecretStr` repr | Implemented M0 (`test_config.py`) |
| T6 | Information leakage via error responses | Safe 500 body with request ID only; validation errors omit input values; readiness returns ok/fail only | Implemented M0 |
| T7 | Weak or default secrets in deployment | Startup rejects short, low-variety or placeholder secret keys; compose refuses to start without DB credentials | Implemented M0 |
| T8 | Clickjacking, MIME sniffing, script injection in UI (Tampering) | CSP, `X-Frame-Options: DENY`, `nosniff` on api and web; lint rule bans `dangerouslySetInnerHTML` | Implemented M0 (headers + lint); stored-XSS tests Planned M4 |
| T9 | Cross-project data access (Information disclosure) | Membership-scoped repositories; 404 on unseen resources; negative authz matrix | Planned M1 |
| T10 | Session theft / CSRF (Spoofing) | HttpOnly SameSite=Strict cookie; CSRF token; lint rule bans localStorage/sessionStorage; Secure cookies enforced in production | Partial M0 (config rule + lint); Planned M1 |
| T11 | Brute-force login (Spoofing) | Rate limit per IP+username; Argon2id | Planned M1 |
| T12 | Malicious OpenAPI input: size, YAML alias bombs, deep nesting (DoS) | Streaming size cap, alias/depth limits, endpoint cap | Planned M2 |
| T13 | Excessive traffic against target (DoS) | Request budget, concurrency cap, timeouts | Planned M4 |
| T14 | Log injection / request-ID spoofing (Tampering) | Incoming `X-Request-ID` accepted only if `[A-Za-z0-9-]{8,64}`; JSON log encoding | Implemented M0 |
| T15 | Container breakout / lateral movement | Non-root users, read-only root FS, `cap_drop: ALL`, `no-new-privileges`; only web publishes a port, on 127.0.0.1 | Implemented M0 (config); image scan via Trivy in CI |
| T16 | Vulnerable dependencies | Lockfiles; OSV-Scanner and Trivy in CI | Implemented M0 (CI job; not yet run) |
| T17 | Repudiation of sensitive actions | Append-only audit events with actor and correlation ID | Planned M1 |

## Assumptions

* Single-host, local deployment for demonstration. No internet-facing hosting.
* Only synthetic data. The target lab is intentionally insecure and must never be exposed.
* The operator controls `.env` and the target allowlist.
