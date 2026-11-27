# APIShield — API Security Assessment Workbench

## Product objective
A local-first API security workbench that imports OpenAPI, inventories endpoints and runs bounded security checks against explicitly registered and authorised test environments.

## Target users
Security engineers, application/cloud engineers and technology/cyber risk practitioners.

## Technology baseline
FastAPI, Python, PostgreSQL, React, TypeScript, Schemathesis/pytest, Docker Compose, GitHub Actions.

## Functional scope
- Import and validate OpenAPI 3.x JSON/YAML with size limits.
- Endpoint inventory with method, path, parameters and declared auth requirements.
- Explicit environment registration, target confirmation, request budgets and timeouts.
- Synthetic test identities for multiple users and roles.
- Controlled checks for unauthenticated access, BOLA/IDOR, role boundaries, mass assignment, low-budget rate-limit observation and sensitive data exposure heuristics.
- Evidence-backed findings with confidence, reproduction, impact, remediation and regression test.
- Markdown/JSON reports and historical scan comparison.

## Architecture
React UI -> FastAPI API -> OpenAPI parser -> environment/target allowlist -> bounded scan runner -> controlled local vulnerable API -> evidence and finding normaliser -> PostgreSQL. Imported server URLs must never trigger arbitrary outbound requests. Local vulnerable API is the default target.

## Threat model
Assets: API credentials, imported specs, scan results and evidence. Threats: unauthorised scanning, SSRF through server URLs, credential leakage, cross-project access, malicious OpenAPI input, excessive traffic and stored XSS. Controls: explicit target allowlist, local fixture default, URL validation, redaction, parser limits, request budgets, authorization and safe rendering.

## UI/UX specification
Navigation: Projects, API Definitions, Environments, Scan Runs, Findings, Reports, Settings. Environment setup shows target host, environment label and authorisation confirmation. Scan setup shows selected profile, identities and request budget. Findings detail separates summary, evidence, reproduction, impact, remediation and verification. Scan results disclose skipped tests and coverage limitations.

## Acceptance criteria
- [ ] Valid OpenAPI JSON/YAML imports; malformed and oversized documents are safely rejected.
- [ ] Endpoint inventory is correct for supplied fixtures.
- [ ] Local vulnerable API is the default target.
- [ ] No scan starts without a registered environment and explicit confirmation.
- [ ] Imported server URLs cannot cause arbitrary outbound requests or SSRF.
- [ ] BOLA test demonstrates cross-user access in vulnerable fixture and denial in fixed fixture.
- [ ] Unauthenticated and role-boundary checks produce evidence-backed results.
- [ ] Secrets and tokens are redacted from logs, findings and exports.
- [ ] Project data is isolated by server-side authorization.
- [ ] Timeouts, concurrency and request budgets are enforced.
- [ ] Reports contain actual run data and limitations.
- [ ] Clean Docker Compose setup works from a clean clone.

## Non-functional requirements
- Docker Compose local deployment, environment-based configuration and database migrations.
- Server-side authorization, deny-by-default, input validation and safe error handling.
- Structured logs and audit events that do not contain secrets or sensitive payloads.
- Unit, integration, negative authorization and security regression tests.
- CI: lint, type-check, tests, secret scanning, SAST, dependency scanning and container scanning.
- Health/readiness checks, `.env.example`, seeded synthetic data and reproducible demo instructions.
- Document assumptions, coverage, limitations and security decisions.

## Explicit exclusions
Do not turn the MVP into a broad commercial platform. Do not claim certification, exhaustive vulnerability detection, customer adoption or production deployment. Do not connect to real third-party targets or cloud accounts without explicit configuration and authorisation.
