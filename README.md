# APIShield — API Security Assessment Workbench

APIShield is a local-first workbench for testing API authorization safely. It imports an OpenAPI definition, inventories the endpoints, and runs bounded, evidence-backed security checks, but only against environments an owner has explicitly registered and confirmed they're authorised to test. It ships with a deliberately vulnerable target lab, in `/vuln` and `/fixed` versions, so every check can be demonstrated end to end.

![Scan run with findings and coverage](docs/screenshots/04-scan-run.png)

> **Status: v1.0 (M7, release hardening).** All acceptance criteria are met; see [docs/acceptance.md](docs/acceptance.md). Read the [case study](docs/case-study.md) for one finding traced from attack to verification, and [limitations](docs/limitations.md) for what this tool does *not* do.

## What it does

| Area | What you get |
|---|---|
| **Import** | Safe OpenAPI 3.0/3.1 import (JSON/YAML, 2 MB cap, alias-bomb and nesting limits, local `$ref` only) into an endpoint inventory with declared auth |
| **Targets** | Environment registration limited to an operator allowlist, with a recorded authorization confirmation; encrypted test identities |
| **Scanning** | Request budgets checked before every request, typed target confirmation, cancellation, run deadline, and complete coverage: skipped tests are never reported as passed |
| **Checks** | **AUTH-001** unauthenticated access · **BOLA-001** object-level authorization · **ROLE-001** role boundary · **DATA-001** sensitive data in responses · **MASS-001** mass assignment *(extended profile)* · **RATE-001** login rate limiting *(extended profile)* |
| **Findings** | Observed fact kept separate from inference, plus impact, remediation, verification, reproduction steps and redacted evidence |
| **Reports** | Markdown/JSON reports generated from stored records, and run comparison (new / still present / resolved / not re-tested) |

Against the bundled lab, an extended scan finds all five planted weaknesses on `/vuln` and none on `/fixed`.

## Quick start

```bash
./scripts/demo.sh
```

The script creates `.env` with random secrets (it never overwrites an existing one), builds and starts the Docker Compose stack, waits for readiness, and seeds synthetic demo data. Demo passwords are printed once. Then:

1. Open http://127.0.0.1:8080 and sign in as `owner@demo.apishield.local`.
2. Open **Projects → Demo: Target Lab assessment → New scan**.
3. Choose **Extended** and type `target-lab` to confirm.
4. Open the BOLA finding, download the report, then scan "Target lab (fixed)" and compare the two runs.

The [operator guide](docs/operator-guide.md) covers manual setup, configuration, accounts, safe scanning and maintenance.

## Security design highlights

* **Egress is locked down** ([ADR-003](docs/adr/003-pinned-egress-client.md)):
  * a single outbound client; targets must be on the hostname allowlist;
  * DNS answers are checked and the connection is pinned to the checked IP, defeating rebinding;
  * loopback, link-local, metadata, NAT64 and 6to4 addresses are refused;
  * no redirects, no proxy settings from the environment, capped timeouts and response sizes.
* **Authorization:**
  * cookie sessions with CSRF tokens tied to the session and an Origin check;
  * login rate limiting;
  * project roles resolved only on the server, with 404s that don't reveal whether something exists;
  * an access-denial matrix of 28 routes × 6 caller types.
* **Audit trail:**
  * append-only, enforced by database triggers;
  * the API connects as a least-privilege role that can't disable them ([ADR-004](docs/adr/004-least-privilege-db-role.md)).
* **Secrets:**
  * test-identity secrets encrypted at rest;
  * tokens and secrets redacted from logs, evidence and reports;
  * canary checks confirm none appear in exported reports or container logs.
* **Supply chain:**
  * lockfiles everywhere;
  * actions pinned to commit SHAs and CI images to digests;
  * Dependabot, Gitleaks, Semgrep, OSV-Scanner and Trivy.

Full threat model: [docs/threat-model.md](docs/threat-model.md).

## Testing

| Layer | What runs |
|---|---|
| API | ~600 pytest tests against PostgreSQL, including the real target lab in-process, the authorization matrix, egress tests against a live socket server, and checks for deliberately broken code |
| Target lab | Each weakness is present in `/vuln` and absent in `/fixed`; routes match the OpenAPI contract |
| Web | Vitest + Testing Library for states, accessibility, XSS-safe rendering and CSRF |
| End to end | A Playwright journey from sign-in to report download, and Schemathesis fuzzing of every operation (no 5xx), both in CI against the live stack |

```bash
# API (Python 3.12 via uv); integration tests need PostgreSQL
cd api && uv sync && TEST_DATABASE_URL=postgresql+psycopg://user:pass@127.0.0.1:5432/apishield_test uv run pytest
cd ../target-lab && uv sync && uv run pytest
cd ../web && pnpm install && pnpm lint && pnpm typecheck && pnpm test && pnpm build
# Browser smoke test against a running stack
E2E_EMAIL=... E2E_PASSWORD=... E2E_LAB_PASSWORD=... pnpm e2e
```

## Repository layout

```
api/          FastAPI app (modular monolith), Alembic migrations, scanner, tests
target-lab/   Deliberately vulnerable /vuln and corrected /fixed API (internal network only)
web/          React + TypeScript + Vite + Tailwind UI, Vitest and Playwright tests
docs/         Threat model, architecture, ADRs, operator guide, case study, acceptance, screenshots
scripts/      demo.sh: clean clone to running demo
.github/      CI (lint, types, tests, e2e, fuzzing, secret/SAST/dependency/container scans), Dependabot
```

## Responsible use

Use only synthetic data, and only on systems you're authorised to test. The target allowlist, recorded authorization and typed confirmation are there to make unauthorised scanning hard. They don't replace permission.
