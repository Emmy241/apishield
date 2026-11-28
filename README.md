# APIShield — API Security Assessment Workbench

APIShield is a local-first workbench that imports OpenAPI definitions, inventories endpoints and runs bounded security checks against explicitly registered and authorised test environments. By default it targets only a bundled, deliberately vulnerable lab API.

> **Status: M6 (reports and comparison).** Budgeted scans with typed target confirmation and six checks: unauthenticated access, BOLA, role boundary, sensitive data (read-only baseline profile), plus mass assignment and login rate limiting (opt-in extended profile). Against the bundled lab, an extended scan finds all five weaknesses on `/vuln` and none on `/fixed`. Reports (Markdown/JSON) and run-to-run comparison are generated from stored records. M7 is release hardening. See [PLAN.md](PLAN.md) for milestones and [docs/limitations.md](docs/limitations.md) for current gaps.

## Quick start (Docker)

```bash
cp .env.example .env
# Fill POSTGRES_PASSWORD, APISHIELD_SECRET_KEY and TARGET_LAB_PASSWORD, e.g.:
python -c "import secrets; print(secrets.token_urlsafe(48))"
docker compose up -d --build
curl http://127.0.0.1:8080/api/readyz   # {"status":"ready","checks":{"database":"ok"}}

# Create synthetic demo accounts. Passwords are random and printed ONCE.
docker compose run --rm api python -m app.cli seed-demo

# Or create your own account (password is prompted, never passed as an argument)
docker compose run --rm api python -m app.cli create-user --email you@example.local --name "You"
```

Open http://127.0.0.1:8080 and sign in. Only the web container publishes a port, and only on localhost. If you open the UI on a different host or port, add it to `APISHIELD_ALLOWED_ORIGINS`.

The demo seed creates an owner, analyst and viewer on one project, plus an **outsider** who owns a separate project. It also registers the bundled target lab (`/vuln` and `/fixed`) as the demo project's environments, with alice, bob and carol as test identities. Re-running `seed-demo` adds anything missing without changing existing accounts. Sign in as the outsider to see project isolation: the other project doesn't exist for that account.

## Local development (no Docker)

Requires [uv](https://docs.astral.sh/uv/) and pnpm 9.

```bash
# API (Python 3.12, installed by uv)
cd api
uv sync
uv run pytest                     # unit tests; integration tests need TEST_DATABASE_URL
uv run ruff check . && uv run ruff format --check . && uv run mypy app tests

# Integration tests against PostgreSQL
TEST_DATABASE_URL=postgresql+psycopg://user:pass@127.0.0.1:5432/apishield_test uv run pytest

# Target lab
cd ../target-lab && uv sync && uv run pytest

# Web
cd ../web
pnpm install
pnpm dev                          # proxies /api to 127.0.0.1:8000
pnpm lint && pnpm typecheck && pnpm test && pnpm build
```

## Security posture

* [Threat model](docs/threat-model.md): each control is marked Implemented or Planned
* [Architecture](docs/architecture.md) and [ADRs](docs/adr/)
* Only synthetic data. Never point APIShield at systems you aren't authorised to test.

## Repository layout

```
api/          FastAPI app, Alembic migrations, tests
target-lab/   Deliberately vulnerable local fixture API (internal network only)
web/          React + TypeScript + Vite + Tailwind UI
docs/         Shared standards, threat model, architecture, ADRs, wireframes, limitations
.github/      CI: lint, types, tests, Gitleaks, Semgrep, OSV-Scanner, Trivy, compose smoke test
```
