# APIShield Architecture

`PLAN.md` holds the full design and milestone sequence. This page records what is **built**.

## Runtime (M0)

| Service | Image | Networks | Exposed | Notes |
|---|---|---|---|---|
| `web` | nginx-unprivileged + Vite build | app | `127.0.0.1:8080` | Serves SPA, proxies `/api/` to `api`, sets CSP and security headers |
| `api` | python 3.12-slim + uv venv | app, lab | none | FastAPI app factory `app.main:create_app` |
| `migrate` | same as api | app | none | One-shot `alembic upgrade head`; `api` waits for it to succeed |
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

## Frontend (M0)

App shell: a 240px sidebar that collapses below `lg`, a top bar with breadcrumb and environment badge, and a skip link. Unbuilt nav sections render disabled with their milestone. The Overview page shows live readiness from `/api/readyz` with loading, error and loaded states. `src/api/client.ts` makes same-origin, timeout-bounded `fetch` calls.

## Decisions

* [ADR-001](adr/001-in-process-scan-worker.md): in-process scan worker, no Celery/Redis
* [ADR-002](adr/002-cookie-sessions.md): server-side cookie sessions with CSRF, no browser bearer tokens
