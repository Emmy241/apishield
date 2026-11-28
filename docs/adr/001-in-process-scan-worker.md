# ADR-001: In-process scan worker instead of Celery/Redis

Status: Accepted (M0), revised M4. Date: 2026-11-27; revised 2026-11-28.

## Context
Scans send a bounded number of HTTP requests (default budget 200, hard cap set in config) to a local target and must not block API requests. The shared engineering standard allows Redis/Celery only when asynchronous jobs genuinely need them.

## Decision
Run scans in an asyncio worker inside the `api` process. The worker claims `scan_runs` rows in PostgreSQL (`SELECT … FOR UPDATE SKIP LOCKED`) and moves them through `queued → running → completed | failed | cancelled`. On startup, any `running` row left by a crash is marked `failed` with reason `worker_restarted`.

## Revision (M4)
The worker is a daemon **thread**, not an asyncio task, because the egress client (ADR-003) and the database layer are synchronous. Inside a run, a `ThreadPoolExecutor` limited to `APISHIELD_SCAN_MAX_CONCURRENCY` runs tests in parallel. A thread-safe budget is checked before every request, logins included. On startup the worker marks leftover `running` rows as `failed` with reason `worker_restarted`. It never resumes them.

## Consequences
* There is one fewer service and broker to secure, configure and scan.
* Run state is durable in Postgres, and a crash produces an honest `failed` state rather than a silent loss.
* Scans don't survive an API restart and can't scale out across machines. Both are acceptable for a local MVP.
* Revisit this decision if a scan profile needs longer than the 5-minute run timeout, or if several API replicas are introduced.
