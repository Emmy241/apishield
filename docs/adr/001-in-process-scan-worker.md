# ADR-001: In-process scan worker instead of Celery/Redis

Status: Accepted (M0). Date: 2026-11-27.

## Context
Scans send a bounded number of HTTP requests (default budget 200, hard cap set in config) to a local target and must not block API requests. The shared engineering standard allows Redis/Celery only when asynchronous jobs genuinely need them.

## Decision
Run scans in an asyncio worker inside the `api` process. The worker claims `scan_runs` rows in PostgreSQL (`SELECT … FOR UPDATE SKIP LOCKED`) and moves them through `queued → running → completed | failed | cancelled`. On startup, any `running` row left by a crash is marked `failed` with reason `worker_restarted`.

## Consequences
* There is one fewer service and broker to secure, configure and scan.
* Run state is durable in Postgres, and a crash produces an honest `failed` state rather than a silent loss.
* Scans don't survive an API restart and can't scale out across machines. Both are acceptable for a local MVP.
* Revisit this decision if a scan profile needs longer than the 5-minute run timeout, or if several API replicas are introduced.
