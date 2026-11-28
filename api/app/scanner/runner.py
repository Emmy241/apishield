"""Executes one scan run end to end.

State machine: queued -> running -> completed | cancelled | failed. A run that stops early
(budget, timeout, cancellation, blocked target) still records every planned test, with the
stop reason on anything not executed, so coverage is always complete and honest.
"""

from __future__ import annotations

import logging
import threading
import time
import uuid
from collections import Counter
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from app import audit
from app.config import Settings
from app.models import (
    ApiEndpoint,
    AuditOutcome,
    Environment,
    Finding,
    ScanResult,
    ScanRun,
    ScanStatus,
    TestIdentity,
)
from app.scanner.checks import Check, PlanContext, PlannedTest, TestOutcome, fingerprint
from app.scanner.context import Budget, ScanContext, StopScanError
from app.scanner.registry import PROFILE_DESCRIPTIONS, checks_for
from app.security.crypto import SecretBox
from app.security.egress import SafeHttpClient

log = logging.getLogger("apishield.scanner")
CANCEL_POLL_SECONDS = 0.5


def _cancel_probe(
    session_factory: Callable[[], DbSession], run_id: uuid.UUID
) -> Callable[[], bool]:
    last = [0.0, False]
    lock = threading.Lock()

    def probe() -> bool:
        with lock:
            now = time.monotonic()
            if not last[1] and now - last[0] >= CANCEL_POLL_SECONDS:
                last[0] = now
                with session_factory() as db:
                    last[1] = bool(
                        db.scalar(select(ScanRun.cancel_requested).where(ScanRun.id == run_id))
                    )
            return bool(last[1])

    return probe


def _run_check(
    check: Check, ctx: ScanContext, tests: list[PlannedTest], concurrency: int
) -> list[tuple[PlannedTest, TestOutcome]]:
    def one(test: PlannedTest) -> TestOutcome:
        if test.skip_reason:
            return TestOutcome("skipped", test.skip_reason)
        if ctx.stopped:
            return TestOutcome("skipped", ctx.stopped)
        try:
            return check.execute(ctx, test)
        except StopScanError as exc:
            return TestOutcome("skipped", exc.reason)
        except Exception:
            log.exception("check failed", extra={"check": check.id, "path": test.path})
            return TestOutcome("error", "internal error while running this test")

    with ThreadPoolExecutor(max_workers=max(1, concurrency), thread_name_prefix="scan") as pool:
        return list(zip(tests, pool.map(one, tests), strict=True))


def run_scan(
    session_factory: Callable[[], DbSession],
    run_id: uuid.UUID,
    http: SafeHttpClient,
    secret_box: SecretBox,
    settings: Settings,
) -> None:
    with session_factory() as db:
        run = db.get(ScanRun, run_id)
        if run is None or run.status is not ScanStatus.RUNNING:
            return
        env = db.get(Environment, run.environment_id)
        endpoints = list(
            db.scalars(
                select(ApiEndpoint)
                .where(
                    ApiEndpoint.definition_id == run.definition_id,
                    ApiEndpoint.project_id == run.project_id,
                )
                .order_by(ApiEndpoint.path, ApiEndpoint.method)
            )
        )
        identities = list(
            db.scalars(
                select(TestIdentity)
                .where(
                    TestIdentity.environment_id == run.environment_id,
                    TestIdentity.project_id == run.project_id,
                )
                .order_by(TestIdentity.created_at)
            )
        )
        if env is None or env.base_url != run.target_base_url:
            _finish(db, run, ScanStatus.FAILED, failure="environment changed or missing")
            return
        db.expunge_all()

    ctx = ScanContext(
        http=http,
        environment=env,
        budget=Budget(run.request_budget),
        deadline=time.monotonic() + settings.scan_run_timeout_seconds,
        secret_box=secret_box,
        is_cancelled=_cancel_probe(session_factory, run_id),
    )
    plan_ctx = PlanContext(endpoints=endpoints, identities=identities, environment=env)

    included, excluded = checks_for(run.profile)
    results: list[tuple[Check, PlannedTest, TestOutcome]] = []
    for check in included:
        tests = check.plan(plan_ctx)
        for test, outcome in _run_check(check, ctx, tests, run.concurrency):
            results.append((check, test, outcome))

    with session_factory() as db:
        run = db.get(ScanRun, run_id)
        if run is None:
            return
        run.requests_used = ctx.budget.used
        counts: dict[str, Counter[str]] = {}
        findings = 0
        for check, test, outcome in results:
            counts.setdefault(check.id, Counter())[outcome.outcome] += 1
            finding_id = None
            if outcome.finding is not None:
                f = outcome.finding
                finding = Finding(
                    project_id=run.project_id,
                    run_id=run.id,
                    check_id=check.id,
                    check_version=check.version,
                    severity=f.severity,
                    confidence=f.confidence,
                    title=f.title[:200],
                    method=test.method,
                    path=test.path,
                    summary=f.summary,
                    observed=f.observed,
                    inference=f.inference,
                    impact=f.impact,
                    remediation=f.remediation,
                    verification=f.verification,
                    reproduction=f.reproduction,
                    evidence=f.evidence,
                    fingerprint=fingerprint(check.id, test.method, test.path),
                )
                db.add(finding)
                db.flush()
                finding_id = finding.id
                findings += 1
            db.add(
                ScanResult(
                    run_id=run.id,
                    project_id=run.project_id,
                    check_id=check.id,
                    method=test.method,
                    path=test.path,
                    outcome=outcome.outcome,
                    reason=(outcome.reason or "")[:300] or None,
                    finding_id=finding_id,
                )
            )

        coverage: dict[str, Any] = {
            "endpoints_in_definition": len(endpoints),
            "identities": [{"label": i.label, "role": i.role_label} for i in identities],
            "stopped_reason": ctx.stopped,
            "checks": [
                {
                    "check_id": check.id,
                    "name": check.name,
                    "version": check.version,
                    "planned": sum(counts.get(check.id, Counter()).values()),
                    **{
                        k: counts.get(check.id, Counter())[k]
                        for k in ("finding", "passed", "inconclusive", "skipped", "error")
                    },
                }
                for check in included
            ],
            "profile": run.profile,
            "profile_description": PROFILE_DESCRIPTIONS.get(run.profile, ""),
            "checks_not_in_profile": [
                {
                    "check_id": c.id,
                    "name": c.name,
                    "reason": f"not part of the {run.profile} profile",
                }
                for c in excluded
            ],
            "limitations": [
                "Only GET/HEAD requests are sent, except MASS-001 and RATE-001 in the extended "
                "profile.",
                "ROLE-001 identifies administrative operations by path segment or tag (heuristic).",
                "DATA-001 inspects JSON responses of parameter-free GET operations only.",
                "Path parameter values are discovered from collection endpoints only.",
                "A passed result means the control held for the tested object and identities, "
                "not that the endpoint is secure in general.",
            ],
        }
        run.coverage = coverage
        status = ScanStatus.CANCELLED if ctx.stopped == "cancelled" else ScanStatus.COMPLETED
        _finish(db, run, status, failure=None, findings=findings)


def _finish(
    db: DbSession,
    run: ScanRun,
    status: ScanStatus,
    *,
    failure: str | None,
    findings: int = 0,
) -> None:
    run.status = status
    run.failure_reason = failure
    run.finished_at = datetime.now(UTC)
    audit.record(
        db,
        action=f"scan.{status.value}",
        outcome=AuditOutcome.SUCCESS if status is ScanStatus.COMPLETED else AuditOutcome.FAILURE,
        actor_user_id=run.created_by,
        project_id=run.project_id,
        resource_type="scan_run",
        resource_id=run.id,
        details={
            "requests_used": run.requests_used,
            "request_budget": run.request_budget,
            "findings": findings,
            "stopped_reason": (run.coverage or {}).get("stopped_reason"),
            "failure": failure,
        },
    )
    db.commit()
