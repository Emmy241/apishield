"""In-process scan worker (ADR-001, revised in M4: a thread rather than asyncio, because the
egress client and database layer are synchronous).

* On start, runs left ``running`` by a previous process are marked failed
  (``worker_restarted``) - never silently resumed or lost.
* Queued runs are claimed with ``FOR UPDATE SKIP LOCKED`` so a second process could never
  run the same scan twice.
"""

from __future__ import annotations

import logging
import threading
import uuid
from collections.abc import Callable
from datetime import UTC, datetime

from sqlalchemy import select, update
from sqlalchemy.orm import Session as DbSession

from app.config import Settings
from app.models import ScanRun, ScanStatus
from app.scanner.runner import run_scan
from app.security.crypto import SecretBox
from app.security.egress import SafeHttpClient

log = logging.getLogger("apishield.scanner.worker")


def recover_interrupted(session_factory: Callable[[], DbSession]) -> int:
    with session_factory() as db:
        result = db.execute(
            update(ScanRun)
            .where(ScanRun.status == ScanStatus.RUNNING)
            .values(
                status=ScanStatus.FAILED,
                failure_reason="worker_restarted",
                finished_at=datetime.now(UTC),
            )
        )
        db.commit()
        return int(result.rowcount or 0)  # type: ignore[attr-defined]


def claim_next(session_factory: Callable[[], DbSession]) -> uuid.UUID | None:
    with session_factory() as db:
        run = db.scalars(
            select(ScanRun)
            .where(ScanRun.status == ScanStatus.QUEUED)
            .order_by(ScanRun.created_at)
            .limit(1)
            .with_for_update(skip_locked=True)
        ).first()
        if run is None:
            return None
        run.status = ScanStatus.RUNNING
        run.started_at = datetime.now(UTC)
        db.commit()
        return run.id


def process_one(
    session_factory: Callable[[], DbSession],
    http: SafeHttpClient,
    secret_box: SecretBox,
    settings: Settings,
) -> uuid.UUID | None:
    run_id = claim_next(session_factory)
    if run_id is None:
        return None
    try:
        run_scan(session_factory, run_id, http, secret_box, settings)
    except Exception:
        log.exception("scan crashed", extra={"run_id": str(run_id)})
        with session_factory() as db:
            db.execute(
                update(ScanRun)
                .where(ScanRun.id == run_id, ScanRun.status == ScanStatus.RUNNING)
                .values(
                    status=ScanStatus.FAILED,
                    failure_reason="internal_error",
                    finished_at=datetime.now(UTC),
                )
            )
            db.commit()
    return run_id


class ScanWorker:
    def __init__(
        self,
        session_factory: Callable[[], DbSession],
        http: SafeHttpClient,
        secret_box: SecretBox,
        settings: Settings,
    ) -> None:
        self._args = (session_factory, http, secret_box, settings)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, name="scan-worker", daemon=True)

    def start(self) -> None:
        recovered = recover_interrupted(self._args[0])
        if recovered:
            log.warning("marked interrupted scans as failed", extra={"count": recovered})
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=10)

    def _loop(self) -> None:
        poll = self._args[3].scan_worker_poll_seconds
        while not self._stop.is_set():
            try:
                if process_one(*self._args) is None:
                    self._stop.wait(poll)
            except Exception:
                log.exception("scan worker iteration failed")
                self._stop.wait(poll * 5)
