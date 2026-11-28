"""Scan run lifecycle and findings. Every query is scoped by the verified project."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from app import audit
from app.config import Settings
from app.models import (
    ApiDefinition,
    Environment,
    Finding,
    Project,
    ProjectMember,
    ScanResult,
    ScanRun,
    ScanStatus,
    User,
)


class ScanRequestError(ValueError):
    pass


class NotFoundError(Exception):
    pass


class ConflictError(Exception):
    pass


def start(
    db: DbSession,
    *,
    actor: User,
    project: Project,
    environment_id: uuid.UUID,
    definition_id: uuid.UUID,
    request_budget: int,
    confirm_host: str,
    settings: Settings,
    profile: str = "baseline",
) -> ScanRun:
    env = db.scalar(
        select(Environment).where(
            Environment.id == environment_id, Environment.project_id == project.id
        )
    )
    definition = db.scalar(
        select(ApiDefinition).where(
            ApiDefinition.id == definition_id, ApiDefinition.project_id == project.id
        )
    )
    if env is None or definition is None:
        raise NotFoundError
    if confirm_host.strip().lower() != env.host:
        raise ScanRequestError(
            "Type the environment's host exactly to confirm the target of this scan."
        )
    if env.host not in settings.target_host_allowlist:
        raise ScanRequestError("This environment's host is no longer on the target allowlist.")
    if request_budget > settings.scan_max_request_budget:
        raise ScanRequestError(f"Request budget may not exceed {settings.scan_max_request_budget}.")
    run = ScanRun(
        project_id=project.id,
        environment_id=env.id,
        definition_id=definition.id,
        profile=profile,
        status=ScanStatus.QUEUED,
        target_base_url=env.base_url,
        confirmed_host=env.host,
        request_budget=request_budget,
        concurrency=settings.scan_max_concurrency,
        coverage={},
        created_by=actor.id,
    )
    db.add(run)
    db.flush()
    audit.record(
        db,
        action="scan.start",
        actor_user_id=actor.id,
        project_id=project.id,
        resource_type="scan_run",
        resource_id=run.id,
        details={
            "target": env.base_url,
            "confirmed_host": env.host,
            "definition_id": str(definition.id),
            "request_budget": request_budget,
            "profile": profile,
        },
    )
    db.commit()
    return run


def list_runs(db: DbSession, project_id: uuid.UUID) -> list[ScanRun]:
    return list(
        db.scalars(
            select(ScanRun)
            .where(ScanRun.project_id == project_id)
            .order_by(ScanRun.created_at.desc())
        )
    )


def list_runs_for_user(db: DbSession, user_id: uuid.UUID) -> list[tuple[ScanRun, Project]]:
    rows = db.execute(
        select(ScanRun, Project)
        .join(Project, Project.id == ScanRun.project_id)
        .join(ProjectMember, ProjectMember.project_id == Project.id)
        .where(ProjectMember.user_id == user_id)
        .order_by(ScanRun.created_at.desc())
        .limit(200)
    ).all()
    return [(r, p) for r, p in rows]


def get_run(db: DbSession, project_id: uuid.UUID, run_id: uuid.UUID) -> ScanRun:
    run = db.scalar(select(ScanRun).where(ScanRun.id == run_id, ScanRun.project_id == project_id))
    if run is None:
        raise NotFoundError
    return run


def cancel(db: DbSession, *, actor: User, project_id: uuid.UUID, run_id: uuid.UUID) -> ScanRun:
    run = db.scalar(
        select(ScanRun)
        .where(ScanRun.id == run_id, ScanRun.project_id == project_id)
        .with_for_update()
    )
    if run is None:
        raise NotFoundError
    if run.status is ScanStatus.QUEUED:
        run.status = ScanStatus.CANCELLED
        run.finished_at = datetime.now(UTC)
        run.coverage = {"stopped_reason": "cancelled", "checks": []}
    elif run.status is ScanStatus.RUNNING:
        run.cancel_requested = True
    else:
        raise ConflictError
    audit.record(
        db,
        action="scan.cancel_requested",
        actor_user_id=actor.id,
        project_id=project_id,
        resource_type="scan_run",
        resource_id=run.id,
    )
    db.commit()
    return run


def results(db: DbSession, project_id: uuid.UUID, run_id: uuid.UUID) -> list[ScanResult]:
    get_run(db, project_id, run_id)
    return list(
        db.scalars(
            select(ScanResult)
            .where(ScanResult.run_id == run_id, ScanResult.project_id == project_id)
            .order_by(ScanResult.check_id, ScanResult.path, ScanResult.method)
        )
    )


def list_findings(
    db: DbSession, project_id: uuid.UUID, run_id: uuid.UUID | None = None
) -> list[Finding]:
    stmt = select(Finding).where(Finding.project_id == project_id)
    if run_id is not None:
        stmt = stmt.where(Finding.run_id == run_id)
    return list(db.scalars(stmt.order_by(Finding.created_at.desc())))


def list_findings_for_user(db: DbSession, user_id: uuid.UUID) -> list[tuple[Finding, Project]]:
    rows = db.execute(
        select(Finding, Project)
        .join(Project, Project.id == Finding.project_id)
        .join(ProjectMember, ProjectMember.project_id == Project.id)
        .where(ProjectMember.user_id == user_id)
        .order_by(Finding.created_at.desc())
        .limit(500)
    ).all()
    return [(f, p) for f, p in rows]


def get_finding(db: DbSession, project_id: uuid.UUID, finding_id: uuid.UUID) -> Finding:
    finding = db.scalar(
        select(Finding).where(Finding.id == finding_id, Finding.project_id == project_id)
    )
    if finding is None:
        raise NotFoundError
    return finding
