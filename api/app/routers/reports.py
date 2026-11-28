"""Scan reports (JSON / Markdown downloads) and run comparison. Viewer access; every
lookup is scoped to the project in the path."""

from __future__ import annotations

import json
import uuid
from typing import Annotated, Any

from fastapi import APIRouter, HTTPException, Query, Response, status

from app.security.deps import DbDep, ViewerAccess
from app.services import reports as svc

router = APIRouter(tags=["reports"])
BASE = "/projects/{project_id}/scans/{run_id}"
RUN_NOT_FOUND = HTTPException(status.HTTP_404_NOT_FOUND, "Scan run not found")
NOT_READY = HTTPException(
    status.HTTP_409_CONFLICT, "Reports are available once the run has finished"
)


def _report(access: ViewerAccess, db: DbDep, run_id: uuid.UUID, fmt: str) -> dict[str, Any]:
    run = svc.get_run(db, access.project.id, run_id)
    if run is None:
        raise RUN_NOT_FOUND
    try:
        return svc.build_report(
            db, project=access.project, run=run, actor=access.user, export_format=fmt
        )
    except svc.ReportNotReadyError:
        raise NOT_READY from None


def _download(body: str, media_type: str, run_id: uuid.UUID, ext: str) -> Response:
    return Response(
        content=body.encode("utf-8"),
        media_type=media_type,
        headers={
            "Content-Disposition": (
                f'attachment; filename="apishield-report-{str(run_id)[:8]}.{ext}"'
            )
        },
    )


@router.get(BASE + "/report.json")
def report_json(run_id: uuid.UUID, access: ViewerAccess, db: DbDep) -> Response:
    report = _report(access, db, run_id, "json")
    return _download(json.dumps(report, indent=2), "application/json", run_id, "json")


@router.get(BASE + "/report.md")
def report_markdown(run_id: uuid.UUID, access: ViewerAccess, db: DbDep) -> Response:
    report = _report(access, db, run_id, "markdown")
    return _download(svc.render_markdown(report), "text/markdown; charset=utf-8", run_id, "md")


@router.get(BASE + "/compare")
def compare_runs(
    run_id: uuid.UUID,
    baseline: Annotated[uuid.UUID, Query(description="Earlier run to compare against")],
    access: ViewerAccess,
    db: DbDep,
) -> dict[str, Any]:
    current = svc.get_run(db, access.project.id, run_id)
    previous = svc.get_run(db, access.project.id, baseline)
    if current is None or previous is None:
        raise RUN_NOT_FOUND
    if current.id == previous.id:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Choose a different run")
    try:
        return svc.compare(db, project=access.project, current=current, baseline=previous)
    except svc.ReportNotReadyError:
        raise NOT_READY from None
