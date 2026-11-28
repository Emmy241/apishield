"""Scan runs and findings. Analysts start and cancel scans; viewers read results."""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, status

from app.schemas import (
    FindingOut,
    FindingSummaryOut,
    FindingWithProject,
    ScanCreate,
    ScanResultOut,
    ScanRunOut,
    ScanRunWithProject,
)
from app.security.deps import AnalystAccess, AuthDep, DbDep, SettingsDep, ViewerAccess
from app.services import scans as svc

router = APIRouter(tags=["scans"])

RUN_NOT_FOUND = HTTPException(status.HTTP_404_NOT_FOUND, "Scan run not found")
FINDING_NOT_FOUND = HTTPException(status.HTTP_404_NOT_FOUND, "Finding not found")
SCANS = "/projects/{project_id}/scans"
FINDINGS = "/projects/{project_id}/findings"


@router.post(SCANS, response_model=ScanRunOut, status_code=status.HTTP_202_ACCEPTED)
def start_scan(
    body: ScanCreate, access: AnalystAccess, db: DbDep, settings: SettingsDep
) -> ScanRunOut:
    try:
        run = svc.start(
            db,
            actor=access.user,
            project=access.project,
            environment_id=body.environment_id,
            definition_id=body.definition_id,
            request_budget=body.request_budget,
            confirm_host=body.confirm_host,
            settings=settings,
            profile=body.profile,
        )
    except svc.NotFoundError:
        raise HTTPException(
            status.HTTP_404_NOT_FOUND, "Environment or API definition not found"
        ) from None
    except svc.ScanRequestError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from None
    return ScanRunOut.model_validate(run)


@router.get(SCANS, response_model=list[ScanRunOut])
def list_scans(access: ViewerAccess, db: DbDep) -> list[ScanRunOut]:
    return [ScanRunOut.model_validate(r) for r in svc.list_runs(db, access.project.id)]


@router.get(SCANS + "/{run_id}", response_model=ScanRunOut)
def get_scan(run_id: uuid.UUID, access: ViewerAccess, db: DbDep) -> ScanRunOut:
    try:
        return ScanRunOut.model_validate(svc.get_run(db, access.project.id, run_id))
    except svc.NotFoundError:
        raise RUN_NOT_FOUND from None


@router.post(SCANS + "/{run_id}/cancel", response_model=ScanRunOut)
def cancel_scan(run_id: uuid.UUID, access: AnalystAccess, db: DbDep) -> ScanRunOut:
    try:
        run = svc.cancel(db, actor=access.user, project_id=access.project.id, run_id=run_id)
    except svc.NotFoundError:
        raise RUN_NOT_FOUND from None
    except svc.ConflictError:
        raise HTTPException(status.HTTP_409_CONFLICT, "Scan has already finished") from None
    return ScanRunOut.model_validate(run)


@router.get(SCANS + "/{run_id}/results", response_model=list[ScanResultOut])
def scan_results(run_id: uuid.UUID, access: ViewerAccess, db: DbDep) -> list[ScanResultOut]:
    try:
        return [ScanResultOut.model_validate(r) for r in svc.results(db, access.project.id, run_id)]
    except svc.NotFoundError:
        raise RUN_NOT_FOUND from None


@router.get(FINDINGS, response_model=list[FindingSummaryOut])
def list_findings(
    access: ViewerAccess, db: DbDep, run_id: Annotated[uuid.UUID | None, Query()] = None
) -> list[FindingSummaryOut]:
    return [
        FindingSummaryOut.model_validate(f)
        for f in svc.list_findings(db, access.project.id, run_id)
    ]


@router.get(FINDINGS + "/{finding_id}", response_model=FindingOut)
def get_finding(finding_id: uuid.UUID, access: ViewerAccess, db: DbDep) -> FindingOut:
    try:
        return FindingOut.model_validate(svc.get_finding(db, access.project.id, finding_id))
    except svc.NotFoundError:
        raise FINDING_NOT_FOUND from None


@router.get("/scans", response_model=list[ScanRunWithProject])
def my_scans(auth: AuthDep, db: DbDep) -> list[ScanRunWithProject]:
    return [
        ScanRunWithProject(**ScanRunOut.model_validate(r).model_dump(), project_name=p.name)
        for r, p in svc.list_runs_for_user(db, auth.user.id)
    ]


@router.get("/findings", response_model=list[FindingWithProject])
def my_findings(auth: AuthDep, db: DbDep) -> list[FindingWithProject]:
    return [
        FindingWithProject(**FindingSummaryOut.model_validate(f).model_dump(), project_name=p.name)
        for f, p in svc.list_findings_for_user(db, auth.user.id)
    ]
