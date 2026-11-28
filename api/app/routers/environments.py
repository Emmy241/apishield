"""Scan environments, connectivity checks and encrypted test identities.

Roles: registering a target and managing its credentials are owner decisions; analysts may
run a connectivity check; viewers can read (never secrets)."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, HTTPException, Request, Response, status

from app.models import Environment
from app.schemas import (
    EgressSettingsOut,
    EnvironmentCheckOut,
    EnvironmentCreate,
    EnvironmentOut,
    EnvironmentWithProject,
    IdentityCreate,
    IdentityOut,
)
from app.security.deps import AnalystAccess, AuthDep, DbDep, OwnerAccess, SettingsDep, ViewerAccess
from app.services import environments as svc

router = APIRouter(tags=["environments"])

ENV_NOT_FOUND = HTTPException(status.HTTP_404_NOT_FOUND, "Environment not found")
IDENTITY_NOT_FOUND = HTTPException(status.HTTP_404_NOT_FOUND, "Test identity not found")
BASE = "/projects/{project_id}/environments"


def _env(db: DbDep, project_id: uuid.UUID, environment_id: uuid.UUID) -> Environment:
    try:
        return svc.get(db, project_id, environment_id)
    except svc.NotFoundError:
        raise ENV_NOT_FOUND from None


@router.post(BASE, response_model=EnvironmentOut, status_code=status.HTTP_201_CREATED)
def register_environment(
    body: EnvironmentCreate, access: OwnerAccess, db: DbDep, settings: SettingsDep
) -> EnvironmentOut:
    try:
        env = svc.register(
            db,
            actor=access.user,
            project=access.project,
            label=body.label,
            base_url=body.base_url,
            allowlist=settings.target_host_allowlist,
            login_path=body.login_path,
            token_field=body.token_field,
        )
    except svc.InvalidTargetError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from None
    except svc.DuplicateError:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "This base URL is already registered in this project"
        ) from None
    return EnvironmentOut.model_validate(env)


@router.get(BASE, response_model=list[EnvironmentOut])
def list_environments(access: ViewerAccess, db: DbDep) -> list[EnvironmentOut]:
    return [EnvironmentOut.model_validate(e) for e in svc.list_for_project(db, access.project.id)]


@router.get(BASE + "/{environment_id}", response_model=EnvironmentOut)
def get_environment(environment_id: uuid.UUID, access: ViewerAccess, db: DbDep) -> EnvironmentOut:
    return EnvironmentOut.model_validate(_env(db, access.project.id, environment_id))


@router.post(BASE + "/{environment_id}/check", response_model=EnvironmentCheckOut)
def check_environment(
    environment_id: uuid.UUID, access: AnalystAccess, db: DbDep, request: Request
) -> EnvironmentCheckOut:
    env = _env(db, access.project.id, environment_id)
    r = svc.check(db, actor=access.user, env=env, http=request.app.state.http)
    return EnvironmentCheckOut(
        result=r.result,
        reason=r.reason,
        http_status=r.http_status,
        latency_ms=r.latency_ms,
        checked_at=r.checked_at,
    )


@router.post(
    BASE + "/{environment_id}/identities",
    response_model=IdentityOut,
    status_code=status.HTTP_201_CREATED,
)
def create_identity(
    environment_id: uuid.UUID,
    body: IdentityCreate,
    access: OwnerAccess,
    db: DbDep,
    request: Request,
) -> IdentityOut:
    env = _env(db, access.project.id, environment_id)
    try:
        identity = svc.create_identity(
            db,
            actor=access.user,
            env=env,
            box=request.app.state.secret_box,
            label=body.label,
            role_label=body.role_label,
            username=body.username,
            secret=body.password.get_secret_value(),
        )
    except svc.DuplicateError:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "An identity with this label already exists"
        ) from None
    return IdentityOut.model_validate(identity)


@router.get(BASE + "/{environment_id}/identities", response_model=list[IdentityOut])
def list_identities(
    environment_id: uuid.UUID, access: ViewerAccess, db: DbDep
) -> list[IdentityOut]:
    env = _env(db, access.project.id, environment_id)
    return [IdentityOut.model_validate(i) for i in svc.list_identities(db, env)]


@router.delete(
    BASE + "/{environment_id}/identities/{identity_id}", status_code=status.HTTP_204_NO_CONTENT
)
def delete_identity(
    environment_id: uuid.UUID, identity_id: uuid.UUID, access: OwnerAccess, db: DbDep
) -> Response:
    env = _env(db, access.project.id, environment_id)
    try:
        svc.delete_identity(db, actor=access.user, env=env, identity_id=identity_id)
    except svc.NotFoundError:
        raise IDENTITY_NOT_FOUND from None
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/environments", response_model=list[EnvironmentWithProject])
def list_my_environments(auth: AuthDep, db: DbDep) -> list[EnvironmentWithProject]:
    return [
        EnvironmentWithProject(**EnvironmentOut.model_validate(e).model_dump(), project_name=p.name)
        for e, p in svc.list_for_user(db, auth.user.id)
    ]


@router.get("/settings/egress", response_model=EgressSettingsOut)
def egress_settings(auth: AuthDep, settings: SettingsDep) -> EgressSettingsOut:
    """Read-only view of operator-controlled limits (for UI hints and the Settings page)."""
    return EgressSettingsOut(
        target_host_allowlist=settings.target_host_allowlist,
        max_spec_bytes=settings.max_spec_bytes,
        egress_connect_timeout_seconds=settings.egress_connect_timeout_seconds,
        egress_read_timeout_seconds=settings.egress_read_timeout_seconds,
        egress_max_response_bytes=settings.egress_max_response_bytes,
        scan_default_request_budget=settings.scan_default_request_budget,
        scan_max_request_budget=settings.scan_max_request_budget,
        scan_max_concurrency=settings.scan_max_concurrency,
        scan_run_timeout_seconds=settings.scan_run_timeout_seconds,
    )
