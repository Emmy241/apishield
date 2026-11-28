"""Scan environments and test identities. All lookups are scoped by the project from a
verified ProjectAccess; environment/identity IDs from the URL are never trusted alone."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Literal

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from app import audit
from app.models import (
    AuditOutcome,
    Environment,
    Project,
    ProjectMember,
    TestIdentity,
    User,
)
from app.security.crypto import SecretBox
from app.security.egress import EgressDeniedError, EgressFailureError, SafeHttpClient


class InvalidTargetError(ValueError):
    """Base URL rejected. Message is safe to show (no echo of the submitted URL)."""


class DuplicateError(Exception):
    pass


class NotFoundError(Exception):
    pass


def normalise_base_url(raw: str, allowlist: list[str]) -> tuple[str, str]:
    """Return (normalised base URL, host). Applies the same URL rules as the egress policy,
    so an environment that registers can also be reached (and vice versa)."""
    raw = raw.strip()
    if len(raw) > 2000:
        raise InvalidTargetError("Base URL is too long.")
    try:
        url = httpx.URL(raw)
    except httpx.InvalidURL:
        raise InvalidTargetError("Base URL is not a valid URL.") from None
    if url.scheme not in ("http", "https"):
        raise InvalidTargetError("Base URL must start with http:// or https://.")
    if url.userinfo:
        raise InvalidTargetError("Base URL must not contain credentials.")
    if url.query or url.fragment:
        raise InvalidTargetError("Base URL must not contain a query string or fragment.")
    host = (url.host or "").lower().rstrip(".")
    if not host:
        raise InvalidTargetError("Base URL must include a host.")
    if host not in allowlist:
        raise InvalidTargetError(
            "Host is not on the operator's target allowlist. Only allowlisted hosts can be "
            "registered (configured with APISHIELD_TARGET_HOST_ALLOWLIST)."
        )
    port = f":{url.port}" if url.port is not None else ""
    path = url.path.rstrip("/")
    return f"{url.scheme}://{host}{port}{path}", host


def register(
    db: DbSession,
    *,
    actor: User,
    project: Project,
    label: str,
    base_url: str,
    allowlist: list[str],
    is_demo: bool = False,
    login_path: str | None = None,
    token_field: str = "access_token",  # noqa: S107 - JSON field name, not a secret
) -> Environment:
    normalised, host = normalise_base_url(base_url, allowlist)
    exists = db.scalar(
        select(Environment.id).where(
            Environment.project_id == project.id, Environment.base_url == normalised
        )
    )
    if exists is not None:
        raise DuplicateError
    now = datetime.now(UTC)
    statement = (
        f"{actor.email} confirmed on {now:%Y-%m-%d %H:%M} UTC that they are authorised to "
        f"send security test traffic to {host}."
    )
    env = Environment(
        project_id=project.id,
        label=label,
        base_url=normalised,
        host=host,
        is_demo=is_demo,
        authorised_by=actor.id,
        authorised_at=now,
        authorisation_statement=statement,
        login_path=login_path,
        token_field=token_field,
    )
    db.add(env)
    db.flush()
    audit.record(
        db,
        action="environment.register",
        actor_user_id=actor.id,
        project_id=project.id,
        resource_type="environment",
        resource_id=env.id,
        details={"host": host, "base_url": normalised, "authorised": True},
    )
    db.commit()
    return env


def list_for_project(db: DbSession, project_id: uuid.UUID) -> list[Environment]:
    return list(
        db.scalars(
            select(Environment)
            .where(Environment.project_id == project_id)
            .order_by(Environment.created_at)
        )
    )


def list_for_user(db: DbSession, user_id: uuid.UUID) -> list[tuple[Environment, Project]]:
    rows = db.execute(
        select(Environment, Project)
        .join(Project, Project.id == Environment.project_id)
        .join(ProjectMember, ProjectMember.project_id == Project.id)
        .where(ProjectMember.user_id == user_id)
        .order_by(Project.name, Environment.created_at)
    ).all()
    return [(e, p) for e, p in rows]


def get(db: DbSession, project_id: uuid.UUID, environment_id: uuid.UUID) -> Environment:
    env = db.scalar(
        select(Environment).where(
            Environment.id == environment_id, Environment.project_id == project_id
        )
    )
    if env is None:
        raise NotFoundError
    return env


@dataclass(frozen=True)
class CheckResult:
    result: Literal["reachable", "unreachable", "blocked"]
    reason: str | None
    http_status: int | None
    latency_ms: int | None
    checked_at: datetime


def check(db: DbSession, *, actor: User, env: Environment, http: SafeHttpClient) -> CheckResult:
    """One GET to the base URL through SafeHttpClient. Any HTTP response counts as reachable
    (the base path itself may legitimately return 404)."""
    result: Literal["reachable", "unreachable", "blocked"]
    status: int | None = None
    latency: int | None = None
    reason: str | None = None
    try:
        resp = http.request("GET", env.base_url)
        result, status, latency = "reachable", resp.status_code, resp.elapsed_ms
    except EgressDeniedError as exc:
        result, reason = "blocked", exc.reason
    except EgressFailureError as exc:
        result, reason = "unreachable", exc.reason

    now = datetime.now(UTC)
    env.last_check_at = now
    env.last_check_result = result
    env.last_check_reason = reason
    env.last_check_http_status = status
    env.last_check_latency_ms = latency
    audit.record(
        db,
        action="environment.check",
        outcome=AuditOutcome.SUCCESS if result == "reachable" else AuditOutcome.FAILURE,
        actor_user_id=actor.id,
        project_id=env.project_id,
        resource_type="environment",
        resource_id=env.id,
        details={"result": result, "reason": reason, "http_status": status},
    )
    db.commit()
    return CheckResult(result, reason, status, latency, now)


# --- identities ----------------------------------------------------------------------------


def create_identity(
    db: DbSession,
    *,
    actor: User,
    env: Environment,
    box: SecretBox,
    label: str,
    role_label: str,
    username: str,
    secret: str,
) -> TestIdentity:
    exists = db.scalar(
        select(TestIdentity.id).where(
            TestIdentity.environment_id == env.id, TestIdentity.label == label
        )
    )
    if exists is not None:
        raise DuplicateError
    identity = TestIdentity(
        project_id=env.project_id,
        environment_id=env.id,
        label=label,
        role_label=role_label,
        username=username,
        secret_ciphertext=box.encrypt(secret),
        created_by=actor.id,
    )
    db.add(identity)
    db.flush()
    audit.record(
        db,
        action="identity.create",
        actor_user_id=actor.id,
        project_id=env.project_id,
        resource_type="test_identity",
        resource_id=identity.id,
        details={"environment_id": str(env.id), "label": label, "role_label": role_label},
    )
    db.commit()
    return identity


def list_identities(db: DbSession, env: Environment) -> list[TestIdentity]:
    return list(
        db.scalars(
            select(TestIdentity)
            .where(TestIdentity.project_id == env.project_id, TestIdentity.environment_id == env.id)
            .order_by(TestIdentity.created_at)
        )
    )


def delete_identity(
    db: DbSession, *, actor: User, env: Environment, identity_id: uuid.UUID
) -> None:
    identity = db.scalar(
        select(TestIdentity).where(
            TestIdentity.id == identity_id,
            TestIdentity.environment_id == env.id,
            TestIdentity.project_id == env.project_id,
        )
    )
    if identity is None:
        raise NotFoundError
    db.delete(identity)
    audit.record(
        db,
        action="identity.delete",
        actor_user_id=actor.id,
        project_id=env.project_id,
        resource_type="test_identity",
        resource_id=identity_id,
        details={"environment_id": str(env.id), "label": identity.label},
    )
    db.commit()
