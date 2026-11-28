"""OpenAPI import and inventory use cases. Every query is scoped by the project_id of a
ProjectAccess the router already verified; definition/endpoint IDs from the URL are never
trusted on their own (an ID from another project resolves to 'not found')."""

from __future__ import annotations

import hashlib
import uuid
from dataclasses import asdict

from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from app import audit
from app.domain.openapi import Limits, ParsedSpec, SpecError, parse
from app.models import (
    ApiDefinition,
    ApiEndpoint,
    AuditOutcome,
    Project,
    ProjectMember,
    User,
)


class DuplicateDefinitionError(Exception):
    def __init__(self, existing_id: uuid.UUID) -> None:
        super().__init__("definition already imported")
        self.existing_id = existing_id


class NotFoundError(Exception):
    pass


def import_definition(
    db: DbSession,
    *,
    actor: User,
    project: Project,
    raw: bytes,
    content_type: str | None,
    limits: Limits | None = None,
) -> ApiDefinition:
    digest = hashlib.sha256(raw).hexdigest()
    existing = db.scalar(
        select(ApiDefinition.id).where(
            ApiDefinition.project_id == project.id, ApiDefinition.sha256 == digest
        )
    )
    if existing is not None:
        raise DuplicateDefinitionError(existing)

    try:
        spec, document = parse(raw, content_type, limits or Limits())
    except SpecError as exc:
        audit.record(
            db,
            action="definition.import",
            outcome=AuditOutcome.FAILURE,
            actor_user_id=actor.id,
            project_id=project.id,
            resource_type="api_definition",
            details={"reason": exc.summary, "size_bytes": len(raw), "sha256": digest},
        )
        db.commit()
        raise

    definition = _store(
        db, project=project, actor=actor, spec=spec, document=document, raw=raw, digest=digest
    )
    audit.record(
        db,
        action="definition.import",
        actor_user_id=actor.id,
        project_id=project.id,
        resource_type="api_definition",
        resource_id=definition.id,
        details={
            "title": spec.title,
            "endpoints": len(spec.endpoints),
            "size_bytes": len(raw),
            "sha256": digest,
        },
    )
    db.commit()
    return definition


def _store(
    db: DbSession,
    *,
    project: Project,
    actor: User,
    spec: ParsedSpec,
    document: dict[str, object],
    raw: bytes,
    digest: str,
) -> ApiDefinition:
    definition = ApiDefinition(
        project_id=project.id,
        title=spec.title,
        version=spec.version,
        openapi_version=spec.openapi_version,
        source_format=spec.format,
        sha256=digest,
        size_bytes=len(raw),
        declared_servers=spec.declared_servers,
        security_schemes=spec.security_schemes,
        warnings=spec.warnings,
        document=document,
        endpoint_count=len(spec.endpoints),
        uploaded_by=actor.id,
    )
    db.add(definition)
    db.flush()
    db.add_all(
        ApiEndpoint(
            definition_id=definition.id,
            project_id=project.id,
            method=e.method,
            path=e.path,
            operation_id=e.operation_id,
            summary=e.summary,
            tags=list(e.tags),
            parameters=[asdict(p) for p in e.parameters],
            request_content_types=list(e.request_content_types),
            security=[list(s) for s in e.security],
            auth=e.auth,
            deprecated=e.deprecated,
        )
        for e in spec.endpoints
    )
    return definition


def list_for_project(db: DbSession, project_id: uuid.UUID) -> list[ApiDefinition]:
    return list(
        db.scalars(
            select(ApiDefinition)
            .where(ApiDefinition.project_id == project_id)
            .order_by(ApiDefinition.created_at.desc())
        )
    )


def list_for_user(db: DbSession, user_id: uuid.UUID) -> list[tuple[ApiDefinition, Project]]:
    rows = db.execute(
        select(ApiDefinition, Project)
        .join(Project, Project.id == ApiDefinition.project_id)
        .join(ProjectMember, ProjectMember.project_id == Project.id)
        .where(ProjectMember.user_id == user_id)
        .order_by(ApiDefinition.created_at.desc())
    ).all()
    return [(d, p) for d, p in rows]


def get(db: DbSession, project_id: uuid.UUID, definition_id: uuid.UUID) -> ApiDefinition:
    definition = db.scalar(
        select(ApiDefinition).where(
            ApiDefinition.id == definition_id, ApiDefinition.project_id == project_id
        )
    )
    if definition is None:
        raise NotFoundError
    return definition


def endpoints(db: DbSession, project_id: uuid.UUID, definition_id: uuid.UUID) -> list[ApiEndpoint]:
    get(db, project_id, definition_id)  # 404 if the definition is not in this project
    return list(
        db.scalars(
            select(ApiEndpoint)
            .where(ApiEndpoint.project_id == project_id, ApiEndpoint.definition_id == definition_id)
            .order_by(ApiEndpoint.path, ApiEndpoint.method)
        )
    )
