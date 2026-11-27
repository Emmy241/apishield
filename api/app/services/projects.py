"""Project and membership use cases. Callers must already hold a ProjectAccess for the
project (enforced by router dependencies); functions here re-scope every query by
project_id and never accept a project_id from request bodies."""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from app import audit
from app.models import AuditEvent, Project, ProjectMember, ProjectRole, User
from app.services.auth import find_user_by_email


class LastOwnerError(Exception):
    """A project must always keep at least one owner."""


class MemberExistsError(Exception):
    pass


class NotFoundError(Exception):
    pass


def list_for_user(db: DbSession, user_id: uuid.UUID) -> list[tuple[Project, ProjectRole]]:
    rows = db.execute(
        select(Project, ProjectMember.role)
        .join(ProjectMember, ProjectMember.project_id == Project.id)
        .where(ProjectMember.user_id == user_id)
        .order_by(Project.created_at.desc())
    ).all()
    return [(p, r) for p, r in rows]


def create(
    db: DbSession, *, owner: User, name: str, description: str, is_demo: bool = False
) -> Project:
    project = Project(name=name, description=description, created_by=owner.id, is_demo=is_demo)
    db.add(project)
    db.flush()
    db.add(ProjectMember(project_id=project.id, user_id=owner.id, role=ProjectRole.OWNER))
    audit.record(
        db,
        action="project.create",
        actor_user_id=owner.id,
        project_id=project.id,
        resource_type="project",
        resource_id=project.id,
    )
    db.commit()
    return project


def update(db: DbSession, *, actor: User, project: Project, changes: dict[str, Any]) -> Project:
    changed = sorted(k for k, v in changes.items() if getattr(project, k) != v)
    for key in changed:
        setattr(project, key, changes[key])
    if changed:
        audit.record(
            db,
            action="project.update",
            actor_user_id=actor.id,
            project_id=project.id,
            resource_type="project",
            resource_id=project.id,
            details={"fields": changed},
        )
    db.commit()
    return project


def list_members(db: DbSession, project_id: uuid.UUID) -> list[ProjectMember]:
    return list(
        db.scalars(
            select(ProjectMember)
            .where(ProjectMember.project_id == project_id)
            .order_by(ProjectMember.created_at)
        )
    )


def _get_member(db: DbSession, project_id: uuid.UUID, user_id: uuid.UUID) -> ProjectMember:
    member = db.scalar(
        select(ProjectMember).where(
            ProjectMember.project_id == project_id, ProjectMember.user_id == user_id
        )
    )
    if member is None:
        raise NotFoundError
    return member


def _owner_count(db: DbSession, project_id: uuid.UUID) -> int:
    """Count owners while row-locking them, so two concurrent demotions/removals cannot both
    pass the check and leave the project ownerless."""
    owner_ids = db.scalars(
        select(ProjectMember.id)
        .where(ProjectMember.project_id == project_id, ProjectMember.role == ProjectRole.OWNER)
        .with_for_update()
    ).all()
    return len(owner_ids)


def add_member(
    db: DbSession, *, actor: User, project: Project, email: str, role: ProjectRole
) -> ProjectMember:
    user = find_user_by_email(db, email)
    if user is None or not user.is_active:
        raise NotFoundError
    exists = db.scalar(
        select(ProjectMember.id).where(
            ProjectMember.project_id == project.id, ProjectMember.user_id == user.id
        )
    )
    if exists is not None:
        raise MemberExistsError
    member = ProjectMember(project_id=project.id, user_id=user.id, role=role)
    db.add(member)
    audit.record(
        db,
        action="member.add",
        actor_user_id=actor.id,
        project_id=project.id,
        resource_type="user",
        resource_id=user.id,
        details={"role": role.value},
    )
    db.commit()
    db.refresh(member)
    return member


def change_role(
    db: DbSession, *, actor: User, project: Project, user_id: uuid.UUID, role: ProjectRole
) -> ProjectMember:
    member = _get_member(db, project.id, user_id)
    demoting_owner = member.role is ProjectRole.OWNER and role is not ProjectRole.OWNER
    if demoting_owner and _owner_count(db, project.id) <= 1:
        raise LastOwnerError
    previous = member.role
    member.role = role
    audit.record(
        db,
        action="member.role_change",
        actor_user_id=actor.id,
        project_id=project.id,
        resource_type="user",
        resource_id=user_id,
        details={"from": previous.value, "to": role.value},
    )
    db.commit()
    return member


def remove_member(db: DbSession, *, actor: User, project: Project, user_id: uuid.UUID) -> None:
    member = _get_member(db, project.id, user_id)
    if member.role is ProjectRole.OWNER and _owner_count(db, project.id) <= 1:
        raise LastOwnerError
    db.delete(member)
    audit.record(
        db,
        action="member.remove",
        actor_user_id=actor.id,
        project_id=project.id,
        resource_type="user",
        resource_id=user_id,
        details={"role": member.role.value},
    )
    db.commit()


def audit_events(db: DbSession, project_id: uuid.UUID, limit: int = 100) -> list[AuditEvent]:
    return list(
        db.scalars(
            select(AuditEvent)
            .where(AuditEvent.project_id == project_id)
            .order_by(AuditEvent.occurred_at.desc())
            .limit(limit)
        )
    )
