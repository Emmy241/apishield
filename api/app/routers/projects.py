from __future__ import annotations

import uuid

from fastapi import APIRouter, HTTPException, Query, Response, status

from app.models import Project, ProjectMember, ProjectRole
from app.schemas import (
    AuditEventOut,
    MemberAdd,
    MemberOut,
    MemberUpdate,
    ProjectCreate,
    ProjectOut,
    ProjectUpdate,
)
from app.security.deps import AuthDep, DbDep, OwnerAccess, ViewerAccess
from app.services import projects as svc

router = APIRouter(prefix="/projects", tags=["projects"])

MEMBER_NOT_FOUND = HTTPException(status.HTTP_404_NOT_FOUND, "Member not found")
LAST_OWNER = HTTPException(status.HTTP_409_CONFLICT, "A project must keep at least one owner")


def _project_out(project: Project, role: ProjectRole) -> ProjectOut:
    return ProjectOut(
        id=project.id,
        name=project.name,
        description=project.description,
        is_demo=project.is_demo,
        created_at=project.created_at,
        my_role=role,
    )


def _member_out(member: ProjectMember) -> MemberOut:
    return MemberOut(
        user_id=member.user_id,
        email=member.user.email,
        display_name=member.user.display_name,
        role=member.role,
        added_at=member.created_at,
    )


@router.get("", response_model=list[ProjectOut])
def list_projects(auth: AuthDep, db: DbDep) -> list[ProjectOut]:
    return [_project_out(p, r) for p, r in svc.list_for_user(db, auth.user.id)]


@router.post("", response_model=ProjectOut, status_code=status.HTTP_201_CREATED)
def create_project(body: ProjectCreate, auth: AuthDep, db: DbDep) -> ProjectOut:
    project = svc.create(db, owner=auth.user, name=body.name, description=body.description)
    return _project_out(project, ProjectRole.OWNER)


@router.get("/{project_id}", response_model=ProjectOut)
def get_project(access: ViewerAccess) -> ProjectOut:
    return _project_out(access.project, access.role)


@router.patch("/{project_id}", response_model=ProjectOut)
def update_project(body: ProjectUpdate, access: OwnerAccess, db: DbDep) -> ProjectOut:
    changes = body.model_dump(exclude_unset=True, exclude_none=True)
    project = svc.update(db, actor=access.user, project=access.project, changes=changes)
    return _project_out(project, access.role)


@router.get("/{project_id}/members", response_model=list[MemberOut])
def list_members(access: ViewerAccess, db: DbDep) -> list[MemberOut]:
    return [_member_out(m) for m in svc.list_members(db, access.project.id)]


@router.post("/{project_id}/members", response_model=MemberOut, status_code=status.HTTP_201_CREATED)
def add_member(body: MemberAdd, access: OwnerAccess, db: DbDep) -> MemberOut:
    try:
        member = svc.add_member(
            db, actor=access.user, project=access.project, email=body.email, role=body.role
        )
    except svc.NotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No active user with that email") from None
    except svc.MemberExistsError:
        raise HTTPException(status.HTTP_409_CONFLICT, "User is already a member") from None
    return _member_out(member)


@router.patch("/{project_id}/members/{user_id}", response_model=MemberOut)
def change_member_role(
    user_id: uuid.UUID, body: MemberUpdate, access: OwnerAccess, db: DbDep
) -> MemberOut:
    try:
        member = svc.change_role(
            db, actor=access.user, project=access.project, user_id=user_id, role=body.role
        )
    except svc.NotFoundError:
        raise MEMBER_NOT_FOUND from None
    except svc.LastOwnerError:
        raise LAST_OWNER from None
    return _member_out(member)


@router.delete("/{project_id}/members/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
def remove_member(user_id: uuid.UUID, access: OwnerAccess, db: DbDep) -> Response:
    try:
        svc.remove_member(db, actor=access.user, project=access.project, user_id=user_id)
    except svc.NotFoundError:
        raise MEMBER_NOT_FOUND from None
    except svc.LastOwnerError:
        raise LAST_OWNER from None
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/{project_id}/audit", response_model=list[AuditEventOut])
def project_audit(
    access: OwnerAccess, db: DbDep, limit: int = Query(default=100, ge=1, le=500)
) -> list[AuditEventOut]:
    return [AuditEventOut.model_validate(e) for e in svc.audit_events(db, access.project.id, limit)]
