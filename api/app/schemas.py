"""Request/response models. Request models forbid unknown fields so clients cannot smuggle
attributes such as ``owner_id``, ``role`` or ``project_id`` (mass assignment)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Any

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from app.models import AuditOutcome, ProjectRole

Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=120)]
Description = Annotated[str, StringConstraints(strip_whitespace=True, max_length=1000)]
# Login identifier, not a deliverable address: synthetic accounts use the reserved .local TLD.
# Pydantic checks the pattern before to_lower, so the pattern must accept upper case.
Email = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True,
        to_lower=True,
        max_length=254,
        pattern=r"^[^@\s]{1,64}@[A-Za-z0-9.-]{1,189}\.[A-Za-z]{2,63}$",
    ),
]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class LoginRequest(StrictModel):
    email: Email
    password: str = Field(min_length=1, max_length=256)


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    email: str
    display_name: str


class SessionOut(BaseModel):
    user: UserOut
    csrf_token: str
    expires_at: datetime


class ProjectCreate(StrictModel):
    name: Name
    description: Description = ""


class ProjectUpdate(StrictModel):
    name: Name | None = None
    description: Description | None = None


class ProjectOut(BaseModel):
    id: uuid.UUID
    name: str
    description: str
    is_demo: bool
    created_at: datetime
    my_role: ProjectRole


class MemberAdd(StrictModel):
    email: Email
    role: ProjectRole


class MemberUpdate(StrictModel):
    role: ProjectRole


class MemberOut(BaseModel):
    user_id: uuid.UUID
    email: str
    display_name: str
    role: ProjectRole
    added_at: datetime


class AuditEventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    occurred_at: datetime
    actor_user_id: uuid.UUID | None
    action: str
    outcome: AuditOutcome
    resource_type: str | None
    resource_id: str | None
    request_id: str | None
    details: dict[str, Any]
