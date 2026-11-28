"""Request/response models. Request models forbid unknown fields so clients cannot smuggle
attributes such as ``owner_id``, ``role`` or ``project_id`` (mass assignment)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SecretStr,
    StrictBool,
    StringConstraints,
    field_validator,
    model_validator,
)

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


def _contains_nul(value: object) -> bool:
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            if "\x00" in item:
                return True
        elif isinstance(item, dict):
            stack.extend(item.keys())
            stack.extend(item.values())
        elif isinstance(item, list | tuple):
            stack.extend(item)
    return False


class StrictModel(BaseModel):
    """Base for request bodies: unknown fields are rejected (mass assignment), and so is any
    NUL character anywhere in the payload. PostgreSQL text cannot store NUL; without this a
    NUL in any field surfaced as a 500 (found by Schemathesis in M7)."""

    model_config = ConfigDict(extra="forbid")

    @model_validator(mode="before")
    @classmethod
    def _reject_nul(cls, data: object) -> object:
        if _contains_nul(data):
            raise ValueError("text must not contain NUL characters")
        return data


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


class DefinitionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    project_id: uuid.UUID
    title: str
    version: str
    openapi_version: str
    source_format: str
    sha256: str
    size_bytes: int
    endpoint_count: int
    uploaded_by: uuid.UUID | None
    created_at: datetime


class DefinitionDetail(DefinitionOut):
    declared_servers: list[str]
    security_schemes: dict[str, str]
    warnings: list[str]


class DefinitionWithProject(DefinitionOut):
    project_name: str


class EndpointParameter(BaseModel):
    name: str
    location: str
    required: bool
    schema_type: str | None


class EndpointOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    method: str
    path: str
    operation_id: str | None
    summary: str | None
    tags: list[str]
    parameters: list[EndpointParameter]
    request_content_types: list[str]
    security: list[list[str]]
    auth: str
    deprecated: bool


class EnvironmentCreate(StrictModel):
    label: Name
    base_url: str = Field(min_length=1, max_length=2000)
    # Optional password-login endpoint (relative to base_url) used by scans to obtain bearer
    # tokens for test identities. Body {"username", "password"}; token read from token_field.
    login_path: str | None = Field(
        default=None, max_length=200, pattern=r"^/[A-Za-z0-9._~!$&'()*+,;=:@/-]*$"
    )
    token_field: str = Field(default="access_token", pattern=r"^[A-Za-z0-9_.-]{1,100}$")
    # Must be the JSON boolean `true` (strict: 1, "yes", "true" are refused). Registering a
    # target is an explicit authorisation decision.
    confirm_authorised: StrictBool

    @field_validator("confirm_authorised")
    @classmethod
    def _must_confirm(cls, value: bool) -> bool:
        if value is not True:
            raise ValueError("You must confirm you are authorised to test this target")
        return value


class EnvironmentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    project_id: uuid.UUID
    label: str
    base_url: str
    host: str
    is_demo: bool
    authorised_by: uuid.UUID | None
    authorised_at: datetime
    authorisation_statement: str
    login_path: str | None
    token_field: str
    last_check_at: datetime | None
    last_check_result: str | None
    last_check_reason: str | None
    last_check_http_status: int | None
    last_check_latency_ms: int | None
    created_at: datetime


class EnvironmentWithProject(EnvironmentOut):
    project_name: str


class EnvironmentCheckOut(BaseModel):
    result: Literal["reachable", "unreachable", "blocked"]
    reason: str | None
    http_status: int | None
    latency_ms: int | None
    checked_at: datetime


class IdentityCreate(StrictModel):
    # role_label pattern accepts upper case: pydantic checks it before to_lower.
    label: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100)]
    role_label: Annotated[
        str,
        StringConstraints(strip_whitespace=True, to_lower=True, pattern=r"^[A-Za-z0-9_-]{1,50}$"),
    ]
    username: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]
    password: SecretStr = Field(min_length=1, max_length=1024)


class IdentityOut(BaseModel):
    """Deliberately has no secret field. ``has_secret`` only confirms one is stored."""

    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    environment_id: uuid.UUID
    label: str
    role_label: str
    username: str
    created_at: datetime
    has_secret: bool = True


class EgressSettingsOut(BaseModel):
    target_host_allowlist: list[str]
    max_spec_bytes: int
    egress_connect_timeout_seconds: float
    egress_read_timeout_seconds: float
    egress_max_response_bytes: int
    scan_default_request_budget: int
    scan_max_request_budget: int
    scan_max_concurrency: int
    scan_run_timeout_seconds: int


class ScanCreate(StrictModel):
    environment_id: uuid.UUID
    definition_id: uuid.UUID
    request_budget: int = Field(ge=1)
    # Must equal the environment's host: an explicit, typed confirmation of the target.
    confirm_host: str = Field(min_length=1, max_length=253)
    # baseline = read-only checks; extended adds MASS-001 (writes then restores) and RATE-001.
    profile: Literal["baseline", "extended"] = "baseline"


class ScanRunOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    project_id: uuid.UUID
    environment_id: uuid.UUID
    definition_id: uuid.UUID
    profile: str
    status: str
    target_base_url: str
    confirmed_host: str
    request_budget: int
    requests_used: int
    concurrency: int
    cancel_requested: bool
    coverage: dict[str, Any]
    failure_reason: str | None
    created_by: uuid.UUID | None
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None


class ScanRunWithProject(ScanRunOut):
    project_name: str


class ScanResultOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    check_id: str
    method: str
    path: str
    outcome: str
    reason: str | None
    finding_id: uuid.UUID | None


class FindingSummaryOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    project_id: uuid.UUID
    run_id: uuid.UUID
    check_id: str
    severity: str
    confidence: str
    title: str
    method: str
    path: str
    created_at: datetime


class FindingWithProject(FindingSummaryOut):
    project_name: str


class FindingOut(FindingSummaryOut):
    check_version: str
    summary: str
    observed: str
    inference: str
    impact: str
    remediation: str
    verification: str
    reproduction: list[str]
    evidence: list[dict[str, Any]]
    fingerprint: str
