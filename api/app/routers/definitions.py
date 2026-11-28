"""OpenAPI import and endpoint inventory.

The upload body is the raw document (JSON or YAML), not multipart. It is streamed and the
read stops as soon as it exceeds ``max_spec_bytes``, so oversized uploads are never held in
memory. Authentication, CSRF and role checks run before the body is read.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, HTTPException, Request, status
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

from app.domain.openapi import SpecError
from app.schemas import DefinitionDetail, DefinitionOut, DefinitionWithProject, EndpointOut
from app.security.deps import AnalystAccess, AuthDep, DbDep, SettingsDep, ViewerAccess
from app.services import definitions as svc

router = APIRouter(tags=["definitions"])

ACCEPTED_TYPES = frozenset(
    {
        "application/json",
        "application/yaml",
        "application/x-yaml",
        "text/yaml",
        "text/x-yaml",
        "application/vnd.oai.openapi",
        "application/vnd.oai.openapi+json",
    }
)
DEFINITION_NOT_FOUND = HTTPException(status.HTTP_404_NOT_FOUND, "API definition not found")


async def read_limited_body(request: Request, limit: int) -> bytes:
    declared = request.headers.get("content-length")
    if declared is not None:
        if not declared.isdigit():
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "Invalid Content-Length")
        if int(declared) > limit:
            raise HTTPException(
                status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, f"Document exceeds {limit} bytes"
            )
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > limit:
            raise HTTPException(
                status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, f"Document exceeds {limit} bytes"
            )
        chunks.append(chunk)
    return b"".join(chunks)


@router.post(
    "/projects/{project_id}/definitions",
    response_model=DefinitionDetail,
    status_code=status.HTTP_201_CREATED,
    responses={
        409: {"description": "Identical document already imported"},
        413: {"description": "Too large"},
        415: {"description": "Unsupported media type"},
        422: {"description": "Document rejected"},
    },
    # The body is the raw document, read from the stream (not parsed by FastAPI); declared
    # here so the API schema is accurate for clients and fuzzers.
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {
                "application/json": {"schema": {"type": "object"}},
                "application/yaml": {"schema": {"type": "string"}},
            },
        }
    },
)
async def import_definition(
    request: Request, access: AnalystAccess, db: DbDep, settings: SettingsDep
) -> DefinitionDetail | JSONResponse:
    content_type = request.headers.get("content-type", "").split(";")[0].strip().lower()
    if content_type not in ACCEPTED_TYPES:
        raise HTTPException(
            status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            "Upload the document as application/json or application/yaml",
        )
    raw = await read_limited_body(request, settings.max_spec_bytes)
    try:
        definition = await run_in_threadpool(
            svc.import_definition,
            db,
            actor=access.user,
            project=access.project,
            raw=raw,
            content_type=content_type,
        )
    except SpecError as exc:
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={"detail": exc.summary, "problems": exc.problems},
        )
    except svc.DuplicateDefinitionError as exc:
        return JSONResponse(
            status_code=status.HTTP_409_CONFLICT,
            content={
                "detail": "This exact document is already imported in this project",
                "existing_id": str(exc.existing_id),
            },
        )
    return DefinitionDetail.model_validate(definition)


@router.get("/projects/{project_id}/definitions", response_model=list[DefinitionOut])
def list_definitions(access: ViewerAccess, db: DbDep) -> list[DefinitionOut]:
    return [DefinitionOut.model_validate(d) for d in svc.list_for_project(db, access.project.id)]


@router.get("/projects/{project_id}/definitions/{definition_id}", response_model=DefinitionDetail)
def get_definition(definition_id: uuid.UUID, access: ViewerAccess, db: DbDep) -> DefinitionDetail:
    try:
        return DefinitionDetail.model_validate(svc.get(db, access.project.id, definition_id))
    except svc.NotFoundError:
        raise DEFINITION_NOT_FOUND from None


@router.get(
    "/projects/{project_id}/definitions/{definition_id}/endpoints",
    response_model=list[EndpointOut],
)
def list_endpoints(definition_id: uuid.UUID, access: ViewerAccess, db: DbDep) -> list[EndpointOut]:
    try:
        rows = svc.endpoints(db, access.project.id, definition_id)
    except svc.NotFoundError:
        raise DEFINITION_NOT_FOUND from None
    return [EndpointOut.model_validate(e) for e in rows]


@router.get("/definitions", response_model=list[DefinitionWithProject])
def list_my_definitions(auth: AuthDep, db: DbDep) -> list[DefinitionWithProject]:
    """Definitions across every project the caller is a member of."""
    return [
        DefinitionWithProject(**DefinitionOut.model_validate(d).model_dump(), project_name=p.name)
        for d, p in svc.list_for_user(db, auth.user.id)
    ]
