"""Liveness and readiness probes. Responses never include error details."""

from __future__ import annotations

import logging
from typing import Literal

from fastapi import APIRouter, Request, Response, status
from pydantic import BaseModel
from starlette.concurrency import run_in_threadpool

router = APIRouter(tags=["health"])
log = logging.getLogger("apishield.health")


class Liveness(BaseModel):
    status: Literal["ok"]


class Readiness(BaseModel):
    status: Literal["ready", "unavailable"]
    checks: dict[str, Literal["ok", "fail"]]


@router.get("/healthz", response_model=Liveness)
def healthz() -> Liveness:
    return Liveness(status="ok")


@router.get(
    "/readyz",
    response_model=Readiness,
    responses={503: {"model": Readiness}},
)
async def readyz(request: Request, response: Response) -> Readiness:
    db = request.app.state.db
    try:
        await run_in_threadpool(db.check)
        db_state: Literal["ok", "fail"] = "ok"
    except Exception:
        log.warning("readiness check failed", extra={"check": "database"}, exc_info=True)
        db_state = "fail"

    if db_state == "fail":
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return Readiness(status="unavailable", checks={"database": db_state})
    return Readiness(status="ready", checks={"database": db_state})
