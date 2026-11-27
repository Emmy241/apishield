"""Target lab: a local, synthetic API that APIShield is allowed to scan.

M0 ships only the service skeleton. The intentionally vulnerable ``/vuln`` routes and the
corrected ``/fixed`` routes arrive in M3. This service must only ever run on an internal
network with synthetic data; it is not hardened and must never be exposed.
"""

from __future__ import annotations

from typing import Literal

from fastapi import FastAPI
from pydantic import BaseModel


class Liveness(BaseModel):
    status: Literal["ok"]
    service: Literal["target-lab"]


def create_app() -> FastAPI:
    app = FastAPI(title="APIShield Target Lab", version="0.1.0", redoc_url=None)

    @app.get("/healthz", response_model=Liveness)
    def healthz() -> Liveness:
        return Liveness(status="ok", service="target-lab")

    return app
