"""Application factory."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from app.config import AppEnv, Settings, get_settings
from app.db import Database
from app.logging_config import configure_logging
from app.middleware import RequestContextMiddleware
from app.routers import auth, definitions, environments, health, projects, reports, scans
from app.scanner.worker import ScanWorker
from app.security.crypto import SecretBox
from app.security.egress import EgressPolicy, EgressSettings, Resolver, SafeHttpClient
from app.services.auth import LoginLimiter

log = logging.getLogger("apishield")

API_PREFIX = "/api"


def create_app(
    settings: Settings | None = None,
    database: Database | None = None,
    resolver: Resolver | None = None,
) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings.log_level)
    db = database or Database(settings)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        log.info("startup", extra={"app_env": settings.app_env.value})
        worker = None
        if settings.scan_worker_enabled:
            worker = ScanWorker(db.session_factory, http, app.state.secret_box, settings)
            worker.start()
        yield
        if worker is not None:
            worker.stop()
        http.close()
        db.dispose()

    show_docs = settings.app_env is not AppEnv.PRODUCTION
    app = FastAPI(
        title="APIShield",
        version="0.1.0",
        lifespan=lifespan,
        docs_url=f"{API_PREFIX}/docs" if show_docs else None,
        redoc_url=None,
        openapi_url=f"{API_PREFIX}/openapi.json" if show_docs else None,
    )
    app.state.settings = settings
    app.state.db = db
    app.state.login_limiter = LoginLimiter(settings.login_attempts_per_minute)
    app.state.secret_box = SecretBox(settings.secret_key.get_secret_value())
    # The only outbound HTTP client for scan targets. `resolver` is injectable for tests.
    http = SafeHttpClient(
        EgressPolicy(allowed_hosts=frozenset(settings.target_host_allowlist)),
        resolver,
        EgressSettings(
            connect_timeout=settings.egress_connect_timeout_seconds,
            read_timeout=settings.egress_read_timeout_seconds,
            max_response_bytes=settings.egress_max_response_bytes,
        ),
    )
    app.state.http = http

    @app.exception_handler(RequestValidationError)
    async def validation_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
        # Echo field locations and messages, never the submitted input.
        errors = [{"loc": e["loc"], "msg": e["msg"], "type": e["type"]} for e in exc.errors()]
        return JSONResponse(status_code=422, content={"detail": errors})

    # Unhandled exceptions are converted to a safe 500 by RequestContextMiddleware.
    app.include_router(health.router, prefix=API_PREFIX)
    app.include_router(auth.router, prefix=API_PREFIX)
    app.include_router(projects.router, prefix=API_PREFIX)
    app.include_router(definitions.router, prefix=API_PREFIX)
    app.include_router(environments.router, prefix=API_PREFIX)
    app.include_router(scans.router, prefix=API_PREFIX)
    app.include_router(reports.router, prefix=API_PREFIX)
    app.add_middleware(RequestContextMiddleware)
    return app
