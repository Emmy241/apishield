from __future__ import annotations

import os
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import httpx
import pytest
from alembic import command
from alembic.config import Config
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import text

from app.config import Settings
from app.db import Database
from app.main import create_app
from app.models import User
from app.services import auth as auth_service
from tests.conftest import make_settings

API_ROOT = Path(__file__).resolve().parents[2]
PASSWORD = "Integration-Test-Pw-2026"  # gitleaks:allow (fake, test-only)
ORIGIN = "http://127.0.0.1:8080"


@pytest.fixture(scope="session")
def pg_settings() -> Settings:
    url = os.environ.get("TEST_DATABASE_URL")
    if not url:
        if os.environ.get("CI"):
            pytest.fail("TEST_DATABASE_URL must be set in CI; integration tests may not be skipped")
        pytest.skip("TEST_DATABASE_URL not set (needs PostgreSQL)")
    return make_settings(database_url=url)


def alembic_config(url: str) -> Config:
    cfg = Config(str(API_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(API_ROOT / "migrations"))
    cfg.attributes["database_url"] = url
    return cfg


@pytest.fixture(scope="session")
def migrated(pg_settings: Settings) -> Iterator[Database]:
    cfg = alembic_config(pg_settings.database_url.get_secret_value())
    command.downgrade(cfg, "base")
    command.upgrade(cfg, "head")
    database = Database(pg_settings)
    yield database
    database.dispose()


@pytest.fixture
def database(migrated: Database) -> Database:
    # audit_events is append-only (TRUNCATE is blocked by trigger), so it is left in place;
    # tests scope their audit assertions by the IDs they create.
    with migrated.engine.begin() as conn:
        conn.execute(text("TRUNCATE users, sessions, projects, project_members CASCADE"))
    return migrated


def no_network_resolver(host: str, port: int) -> list[str]:
    """Default for integration tests: no test may reach the real network by accident."""
    raise OSError("network disabled in integration tests")


@pytest.fixture
def app(pg_settings: Settings, database: Database) -> FastAPI:
    return create_app(pg_settings, database=database, resolver=no_network_resolver)


@dataclass
class Actor:
    user: User
    client: TestClient
    csrf: str

    @property
    def id(self) -> uuid.UUID:
        return self.user.id

    def headers(self) -> dict[str, str]:
        return {"X-CSRF-Token": self.csrf}

    def get(self, path: str) -> httpx.Response:
        resp: httpx.Response = self.client.get(path)
        return resp

    def post(
        self, path: str, json: object = None, headers: dict[str, str] | None = None
    ) -> httpx.Response:
        resp: httpx.Response = self.client.post(
            path, json=json, headers={**self.headers(), **(headers or {})}
        )
        return resp

    def patch(self, path: str, json: object = None) -> httpx.Response:
        resp: httpx.Response = self.client.patch(path, json=json, headers=self.headers())
        return resp

    def delete(self, path: str) -> httpx.Response:
        resp: httpx.Response = self.client.delete(path, headers=self.headers())
        return resp


class World:
    """Creates users and logs them in, each with its own cookie jar."""

    def __init__(self, app: FastAPI, database: Database) -> None:
        self.app = app
        self.database = database
        self._clients: list[TestClient] = []

    def client(self) -> TestClient:
        c = TestClient(self.app, raise_server_exceptions=False)
        c.__enter__()
        self._clients.append(c)
        return c

    def user(self, name: str, *, active: bool = True) -> User:
        with self.database.session_factory() as db:
            user = auth_service.create_user(
                db,
                email=f"{name}@test.apishield.local",
                display_name=name.title(),
                password=PASSWORD,
            )
            if not active:
                user.is_active = False
                db.commit()
            return user

    def login(self, user: User) -> Actor:
        c = self.client()
        resp = c.post("/api/auth/login", json={"email": user.email, "password": PASSWORD})
        assert resp.status_code == 200, resp.text
        return Actor(user=user, client=c, csrf=resp.json()["csrf_token"])

    def actor(self, name: str) -> Actor:
        return self.login(self.user(name))

    def close(self) -> None:
        for c in self._clients:
            c.__exit__(None, None, None)


@pytest.fixture
def world(app: FastAPI, database: Database) -> Iterator[World]:
    w = World(app, database)
    yield w
    w.close()


# Scan fixtures (in-process target lab + wired project), shared by scan test modules.
from tests.integration.scan_support import lab_port, setup  # noqa: E402, F401
