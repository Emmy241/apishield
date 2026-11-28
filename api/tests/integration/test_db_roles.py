"""The least-privilege runtime role: the app works through it, and audit tampering is refused
by PostgreSQL itself (not just by triggers the owner could disable)."""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, create_engine, make_url, text
from sqlalchemy.exc import DBAPIError, OperationalError, ProgrammingError

from app.config import Settings
from app.db import Database
from app.db_roles import RoleConfigError, provision_app_role
from app.main import create_app
from app.services import auth as auth_service
from tests.integration.conftest import PASSWORD, no_network_resolver

pytestmark = pytest.mark.integration

ROLE = "apishield_app_test"
ROLE_PASSWORD = "App-Role-Password-For-Tests-01"  # gitleaks:allow (fake, test-only)


def role_url(settings: Settings, password: str = ROLE_PASSWORD) -> str:
    url = make_url(settings.database_url.get_secret_value())
    return url.set(username=ROLE, password=password).render_as_string(hide_password=False)


@pytest.fixture
def app_engine(database: Database, pg_settings: Settings) -> Iterator[Engine]:
    provision_app_role(database.engine, ROLE, ROLE_PASSWORD)
    engine = create_engine(role_url(pg_settings))
    yield engine
    engine.dispose()


def test_application_works_as_the_runtime_role(app_engine: Engine, pg_settings: Settings) -> None:
    settings = pg_settings.model_copy(
        update={"database_url": pg_settings.database_url.__class__(role_url(pg_settings))}
    )
    database = Database(settings)
    with database.session_factory() as db:
        auth_service.create_user(
            db, email="role@test.apishield.local", display_name="Role", password=PASSWORD
        )
    app = create_app(settings, database=database, resolver=no_network_resolver)
    with TestClient(app) as c:
        login = c.post(
            "/api/auth/login", json={"email": "role@test.apishield.local", "password": PASSWORD}
        )
        assert login.status_code == 200
        project = c.post(
            "/api/projects",
            json={"name": "Through app role"},
            headers={"X-CSRF-Token": login.json()["csrf_token"]},
        )
        assert project.status_code == 201
        assert c.get(f"/api/projects/{project.json()['id']}/audit").json()
    database.dispose()


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE audit_events SET action = 'tampered'",
        "DELETE FROM audit_events",
        "TRUNCATE audit_events",
        "ALTER TABLE audit_events DISABLE TRIGGER ALL",
        "DROP TRIGGER audit_events_no_update_delete ON audit_events",
        "DROP TABLE users",
        "CREATE TABLE attacker_table (id int)",
        "UPDATE alembic_version SET version_num = '0000'",
        "ALTER ROLE apishield_app_test SUPERUSER",
    ],
)
def test_runtime_role_cannot_tamper(app_engine: Engine, statement: str) -> None:
    with app_engine.connect() as conn:
        conn.execute(
            text(
                "INSERT INTO audit_events (id, action, outcome, details) VALUES "
                "(gen_random_uuid(), 'probe', 'success', '{}')"
            )
        )
        conn.commit()
        with pytest.raises((ProgrammingError, DBAPIError)) as excinfo:
            conn.execute(text(statement))
            conn.commit()
        message = str(excinfo.value).lower()
        assert "permission denied" in message or "must be owner" in message or "must be" in message


def test_runtime_role_can_insert_and_read_audit(app_engine: Engine) -> None:
    with app_engine.connect() as conn:
        conn.execute(
            text(
                "INSERT INTO audit_events (id, action, outcome, details) VALUES "
                "(gen_random_uuid(), 'probe', 'success', '{}')"
            )
        )
        conn.commit()
        assert conn.execute(
            text("SELECT count(*) FROM audit_events WHERE action = 'probe'")
        ).scalar()


def test_role_attributes_are_minimal(app_engine: Engine, database: Database) -> None:
    with database.engine.connect() as conn:
        row = conn.execute(
            text(
                "SELECT rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls, "
                "rolinherit "
                "FROM pg_roles WHERE rolname = :r"
            ),
            {"r": ROLE},
        ).one()
    assert tuple(row) == (False, False, False, False, False, False)


def test_provisioning_is_idempotent_and_rotates_password(
    database: Database, pg_settings: Settings
) -> None:
    provision_app_role(database.engine, ROLE, ROLE_PASSWORD)
    new_password = "Rotated-App-Role-Password-02"  # gitleaks:allow (fake)
    provision_app_role(database.engine, ROLE, new_password)
    with create_engine(role_url(pg_settings, new_password)).connect() as conn:
        assert conn.execute(text("SELECT current_user")).scalar() == ROLE
    old = create_engine(role_url(pg_settings, ROLE_PASSWORD))
    with pytest.raises(OperationalError):
        old.connect()
    old.dispose()
    provision_app_role(database.engine, ROLE, ROLE_PASSWORD)  # restore for other tests


@pytest.mark.parametrize(
    ("role", "password"), [("Bad-Name", ROLE_PASSWORD), ("x; drop", ROLE_PASSWORD), (ROLE, "short")]
)
def test_provisioning_rejects_unsafe_input(database: Database, role: str, password: str) -> None:
    with pytest.raises(RoleConfigError):
        provision_app_role(database.engine, role, password)
