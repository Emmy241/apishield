"""Audit trail: coverage of material actions, secret hygiene and append-only storage."""

from __future__ import annotations

import json
import uuid

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError

from app.models import AuditEvent
from tests.integration.conftest import PASSWORD, World

pytestmark = pytest.mark.integration


def _events(world: World, **filters: object) -> list[AuditEvent]:
    with world.database.session_factory() as db:
        stmt = select(AuditEvent).order_by(AuditEvent.occurred_at, AuditEvent.action)
        for key, value in filters.items():
            stmt = stmt.where(getattr(AuditEvent, key) == value)
        return list(db.scalars(stmt))


def test_login_success_and_failure_are_audited(world: World) -> None:
    user = world.user("alice")
    c = world.client()
    c.post("/api/auth/login", json={"email": user.email, "password": "Wrong-pass-0000"})
    c.post("/api/auth/login", json={"email": user.email, "password": PASSWORD})
    events = [(e.action, e.outcome.value) for e in _events(world, actor_user_id=user.id)]
    assert ("auth.login", "failure") in events
    assert ("auth.login", "success") in events


def test_project_lifecycle_audited_with_actor_and_request_id(world: World) -> None:
    alice, bob = world.actor("alice"), world.user("bob")
    resp = alice.post(
        "/api/projects", json={"name": "P"}, headers={"X-Request-ID": "req-audit-0001"}
    )
    pid = resp.json()["id"]
    alice.post(f"/api/projects/{pid}/members", json={"email": bob.email, "role": "viewer"})
    alice.patch(f"/api/projects/{pid}/members/{bob.id}", json={"role": "analyst"})
    alice.patch(f"/api/projects/{pid}", json={"name": "P2"})
    alice.delete(f"/api/projects/{pid}/members/{bob.id}")

    events = _events(world, project_id=uuid.UUID(pid))
    actions = [e.action for e in events]
    for expected in (
        "project.create",
        "member.add",
        "member.role_change",
        "project.update",
        "member.remove",
    ):
        assert expected in actions
    assert all(e.actor_user_id == alice.id for e in events)
    create = next(e for e in events if e.action == "project.create")
    assert create.request_id == "req-audit-0001"
    change = next(e for e in events if e.action == "member.role_change")
    assert change.details == {"from": "viewer", "to": "analyst"}


def test_audit_never_contains_passwords_or_tokens(world: World) -> None:
    alice = world.actor("alice")
    token = alice.client.cookies["apishield_session"]  # capture before logout clears it
    alice.post("/api/projects", json={"name": "P"})
    alice.post("/api/auth/logout")
    with world.database.engine.connect() as conn:
        dump = json.dumps(
            [list(r) for r in conn.execute(text("SELECT * FROM audit_events"))], default=str
        )
    assert PASSWORD not in dump
    assert alice.csrf not in dump
    assert token not in dump


def test_project_audit_endpoint_is_scoped_to_project(world: World) -> None:
    alice, carol = world.actor("alice"), world.actor("carol")
    p = alice.post("/api/projects", json={"name": "P"}).json()["id"]
    q = carol.post("/api/projects", json={"name": "Q"}).json()["id"]
    events = alice.get(f"/api/projects/{p}/audit").json()
    assert events
    assert {e["resource_id"] for e in events if e["resource_type"] == "project"} == {p}
    assert q not in json.dumps(events)


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE audit_events SET action = 'tampered'",
        "DELETE FROM audit_events",
        "TRUNCATE audit_events",
    ],
)
def test_audit_table_is_append_only(world: World, statement: str) -> None:
    world.actor("alice")  # guarantees at least one row
    with pytest.raises(DBAPIError, match="append-only"), world.database.engine.begin() as conn:
        conn.execute(text(statement))
