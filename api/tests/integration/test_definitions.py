"""OpenAPI import through the API: limits, media types, isolation, SSRF and audit."""

from __future__ import annotations

import json
import socket
import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest
from sqlalchemy import func, select

from app.models import ApiDefinition, ApiEndpoint, AuditEvent
from tests.integration.conftest import Actor, World

pytestmark = pytest.mark.integration

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "openapi"


def upload(actor: Actor, project_id: str, raw: bytes, content_type: str = "application/yaml"):  # type: ignore[no-untyped-def]
    return actor.client.post(
        f"/api/projects/{project_id}/definitions",
        content=raw,
        headers={**actor.headers(), "Content-Type": content_type},
    )


@pytest.fixture
def owner_and_project(world: World) -> tuple[Actor, str]:
    owner = world.actor("owner")
    pid = owner.post("/api/projects", json={"name": "P"}).json()["id"]
    return owner, pid


def count(world: World, model: type) -> int:
    with world.database.session_factory() as db:
        return db.scalar(select(func.count()).select_from(model)) or 0


# --- happy path ----------------------------------------------------------------------------


def test_import_yaml_builds_inventory(owner_and_project: tuple[Actor, str]) -> None:
    owner, pid = owner_and_project
    resp = upload(owner, pid, (FIXTURES / "target_lab.yaml").read_bytes())
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert body["title"] == "APIShield Target Lab"
    assert (body["openapi_version"], body["source_format"], body["endpoint_count"]) == (
        "3.0.3",
        "yaml",
        8,
    )
    assert body["declared_servers"] == [
        "http://target-lab:8000/vuln",
        "http://target-lab:8000/fixed",
    ]
    assert body["security_schemes"] == {"bearerAuth": "http"}
    assert any("never be contacted" in w for w in body["warnings"])

    eps = owner.get(f"/api/projects/{pid}/definitions/{body['id']}/endpoints").json()
    assert [(e["method"], e["path"], e["auth"]) for e in eps] == [
        ("GET", "/admin/users", "required"),
        ("POST", "/auth/login", "none"),
        ("GET", "/health", "none"),
        ("GET", "/orders", "required"),
        ("POST", "/orders", "required"),
        ("GET", "/orders/{order_id}", "required"),
        ("GET", "/users/me", "required"),
        ("PATCH", "/users/me", "required"),
    ]
    order = next(e for e in eps if e["path"] == "/orders/{order_id}")
    assert order["parameters"] == [
        {"name": "order_id", "location": "path", "required": True, "schema_type": "string"}
    ]


def test_import_json_and_list(owner_and_project: tuple[Actor, str]) -> None:
    owner, pid = owner_and_project
    resp = upload(owner, pid, (FIXTURES / "petstore.json").read_bytes(), "application/json")
    assert resp.status_code == 201
    assert resp.json()["endpoint_count"] == 6
    listed = owner.get(f"/api/projects/{pid}/definitions").json()
    assert [d["title"] for d in listed] == ["Petstore-style API"]
    assert "document" not in listed[0]  # raw document is never returned


def test_charset_parameter_accepted(owner_and_project: tuple[Actor, str]) -> None:
    owner, pid = owner_and_project
    raw = (FIXTURES / "petstore.json").read_bytes()
    assert upload(owner, pid, raw, "application/json; charset=utf-8").status_code == 201


def test_duplicate_document_is_409_with_existing_id(owner_and_project: tuple[Actor, str]) -> None:
    owner, pid = owner_and_project
    raw = (FIXTURES / "petstore.json").read_bytes()
    first = upload(owner, pid, raw, "application/json").json()
    second = upload(owner, pid, raw, "application/json")
    assert second.status_code == 409
    assert second.json()["existing_id"] == first["id"]


def test_same_document_in_two_projects_is_allowed(world: World) -> None:
    alice, bob = world.actor("alice"), world.actor("bob")
    p = alice.post("/api/projects", json={"name": "P"}).json()["id"]
    q = bob.post("/api/projects", json={"name": "Q"}).json()["id"]
    raw = (FIXTURES / "petstore.json").read_bytes()
    assert upload(alice, p, raw, "application/json").status_code == 201
    assert upload(bob, q, raw, "application/json").status_code == 201


# --- size and media type -------------------------------------------------------------------


def test_oversized_upload_rejected_by_content_length(
    owner_and_project: tuple[Actor, str], world: World
) -> None:
    owner, pid = owner_and_project
    raw = b'{"openapi": "3.0.3", "pad": "' + b"x" * 2_000_000 + b'"}'
    resp = upload(owner, pid, raw, "application/json")
    assert resp.status_code == 413
    assert count(world, ApiDefinition) == 0


def test_oversized_streamed_upload_without_length_rejected(
    owner_and_project: tuple[Actor, str], world: World
) -> None:
    owner, pid = owner_and_project

    def chunks() -> Iterator[bytes]:
        yield b'{"openapi": "3.0.3", "pad": "'
        for _ in range(40):
            yield b"x" * 65_536  # ~2.6 MB total, no Content-Length (chunked)
        yield b'"}'

    resp = owner.client.post(
        f"/api/projects/{pid}/definitions",
        content=chunks(),
        headers={**owner.headers(), "Content-Type": "application/json"},
    )
    assert resp.status_code == 413
    assert count(world, ApiDefinition) == 0


@pytest.mark.parametrize(
    "content_type", ["text/plain", "multipart/form-data; boundary=x", "application/xml", ""]
)
def test_unsupported_media_type_rejected(
    owner_and_project: tuple[Actor, str], content_type: str
) -> None:
    owner, pid = owner_and_project
    resp = upload(owner, pid, (FIXTURES / "petstore.json").read_bytes(), content_type)
    assert resp.status_code == 415


# --- rejection, audit and no side effects --------------------------------------------------


def test_rejected_document_returns_problems_and_is_audited(
    owner_and_project: tuple[Actor, str], world: World
) -> None:
    owner, pid = owner_and_project
    doc = {
        "openapi": "3.0.3",
        "info": {"title": "t", "version": "1"},
        "paths": {"/p": {"get": {"parameters": [{"$ref": "http://169.254.169.254/latest"}]}}},
    }
    resp = upload(owner, pid, json.dumps(doc).encode(), "application/json")
    assert resp.status_code == 422
    body = resp.json()
    assert "local references" in body["detail"]
    assert body["problems"] == ["Non-local $ref at #/paths/~1p/get/parameters/0"]
    assert "169.254" not in resp.text
    assert count(world, ApiDefinition) == 0 and count(world, ApiEndpoint) == 0

    with world.database.session_factory() as db:
        event = db.scalars(
            select(AuditEvent).where(
                AuditEvent.project_id == uuid.UUID(pid), AuditEvent.action == "definition.import"
            )
        ).one()
    assert event.outcome.value == "failure"
    assert event.details["reason"].startswith("Only local references")
    assert "169.254" not in json.dumps(event.details)


@pytest.mark.parametrize(
    "raw",
    [
        b"openapi: [unclosed",
        b'{"swagger": "2.0"}',
        b"a: &a [1]\nb: [" + b",".join([b"*a"] * 150) + b"]",
        b"[" * 10_000 + b"]" * 10_000,
    ],
    ids=["malformed", "swagger2", "alias-bomb", "deep-nesting"],
)
def test_hostile_documents_rejected_safely(
    owner_and_project: tuple[Actor, str], world: World, raw: bytes
) -> None:
    owner, pid = owner_and_project
    resp = upload(owner, pid, raw)
    assert resp.status_code == 422
    assert "Traceback" not in resp.text
    assert count(world, ApiDefinition) == 0


def test_import_never_contacts_declared_servers(
    owner_and_project: tuple[Actor, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The API process must not resolve or connect anywhere while importing, even though the
    document declares servers (including a cloud-metadata address). PostgreSQL access goes
    through libpq, not Python sockets, so it is unaffected by this guard."""
    owner, pid = owner_and_project
    attempts: list[object] = []

    def record(*args: object, **_k: object) -> None:
        attempts.append(args)
        raise OSError("network disabled in test")

    monkeypatch.setattr(socket, "getaddrinfo", record)
    monkeypatch.setattr(socket, "create_connection", record)
    doc = {
        "openapi": "3.0.3",
        "info": {"title": "SSRF bait", "version": "1"},
        "servers": [
            {"url": "http://169.254.169.254/latest/meta-data/"},
            {"url": "http://127.0.0.1:5432/"},
            {"url": "https://internal.corp.invalid/"},
        ],
        "paths": {"/p": {"get": {"responses": {"200": {"description": "ok"}}}}},
    }
    resp = upload(owner, pid, json.dumps(doc).encode(), "application/json")
    assert resp.status_code == 201
    assert resp.json()["declared_servers"][0] == "http://169.254.169.254/latest/meta-data/"
    assert attempts == []


def test_successful_import_audited_without_document_content(
    owner_and_project: tuple[Actor, str], world: World
) -> None:
    owner, pid = owner_and_project
    resp = upload(owner, pid, (FIXTURES / "target_lab.yaml").read_bytes())
    with world.database.session_factory() as db:
        event = db.scalars(
            select(AuditEvent).where(
                AuditEvent.project_id == uuid.UUID(pid), AuditEvent.action == "definition.import"
            )
        ).one()
    assert event.outcome.value == "success"
    assert event.resource_id == resp.json()["id"]
    assert event.details["endpoints"] == 8
    assert "Credentials" not in json.dumps(event.details)


def test_upload_requires_csrf(owner_and_project: tuple[Actor, str], world: World) -> None:
    owner, pid = owner_and_project
    resp = owner.client.post(
        f"/api/projects/{pid}/definitions",
        content=(FIXTURES / "petstore.json").read_bytes(),
        headers={"Content-Type": "application/json"},
    )
    assert resp.status_code == 403
    assert count(world, ApiDefinition) == 0


# --- isolation -----------------------------------------------------------------------------


def test_definition_ids_are_scoped_to_their_project(world: World) -> None:
    """Owner of P must not reach Q's definition by putting Q's definition ID under P."""
    alice, bob = world.actor("alice"), world.actor("bob")
    p = alice.post("/api/projects", json={"name": "P"}).json()["id"]
    q = bob.post("/api/projects", json={"name": "Q"}).json()["id"]
    q_def = upload(bob, q, (FIXTURES / "petstore.json").read_bytes(), "application/json").json()

    for suffix in ("", "/endpoints"):
        resp = alice.get(f"/api/projects/{p}/definitions/{q_def['id']}{suffix}")
        assert resp.status_code == 404
        assert resp.json() == {"detail": "API definition not found"}
        missing = alice.get(f"/api/projects/{p}/definitions/{uuid.uuid4()}{suffix}")
        assert missing.json() == resp.json()


def test_cross_project_listing_shows_only_member_projects(world: World) -> None:
    alice, bob = world.actor("alice"), world.actor("bob")
    p = alice.post("/api/projects", json={"name": "Alice project"}).json()["id"]
    q = bob.post("/api/projects", json={"name": "Bob project"}).json()["id"]
    upload(alice, p, (FIXTURES / "petstore.json").read_bytes(), "application/json")
    upload(bob, q, (FIXTURES / "target_lab.yaml").read_bytes())

    mine = alice.get("/api/definitions").json()
    assert [(d["title"], d["project_name"]) for d in mine] == [
        ("Petstore-style API", "Alice project")
    ]
    assert world.client().get("/api/definitions").status_code == 401
