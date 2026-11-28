"""Environment registration, connectivity checks and encrypted test identities."""

from __future__ import annotations

import json
import threading
import uuid
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from fastapi import FastAPI
from sqlalchemy import select, text

from app.cli import seed_demo_environments
from app.config import Settings
from app.main import create_app
from app.models import Environment, Project, TestIdentity, User
from app.security.crypto import SecretBox
from app.security.egress import EgressPolicy, SafeHttpClient
from app.services import auth as auth_service
from app.services import projects as project_service
from tests.conftest import TEST_SECRET
from tests.integration.conftest import Actor, World

pytestmark = pytest.mark.integration

LAB_SECRET = "Lab-Identity-Secret-9f3a"  # gitleaks:allow (fake, test-only)


def register(actor: Actor, pid: str, url: str = "http://target-lab:8000/vuln", **extra: object):  # type: ignore[no-untyped-def]
    body = {"label": "Lab", "base_url": url, "confirm_authorised": True, **extra}
    return actor.post(f"/api/projects/{pid}/environments", json=body)


@pytest.fixture
def owner_and_project(world: World) -> tuple[Actor, str]:
    owner = world.actor("owner")
    return owner, owner.post("/api/projects", json={"name": "P"}).json()["id"]


# --- registration --------------------------------------------------------------------------


def test_register_records_authorisation(owner_and_project: tuple[Actor, str]) -> None:
    owner, pid = owner_and_project
    resp = register(owner, pid, "HTTP://Target-Lab:8000/vuln/")
    assert resp.status_code == 201, resp.text
    env = resp.json()
    assert env["base_url"] == "http://target-lab:8000/vuln"
    assert env["host"] == "target-lab"
    assert env["authorised_by"] == str(owner.id)
    assert owner.user.email in env["authorisation_statement"]
    assert "target-lab" in env["authorisation_statement"]
    audit = owner.get(f"/api/projects/{pid}/audit").json()
    assert any(e["action"] == "environment.register" for e in audit)


@pytest.mark.parametrize("confirm", [None, False, "yes", 1])
def test_registration_requires_explicit_confirmation(
    owner_and_project: tuple[Actor, str], confirm: object
) -> None:
    owner, pid = owner_and_project
    body: dict[str, object] = {"label": "Lab", "base_url": "http://target-lab:8000/vuln"}
    if confirm is not None:
        body["confirm_authorised"] = confirm
    assert owner.post(f"/api/projects/{pid}/environments", json=body).status_code == 422


@pytest.mark.parametrize(
    "url",
    [
        "http://evil.example/",
        "http://target-lab.evil.example/",
        "http://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1:8000/",
        "http://[::1]/",
        "http://user:pw@target-lab:8000/",
        "ftp://target-lab/",
        "file:///etc/passwd",
        "http://target-lab:8000/vuln?x=1",
        "http://target-lab:8000/vuln#frag",
        "not a url",
        "http://",
    ],
)
def test_non_allowlisted_or_unsafe_targets_rejected(
    owner_and_project: tuple[Actor, str], world: World, url: str
) -> None:
    owner, pid = owner_and_project
    resp = register(owner, pid, url)
    assert resp.status_code == 422
    assert "169.254" not in resp.text and "evil" not in resp.text  # URL never echoed
    with world.database.session_factory() as db:
        assert db.scalar(select(Environment.id)) is None


def test_duplicate_after_normalisation_is_409(owner_and_project: tuple[Actor, str]) -> None:
    owner, pid = owner_and_project
    assert register(owner, pid, "http://target-lab:8000/vuln").status_code == 201
    assert register(owner, pid, "http://TARGET-LAB:8000/vuln/").status_code == 409


def test_registration_rejects_unknown_fields(owner_and_project: tuple[Actor, str]) -> None:
    owner, pid = owner_and_project
    assert register(owner, pid, is_demo=True).status_code == 422
    assert register(owner, pid, host="169.254.169.254").status_code == 422


# --- connectivity check --------------------------------------------------------------------


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args: object) -> None:
        pass

    def do_GET(self) -> None:
        body = b'{"status":"ok"}'
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def local_target() -> Iterator[int]:
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield httpd.server_address[1]
    httpd.shutdown()


def test_check_reachable_records_result(
    owner_and_project: tuple[Actor, str], app: FastAPI, local_target: int
) -> None:
    owner, pid = owner_and_project
    env = register(owner, pid, f"http://target-lab:{local_target}/vuln").json()
    # Swap in a client whose resolver points target-lab at the local server; loopback is
    # permitted for this test only. Host allowlist and every other rule stay active.
    app.state.http = SafeHttpClient(
        EgressPolicy(allowed_hosts=frozenset({"target-lab"}), allow_loopback=True),
        lambda host, port: ["127.0.0.1"],
    )
    resp = owner.post(f"/api/projects/{pid}/environments/{env['id']}/check")
    assert resp.status_code == 200
    body = resp.json()
    assert (body["result"], body["http_status"]) == ("reachable", 200)
    assert body["latency_ms"] is not None
    stored = owner.get(f"/api/projects/{pid}/environments/{env['id']}").json()
    assert stored["last_check_result"] == "reachable"
    assert stored["last_check_http_status"] == 200


def test_check_refuses_target_resolving_to_metadata(
    owner_and_project: tuple[Actor, str], app: FastAPI
) -> None:
    owner, pid = owner_and_project
    env = register(owner, pid).json()
    app.state.http = SafeHttpClient(
        EgressPolicy(allowed_hosts=frozenset({"target-lab"})), lambda h, p: ["169.254.169.254"]
    )
    body = owner.post(f"/api/projects/{pid}/environments/{env['id']}/check").json()
    assert (body["result"], body["reason"], body["http_status"]) == (
        "blocked",
        "address_blocked",
        None,
    )


def test_check_reports_dns_failure(owner_and_project: tuple[Actor, str]) -> None:
    owner, pid = owner_and_project
    env = register(owner, pid).json()
    body = owner.post(f"/api/projects/{pid}/environments/{env['id']}/check").json()
    assert (body["result"], body["reason"]) == ("unreachable", "dns_failed")


def test_host_removed_from_allowlist_is_blocked_at_request_time(
    owner_and_project: tuple[Actor, str], world: World, pg_settings: Settings
) -> None:
    """Registration is not a permanent licence: the allowlist is re-checked on every request."""
    owner, pid = owner_and_project
    env = register(owner, pid).json()
    narrowed = create_app(
        pg_settings.model_copy(update={"target_host_allowlist": ["other-lab"]}),
        database=world.database,
        resolver=lambda h, p: ["10.0.0.5"],
    )
    from fastapi.testclient import TestClient

    with TestClient(narrowed) as c:
        c.cookies.update(owner.client.cookies)
        body = c.post(
            f"/api/projects/{pid}/environments/{env['id']}/check", headers=owner.headers()
        ).json()
    assert (body["result"], body["reason"]) == ("blocked", "host_not_allowlisted")


# --- identities ----------------------------------------------------------------------------


def add_identity(actor: Actor, pid: str, eid: str, extra: dict[str, object] | None = None):  # type: ignore[no-untyped-def]
    body = {"label": "Alice", "role_label": "User", "username": "alice", "password": LAB_SECRET}
    return actor.post(
        f"/api/projects/{pid}/environments/{eid}/identities", json={**body, **(extra or {})}
    )


def test_identity_secret_is_encrypted_and_never_returned(
    owner_and_project: tuple[Actor, str], world: World, capsys: pytest.CaptureFixture[str]
) -> None:
    owner, pid = owner_and_project
    eid = register(owner, pid).json()["id"]
    created = add_identity(owner, pid, eid)
    assert created.status_code == 201
    listed = owner.get(f"/api/projects/{pid}/environments/{eid}/identities")
    audit = owner.get(f"/api/projects/{pid}/audit")

    for resp in (created, listed, audit):
        assert LAB_SECRET not in resp.text
        assert "secret_ciphertext" not in resp.text
    assert created.json()["role_label"] == "user"
    assert created.json()["has_secret"] is True
    assert "password" not in created.json()

    with world.database.session_factory() as db:
        stored = db.scalars(select(TestIdentity)).one()
        assert LAB_SECRET not in stored.secret_ciphertext
        assert SecretBox(TEST_SECRET).decrypt(stored.secret_ciphertext) == LAB_SECRET
        assert LAB_SECRET not in repr(stored)
    with world.database.engine.connect() as conn:
        dump = json.dumps(
            [list(r) for r in conn.execute(text("SELECT * FROM audit_events"))], default=str
        )
    assert LAB_SECRET not in dump

    out = capsys.readouterr()
    assert LAB_SECRET not in out.out + out.err


def test_secret_box_uses_a_derived_key_not_the_raw_secret() -> None:
    box = SecretBox(TEST_SECRET)
    token = box.encrypt("x")
    assert box.decrypt(token) == "x"
    with pytest.raises(ValueError, match="cannot be decrypted"):
        SecretBox(TEST_SECRET + "-rotated").decrypt(token)


@pytest.mark.parametrize(
    "extra",
    [
        {"secret_ciphertext": "x"},
        {"environment_id": str(uuid.uuid4())},
        {"role_label": "Admin User"},  # spaces not allowed
        {"password": ""},
    ],
)
def test_identity_input_validation(
    owner_and_project: tuple[Actor, str], extra: dict[str, object]
) -> None:
    owner, pid = owner_and_project
    eid = register(owner, pid).json()["id"]
    assert add_identity(owner, pid, eid, extra).status_code == 422


def test_identity_duplicate_label_and_delete(owner_and_project: tuple[Actor, str]) -> None:
    owner, pid = owner_and_project
    eid = register(owner, pid).json()["id"]
    first = add_identity(owner, pid, eid).json()
    assert add_identity(owner, pid, eid).status_code == 409
    path = f"/api/projects/{pid}/environments/{eid}/identities"
    assert owner.delete(f"{path}/{first['id']}").status_code == 204
    assert owner.get(path).json() == []
    assert owner.delete(f"{path}/{first['id']}").status_code == 404
    actions = [e["action"] for e in owner.get(f"/api/projects/{pid}/audit").json()]
    assert "identity.create" in actions and "identity.delete" in actions


# --- isolation -----------------------------------------------------------------------------


def test_environment_and_identity_ids_are_scoped_to_project(world: World) -> None:
    alice, bob = world.actor("alice"), world.actor("bob")
    p = alice.post("/api/projects", json={"name": "P"}).json()["id"]
    q = bob.post("/api/projects", json={"name": "Q"}).json()["id"]
    p_env = register(alice, p).json()["id"]
    q_env = register(bob, q).json()["id"]
    q_ident = add_identity(bob, q, q_env).json()["id"]

    for path in (
        f"/api/projects/{p}/environments/{q_env}",
        f"/api/projects/{p}/environments/{q_env}/identities",
    ):
        assert alice.get(path).json() == {"detail": "Environment not found"}
    assert alice.post(f"/api/projects/{p}/environments/{q_env}/check").status_code == 404
    # Q's identity ID under P's own environment: still not found, and not deleted.
    assert (
        alice.delete(f"/api/projects/{p}/environments/{p_env}/identities/{q_ident}").status_code
        == 404
    )
    assert len(bob.get(f"/api/projects/{q}/environments/{q_env}/identities").json()) == 1


def test_cross_project_environment_listing(world: World) -> None:
    alice, bob = world.actor("alice"), world.actor("bob")
    p = alice.post("/api/projects", json={"name": "Alice project"}).json()["id"]
    q = bob.post("/api/projects", json={"name": "Bob project"}).json()["id"]
    register(alice, p)
    register(bob, q, "http://target-lab:8000/fixed")
    mine = alice.get("/api/environments").json()
    assert [(e["base_url"], e["project_name"]) for e in mine] == [
        ("http://target-lab:8000/vuln", "Alice project")
    ]


def test_egress_settings_endpoint(world: World) -> None:
    assert world.client().get("/api/settings/egress").status_code == 401
    body = world.actor("alice").get("/api/settings/egress").json()
    assert body["target_host_allowlist"] == ["target-lab"]
    assert body["max_spec_bytes"] == 2_000_000


# --- demo seed -----------------------------------------------------------------------------


def test_seed_registers_lab_as_default_target(
    world: World, pg_settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TARGET_LAB_PASSWORD", LAB_SECRET)
    with world.database.session_factory() as db:
        owner = auth_service.create_user(
            db,
            email="owner@demo.apishield.local",
            display_name="Demo Owner",
            password="Seed-Demo-Passphrase-1",
        )
        project_service.create(
            db, owner=owner, name="Demo: Target Lab assessment", description="", is_demo=True
        )
        seed_demo_environments(db, pg_settings)
        seed_demo_environments(db, pg_settings)  # idempotent

        project = db.scalars(select(Project)).one()
        envs = db.scalars(select(Environment).where(Environment.project_id == project.id)).all()
        assert sorted(e.base_url for e in envs) == [
            "http://target-lab:8000/fixed",
            "http://target-lab:8000/vuln",
        ]
        assert all(e.is_demo for e in envs)
        idents = db.scalars(select(TestIdentity)).all()
        assert sorted((i.username, i.role_label) for i in idents) == sorted(
            [("alice", "user"), ("bob", "user"), ("carol", "admin")] * 2
        )
        assert db.scalar(select(User.id).where(User.email == "owner@demo.apishield.local"))
