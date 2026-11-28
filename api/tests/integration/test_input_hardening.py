"""Regression tests for input found by Schemathesis (M7): NUL characters reached PostgreSQL
text columns and produced 500s. Every request body and imported document now rejects them
with a 422."""

from __future__ import annotations

import json

import pytest

from tests.integration.conftest import Actor, World

pytestmark = pytest.mark.integration


@pytest.fixture
def owner(world: World) -> tuple[Actor, str]:
    actor = world.actor("owner")
    return actor, actor.post("/api/projects", json={"name": "P"}).json()["id"]


def test_nul_in_project_name_is_422(owner: tuple[Actor, str]) -> None:
    actor, _ = owner
    resp = actor.post("/api/projects", json={"name": "\u0000"})
    assert resp.status_code == 422
    assert "NUL" in resp.text


def test_nul_in_nested_or_key_position_is_422(owner: tuple[Actor, str]) -> None:
    actor, pid = owner
    assert actor.patch(f"/api/projects/{pid}", json={"description": "ok\u0000"}).status_code == 422
    assert actor.post("/api/projects", json={"name": "P", "x\u0000": 1}).status_code == 422


def test_nul_in_login_is_422_not_500(world: World) -> None:
    resp = world.client().post(
        "/api/auth/login", json={"email": "a\u0000@test.apishield.local", "password": "x"}
    )
    assert resp.status_code == 422


def test_nul_in_environment_and_identity_is_422(owner: tuple[Actor, str]) -> None:
    actor, pid = owner
    env = actor.post(
        f"/api/projects/{pid}/environments",
        json={
            "label": "L\u0000",
            "base_url": "http://target-lab:8000/vuln",
            "confirm_authorised": True,
        },
    )
    assert env.status_code == 422
    eid = actor.post(
        f"/api/projects/{pid}/environments",
        json={"label": "L", "base_url": "http://target-lab:8000/vuln", "confirm_authorised": True},
    ).json()["id"]
    ident = actor.post(
        f"/api/projects/{pid}/environments/{eid}/identities",
        json={"label": "\u0000", "role_label": "user", "username": "u", "password": "p"},
    )
    assert ident.status_code == 422


@pytest.mark.parametrize(
    "raw",
    [
        json.dumps(
            {"openapi": "3.0.3", "info": {"title": "\u0000", "version": "1"}, "paths": {}}
        ).encode(),
        json.dumps(
            {
                "openapi": "3.0.3",
                "info": {"title": "t", "version": "1"},
                "paths": {"/a\u0000": {"get": {}}},
            }
        ).encode(),
        b"openapi: 3.0.3\ninfo: {title: t\x00, version: '1'}\npaths: {}\n",
    ],
    ids=["escaped-in-value", "escaped-in-key", "raw-byte"],
)
def test_nul_in_openapi_document_is_rejected(owner: tuple[Actor, str], raw: bytes) -> None:
    actor, pid = owner
    resp = actor.client.post(
        f"/api/projects/{pid}/definitions",
        content=raw,
        headers={**actor.headers(), "Content-Type": "application/json"},
    )
    assert resp.status_code == 422
    assert "NUL" in resp.json()["detail"]
