"""Project and membership behaviour beyond the authorization matrix."""

from __future__ import annotations

import pytest

from tests.integration.conftest import World

pytestmark = pytest.mark.integration


def test_creator_becomes_owner(world: World) -> None:
    alice = world.actor("alice")
    resp = alice.post("/api/projects", json={"name": "  Payments API  ", "description": "d"})
    assert resp.status_code == 201
    body = resp.json()
    assert body["name"] == "Payments API"
    assert body["my_role"] == "owner"
    assert body["is_demo"] is False
    members = alice.get(f"/api/projects/{body['id']}/members").json()
    assert [(m["email"], m["role"]) for m in members] == [(alice.user.email, "owner")]


@pytest.mark.parametrize(
    "extra",
    [
        {"owner_id": "00000000-0000-0000-0000-000000000000"},
        {"is_demo": True},
        {"my_role": "owner"},
        {"id": "00000000-0000-0000-0000-000000000000"},
    ],
)
def test_create_rejects_mass_assignment(world: World, extra: dict[str, object]) -> None:
    alice = world.actor("alice")
    resp = alice.post("/api/projects", json={"name": "P", **extra})
    assert resp.status_code == 422


@pytest.mark.parametrize("name", ["", "   ", "x" * 121])
def test_create_validates_name(world: World, name: str) -> None:
    assert world.actor("alice").post("/api/projects", json={"name": name}).status_code == 422


def test_update_cannot_change_protected_fields(world: World) -> None:
    alice = world.actor("alice")
    pid = alice.post("/api/projects", json={"name": "P"}).json()["id"]
    assert alice.patch(f"/api/projects/{pid}", json={"is_demo": True}).status_code == 422
    resp = alice.patch(f"/api/projects/{pid}", json={"description": "new"})
    assert resp.status_code == 200
    assert resp.json()["description"] == "new"
    assert resp.json()["name"] == "P"


def test_member_role_cannot_be_set_in_body_to_unknown_value(world: World) -> None:
    alice, bob = world.actor("alice"), world.user("bob")
    pid = alice.post("/api/projects", json={"name": "P"}).json()["id"]
    resp = alice.post(f"/api/projects/{pid}/members", json={"email": bob.email, "role": "admin"})
    assert resp.status_code == 422


def test_add_unknown_or_inactive_user_is_404(world: World) -> None:
    alice = world.actor("alice")
    world.user("dormant", active=False)
    pid = alice.post("/api/projects", json={"name": "P"}).json()["id"]
    for email in ("ghost@test.apishield.local", "dormant@test.apishield.local"):
        r = alice.post(f"/api/projects/{pid}/members", json={"email": email, "role": "viewer"})
        assert r.status_code == 404


def test_duplicate_member_is_409(world: World) -> None:
    alice, bob = world.actor("alice"), world.user("bob")
    pid = alice.post("/api/projects", json={"name": "P"}).json()["id"]
    body = {"email": bob.email, "role": "viewer"}
    assert alice.post(f"/api/projects/{pid}/members", json=body).status_code == 201
    assert alice.post(f"/api/projects/{pid}/members", json=body).status_code == 409


def test_sole_owner_cannot_demote_or_remove_self(world: World) -> None:
    alice = world.actor("alice")
    pid = alice.post("/api/projects", json={"name": "P"}).json()["id"]
    member_path = f"/api/projects/{pid}/members/{alice.id}"
    assert alice.patch(member_path, json={"role": "viewer"}).status_code == 409
    assert alice.delete(member_path).status_code == 409
    assert alice.get(f"/api/projects/{pid}").json()["my_role"] == "owner"


def test_second_owner_allows_handover(world: World) -> None:
    alice, bob = world.actor("alice"), world.actor("bob")
    pid = alice.post("/api/projects", json={"name": "P"}).json()["id"]
    alice.post(f"/api/projects/{pid}/members", json={"email": bob.user.email, "role": "owner"})
    assert (
        alice.patch(f"/api/projects/{pid}/members/{alice.id}", json={"role": "viewer"}).status_code
        == 200
    )
    assert bob.get(f"/api/projects/{pid}").json()["my_role"] == "owner"
    # Alice is now a viewer and is blocked from owner actions.
    assert alice.patch(f"/api/projects/{pid}", json={"name": "X"}).status_code == 403


def test_member_operations_on_non_member_user_are_404(world: World) -> None:
    alice, bob = world.actor("alice"), world.user("bob")
    pid = alice.post("/api/projects", json={"name": "P"}).json()["id"]
    path = f"/api/projects/{pid}/members/{bob.id}"
    assert alice.patch(path, json={"role": "viewer"}).status_code == 404
    assert alice.delete(path).status_code == 404


def test_cannot_manage_members_of_other_project_via_own_project_id(world: World) -> None:
    """Member IDs are always scoped to the path project: a member of project Q cannot be
    modified through project P, even by P's owner."""
    alice, carol = world.actor("alice"), world.actor("carol")
    p = alice.post("/api/projects", json={"name": "P"}).json()["id"]
    carol.post("/api/projects", json={"name": "Q"})
    assert alice.delete(f"/api/projects/{p}/members/{carol.id}").status_code == 404
