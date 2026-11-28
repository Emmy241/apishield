"""Target-lab behaviour. Each weakness must be present in /vuln and absent in /fixed; these
are the ground truth that APIShield's checks (M4-M5) are verified against."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from app.main import LabConfigError, create_app

PASSWORD = "lab-test-password-0123456789"  # gitleaks:allow (fake, test-only)
CONTRACT = (
    Path(__file__).resolve().parents[2]
    / "api"
    / "tests"
    / "fixtures"
    / "openapi"
    / "target_lab.yaml"
)


@pytest.fixture
def client() -> Iterator[TestClient]:
    with TestClient(create_app(PASSWORD)) as c:
        yield c


def token(c: TestClient, mode: str, user: str) -> dict[str, str]:
    r = c.post(f"/{mode}/auth/login", json={"username": user, "password": PASSWORD})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


# --- configuration -------------------------------------------------------------------------


@pytest.mark.parametrize("value", [None, "", "short"])
def test_refuses_to_start_without_strong_password(
    monkeypatch: pytest.MonkeyPatch, value: str | None
) -> None:
    if value is None:
        monkeypatch.delenv("TARGET_LAB_PASSWORD", raising=False)
    else:
        monkeypatch.setenv("TARGET_LAB_PASSWORD", value)
    with pytest.raises(LabConfigError):
        create_app()


def test_routes_match_openapi_contract() -> None:
    contract = yaml.safe_load(CONTRACT.read_text(encoding="utf-8"))
    expected = {
        (method.upper(), path)
        for path, item in contract["paths"].items()
        for method in item
        if method in ("get", "post", "put", "patch", "delete")
    }
    paths = create_app(PASSWORD).openapi()["paths"]  # lists routes regardless of nesting
    for mode in ("vuln", "fixed"):
        actual = {
            (method.upper(), path.removeprefix(f"/{mode}"))
            for path, ops in paths.items()
            if path.startswith(f"/{mode}/")
            for method in ops
        }
        assert actual, "no routes discovered"
        assert actual == expected, mode


# --- shared behaviour ----------------------------------------------------------------------


@pytest.mark.parametrize("mode", ["vuln", "fixed"])
def test_auth_required_and_login_works(client: TestClient, mode: str) -> None:
    assert client.get(f"/{mode}/health").json() == {"status": "ok", "mode": mode}
    assert client.get(f"/{mode}/users/me").status_code == 401
    assert (
        client.get(f"/{mode}/users/me", headers={"Authorization": "Bearer nope"}).status_code == 401
    )
    bad = client.post(f"/{mode}/auth/login", json={"username": "alice", "password": "wrong"})
    assert bad.status_code == 401
    me = client.get(f"/{mode}/users/me", headers=token(client, mode, "alice")).json()
    assert me["username"] == "alice"


@pytest.mark.parametrize("mode", ["vuln", "fixed"])
def test_owner_can_read_own_order(client: TestClient, mode: str) -> None:
    alice = token(client, mode, "alice")
    assert client.get(f"/{mode}/orders/o-alice-1", headers=alice).status_code == 200
    ids = [o["id"] for o in client.get(f"/{mode}/orders", headers=alice).json()]
    assert ids == ["o-alice-1", "o-alice-2"]


def test_modes_have_independent_state(client: TestClient) -> None:
    vuln_token = token(client, "vuln", "alice")
    assert client.get("/fixed/users/me", headers=vuln_token).status_code == 401


# --- the weaknesses ------------------------------------------------------------------------


@pytest.mark.parametrize(("mode", "status"), [("vuln", 200), ("fixed", 404)])
def test_bola_on_orders(client: TestClient, mode: str, status: int) -> None:
    alice = token(client, mode, "alice")
    r = client.get(f"/{mode}/orders/o-bob-1", headers=alice)
    assert r.status_code == status
    if status == 200:
        assert r.json()["owner"] == "bob"
    else:
        # Same response as a missing order: no existence oracle.
        missing = client.get(f"/{mode}/orders/o-missing", headers=alice)
        assert r.json() == missing.json()


@pytest.mark.parametrize(("mode", "status"), [("vuln", 200), ("fixed", 403)])
def test_role_boundary_on_admin_users(client: TestClient, mode: str, status: int) -> None:
    assert (
        client.get(f"/{mode}/admin/users", headers=token(client, mode, "alice")).status_code
        == status
    )
    assert (
        client.get(f"/{mode}/admin/users", headers=token(client, mode, "carol")).status_code == 200
    )


@pytest.mark.parametrize(("mode", "escalated"), [("vuln", True), ("fixed", False)])
def test_mass_assignment_of_role(client: TestClient, mode: str, escalated: bool) -> None:
    alice = token(client, mode, "alice")
    r = client.patch(
        f"/{mode}/users/me", json={"display_name": "A", "role": "admin"}, headers=alice
    )
    assert r.status_code == (200 if escalated else 422)
    role = client.get(f"/{mode}/users/me", headers=alice).json()["role"]
    assert role == ("admin" if escalated else "user")
    if not escalated:
        ok = client.patch(f"/{mode}/users/me", json={"display_name": "A"}, headers=alice)
        assert ok.status_code == 200 and ok.json()["display_name"] == "A"


@pytest.mark.parametrize(("mode", "exposed"), [("vuln", True), ("fixed", False)])
def test_sensitive_data_exposure(client: TestClient, mode: str, exposed: bool) -> None:
    me = client.get(f"/{mode}/users/me", headers=token(client, mode, "alice")).json()
    assert ("password_hash" in me) is exposed


@pytest.mark.parametrize(("mode", "limited"), [("vuln", False), ("fixed", True)])
def test_login_rate_limiting(client: TestClient, mode: str, limited: bool) -> None:
    statuses = [
        client.post(f"/{mode}/auth/login", json={"username": "bob", "password": "x"}).status_code
        for _ in range(7)
    ]
    assert statuses[:5] == [401] * 5
    assert (429 in statuses[5:]) is limited


# --- lab control ---------------------------------------------------------------------------


def test_request_counters_and_reset(client: TestClient) -> None:
    client.post("/lab/reset")
    for _ in range(3):
        client.get("/vuln/health")
    client.get("/fixed/health")
    client.get("/healthz")  # not counted
    assert client.get("/lab/stats").json() == {"vuln": 3, "fixed": 1}
    assert client.get("/lab/stats/paths").json() == {
        "vuln": {"GET /vuln/health": 3},
        "fixed": {"GET /fixed/health": 1},
    }
    alice = token(client, "vuln", "alice")
    client.patch("/vuln/users/me", json={"role": "admin"}, headers=alice)
    client.post("/lab/reset")
    assert client.get("/lab/stats").json() == {"vuln": 0, "fixed": 0}
    assert client.get("/vuln/users/me", headers=alice).status_code == 401  # tokens cleared
    assert (
        client.get("/vuln/users/me", headers=token(client, "vuln", "alice")).json()["role"]
        == "user"
    )
