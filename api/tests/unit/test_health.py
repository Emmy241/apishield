from __future__ import annotations

from fastapi.testclient import TestClient

from tests.conftest import FakeDatabase


def test_healthz_ok(client: TestClient) -> None:
    resp = client.get("/api/healthz")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}


def test_readyz_ready_when_db_healthy(client: TestClient) -> None:
    resp = client.get("/api/readyz")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ready", "checks": {"database": "ok"}}


def test_readyz_503_without_leaking_error(client: TestClient, fake_db: FakeDatabase) -> None:
    fake_db.healthy = False
    resp = client.get("/api/readyz")
    assert resp.status_code == 503
    assert resp.json() == {"status": "unavailable", "checks": {"database": "fail"}}
    assert "hunter2" not in resp.text
    assert "postgresql" not in resp.text


def test_healthz_does_not_depend_on_db(client: TestClient, fake_db: FakeDatabase) -> None:
    fake_db.healthy = False
    assert client.get("/api/healthz").status_code == 200
