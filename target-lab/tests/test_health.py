from fastapi.testclient import TestClient

from app.main import create_app


def test_healthz() -> None:
    with TestClient(create_app("lab-test-password-0123456789")) as c:  # gitleaks:allow (fake)
        resp = c.get("/healthz")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok", "service": "target-lab"}
