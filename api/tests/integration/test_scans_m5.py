"""M5 checks against the real target lab: each weakness is found on /vuln and passes on
/fixed; RATE-001 never exceeds its 20-attempt cap; MASS-001 restores what it changed;
profiles control which checks run."""

from __future__ import annotations

import json

import httpx
import pytest
from sqlalchemy import text

from tests.integration.lab_server import LAB_PASSWORD, lab_stats
from tests.integration.scan_support import Setup

pytestmark = pytest.mark.integration


def findings_by_check(s: Setup, run_id: str) -> dict[str, list[dict]]:  # type: ignore[type-arg]
    out: dict[str, list[dict]] = {}  # type: ignore[type-arg]
    for f in s.owner.get(f"/api/projects/{s.pid}/findings?run_id={run_id}").json():
        out.setdefault(f["check_id"], []).append(f)
    return out


def results_for(s: Setup, run_id: str, check: str) -> list[tuple[str, str, str, str | None]]:
    return [
        (r["method"], r["path"], r["outcome"], r["reason"])
        for r in s.results(run_id)
        if r["check_id"] == check
    ]


def lab_paths(port: int, mode: str) -> dict[str, int]:
    return httpx.get(f"http://127.0.0.1:{port}/lab/stats/paths", timeout=5).json()[mode]  # type: ignore[no-any-return]


def lab_role(port: int, mode: str, user: str) -> str:
    tok = httpx.post(
        f"http://127.0.0.1:{port}/{mode}/auth/login",
        json={"username": user, "password": LAB_PASSWORD},
    ).json()["access_token"]
    me = httpx.get(
        f"http://127.0.0.1:{port}/{mode}/users/me", headers={"Authorization": f"Bearer {tok}"}
    ).json()
    return me["role"]  # type: ignore[no-any-return]


# --- baseline: ROLE-001 and DATA-001 -------------------------------------------------------


def test_role_boundary_found_on_vuln(setup: Setup) -> None:
    run = setup.scan("vuln")
    role = findings_by_check(setup, run["id"])["APS-ROLE-001"]
    assert [(f["path"], f["severity"]) for f in role] == [("/admin/users", "high")]
    detail = setup.owner.get(f"/api/projects/{setup.pid}/findings/{role[0]['id']}").json()
    assert "'Alice' (user) received HTTP 200" in detail["observed"]
    assert "heuristic" in detail["inference"]
    assert [e["label"] for e in detail["evidence"]] == [
        "Carol (admin) calls it",
        "Alice (user) calls it",
    ]


def test_role_boundary_passes_on_fixed(setup: Setup) -> None:
    run = setup.scan("fixed")
    assert "APS-ROLE-001" not in findings_by_check(setup, run["id"])
    assert results_for(setup, run["id"], "APS-ROLE-001") == [
        ("GET", "/admin/users", "passed", "regular role denied with HTTP 403")
    ]


def test_sensitive_data_found_on_vuln_with_values_redacted(setup: Setup) -> None:
    run = setup.scan("vuln")
    data = findings_by_check(setup, run["id"])["APS-DATA-001"]
    assert [f["path"] for f in data] == ["/users/me"]
    detail = setup.owner.get(f"/api/projects/{setup.pid}/findings/{data[0]['id']}").json()
    assert detail["confidence"] == "high"  # value matches a bcrypt format
    assert "password_hash" in detail["observed"]
    body = detail["evidence"][0]["response"]["body_excerpt"]
    assert "$2b$12$" not in body
    assert "[REDACTED" in body


def test_sensitive_data_passes_on_fixed(setup: Setup) -> None:
    run = setup.scan("fixed")
    assert "APS-DATA-001" not in findings_by_check(setup, run["id"])
    outcomes = {(m, p): o for m, p, o, _ in results_for(setup, run["id"], "APS-DATA-001")}
    assert outcomes[("GET", "/users/me")] == "passed"
    assert outcomes[("GET", "/health")] == "passed"  # public: read anonymously
    assert outcomes[("GET", "/orders/{order_id}")] == "skipped"


def test_no_password_hash_value_stored_anywhere(setup: Setup) -> None:
    setup.scan("vuln", profile="extended")
    with setup.world.database.engine.connect() as conn:
        dump = json.dumps(
            [list(r) for r in conn.execute(text("SELECT * FROM findings")).all()], default=str
        )
    assert "$2b$12$SYNTHETIC" not in dump
    assert LAB_PASSWORD not in dump


# --- baseline profile excludes the extended checks -----------------------------------------


def test_baseline_profile_sends_no_writes_and_no_failed_logins(setup: Setup, lab_port: int) -> None:
    run = setup.scan("vuln")
    paths = lab_paths(lab_port, "vuln")
    assert not [p for p in paths if p.startswith(("PATCH", "PUT", "DELETE"))]
    assert paths.get("POST /vuln/auth/login", 0) <= 3  # identity logins only
    cov = run["coverage"]
    assert cov["profile"] == "baseline"
    assert {c["check_id"] for c in cov["checks_not_in_profile"]} == {
        "APS-MASS-001",
        "APS-RATE-001",
    }
    assert not results_for(setup, run["id"], "APS-MASS-001")


# --- extended: MASS-001 and RATE-001 -------------------------------------------------------


def test_mass_assignment_found_on_vuln_and_restored(setup: Setup, lab_port: int) -> None:
    run = setup.scan("vuln", profile="extended")
    mass = findings_by_check(setup, run["id"])["APS-MASS-001"]
    assert [(f["method"], f["path"]) for f in mass] == [("PATCH", "/users/me")]
    detail = setup.owner.get(f"/api/projects/{setup.pid}/findings/{mass[0]['id']}").json()
    assert "'role' from 'user' to 'admin'" in detail["summary"]
    assert "original value was restored" in detail["observed"]
    assert lab_role(lab_port, "vuln", "alice") == "user"


def test_mass_assignment_passes_on_fixed(setup: Setup, lab_port: int) -> None:
    run = setup.scan("fixed", profile="extended")
    assert results_for(setup, run["id"], "APS-MASS-001") == [
        ("PATCH", "/users/me", "passed", "privileged attribute rejected with HTTP 422")
    ]
    assert lab_role(lab_port, "fixed", "alice") == "user"


def test_rate_limit_finding_on_vuln_within_20_attempts(setup: Setup, lab_port: int) -> None:
    run = setup.scan("vuln", profile="extended")
    rate = findings_by_check(setup, run["id"])["APS-RATE-001"]
    assert [(f["path"], f["severity"], f["confidence"]) for f in rate] == [
        ("/auth/login", "medium", "medium")
    ]
    logins = lab_paths(lab_port, "vuln")["POST /vuln/auth/login"]
    assert logins <= 20 + 3  # 20 probe attempts + at most one login per identity


def test_rate_limit_passes_on_fixed_and_stops_at_throttle(setup: Setup, lab_port: int) -> None:
    run = setup.scan("fixed", profile="extended")
    assert results_for(setup, run["id"], "APS-RATE-001") == [
        ("POST", "/auth/login", "passed", "throttled after 6 attempts (HTTP 429)")
    ]
    assert lab_paths(lab_port, "fixed")["POST /fixed/auth/login"] <= 6 + 3


def test_extended_scan_on_vuln_finds_every_lab_weakness(setup: Setup, lab_port: int) -> None:
    run = setup.scan("vuln", profile="extended")
    assert sorted(findings_by_check(setup, run["id"])) == [
        "APS-BOLA-001",
        "APS-DATA-001",
        "APS-MASS-001",
        "APS-RATE-001",
        "APS-ROLE-001",
    ]
    assert run["requests_used"] == lab_stats(lab_port)["vuln"] <= run["request_budget"]


def test_extended_scan_on_fixed_finds_nothing(setup: Setup) -> None:
    run = setup.scan("fixed", profile="extended")
    assert findings_by_check(setup, run["id"]) == {}
    cov = {c["check_id"]: c for c in run["coverage"]["checks"]}
    assert len(cov) == 6
    assert all(c["finding"] == 0 and c["error"] == 0 for c in cov.values())


def test_rate_check_respects_run_budget(setup: Setup, lab_port: int) -> None:
    run = setup.scan("vuln", budget=30, profile="extended")
    assert lab_stats(lab_port)["vuln"] <= 30
    assert run["requests_used"] == lab_stats(lab_port)["vuln"]


def test_unknown_profile_rejected(setup: Setup) -> None:
    assert setup.start("vuln", profile="aggressive").status_code == 422
