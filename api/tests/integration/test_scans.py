"""Scan runs against the real target lab (in-process): BOLA detection on /vuln and not on
/fixed, budget enforcement proven with the lab's own request counter, cancellation,
timeouts, honest coverage, evidence redaction and project scoping."""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import select, update

from app.config import Settings
from app.models import Environment, ScanRun, ScanStatus
from app.scanner import worker
from app.scanner.runner import run_scan
from app.security.egress import EgressPolicy, SafeHttpClient
from tests.integration.conftest import Actor, World
from tests.integration.lab_server import LAB_PASSWORD, lab_reset, lab_stats, running_lab

pytestmark = pytest.mark.integration

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "openapi"


@pytest.fixture(scope="module")
def lab_port() -> Iterator[int]:
    with running_lab() as port:
        yield port


@dataclass
class Setup:
    owner: Actor
    pid: str
    definition_id: str
    envs: dict[str, str]  # mode -> environment id
    world: World
    app: FastAPI
    settings: Settings

    def start(
        self, mode: str, budget: int = 100, host: str = "target-lab", actor: Actor | None = None
    ) -> httpx.Response:
        return (actor or self.owner).post(
            f"/api/projects/{self.pid}/scans",
            json={
                "environment_id": self.envs[mode],
                "definition_id": self.definition_id,
                "request_budget": budget,
                "confirm_host": host,
            },
        )

    def run_worker_once(self) -> uuid.UUID | None:
        return worker.process_one(
            self.world.database.session_factory,
            self.app.state.http,
            self.app.state.secret_box,
            self.settings,
        )

    def scan(self, mode: str, budget: int = 100) -> dict:  # type: ignore[type-arg]
        resp = self.start(mode, budget)
        assert resp.status_code == 202, resp.text
        assert self.run_worker_once() == uuid.UUID(resp.json()["id"])
        return self.owner.get(f"/api/projects/{self.pid}/scans/{resp.json()['id']}").json()  # type: ignore[no-any-return]

    def results(self, run_id: str) -> list[dict]:  # type: ignore[type-arg]
        return self.owner.get(f"/api/projects/{self.pid}/scans/{run_id}/results").json()  # type: ignore[no-any-return]


@pytest.fixture
def setup(world: World, app: FastAPI, lab_port: int, pg_settings: Settings) -> Setup:
    lab_reset(lab_port)
    owner = world.actor("owner")
    pid = owner.post("/api/projects", json={"name": "Lab"}).json()["id"]
    d = owner.client.post(
        f"/api/projects/{pid}/definitions",
        content=(FIXTURES / "target_lab.yaml").read_bytes(),
        headers={**owner.headers(), "Content-Type": "application/yaml"},
    )
    assert d.status_code == 201, d.text
    envs = {}
    for mode in ("vuln", "fixed"):
        r = owner.post(
            f"/api/projects/{pid}/environments",
            json={
                "label": mode,
                "base_url": f"http://target-lab:{lab_port}/{mode}",
                "login_path": "/auth/login",
                "confirm_authorised": True,
            },
        )
        assert r.status_code == 201, r.text
        envs[mode] = r.json()["id"]
        for label, role, user in (
            ("Alice", "user", "alice"),
            ("Bob", "user", "bob"),
            ("Carol", "admin", "carol"),
        ):
            ident = owner.post(
                f"/api/projects/{pid}/environments/{envs[mode]}/identities",
                json={
                    "label": label,
                    "role_label": role,
                    "username": user,
                    "password": LAB_PASSWORD,
                },
            )
            assert ident.status_code == 201
    # The lab listens on loopback; allow loopback for this test client only. Hostname
    # allowlist, pinning, no-redirect and size rules stay active.
    app.state.http = SafeHttpClient(
        EgressPolicy(allowed_hosts=frozenset({"target-lab"}), allow_loopback=True),
        lambda host, port: ["127.0.0.1"],
    )
    return Setup(owner, pid, d.json()["id"], envs, world, app, pg_settings)


# --- detection -----------------------------------------------------------------------------


def test_bola_found_on_vulnerable_lab(setup: Setup, lab_port: int) -> None:
    run = setup.scan("vuln")
    assert run["status"] == "completed"
    findings = setup.owner.get(f"/api/projects/{setup.pid}/findings?run_id={run['id']}").json()
    assert [(f["check_id"], f["method"], f["path"], f["severity"]) for f in findings] == [
        ("APS-BOLA-001", "GET", "/orders/{order_id}", "high")
    ]
    finding = setup.owner.get(f"/api/projects/{setup.pid}/findings/{findings[0]['id']}").json()
    assert finding["confidence"] == "high"
    assert "identical to the owner's" in finding["observed"]
    assert [e["label"] for e in finding["evidence"]] == [
        "Alice lists own objects",
        "Alice reads own object",
        "Bob reads Alice's object",
    ]
    cross = finding["evidence"][2]
    assert cross["response"]["status"] == 200
    assert cross["request"]["authorization"] == "Bearer [REDACTED] (Bob)"
    assert len(finding["reproduction"]) == 4
    assert all(finding[k] for k in ("impact", "remediation", "verification", "inference"))
    # Every request is accounted for exactly: the lab saw what the scanner says it sent.
    assert run["requests_used"] == lab_stats(lab_port)["vuln"]


def test_bola_not_found_on_fixed_lab(setup: Setup) -> None:
    run = setup.scan("fixed")
    assert run["status"] == "completed"
    assert setup.owner.get(f"/api/projects/{setup.pid}/findings?run_id={run['id']}").json() == []
    bola = [r for r in setup.results(run["id"]) if r["check_id"] == "APS-BOLA-001"]
    assert [(r["path"], r["outcome"], r["reason"]) for r in bola] == [
        ("/orders/{order_id}", "passed", "cross-user request denied with HTTP 404")
    ]


def test_unauthenticated_check_produces_evidence_backed_results(setup: Setup) -> None:
    run = setup.scan("vuln")
    auth = {
        (r["method"], r["path"]): r
        for r in setup.results(run["id"])
        if r["check_id"] == "APS-AUTH-001"
    }
    for key in (("GET", "/admin/users"), ("GET", "/orders"), ("GET", "/users/me")):
        assert auth[key]["outcome"] == "passed"
        assert auth[key]["reason"] == "rejected with HTTP 401"
    assert auth[("GET", "/orders/{order_id}")]["outcome"] == "skipped"
    assert auth[("POST", "/orders")]["reason"].startswith("state-changing method")
    # Public operations (security: []) are not planned for this check at all.
    assert ("POST", "/auth/login") not in auth and ("GET", "/health") not in auth


def test_coverage_is_complete_and_honest(setup: Setup) -> None:
    run = setup.scan("vuln")
    cov = run["coverage"]
    assert cov["stopped_reason"] is None
    assert cov["endpoints_in_definition"] == 8
    by_check = {c["check_id"]: c for c in cov["checks"]}
    total = sum(c["planned"] for c in cov["checks"])
    assert total == len(setup.results(run["id"]))
    assert by_check["APS-BOLA-001"]["finding"] == 1
    assert by_check["APS-AUTH-001"]["passed"] == 3
    assert by_check["APS-AUTH-001"]["skipped"] == 3
    assert cov["limitations"]


def test_evidence_contains_no_credentials(setup: Setup) -> None:
    run = setup.scan("vuln")
    with setup.world.database.engine.connect() as conn:
        from sqlalchemy import text

        rows = conn.execute(text("SELECT * FROM findings")).all()
        results = conn.execute(text("SELECT * FROM scan_results")).all()
        audit_rows = conn.execute(text("SELECT details FROM audit_events")).all()
    dump = json.dumps([list(r) for r in [*rows, *results, *audit_rows]], default=str)
    assert LAB_PASSWORD not in dump
    assert "password_hash" not in dump or "[REDACTED]" in dump
    for token_marker in ("access_token", "Bearer ey"):
        assert token_marker not in dump
    assert run["status"] == "completed"


# --- budget, timeouts, cancellation --------------------------------------------------------


@pytest.mark.parametrize("budget", [1, 3, 5])
def test_budget_is_never_exceeded(setup: Setup, lab_port: int, budget: int) -> None:
    run = setup.scan("vuln", budget=budget)
    lab_requests = lab_stats(lab_port)["vuln"]
    assert lab_requests <= budget
    assert run["requests_used"] == lab_requests
    assert run["coverage"]["stopped_reason"] == "budget_exhausted"
    assert run["status"] == "completed"
    skipped = [r for r in setup.results(run["id"]) if r["reason"] == "budget_exhausted"]
    assert skipped and all(r["outcome"] == "skipped" for r in skipped)


def test_run_timeout_stops_before_any_request(setup: Setup, lab_port: int) -> None:
    setup.settings = setup.settings.model_copy(update={"scan_run_timeout_seconds": 0})
    run = setup.scan("vuln")
    assert run["coverage"]["stopped_reason"] == "run_timeout"
    assert lab_stats(lab_port)["vuln"] == 0
    assert all(r["outcome"] == "skipped" for r in setup.results(run["id"]))


def test_cancel_queued_scan(setup: Setup, lab_port: int) -> None:
    run_id = setup.start("vuln").json()["id"]
    resp = setup.owner.post(f"/api/projects/{setup.pid}/scans/{run_id}/cancel")
    assert resp.json()["status"] == "cancelled"
    assert setup.run_worker_once() is None  # nothing left to claim
    assert lab_stats(lab_port)["vuln"] == 0
    again = setup.owner.post(f"/api/projects/{setup.pid}/scans/{run_id}/cancel")
    assert again.status_code == 409


def test_cancel_running_scan_stops_requests(setup: Setup, lab_port: int) -> None:
    run_id = uuid.UUID(setup.start("vuln").json()["id"])
    assert worker.claim_next(setup.world.database.session_factory) == run_id  # now running
    assert setup.owner.post(f"/api/projects/{setup.pid}/scans/{run_id}/cancel").json()[
        "cancel_requested"
    ]
    run_scan(
        setup.world.database.session_factory,
        run_id,
        setup.app.state.http,
        setup.app.state.secret_box,
        setup.settings,
    )
    run = setup.owner.get(f"/api/projects/{setup.pid}/scans/{run_id}").json()
    assert run["status"] == "cancelled"
    assert run["requests_used"] == 0 == lab_stats(lab_port)["vuln"]


def test_target_blocked_mid_scan_stops_everything(setup: Setup) -> None:
    setup.app.state.http = SafeHttpClient(
        EgressPolicy(allowed_hosts=frozenset({"target-lab"})), lambda h, p: ["169.254.169.254"]
    )
    run = setup.scan("vuln")
    assert run["coverage"]["stopped_reason"] == "target_blocked:address_blocked"
    assert setup.owner.get(f"/api/projects/{setup.pid}/findings?run_id={run['id']}").json() == []


def test_interrupted_runs_marked_failed_on_worker_start(setup: Setup) -> None:
    run_id = uuid.UUID(setup.start("vuln").json()["id"])
    worker.claim_next(setup.world.database.session_factory)
    assert worker.recover_interrupted(setup.world.database.session_factory) == 1
    run = setup.owner.get(f"/api/projects/{setup.pid}/scans/{run_id}").json()
    assert (run["status"], run["failure_reason"]) == ("failed", "worker_restarted")


def test_environment_changed_after_queueing_fails_safely(setup: Setup, lab_port: int) -> None:
    run_id = setup.start("vuln").json()["id"]
    with setup.world.database.session_factory() as db:
        db.execute(
            update(Environment)
            .where(Environment.id == uuid.UUID(setup.envs["vuln"]))
            .values(base_url="http://target-lab:1/elsewhere")
        )
        db.commit()
    setup.run_worker_once()
    run = setup.owner.get(f"/api/projects/{setup.pid}/scans/{run_id}").json()
    assert (run["status"], run["failure_reason"]) == ("failed", "environment changed or missing")
    assert lab_stats(lab_port)["vuln"] == 0


def test_budget_enforced_by_database_constraint(setup: Setup) -> None:
    run_id = uuid.UUID(setup.start("vuln", budget=2).json()["id"])
    from sqlalchemy.exc import IntegrityError

    with setup.world.database.session_factory() as db, pytest.raises(IntegrityError):
        db.execute(update(ScanRun).where(ScanRun.id == run_id).values(requests_used=3))
        db.commit()


# --- preconditions surface as skips, never as passes ---------------------------------------


def test_missing_identities_and_login_path_are_skips(setup: Setup) -> None:
    env = setup.owner.post(
        f"/api/projects/{setup.pid}/environments",
        json={"label": "bare", "base_url": "http://target-lab:9/bare", "confirm_authorised": True},
    ).json()
    setup.envs["bare"] = env["id"]
    run = setup.scan("bare")
    bola = [r for r in setup.results(run["id"]) if r["check_id"] == "APS-BOLA-001"]
    assert [(r["outcome"], r["reason"]) for r in bola] == [
        ("skipped", "environment has no login path for test identities")
    ]
    assert not [
        r
        for r in setup.results(run["id"])
        if r["outcome"] == "passed" and r["check_id"] == "APS-BOLA-001"
    ]


# --- starting scans: confirmation, limits, scoping -----------------------------------------


@pytest.mark.parametrize("host", ["", "TARGET-LAB.evil", "target-lab:8000", "169.254.169.254"])
def test_typed_host_confirmation_required(setup: Setup, host: str) -> None:
    resp = setup.start("vuln", host=host)
    assert resp.status_code == 422
    with setup.world.database.session_factory() as db:
        assert db.scalar(select(ScanRun.id)) is None


def test_host_confirmation_is_case_insensitive(setup: Setup) -> None:
    assert setup.start("vuln", host="  Target-Lab ").status_code == 202


@pytest.mark.parametrize("budget", [0, -1, 501])
def test_budget_bounds(setup: Setup, budget: int) -> None:
    assert setup.start("vuln", budget=budget).status_code == 422


def test_cannot_scan_other_projects_environment_or_definition(setup: Setup) -> None:
    other = setup.world.actor("other")
    q = other.post("/api/projects", json={"name": "Q"}).json()["id"]
    q_env = other.post(
        f"/api/projects/{q}/environments",
        json={"label": "q", "base_url": "http://target-lab:8000/vuln", "confirm_authorised": True},
    ).json()["id"]
    resp = setup.owner.post(
        f"/api/projects/{setup.pid}/scans",
        json={
            "environment_id": q_env,
            "definition_id": setup.definition_id,
            "request_budget": 10,
            "confirm_host": "target-lab",
        },
    )
    assert resp.status_code == 404
    # The other project's owner cannot use our definition against their environment either.
    resp = other.post(
        f"/api/projects/{q}/scans",
        json={
            "environment_id": q_env,
            "definition_id": setup.definition_id,
            "request_budget": 10,
            "confirm_host": "target-lab",
        },
    )
    assert resp.status_code == 404


def test_findings_and_runs_scoped_across_projects(setup: Setup) -> None:
    run = setup.scan("vuln")
    finding_id = setup.owner.get(f"/api/projects/{setup.pid}/findings").json()[0]["id"]
    other = setup.world.actor("other")
    q = other.post("/api/projects", json={"name": "Q"}).json()["id"]
    assert other.get(f"/api/projects/{q}/findings/{finding_id}").status_code == 404
    assert other.get(f"/api/projects/{q}/scans/{run['id']}").status_code == 404
    assert other.get(f"/api/projects/{q}/scans/{run['id']}/results").status_code == 404
    assert other.get("/api/findings").json() == []
    assert other.get("/api/scans").json() == []
    mine = setup.owner.get("/api/findings").json()
    assert [(f["check_id"], f["project_name"]) for f in mine] == [("APS-BOLA-001", "Lab")]


def test_scan_lifecycle_is_audited(setup: Setup) -> None:
    run = setup.scan("vuln")
    events = [
        e
        for e in setup.owner.get(f"/api/projects/{setup.pid}/audit").json()
        if e["resource_id"] == run["id"]
    ]
    actions = {e["action"] for e in events}
    assert {"scan.start", "scan.completed"} <= actions
    completed = next(e for e in events if e["action"] == "scan.completed")
    assert completed["details"]["findings"] == 1
    assert completed["details"]["requests_used"] == run["requests_used"]


def test_worker_status_values(setup: Setup) -> None:
    assert {s.value for s in ScanStatus} == {
        "queued",
        "running",
        "completed",
        "failed",
        "cancelled",
    }
