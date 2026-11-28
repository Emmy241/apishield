"""Reports and run comparison against real scan data from the in-process target lab."""

from __future__ import annotations

import json
import uuid

import pytest
from markdown_it import MarkdownIt
from sqlalchemy import func, select, update

from app.models import ApiDefinition, Finding, ScanResult
from tests.integration.lab_server import LAB_PASSWORD
from tests.integration.scan_support import Setup

pytestmark = pytest.mark.integration

CANARY = "CANARY-secret-7f3e9a1c-do-not-leak"  # gitleaks:allow (fake canary)


def report(s: Setup, run_id: str, fmt: str = "json"):  # type: ignore[no-untyped-def]
    return s.owner.client.get(f"/api/projects/{s.pid}/scans/{run_id}/report.{fmt}")


def compare(s: Setup, current: str, baseline: str) -> dict:  # type: ignore[type-arg]
    resp = s.owner.get(f"/api/projects/{s.pid}/scans/{current}/compare?baseline={baseline}")
    assert resp.status_code == 200, resp.text
    return resp.json()  # type: ignore[no-any-return]


# --- report content ------------------------------------------------------------------------


def test_report_numbers_equal_database_counts(setup: Setup) -> None:
    run = setup.scan("vuln", profile="extended")
    body = report(setup, run["id"]).json()
    rid = uuid.UUID(run["id"])
    with setup.world.database.session_factory() as db:
        findings = db.scalar(select(func.count()).select_from(Finding).where(Finding.run_id == rid))
        by_outcome = dict(
            db.execute(
                select(ScanResult.outcome, func.count())
                .where(ScanResult.run_id == rid)
                .group_by(ScanResult.outcome)
            ).all()
        )
        by_severity = dict(
            db.execute(
                select(Finding.severity, func.count())
                .where(Finding.run_id == rid)
                .group_by(Finding.severity)
            ).all()
        )
    s = body["summary"]
    assert s["findings_total"] == findings == len(body["findings"]) == 5
    assert {k: v for k, v in s["tests_by_outcome"].items() if v} == by_outcome
    assert {k: v for k, v in s["findings_by_severity"].items() if v} == by_severity
    assert s["tests_total"] == sum(by_outcome.values()) == len(body["results"])


def test_report_states_scope_and_limitations(setup: Setup) -> None:
    run = setup.scan("vuln")
    r = report(setup, run["id"]).json()["run"]
    assert r["target_base_url"].endswith("/vuln")
    assert r["confirmed_host"] == "target-lab"
    assert r["profile"] == "baseline"
    assert r["requests_used"] == run["requests_used"] and r["request_budget"] == 100
    assert r["started_at"] and r["finished_at"]
    assert r["definition"]["sha256"] and r["environment"]["authorisation_statement"]
    body = report(setup, run["id"]).json()
    assert any("not proof of security" in item for item in body["limitations"])
    assert {c["check_id"] for c in body["coverage"]["checks_not_in_profile"]} == {
        "APS-MASS-001",
        "APS-RATE-001",
    }


def test_reports_contain_no_secrets(setup: Setup) -> None:
    setup.owner.post(
        f"/api/projects/{setup.pid}/environments/{setup.envs['vuln']}/identities",
        json={"label": "Canary", "role_label": "user", "username": "canary", "password": CANARY},
    )
    run = setup.scan("vuln", profile="extended")
    session_cookie = setup.owner.client.cookies.get("apishield_session") or "missing"
    for fmt in ("json", "md"):
        text = report(setup, run["id"], fmt).text
        for secret in (CANARY, LAB_PASSWORD, session_cookie, setup.owner.csrf, "$2b$12$"):
            assert secret not in text, (fmt, secret[:12])
        assert "Bearer ey" not in text and "access_token" not in text
        assert "[REDACTED]" in text


def test_markdown_is_a_safe_download(setup: Setup) -> None:
    run = setup.scan("vuln")
    with setup.world.database.session_factory() as db:
        db.execute(
            update(ApiDefinition)
            .where(ApiDefinition.id == uuid.UUID(setup.definition_id))
            .values(title="<script>alert(1)</script> [click](javascript:alert(1))")
        )
        db.commit()
    resp = report(setup, run["id"], "md")
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("text/markdown")
    assert resp.headers["content-disposition"].startswith("attachment;")
    assert resp.headers["x-content-type-options"] == "nosniff"
    md = resp.text
    assert "<script>" not in md
    rendered = MarkdownIt("commonmark", {"html": True}).enable("table").render(md)
    assert "<script" not in rendered and 'href="javascript' not in rendered
    assert "&lt;script&gt;" in md
    assert md.startswith("# APIShield scan report:")
    for heading in (
        "## Scope",
        "## Summary",
        "## Coverage",
        "## Findings",
        "## All test results",
        "## Limitations",
    ):
        assert heading in md


def test_json_download_headers(setup: Setup) -> None:
    run = setup.scan("fixed")
    resp = report(setup, run["id"], "json")
    assert resp.headers["content-type"] == "application/json"
    assert f"apishield-report-{run['id'][:8]}.json" in resp.headers["content-disposition"]
    assert resp.json()["summary"]["findings_total"] == 0


def test_report_not_available_until_finished(setup: Setup) -> None:
    run_id = setup.start("vuln").json()["id"]
    assert report(setup, run_id).status_code == 409
    assert report(setup, run_id, "md").status_code == 409


def test_report_export_is_audited(setup: Setup) -> None:
    run = setup.scan("fixed")
    report(setup, run["id"], "md")
    events = [
        e
        for e in setup.owner.get(f"/api/projects/{setup.pid}/audit").json()
        if e["action"] == "report.export"
    ]
    assert events and events[0]["details"]["format"] == "markdown"


# --- comparison ----------------------------------------------------------------------------


def test_vuln_to_fixed_shows_everything_resolved(setup: Setup) -> None:
    before = setup.scan("vuln", profile="extended")
    after = setup.scan("fixed", profile="extended")
    c = compare(setup, after["id"], before["id"])
    assert c["counts"] == {"new": 0, "persisting": 0, "resolved": 5, "not_retested": 0}
    assert {x["check_id"] for x in c["resolved"]} == {
        "APS-BOLA-001",
        "APS-ROLE-001",
        "APS-DATA-001",
        "APS-MASS-001",
        "APS-RATE-001",
    }
    assert any("different environments" in w for w in c["warnings"])


def test_same_target_twice_shows_persisting(setup: Setup) -> None:
    first = setup.scan("vuln")
    second = setup.scan("vuln")
    c = compare(setup, second["id"], first["id"])
    assert c["counts"] == {"new": 0, "persisting": 3, "resolved": 0, "not_retested": 0}
    assert c["warnings"] == []


def test_fixed_to_vuln_shows_new(setup: Setup) -> None:
    before = setup.scan("fixed")
    after = setup.scan("vuln")
    c = compare(setup, after["id"], before["id"])
    assert c["counts"]["new"] == 3 and c["counts"]["resolved"] == 0


def test_untested_findings_are_never_called_resolved(setup: Setup) -> None:
    """A run cut short by its budget cannot resolve anything it did not re-test."""
    full = setup.scan("vuln", profile="extended")
    cut = setup.scan("fixed", budget=2, profile="extended")
    c = compare(setup, cut["id"], full["id"])
    assert c["counts"]["resolved"] == 0
    assert c["counts"]["not_retested"] == 5
    assert all(x["current_outcome"] in ("skipped", "not planned") for x in c["not_retested"])
    assert any("stopped early" in w for w in c["warnings"])


def test_profile_change_marks_unplanned_checks_not_retested(setup: Setup) -> None:
    before = setup.scan("vuln", profile="extended")
    after = setup.scan("fixed", profile="baseline")
    c = compare(setup, after["id"], before["id"])
    assert {x["check_id"] for x in c["resolved"]} == {
        "APS-BOLA-001",
        "APS-ROLE-001",
        "APS-DATA-001",
    }
    assert {(x["check_id"], x["current_outcome"]) for x in c["not_retested"]} == {
        ("APS-MASS-001", "not planned"),
        ("APS-RATE-001", "not planned"),
    }
    assert any("different profiles" in w for w in c["warnings"])


def test_compare_requires_two_finished_runs_in_this_project(setup: Setup) -> None:
    done = setup.scan("vuln")
    queued = setup.start("vuln").json()["id"]
    base = f"/api/projects/{setup.pid}/scans/{done['id']}/compare"
    assert setup.owner.get(f"{base}?baseline={queued}").status_code == 409
    assert setup.owner.get(f"{base}?baseline={done['id']}").status_code == 422
    assert setup.owner.get(f"{base}?baseline={uuid.uuid4()}").status_code == 404
    assert setup.owner.get(base).status_code == 422  # baseline is required


def test_reports_and_comparison_scoped_to_project(setup: Setup) -> None:
    run = setup.scan("vuln")
    other = setup.world.actor("other")
    q = other.post("/api/projects", json={"name": "Q"}).json()["id"]
    for path in (
        f"/api/projects/{q}/scans/{run['id']}/report.json",
        f"/api/projects/{q}/scans/{run['id']}/report.md",
        f"/api/projects/{q}/scans/{run['id']}/compare?baseline={run['id']}",
    ):
        assert other.get(path).status_code == 404
    # Our own run compared against a baseline ID from another project: not found.
    q_run = str(uuid.uuid4())
    resp = setup.owner.get(f"/api/projects/{setup.pid}/scans/{run['id']}/compare?baseline={q_run}")
    assert resp.status_code == 404
    assert json.loads(resp.text) == {"detail": "Scan run not found"}
