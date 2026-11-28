"""Negative-authorization matrix: every project-scoped route x every kind of caller.

Expected behaviour:
* anonymous                       -> 401
* not a member (incl. owners of other projects) -> 404, indistinguishable from a missing ID
* member below the route's role   -> 403
* member at/above the route's role -> success (proves the guard does not over-deny)

Add every new project-scoped route to ROUTES. ``test_every_project_route_is_in_matrix``
fails if one is missed.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import update

from app.models import Finding, ProjectRole, ScanRun, ScanStatus
from tests.integration.conftest import Actor, World

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "openapi"

pytestmark = pytest.mark.integration


@dataclass(frozen=True)
class Route:
    method: str
    path: str  # {p} project {m} member {d} definition {e} env {i} identity {s} scan {f} finding
    min_role: ProjectRole
    ok_status: int
    body: dict[str, Any] | None = None
    raw: bytes | None = None  # sent as-is with content_type (document uploads)
    content_type: str = "application/json"


ROUTES = [
    Route("GET", "/api/projects/{p}", ProjectRole.VIEWER, 200),
    Route("PATCH", "/api/projects/{p}", ProjectRole.OWNER, 200, {"name": "Renamed"}),
    Route("GET", "/api/projects/{p}/members", ProjectRole.VIEWER, 200),
    Route(
        "POST",
        "/api/projects/{p}/members",
        ProjectRole.OWNER,
        201,
        {"email": "newcomer@test.apishield.local", "role": "viewer"},
    ),
    Route("PATCH", "/api/projects/{p}/members/{m}", ProjectRole.OWNER, 200, {"role": "analyst"}),
    Route("DELETE", "/api/projects/{p}/members/{m}", ProjectRole.OWNER, 204),
    Route("GET", "/api/projects/{p}/audit", ProjectRole.OWNER, 200),
    Route(
        "POST",
        "/api/projects/{p}/definitions",
        ProjectRole.ANALYST,
        201,
        raw=(FIXTURES / "petstore.json").read_bytes(),
    ),
    Route("GET", "/api/projects/{p}/definitions", ProjectRole.VIEWER, 200),
    Route("GET", "/api/projects/{p}/definitions/{d}", ProjectRole.VIEWER, 200),
    Route("GET", "/api/projects/{p}/definitions/{d}/endpoints", ProjectRole.VIEWER, 200),
    Route(
        "POST",
        "/api/projects/{p}/environments",
        ProjectRole.OWNER,
        201,
        {"label": "Fixed", "base_url": "http://target-lab:8000/fixed", "confirm_authorised": True},
    ),
    Route("GET", "/api/projects/{p}/environments", ProjectRole.VIEWER, 200),
    Route("GET", "/api/projects/{p}/environments/{e}", ProjectRole.VIEWER, 200),
    Route("POST", "/api/projects/{p}/environments/{e}/check", ProjectRole.ANALYST, 200),
    Route(
        "POST",
        "/api/projects/{p}/environments/{e}/identities",
        ProjectRole.OWNER,
        201,
        {"label": "Matrix", "role_label": "user", "username": "bob", "password": "pw-matrix-1"},
    ),
    Route("GET", "/api/projects/{p}/environments/{e}/identities", ProjectRole.VIEWER, 200),
    Route("DELETE", "/api/projects/{p}/environments/{e}/identities/{i}", ProjectRole.OWNER, 204),
    Route(
        "POST",
        "/api/projects/{p}/scans",
        ProjectRole.ANALYST,
        202,
        {
            "environment_id": "{e}",
            "definition_id": "{d}",
            "request_budget": 10,
            "confirm_host": "target-lab",
        },
    ),
    Route("GET", "/api/projects/{p}/scans", ProjectRole.VIEWER, 200),
    Route("GET", "/api/projects/{p}/scans/{s}", ProjectRole.VIEWER, 200),
    Route("POST", "/api/projects/{p}/scans/{s}/cancel", ProjectRole.ANALYST, 200),
    Route("GET", "/api/projects/{p}/scans/{s}/results", ProjectRole.VIEWER, 200),
    Route("GET", "/api/projects/{p}/findings", ProjectRole.VIEWER, 200),
    Route("GET", "/api/projects/{p}/findings/{f}", ProjectRole.VIEWER, 200),
    Route("GET", "/api/projects/{p}/scans/{c}/report.json", ProjectRole.VIEWER, 200),
    Route("GET", "/api/projects/{p}/scans/{c}/report.md", ProjectRole.VIEWER, 200),
    Route("GET", "/api/projects/{p}/scans/{c}/compare?baseline={b}", ProjectRole.VIEWER, 200),
]

SNAPSHOT_SUFFIXES = ("", "/members", "/definitions", "/environments", "/scans")

CALLERS = ["anonymous", "outsider", "other_project_owner", "viewer", "analyst", "owner"]


@dataclass
class Scenario:
    owner: Actor
    analyst: Actor
    viewer: Actor
    outsider: Actor
    other_owner: Actor
    project_id: str
    target_member_id: str
    definition_id: str
    environment_id: str
    identity_id: str
    scan_id: str
    finding_id: str
    completed_run_id: str
    baseline_run_id: str
    world: World


@pytest.fixture
def scenario(world: World) -> Scenario:
    owner, analyst, viewer = world.actor("owner"), world.actor("analyst"), world.actor("viewer")
    outsider, other_owner = world.actor("outsider"), world.actor("otherowner")
    world.user("newcomer")
    target = world.user("target")

    project_id = owner.post("/api/projects", json={"name": "P"}).json()["id"]
    for who, role in [(analyst, "analyst"), (viewer, "viewer"), (None, "viewer")]:
        email = who.user.email if who else target.email
        r = owner.post(f"/api/projects/{project_id}/members", json={"email": email, "role": role})
        assert r.status_code == 201
    assert other_owner.post("/api/projects", json={"name": "Q"}).status_code == 201
    r = owner.client.post(
        f"/api/projects/{project_id}/definitions",
        content=(FIXTURES / "target_lab.yaml").read_bytes(),
        headers={**owner.headers(), "Content-Type": "application/yaml"},
    )
    assert r.status_code == 201, r.text
    env = owner.post(
        f"/api/projects/{project_id}/environments",
        json={
            "label": "Vuln",
            "base_url": "http://target-lab:8000/vuln",
            "confirm_authorised": True,
        },
    )
    assert env.status_code == 201, env.text
    ident = owner.post(
        f"/api/projects/{project_id}/environments/{env.json()['id']}/identities",
        json={"label": "Alice", "role_label": "user", "username": "alice", "password": "pw-a-1"},
    )
    assert ident.status_code == 201, ident.text
    scan = owner.post(
        f"/api/projects/{project_id}/scans",
        json={
            "environment_id": env.json()["id"],
            "definition_id": r.json()["id"],
            "request_budget": 10,
            "confirm_host": "target-lab",
        },
    )
    assert scan.status_code == 202, scan.text
    finding_id = _insert_finding(world, project_id, scan.json()["id"])
    # Reports and comparison need finished runs.
    finished = []
    for _ in range(2):
        r2 = owner.post(
            f"/api/projects/{project_id}/scans",
            json={
                "environment_id": env.json()["id"],
                "definition_id": r.json()["id"],
                "request_budget": 10,
                "confirm_host": "target-lab",
            },
        )
        assert r2.status_code == 202, r2.text
        finished.append(r2.json()["id"])
    with world.database.session_factory() as db:
        db.execute(
            update(ScanRun)
            .where(ScanRun.id.in_([uuid.UUID(x) for x in finished]))
            .values(status=ScanStatus.COMPLETED, coverage={})
        )
        db.commit()

    return Scenario(
        owner,
        analyst,
        viewer,
        outsider,
        other_owner,
        project_id,
        str(target.id),
        r.json()["id"],
        env.json()["id"],
        ident.json()["id"],
        scan.json()["id"],
        finding_id,
        finished[0],
        finished[1],
        world,
    )


def _insert_finding(world: World, project_id: str, run_id: str) -> str:
    """A stored finding to authorise against (running a real scan is covered in test_scans)."""
    with world.database.session_factory() as db:
        finding = Finding(
            project_id=uuid.UUID(project_id),
            run_id=uuid.UUID(run_id),
            check_id="APS-BOLA-001",
            check_version="1.0",
            severity="high",
            confidence="high",
            title="t",
            method="GET",
            path="/orders/{order_id}",
            summary="s",
            observed="o",
            inference="i",
            impact="i",
            remediation="r",
            verification="v",
            reproduction=[],
            evidence=[],
            fingerprint="x" * 64,
        )
        db.add(finding)
        db.commit()
        return str(finding.id)


def _fill(body: dict[str, Any] | None, s: Scenario) -> dict[str, Any] | None:
    if body is None:
        return None
    ids = {"{e}": s.environment_id, "{d}": s.definition_id}
    return {k: ids.get(v, v) if isinstance(v, str) else v for k, v in body.items()}


def _call(s: Scenario, caller: str, route: Route, project_id: str | None = None):  # type: ignore[no-untyped-def]
    path = route.path.format(
        p=project_id or s.project_id,
        m=s.target_member_id,
        d=s.definition_id,
        e=s.environment_id,
        i=s.identity_id,
        s=s.scan_id,
        f=s.finding_id,
        c=s.completed_run_id,
        b=s.baseline_run_id,
    )
    kwargs: dict[str, Any] = (
        {"content": route.raw, "headers": {"Content-Type": route.content_type}}
        if route.raw is not None
        else {"json": _fill(route.body, s), "headers": {}}
    )
    if caller == "anonymous":
        return s.world.client().request(route.method, path, **kwargs)
    actor: Actor = {
        "outsider": s.outsider,
        "other_project_owner": s.other_owner,
        "viewer": s.viewer,
        "analyst": s.analyst,
        "owner": s.owner,
    }[caller]
    kwargs["headers"] = {**kwargs["headers"], **actor.headers()}
    return actor.client.request(route.method, path, **kwargs)


def _expected(caller: str, route: Route) -> int:
    if caller == "anonymous":
        return 401
    if caller in ("outsider", "other_project_owner"):
        return 404
    role = ProjectRole(caller)
    return route.ok_status if role.at_least(route.min_role) else 403


@pytest.mark.parametrize("caller", CALLERS)
@pytest.mark.parametrize("route", ROUTES, ids=lambda r: f"{r.method} {r.path}")
def test_authorization_matrix(scenario: Scenario, route: Route, caller: str) -> None:
    resp = _call(scenario, caller, route)
    assert resp.status_code == _expected(caller, route), resp.text


@pytest.mark.parametrize("route", ROUTES, ids=lambda r: f"{r.method} {r.path}")
def test_non_member_cannot_distinguish_existing_from_missing(
    scenario: Scenario, route: Route
) -> None:
    real = _call(scenario, "outsider", route)
    missing = _call(scenario, "outsider", route, project_id=str(uuid.uuid4()))
    assert real.status_code == missing.status_code == 404
    assert real.json() == missing.json()


@pytest.mark.parametrize("route", ROUTES, ids=lambda r: f"{r.method} {r.path}")
def test_denied_requests_do_not_mutate(scenario: Scenario, route: Route) -> None:
    base = f"/api/projects/{scenario.project_id}"
    snapshot = [scenario.owner.get(base + suffix).json() for suffix in SNAPSHOT_SUFFIXES]
    for caller in ("anonymous", "outsider", "viewer", "analyst"):
        if _expected(caller, route) >= 400:
            _call(scenario, caller, route)
    assert [scenario.owner.get(base + suffix).json() for suffix in SNAPSHOT_SUFFIXES] == snapshot


def test_list_shows_only_member_projects(scenario: Scenario) -> None:
    outsider_view = scenario.outsider.get("/api/projects").json()
    assert outsider_view == []
    other_view = {p["name"] for p in scenario.other_owner.get("/api/projects").json()}
    assert other_view == {"Q"}
    viewer_view = scenario.viewer.get("/api/projects").json()
    assert [(p["name"], p["my_role"]) for p in viewer_view] == [("P", "viewer")]


def test_removed_member_loses_access_immediately(scenario: Scenario) -> None:
    path = f"/api/projects/{scenario.project_id}"
    assert scenario.viewer.get(path).status_code == 200
    resp = scenario.owner.delete(f"{path}/members/{scenario.viewer.id}")
    assert resp.status_code == 204
    assert scenario.viewer.get(path).status_code == 404


def test_every_project_route_is_in_matrix(scenario: Scenario) -> None:
    covered = {
        (
            r.method,
            r.path.split("?")[0]
            .replace("{p}", "{project_id}")
            .replace("{m}", "{user_id}")
            .replace("{d}", "{definition_id}")
            .replace("{e}", "{environment_id}")
            .replace("{i}", "{identity_id}")
            .replace("{s}", "{run_id}")
            .replace("{f}", "{finding_id}")
            .replace("{c}", "{run_id}"),
        )
        for r in ROUTES
    }
    # The OpenAPI schema lists every mounted operation regardless of router nesting.
    actual = {
        (method.upper(), path)
        for path, operations in scenario.world.app.openapi()["paths"].items()
        if "{project_id}" in path
        for method in operations
    }
    assert actual, "no project-scoped routes discovered; route discovery is broken"
    assert actual == covered, (
        f"missing from matrix: {actual - covered}; stale in matrix: {covered - actual}"
    )
