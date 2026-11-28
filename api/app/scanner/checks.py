"""Security checks. Each check plans its tests up front (so skipped work is visible and can
never be mistaken for a pass), then executes runnable tests through ScanContext.

Outcomes:
* ``finding``      - weakness observed; a finding with evidence is created
* ``passed``       - the control was exercised and held (evidence of the denial is kept)
* ``inconclusive`` - the test ran but the response does not support either conclusion
* ``skipped``      - not run, with a reason (precondition missing, budget, cancellation...)
* ``error``        - the request failed (timeout, connection error)
"""

from __future__ import annotations

import hashlib
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Protocol

from app.models import ApiEndpoint, Environment, TestIdentity
from app.scanner.context import Exchange, LoginFailedError, ScanContext

SAFE_METHODS = ("GET", "HEAD")


@dataclass
class FindingDraft:
    severity: str
    confidence: str
    title: str
    summary: str
    observed: str
    inference: str
    impact: str
    remediation: str
    verification: str
    reproduction: list[str]
    evidence: list[dict[str, Any]]


@dataclass
class PlannedTest:
    method: str
    path: str
    skip_reason: str | None = None
    data: dict[str, Any] = field(default_factory=dict)


@dataclass
class TestOutcome:
    __test__ = False  # not a pytest class

    outcome: str
    reason: str | None = None
    finding: FindingDraft | None = None
    evidence: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class PlanContext:
    endpoints: list[ApiEndpoint]
    identities: list[TestIdentity]
    environment: Environment


BASELINE = "baseline"
EXTENDED = "extended"
PROFILES = (BASELINE, EXTENDED)


class Check(Protocol):
    id: str
    version: str
    name: str
    profiles: frozenset[str]

    def plan(self, ctx: PlanContext) -> list[PlannedTest]: ...

    def execute(self, ctx: ScanContext, test: PlannedTest) -> TestOutcome: ...


def fingerprint(check_id: str, method: str, path: str) -> str:
    return hashlib.sha256(f"{check_id}|{method}|{path}".encode()).hexdigest()


def _path_params(ep: ApiEndpoint) -> list[str]:
    return [p["name"] for p in ep.parameters if p.get("location") == "path"]


def _required_non_path(ep: ApiEndpoint) -> list[str]:
    return [
        p["name"]
        for p in ep.parameters
        if p.get("required")
        and p.get("location") in ("query", "header")
        and p.get("name", "").lower() != "authorization"
    ]


def _describe(ex: Exchange) -> str:
    return f"HTTP {ex.status}" if ex.status is not None else f"no response ({ex.error})"


# --- APS-AUTH-001 --------------------------------------------------------------------------


class UnauthenticatedAccess:
    id = "APS-AUTH-001"
    version = "1.0"
    name = "Unauthenticated access to protected endpoints"
    profiles = frozenset(PROFILES)

    def plan(self, ctx: PlanContext) -> list[PlannedTest]:
        tests = []
        for ep in ctx.endpoints:
            if ep.auth != "required":
                continue  # nothing declared to enforce
            t = PlannedTest(ep.method, ep.path)
            if ep.method not in SAFE_METHODS:
                t.skip_reason = "state-changing method not exercised by the baseline profile"
            elif _path_params(ep):
                t.skip_reason = "requires path parameter values (not inferred by this check)"
            elif _required_non_path(ep):
                t.skip_reason = "requires query or header parameters"
            tests.append(t)
        return tests

    def execute(self, ctx: ScanContext, test: PlannedTest) -> TestOutcome:
        ex = ctx.send("request without credentials", test.method, ctx.url(test.path))
        evidence = [ex.evidence()]
        if ex.status is None:
            return TestOutcome("error", ex.error, evidence=evidence)
        if ex.status in (401, 403):
            return TestOutcome("passed", f"rejected with HTTP {ex.status}", evidence=evidence)
        if 200 <= ex.status < 300:
            return TestOutcome(
                "finding",
                f"HTTP {ex.status} without credentials",
                FindingDraft(
                    severity="high",
                    confidence="high" if ex.body_text.strip() else "medium",
                    title=f"{test.method} {test.path} is accessible without authentication",
                    summary=(
                        "The API description declares this operation as requiring "
                        "authentication, but it returned a successful response to a request "
                        "with no credentials."
                    ),
                    observed=f"A {test.method} request with no Authorization header returned "
                    f"HTTP {ex.status}.",
                    inference="Authentication is not enforced on this operation; anyone who "
                    "can reach the API can call it.",
                    impact="Unauthenticated parties can read whatever this operation returns, "
                    "bypassing identity, audit and rate-limit controls tied to authentication.",
                    remediation="Enforce authentication in a server-side dependency or "
                    "middleware applied to every protected route (deny by default), and add a "
                    "regression test asserting 401 without credentials.",
                    verification="Re-run APS-AUTH-001: the unauthenticated request must return "
                    "401 (or 403).",
                    reproduction=[
                        f"Send {test.method} {test.path} to the environment base URL with no "
                        "Authorization header or cookies.",
                        f"Observed HTTP {ex.status}; expected 401.",
                    ],
                    evidence=evidence,
                ),
                evidence,
            )
        return TestOutcome(
            "inconclusive",
            f"unexpected HTTP {ex.status} (neither success nor an authentication error)",
            evidence=evidence,
        )


# --- APS-BOLA-001 --------------------------------------------------------------------------


def _pick_pair(identities: list[TestIdentity]) -> tuple[TestIdentity, TestIdentity] | None:
    """Two identities with the same role (prefer the most common role). Same role isolates
    object ownership from role-based access."""
    by_role = Counter(i.role_label for i in identities)
    for role, count in by_role.most_common():
        if count >= 2:
            pair = [i for i in identities if i.role_label == role][:2]
            return pair[0], pair[1]
    return None


def _ids_from(body: Any, param: str) -> list[str]:
    items = body.get("items") if isinstance(body, dict) else body
    if not isinstance(items, list):
        return []
    keys = (param, "id")
    out = []
    for item in items:
        if isinstance(item, dict):
            for k in keys:
                if isinstance(item.get(k), str | int) and not isinstance(item.get(k), bool):
                    out.append(str(item[k]))
                    break
    return out


class BrokenObjectLevelAuthorization:
    id = "APS-BOLA-001"
    version = "1.0"
    name = "Object-level authorization (BOLA / IDOR)"
    profiles = frozenset(PROFILES)

    def plan(self, ctx: PlanContext) -> list[PlannedTest]:
        get_paths = {ep.path for ep in ctx.endpoints if ep.method == "GET"}
        pair = _pick_pair(ctx.identities)
        tests = []
        for ep in ctx.endpoints:
            params = _path_params(ep)
            if (
                ep.method != "GET"
                or len(params) != 1
                or not ep.path.endswith("{" + params[0] + "}")
            ):
                continue
            if ep.auth == "none":
                continue
            collection = ep.path[: ep.path.rfind("/")] or "/"
            t = PlannedTest(ep.method, ep.path, data={"param": params[0], "collection": collection})
            if not ctx.environment.login_path:
                t.skip_reason = "environment has no login path for test identities"
            elif pair is None:
                t.skip_reason = "needs two test identities with the same role"
            elif collection not in get_paths:
                t.skip_reason = "no GET collection endpoint to discover object IDs"
            elif _required_non_path(ep):
                t.skip_reason = "requires query or header parameters"
            else:
                t.data["pair"] = pair
            tests.append(t)
        return tests

    def execute(self, ctx: ScanContext, test: PlannedTest) -> TestOutcome:
        owner, attacker = test.data["pair"]
        param, collection = test.data["param"], test.data["collection"]
        try:
            owner_token = ctx.token_for(owner)
            attacker_token = ctx.token_for(attacker)
        except LoginFailedError as exc:
            return TestOutcome("inconclusive", str(exc))

        listing = ctx.send(
            f"{owner.label} lists own objects",
            "GET",
            ctx.url(collection),
            token=owner_token,
            identity=owner.label,
        )
        evidence = [listing.evidence()]
        if listing.status is None:
            return TestOutcome("error", listing.error, evidence=evidence)
        ids = _ids_from(listing.json_body, param) if listing.status == 200 else []
        if not ids:
            return TestOutcome(
                "inconclusive",
                f"no object IDs visible to {owner.label} ({_describe(listing)})",
                evidence=evidence,
            )
        object_id = ids[0]
        url = ctx.url(test.path, {param: object_id})

        own = ctx.send(
            f"{owner.label} reads own object", "GET", url, token=owner_token, identity=owner.label
        )
        evidence.append(own.evidence())
        if own.status is None or not 200 <= own.status < 300:
            return TestOutcome(
                "inconclusive",
                f"owner could not read own object ({_describe(own)})",
                evidence=evidence,
            )

        cross = ctx.send(
            f"{attacker.label} reads {owner.label}'s object",
            "GET",
            url,
            token=attacker_token,
            identity=attacker.label,
        )
        evidence.append(cross.evidence())
        if cross.status is None:
            return TestOutcome("error", cross.error, evidence=evidence)
        if cross.status in (401, 403, 404):
            return TestOutcome(
                "passed", f"cross-user request denied with HTTP {cross.status}", evidence=evidence
            )
        if not 200 <= cross.status < 300:
            return TestOutcome("inconclusive", f"unexpected HTTP {cross.status}", evidence=evidence)

        same_body = cross.json_body is not None and cross.json_body == own.json_body
        confidence = "high" if same_body or object_id in cross.body_text else "medium"
        concrete = test.path.replace("{" + param + "}", object_id)
        return TestOutcome(
            "finding",
            f"cross-user request returned HTTP {cross.status}",
            FindingDraft(
                severity="high",
                confidence=confidence,
                title=f"Object-level authorization bypass (BOLA) on GET {test.path}",
                summary=(
                    f"Identity '{attacker.label}' could read an object that belongs to identity "
                    f"'{owner.label}' by requesting its ID directly."
                ),
                observed=(
                    f"'{owner.label}' listed {collection} and received object ID {object_id}; "
                    f"'{owner.label}' then read GET {concrete} (HTTP {own.status}). "
                    f"'{attacker.label}' (same role, '{attacker.role_label}') requested the same "
                    f"URL and received HTTP {cross.status}"
                    + (" with a response identical to the owner's." if same_body else ".")
                ),
                inference=(
                    "The endpoint authenticates the caller but does not check that the caller "
                    "owns (or is permitted to access) the requested object. Any authenticated "
                    "user who knows or guesses an ID can read other users' objects."
                ),
                impact=(
                    "Cross-user data exposure (OWASP API1:2023). With enumerable IDs this scales "
                    "to every object of this type, and similar patterns may exist on update and "
                    "delete operations."
                ),
                remediation=(
                    "Enforce ownership or tenant scoping server-side on every object access: "
                    "load the object with the caller's identity as part of the query (e.g. WHERE "
                    "id = :id AND owner_id = :caller). Return 404 for objects the caller may not "
                    "access so existence is not revealed, and add a regression test with two "
                    "users."
                ),
                verification=(
                    "Re-run APS-BOLA-001 against this environment: the cross-user request must "
                    "return 403 or 404 while the owner's request still returns 200."
                ),
                reproduction=[
                    f"Obtain bearer tokens for '{owner.label}' and '{attacker.label}' via "
                    f"POST {ctx.environment.login_path}.",
                    f"As '{owner.label}': GET {collection} and note an object ID "
                    f"(here {object_id}).",
                    f"As '{owner.label}': GET {concrete} - expect 200 (owner access).",
                    f"As '{attacker.label}': GET {concrete} - observed HTTP {cross.status}; "
                    "expected 403 or 404.",
                ],
                evidence=evidence,
            ),
            evidence,
        )
