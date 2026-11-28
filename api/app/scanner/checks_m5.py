"""M5 checks: role boundary, sensitive data exposure, mass assignment, rate limiting.

ROLE-001 and DATA-001 are read-only (baseline profile). MASS-001 writes to the test
identity's own resource and restores it; RATE-001 sends failed logins for a non-existent
username. Both are opt-in (extended profile).
"""

from __future__ import annotations

import copy
import re
import secrets
from collections.abc import Iterator
from typing import Any

from app.models import ApiEndpoint, TestIdentity
from app.scanner.checks import (
    EXTENDED,
    PROFILES,
    SAFE_METHODS,
    FindingDraft,
    PlanContext,
    PlannedTest,
    TestOutcome,
    _path_params,
    _required_non_path,
)
from app.scanner.context import Exchange, LoginFailedError, ScanContext

PRIVILEGED_ROLES = frozenset({"admin", "administrator", "superuser", "root", "staff", "owner"})
ADMIN_SEGMENTS = frozenset(
    {"admin", "admins", "administration", "internal", "manage", "management", "staff", "superuser"}
)
SELF_SEGMENTS = frozenset({"me", "self", "profile", "account"})


def split_identities(
    identities: list[TestIdentity],
) -> tuple[list[TestIdentity], list[TestIdentity]]:
    privileged = [i for i in identities if i.role_label in PRIVILEGED_ROLES]
    regular = [i for i in identities if i.role_label not in PRIVILEGED_ROLES]
    return privileged, regular


def is_privileged_endpoint(ep: ApiEndpoint) -> bool:
    segments = {s.lower() for s in ep.path.split("/") if s and not s.startswith("{")}
    tags = {t.lower() for t in ep.tags}
    return bool(segments & ADMIN_SEGMENTS) or bool(tags & {"admin", "internal"})


def _simple_get(ep: ApiEndpoint) -> bool:
    return ep.method in SAFE_METHODS and not _path_params(ep) and not _required_non_path(ep)


def _login(ctx: ScanContext, identity: TestIdentity) -> str | TestOutcome:
    try:
        return ctx.token_for(identity)
    except LoginFailedError as exc:
        return TestOutcome("inconclusive", str(exc))


# --- APS-ROLE-001 --------------------------------------------------------------------------


class RoleBoundary:
    id = "APS-ROLE-001"
    version = "1.0"
    name = "Role boundary on privileged operations"
    profiles = frozenset(PROFILES)

    def plan(self, ctx: PlanContext) -> list[PlannedTest]:
        privileged, regular = split_identities(ctx.identities)
        tests = []
        for ep in ctx.endpoints:
            if ep.method != "GET" or ep.auth == "none" or not is_privileged_endpoint(ep):
                continue
            t = PlannedTest(ep.method, ep.path)
            if not _simple_get(ep):
                t.skip_reason = "requires path, query or header parameter values"
            elif not ctx.environment.login_path:
                t.skip_reason = "environment has no login path for test identities"
            elif not privileged or not regular:
                t.skip_reason = "needs one privileged (e.g. admin) and one regular test identity"
            else:
                t.data["pair"] = (privileged[0], regular[0])
            tests.append(t)
        return tests

    def execute(self, ctx: ScanContext, test: PlannedTest) -> TestOutcome:
        admin, user = test.data["pair"]
        admin_token = _login(ctx, admin)
        if isinstance(admin_token, TestOutcome):
            return admin_token
        user_token = _login(ctx, user)
        if isinstance(user_token, TestOutcome):
            return user_token
        url = ctx.url(test.path)
        priv = ctx.send(
            f"{admin.label} ({admin.role_label}) calls it",
            "GET",
            url,
            token=admin_token,
            identity=admin.label,
        )
        evidence = [priv.evidence()]
        if priv.status is None or not 200 <= priv.status < 300:
            return TestOutcome(
                "inconclusive",
                f"privileged identity could not access it either (HTTP {priv.status})",
                evidence=evidence,
            )
        low = ctx.send(
            f"{user.label} ({user.role_label}) calls it",
            "GET",
            url,
            token=user_token,
            identity=user.label,
        )
        evidence.append(low.evidence())
        if low.status is None:
            return TestOutcome("error", low.error, evidence=evidence)
        if low.status in (401, 403, 404):
            return TestOutcome(
                "passed", f"regular role denied with HTTP {low.status}", evidence=evidence
            )
        if not 200 <= low.status < 300:
            return TestOutcome("inconclusive", f"unexpected HTTP {low.status}", evidence=evidence)
        same = low.json_body is not None and low.json_body == priv.json_body
        return TestOutcome(
            "finding",
            f"regular role received HTTP {low.status}",
            FindingDraft(
                severity="high",
                confidence="high" if same else "medium",
                title=f"Role boundary not enforced on GET {test.path}",
                summary=(
                    f"An identity with role '{user.role_label}' could call an administrative "
                    f"operation that identity role '{admin.role_label}' can call."
                ),
                observed=(
                    f"'{admin.label}' ({admin.role_label}) received HTTP {priv.status}; "
                    f"'{user.label}' ({user.role_label}) received HTTP {low.status}"
                    + (" with an identical response." if same else ".")
                ),
                inference=(
                    "The operation is treated as administrative because its path or tags mark it "
                    "as such (heuristic). Function-level authorization appears to check only that "
                    "the caller is authenticated, not their role."
                ),
                impact=(
                    "Broken function-level authorization (OWASP API5:2023): regular users can "
                    "perform administrative reads, typically exposing data about every user."
                ),
                remediation=(
                    "Enforce role checks server-side for every privileged route (deny by "
                    "default), ideally via a shared dependency or policy rather than per-handler "
                    "code, and add a regression test that a regular user receives 403."
                ),
                verification=(
                    "Re-run APS-ROLE-001: the regular identity must receive 403 (or 401/404) "
                    "while the privileged identity still succeeds."
                ),
                reproduction=[
                    f"Obtain bearer tokens for '{admin.label}' and '{user.label}' via "
                    f"POST {ctx.environment.login_path}.",
                    f"As '{admin.label}': GET {test.path} - expect 200.",
                    f"As '{user.label}': GET {test.path} - observed HTTP {low.status}; "
                    "expected 403.",
                ],
                evidence=evidence,
            ),
            evidence,
        )


# --- APS-DATA-001 --------------------------------------------------------------------------

_KEY_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"pass(word|wd)?_?(hash|digest)|pwd_?hash", re.I), "password hash"),
    (re.compile(r"^(password|passwd|pwd)$", re.I), "password"),
    (re.compile(r"(api[_-]?key|secret|private[_-]?key|client[_-]?secret)", re.I), "secret"),
    (re.compile(r"(access|refresh|session|auth)[_-]?token", re.I), "token"),
    (re.compile(r"^(ssn|social[_-]?security(_number)?)$", re.I), "national ID"),
    (re.compile(r"(card[_-]?number|credit[_-]?card|^pan$|^cvv$)", re.I), "payment card"),
)
_VALUE_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"^\$2[abxy]\$\d{2}\$"), "password hash"),
    (re.compile(r"^\$argon2(id|i|d)\$"), "password hash"),
    (re.compile(r"^eyJ[\w-]{5,}\.[\w-]{5,}\.[\w-]*$"), "token"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "secret"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "secret"),
    (re.compile(r"^\d{3}-\d{2}-\d{4}$"), "national ID"),
)
_CARD = re.compile(r"^\d{13,19}$")


def _luhn(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return total % 10 == 0


def _walk(
    value: Any, path: tuple[str | int, ...] = ()
) -> Iterator[tuple[tuple[str | int, ...], Any]]:
    stack: list[tuple[tuple[str | int, ...], Any]] = [(path, value)]
    while stack:
        p, v = stack.pop()
        yield p, v
        if isinstance(v, dict):
            stack.extend(((*p, k), child) for k, child in v.items())
        elif isinstance(v, list):
            stack.extend(((*p, i), child) for i, child in enumerate(v))


def detect_sensitive(body: Any) -> list[tuple[tuple[str | int, ...], str, bool]]:
    """(path, kind, value_confirmed). Key-only hits require a non-empty value."""
    hits: list[tuple[tuple[str | int, ...], str, bool]] = []
    for path, value in _walk(body):
        if not path or isinstance(value, dict | list) or value in (None, "", 0, False):
            continue
        key = str(path[-1]) if isinstance(path[-1], str) else ""
        text = str(value)
        value_kind = next((kind for rx, kind in _VALUE_RULES if rx.search(text)), None)
        if value_kind is None and _CARD.match(text) and _luhn(text):
            value_kind = "payment card"
        key_kind = next((kind for rx, kind in _KEY_RULES if key and rx.search(key)), None)
        if value_kind or key_kind:
            hits.append((path, value_kind or key_kind or "sensitive", value_kind is not None))
    return hits


def _mask(body: Any, hits: list[tuple[tuple[str | int, ...], str, bool]]) -> Any:
    masked = copy.deepcopy(body)
    for path, kind, _ in hits:
        node = masked
        for step in path[:-1]:
            node = node[step]
        node[path[-1]] = f"[REDACTED: {kind}]"
    return masked


def _fmt(path: tuple[str | int, ...]) -> str:
    return "".join(f"[{p}]" if isinstance(p, int) else f".{p}" for p in path).lstrip(".")


class SensitiveDataExposure:
    id = "APS-DATA-001"
    version = "1.0"
    name = "Sensitive data in responses"
    profiles = frozenset(PROFILES)

    def plan(self, ctx: PlanContext) -> list[PlannedTest]:
        _, regular = split_identities(ctx.identities)
        reader = regular[0] if regular else (ctx.identities[0] if ctx.identities else None)
        tests = []
        for ep in ctx.endpoints:
            if ep.method != "GET":
                continue
            t = PlannedTest(ep.method, ep.path)
            if not _simple_get(ep):
                t.skip_reason = "requires path, query or header parameter values"
            elif ep.auth != "none" and (not ctx.environment.login_path or reader is None):
                t.skip_reason = "needs a test identity and login path to read this response"
            else:
                t.data["reader"] = reader if ep.auth != "none" else None
            tests.append(t)
        return tests

    def execute(self, ctx: ScanContext, test: PlannedTest) -> TestOutcome:
        reader: TestIdentity | None = test.data["reader"]
        token = None
        if reader is not None:
            got = _login(ctx, reader)
            if isinstance(got, TestOutcome):
                return got
            token = got
        ex = ctx.send(
            f"read as {reader.label if reader else 'anonymous'}",
            "GET",
            ctx.url(test.path),
            token=token,
            identity=reader.label if reader else None,
        )
        if ex.status is None:
            return TestOutcome("error", ex.error, evidence=[ex.evidence()])
        if not 200 <= ex.status < 300:
            return TestOutcome(
                "inconclusive",
                f"no successful response to inspect (HTTP {ex.status})",
                evidence=[ex.evidence()],
            )
        if ex.json_body is None:
            return TestOutcome(
                "inconclusive", "response is not JSON; not inspected", evidence=[ex.evidence()]
            )
        hits = detect_sensitive(ex.json_body)
        ex.json_body = _mask(ex.json_body, hits)  # never store what was found
        evidence = [ex.evidence()]
        if not hits:
            return TestOutcome("passed", "no sensitive fields detected", evidence=evidence)
        kinds = sorted({k for _, k, _ in hits})
        fields = sorted({_fmt(p) for p, _, _ in hits})
        confirmed = any(c for _, _, c in hits)
        return TestOutcome(
            "finding",
            f"sensitive data: {', '.join(kinds)}",
            FindingDraft(
                severity="high",
                confidence="high" if confirmed else "medium",
                title=f"Sensitive data ({', '.join(kinds)}) exposed by GET {test.path}",
                summary=(
                    f"The response to GET {test.path} contains data that should not be returned "
                    f"to API clients: {', '.join(kinds)}."
                ),
                observed=(
                    f"HTTP {ex.status} response contained field(s) {', '.join(fields[:10])}"
                    + (
                        " whose values match known formats (e.g. bcrypt/argon2 hash, JWT, key)."
                        if confirmed
                        else " named like sensitive attributes, with non-empty "
                        "values (formats not confirmed)."
                    )
                    + " Values are redacted in the stored evidence."
                ),
                inference=(
                    "The endpoint serialises internal attributes directly (excessive data "
                    "exposure) rather than returning an explicit response model."
                ),
                impact=(
                    "Broken object property level authorization (OWASP API3:2023). Exposed "
                    "password hashes enable offline cracking; secrets and tokens enable account "
                    "or service takeover; personal data creates privacy and regulatory exposure."
                ),
                remediation=(
                    "Return explicit response schemas that list allowed fields (allow-list), "
                    "never internal models; remove credential material from all API responses; "
                    "add a contract test asserting these fields are absent."
                ),
                verification=(
                    "Re-run APS-DATA-001: the response must not contain the listed fields."
                ),
                reproduction=[
                    (
                        f"Obtain a bearer token for '{reader.label}' via "
                        f"POST {ctx.environment.login_path}."
                        if reader
                        else "No credentials are needed for this operation."
                    ),
                    f"GET {test.path} and inspect the fields {', '.join(fields[:10])}.",
                ],
                evidence=evidence,
            ),
            evidence,
        )


# --- APS-MASS-001 --------------------------------------------------------------------------

PRIVILEGED_FIELDS = ("role", "roles", "is_admin", "isAdmin", "admin", "is_staff", "is_superuser")


def _escalated(field: str, original: Any, privileged_roles: list[str]) -> Any:
    if field == "roles" and isinstance(original, list):
        return [*original, privileged_roles[0] if privileged_roles else "admin"]
    if isinstance(original, bool) or field.startswith(("is_", "is")) or field == "admin":
        return True
    return privileged_roles[0] if privileged_roles else "admin"


class MassAssignment:
    id = "APS-MASS-001"
    version = "1.0"
    name = "Mass assignment of privileged attributes"
    profiles = frozenset({EXTENDED})

    def plan(self, ctx: PlanContext) -> list[PlannedTest]:
        privileged, regular = split_identities(ctx.identities)
        get_paths = {ep.path for ep in ctx.endpoints if ep.method == "GET"}
        tests = []
        for ep in ctx.endpoints:
            last = ep.path.rstrip("/").rsplit("/", 1)[-1].lower()
            if ep.method not in ("PATCH", "PUT") or last not in SELF_SEGMENTS or _path_params(ep):
                continue
            t = PlannedTest(ep.method, ep.path)
            if ep.path not in get_paths:
                t.skip_reason = "no GET on the same path to read the attribute back"
            elif not ctx.environment.login_path or not regular:
                t.skip_reason = "needs a regular test identity and login path"
            else:
                t.data["identity"] = regular[0]
                t.data["privileged_roles"] = sorted({i.role_label for i in privileged})
            tests.append(t)
        return tests

    def execute(self, ctx: ScanContext, test: PlannedTest) -> TestOutcome:
        ident: TestIdentity = test.data["identity"]
        token = _login(ctx, ident)
        if isinstance(token, TestOutcome):
            return token
        url = ctx.url(test.path)

        def read(label: str) -> Exchange:
            return ctx.send(label, "GET", url, token=token, identity=ident.label)

        before = read("read own resource before")
        evidence = [before.evidence()]
        body = before.json_body
        if not isinstance(body, dict):
            return TestOutcome(
                "inconclusive", f"could not read the resource ({before.status})", evidence=evidence
            )
        field = next((f for f in PRIVILEGED_FIELDS if f in body), None)
        if field is None:
            return TestOutcome(
                "skipped", "no privileged attribute visible in the resource", evidence=evidence
            )
        original = body[field]
        target = _escalated(field, original, test.data["privileged_roles"])
        if target == original:
            return TestOutcome(
                "skipped", "identity already holds the privileged value", evidence=evidence
            )

        write = ctx.send(
            f"attempt to set {field}",
            test.method,
            url,
            token=token,
            identity=ident.label,
            json_body={field: target},
        )
        evidence.append(write.evidence())
        after = read("read own resource after")
        evidence.append(after.evidence())
        changed = isinstance(after.json_body, dict) and after.json_body.get(field) == target
        if not changed:
            how = (
                f"rejected with HTTP {write.status}"
                if write.status and write.status >= 400
                else "accepted but not applied"
            )
            return TestOutcome("passed", f"privileged attribute {how}", evidence=evidence)

        restore = ctx.send(
            f"restore {field}",
            test.method,
            url,
            token=token,
            identity=ident.label,
            json_body={field: original},
        )
        evidence.append(restore.evidence())
        check = read("verify restore")
        restored = isinstance(check.json_body, dict) and check.json_body.get(field) == original
        evidence.append(check.evidence())
        return TestOutcome(
            "finding",
            f"{field} changed by the caller",
            FindingDraft(
                severity="high",
                confidence="high",
                title=f"Mass assignment of '{field}' via {test.method} {test.path}",
                summary=(
                    f"Identity '{ident.label}' changed its own '{field}' from "
                    f"{original!r} to {target!r} by including the attribute in a "
                    f"{test.method} request."
                ),
                observed=(
                    f'{test.method} {test.path} with {{"{field}": {target!r}}} returned HTTP '
                    f"{write.status}; a subsequent GET showed {field} = {target!r}. "
                    + (
                        "The original value was restored afterwards."
                        if restored
                        else "RESTORE FAILED: the test identity may still hold the elevated value; "
                        "reset it manually."
                    )
                ),
                inference=(
                    "The endpoint binds client-supplied attributes directly onto the stored "
                    "object without an allow-list, so privileged fields are writable."
                ),
                impact=(
                    "Privilege escalation (OWASP API3:2023): any user can grant themselves an "
                    "administrative role or flag."
                ),
                remediation=(
                    "Use an explicit input schema listing only user-editable fields and reject "
                    "(or ignore) everything else; never bind request bodies onto persistence "
                    "models; add a regression test that privileged fields are refused."
                ),
                verification=(
                    f"Re-run APS-MASS-001 (extended profile): the {test.method} must be rejected "
                    f"(e.g. 422) or must leave '{field}' unchanged."
                ),
                reproduction=[
                    f"Obtain a bearer token for '{ident.label}' via "
                    f"POST {ctx.environment.login_path}.",
                    f"GET {test.path} and note '{field}' ({original!r}).",
                    f'{test.method} {test.path} with body {{"{field}": {target!r}}}.',
                    f"GET {test.path} - observed '{field}' = {target!r}.",
                    f'{test.method} {test.path} with {{"{field}": {original!r}}} to restore.',
                ],
                evidence=evidence,
            ),
            evidence,
        )


# --- APS-RATE-001 --------------------------------------------------------------------------

RATE_MAX_ATTEMPTS = 20
THROTTLE_STATUSES = (429, 423)


class LoginRateLimit:
    id = "APS-RATE-001"
    version = "1.0"
    name = "Login rate limiting (observation)"
    profiles = frozenset({EXTENDED})

    def plan(self, ctx: PlanContext) -> list[PlannedTest]:
        path = ctx.environment.login_path
        t = PlannedTest("POST", path or "(login)")
        if not path:
            t.skip_reason = "environment has no login path"
        return [t]

    def execute(self, ctx: ScanContext, test: PlannedTest) -> TestOutcome:
        # A non-existent username, so no real account can be locked out by this check.
        username = f"apishield-rate-probe-{secrets.token_hex(4)}"
        url = ctx.url(test.path)
        first: Exchange | None = None
        last: Exchange | None = None
        for attempt in range(1, RATE_MAX_ATTEMPTS + 1):
            ex = ctx.send(
                f"failed login attempt {attempt}",
                "POST",
                url,
                json_body={"username": username, "password": secrets.token_urlsafe(12)},
            )
            first = first or ex
            last = ex
            if ex.status is None:
                return TestOutcome("error", ex.error, evidence=[ex.evidence()])
            throttled = ex.status in THROTTLE_STATUSES or "retry-after" in ex.headers
            if throttled:
                evidence = [first.evidence()] + ([ex.evidence()] if ex is not first else [])
                return TestOutcome(
                    "passed",
                    f"throttled after {attempt} attempts (HTTP {ex.status})",
                    evidence=evidence,
                )
            if 200 <= ex.status < 300:
                return TestOutcome(
                    "inconclusive",
                    "login succeeded for a random username; not testable",
                    evidence=[ex.evidence()],
                )
        if first is None or last is None:  # pragma: no cover - loop always runs
            return TestOutcome("error", "no attempts were made")
        evidence = [first.evidence(), last.evidence()]
        return TestOutcome(
            "finding",
            f"no throttling within {RATE_MAX_ATTEMPTS} attempts",
            FindingDraft(
                severity="medium",
                confidence="medium",
                title=f"No login rate limiting observed on POST {test.path}",
                summary=(
                    f"{RATE_MAX_ATTEMPTS} consecutive failed logins were accepted for processing "
                    "without any throttling response."
                ),
                observed=(
                    f"{RATE_MAX_ATTEMPTS} failed login attempts for a non-existent username all "
                    f"returned HTTP {last.status}; no 429/423 status or Retry-After header was "
                    "observed."
                ),
                inference=(
                    "Password guessing and credential stuffing are probably not throttled at "
                    "this volume. Limits may still exist above "
                    f"{RATE_MAX_ATTEMPTS} attempts, or be keyed per real account or per IP "
                    "differently from this test (observation only)."
                ),
                impact=(
                    "Unrestricted authentication attempts (OWASP API4/API2:2023) make online "
                    "password guessing and credential stuffing practical."
                ),
                remediation=(
                    "Throttle failed logins per account and per client IP (sliding window), "
                    "return 429 with Retry-After, alert on spikes, and consider progressive "
                    "delays or MFA for repeated failures."
                ),
                verification=(
                    "Re-run APS-RATE-001 (extended profile): a 429 (or 423) should appear within "
                    f"{RATE_MAX_ATTEMPTS} failed attempts."
                ),
                reproduction=[
                    f"Send {RATE_MAX_ATTEMPTS} POST {test.path} requests with a non-existent "
                    "username and wrong passwords.",
                    f"Observed HTTP {last.status} on every attempt; expected 429 before the "
                    f"{RATE_MAX_ATTEMPTS}th.",
                ],
                evidence=evidence,
            ),
            evidence,
        )
