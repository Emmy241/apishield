from __future__ import annotations

import json
import threading
import uuid

import pytest

from app.models import TestIdentity
from app.scanner.checks import _ids_from, _pick_pair, fingerprint
from app.scanner.context import BODY_EXCERPT_CHARS, Budget, Exchange, StopScanError


def ident(label: str, role: str) -> TestIdentity:
    return TestIdentity(
        id=uuid.uuid4(), label=label, role_label=role, username=label.lower(), secret_ciphertext="x"
    )


def test_evidence_redacts_credentials_and_secrets_in_bodies() -> None:
    ex = Exchange(
        label="read",
        identity="Bob",
        method="GET",
        url="http://lab/x?token=abc123&page=1",
        status=200,
        content_type="application/json",
    )
    ex.json_body = {"id": "u-1", "password_hash": "$2b$12$abc", "api_key": "k-1", "name": "A"}
    ev = ex.evidence()
    dumped = json.dumps(ev)
    assert ev["request"]["authorization"] == "Bearer [REDACTED] (Bob)"
    assert "abc123" not in dumped
    assert "$2b$12$abc" not in dumped and "k-1" not in dumped
    assert '"name": "A"' in ev["response"]["body_excerpt"]


def test_evidence_body_is_bounded_and_flags_truncation() -> None:
    ex = Exchange(
        label="x",
        identity=None,
        method="GET",
        url="http://lab/",
        status=200,
        body_text="y" * (BODY_EXCERPT_CHARS * 3),
    )
    ev = ex.evidence()
    assert len(ev["response"]["body_excerpt"]) == BODY_EXCERPT_CHARS
    assert ev["response"]["truncated"] is True
    assert ev["request"]["authorization"] == "(none)"


def test_evidence_for_failed_request_has_no_response() -> None:
    ev = Exchange(
        label="x", identity=None, method="GET", url="http://lab/", error="timeout"
    ).evidence()
    assert ev["error"] == "timeout" and "response" not in ev


def test_budget_is_exact_under_concurrency() -> None:
    budget = Budget(50)
    taken = []
    lock = threading.Lock()

    def worker() -> None:
        for _ in range(20):
            try:
                budget.take()
                with lock:
                    taken.append(1)
            except StopScanError:
                return

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(taken) == budget.used == 50


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ([{"id": "o-1"}, {"id": "o-2"}], ["o-1", "o-2"]),
        ({"items": [{"order_id": 7}]}, ["7"]),
        ([{"order_id": "a", "id": "b"}], ["a"]),  # parameter name preferred over "id"
        ([{"id": True}], []),
        ({"not": "a list"}, []),
        (None, []),
    ],
)
def test_ids_from_collection_responses(body: object, expected: list[str]) -> None:
    assert _ids_from(body, "order_id") == expected


def test_pairs_identities_with_the_same_role() -> None:
    a, b, c = ident("A", "user"), ident("B", "user"), ident("C", "admin")
    assert _pick_pair([c, a, b]) == (a, b)
    assert _pick_pair([a, c]) is None
    assert _pick_pair([]) is None


def test_fingerprint_is_stable_and_distinct() -> None:
    assert fingerprint("X", "GET", "/a") == fingerprint("X", "GET", "/a")
    assert fingerprint("X", "GET", "/a") != fingerprint("X", "GET", "/b")
