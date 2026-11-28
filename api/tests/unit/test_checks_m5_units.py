from __future__ import annotations

import uuid

import pytest

from app.models import ApiEndpoint, TestIdentity
from app.scanner.checks_m5 import (
    _escalated,
    _luhn,
    _mask,
    detect_sensitive,
    is_privileged_endpoint,
    split_identities,
)
from app.scanner.registry import CHECKS, checks_for

# Synthetic AWS-key-shaped string, assembled at runtime so secret scanners do not flag the
# source; it is not a credential.
FAKE_AWS_KEY_ID = "AKIA" + "ABCDEFGHIJKLMNOP"


def ep(path: str, tags: list[str] | None = None) -> ApiEndpoint:
    return ApiEndpoint(method="GET", path=path, tags=tags or [], parameters=[], auth="required")


@pytest.mark.parametrize(
    ("path", "tags", "expected"),
    [
        ("/admin/users", [], True),
        ("/internal/metrics", [], True),
        ("/v1/management/keys", [], True),
        ("/users", ["admin"], True),
        ("/users/me", [], False),
        ("/administrator-guide", [], False),  # whole segments only
        ("/{admin}/x", [], False),  # path params are not segments
    ],
)
def test_privileged_endpoint_heuristic(path: str, tags: list[str], expected: bool) -> None:
    assert is_privileged_endpoint(ep(path, tags)) is expected


def test_split_identities_by_role() -> None:
    ids = [
        TestIdentity(id=uuid.uuid4(), label=x, role_label=r, username=x, secret_ciphertext="c")
        for x, r in (("a", "user"), ("c", "admin"), ("s", "staff"), ("v", "viewer"))
    ]
    privileged, regular = split_identities(ids)
    assert [i.label for i in privileged] == ["c", "s"]
    assert [i.label for i in regular] == ["a", "v"]


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        (
            {"password_hash": "$2b$12$abcdefghijklmnopqrstuv"},
            [(("password_hash",), "password hash", True)],
        ),
        ({"hash": "$argon2id$v=19$m=65536"}, [(("hash",), "password hash", True)]),
        ({"api_key": "k-123"}, [(("api_key",), "secret", False)]),
        ({"note": FAKE_AWS_KEY_ID}, [(("note",), "secret", True)]),
        ({"card": "4111111111111111"}, [(("card",), "payment card", True)]),
        ({"order_ref": "4111111111111112"}, []),  # fails Luhn
        ({"ssn": "123-45-6789"}, [(("ssn",), "national ID", True)]),
        ({"password": ""}, []),  # empty values are not exposure
        ({"password": None}, []),
        ({"items": [{"refresh_token": "abc"}]}, [(("items", 0, "refresh_token"), "token", False)]),
        ({"id": "u-1", "name": "Alice", "email": "a@x.invalid"}, []),
    ],
)
def test_detect_sensitive(body: object, expected: list[object]) -> None:
    assert detect_sensitive(body) == expected


def test_mask_replaces_only_hits_and_does_not_mutate() -> None:
    body = {"id": "u", "nested": [{"password_hash": "$2b$12$x" + "a" * 20}]}
    masked = _mask(body, detect_sensitive(body))
    assert masked == {"id": "u", "nested": [{"password_hash": "[REDACTED: password hash]"}]}
    assert body["nested"][0]["password_hash"].startswith("$2b$")  # type: ignore[index]


def test_luhn() -> None:
    assert _luhn("4111111111111111")
    assert not _luhn("4111111111111112")


@pytest.mark.parametrize(
    ("field", "original", "roles", "expected"),
    [
        ("role", "user", ["admin"], "admin"),
        ("role", "user", [], "admin"),
        ("is_admin", False, [], True),
        ("isAdmin", False, [], True),
        ("roles", ["user"], ["staff"], ["user", "staff"]),
    ],
)
def test_escalated_values(field: str, original: object, roles: list[str], expected: object) -> None:
    assert _escalated(field, original, roles) == expected


def test_profiles_and_order() -> None:
    baseline, excluded = checks_for("baseline")
    assert [c.id for c in baseline] == [
        "APS-AUTH-001",
        "APS-BOLA-001",
        "APS-ROLE-001",
        "APS-DATA-001",
    ]
    assert [c.id for c in excluded] == ["APS-MASS-001", "APS-RATE-001"]
    extended, none = checks_for("extended")
    assert [c.id for c in extended] == [c.id for c in CHECKS] and none == []
    # Writing / noisy checks run last so they cannot influence read-only results.
    assert [c.id for c in CHECKS][-2:] == ["APS-MASS-001", "APS-RATE-001"]
