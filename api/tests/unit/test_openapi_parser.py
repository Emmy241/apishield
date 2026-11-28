"""OpenAPI parser: golden inventories for fixtures, and rejection of hostile documents."""

from __future__ import annotations

import json
import socket
import time
from pathlib import Path

import pytest

from app.domain.openapi import (
    Endpoint,
    Limits,
    SpecError,
    detect_format,
    parse,
)

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "openapi"


def load(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


def summary(ep: Endpoint) -> tuple[object, ...]:
    return (
        ep.method,
        ep.path,
        ep.auth,
        ep.security,
        tuple((p.location, p.name, p.required, p.schema_type) for p in ep.parameters),
    )


# --- golden inventories --------------------------------------------------------------------


def test_target_lab_inventory() -> None:
    spec, _ = parse(load("target_lab.yaml"), "application/yaml")
    assert (spec.format, spec.openapi_version, spec.title, spec.version) == (
        "yaml",
        "3.0.3",
        "APIShield Target Lab",
        "1.0.0",
    )
    bearer = (("bearerAuth",),)
    assert [summary(e) for e in spec.endpoints] == [
        ("GET", "/admin/users", "required", bearer, ()),
        ("POST", "/auth/login", "none", (), ()),
        ("GET", "/health", "none", (), ()),
        ("GET", "/orders", "required", bearer, (("query", "limit", False, "integer"),)),
        ("POST", "/orders", "required", bearer, ()),
        ("GET", "/orders/{order_id}", "required", bearer, (("path", "order_id", True, "string"),)),
        ("GET", "/users/me", "required", bearer, ()),
        ("PATCH", "/users/me", "required", bearer, ()),
    ]
    login = next(e for e in spec.endpoints if e.operation_id == "login")
    assert login.request_content_types == ("application/json",)
    assert login.tags == ("auth",)
    assert spec.security_schemes == {"bearerAuth": "http"}
    assert spec.declared_servers == ["http://target-lab:8000/vuln", "http://target-lab:8000/fixed"]


def test_petstore_inventory() -> None:
    spec, _ = parse(load("petstore.json"), "application/json")
    key = (("api_key",),)
    pet_id = ("path", "petId", True, "string")
    assert [summary(e) for e in spec.endpoints] == [
        (
            "GET",
            "/pets",
            "none",
            (),
            (("query", "limit", False, "integer"), ("query", "tag", False, "string")),
        ),
        ("POST", "/pets", "required", key, ()),
        ("GET", "/pets/{petId}", "none", (), (pet_id,)),
        ("PUT", "/pets/{petId}", "required", key, (pet_id,)),
        (
            "DELETE",
            "/pets/{petId}",
            "required",
            key,
            (("header", "X-Confirm", True, "boolean"), pet_id),
        ),
        ("GET", "/store/inventory", "required", key, ()),
    ]
    post = next(e for e in spec.endpoints if e.operation_id == "createPet")
    assert post.request_content_types == ("application/json", "application/x-www-form-urlencoded")
    put = next(e for e in spec.endpoints if e.operation_id == "updatePet")
    assert put.request_content_types == ("application/json",)  # via $ref requestBodies
    delete = next(e for e in spec.endpoints if e.method == "DELETE")
    assert delete.deprecated is True


def test_security_override_inventory() -> None:
    spec, doc = parse(load("security_overrides.yaml"), None)
    oauth = (("oauth",),)
    by_path = {(e.method, e.path): e for e in spec.endpoints}
    assert by_path[("GET", "/inherits")].security == oauth
    assert by_path[("GET", "/inherits")].auth == "required"
    assert by_path[("GET", "/public")].auth == "none"
    assert by_path[("GET", "/optional")].security == ((), ("apiKey",))
    assert by_path[("GET", "/optional")].auth == "optional"
    assert by_path[("GET", "/both")].security == (("apiKey", "oauth"),)
    assert by_path[("GET", "/either")].security == (("oauth",), ("apiKey",))

    get_item = by_path[("GET", "/items/{id}")]
    assert [(p.location, p.name, p.required, p.schema_type) for p in get_item.parameters] == [
        ("path", "id", True, "string"),  # path params always required; 3.1 type list
        ("query", "q", True, "string"),  # operation overrides path-level definition
        ("query", "since", False, "string"),
    ]
    delete_item = by_path[("DELETE", "/items/{id}")]
    assert [(p.name, p.required) for p in delete_item.parameters] == [("id", True), ("q", False)]
    assert any("undefined schemes: legacyToken" in w for w in spec.warnings)
    # YAML specifics: int response codes become string keys; dates stay strings.
    assert "200" in doc["paths"]["/public"]["get"]["responses"]
    assert spec.version == "2026.11.28"
    json.dumps(doc)  # parsed document is JSON-serialisable


def test_warnings_flag_servers_and_unauthenticated_operations() -> None:
    spec, _ = parse(load("target_lab.yaml"), None)
    assert any("never be contacted" in w for w in spec.warnings)
    assert any("2 operation(s) declare no authentication" in w for w in spec.warnings)


def test_parsing_performs_no_network_io(monkeypatch: pytest.MonkeyPatch) -> None:
    def forbid(*_a: object, **_k: object) -> None:
        raise AssertionError("parser attempted network I/O")

    monkeypatch.setattr(socket, "getaddrinfo", forbid)
    monkeypatch.setattr(socket, "create_connection", forbid)
    monkeypatch.setattr(socket.socket, "connect", forbid)
    for name in ("target_lab.yaml", "petstore.json", "security_overrides.yaml"):
        spec, _ = parse(load(name), None)
        assert spec.endpoints


# --- format detection ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("content_type", "head", "expected"),
    [
        ("application/json", "openapi: 3", "json"),
        ("application/vnd.oai.openapi+json; charset=utf-8", "", "json"),
        ("application/yaml", "{", "yaml"),
        ("text/x-yaml", "", "yaml"),
        (None, '  {"openapi"', "json"),
        (None, "openapi: 3.0.0", "yaml"),
        ("application/octet-stream", "openapi: 3.0.0", "yaml"),
    ],
)
def test_detect_format(content_type: str | None, head: str, expected: str) -> None:
    assert detect_format(content_type, head) == expected


# --- rejection of hostile or invalid documents ---------------------------------------------


def reject(
    raw: bytes | str, content_type: str | None = None, limits: Limits | None = None
) -> SpecError:
    data = raw.encode() if isinstance(raw, str) else raw
    with pytest.raises(SpecError) as excinfo:
        parse(data, content_type, limits or Limits())
    return excinfo.value


def test_yaml_alias_bomb_rejected_quickly() -> None:
    lines = ['a: &a ["lol","lol","lol","lol","lol","lol","lol","lol","lol"]']
    prev = "a"
    for name in "bcdefghi":
        lines.append(f"{name}: &{name} [" + ",".join([f"*{prev}"] * 9) + "]")
        prev = name
    started = time.perf_counter()
    err = reject("\n".join(lines))
    # Classic 9x9 bomb uses 72 aliases (< cap of 100); the node limit stops the expansion.
    assert err.summary in (
        "YAML uses too many aliases (possible alias bomb).",
        "Document has too many nodes.",
    )
    assert time.perf_counter() - started < 2


def test_yaml_alias_cap_enforced() -> None:
    aliases = ", ".join(["*x"] * 101)
    err = reject(f"x: &x 1\ny: [{aliases}]\n")
    assert err.summary == "YAML uses too many aliases (possible alias bomb)."


def test_yaml_alias_expansion_under_alias_cap_still_bounded() -> None:
    """Fewer aliases than the cap, but exponential expansion: node limit must catch it."""
    lines = ['a: &a ["x","x","x","x","x","x","x","x"]']
    prev = "a"
    for name in "bcdefg":
        lines.append(f"{name}: &{name} [" + ",".join([f"*{prev}"] * 8) + "]")
        prev = name
    err = reject("\n".join(lines), limits=Limits(max_yaml_aliases=100, max_nodes=50_000))
    assert "too many nodes" in err.summary


@pytest.mark.parametrize("fmt", ["json", "yaml"])
def test_deep_nesting_rejected_without_recursion_error(fmt: str) -> None:
    depth = 100_000
    raw = (
        "[" * depth + "]" * depth
        if fmt == "json"
        else "a:\n" + "".join("  " * i + "- \n" for i in range(1, 200))
    )
    err = reject(raw, f"application/{fmt}")
    assert "nesting" in err.summary


@pytest.mark.parametrize(
    "ref",
    [
        "http://169.254.169.254/latest/meta-data/",
        "https://evil.example/schema.json#/Pet",
        "file:///etc/passwd",
        "other.yaml#/components/schemas/Pet",
        "//evil.example/x",
        "",
    ],
)
def test_non_local_refs_rejected(ref: str) -> None:
    doc = {
        "openapi": "3.0.3",
        "info": {"title": "t", "version": "1"},
        "paths": {"/p": {"get": {"parameters": [{"$ref": ref}], "responses": {}}}},
    }
    err = reject(json.dumps(doc), "application/json")
    assert "local references" in err.summary
    assert err.problems == ["Non-local $ref at #/paths/~1p/get/parameters/0"]
    assert "169.254" not in " ".join(err.problems)  # location only, never the value


def test_python_object_tags_rejected() -> None:
    err = reject('openapi: 3.0.0\nx: !!python/object/apply:os.system ["echo pwned"]\n')
    assert "not valid YAML" in err.summary


@pytest.mark.parametrize(
    ("raw", "fragment"),
    [
        (b"\xff\xfe\x00bad", "UTF-8"),
        ("", "empty"),
        ("   \n", "empty"),
        ('{"openapi": "3.0.0",', "not valid JSON"),
        ("openapi: [unclosed", "not valid YAML"),
        ("- just\n- a list\n", "mapping"),
        ('"a string"', "mapping"),
        ('{"swagger": "2.0", "info": {}, "paths": {}}', "Swagger 2.0"),
        ('{"openapi": "4.0.0", "info": {}, "paths": {}}', "3.0.x or 3.1.x"),
        ('{"openapi": 3.0, "info": {}, "paths": {}}', "3.0.x or 3.1.x"),
    ],
)
def test_invalid_documents_rejected(raw: bytes | str, fragment: str) -> None:
    assert fragment in reject(raw).summary


def test_structural_problems_reported_together() -> None:
    doc = {
        "openapi": "3.0.3",
        "info": {"title": ""},
        "paths": {"no-slash": {}, "/ok": {"get": "not an object"}},
    }
    err = reject(json.dumps(doc), "application/json")
    joined = " | ".join(err.problems)
    assert "info.title" in joined
    assert "info.version" in joined
    assert "must start with '/'" in joined
    assert "GET /ok must be an object" in joined


def test_openapi_30_requires_paths_but_31_does_not() -> None:
    assert "paths" in " ".join(
        reject('{"openapi": "3.0.3", "info": {"title": "t", "version": "1"}}').problems
    )
    spec, _ = parse(b'{"openapi": "3.1.0", "info": {"title": "t", "version": "1"}}', None)
    assert spec.endpoints == []


def test_path_and_operation_caps() -> None:
    doc = {
        "openapi": "3.0.3",
        "info": {"title": "t", "version": "1"},
        "paths": {f"/p{i}": {"get": {"responses": {}}} for i in range(11)},
    }
    raw = json.dumps(doc)
    assert "more than 10 paths" in reject(raw, limits=Limits(max_paths=10)).summary
    assert "more than 5 operations" in reject(raw, limits=Limits(max_operations=5)).summary


def test_ref_cycles_terminate() -> None:
    doc = {
        "openapi": "3.0.3",
        "info": {"title": "t", "version": "1"},
        "paths": {"/p": {"get": {"parameters": [{"$ref": "#/components/parameters/A"}]}}},
        "components": {
            "parameters": {
                "A": {"$ref": "#/components/parameters/B"},
                "B": {"$ref": "#/components/parameters/A"},
            }
        },
    }
    spec, _ = parse(json.dumps(doc).encode(), None)
    assert spec.endpoints[0].parameters == ()


def test_dangling_refs_are_tolerated() -> None:
    doc = {
        "openapi": "3.0.3",
        "info": {"title": "t", "version": "1"},
        "paths": {"/p": {"get": {"parameters": [{"$ref": "#/components/parameters/Missing"}]}}},
    }
    spec, _ = parse(json.dumps(doc).encode(), None)
    assert [e.path for e in spec.endpoints] == ["/p"]


def test_long_strings_truncated() -> None:
    doc = {
        "openapi": "3.0.3",
        "info": {"title": "T" * 5000, "version": "1"},
        "servers": [{"url": "http://x/" + "a" * 5000}],
        "paths": {"/p": {"get": {"summary": "s" * 5000, "operationId": "o" * 5000}}},
    }
    spec, _ = parse(json.dumps(doc).encode(), None)
    assert len(spec.title) == 200
    assert len(spec.declared_servers[0]) == 500
    assert len(spec.endpoints[0].summary or "") == 300
    assert len(spec.endpoints[0].operation_id or "") == 200
