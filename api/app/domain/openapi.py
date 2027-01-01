"""Safe OpenAPI 3.x parsing and endpoint inventory extraction.

Everything here treats the document as hostile input (threat model T2, T12):

* size is capped by the caller before bytes reach this module;
* JSON nesting depth is checked with a linear pre-scan, before ``json.loads`` can recurse;
* YAML is loaded with a SafeLoader subclass that caps aliases (billion laughs), nesting
  depth and node count, never constructs Python objects, and keeps timestamps as strings;
* only local ``#/...`` references are allowed; remote or relative-file ``$ref`` values are
  rejected, so nothing in a document can make the server fetch anything;
* ``servers`` URLs are recorded as display metadata and never used to build requests.

This module performs no I/O.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any, Literal

import yaml
from yaml.events import AliasEvent
from yaml.nodes import Node

HTTP_METHODS = ("get", "put", "post", "delete", "patch", "head", "options", "trace")
PARAM_LOCATIONS = frozenset({"path", "query", "header", "cookie"})

Format = Literal["json", "yaml"]
AuthRequirement = Literal["required", "optional", "none"]


@dataclass(frozen=True)
class Limits:
    max_depth: int = 64
    max_yaml_aliases: int = 100
    max_nodes: int = 250_000
    max_paths: int = 2_000
    max_operations: int = 5_000
    max_ref_hops: int = 32


DEFAULT_LIMITS = Limits()


class SpecError(ValueError):
    """Document rejected. ``problems`` are safe to show to the uploader: they name
    locations and rules, and never echo document values."""

    def __init__(self, summary: str, problems: list[str] | None = None) -> None:
        super().__init__(summary)
        self.summary = summary
        self.problems = problems or []


# --- loading -------------------------------------------------------------------------------


def _json_depth_ok(text: str, max_depth: int) -> bool:
    """Linear scan of bracket depth outside strings. Runs before json.loads so a deeply
    nested document cannot trigger recursion inside the parser."""
    depth = 0
    in_string = escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
        elif ch == '"':
            in_string = True
        elif ch in "[{":
            depth += 1
            if depth > max_depth:
                return False
        elif ch in "]}":
            depth -= 1
    return True


def _make_yaml_loader(limits: Limits) -> type[yaml.SafeLoader]:
    class LimitedSafeLoader(yaml.SafeLoader):
        def __init__(self, stream: str) -> None:
            super().__init__(stream)
            self._aliases = 0
            self._nodes = 0
            self._depth = 0

        def compose_node(self, parent: Node | None, index: Node | int | None) -> Node:
            if self.check_event(AliasEvent):
                self._aliases += 1
                if self._aliases > limits.max_yaml_aliases:
                    raise SpecError("YAML uses too many aliases (possible alias bomb).")
            self._nodes += 1
            if self._nodes > limits.max_nodes:
                raise SpecError("Document has too many nodes.")
            self._depth += 1
            if self._depth > limits.max_depth:
                raise SpecError(f"Document nesting exceeds {limits.max_depth} levels.")
            try:
                return super().compose_node(parent, index)
            finally:
                self._depth -= 1

    # Keep timestamps as plain strings so the parsed document stays JSON-serialisable.
    LimitedSafeLoader.yaml_implicit_resolvers = {
        first: [(tag, rx) for tag, rx in resolvers if tag != "tag:yaml.org,2002:timestamp"]
        for first, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
    }
    return LimitedSafeLoader


def detect_format(content_type: str | None, text: str) -> Format:
    ct = (content_type or "").split(";")[0].strip().lower()
    if ct.endswith("json"):
        return "json"
    if "yaml" in ct:
        return "yaml"
    return "json" if text.lstrip().startswith(("{", "[")) else "yaml"


def load_document(raw: bytes, fmt: Format, limits: Limits = DEFAULT_LIMITS) -> dict[str, Any]:
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise SpecError("Document is not valid UTF-8.") from None
    if "\x00" in text:
        raise SpecError("Document contains NUL characters.")
    if not text.strip():
        raise SpecError("Document is empty.")

    if fmt == "json":
        if not _json_depth_ok(text, limits.max_depth):
            raise SpecError(f"Document nesting exceeds {limits.max_depth} levels.")
        try:
            data = json.loads(text)
        except (json.JSONDecodeError, RecursionError) as exc:
            line = getattr(exc, "lineno", None)
            where = f" (line {line})" if line else ""
            raise SpecError(f"Document is not valid JSON{where}.") from None
    else:
        loader = _make_yaml_loader(limits)(text)
        try:
            data = loader.get_single_data()
        except SpecError:
            raise
        except yaml.MarkedYAMLError as exc:
            mark = exc.problem_mark
            where = f" (line {mark.line + 1})" if mark is not None else ""
            raise SpecError(f"Document is not valid YAML{where}.") from None
        except (yaml.YAMLError, RecursionError):
            raise SpecError("Document is not valid YAML.") from None
        finally:
            loader.dispose()

    if not isinstance(data, dict):
        raise SpecError("Document must be an OpenAPI object (a mapping at the top level).")
    normalised = _normalise_keys(data, limits)
    if not isinstance(normalised, dict):  # pragma: no cover - top level checked above
        raise SpecError("Document must be an OpenAPI object (a mapping at the top level).")
    return normalised


def _normalise_keys(value: Any, limits: Limits) -> Any:
    """Iteratively stringify mapping keys (YAML allows ``200:`` as an int key) and count
    nodes, without recursion."""
    root: list[Any] = [value]
    stack: list[tuple[Any, Any, Any]] = [(root, 0, value)]
    nodes = 0
    while stack:
        parent, key, node = stack.pop()
        nodes += 1
        if nodes > limits.max_nodes:
            raise SpecError("Document has too many nodes.")
        if isinstance(node, dict):
            new: dict[str, Any] = {}
            for k, v in node.items():
                if isinstance(k, str):
                    skey = k
                    if "\x00" in k:  # e.g. a JSON "\u0000" escape in a key
                        raise SpecError("Document contains NUL characters.")
                else:  # YAML allows non-string keys, e.g. `200:` or `true:`
                    skey = str(k).lower() if isinstance(k, bool) else str(k)
                new[skey] = v
                stack.append((new, skey, v))
            parent[key] = new
        elif isinstance(node, list):
            new_list = list(node)
            for i, v in enumerate(new_list):
                stack.append((new_list, i, v))
            parent[key] = new_list
        elif isinstance(node, str) and "\x00" in node:  # JSON "\u0000" escapes
            raise SpecError("Document contains NUL characters.")
        elif isinstance(node, float) and node != node:  # NaN cannot round-trip through JSON
            parent[key] = None
    return root[0]


# --- validation ----------------------------------------------------------------------------


def _walk(value: Any, pointer: str = "#") -> Iterator[tuple[str, Any]]:
    stack: list[tuple[str, Any]] = [(pointer, value)]
    while stack:
        ptr, node = stack.pop()
        yield ptr, node
        if isinstance(node, dict):
            for k, v in node.items():
                stack.append((f"{ptr}/{_escape(k)}", v))
        elif isinstance(node, list):
            for i, v in enumerate(node):
                stack.append((f"{ptr}/{i}", v))


def _escape(token: str) -> str:
    return token.replace("~", "~0").replace("/", "~1")


def _unescape(token: str) -> str:
    return token.replace("~1", "/").replace("~0", "~")


def check_references(doc: dict[str, Any]) -> None:
    """Reject any $ref that is not a local JSON pointer. Remote ('http://...') and file
    ('other.yaml#/x') references are SSRF / local-file vectors, so none are followed."""
    bad: list[str] = []
    for ptr, node in _walk(doc):
        if isinstance(node, dict) and "$ref" in node:
            ref = node["$ref"]
            if not isinstance(ref, str) or not ref.startswith("#/"):
                bad.append(ptr)
    if bad:
        shown = ", ".join(sorted(bad)[:5])
        more = f" (and {len(bad) - 5} more)" if len(bad) > 5 else ""
        raise SpecError(
            "Only local references ('#/...') are allowed; external or remote $ref found.",
            [f"Non-local $ref at {shown}{more}"],
        )


def validate_structure(doc: dict[str, Any], limits: Limits = DEFAULT_LIMITS) -> None:
    """Structural checks for the parts of OpenAPI 3.x the inventory depends on. This is not
    full JSON-Schema validation of the specification (see docs/limitations.md)."""
    problems: list[str] = []
    version = doc.get("openapi")
    if "swagger" in doc:
        raise SpecError("Swagger 2.0 is not supported; convert the document to OpenAPI 3.x.")
    if not isinstance(version, str) or not re.fullmatch(r"3\.[01]\.\d+", version):
        raise SpecError("Field 'openapi' must be a 3.0.x or 3.1.x version string.")

    info = doc.get("info")
    if not isinstance(info, dict):
        problems.append("'info' must be an object.")
    else:
        if not isinstance(info.get("title"), str) or not info["title"].strip():
            problems.append("'info.title' must be a non-empty string.")
        if not isinstance(info.get("version"), str | int | float):
            problems.append("'info.version' is required.")

    paths = doc.get("paths", {} if version.startswith("3.1") else None)
    if not isinstance(paths, dict):
        problems.append("'paths' must be an object.")
        paths = {}
    if len(paths) > limits.max_paths:
        raise SpecError(f"Document declares more than {limits.max_paths} paths.")

    operations = 0
    for path, item in paths.items():
        if not path.startswith("/"):
            problems.append(f"Path at #/paths/{_escape(path)[:80]} must start with '/'.")
            continue
        if not isinstance(item, dict):
            problems.append(f"Path item #/paths/{_escape(path)[:80]} must be an object.")
            continue
        for method in HTTP_METHODS:
            if method in item:
                operations += 1
                if not isinstance(item[method], dict):
                    problems.append(f"Operation {method.upper()} {path[:80]} must be an object.")
    if operations > limits.max_operations:
        raise SpecError(f"Document declares more than {limits.max_operations} operations.")

    for key in ("security",):
        if key in doc and not isinstance(doc[key], list):
            problems.append("Top-level 'security' must be an array.")
    if problems:
        raise SpecError("Document is not a valid OpenAPI 3.x description.", problems[:20])


# --- inventory -----------------------------------------------------------------------------


@dataclass(frozen=True)
class Parameter:
    name: str
    location: str
    required: bool
    schema_type: str | None


@dataclass(frozen=True)
class Endpoint:
    method: str
    path: str
    operation_id: str | None
    summary: str | None
    tags: tuple[str, ...]
    parameters: tuple[Parameter, ...]
    request_content_types: tuple[str, ...]
    security: tuple[tuple[str, ...], ...]
    auth: AuthRequirement
    deprecated: bool


@dataclass
class ParsedSpec:
    format: Format
    openapi_version: str
    title: str
    version: str
    declared_servers: list[str]
    security_schemes: dict[str, str]
    endpoints: list[Endpoint]
    warnings: list[str] = field(default_factory=list)


def _resolve(doc: dict[str, Any], value: Any, limits: Limits) -> Any:
    """Follow local $ref chains with a hop limit (cycles terminate). Unresolvable refs
    return None rather than raising: the inventory records what it can."""
    hops = 0
    while isinstance(value, dict) and "$ref" in value:
        hops += 1
        if hops > limits.max_ref_hops:
            return None
        node: Any = doc
        for token in value["$ref"][2:].split("/"):
            token = _unescape(token)
            if isinstance(node, dict) and token in node:
                node = node[token]
            elif isinstance(node, list) and token.isdigit() and int(token) < len(node):
                node = node[int(token)]
            else:
                return None
        value = node
    return value


def _text(value: Any, limit: int) -> str | None:
    return value[:limit] if isinstance(value, str) and value else None


def _parameters(doc: dict[str, Any], raw: Any, limits: Limits) -> dict[tuple[str, str], Parameter]:
    out: dict[tuple[str, str], Parameter] = {}
    if not isinstance(raw, list):
        return out
    for item in raw:
        param = _resolve(doc, item, limits)
        if not isinstance(param, dict):
            continue
        name, location = param.get("name"), param.get("in")
        if not isinstance(name, str) or location not in PARAM_LOCATIONS:
            continue
        schema = _resolve(doc, param.get("schema"), limits)
        schema_type = schema.get("type") if isinstance(schema, dict) else None
        if isinstance(schema_type, list):  # OpenAPI 3.1 allows ["string", "null"]
            schema_type = next((t for t in schema_type if t != "null"), None)
        out[(name, location)] = Parameter(
            name=name[:200],
            location=location,
            required=location == "path" or param.get("required") is True,
            schema_type=schema_type if isinstance(schema_type, str) else None,
        )
    return out


def _security(raw: Any) -> tuple[tuple[tuple[str, ...], ...], AuthRequirement]:
    """Security requirement objects are OR-ed; schemes inside one object are AND-ed. An
    empty object ``{}`` means 'no auth' is an acceptable alternative."""
    if not isinstance(raw, list) or not raw:
        return (), "none"
    sets = tuple(tuple(sorted(str(k) for k in req)) for req in raw if isinstance(req, dict))
    if not sets:
        return (), "none"
    return sets, "optional" if any(len(s) == 0 for s in sets) else "required"


def extract_inventory(
    doc: dict[str, Any], fmt: Format, limits: Limits = DEFAULT_LIMITS
) -> ParsedSpec:
    info = doc.get("info", {})
    components = doc.get("components") if isinstance(doc.get("components"), dict) else {}
    schemes_raw = components.get("securitySchemes") if isinstance(components, dict) else None
    security_schemes: dict[str, str] = {}
    if isinstance(schemes_raw, dict):
        for name, scheme in schemes_raw.items():
            resolved = _resolve(doc, scheme, limits)
            kind = resolved.get("type") if isinstance(resolved, dict) else None
            security_schemes[name[:100]] = kind if isinstance(kind, str) else "unknown"

    servers: list[str] = []
    for server in doc.get("servers") or []:
        if isinstance(server, dict) and isinstance(server.get("url"), str):
            servers.append(server["url"][:500])

    global_security = doc.get("security")
    endpoints: list[Endpoint] = []
    unknown_schemes: set[str] = set()
    for path in sorted(doc.get("paths") or {}):
        item = _resolve(doc, doc["paths"][path], limits)
        if not isinstance(item, dict):
            continue
        path_params = _parameters(doc, item.get("parameters"), limits)
        for method in HTTP_METHODS:
            op = item.get(method)
            if not isinstance(op, dict):
                continue
            params = {**path_params, **_parameters(doc, op.get("parameters"), limits)}
            body = _resolve(doc, op.get("requestBody"), limits)
            content = body.get("content") if isinstance(body, dict) else None
            security, auth = _security(op.get("security", global_security))
            unknown_schemes.update(s for req in security for s in req if s not in security_schemes)
            raw_tags = op.get("tags")
            tags: list[Any] = raw_tags if isinstance(raw_tags, list) else []
            endpoints.append(
                Endpoint(
                    method=method.upper(),
                    path=path,
                    operation_id=_text(op.get("operationId"), 200),
                    summary=_text(op.get("summary"), 300),
                    tags=tuple(str(t)[:100] for t in tags if isinstance(t, str)),
                    parameters=tuple(sorted(params.values(), key=lambda p: (p.location, p.name))),
                    request_content_types=tuple(
                        sorted(str(k)[:100] for k in content) if isinstance(content, dict) else ()
                    ),
                    security=security,
                    auth=auth,
                    deprecated=op.get("deprecated") is True,
                )
            )

    warnings: list[str] = []
    if servers:
        warnings.append(
            f"{len(servers)} server URL(s) declared in the document were recorded but will "
            "never be contacted. Scans only target registered environments."
        )
    unauthenticated = sum(1 for e in endpoints if e.auth == "none")
    if unauthenticated:
        warnings.append(f"{unauthenticated} operation(s) declare no authentication requirement.")
    if unknown_schemes:
        warnings.append(
            "Security requirements reference undefined schemes: "
            + ", ".join(sorted(unknown_schemes)[:10])
        )

    return ParsedSpec(
        format=fmt,
        openapi_version=str(doc["openapi"]),
        title=str(info.get("title", "")).strip()[:200],
        version=str(info.get("version", ""))[:100],
        declared_servers=servers[:50],
        security_schemes=security_schemes,
        endpoints=endpoints,
        warnings=warnings,
    )


def parse(
    raw: bytes, content_type: str | None, limits: Limits = DEFAULT_LIMITS
) -> tuple[ParsedSpec, dict[str, Any]]:
    """Full pipeline: decode -> load with limits -> reference policy -> structure -> inventory."""
    fmt = detect_format(content_type, raw[:64].decode("utf-8-sig", errors="ignore"))
    doc = load_document(raw, fmt, limits)
    check_references(doc)
    validate_structure(doc, limits)
    return extract_inventory(doc, fmt, limits), doc
