"""SafeHttpClient against a real local HTTP server.

The server listens on 127.0.0.1. Loopback is blocked in production; these tests use
``allow_loopback=True`` only so a real socket can be exercised, and a stub resolver maps the
allowlisted name ``lab.test`` to it. Every other policy rule stays fully active.
"""

from __future__ import annotations

import gzip
import json
import threading
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import ClassVar

import pytest

from app.security.egress import (
    EgressDeniedError,
    EgressFailureError,
    EgressPolicy,
    EgressSettings,
    SafeHttpClient,
)

ALLOWED = "lab.test"


class Handler(BaseHTTPRequestHandler):
    seen: ClassVar[list[tuple[str, str]]] = []

    def log_message(self, *args: object) -> None:  # keep test output quiet
        pass

    def _send(self, status: int, body: bytes, headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        Handler.seen.append((self.path, self.headers.get("Host", "")))
        if self.path == "/ok":
            self._send(200, json.dumps({"host": self.headers.get("Host")}).encode())
        elif self.path == "/redirect-metadata":
            self._send(302, b"", {"Location": "http://169.254.169.254/latest/meta-data/"})
        elif self.path == "/big":
            self._send(200, b"x" * 300_000)
        elif self.path == "/gzip-bomb":
            self._send(200, gzip.compress(b"\0" * 5_000_000), {"Content-Encoding": "gzip"})
        elif self.path == "/slow":
            time.sleep(1.5)
            self._send(200, b"late")
        else:
            self._send(404, b"nope")


@pytest.fixture(scope="module")
def server() -> Iterator[int]:
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield httpd.server_address[1]
    httpd.shutdown()


class RecordingResolver:
    def __init__(self, *answers: list[str]) -> None:
        self.answers = list(answers)
        self.calls: list[str] = []

    def __call__(self, host: str, port: int) -> list[str]:
        self.calls.append(host)
        return self.answers[min(len(self.calls) - 1, len(self.answers) - 1)]


def client(
    resolver: RecordingResolver, *, loopback: bool = True, **settings: float
) -> SafeHttpClient:
    policy = EgressPolicy(allowed_hosts=frozenset({ALLOWED}), allow_loopback=loopback)
    return SafeHttpClient(policy, resolver, EgressSettings(**settings))  # type: ignore[arg-type]


@pytest.fixture(autouse=True)
def _reset_seen() -> None:
    Handler.seen.clear()


# --- allowed traffic -----------------------------------------------------------------------


def test_request_connects_to_validated_ip_with_original_host_header(server: int) -> None:
    resolver = RecordingResolver(["127.0.0.1"])
    resp = client(resolver).request("GET", f"http://{ALLOWED}:{server}/ok")
    assert resp.status_code == 200
    assert json.loads(resp.body) == {"host": f"{ALLOWED}:{server}"}
    assert resolver.calls == [ALLOWED]


def test_redirect_to_metadata_is_not_followed(server: int) -> None:
    resolver = RecordingResolver(["127.0.0.1"])
    resp = client(resolver).request("GET", f"http://{ALLOWED}:{server}/redirect-metadata")
    assert resp.status_code == 302
    assert resp.headers["location"].startswith("http://169.254.169.254")
    assert [p for p, _ in Handler.seen] == ["/redirect-metadata"]
    assert resolver.calls == [ALLOWED]  # 169.254.169.254 was never resolved or contacted


def test_response_body_is_capped(server: int) -> None:
    resp = client(RecordingResolver(["127.0.0.1"]), max_response_bytes=1000).request(
        "GET", f"http://{ALLOWED}:{server}/big"
    )
    assert len(resp.body) == 1000
    assert resp.truncated is True


def test_decompression_bomb_is_capped(server: int) -> None:
    resp = client(RecordingResolver(["127.0.0.1"]), max_response_bytes=10_000).request(
        "GET", f"http://{ALLOWED}:{server}/gzip-bomb"
    )
    assert len(resp.body) == 10_000
    assert resp.truncated is True


def test_read_timeout_is_enforced(server: int) -> None:
    started = time.perf_counter()
    with pytest.raises(EgressFailureError) as excinfo:
        client(RecordingResolver(["127.0.0.1"]), read_timeout=0.3).request(
            "GET", f"http://{ALLOWED}:{server}/slow"
        )
    assert excinfo.value.reason == "timeout"
    assert time.perf_counter() - started < 1.4


def test_environment_proxy_settings_are_ignored(
    server: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HTTP_PROXY", "http://169.254.169.254:80")
    monkeypatch.setenv("ALL_PROXY", "http://169.254.169.254:80")
    resp = client(RecordingResolver(["127.0.0.1"])).request("GET", f"http://{ALLOWED}:{server}/ok")
    assert resp.status_code == 200


# --- address policy ------------------------------------------------------------------------


@pytest.mark.parametrize(
    "answer",
    [
        ["169.254.169.254"],  # AWS/GCP/Azure metadata
        ["127.0.0.1"],  # loopback (blocked when not in test mode)
        ["0.0.0.0"],  # noqa: S104 - test data, nothing binds to it
        ["100.100.100.200"],  # Alibaba metadata
        ["224.0.0.1"],
        ["255.255.255.255"],
        ["::1"],
        ["fe80::1"],
        ["fd00:ec2::254"],  # AWS IMDS over IPv6
        ["::ffff:169.254.169.254"],  # IPv4-mapped metadata
        ["64:ff9b::a9fe:a9fe"],  # NAT64 form of 169.254.169.254
        ["2002:a9fe:a9fe::1"],  # 6to4 form of 169.254.169.254
        ["10.0.0.5", "169.254.169.254"],  # one bad answer poisons the set
        ["not-an-ip"],
    ],
)
def test_blocked_addresses_refused_before_connecting(server: int, answer: list[str]) -> None:
    with pytest.raises(EgressDeniedError) as excinfo:
        client(RecordingResolver(answer), loopback=False).request(
            "GET", f"http://{ALLOWED}:{server}/ok"
        )
    assert excinfo.value.reason == "address_blocked"
    assert Handler.seen == []


@pytest.mark.parametrize("answer", [["10.1.2.3"], ["172.18.0.4"], ["192.168.1.10"], ["8.8.8.8"]])
def test_private_and_public_addresses_pass_address_policy(answer: list[str]) -> None:
    policy = EgressPolicy(allowed_hosts=frozenset({ALLOWED}))
    assert policy.resolve_checked(ALLOWED, 80, RecordingResolver(answer)) == answer


def test_dns_rebinding_cannot_redirect_a_validated_connection(server: int) -> None:
    """First answer is safe and used for the connection; a later (rebinding) answer pointing at
    metadata is refused on the next fresh connection instead of being connected to."""
    resolver = RecordingResolver(["127.0.0.1"], ["169.254.169.254"])
    first = client(resolver)
    assert first.request("GET", f"http://{ALLOWED}:{server}/ok").status_code == 200
    second = client(resolver)  # new pool => new connection => new resolution
    with pytest.raises(EgressDeniedError):
        second.request("GET", f"http://{ALLOWED}:{server}/ok")
    assert resolver.calls == [ALLOWED, ALLOWED]
    assert len(Handler.seen) == 1


def test_dns_failure_is_reported() -> None:
    def failing(host: str, port: int) -> list[str]:
        raise OSError("NXDOMAIN")

    policy = EgressPolicy(allowed_hosts=frozenset({ALLOWED}))
    with pytest.raises(EgressFailureError) as excinfo:
        SafeHttpClient(policy, failing).request("GET", f"http://{ALLOWED}/")
    assert excinfo.value.reason == "dns_failed"


# --- URL policy (checked before any resolution) --------------------------------------------


@pytest.mark.parametrize(
    ("url", "reason"),
    [
        ("http://evil.example/", "host_not_allowlisted"),
        ("http://lab.test.evil.example/", "host_not_allowlisted"),
        ("http://169.254.169.254/latest/meta-data/", "host_not_allowlisted"),
        ("http://127.0.0.1:8000/", "host_not_allowlisted"),
        ("http://[::1]/", "host_not_allowlisted"),
        ("http://user:pass@lab.test/", "userinfo_not_allowed"),
        ("ftp://lab.test/", "scheme_not_allowed"),
        ("file:///etc/passwd", "scheme_not_allowed"),
        ("gopher://lab.test/", "scheme_not_allowed"),
        ("http://", "host_not_allowlisted"),
    ],
)
def test_url_policy(url: str, reason: str) -> None:
    resolver = RecordingResolver(["127.0.0.1"])
    with pytest.raises(EgressDeniedError) as excinfo:
        client(resolver).request("GET", url)
    assert excinfo.value.reason == reason
    assert resolver.calls == []


def test_allowlist_match_is_exact_and_case_insensitive(server: int) -> None:
    resolver = RecordingResolver(["127.0.0.1"])
    assert client(resolver).request("GET", f"http://LAB.TEST:{server}/ok").status_code == 200
