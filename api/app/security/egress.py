"""Outbound HTTP for scan traffic (threat model T1, T2, T13).

``SafeHttpClient`` is the ONLY component allowed to send requests to scan targets. It
enforces, on every request:

1. URL policy - http/https only, no userinfo, host must be an exact entry of the
   operator-configured allowlist (``APISHIELD_TARGET_HOST_ALLOWLIST``). IP literals never
   match because the allowlist holds hostnames only.
2. Address policy - the host is resolved once per connection; every returned address must
   be outside the blocked ranges (loopback, link-local incl. cloud metadata, multicast,
   unspecified/reserved, NAT64/IPv4-mapped forms of those). If any address is blocked, the
   connection is refused.
3. IP pinning - the TCP connection is made to the address that was just validated, so a
   second DNS answer (DNS rebinding) can never redirect it. TLS still verifies the original
   hostname (httpcore passes it as SNI/server_hostname).
4. No redirects, no proxies from the environment, bounded timeouts, bounded response size.

Private (RFC 1918) addresses are permitted because the bundled target lab lives on a
private Docker network; the hostname allowlist is what authorises a target.
"""

from __future__ import annotations

import ipaddress
import socket
import ssl
import time
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from typing import Any

import httpcore
import httpx

Resolver = Callable[[str, int], list[str]]
IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

BLOCKED_NETWORKS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = tuple(
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8",  # "this network" / unspecified
        "127.0.0.0/8",  # loopback (the API container itself)
        "169.254.0.0/16",  # link-local, incl. 169.254.169.254 cloud metadata
        "100.100.100.200/32",  # Alibaba Cloud metadata
        "192.0.0.0/24",  # IETF protocol assignments (incl. 192.0.0.192 metadata on some clouds)
        "224.0.0.0/4",  # multicast
        "240.0.0.0/4",  # reserved, incl. broadcast
        "::/128",  # unspecified
        "::1/128",  # loopback
        "fe80::/10",  # link-local
        "fd00:ec2::/32",  # AWS IMDS IPv6 (fd00:ec2::254)
        "ff00::/8",  # multicast
        "64:ff9b::/96",  # NAT64: can address any IPv4, including metadata
        "2002::/16",  # 6to4: embeds arbitrary IPv4
    )
)
LOOPBACK_NETWORKS = (ipaddress.ip_network("127.0.0.0/8"), ipaddress.ip_network("::1/128"))

USER_AGENT = "APIShield/0.3 (authorised security testing)"


class EgressError(Exception):
    """Base class. ``reason`` is a stable code safe to store and show."""

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason


class EgressDeniedError(EgressError):
    """Blocked by policy; nothing was sent."""


class EgressFailureError(EgressError):
    """Allowed, but the request did not complete (DNS, connect, timeout, protocol)."""


def system_resolver(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    seen: dict[str, None] = {}
    for info in infos:
        seen.setdefault(str(info[4][0]), None)
    return list(seen)


@dataclass(frozen=True)
class EgressPolicy:
    allowed_hosts: frozenset[str]
    allow_loopback: bool = False  # tests only; never configurable from the environment

    def check_url(self, url: httpx.URL) -> None:
        if url.scheme not in ("http", "https"):
            raise EgressDeniedError("scheme_not_allowed", "Only http and https targets are allowed")
        if url.userinfo:
            raise EgressDeniedError("userinfo_not_allowed", "Credentials in URLs are not allowed")
        host = (url.host or "").lower().rstrip(".")
        if host not in self.allowed_hosts:
            raise EgressDeniedError("host_not_allowlisted", "Target host is not on the allowlist")

    def is_blocked(self, address: str) -> bool:
        try:
            ip: IPAddress = ipaddress.ip_address(address.split("%", 1)[0])
        except ValueError:
            return True
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        if self.allow_loopback and any(ip in n for n in LOOPBACK_NETWORKS):
            return False
        return any(ip.version == n.version and ip in n for n in BLOCKED_NETWORKS)

    def resolve_checked(self, host: str, port: int, resolver: Resolver) -> list[str]:
        if host.lower().rstrip(".") not in self.allowed_hosts:
            raise EgressDeniedError("host_not_allowlisted", "Target host is not on the allowlist")
        try:
            addresses = resolver(host, port)
        except OSError:
            raise EgressFailureError("dns_failed", "Target host could not be resolved") from None
        if not addresses:
            raise EgressFailureError("dns_failed", "Target host could not be resolved")
        if any(self.is_blocked(a) for a in addresses):
            raise EgressDeniedError(
                "address_blocked",
                "Target host resolves to a blocked address (loopback, link-local, metadata, "
                "multicast or reserved)",
            )
        return addresses


class PinnedNetworkBackend(httpcore.NetworkBackend):
    """Resolves and validates at connect time, then connects to the validated IP."""

    def __init__(self, policy: EgressPolicy, resolver: Resolver) -> None:
        self._policy = policy
        self._resolver = resolver
        self._inner = httpcore.SyncBackend()

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.NetworkStream:
        address = self._policy.resolve_checked(host, port, self._resolver)[0]
        return self._inner.connect_tcp(address, port, timeout, local_address, socket_options)

    def connect_unix_socket(self, *args: Any, **kwargs: Any) -> httpcore.NetworkStream:
        raise EgressDeniedError("unix_socket_not_allowed", "Unix sockets are not allowed")

    def sleep(self, seconds: float) -> None:
        self._inner.sleep(seconds)


class _ResponseStream(httpx.SyncByteStream):
    def __init__(self, stream: Iterable[bytes]) -> None:
        self._stream = stream

    def __iter__(self) -> Iterator[bytes]:
        yield from self._stream

    def close(self) -> None:
        close = getattr(self._stream, "close", None)
        if close is not None:
            close()


class SafeTransport(httpx.BaseTransport):
    def __init__(self, policy: EgressPolicy, resolver: Resolver, max_connections: int) -> None:
        self._policy = policy
        self._pool = httpcore.ConnectionPool(
            ssl_context=ssl.create_default_context(),
            max_connections=max_connections,
            retries=0,
            network_backend=PinnedNetworkBackend(policy, resolver),
        )

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        self._policy.check_url(request.url)
        core_request = httpcore.Request(
            method=request.method,
            url=httpcore.URL(
                scheme=request.url.raw_scheme,
                host=request.url.raw_host,
                port=request.url.port,
                target=request.url.raw_path,
            ),
            headers=request.headers.raw,
            content=request.stream,
            extensions=request.extensions,
        )
        try:
            response = self._pool.handle_request(core_request)
        except EgressError:
            raise
        except httpcore.TimeoutException:
            raise EgressFailureError("timeout", "Target did not respond in time") from None
        except httpcore.ConnectError:
            raise EgressFailureError("connect_failed", "Could not connect to target") from None
        except httpcore.ProtocolError:
            raise EgressFailureError(
                "protocol_error", "Target sent an invalid HTTP response"
            ) from None
        except httpcore.NetworkError:
            raise EgressFailureError("network_error", "Network error talking to target") from None
        return httpx.Response(
            status_code=response.status,
            headers=response.headers,
            stream=_ResponseStream(response.stream),  # type: ignore[arg-type]
            extensions=response.extensions,
        )

    def close(self) -> None:
        self._pool.close()


@dataclass(frozen=True)
class SafeResponse:
    status_code: int
    headers: dict[str, str]
    body: bytes
    truncated: bool
    elapsed_ms: int


@dataclass
class EgressSettings:
    connect_timeout: float = 3.0
    read_timeout: float = 5.0
    max_response_bytes: int = 1_000_000
    max_connections: int = 4


class SafeHttpClient:
    def __init__(
        self,
        policy: EgressPolicy,
        resolver: Resolver | None = None,
        settings: EgressSettings | None = None,
    ) -> None:
        self.policy = policy
        self.settings = settings or EgressSettings()
        s = self.settings
        self._client = httpx.Client(
            transport=SafeTransport(policy, resolver or system_resolver, s.max_connections),
            follow_redirects=False,
            trust_env=False,  # ignore HTTP(S)_PROXY / NO_PROXY / netrc from the environment
            timeout=httpx.Timeout(
                connect=s.connect_timeout,
                read=s.read_timeout,
                write=s.read_timeout,
                pool=s.connect_timeout,
            ),
            headers={"User-Agent": USER_AGENT},
        )

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        json: Any = None,
        content: bytes | None = None,
    ) -> SafeResponse:
        try:
            parsed = httpx.URL(url)
        except httpx.InvalidURL:
            raise EgressDeniedError("invalid_url", "Target URL is not valid") from None
        self.policy.check_url(parsed)  # fail fast, before building the request
        started = time.perf_counter()
        try:
            with self._client.stream(
                method, parsed, headers=headers, json=json, content=content
            ) as resp:
                body = bytearray()
                truncated = False
                # iter_bytes decodes gzip/deflate; the cap applies to decoded bytes, so a
                # compression bomb is bounded too.
                for chunk in resp.iter_bytes():
                    room = self.settings.max_response_bytes - len(body)
                    if len(chunk) > room:
                        body.extend(chunk[:room])
                        truncated = True
                        break
                    body.extend(chunk)
                return SafeResponse(
                    status_code=resp.status_code,
                    headers={k.lower(): v for k, v in resp.headers.items()},
                    body=bytes(body),
                    truncated=truncated,
                    elapsed_ms=round((time.perf_counter() - started) * 1000),
                )
        except EgressError:
            raise
        except httpx.TimeoutException:
            raise EgressFailureError("timeout", "Target did not respond in time") from None
        except httpx.HTTPError:
            raise EgressFailureError("network_error", "Request to target failed") from None

    def close(self) -> None:
        self._client.close()
