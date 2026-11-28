"""Scan execution context: the single path from a check to the target.

Every request a check makes goes through ``ScanContext.send``, which in order:
1. stops if the run was cancelled, timed out, or an earlier request was blocked;
2. takes one unit from the request budget (raises if exhausted - the budget is never
   exceeded, including by logins);
3. sends through SafeHttpClient (allowlist + DNS pinning + no redirects, ADR-003);
4. returns a redacted ``Exchange`` suitable for storing as evidence.
"""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, NoReturn
from urllib.parse import quote

from app.models import Environment, TestIdentity
from app.security.crypto import SecretBox
from app.security.egress import EgressDeniedError, EgressFailureError, SafeHttpClient
from app.security.redaction import REDACTED, redact, redact_text

BODY_EXCERPT_CHARS = 2000
EVIDENCE_HEADERS = ("content-type", "content-length", "www-authenticate", "location")


class StopScanError(Exception):
    """Stop issuing requests. ``reason`` becomes the skip reason of unfinished tests."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class Budget:
    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.used = 0
        self._lock = threading.Lock()

    def take(self) -> None:
        with self._lock:
            if self.used >= self.limit:
                raise StopScanError("budget_exhausted")
            self.used += 1


@dataclass
class Exchange:
    label: str
    identity: str | None
    method: str
    url: str
    status: int | None = None
    error: str | None = None
    content_type: str | None = None
    body_text: str = ""  # full (bounded) decoded body, for analysis only - never stored
    json_body: Any = None
    truncated: bool = False
    headers: dict[str, str] = field(default_factory=dict)  # analysis only - never stored

    def evidence(self) -> dict[str, Any]:
        """Redacted, size-limited record safe to persist and display."""
        auth = f"Bearer {REDACTED} ({self.identity})" if self.identity else "(none)"
        record: dict[str, Any] = {
            "label": self.label,
            "request": {
                "method": self.method,
                "url": redact_text(self.url),
                "authorization": auth,
            },
        }
        if self.error:
            record["error"] = self.error
            return record
        if self.json_body is not None:
            excerpt = json.dumps(redact(self.json_body), indent=2)
        else:
            excerpt = redact_text(self.body_text)
        record["response"] = {
            "status": self.status,
            "content_type": self.content_type,
            "body_excerpt": excerpt[:BODY_EXCERPT_CHARS],
            "truncated": self.truncated or len(excerpt) > BODY_EXCERPT_CHARS,
        }
        return record


@dataclass
class ScanContext:
    http: SafeHttpClient
    environment: Environment
    budget: Budget
    deadline: float
    secret_box: SecretBox
    is_cancelled: Callable[[], bool] = lambda: False
    stopped: str | None = None
    _tokens: dict[str, str] = field(default_factory=dict)
    _token_locks: dict[str, threading.Lock] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def url(self, path_template: str, params: dict[str, str] | None = None) -> str:
        path = path_template
        for name, value in (params or {}).items():
            path = path.replace("{" + name + "}", quote(value, safe=""))
        return self.environment.base_url.rstrip("/") + path

    def _gate(self) -> None:
        if self.stopped:
            raise StopScanError(self.stopped)
        if time.monotonic() >= self.deadline:
            self.stop("run_timeout")
        if self.is_cancelled():
            self.stop("cancelled")
        try:
            self.budget.take()
        except StopScanError as exc:
            self.stop(exc.reason)  # record why the run stopped, for coverage

    def stop(self, reason: str) -> NoReturn:
        with self._lock:
            self.stopped = self.stopped or reason
        raise StopScanError(self.stopped or reason)

    def send(
        self,
        label: str,
        method: str,
        url: str,
        *,
        token: str | None = None,
        identity: str | None = None,
        json_body: Any = None,
    ) -> Exchange:
        self._gate()
        headers = {"Accept": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        exchange = Exchange(label=label, identity=identity, method=method, url=url)
        try:
            resp = self.http.request(method, url, headers=headers, json=json_body)
        except EgressDeniedError as exc:
            # Policy refused the target mid-run (e.g. allowlist changed): stop everything.
            self.stop(f"target_blocked:{exc.reason}")
        except EgressFailureError as exc:
            exchange.error = exc.reason
            return exchange
        exchange.status = resp.status_code
        exchange.headers = resp.headers
        exchange.content_type = resp.headers.get("content-type")
        exchange.truncated = resp.truncated
        exchange.body_text = resp.body.decode("utf-8", errors="replace")
        if (exchange.content_type or "").startswith("application/json") and not resp.truncated:
            try:
                exchange.json_body = json.loads(exchange.body_text)
            except ValueError:
                exchange.json_body = None
        return exchange

    def token_for(self, identity: TestIdentity) -> str:
        """Log in once per identity per run (counts against the budget). The password and the
        login response are never recorded as evidence."""
        key = str(identity.id)
        with self._lock:
            lock = self._token_locks.setdefault(key, threading.Lock())
        with lock:
            if key in self._tokens:
                return self._tokens[key]
            env = self.environment
            if not env.login_path:
                raise StopScanError("environment_has_no_login_path")
            password = self.secret_box.decrypt(identity.secret_ciphertext)
            exchange = self.send(
                "login",
                "POST",
                self.url(env.login_path),
                json_body={"username": identity.username, "password": password},
            )
            del password
            token = (
                exchange.json_body.get(env.token_field)
                if isinstance(exchange.json_body, dict)
                else None
            )
            if exchange.status != 200 or not isinstance(token, str) or not token:
                raise LoginFailedError(identity.label, exchange.status, exchange.error)
            self._tokens[key] = token
            return token


class LoginFailedError(Exception):
    def __init__(self, label: str, status: int | None, error: str | None) -> None:
        detail = f"HTTP {status}" if status is not None else (error or "no response")
        super().__init__(f"login failed for identity '{label}' ({detail})")
        self.label = label
