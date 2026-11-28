"""Environment-based configuration.

Settings are validated once at startup. Invalid configuration stops the process with an
error that names the offending variables but never echoes their values, because
pydantic's default error text includes the raw input (which may be a secret).
"""

from __future__ import annotations

import re
from enum import StrEnum
from functools import lru_cache
from typing import Annotated, Literal

from pydantic import Field, SecretStr, ValidationError, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

_HOSTNAME = re.compile(
    r"(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*"
)
_IPV4ISH = re.compile(r"[0-9.]+")
_PLACEHOLDER_MARKERS = ("change-me", "changeme", "replace-me", "example", "secret-key")


class AppEnv(StrEnum):
    DEVELOPMENT = "development"
    TEST = "test"
    PRODUCTION = "production"


class ConfigError(RuntimeError):
    """Raised when configuration is invalid. Message never contains input values."""


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="APISHIELD_",
        env_file=None,
        extra="ignore",
        frozen=True,
    )

    app_env: AppEnv = AppEnv.DEVELOPMENT
    database_url: SecretStr
    secret_key: SecretStr = Field(min_length=32)
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    session_cookie_secure: bool = True
    db_connect_timeout_seconds: int = Field(default=3, ge=1, le=30)

    # Sessions (ADR-002)
    session_idle_minutes: int = Field(default=30, ge=5, le=24 * 60)
    session_absolute_hours: int = Field(default=8, ge=1, le=72)
    # Browser origins allowed to make state-changing requests (checked against Origin header).
    allowed_origins: Annotated[list[str], NoDecode] = [
        "http://127.0.0.1:8080",
        "http://localhost:8080",
        "http://127.0.0.1:5173",
        "http://localhost:5173",
    ]
    login_attempts_per_minute: int = Field(default=5, ge=1, le=100)

    # OpenAPI import (threat model T12). Hard ceiling 10 MB; nginx allows 3 MB.
    max_spec_bytes: int = Field(default=2_000_000, ge=10_000, le=10_000_000)

    # Scan targets (threat model T1/T2). Hostnames only; exact match. Set by the operator in
    # the environment and never editable through the UI or API.
    target_host_allowlist: Annotated[list[str], NoDecode] = ["target-lab"]
    egress_connect_timeout_seconds: float = Field(default=3.0, gt=0, le=30)
    egress_read_timeout_seconds: float = Field(default=5.0, gt=0, le=60)
    egress_max_response_bytes: int = Field(default=1_000_000, ge=1_000, le=10_000_000)

    # Scans (threat model T13). The budget is a hard ceiling on requests to the target,
    # including logins; a run may ask for less, never more.
    scan_max_request_budget: int = Field(default=500, ge=10, le=5_000)
    scan_default_request_budget: int = Field(default=100, ge=1, le=5_000)
    scan_max_concurrency: int = Field(default=4, ge=1, le=16)
    scan_run_timeout_seconds: int = Field(default=300, ge=10, le=3_600)
    scan_worker_enabled: bool = True
    scan_worker_poll_seconds: float = Field(default=1.0, gt=0, le=60)

    @field_validator("target_host_allowlist", mode="before")
    @classmethod
    def _split_hosts(cls, value: object) -> object:
        if isinstance(value, str):
            return [v.strip() for v in value.split(",") if v.strip()]
        return value

    @field_validator("target_host_allowlist")
    @classmethod
    def _valid_hosts(cls, value: list[str]) -> list[str]:
        out = []
        for host in value:
            h = host.strip().lower().rstrip(".")
            if not _HOSTNAME.fullmatch(h):
                raise ValueError("entries must be plain hostnames (no scheme, port, path or *)")
            if _IPV4ISH.fullmatch(h):
                raise ValueError("entries must be hostnames, not IP addresses")
            if h in ("localhost", "metadata", "metadata.google.internal"):
                raise ValueError(f"'{h}' may not be allowlisted")
            out.append(h)
        return out

    @field_validator("allowed_origins", mode="before")
    @classmethod
    def _split_origins(cls, value: object) -> object:
        if isinstance(value, str):
            return [v.strip() for v in value.split(",") if v.strip()]
        return value

    @field_validator("allowed_origins")
    @classmethod
    def _valid_origins(cls, value: list[str]) -> list[str]:
        for origin in value:
            if origin == "*" or not origin.startswith(("http://", "https://")):
                raise ValueError("each origin must be an explicit http(s)://host[:port]")
            if origin.endswith("/") or origin.count("/") > 2:
                raise ValueError("origins must not include a path or trailing slash")
        return value

    @field_validator("database_url")
    @classmethod
    def _postgres_only(cls, value: SecretStr) -> SecretStr:
        if not value.get_secret_value().startswith("postgresql+psycopg://"):
            raise ValueError("must use the postgresql+psycopg:// scheme")
        return value

    @field_validator("secret_key")
    @classmethod
    def _not_placeholder(cls, value: SecretStr) -> SecretStr:
        raw = value.get_secret_value().lower()
        if any(marker in raw for marker in _PLACEHOLDER_MARKERS):
            raise ValueError("looks like a placeholder; generate a random value")
        if len(set(raw)) < 10:
            raise ValueError("has too little variety to be a random secret")
        return value

    @model_validator(mode="after")
    def _budget_defaults(self) -> Settings:
        if self.scan_default_request_budget > self.scan_max_request_budget:
            raise ValueError("scan_default_request_budget must not exceed scan_max_request_budget")
        return self

    @model_validator(mode="after")
    def _production_rules(self) -> Settings:
        if self.app_env is AppEnv.PRODUCTION:
            if not self.session_cookie_secure:
                raise ValueError("session_cookie_secure must be true in production")
            if self.log_level == "DEBUG":
                raise ValueError("log_level DEBUG is not allowed in production")
            if any(not o.startswith("https://") for o in self.allowed_origins):
                raise ValueError("allowed_origins must all be https:// in production")
        return self


def load_settings() -> Settings:
    try:
        return Settings()  # values come from the environment
    except ValidationError as exc:
        problems = []
        for err in exc.errors(include_input=False, include_url=False):
            field = ".".join(str(p) for p in err["loc"]) or "settings"
            env_name = f"APISHIELD_{field.upper()}" if err["loc"] else field
            problems.append(f"{env_name}: {err['msg']}")
        raise ConfigError("Invalid configuration: " + "; ".join(problems)) from None


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return load_settings()
