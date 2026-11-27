"""Environment-based configuration.

Settings are validated once at startup. Invalid configuration stops the process with an
error that names the offending variables but never echoes their values, because
pydantic's default error text includes the raw input (which may be a secret).
"""

from __future__ import annotations

from enum import StrEnum
from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr, ValidationError, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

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
    def _production_rules(self) -> Settings:
        if self.app_env is AppEnv.PRODUCTION:
            if not self.session_cookie_secure:
                raise ValueError("session_cookie_secure must be true in production")
            if self.log_level == "DEBUG":
                raise ValueError("log_level DEBUG is not allowed in production")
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
