from __future__ import annotations

import os

import pytest

from app.config import Settings
from tests.conftest import make_settings


@pytest.fixture(scope="session")
def pg_settings() -> Settings:
    url = os.environ.get("TEST_DATABASE_URL")
    if not url:
        if os.environ.get("CI"):
            pytest.fail("TEST_DATABASE_URL must be set in CI; integration tests may not be skipped")
        pytest.skip("TEST_DATABASE_URL not set (needs PostgreSQL)")
    return make_settings(database_url=url)
