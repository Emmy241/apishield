from __future__ import annotations

from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text

from app.config import Settings
from app.db import Database
from app.main import create_app

pytestmark = pytest.mark.integration
API_ROOT = Path(__file__).resolve().parents[2]


def test_readyz_ready_against_real_postgres(pg_settings: Settings) -> None:
    app = create_app(pg_settings, database=Database(pg_settings))
    with TestClient(app) as c:
        resp = c.get("/api/readyz")
    assert resp.status_code == 200
    assert resp.json()["checks"]["database"] == "ok"


def test_alembic_upgrade_and_downgrade(pg_settings: Settings) -> None:
    cfg = Config(str(API_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(API_ROOT / "migrations"))
    url = pg_settings.database_url.get_secret_value()
    cfg.attributes["database_url"] = url
    command.upgrade(cfg, "head")
    engine = create_engine(url)
    with engine.connect() as conn:
        version = conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
    assert version == "0003"
    command.downgrade(cfg, "base")
    command.upgrade(cfg, "head")
    engine.dispose()
