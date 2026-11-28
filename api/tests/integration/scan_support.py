"""Shared fixtures for scan tests: the in-process target lab and a project wired to it."""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI

from app.config import Settings
from app.scanner import worker
from app.security.egress import EgressPolicy, SafeHttpClient
from tests.integration.conftest import Actor, World
from tests.integration.lab_server import LAB_PASSWORD, lab_reset, running_lab

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "openapi"


@pytest.fixture(scope="module")
def lab_port() -> Iterator[int]:
    with running_lab() as port:
        yield port


@dataclass
class Setup:
    owner: Actor
    pid: str
    definition_id: str
    envs: dict[str, str]  # mode -> environment id
    world: World
    app: FastAPI
    settings: Settings

    def start(
        self,
        mode: str,
        budget: int = 100,
        host: str = "target-lab",
        actor: Actor | None = None,
        profile: str = "baseline",
    ) -> httpx.Response:
        return (actor or self.owner).post(
            f"/api/projects/{self.pid}/scans",
            json={
                "environment_id": self.envs[mode],
                "definition_id": self.definition_id,
                "request_budget": budget,
                "confirm_host": host,
                "profile": profile,
            },
        )

    def run_worker_once(self) -> uuid.UUID | None:
        return worker.process_one(
            self.world.database.session_factory,
            self.app.state.http,
            self.app.state.secret_box,
            self.settings,
        )

    def scan(self, mode: str, budget: int = 100, profile: str = "baseline") -> dict:  # type: ignore[type-arg]
        resp = self.start(mode, budget, profile=profile)
        assert resp.status_code == 202, resp.text
        assert self.run_worker_once() == uuid.UUID(resp.json()["id"])
        return self.owner.get(f"/api/projects/{self.pid}/scans/{resp.json()['id']}").json()  # type: ignore[no-any-return]

    def results(self, run_id: str) -> list[dict]:  # type: ignore[type-arg]
        return self.owner.get(f"/api/projects/{self.pid}/scans/{run_id}/results").json()  # type: ignore[no-any-return]


@pytest.fixture
def setup(world: World, app: FastAPI, lab_port: int, pg_settings: Settings) -> Setup:
    lab_reset(lab_port)
    owner = world.actor("owner")
    pid = owner.post("/api/projects", json={"name": "Lab"}).json()["id"]
    d = owner.client.post(
        f"/api/projects/{pid}/definitions",
        content=(FIXTURES / "target_lab.yaml").read_bytes(),
        headers={**owner.headers(), "Content-Type": "application/yaml"},
    )
    assert d.status_code == 201, d.text
    envs = {}
    for mode in ("vuln", "fixed"):
        r = owner.post(
            f"/api/projects/{pid}/environments",
            json={
                "label": mode,
                "base_url": f"http://target-lab:{lab_port}/{mode}",
                "login_path": "/auth/login",
                "confirm_authorised": True,
            },
        )
        assert r.status_code == 201, r.text
        envs[mode] = r.json()["id"]
        for label, role, user in (
            ("Alice", "user", "alice"),
            ("Bob", "user", "bob"),
            ("Carol", "admin", "carol"),
        ):
            ident = owner.post(
                f"/api/projects/{pid}/environments/{envs[mode]}/identities",
                json={
                    "label": label,
                    "role_label": role,
                    "username": user,
                    "password": LAB_PASSWORD,
                },
            )
            assert ident.status_code == 201
    # The lab listens on loopback; allow loopback for this test client only. Hostname
    # allowlist, pinning, no-redirect and size rules stay active.
    app.state.http = SafeHttpClient(
        EgressPolicy(allowed_hosts=frozenset({"target-lab"}), allow_loopback=True),
        lambda host, port: ["127.0.0.1"],
    )
    return Setup(owner, pid, d.json()["id"], envs, world, app, pg_settings)
