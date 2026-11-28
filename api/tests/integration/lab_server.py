"""Runs the real target-lab application on 127.0.0.1 for scan tests.

The lab's own request counter (/lab/stats) is the independent source of truth used to prove
the scan budget is never exceeded. The module is loaded from its file path because both the
API and the lab use a top-level package named ``app``.
"""

from __future__ import annotations

import importlib.util
import socket
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from types import ModuleType

import httpx
import uvicorn

LAB_MAIN = Path(__file__).resolve().parents[3] / "target-lab" / "app" / "main.py"
LAB_PASSWORD = "Lab-Password-For-Tests-0001"  # gitleaks:allow (fake, test-only)


def _load_lab() -> ModuleType:
    spec = importlib.util.spec_from_file_location("apishield_target_lab_main", LAB_MAIN)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@contextmanager
def running_lab() -> Iterator[int]:
    lab = _load_lab()
    port = _free_port()
    server = uvicorn.Server(
        uvicorn.Config(
            lab.create_app(LAB_PASSWORD),
            host="127.0.0.1",
            port=port,
            log_level="warning",
            access_log=False,
        )
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started:
        if time.monotonic() > deadline:
            raise RuntimeError("target lab did not start")
        time.sleep(0.05)
    try:
        yield port
    finally:
        server.should_exit = True
        thread.join(timeout=5)


def lab_stats(port: int) -> dict[str, int]:
    return httpx.get(f"http://127.0.0.1:{port}/lab/stats", timeout=5).json()  # type: ignore[no-any-return]


def lab_reset(port: int) -> None:
    httpx.post(f"http://127.0.0.1:{port}/lab/reset", timeout=5).raise_for_status()
