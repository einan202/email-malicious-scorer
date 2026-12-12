import os
import socket
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path

import httpx2
import pytest
from fastapi.testclient import TestClient

from app.main import app

BACKEND_DIR = Path(__file__).resolve().parent.parent


@pytest.fixture
def api_key(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> str:
    key = "test-key-for-in-process-requests-only"
    monkeypatch.setenv("BACKEND_API_KEY", key)
    monkeypatch.setenv("DATABASE_PATH", str(tmp_path / "scorer.db"))
    return key


@pytest.fixture
def client(api_key: str) -> Iterator[TestClient]:
    with TestClient(app) as test_client:
        yield test_client


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest.fixture
def server_env() -> dict[str, str]:
    """Extra environment for the live server; tests override this fixture."""
    return {}


@pytest.fixture
def live_server(api_key: str, server_env: dict[str, str]) -> Iterator[str]:
    """Run the real app under uvicorn in a subprocess and yield its base URL."""
    port = free_port()
    process = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "app.main:app", "--port", str(port)],
        cwd=BACKEND_DIR,
        env={**os.environ, "BACKEND_API_KEY": api_key, **server_env},
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    base_url = f"http://127.0.0.1:{port}"
    try:
        deadline = time.monotonic() + 15
        while True:
            try:
                httpx2.get(f"{base_url}/health", timeout=1).raise_for_status()
                break
            except httpx2.HTTPError:
                if process.poll() is not None or time.monotonic() > deadline:
                    pytest.fail("the server did not start")
                time.sleep(0.1)
        yield base_url
    finally:
        process.terminate()
        process.wait(timeout=10)
