from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient

from app.main import app


@pytest.fixture
def api_key(monkeypatch: pytest.MonkeyPatch) -> str:
    key = "test-key-for-in-process-requests-only"
    monkeypatch.setenv("BACKEND_API_KEY", key)
    return key


@pytest.fixture
def client(api_key: str) -> Iterator[TestClient]:
    with TestClient(app) as test_client:
        yield test_client
