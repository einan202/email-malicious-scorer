import pytest
from fastapi.testclient import TestClient

from app.main import app


@pytest.mark.parametrize("key", [None, "wrong-key", "cl\xe9"])
def test_scan_rejects_missing_or_invalid_keys(client: TestClient, key: str | None) -> None:
    headers = [(b"x-api-key", key.encode("latin-1"))] if key is not None else []
    response = client.post("/api/v1/scan", json={"sender_domain": "example.org"}, headers=headers)

    assert response.status_code == 401


def test_scan_returns_explainable_result(client: TestClient, api_key: str) -> None:
    response = client.post(
        "/api/v1/scan",
        headers={"x-api-key": api_key},
        json={
            "sender_domain": "EXAMPLE.org.",
            "reply_to_domain": "example.net",
            "links": [{"displayed_host": "example.org", "target_host": "example.net"}],
        },
    )

    assert response.status_code == 200
    result = response.json()
    assert result["score"] == 45
    assert result["verdict"] == "suspicious"
    assert result["partial"] is False
    assert [reason["code"] for reason in result["reasons"]] == [
        "link_destination_mismatch", "reply_to_mismatch"
    ]


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"sender_domain": "https://example.org/private"},
        {"sender_domain": "example.org", "authentication": {"spf": "maybe"}},
        {"sender_domain": "example.org", "links": [{"target_host": "example.org"}] * 51},
        {"sender_domain": "example.org", "body_text": "private marker"},
    ],
)
def test_invalid_evidence_returns_sanitized_error(
    client: TestClient, api_key: str, payload: dict
) -> None:
    response = client.post("/api/v1/scan", headers={"x-api-key": api_key}, json=payload)

    assert response.status_code == 422
    assert response.json() == {"detail": "Invalid request data"}


def test_scan_rejects_an_oversized_body(client: TestClient, api_key: str) -> None:
    response = client.post(
        "/api/v1/scan",
        headers={"x-api-key": api_key},
        json={"sender_domain": "example.org", "links": ["x" * (64 * 1024)]},
    )

    assert response.status_code == 413


def test_startup_requires_an_api_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("BACKEND_API_KEY", raising=False)
    with pytest.raises(RuntimeError, match="Set BACKEND_API_KEY"):
        with TestClient(app):
            pass
