import pytest
from factories import scan_body, sender
from fastapi.testclient import TestClient

from app.main import app


@pytest.mark.parametrize("key", [None, "wrong-key", "cl\xe9"])
def test_scan_rejects_missing_or_invalid_keys(client: TestClient, key: str | None) -> None:
    headers = [(b"x-api-key", key.encode("latin-1"))] if key is not None else []
    response = client.post("/api/v1/scan", json=scan_body(), headers=headers)

    assert response.status_code == 401


def test_scan_returns_explainable_result(client: TestClient, api_key: str) -> None:
    response = client.post(
        "/api/v1/scan",
        headers={"x-api-key": api_key},
        json=scan_body(
            sender=sender("EXAMPLE.org."),
            reply_to_domain="example.net",
            urls=[{"url": "https://example.net/login", "text": "example.org"}],
        ),
    )

    assert response.status_code == 200
    result = response.json()
    assert result["score"] == 45
    assert result["verdict"] == "suspicious"
    assert result["partial"] is False
    assert [reason["code"] for reason in result["reasons"]] == [
        "link_destination_mismatch",
        "reply_to_mismatch",
    ]


@pytest.mark.parametrize(
    "payload",
    [
        {},
        scan_body(message_id=""),
        scan_body(authentication={"spf": "maybe"}),
        scan_body(urls=[{"url": "https://example.org"}] * 51),
        scan_body(body_text="x" * 5001),
        scan_body(attachments=[{"filename": "a.txt", "sha256": "not-a-hash"}]),
        scan_body(unexpected="private marker"),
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
        json=scan_body(subject="x" * (256 * 1024)),
    )

    assert response.status_code == 413


def test_startup_requires_an_api_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("BACKEND_API_KEY", raising=False)
    with pytest.raises(RuntimeError, match="Set BACKEND_API_KEY"), TestClient(app):
        pass


def test_status_needs_the_key(client: TestClient, api_key: str) -> None:
    assert client.get("/api/v1/status").status_code == 401
    response = client.get("/api/v1/status", headers={"x-api-key": api_key})
    assert response.json()["status"] == "ok"
    assert response.json()["checks"] == {"safe_browsing": False, "virustotal": False}
