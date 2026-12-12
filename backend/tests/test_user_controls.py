import pytest
from factories import scan_body, sender
from fastapi.testclient import TestClient

from app.services.store import HISTORY_LIMIT, Store


@pytest.fixture
def headers(api_key: str) -> dict[str, str]:
    return {"x-api-key": api_key}


def scan(client: TestClient, headers: dict[str, str], **overrides: object) -> dict:
    return client.post("/api/v1/scan", headers=headers, json=scan_body(**overrides)).json()


@pytest.mark.parametrize(
    ("blocked", "from_domain"),
    [
        ("Alice@Example.org", "example.org"),
        ("example.org", "example.org"),
        ("example.org", "mail.example.org"),
    ],
)
def test_blocked_sender_is_malicious(
    client: TestClient, headers: dict, blocked: str, from_domain: str
) -> None:
    assert client.post("/api/v1/blocklist", headers=headers, json={"value": blocked}).is_success

    result = scan(client, headers, sender=sender(from_domain))

    assert (result["score"], result["verdict"]) == (100, "malicious")
    assert result["reasons"][0]["code"] == "blocked_sender"


def test_unblocking_restores_the_verdict(client: TestClient, headers: dict) -> None:
    client.post("/api/v1/blocklist", headers=headers, json={"value": "alice@example.org"})
    client.delete("/api/v1/blocklist/alice@example.org", headers=headers)

    assert scan(client, headers)["score"] == 0
    assert client.get("/api/v1/blocklist", headers=headers).json() == []


@pytest.mark.parametrize(
    "value", ["gmail.com", "Outlook.com", "co.uk", "not a domain", "a@", "", "x" * 321]
)
def test_unsafe_or_invalid_blocklist_entries_are_refused(
    client: TestClient, headers: dict, value: str
) -> None:
    response = client.post("/api/v1/blocklist", headers=headers, json={"value": value})

    assert response.status_code == 422


def test_one_address_at_a_shared_provider_can_be_blocked(client: TestClient, headers: dict) -> None:
    response = client.post("/api/v1/blocklist", headers=headers, json={"value": "x@gmail.com"})

    assert response.is_success


def test_rescanning_a_message_keeps_one_history_entry(client: TestClient, headers: dict) -> None:
    scan(client, headers)
    scan(client, headers, subject="Urgent: verify your account")

    history = client.get("/api/v1/history", headers=headers).json()

    assert [(item["message_id"], item["score"]) for item in history] == [("msg-1", 10)]
    assert set(history[0]) == {"message_id", "scanned_at", "score", "verdict", "reasons"}


def test_history_and_blocklist_are_private_to_a_profile(tmp_path) -> None:
    store = Store(tmp_path / "s.db")
    store.block("one", "a@example.org")
    store.record("one", "m", 5, "low_risk", [])

    assert store.blocklist("two") == []
    assert store.history("two") == []


def test_history_is_bounded(tmp_path) -> None:
    store = Store(tmp_path / "s.db")
    for number in range(HISTORY_LIMIT + 5):
        store.record("one", f"m{number}", 0, "low_risk", [])

    assert len(store.history("one", limit=1000)) == HISTORY_LIMIT


@pytest.mark.parametrize("path", ["/api/v1/blocklist", "/api/v1/history"])
def test_user_data_needs_the_key(client: TestClient, path: str) -> None:
    assert client.get(path).status_code == 401
