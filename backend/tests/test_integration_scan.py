"""End-to-end checks against a real server process on a local port."""

import httpx2
import pytest

pytestmark = pytest.mark.integration


def scan(base_url: str, api_key: str, body: dict) -> httpx2.Response:
    return httpx2.post(
        f"{base_url}/api/v1/scan", headers={"x-api-key": api_key}, json=body, timeout=5
    )


def test_clean_and_suspicious_messages_get_different_verdicts(
    live_server: str, api_key: str
) -> None:
    clean = scan(live_server, api_key, {"sender_domain": "example.org"}).json()
    suspicious = scan(
        live_server,
        api_key,
        {
            "sender_domain": "paypa1.com",
            "reply_to_domain": "example.net",
            "links": [{"displayed_host": "paypal.com", "target_host": "192.0.2.7"}],
        },
    ).json()

    assert (clean["score"], clean["verdict"]) == (0, "low_risk")
    assert suspicious["verdict"] == "malicious"
    assert sum(reason["points"] for reason in suspicious["reasons"]) == suspicious["score"]


def test_wrong_key_is_rejected_over_http(live_server: str) -> None:
    assert scan(live_server, "wrong", {"sender_domain": "example.org"}).status_code == 401


def test_server_stays_healthy_after_bad_requests(live_server: str, api_key: str) -> None:
    assert scan(live_server, api_key, {"sender_domain": "not a host"}).status_code == 422
    oversized = {"sender_domain": "example.org", "links": ["x" * 70_000]}
    assert scan(live_server, api_key, oversized).status_code == 413

    assert httpx2.get(f"{live_server}/health", timeout=5).json() == {"status": "ok"}
