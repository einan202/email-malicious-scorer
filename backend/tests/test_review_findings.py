"""Cases found in code review."""

import pytest
from factories import scan_body, sender
from fastapi.testclient import TestClient
from test_intel import BAD_URL, make_intel

from app.schemas import ScanRequest
from app.services.intel import CACHE_SIZE, public_url
from app.services.parsing import domain_in_text
from app.services.scoring import scan_email


def test_protocol_relative_links_are_still_looked_up() -> None:
    assert public_url("//bad.example.net/x?t=1") == "https://bad.example.net/x"


def test_a_backslash_does_not_change_the_checked_host() -> None:
    url = "https://evil.example\\@paypal.com/"
    body = scan_body(urls=[{"url": url, "text": "paypal.com"}])

    result = scan_email(ScanRequest.model_validate(body))

    assert [reason.code for reason in result.reasons] == ["link_destination_mismatch"]
    assert public_url(url) == "https://evil.example/@paypal.com/"


def test_a_full_cache_does_not_lose_a_safe_browsing_hit() -> None:
    intel, _ = make_intel(vt_key="")
    intel.check([f"https://e{n}.org/" for n in range(CACHE_SIZE - 1)], [])

    result = intel.check([BAD_URL, "https://new.org/"], [])

    assert [reason.code for reason in result.reasons] == ["safe_browsing_match"]


@pytest.mark.parametrize("text", ["Meet Node.js", "run setup.sh", "see main.py"])
def test_file_and_product_names_are_not_domains(text: str) -> None:
    assert domain_in_text(text) == ""


@pytest.mark.parametrize(
    ("blocked", "address"),
    [("a/b@example.org", "a/b@example.org"), ("x@bücher.de", "x@bücher.de")],
)
def test_block_then_unblock_uses_one_spelling(
    client: TestClient, api_key: str, blocked: str, address: str
) -> None:
    headers = {"x-api-key": api_key}
    body = scan_body(sender={"email": address, "domain": address.split("@")[1]})
    client.post("/api/v1/blocklist", headers=headers, json={"value": blocked})
    assert client.post("/api/v1/scan", headers=headers, json=body).json()["score"] == 100

    removed = client.delete(f"/api/v1/blocklist/{address}", headers=headers)

    assert removed.json() == {"still_blocked_by": []}
    reasons = client.post("/api/v1/scan", headers=headers, json=body).json()["reasons"]
    assert "blocked_sender" not in [reason["code"] for reason in reasons]


def test_unblocking_reports_a_domain_entry_that_still_applies(
    client: TestClient, api_key: str
) -> None:
    headers = {"x-api-key": api_key}
    client.post("/api/v1/blocklist", headers=headers, json={"value": "example.org"})

    response = client.delete(f"/api/v1/blocklist/{sender()['email']}", headers=headers)

    assert response.json() == {"still_blocked_by": ["example.org"]}


def test_many_attachment_names_are_accepted() -> None:
    files = [{"filename": f"{n}.txt"} for n in range(20)]

    ScanRequest.model_validate(scan_body(attachments=files))
