"""Real Safe Browsing and VirusTotal, through the API. Opt-in: needs keys and uses quota.

One run makes 3 VirusTotal lookups and 3 Safe Browsing requests.
"""

import os
from collections.abc import Iterator
from pathlib import Path

import httpx2
import pytest
from factories import scan_body
from fastapi.testclient import TestClient
from rate_limit import RateLimit

from app.main import app
from app.services.intel import Intel

pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(
        os.environ.get("RUN_LIVE_TESTS") != "1", reason="set RUN_LIVE_TESTS=1 to call real APIs"
    ),
]

PHISHING = "http://testsafebrowsing.appspot.com/s/phishing.html"
MALWARE = "http://testsafebrowsing.appspot.com/s/malware.html"
ORDINARY = "https://www.wikipedia.org/"
# SHA-256 of the EICAR antivirus test file, a harmless standard sample.
EICAR = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"


def required(name: str) -> str:
    value = os.environ.get(name, "")
    if not value:
        pytest.skip(f"{name} is not set")
    return value


@pytest.fixture(scope="module")
def http() -> Iterator[httpx2.Client]:
    """A real client that waits for VirusTotal's quota and stops if a provider refuses."""
    state = Path(os.environ.get("LIVE_RATE_FILE", ".live-virustotal-calls.json"))
    virustotal = RateLimit(state, per_minute=4, per_day=100)

    def before(request: httpx2.Request) -> None:
        if request.url.host == "www.virustotal.com":
            virustotal.wait_for_turn()

    def after(response: httpx2.Response) -> None:
        if response.status_code == 429:
            pytest.skip(f"{response.request.url.host} says the rate limit is reached")

    with httpx2.Client(event_hooks={"request": [before], "response": [after]}) as client:
        yield client


@pytest.fixture
def scan(client: TestClient, api_key: str, http: httpx2.Client):
    """Scan through the API with only the given providers switched on."""

    def run(providers: set[str], **evidence: object) -> dict:
        app.state.intel = Intel(
            http,
            safe_browsing_key=required("SAFE_BROWSING_API_KEY") if "sb" in providers else "",
            virustotal_key=required("VIRUSTOTAL_API_KEY") if "vt" in providers else "",
        )
        response = client.post(
            "/api/v1/scan", headers={"x-api-key": api_key}, json=scan_body(**evidence)
        )
        return response.raise_for_status().json()

    return run


def codes(result: dict) -> list[str]:
    return [reason["code"] for reason in result["reasons"]]


@pytest.mark.parametrize("url", [PHISHING, MALWARE])
def test_safe_browsing_flags_googles_test_pages(scan, url: str) -> None:
    result = scan({"sb"}, urls=[{"url": url}])

    assert (result["partial"], codes(result)) == (False, ["safe_browsing_match"])


@pytest.mark.parametrize(
    "evidence",
    [
        {"attachments": [{"filename": "sample.pdf", "sha256": EICAR}]},
        {"urls": [{"url": PHISHING}]},
    ],
    ids=["file", "link"],
)
def test_virustotal_flags_known_test_items(scan, evidence: dict) -> None:
    result = scan({"vt"}, **evidence)

    assert (result["partial"], codes(result)) == (False, ["virustotal_malicious"])


def test_an_ordinary_link_is_not_flagged_by_either(scan) -> None:
    result = scan({"sb", "vt"}, urls=[{"url": ORDINARY}])

    assert (result["partial"], result["score"], codes(result)) == (False, 0, [])
