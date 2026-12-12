"""Block, rescan and history against a real server process."""

import httpx2
import pytest
from factories import scan_body

pytestmark = pytest.mark.integration


def test_block_then_rescan_then_history(live_server: str, api_key: str) -> None:
    with httpx2.Client(base_url=live_server, headers={"x-api-key": api_key}, timeout=5) as api:
        before = api.post("/api/v1/scan", json=scan_body()).json()
        api.post("/api/v1/blocklist", json={"value": "alice@example.org"}).raise_for_status()
        after = api.post("/api/v1/scan", json=scan_body()).json()
        history = api.get("/api/v1/history").json()

    assert (before["verdict"], after["verdict"]) == ("low_risk", "malicious")
    assert [item["verdict"] for item in history] == ["malicious"]
