import base64
import sqlite3
from io import BytesIO

import pytest
from factories import scan_body, sender
from fastapi.testclient import TestClient
from PIL import Image

from app.services.banner import BLUE, HOME_SIZE, render_home


def decode(data_uri: str) -> Image.Image:
    encoded = data_uri.removeprefix("data:image/png;base64,")
    return Image.open(BytesIO(base64.b64decode(encoded))).convert("RGB")


def test_home_graphic_is_small_and_shows_which_checks_are_on() -> None:
    on = render_home((12, 2, 1), safe_browsing=True, virustotal=True)
    off = render_home((12, 2, 1), safe_browsing=False, virustotal=True)

    image = decode(on)
    assert image.size == HOME_SIZE
    assert BLUE in {color for _, color in image.getcolors(maxcolors=100_000)}
    assert image.getpixel((1, 1)) == (255, 255, 255)
    assert on != off
    assert len(on) < 60_000


def test_status_counts_this_users_scans(client: TestClient, api_key: str) -> None:
    headers = {"x-api-key": api_key}
    client.post("/api/v1/scan", headers=headers, json=scan_body(message_id="a"))
    client.post("/api/v1/blocklist", headers=headers, json={"value": sender()["email"]})
    client.post("/api/v1/scan", headers=headers, json=scan_body(message_id="b"))

    status = client.get("/api/v1/status", headers=headers).json()

    assert status["recent"] == {"checked": 2, "suspicious": 0, "malicious": 1}
    assert decode(status["banner"]).size == HOME_SIZE


def test_a_broken_history_does_not_look_like_a_broken_connection(
    client: TestClient, api_key: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(*_: object) -> dict:
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr("app.services.store.Store.recent_counts", fail)

    response = client.get("/api/v1/status", headers={"x-api-key": api_key})

    assert response.status_code == 200
    assert (response.json()["recent"], response.json()["banner"]) == (None, None)
