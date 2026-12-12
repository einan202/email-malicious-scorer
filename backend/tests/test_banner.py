import base64
from io import BytesIO

import pytest
from factories import scan_body
from fastapi.testclient import TestClient
from PIL import Image

from app.services.banner import ACCENTS, SIZE, render_banner


def decode(data_uri: str) -> Image.Image:
    prefix = "data:image/png;base64,"
    assert data_uri.startswith(prefix)
    return Image.open(BytesIO(base64.b64decode(data_uri.removeprefix(prefix)))).convert("RGB")


@pytest.mark.parametrize(
    ("score", "verdict"), [(0, "low_risk"), (50, "suspicious"), (100, "malicious")]
)
def test_banner_is_a_small_png_in_the_verdict_color(score: int, verdict: str) -> None:
    uri = render_banner(score, verdict)

    image = decode(uri)
    assert image.size == SIZE
    colors = {color for _, color in image.getcolors(maxcolors=100_000)}
    assert ACCENTS[verdict] in colors
    assert len(uri) < 60_000


def test_a_higher_score_fills_more_of_the_ring() -> None:
    def accent_pixels(score: int) -> int:
        pixels = decode(render_banner(score, "suspicious")).getcolors(maxcolors=100_000)
        return dict((color, count) for count, color in pixels).get(ACCENTS["suspicious"], 0)

    assert accent_pixels(30) < accent_pixels(65)


def test_scan_response_carries_the_banner(client: TestClient, api_key: str) -> None:
    result = client.post("/api/v1/scan", headers={"x-api-key": api_key}, json=scan_body()).json()

    assert decode(result["banner"]).size == SIZE


def test_a_partial_scan_looks_different_from_a_full_one() -> None:
    assert render_banner(0, "low_risk", partial=True) != render_banner(0, "low_risk")


def test_a_drawing_failure_keeps_the_verdict(
    client: TestClient, api_key: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(*_: object, **__: object) -> str:
        raise MemoryError("no room for the image")

    monkeypatch.setattr("app.api.scan.render_banner", fail)

    response = client.post("/api/v1/scan", headers={"x-api-key": api_key}, json=scan_body())

    assert response.status_code == 200
    assert (response.json()["verdict"], response.json()["banner"]) == ("low_risk", None)


def test_the_warning_keeps_its_color_and_white_stays_white() -> None:
    image = decode(render_banner(0, "low_risk", partial=True))

    colors = {color for _, color in image.getcolors(maxcolors=100_000)}
    assert ACCENTS["suspicious"] in colors
    assert image.getpixel((1, 1)) == (255, 255, 255)
