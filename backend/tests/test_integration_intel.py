"""The real server talking to a fake provider server over HTTP."""

import json
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx2
import pytest
from factories import scan_body
from fakes import BAD_HASH, BAD_URL, fake_answer

pytestmark = pytest.mark.integration


class Provider(BaseHTTPRequestHandler):
    def _answer(self) -> None:
        body = self.rfile.read(int(self.headers.get("content-length", 0)))
        status, payload = fake_answer(self.command, self.path.split("?")[0], body)
        data = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = _answer

    def log_message(self, *args: object) -> None:
        pass


@pytest.fixture
def provider_url() -> Iterator[str]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), Provider)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()
    server.server_close()


@pytest.fixture
def server_env(provider_url: str) -> dict[str, str]:
    return {
        "SAFE_BROWSING_API_KEY": "fake",
        "VIRUSTOTAL_API_KEY": "fake",
        "SAFE_BROWSING_BASE_URL": provider_url,
        "VIRUSTOTAL_BASE_URL": provider_url,
    }


@pytest.mark.parametrize(
    "overrides",
    [{"urls": [{"url": BAD_URL}]}, {"attachments": [{"filename": "a.pdf", "sha256": BAD_HASH}]}],
)
def test_known_threats_are_malicious(live_server: str, api_key: str, overrides: dict) -> None:
    result = httpx2.post(
        f"{live_server}/api/v1/scan",
        headers={"x-api-key": api_key},
        json=scan_body(**overrides),
        timeout=15,
    ).json()

    assert (result["score"], result["verdict"], result["partial"]) == (100, "malicious", False)
