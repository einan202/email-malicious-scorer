"""A fake Safe Browsing and VirusTotal, used both in-process and as a local HTTP server."""

import base64
import json
from typing import Any

BAD_URL = "http://bad.example.net/login"
ODD_URL = "http://odd.example.net/"
BAD_HASH = "a" * 64


def url_id(url: str) -> str:
    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


def fake_answer(method: str, path: str, body: bytes) -> tuple[int, dict[str, Any]]:
    if method == "POST" and path == "/v4/threatMatches:find":
        entries = json.loads(body)["threatInfo"]["threatEntries"]
        matches = [{"threat": entry} for entry in entries if entry["url"] == BAD_URL]
        return 200, {"matches": matches} if matches else {}
    engines = {
        f"/api/v3/files/{BAD_HASH}": 12,
        f"/api/v3/urls/{url_id(ODD_URL)}": 1,
    }
    if path in engines:
        stats = {"malicious": engines[path], "harmless": 60}
        return 200, {"data": {"attributes": {"last_analysis_stats": stats}}}
    return 404, {"error": {"code": "NotFoundError"}}
