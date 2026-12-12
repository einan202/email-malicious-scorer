"""Builders for scan requests used across tests."""

from typing import Any


def scan_body(**overrides: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "message_id": "msg-1",
        "sender": {"email": "alice@example.org", "name": "Alice", "domain": "example.org"},
        "subject": "Lunch on Tuesday",
        "body_text": "See you at noon.",
    }
    return body | overrides


def sender(
    domain: str = "example.org", name: str = "Alice", local: str = "alice"
) -> dict[str, str]:
    return {"email": f"{local}@{domain}", "name": name, "domain": domain}
