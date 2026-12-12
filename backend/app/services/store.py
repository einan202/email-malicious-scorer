"""SQLite storage for the personal blocklist and recent scan results."""

import json
import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from pathlib import Path

from app.services.parsing import extract_host, normalize_host

HISTORY_LIMIT = 50
# Blocking one of these as a domain would block everyone who uses it.
SHARED_DOMAINS = frozenset(
    [
        "aol.com",
        "gmail.com",
        "googlemail.com",
        "hotmail.com",
        "icloud.com",
        "live.com",
        "outlook.com",
        "proton.me",
        "protonmail.com",
        "walla.co.il",
        "yahoo.com",
    ]
)
SCHEMA = """
CREATE TABLE IF NOT EXISTS blocklist (
    profile TEXT NOT NULL,
    value TEXT NOT NULL,
    PRIMARY KEY (profile, value)
);
CREATE TABLE IF NOT EXISTS history (
    profile TEXT NOT NULL,
    message_id TEXT NOT NULL,
    scanned_at TEXT NOT NULL,
    score INTEGER NOT NULL,
    verdict TEXT NOT NULL,
    reasons TEXT NOT NULL,
    PRIMARY KEY (profile, message_id)
);
"""


def normalize_address(address: str) -> str:
    local, at, host = address.strip().lower().rpartition("@")
    return f"{local}{at}{normalize_host(host)}" if at else host


def normalize_entry(value: str) -> str:
    """A lower-cased address or domain that is safe to block, or ValueError."""
    local, at, host = value.strip().lower().rpartition("@")
    host = normalize_host(host)
    parts = extract_host(host)
    valid_host = bool(parts.domain and parts.suffix) and all(
        label and label.replace("-", "").replace("_", "").isalnum() for label in host.split(".")
    )
    if not valid_host or (at and (not local or any(c.isspace() for c in local))):
        raise ValueError("Enter an email address or a domain.")
    if not at and host in SHARED_DOMAINS:
        raise ValueError("This is a shared mail provider. Block the full address instead.")
    return f"{local}@{host}" if at else host


class Store:
    def __init__(self, path: str | Path) -> None:
        self._path = Path(path)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as db:
            db.executescript(SCHEMA)

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        with closing(sqlite3.connect(self._path, timeout=5)) as db, db:
            yield db

    def block(self, profile: str, value: str) -> None:
        with self._connect() as db:
            db.execute("INSERT OR IGNORE INTO blocklist VALUES (?, ?)", (profile, value))

    def unblock(self, profile: str, value: str) -> None:
        with self._connect() as db:
            db.execute(
                "DELETE FROM blocklist WHERE profile = ? AND value = ?",
                (profile, normalize_address(value)),
            )

    def blocklist(self, profile: str) -> list[str]:
        with self._connect() as db:
            rows = db.execute(
                "SELECT value FROM blocklist WHERE profile = ? ORDER BY value", (profile,)
            )
            return [value for (value,) in rows]

    def matching(self, profile: str, address: str, domain: str) -> list[str]:
        """The blocklist entries that apply to this sender."""
        address = normalize_address(address)
        hosts = [normalize_host(domain), address.rpartition("@")[2]]
        return [
            value
            for value in self.blocklist(profile)
            if value == address
            or ("@" not in value and any(h == value or h.endswith(f".{value}") for h in hosts))
        ]

    def record(
        self, profile: str, message_id: str, score: int, verdict: str, reasons: list[str]
    ) -> None:
        """One row per message: a rescan replaces it. Old rows are dropped."""
        with self._connect() as db:
            db.execute(
                "INSERT OR REPLACE INTO history VALUES "
                "(?, ?, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), ?, ?, ?)",
                (profile, message_id, score, verdict, json.dumps(reasons)),
            )
            db.execute(
                "DELETE FROM history WHERE profile = ? AND rowid NOT IN ("
                "SELECT rowid FROM history WHERE profile = ? "
                "ORDER BY scanned_at DESC, rowid DESC LIMIT ?)",
                (profile, profile, HISTORY_LIMIT),
            )

    def recent_counts(self, profile: str) -> dict[str, int]:
        """How many of the stored scans there are, and how many were flagged."""
        with self._connect() as db:
            rows = dict(
                db.execute(
                    "SELECT verdict, COUNT(*) FROM history WHERE profile = ? GROUP BY verdict",
                    (profile,),
                ).fetchall()
            )
        return {
            "checked": sum(rows.values()),
            "suspicious": rows.get("suspicious", 0),
            "malicious": rows.get("malicious", 0),
        }

    def history(self, profile: str, limit: int = 20) -> list[dict[str, object]]:
        with self._connect() as db:
            rows = db.execute(
                "SELECT message_id, scanned_at, score, verdict, reasons FROM history "
                "WHERE profile = ? ORDER BY scanned_at DESC, rowid DESC LIMIT ?",
                (profile, limit),
            ).fetchall()
        return [
            {
                "message_id": message_id,
                "scanned_at": scanned_at,
                "score": score,
                "verdict": verdict,
                "reasons": json.loads(reasons),
            }
            for message_id, scanned_at, score, verdict, reasons in rows
        ]
